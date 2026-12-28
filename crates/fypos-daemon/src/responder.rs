//! Process inspection, strict whitelist safety gating, and freeze/firewall/quarantine responder.
//!
//! # Safety Rules (CRITICAL)
//! - NEVER call `NtSuspendProcess` on any process listed in `specs/whitelist.toml`
//!   (`[kernel_processes]`, `[protected_processes]` in expected dirs, `[builtin_ignore]`,
//!   `[[known_readers]]`, or trusted security/backup vendors).
//! - NEVER call `NtSuspendProcess` on `fypos-daemon` itself (`pid == std::process::id()`).
//! - Always fail safe: if process path, identity, or whitelist status cannot be verified safely,
//!   do NOT suspend or terminate the process.

use anyhow::{anyhow, bail, Context, Result};
use fypos_core::{
    check_allowed_program, get_process_start_time, is_process_alive_matching, now_utc_iso8601,
    quarantine_meta_path, sha256_file, silent_command, verify_authenticode, AllowCheck,
    AllowedProgram, EventAction, EventRecord, LogStore, PathContext, QuarantineMetadata,
    SignatureKind, WhitelistSpec, QUARANTINE_DIR,
};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

/// Grace period after "Allow once" to ignore stale ETW events still queued from the first hit.
pub const ALLOW_ONCE_COOLDOWN: Duration = Duration::from_secs(3);

use crate::notify::Notifier;

#[cfg(windows)]
use std::ffi::c_void;

// ---------------------------------------------------------------------------
// Native ntdll bindings (lightweight, no WDK crate required)
// ---------------------------------------------------------------------------

#[cfg(windows)]
#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[cfg(windows)]
#[link(name = "ntdll")]
extern "system" {
    fn NtSuspendProcess(process_handle: *mut c_void) -> i32;
    fn NtResumeProcess(process_handle: *mut c_void) -> i32;
    fn NtQueryInformationProcess(
        process_handle: *mut c_void,
        process_information_class: u32,
        process_information: *mut c_void,
        process_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

#[cfg(windows)]
const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;

// ---------------------------------------------------------------------------
// Process metadata resolution
// ---------------------------------------------------------------------------

/// Resolved metadata for a process that triggered a decoy access event.
#[derive(Debug, Clone, Default)]
pub struct ProcessInfo {
    pub pid: u32,
    /// Windows process creation FILETIME for PID-reuse-safe deduplication & resume verification.
    pub creation_time: Option<u64>,
    pub process_name: String,
    pub exe_path: Option<String>,
    pub parent_pid: Option<u32>,
    pub parent_name: Option<String>,
    pub command_line: Option<String>,
    /// Optional Authenticode signer name, when verified.
    pub signer: Option<String>,
    /// Non-`None` when signature verification could not run due to an operational error
    /// (distinct from an unsigned or bad/tampered signature).
    pub signature_error: Option<String>,
}

/// Resolve executable path, parent PID/name, and command line for a PID.
#[cfg(windows)]
pub fn resolve_process_info(pid: u32) -> ProcessInfo {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let mut info = ProcessInfo {
        pid,
        ..Default::default()
    };

    if pid == 0 || pid == 4 {
        info.process_name = if pid == 0 {
            "[System Process]".to_string()
        } else {
            "System".to_string()
        };
        return info;
    }

    // Resolve parent PID and process names via toolhelp snapshot.
    let snapshot_map = snapshot_process_entries();
    if let Some((name, ppid)) = snapshot_map.get(&pid) {
        info.process_name = name.clone();
        info.parent_pid = Some(*ppid);
        if let Some((parent_name, _)) = snapshot_map.get(ppid) {
            info.parent_name = Some(parent_name.clone());
        }
    }

    // Query full Win32 executable path and command line with minimal privileges.
    let handle = match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
        Ok(h) => h,
        Err(_) => return info,
    };

    let mut path_buf = vec![0u16; 1024];
    let mut path_len = path_buf.len() as u32;
    let queried = unsafe {
        QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR(path_buf.as_mut_ptr()),
            &mut path_len,
        )
    };
    if queried.is_ok() && path_len > 0 {
        let exe_path = String::from_utf16_lossy(&path_buf[..path_len as usize]);
        if info.process_name.is_empty() {
            if let Some(base) = Path::new(&exe_path).file_name() {
                info.process_name = base.to_string_lossy().to_string();
            }
        }
        // Only expose signer when WinVerifyTrust confirms the signature is valid.
        let sig = verify_authenticode(Path::new(&exe_path));
        if sig.is_valid {
            info.signer = sig.signer;
        } else if sig.kind == SignatureKind::Error {
            info.signature_error = sig.error;
        }
        info.exe_path = Some(exe_path);
    }

    info.command_line = query_command_line(handle.0);
    info.creation_time = get_process_start_time(pid);

    unsafe {
        let _ = CloseHandle(handle);
    }
    info
}

#[cfg(not(windows))]
pub fn resolve_process_info(pid: u32) -> ProcessInfo {
    ProcessInfo {
        pid,
        ..Default::default()
    }
}

#[cfg(windows)]
fn query_command_line(handle: *mut c_void) -> Option<String> {
    let mut required = 0u32;
    unsafe {
        let _ = NtQueryInformationProcess(
            handle,
            PROCESS_COMMAND_LINE_INFORMATION,
            std::ptr::null_mut(),
            0,
            &mut required,
        );
    }
    // Fail safe against bogus or excessive buffer sizes.
    if required < std::mem::size_of::<UnicodeString>() as u32 || required > 64 * 1024 {
        return None;
    }

    let mut buf = vec![0u8; required as usize];
    let status = unsafe {
        NtQueryInformationProcess(
            handle,
            PROCESS_COMMAND_LINE_INFORMATION,
            buf.as_mut_ptr() as *mut c_void,
            required,
            &mut required,
        )
    };
    if status < 0 {
        return None;
    }

    let us = unsafe { &*(buf.as_ptr() as *const UnicodeString) };
    if us.buffer.is_null() || us.length == 0 {
        return None;
    }
    let buf_start = buf.as_ptr() as usize;
    let buf_end = buf_start + buf.len();
    let str_start = us.buffer as usize;
    let str_end = str_start.checked_add(us.length as usize)?;
    if str_start < buf_start || str_end > buf_end || us.length % 2 != 0 {
        return None;
    }
    let slice = unsafe { std::slice::from_raw_parts(us.buffer, (us.length / 2) as usize) };
    let cmd = String::from_utf16_lossy(slice);
    if cmd.trim().is_empty() {
        None
    } else {
        Some(cmd)
    }
}

#[cfg(windows)]
fn snapshot_process_entries() -> HashMap<u32, (String, u32)> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    let mut map = HashMap::new();
    let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return map;
    };

    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };

    if unsafe { Process32FirstW(snap, &mut entry) }.is_ok() {
        loop {
            let end = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..end]);
            map.insert(entry.th32ProcessID, (name, entry.th32ParentProcessID));

            if unsafe { Process32NextW(snap, &mut entry) }.is_err() {
                break;
            }
        }
    }

    unsafe {
        let _ = CloseHandle(snap);
    }
    map
}

// ---------------------------------------------------------------------------
// Whitelist & safety gating (pure, deterministic, unit-testable)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SafetyDecision {
    /// Explicitly protected or whitelisted — MUST NOT suspend or terminate.
    Allow { reason: String },
    /// Identity/path could not be verified safely — fail safe and skip suspension.
    FailSafeSkip { reason: String },
    /// Verified non-whitelisted executable eligible for freeze/response.
    Actionable,
}

/// Tier C: Legitimate Windows binaries commonly abused by infostealers / LOLBins.
/// NEVER trusted by default whitelist rules (only bypassed by explicit user "Always allow"
/// pinned to path + SHA-256).
const TIER_C_ABUSED_EXES: &[&str] = &[
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "robocopy.exe",
    "curl.exe",
];

fn has_matching_signer(signer: Option<&str>, expected_substring: &str) -> bool {
    let expected = expected_substring.trim().to_ascii_lowercase();
    if expected.is_empty() {
        return false;
    }
    signer
        .map(|s| s.to_ascii_lowercase().contains(&expected))
        .unwrap_or(false)
}

/// Evaluate whether a process may be frozen, strictly honoring `specs/whitelist.toml`.
///
/// Never trusts by filename alone: every Tier A/B rule requires BOTH the expected protected
/// path AND a valid Authenticode signature from the expected publisher.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub fn evaluate_process_safety(
    pid: u32,
    self_pid: u32,
    process_name: &str,
    exe_path: Option<&str>,
    signer: Option<&str>,
    whitelist: &WhitelistSpec,
    ctx: &PathContext,
) -> SafetyDecision {
    evaluate_process_safety_ext(
        pid,
        self_pid,
        process_name,
        exe_path,
        signer,
        None,
        whitelist,
        ctx,
    )
}

/// Extended safety evaluation accepting `signature_error` so Tier A binaries in their exact
/// protected path fail safe (never suspend) when verification *could not run* (an error,
/// not a bad/missing signature).
#[allow(clippy::too_many_arguments)]
pub fn evaluate_process_safety_ext(
    pid: u32,
    self_pid: u32,
    process_name: &str,
    exe_path: Option<&str>,
    signer: Option<&str>,
    signature_error: Option<&str>,
    whitelist: &WhitelistSpec,
    ctx: &PathContext,
) -> SafetyDecision {
    // 1. Kernel pseudo-PIDs and self-protection.
    if pid == 0 || pid == 4 {
        return SafetyDecision::Allow {
            reason: "kernel pseudo-process PID".to_string(),
        };
    }
    if pid == self_pid {
        return SafetyDecision::Allow {
            reason: "self process (fypos-daemon)".to_string(),
        };
    }

    // 2. Kernel process names (no executable on disk).
    if whitelist
        .kernel_processes
        .names
        .iter()
        .any(|n| n.eq_ignore_ascii_case(process_name))
    {
        return SafetyDecision::Allow {
            reason: format!("kernel process '{process_name}'"),
        };
    }

    // 3. Fail safe if we cannot verify the process executable path.
    let Some(raw_path) = exe_path.map(str::trim).filter(|s| !s.is_empty()) else {
        return SafetyDecision::FailSafeSkip {
            reason: "executable path unavailable".to_string(),
        };
    };
    let norm_path = normalize_cmp_path(raw_path);
    let base_name = if !process_name.trim().is_empty() {
        process_name.to_ascii_lowercase()
    } else {
        Path::new(raw_path)
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default()
    };

    if base_name.is_empty() {
        return SafetyDecision::FailSafeSkip {
            reason: "process image name unavailable".to_string(),
        };
    }

    // 4. Re-check kernel process names using the resolved image base name.
    if whitelist
        .kernel_processes
        .names
        .iter()
        .any(|n| n.eq_ignore_ascii_case(&base_name))
    {
        return SafetyDecision::Allow {
            reason: format!("kernel process '{base_name}'"),
        };
    }

    // 4b. Tier C: commonly abused interpreters/utilities are NEVER auto-trusted.
    if TIER_C_ABUSED_EXES.contains(&base_name.as_str()) {
        return SafetyDecision::Actionable;
    }

    let sysroot = ctx
        .get_var("SystemRoot")
        .unwrap_or(r"C:\Windows")
        .to_string();
    let sysroot_cmp = ensure_trailing_slash(&normalize_cmp_path(&sysroot));
    let sys32_cmp = format!("{sysroot_cmp}system32\\");
    let syswow64_cmp = format!("{sysroot_cmp}syswow64\\");
    let ms_signer_sub = if whitelist.builtin_ignore.signer_substring.trim().is_empty() {
        "Microsoft"
    } else {
        whitelist.builtin_ignore.signer_substring.as_str()
    };

    // 5. Tier A: protected processes — expected directory AND valid Microsoft signature.
    let is_tier_a_system32 = whitelist
        .protected_processes
        .system32
        .iter()
        .any(|n| n.eq_ignore_ascii_case(&base_name))
        && (norm_path.starts_with(&sys32_cmp) || norm_path.starts_with(&syswow64_cmp));
    let is_tier_a_windows_dir = whitelist
        .protected_processes
        .windows_dir
        .iter()
        .any(|n| n.eq_ignore_ascii_case(&base_name))
        && is_direct_child(&norm_path, &sysroot_cmp);
    let packaged_openconsole = normalize_cmp_path(
        &ctx.expand_env(r"%ProgramFiles%\WindowsApps\Microsoft.WindowsTerminal_*\OpenConsole.exe"),
    );
    let is_tier_a_packaged_console =
        base_name == "openconsole.exe" && wildcard_path_match(&packaged_openconsole, &norm_path);

    if is_tier_a_system32 || is_tier_a_windows_dir || is_tier_a_packaged_console {
        if has_matching_signer(signer, ms_signer_sub) {
            return SafetyDecision::Allow {
                reason: format!("Tier A protected process '{base_name}' (Microsoft-signed)"),
            };
        }
        // Only fail safe when verification *could not run* (error), NOT on a bad/missing signature.
        if let Some(err) = signature_error {
            tracing::warn!(
                pid,
                process = %base_name,
                path = %raw_path,
                error = %err,
                "Tier A signature verification error; refusing to suspend"
            );
            eprintln!(
                "[FYPOS WARN] Could not verify Tier A process '{base_name}' at '{raw_path}' (refusing to suspend): {err}"
            );
            return SafetyDecision::FailSafeSkip {
                reason: format!(
                    "Tier A signature verification error for '{base_name}' at '{raw_path}': {err}"
                ),
            };
        }
    }

    let defender_roots: Vec<String> = whitelist
        .protected_processes
        .defender_roots
        .iter()
        .map(|r| ensure_trailing_slash(&normalize_cmp_path(&ctx.expand_env(r))))
        .collect();

    if defender_roots
        .iter()
        .any(|root| norm_path.starts_with(root))
        && has_matching_signer(signer, ms_signer_sub)
    {
        return SafetyDecision::Allow {
            reason: format!(
                "Tier B Defender process inside protected root '{raw_path}' (Microsoft-signed)"
            ),
        };
    }

    // 6. Tier B (and packaged OpenConsole.exe): full-path wildcard AND valid Microsoft signature.
    for pattern in &whitelist.builtin_ignore.paths {
        let expanded = normalize_cmp_path(&ctx.expand_env(pattern));
        if wildcard_path_match(&expanded, &norm_path) && has_matching_signer(signer, ms_signer_sub)
        {
            return SafetyDecision::Allow {
                reason: format!("matched builtin_ignore pattern '{pattern}' (Microsoft-signed)"),
            };
        }
    }

    // 7. Verified backup / security vendor signer names.
    if let Some(s) = signer {
        if whitelist.is_trusted_vendor_signer(s) {
            return SafetyDecision::Allow {
                reason: format!("trusted security/backup vendor signer '{s}'"),
            };
        }
    }

    // 8. Known signed readers located under trusted install directories AND matching signer.
    let pf_cmp = ctx
        .get_var("ProgramFiles")
        .map(|p| ensure_trailing_slash(&normalize_cmp_path(p)));
    let pf86_cmp = ctx
        .get_var("ProgramFiles(x86)")
        .map(|p| ensure_trailing_slash(&normalize_cmp_path(p)));

    for reader in &whitelist.known_readers {
        if !reader
            .exes
            .iter()
            .any(|e| e.eq_ignore_ascii_case(&base_name))
        {
            continue;
        }
        let in_system = norm_path.starts_with(&sysroot_cmp);
        let in_pf = pf_cmp.as_deref().is_some_and(|p| norm_path.starts_with(p));
        let in_pf86 = pf86_cmp
            .as_deref()
            .is_some_and(|p| norm_path.starts_with(p));
        let in_user_dir = reader.user_dirs.iter().any(|d| {
            let needle = normalize_cmp_path(d);
            norm_path.contains(&needle)
        });
        let signer_ok = has_matching_signer(signer, &reader.signer);
        if (in_system || in_pf || in_pf86 || in_user_dir) && signer_ok {
            return SafetyDecision::Allow {
                reason: format!("known signed reader '{}' ({})", reader.name, reader.kind),
            };
        }
    }

    SafetyDecision::Actionable
}

fn normalize_cmp_path(path: &str) -> String {
    path.replace('/', "\\").to_ascii_lowercase()
}

fn ensure_trailing_slash(s: &str) -> String {
    if s.ends_with('\\') {
        s.to_string()
    } else {
        format!("{s}\\")
    }
}

fn is_direct_child(path: &str, dir_with_slash: &str) -> bool {
    path.strip_prefix(dir_with_slash)
        .is_some_and(|rest| !rest.is_empty() && !rest.contains('\\'))
}

fn wildcard_path_match(pattern: &str, text: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == text;
    }
    let mut pos = 0usize;
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if i == 0 {
            if !text.starts_with(part) {
                return false;
            }
            pos = part.len();
        } else if i == parts.len() - 1 {
            return text[pos..].ends_with(part);
        } else if let Some(found) = text[pos..].find(part) {
            pos += found + part.len();
        } else {
            return false;
        }
    }
    true
}

// ---------------------------------------------------------------------------
// Process control, firewall, and quarantine helpers
// ---------------------------------------------------------------------------

/// Suspend a process via `NtSuspendProcess`. Caller must enforce whitelist gating first.
#[cfg(windows)]
pub fn suspend_process(pid: u32) -> Result<()> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_SUSPEND_RESUME};

    if pid == 0 || pid == 4 || pid == std::process::id() {
        bail!("refusing to suspend protected PID {pid}");
    }

    let handle = unsafe { OpenProcess(PROCESS_SUSPEND_RESUME, false, pid) }
        .with_context(|| format!("OpenProcess(PROCESS_SUSPEND_RESUME) failed for PID {pid}"))?;
    let status = unsafe { NtSuspendProcess(handle.0) };
    unsafe {
        let _ = CloseHandle(handle);
    }

    if status < 0 {
        bail!("NtSuspendProcess failed for PID {pid} with NTSTATUS 0x{status:08X}");
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn suspend_process(pid: u32) -> Result<()> {
    bail!("NtSuspendProcess is only supported on Windows (pid={pid})")
}

/// Fully resume a previously suspended process and verify every thread is running.
///
/// Calls `NtResumeProcess`, then enumerates all threads of `pid` and calls `ResumeThread`
/// until each thread reports a previous suspend count of `0` or `1` (meaning now `0`).
#[cfg(windows)]
pub fn resume_process(pid: u32) -> Result<()> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, OpenThread, ResumeThread, PROCESS_SUSPEND_RESUME, THREAD_SUSPEND_RESUME,
    };

    if pid == 0 || pid == 4 {
        bail!("refusing to resume kernel PID {pid}");
    }

    let handle = unsafe { OpenProcess(PROCESS_SUSPEND_RESUME, false, pid) }
        .with_context(|| format!("OpenProcess(PROCESS_SUSPEND_RESUME) failed for PID {pid}"))?;
    let status = unsafe { NtResumeProcess(handle.0) };
    unsafe {
        let _ = CloseHandle(handle);
    }
    if status < 0 {
        bail!("NtResumeProcess failed for PID {pid} with NTSTATUS 0x{status:08X}");
    }

    // Drain any residual per-thread suspend counts left by earlier repeated suspends,
    // confirming every thread reaches suspend count 0 (running).
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) }.with_context(|| {
        format!("CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD) failed for PID {pid}")
    })?;
    let mut entry = THREADENTRY32 {
        dwSize: std::mem::size_of::<THREADENTRY32>() as u32,
        ..Default::default()
    };

    let mut verified_threads = 0usize;
    let mut failed_threads = 0usize;
    if unsafe { Thread32First(snap, &mut entry) }.is_ok() {
        loop {
            if entry.th32OwnerProcessID == pid {
                match unsafe { OpenThread(THREAD_SUSPEND_RESUME, false, entry.th32ThreadID) } {
                    Ok(th) => {
                        let mut cleared = false;
                        for _ in 0..64 {
                            let prev = unsafe { ResumeThread(th) };
                            if prev == u32::MAX {
                                break;
                            }
                            if prev <= 1 {
                                cleared = true;
                                break;
                            }
                        }
                        unsafe {
                            let _ = CloseHandle(th);
                        }
                        if cleared {
                            verified_threads += 1;
                        } else {
                            failed_threads += 1;
                        }
                    }
                    Err(_) => failed_threads += 1,
                }
            }
            if unsafe { Thread32Next(snap, &mut entry) }.is_err() {
                break;
            }
        }
    }
    unsafe {
        let _ = CloseHandle(snap);
    }

    if failed_threads > 0 {
        bail!(
            "PID {pid} resume incomplete: {failed_threads} thread(s) could not be verified running ({verified_threads} resumed)"
        );
    }
    Ok(())
}

#[cfg(not(windows))]
#[allow(dead_code)]
pub fn resume_process(pid: u32) -> Result<()> {
    bail!("NtResumeProcess is only supported on Windows (pid={pid})")
}

/// Check whether the currently resolved executable path matches the expected recorded path.
pub fn pid_matches_expected_path(actual_path: Option<&str>, expected_path: &str) -> bool {
    let Some(actual) = actual_path.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let expected = expected_path.trim();
    if expected.is_empty() {
        return false;
    }
    normalize_cmp_path(actual) == normalize_cmp_path(expected)
}

/// Delete all outbound Windows Firewall block rules created by FYPOS (`FYPOS Block ...`).
pub fn remove_all_fypos_firewall_rules() -> Result<usize> {
    let out = silent_command("netsh")
        .args(["advfirewall", "firewall", "show", "rule", "name=all"])
        .output()
        .context("failed to enumerate firewall rules via netsh")?;
    let text = String::from_utf8_lossy(&out.stdout);
    let mut names = extract_fypos_firewall_rule_names(&text);
    names.sort();
    names.dedup();
    let mut removed = 0usize;
    for rule_name in names {
        let status = silent_command("netsh")
            .args([
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                &format!("name={rule_name}"),
            ])
            .status()
            .with_context(|| format!("failed to delete firewall rule '{rule_name}'"))?;
        if status.success() {
            removed += 1;
        }
    }
    Ok(removed)
}

/// Extract unique rule names starting with `"FYPOS Block "` from `netsh ... show rule name=all`.
pub fn extract_fypos_firewall_rule_names(netsh_output: &str) -> Vec<String> {
    netsh_output
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            let (_, val) = trimmed.split_once(':')?;
            let name = val.trim();
            if name.starts_with("FYPOS Block ") {
                Some(name.to_string())
            } else {
                None
            }
        })
        .collect()
}

/// Remove any outbound Windows Firewall block rule previously added by FYPOS for `exe_path`.
pub fn unblock_executable_outbound(exe_path: &str) -> Result<()> {
    let exe_name = Path::new(exe_path)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "unknown.exe".to_string());
    let rule_name = format!("FYPOS Block {exe_name}");

    let status = silent_command("netsh")
        .args([
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            &format!("name={rule_name}"),
            &format!("program={exe_path}"),
        ])
        .status()
        .with_context(|| format!("failed to invoke netsh delete rule for {exe_path}"))?;

    if !status.success() {
        bail!("netsh delete rule exited with status {status} for {exe_path}");
    }
    Ok(())
}

/// Result of [`resume_process_verified`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResumeVerifiedOutcome {
    /// Process was verified alive/matching, resumed, and `Resumed` event logged.
    Resumed { firewall_removed: bool },
    /// Process had already exited; event was marked as ended without error.
    AlreadyExited,
}

/// Return `true` only when Windows confirms `pid` no longer exists or has already exited.
/// Fails safe (`false`) on access denied or unexpected query errors.
#[cfg(windows)]
pub fn is_pid_exited(pid: u32) -> bool {
    use windows::Win32::Foundation::{CloseHandle, ERROR_INVALID_PARAMETER, STILL_ACTIVE};
    use windows::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    if pid == 0 || pid == 4 {
        return false;
    }
    match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
        Ok(handle) => {
            let mut exit_code = 0u32;
            let exited = unsafe { GetExitCodeProcess(handle, &mut exit_code) }.is_ok()
                && exit_code != STILL_ACTIVE.0 as u32;
            unsafe {
                let _ = CloseHandle(handle);
            }
            exited
        }
        Err(err) => err.code() == ERROR_INVALID_PARAMETER.to_hresult(),
    }
}

#[cfg(not(windows))]
pub fn is_pid_exited(_pid: u32) -> bool {
    false
}

/// Verify that `pid` still belongs to `expected_path` (and `expected_start_time`),
/// fully resume it, verify threads are running, remove its firewall rule, and log `Resumed`.
/// If the process has already exited, marks the incident as ended and returns
/// [`ResumeVerifiedOutcome::AlreadyExited`].
pub fn resume_process_verified(
    pid: u32,
    expected_path: &str,
    expected_start_time: Option<u64>,
    decoy_touched: &str,
    log_store: &LogStore,
) -> Result<ResumeVerifiedOutcome> {
    let exe_name = Path::new(expected_path)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| expected_path.to_string());
    let mark_ended = |store: &LogStore| {
        let ended_record = EventRecord {
            timestamp: now_utc_iso8601(),
            file_path: expected_path.to_string(),
            sha256: None,
            parent_process: Some("Process already exited; marked as ended.".to_string()),
            command_line: None,
            decoy_touched: decoy_touched.to_string(),
            action: EventAction::Logged,
            pid,
            process_start_time: expected_start_time,
            process_name: exe_name.clone(),
        };
        let _ = store.append(&ended_record);
    };

    if is_pid_exited(pid) {
        mark_ended(log_store);
        return Ok(ResumeVerifiedOutcome::AlreadyExited);
    }

    let info = resolve_process_info(pid);
    if !pid_matches_expected_path(info.exe_path.as_deref(), expected_path) {
        if is_pid_exited(pid) {
            mark_ended(log_store);
            return Ok(ResumeVerifiedOutcome::AlreadyExited);
        }
        bail!(
            "PID {pid} no longer matches '{expected_path}' (resolved: {:?}); refusing to resume",
            info.exe_path
        );
    }
    if let Some(expected_start) = expected_start_time {
        if info.creation_time != Some(expected_start) {
            if is_pid_exited(pid) {
                mark_ended(log_store);
                return Ok(ResumeVerifiedOutcome::AlreadyExited);
            }
            bail!(
                "PID {pid} start time changed (expected {expected_start}, got {:?}); refusing to resume",
                info.creation_time
            );
        }
    }

    resume_process(pid)?;

    if !is_process_alive_matching(pid, expected_path, expected_start_time) {
        if is_pid_exited(pid) {
            mark_ended(log_store);
            return Ok(ResumeVerifiedOutcome::AlreadyExited);
        }
        bail!("PID {pid} is no longer running after resume attempt");
    }

    let firewall_removed = unblock_executable_outbound(expected_path).is_ok();
    let record = EventRecord {
        timestamp: now_utc_iso8601(),
        file_path: expected_path.to_string(),
        sha256: sha256_file(expected_path).ok(),
        parent_process: None,
        command_line: None,
        decoy_touched: decoy_touched.to_string(),
        action: EventAction::Resumed,
        pid,
        process_start_time: expected_start_time.or(info.creation_time),
        process_name: exe_name,
    };
    log_store.append(&record).with_context(|| {
        format!("resumed PID {pid}, but failed to append event to events.jsonl")
    })?;
    Ok(ResumeVerifiedOutcome::Resumed { firewall_removed })
}

/// Verify that `pid` still belongs to `expected_path` before terminating and quarantining.
pub fn terminate_and_quarantine_verified(
    pid: u32,
    expected_path: &Path,
    expected_start_time: Option<u64>,
    quarantine_dir: &Path,
    decoy_touched: &str,
    log_store: &LogStore,
) -> Result<PathBuf> {
    let info = resolve_process_info(pid);
    let expected_str = expected_path.to_string_lossy();
    if !pid_matches_expected_path(info.exe_path.as_deref(), &expected_str) {
        bail!(
            "PID {pid} no longer matches '{}' (resolved: {:?}); refusing to terminate",
            expected_path.display(),
            info.exe_path
        );
    }
    if let Some(expected_start) = expected_start_time {
        if info.creation_time != Some(expected_start) {
            bail!(
                "PID {pid} start time changed (expected {expected_start}, got {:?}); refusing to terminate",
                info.creation_time
            );
        }
    }
    let dest = terminate_and_quarantine(
        pid,
        expected_path,
        quarantine_dir,
        decoy_touched,
        expected_start_time.or(info.creation_time),
        log_store,
    )?;
    let _ = unblock_executable_outbound(&expected_str);
    Ok(dest)
}

/// Add an outbound Windows Firewall block rule for the given executable path via `netsh`.
pub fn block_executable_outbound(exe_path: &str) -> Result<()> {
    let exe_name = Path::new(exe_path)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "unknown.exe".to_string());
    let rule_name = format!("FYPOS Block {exe_name}");

    let status = silent_command("netsh")
        .args([
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={rule_name}"),
            "dir=out",
            "action=block",
            &format!("program={exe_path}"),
            "enable=yes",
        ])
        .status()
        .with_context(|| format!("failed to invoke netsh for {exe_path}"))?;

    if !status.success() {
        bail!("netsh exited with status {status} while blocking {exe_path}");
    }
    Ok(())
}

/// Terminate an offending process and move its executable to `quarantine_dir` with `.quarantined`.
#[allow(dead_code)]
pub fn terminate_and_quarantine(
    pid: u32,
    exe_path: &Path,
    quarantine_dir: &Path,
    decoy_touched: &str,
    process_start_time: Option<u64>,
    log_store: &LogStore,
) -> Result<PathBuf> {
    if pid == 0 || pid == 4 || pid == std::process::id() {
        bail!("refusing to terminate protected PID {pid}");
    }

    terminate_process_raw(pid)?;

    fs::create_dir_all(quarantine_dir).with_context(|| {
        format!(
            "failed to create quarantine dir {}",
            quarantine_dir.display()
        )
    })?;

    let hash = sha256_file(exe_path).ok();
    let prefix = hash
        .as_deref()
        .map(|h| &h[..12.min(h.len())])
        .unwrap_or("unknown");
    let file_name = exe_path
        .file_name()
        .ok_or_else(|| anyhow!("invalid executable path: {}", exe_path.display()))?
        .to_string_lossy();
    let dest = quarantine_dir.join(format!("{prefix}_{file_name}.quarantined"));

    // Try atomic rename first; fall back to copy + remove across volumes.
    if fs::rename(exe_path, &dest).is_err() {
        fs::copy(exe_path, &dest).with_context(|| {
            format!(
                "failed to copy {} to quarantine {}",
                exe_path.display(),
                dest.display()
            )
        })?;
        fs::remove_file(exe_path)
            .with_context(|| format!("failed to remove original {}", exe_path.display()))?;
    }

    let quarantined_at = now_utc_iso8601();
    let meta = QuarantineMetadata {
        original_path: exe_path.to_string_lossy().to_string(),
        sha256: hash.clone(),
        quarantined_at: quarantined_at.clone(),
        pid,
        decoy_touched: decoy_touched.to_string(),
    };
    meta.save(quarantine_meta_path(&dest))?;

    let record = EventRecord {
        timestamp: quarantined_at,
        file_path: exe_path.to_string_lossy().to_string(),
        sha256: hash,
        parent_process: None,
        command_line: None,
        decoy_touched: decoy_touched.to_string(),
        action: EventAction::Quarantined,
        pid,
        process_start_time,
        process_name: file_name.to_string(),
    };
    log_store.append(&record).with_context(|| {
        format!(
            "quarantined {} to {}, but failed to append event to events.jsonl",
            exe_path.display(),
            dest.display()
        )
    })?;

    Ok(dest)
}

#[cfg(windows)]
fn terminate_process_raw(pid: u32) -> Result<()> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};

    let handle = unsafe { OpenProcess(PROCESS_TERMINATE, false, pid) }
        .with_context(|| format!("OpenProcess(PROCESS_TERMINATE) failed for PID {pid}"))?;
    let res = unsafe { TerminateProcess(handle, 1) };
    unsafe {
        let _ = CloseHandle(handle);
    }
    res.with_context(|| format!("TerminateProcess failed for PID {pid}"))?;
    Ok(())
}

#[cfg(not(windows))]
fn terminate_process_raw(pid: u32) -> Result<()> {
    bail!("TerminateProcess is only supported on Windows (pid={pid})")
}

// ---------------------------------------------------------------------------
// Responder orchestrator
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HitOutcome {
    AllowedWhitelisted { reason: String },
    SkippedFailSafe { reason: String },
    AlreadyHandled,
    LoggedOnly,
    WouldFreeze { reason: String },
    Frozen { firewall_blocked: bool },
}

/// Shared hot-reloadable daemon policy state.
///
/// If `whitelist_error` is `Some(...)`, the responder MUST fail safe and NEVER
/// suspend or terminate any process.
#[derive(Debug, Clone)]
pub struct RuntimeState {
    pub monitoring_enabled: bool,
    pub freeze_on_hit: bool,
    pub notifications_enabled: bool,
    pub allowed_programs: Vec<AllowedProgram>,
    pub whitelist: Option<WhitelistSpec>,
    pub whitelist_error: Option<String>,
    pub whitelist_path: Option<PathBuf>,
}

impl RuntimeState {
    pub fn from_loaded(
        monitoring_enabled: bool,
        freeze_on_hit: bool,
        notifications_enabled: bool,
        whitelist_result: Result<(PathBuf, WhitelistSpec)>,
    ) -> Self {
        match whitelist_result {
            Ok((path, wl)) => Self {
                monitoring_enabled,
                freeze_on_hit,
                notifications_enabled,
                allowed_programs: Vec::new(),
                whitelist: Some(wl),
                whitelist_error: None,
                whitelist_path: Some(path),
            },
            Err(err) => Self {
                monitoring_enabled,
                freeze_on_hit,
                notifications_enabled,
                allowed_programs: Vec::new(),
                whitelist: None,
                whitelist_error: Some(err.to_string()),
                whitelist_path: None,
            },
        }
    }
}

/// File stamp (`exists`, `len`, `modified`) used to detect config/manifest/spec edits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileStamp {
    pub exists: bool,
    pub len: u64,
    pub modified: Option<SystemTime>,
}

impl FileStamp {
    pub fn of(path: &Path) -> Self {
        match fs::metadata(path) {
            Ok(meta) => Self {
                exists: true,
                len: meta.len(),
                modified: meta.modified().ok(),
            },
            Err(_) => Self {
                exists: false,
                len: 0,
                modified: None,
            },
        }
    }
}

/// Evaluates suspicious decoy hits and guards process freeze/firewall/quarantine actions.
pub struct Responder {
    state: Arc<RwLock<RuntimeState>>,
    path_ctx: PathContext,
    log_store: LogStore,
    apply_firewall: bool,
    dry_run: bool,
    /// Deduplicates repeated ETW hits (NameCreate/Create/Read) for the same `(pid, start_time)`.
    handled_processes: Mutex<HashSet<(u32, Option<u64>)>>,
    /// Deduplicates repeated fail-safe skip log lines for `(pid, start_time, decoy)`.
    handled_failsafe_logs: Mutex<HashSet<(u32, Option<u64>, String)>>,
    /// Short cooldown after "Allow once" so stale queued events from the first hit are ignored.
    allow_once_cooldown: Mutex<HashMap<(u32, Option<u64>), Instant>>,
}

impl Responder {
    pub fn new_shared(
        state: Arc<RwLock<RuntimeState>>,
        path_ctx: PathContext,
        log_store: LogStore,
    ) -> Self {
        Self {
            state,
            path_ctx,
            log_store,
            apply_firewall: true,
            dry_run: false,
            handled_processes: Mutex::new(HashSet::new()),
            handled_failsafe_logs: Mutex::new(HashSet::new()),
            allow_once_cooldown: Mutex::new(HashMap::new()),
        }
    }

    /// Enable or disable `--dry-run` mode (log `"would freeze"`, never suspend or block).
    pub fn with_dry_run(mut self, enabled: bool) -> Self {
        self.dry_run = enabled;
        self
    }

    /// Clear `handled_processes` for an "Allow once" release and start a brief cooldown
    /// so stale queued ETW events from the first hit are ignored while future hits freeze again.
    pub fn record_allow_once(&self, pid: u32, start_time: Option<u64>, now: Instant) {
        let key = (pid, start_time);
        if let Ok(mut seen) = self.handled_processes.lock() {
            seen.remove(&key);
        }
        if let Ok(mut cd) = self.allow_once_cooldown.lock() {
            cd.insert(key, now + ALLOW_ONCE_COOLDOWN);
        }
    }

    #[allow(dead_code)]
    pub fn new(
        whitelist: WhitelistSpec,
        path_ctx: PathContext,
        log_store: LogStore,
        freeze_on_hit: bool,
    ) -> Self {
        let state = Arc::new(RwLock::new(RuntimeState {
            monitoring_enabled: true,
            freeze_on_hit,
            notifications_enabled: false,
            allowed_programs: Vec::new(),
            whitelist: Some(whitelist),
            whitelist_error: None,
            whitelist_path: None,
        }));
        Self::new_shared(state, path_ctx, log_store)
    }

    /// Control whether `netsh advfirewall` rules are added (disabled during `--test-fire`).
    pub fn with_firewall_rules(mut self, enabled: bool) -> Self {
        self.apply_firewall = enabled;
        self
    }

    /// Evaluate safety rules for a resolved process without executing any side effects.
    #[allow(dead_code)]
    pub fn evaluate(&self, info: &ProcessInfo) -> SafetyDecision {
        let sha_opt = info.exe_path.as_deref().and_then(|p| sha256_file(p).ok());
        self.evaluate_with_hash(info, sha_opt.as_deref()).0
    }

    /// Evaluate safety rules using an explicit SHA-256 hash (also returns true if a previously
    /// allowed program's file hash changed and must be allowed again).
    pub fn evaluate_with_hash(
        &self,
        info: &ProcessInfo,
        actual_sha256: Option<&str>,
    ) -> (SafetyDecision, bool) {
        let guard = match self.state.read() {
            Ok(g) => g,
            Err(_) => {
                return (
                    SafetyDecision::FailSafeSkip {
                        reason: "runtime state lock poisoned".to_string(),
                    },
                    false,
                );
            }
        };

        if let Some(err) = &guard.whitelist_error {
            return (
                SafetyDecision::FailSafeSkip {
                    reason: format!("whitelist unavailable (never freezing): {err}"),
                },
                false,
            );
        }
        let Some(whitelist) = &guard.whitelist else {
            return (
                SafetyDecision::FailSafeSkip {
                    reason: "whitelist not loaded (never freezing)".to_string(),
                },
                false,
            );
        };

        let mut hash_changed = false;
        if let Some(exe) = info.exe_path.as_deref() {
            match check_allowed_program(exe, actual_sha256, &guard.allowed_programs) {
                AllowCheck::Allowed => {
                    return (
                        SafetyDecision::Allow {
                            reason: "always allowed by user (path + SHA-256 matched)".to_string(),
                        },
                        false,
                    );
                }
                AllowCheck::HashChanged { expected, actual } => {
                    tracing::warn!(
                        exe,
                        %expected,
                        %actual,
                        "allowed program changed since it was trusted; must be allowed again"
                    );
                    hash_changed = true;
                }
                AllowCheck::NotListed => {}
            }
        }

        let decision = evaluate_process_safety_ext(
            info.pid,
            std::process::id(),
            &info.process_name,
            info.exe_path.as_deref(),
            info.signer.as_deref(),
            info.signature_error.as_deref(),
            whitelist,
            &self.path_ctx,
        );
        (decision, hash_changed)
    }

    /// Handle a decoy file-access event end-to-end: whitelist gate -> freeze -> firewall -> log.
    pub fn handle_decoy_hit(&self, info: &ProcessInfo, decoy_touched: &str) -> Result<HitOutcome> {
        self.handle_decoy_hit_at(info, decoy_touched, Instant::now(), None)
    }

    /// Clock-injectable hit handler supporting deterministic tests for allow-once & hash changes.
    pub fn handle_decoy_hit_at(
        &self,
        info: &ProcessInfo,
        decoy_touched: &str,
        now: Instant,
        override_sha256: Option<&str>,
    ) -> Result<HitOutcome> {
        let (monitoring_enabled, freeze_on_hit, notifications_enabled) = {
            let guard = self
                .state
                .read()
                .map_err(|_| anyhow!("runtime state lock poisoned"))?;
            (
                guard.monitoring_enabled,
                guard.freeze_on_hit,
                guard.notifications_enabled,
            )
        };

        if !monitoring_enabled {
            return Ok(HitOutcome::SkippedFailSafe {
                reason: "monitoring disabled in config.toml".to_string(),
            });
        }

        let proc_key = (info.pid, info.creation_time);
        {
            if let Ok(mut cd) = self.allow_once_cooldown.lock() {
                if let Some(&until) = cd.get(&proc_key) {
                    if now < until {
                        tracing::debug!(
                            pid = info.pid,
                            "ignoring queued ETW event during allow-once cooldown"
                        );
                        return Ok(HitOutcome::AlreadyHandled);
                    }
                    cd.remove(&proc_key);
                }
            }
        }

        let computed_sha = override_sha256
            .map(str::to_string)
            .or_else(|| info.exe_path.as_deref().and_then(|p| sha256_file(p).ok()));
        let (decision, hash_changed) = self.evaluate_with_hash(info, computed_sha.as_deref());
        let file_path = info
            .exe_path
            .clone()
            .unwrap_or_else(|| info.process_name.clone());
        let parent_process = match (&info.parent_name, info.parent_pid) {
            (Some(name), Some(ppid)) => Some(format!("{name} (pid={ppid})")),
            (Some(name), None) => Some(name.clone()),
            (None, Some(ppid)) => Some(format!("pid={ppid}")),
            (None, None) => None,
        };
        let parent_with_note = if hash_changed {
            let note = "file changed since it was allowed (e.g. updated) - allow it again";
            Some(match parent_process {
                Some(p) => format!("{p} | {note}"),
                None => note.to_string(),
            })
        } else {
            parent_process
        };

        match decision {
            SafetyDecision::Allow { reason } => {
                tracing::debug!(pid = info.pid, proc = %info.process_name, %reason, "allowed whitelisted process");
                Ok(HitOutcome::AllowedWhitelisted { reason })
            }
            SafetyDecision::FailSafeSkip { reason } => {
                let skip_key = (
                    info.pid,
                    info.creation_time,
                    decoy_touched.to_ascii_lowercase(),
                );
                let should_log = self
                    .handled_failsafe_logs
                    .lock()
                    .map(|mut set| set.insert(skip_key))
                    .unwrap_or(true);
                if should_log {
                    tracing::warn!(pid = info.pid, proc = %info.process_name, %reason, "fail-safe skip");
                    let record = EventRecord {
                        timestamp: now_utc_iso8601(),
                        file_path,
                        sha256: None,
                        parent_process: parent_with_note,
                        command_line: info.command_line.clone(),
                        decoy_touched: decoy_touched.to_string(),
                        action: EventAction::Logged,
                        pid: info.pid,
                        process_start_time: info.creation_time,
                        process_name: info.process_name.clone(),
                    };
                    if let Err(err) = self.log_store.append(&record) {
                        tracing::error!(pid = info.pid, %err, "failed to append fail-safe skip event");
                    }
                }
                Ok(HitOutcome::SkippedFailSafe { reason })
            }
            SafetyDecision::Actionable => {
                {
                    let mut seen = self
                        .handled_processes
                        .lock()
                        .map_err(|_| anyhow!("handled_processes lock poisoned"))?;
                    if !seen.insert(proc_key) {
                        tracing::debug!(
                            pid = info.pid,
                            start = ?info.creation_time,
                            "ignoring duplicate ETW hit for already-handled process"
                        );
                        return Ok(HitOutcome::AlreadyHandled);
                    }
                }

                let exe_path = info
                    .exe_path
                    .as_deref()
                    .ok_or_else(|| anyhow!("missing exe_path for actionable PID {}", info.pid))?;

                if self.dry_run {
                    let note = "DRY RUN: would freeze (nothing suspended or firewall-blocked)";
                    let dry_parent = Some(match parent_with_note {
                        Some(p) => format!("{p} | {note}"),
                        None => note.to_string(),
                    });
                    tracing::warn!(
                        pid = info.pid,
                        exe = exe_path,
                        decoy = decoy_touched,
                        "DRY RUN: would freeze"
                    );
                    eprintln!(
                        "[DRY RUN] would freeze PID {} ({}) for touching '{}'",
                        info.pid, exe_path, decoy_touched
                    );
                    let record = EventRecord {
                        timestamp: now_utc_iso8601(),
                        file_path,
                        sha256: computed_sha,
                        parent_process: dry_parent,
                        command_line: info.command_line.clone(),
                        decoy_touched: decoy_touched.to_string(),
                        action: EventAction::Logged,
                        pid: info.pid,
                        process_start_time: info.creation_time,
                        process_name: info.process_name.clone(),
                    };
                    self.log_store.append(&record)?;
                    return Ok(HitOutcome::WouldFreeze {
                        reason: format!("would freeze PID {} ({})", info.pid, exe_path),
                    });
                }

                if !freeze_on_hit {
                    let record = EventRecord {
                        timestamp: now_utc_iso8601(),
                        file_path,
                        sha256: computed_sha,
                        parent_process: parent_with_note,
                        command_line: info.command_line.clone(),
                        decoy_touched: decoy_touched.to_string(),
                        action: EventAction::Logged,
                        pid: info.pid,
                        process_start_time: info.creation_time,
                        process_name: info.process_name.clone(),
                    };
                    self.log_store.append(&record)?;
                    return Ok(HitOutcome::LoggedOnly);
                }

                // 1. Freeze ONCE via NtSuspendProcess.
                if let Err(err) = suspend_process(info.pid) {
                    if let Ok(mut seen) = self.handled_processes.lock() {
                        seen.remove(&proc_key);
                    }
                    return Err(err);
                }

                // 2. Add ONE outbound Windows Firewall block rule.
                let firewall_blocked = if self.apply_firewall {
                    match block_executable_outbound(exe_path) {
                        Ok(()) => true,
                        Err(err) => {
                            tracing::warn!(%err, exe = exe_path, "failed to add firewall block rule");
                            false
                        }
                    }
                } else {
                    false
                };

                // 3. Log ONE incident to C:\ProgramData\FYPOS\events.jsonl.
                let record = EventRecord {
                    timestamp: now_utc_iso8601(),
                    file_path,
                    sha256: computed_sha,
                    parent_process: parent_with_note,
                    command_line: info.command_line.clone(),
                    decoy_touched: decoy_touched.to_string(),
                    action: EventAction::Frozen,
                    pid: info.pid,
                    process_start_time: info.creation_time,
                    process_name: info.process_name.clone(),
                };
                self.log_store.append(&record)?;

                // 4. Fire ONE native Windows Toast notification (best-effort).
                Notifier::new(notifications_enabled)
                    .notify_process_frozen(&info.process_name, decoy_touched);

                Ok(HitOutcome::Frozen { firewall_blocked })
            }
        }
    }

    /// Convenience wrapper around [`terminate_and_quarantine`] using the default quarantine dir.
    #[allow(dead_code)]
    pub fn quarantine(&self, pid: u32, exe_path: &Path, decoy_touched: &str) -> Result<PathBuf> {
        terminate_and_quarantine(
            pid,
            exe_path,
            Path::new(QUARANTINE_DIR),
            decoy_touched,
            None,
            &self.log_store,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load_real_whitelist() -> WhitelistSpec {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("specs")
            .join("whitelist.toml");
        WhitelistSpec::load(path).expect("load specs/whitelist.toml")
    }

    fn windows_ctx() -> PathContext {
        PathContext::with_env([
            ("SystemRoot", r"C:\Windows"),
            ("ProgramFiles", r"C:\Program Files"),
            ("ProgramFiles(x86)", r"C:\Program Files (x86)"),
            ("ProgramData", r"C:\ProgramData"),
            ("USERPROFILE", r"C:\Users\Alice"),
            ("LOCALAPPDATA", r"C:\Users\Alice\AppData\Local"),
        ])
    }

    #[test]
    fn never_suspends_self_or_kernel_pids() {
        let wl = load_real_whitelist();
        let ctx = windows_ctx();
        let me = std::process::id();

        assert!(matches!(
            evaluate_process_safety(0, me, "[System Process]", None, None, &wl, &ctx),
            SafetyDecision::Allow { .. }
        ));
        assert!(matches!(
            evaluate_process_safety(4, me, "System", None, None, &wl, &ctx),
            SafetyDecision::Allow { .. }
        ));
        assert!(matches!(
            evaluate_process_safety(
                me,
                me,
                "fypos-daemon.exe",
                Some(r"C:\Temp\fypos-daemon.exe"),
                None,
                &wl,
                &ctx
            ),
            SafetyDecision::Allow { .. }
        ));
    }

    #[test]
    fn allows_protected_system_defender_and_builtin_ignore() {
        let wl = load_real_whitelist();
        let ctx = windows_ctx();
        let me = 99999;

        let allowed_cases = [
            // Tier A (expected protected path AND valid Microsoft signature)
            (
                "lsass.exe",
                r"C:\Windows\System32\lsass.exe",
                "Microsoft Windows",
            ),
            (
                "svchost.exe",
                r"C:\Windows\System32\svchost.exe",
                "Microsoft Windows",
            ),
            (
                "conhost.exe",
                r"C:\Windows\System32\conhost.exe",
                "Microsoft Windows",
            ),
            (
                "OpenConsole.exe",
                r"C:\Windows\System32\OpenConsole.exe",
                "Microsoft Corporation",
            ),
            (
                "OpenConsole.exe",
                r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.20.0\OpenConsole.exe",
                "Microsoft Corporation",
            ),
            (
                "explorer.exe",
                r"C:\Windows\explorer.exe",
                "Microsoft Windows",
            ),
            // Tier B Defender / Search / Security / Servicing / Backup / Cloud Sync
            (
                "MsMpEng.exe",
                r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090\MsMpEng.exe",
                "Microsoft Corporation",
            ),
            (
                "MpCmdRun.exe",
                r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090\MpCmdRun.exe",
                "Microsoft Corporation",
            ),
            (
                "MsSense.exe",
                r"C:\Program Files\Windows Defender Advanced Threat Protection\MsSense.exe",
                "Microsoft Corporation",
            ),
            (
                "SearchProtocolHost.exe",
                r"C:\Windows\System32\SearchProtocolHost.exe",
                "Microsoft Windows",
            ),
            (
                "SecurityHealthService.exe",
                r"C:\Windows\System32\SecurityHealthService.exe",
                "Microsoft Windows",
            ),
            (
                "smartscreen.exe",
                r"C:\Windows\System32\smartscreen.exe",
                "Microsoft Windows",
            ),
            (
                "TiWorker.exe",
                r"C:\Windows\WinSxS\amd64_foo\TiWorker.exe",
                "Microsoft Windows",
            ),
            (
                "TrustedInstaller.exe",
                r"C:\Windows\servicing\TrustedInstaller.exe",
                "Microsoft Windows",
            ),
            (
                "CompatTelRunner.exe",
                r"C:\Windows\System32\CompatTelRunner.exe",
                "Microsoft Windows",
            ),
            (
                "VSSVC.exe",
                r"C:\Windows\System32\VSSVC.exe",
                "Microsoft Windows",
            ),
            (
                "wbengine.exe",
                r"C:\Windows\System32\wbengine.exe",
                "Microsoft Windows",
            ),
            (
                "fhmanagew.exe",
                r"C:\Windows\System32\fhmanagew.exe",
                "Microsoft Windows",
            ),
            (
                "sdclt.exe",
                r"C:\Windows\System32\sdclt.exe",
                "Microsoft Windows",
            ),
            (
                "OneDrive.exe",
                r"C:\Users\Alice\AppData\Local\Microsoft\OneDrive\OneDrive.exe",
                "Microsoft Corporation",
            ),
            (
                "Dropbox.exe",
                r"C:\Program Files (x86)\Dropbox\Client\Dropbox.exe",
                "Dropbox, Inc.",
            ),
            (
                "GoogleDriveFS.exe",
                r"C:\Program Files\Google\Drive File Stream\99.0\GoogleDriveFS.exe",
                "Google LLC",
            ),
            (
                "chrome.exe",
                r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                "Google LLC",
            ),
        ];

        for (name, path, signer) in allowed_cases {
            let decision =
                evaluate_process_safety(1234, me, name, Some(path), Some(signer), &wl, &ctx);
            assert!(
                matches!(decision, SafetyDecision::Allow { .. }),
                "expected Allow for {name} at {path} signed by {signer}, got {decision:?}"
            );
        }

        // Fake conhost.exe / MsMpEng.exe outside real path MUST still be frozen (even if signed or unsigned)!
        for (name, path, signer) in [
            (
                "conhost.exe",
                r"C:\Users\Alice\AppData\Local\Temp\conhost.exe",
                None,
            ),
            (
                "conhost.exe",
                r"C:\Users\Alice\AppData\Local\Temp\conhost.exe",
                Some("Microsoft Windows"),
            ),
            (
                "MsMpEng.exe",
                r"C:\Users\Alice\AppData\Local\Temp\MsMpEng.exe",
                None,
            ),
            (
                "MsMpEng.exe",
                r"C:\Users\Alice\AppData\Local\Temp\MsMpEng.exe",
                Some("Microsoft Corporation"),
            ),
            // Expected path WITHOUT valid signature MUST still be frozen!
            ("conhost.exe", r"C:\Windows\System32\conhost.exe", None),
            (
                "MsMpEng.exe",
                r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090\MsMpEng.exe",
                None,
            ),
            (
                "chrome.exe",
                r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                None,
            ),
            // Tier D shell helpers are NOT blanket-allowed.
            (
                "dllhost.exe",
                r"C:\Windows\System32\dllhost.exe",
                Some("Microsoft Windows"),
            ),
            (
                "prevhost.exe",
                r"C:\Windows\System32\prevhost.exe",
                Some("Microsoft Windows"),
            ),
            (
                "RuntimeBroker.exe",
                r"C:\Windows\System32\RuntimeBroker.exe",
                Some("Microsoft Windows"),
            ),
            (
                "taskhostw.exe",
                r"C:\Windows\System32\taskhostw.exe",
                Some("Microsoft Windows"),
            ),
        ] {
            let decision = evaluate_process_safety(1234, me, name, Some(path), signer, &wl, &ctx);
            assert_eq!(
                decision,
                SafetyDecision::Actionable,
                "expected Actionable for {name} at {path} signer={signer:?}, got {decision:?}"
            );
        }

        // Tier C abused interpreters/tools MUST stay frozen even when Microsoft-signed in System32!
        for exe in TIER_C_ABUSED_EXES {
            let path = format!(r"C:\Windows\System32\{exe}");
            let decision = evaluate_process_safety(
                1234,
                me,
                exe,
                Some(&path),
                Some("Microsoft Windows"),
                &wl,
                &ctx,
            );
            assert_eq!(
                decision,
                SafetyDecision::Actionable,
                "Tier C binary {exe} MUST remain Actionable"
            );
        }

        // Emergency firewall rule parser extracts only FYPOS Block rules.
        let sample = "Rule Name:                            Other Rule\nRule Name:                            FYPOS Block reader.exe\nRule Name:                            FYPOS Block stealer.exe\n";
        assert_eq!(
            extract_fypos_firewall_rule_names(sample),
            vec!["FYPOS Block reader.exe", "FYPOS Block stealer.exe"]
        );
    }

    #[test]
    fn allows_trusted_security_vendor_signer() {
        let wl = load_real_whitelist();
        let ctx = windows_ctx();
        let decision = evaluate_process_safety(
            2345,
            99999,
            "ekrn.exe",
            Some(r"C:\Custom\ESET\ekrn.exe"),
            Some("ESET, spol. s r.o."),
            &wl,
            &ctx,
        );
        assert!(matches!(decision, SafetyDecision::Allow { .. }));
    }

    #[test]
    fn allows_signed_discord_and_updater_but_not_spoofed_temp() {
        let wl = load_real_whitelist();
        let ctx = windows_ctx();

        for (exe, path) in [
            (
                "Discord.exe",
                r"C:\Users\Alice\AppData\Local\Discord\app-1.0.9165\Discord.exe",
            ),
            (
                "Update.exe",
                r"C:\Users\Alice\AppData\Local\Discord\Update.exe",
            ),
            (
                "DiscordPTB.exe",
                r"C:\Users\Alice\AppData\Local\DiscordPTB\app-1.0.1090\DiscordPTB.exe",
            ),
            (
                "DiscordCanary.exe",
                r"C:\Users\Alice\AppData\Local\DiscordCanary\app-1.0.300\DiscordCanary.exe",
            ),
        ] {
            let decision = evaluate_process_safety(
                3456,
                99999,
                exe,
                Some(path),
                Some("Discord Inc."),
                &wl,
                &ctx,
            );
            assert!(
                matches!(decision, SafetyDecision::Allow { .. }),
                "expected Allow for signed {exe} at {path}, got {decision:?}"
            );
        }

        // Unsigned or spoofed Discord / Update.exe in %TEMP% must stay Actionable (frozen).
        for (exe, path, signer) in [
            (
                "Discord.exe",
                r"C:\Users\Alice\AppData\Local\Temp\Discord.exe",
                None,
            ),
            (
                "Update.exe",
                r"C:\Users\Alice\AppData\Local\Temp\Update.exe",
                None,
            ),
            (
                "Discord.exe",
                r"C:\Users\Alice\AppData\Local\Discord\app-1.0.9165\Discord.exe",
                None,
            ),
        ] {
            let decision = evaluate_process_safety(3456, 99999, exe, Some(path), signer, &wl, &ctx);
            assert_eq!(
                decision,
                SafetyDecision::Actionable,
                "expected Actionable for {exe} at {path} signer={signer:?}, got {decision:?}"
            );
        }
    }

    #[test]
    fn fails_safe_when_exe_path_missing() {
        let wl = load_real_whitelist();
        let ctx = windows_ctx();
        let decision = evaluate_process_safety(3456, 99999, "unknown.exe", None, None, &wl, &ctx);
        assert!(matches!(decision, SafetyDecision::FailSafeSkip { .. }));
    }

    #[test]
    fn marks_unknown_temp_executable_as_actionable() {
        let wl = load_real_whitelist();
        let ctx = windows_ctx();
        let decision = evaluate_process_safety(
            4567,
            99999,
            "stealer.exe",
            Some(r"C:\Users\Alice\AppData\Local\Temp\stealer.exe"),
            None,
            &wl,
            &ctx,
        );
        assert_eq!(decision, SafetyDecision::Actionable);
    }

    #[test]
    fn impersonated_system_name_in_temp_is_not_whitelisted() {
        let wl = load_real_whitelist();
        let ctx = windows_ctx();
        let decision = evaluate_process_safety(
            5678,
            99999,
            "svchost.exe",
            Some(r"C:\Users\Alice\AppData\Local\Temp\svchost.exe"),
            None,
            &wl,
            &ctx,
        );
        assert_eq!(decision, SafetyDecision::Actionable);
    }

    #[test]
    fn never_freezes_when_whitelist_failed_to_load() {
        let state = Arc::new(RwLock::new(RuntimeState::from_loaded(
            true,
            true,
            false,
            Err(anyhow!("whitelist.toml missing")),
        )));
        let log_path =
            std::env::temp_dir().join(format!("fypos-wl-failsafe-{}.jsonl", std::process::id()));
        let responder = Responder::new_shared(state, windows_ctx(), LogStore::new(&log_path))
            .with_firewall_rules(false);

        let info = ProcessInfo {
            pid: 4567,
            process_name: "stealer.exe".to_string(),
            exe_path: Some(r"C:\Users\Alice\AppData\Local\Temp\stealer.exe".to_string()),
            ..Default::default()
        };

        assert!(matches!(
            responder.evaluate(&info),
            SafetyDecision::FailSafeSkip { .. }
        ));
        let outcome = responder.handle_decoy_hit(&info, "brave").unwrap();
        assert!(matches!(outcome, HitOutcome::SkippedFailSafe { .. }));
        let _ = fs::remove_file(&log_path);
    }

    #[test]
    fn pid_identity_check_is_case_insensitive_and_strict() {
        assert!(pid_matches_expected_path(
            Some(r"C:/Users/Alice/Temp/Stealer.EXE"),
            r"c:\users\alice\temp\stealer.exe"
        ));
        assert!(!pid_matches_expected_path(
            Some(r"C:\Windows\System32\notepad.exe"),
            r"C:\Users\Alice\Temp\stealer.exe"
        ));
        assert!(!pid_matches_expected_path(
            None,
            r"C:\Users\Alice\Temp\stealer.exe"
        ));
    }

    #[test]
    fn allow_once_always_allow_changed_file_and_removal() {
        let wl = load_real_whitelist();
        let hash_v1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let hash_v2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let exe_path = r"C:\Users\Alice\Tools\backup.exe";

        let mut cfg = Config::default();
        cfg.allow_program(exe_path, hash_v1);
        assert_eq!(cfg.allowed_programs.len(), 1);

        let state = Arc::new(RwLock::new(RuntimeState {
            monitoring_enabled: true,
            freeze_on_hit: false,
            notifications_enabled: false,
            allowed_programs: cfg.allowed_programs.clone(),
            whitelist: Some(wl),
            whitelist_error: None,
            whitelist_path: None,
        }));
        let log_path =
            std::env::temp_dir().join(format!("fypos-allow-modes-{}.jsonl", std::process::id()));
        let _ = fs::remove_file(&log_path);
        let store = LogStore::new(&log_path);
        let responder = Responder::new_shared(Arc::clone(&state), windows_ctx(), store.clone())
            .with_firewall_rules(false);

        let info = ProcessInfo {
            pid: 7777,
            creation_time: Some(500),
            process_name: "backup.exe".to_string(),
            exe_path: Some(exe_path.to_string()),
            ..Default::default()
        };

        // 1. Always allow: matching path + SHA-256 is allowed.
        let t0 = Instant::now();
        assert!(matches!(
            responder
                .handle_decoy_hit_at(&info, "home-passwords", t0, Some(hash_v1))
                .unwrap(),
            HitOutcome::AllowedWhitelisted { .. }
        ));

        // 2. Changed file (same path, different SHA-256): NOT trusted, flagged with update note.
        let changed = responder
            .handle_decoy_hit_at(&info, "home-passwords", t0, Some(hash_v2))
            .unwrap();
        assert_eq!(changed, HitOutcome::LoggedOnly);
        let events = store.read_all().unwrap();
        assert!(events
            .last()
            .unwrap()
            .parent_process
            .as_deref()
            .unwrap_or("")
            .contains("changed since it was allowed"));

        // 3. Allow once: ignore stale queued events during cooldown, then catch again after!
        responder.record_allow_once(info.pid, info.creation_time, t0);
        assert_eq!(
            responder
                .handle_decoy_hit_at(
                    &info,
                    "home-passwords",
                    t0 + Duration::from_secs(1),
                    Some(hash_v2)
                )
                .unwrap(),
            HitOutcome::AlreadyHandled
        );
        assert_eq!(
            responder
                .handle_decoy_hit_at(
                    &info,
                    "home-passwords",
                    t0 + ALLOW_ONCE_COOLDOWN + Duration::from_secs(1),
                    Some(hash_v2)
                )
                .unwrap(),
            HitOutcome::LoggedOnly
        );

        // 4. Removal: removing from allowed_programs stops trusting even hash_v1.
        assert!(cfg.remove_allowed_program(exe_path));
        state.write().unwrap().allowed_programs = cfg.allowed_programs.clone();
        assert_eq!(
            responder.evaluate_with_hash(&info, Some(hash_v1)).0,
            SafetyDecision::Actionable
        );

        let _ = fs::remove_file(&log_path);
    }

    use fypos_core::Config;

    #[test]
    fn repeated_hits_from_same_process_handled_once() {
        let wl = load_real_whitelist();
        let state = Arc::new(RwLock::new(RuntimeState {
            monitoring_enabled: true,
            freeze_on_hit: false, // Log-only mode exercises the full dedup path without Win32 suspend.
            notifications_enabled: false,
            allowed_programs: Vec::new(),
            whitelist: Some(wl),
            whitelist_error: None,
            whitelist_path: None,
        }));
        let log_path =
            std::env::temp_dir().join(format!("fypos-dedup-test-{}.jsonl", std::process::id()));
        let _ = fs::remove_file(&log_path);
        let store = LogStore::new(&log_path);
        let responder =
            Responder::new_shared(state, windows_ctx(), store.clone()).with_firewall_rules(false);

        let hit1 = ProcessInfo {
            pid: 9001,
            creation_time: Some(133_800_000_000_000_001),
            process_name: "reader.exe".to_string(),
            exe_path: Some(r"C:\Users\Alice\AppData\Local\Temp\reader.exe".to_string()),
            ..Default::default()
        };

        // Simulating NameCreate + Create + Read for the same process instance.
        assert_eq!(
            responder.handle_decoy_hit(&hit1, "home-passwords").unwrap(),
            HitOutcome::LoggedOnly
        );
        assert_eq!(
            responder.handle_decoy_hit(&hit1, "home-passwords").unwrap(),
            HitOutcome::AlreadyHandled
        );
        assert_eq!(
            responder.handle_decoy_hit(&hit1, "home-passwords").unwrap(),
            HitOutcome::AlreadyHandled
        );
        assert_eq!(store.read_all().unwrap().len(), 1);

        // A reused PID with a different creation_time MUST be handled as a new process.
        let hit_reused = ProcessInfo {
            creation_time: Some(133_800_000_000_000_999),
            ..hit1
        };
        assert_eq!(
            responder
                .handle_decoy_hit(&hit_reused, "home-passwords")
                .unwrap(),
            HitOutcome::LoggedOnly
        );
        assert_eq!(store.read_all().unwrap().len(), 2);

        let _ = fs::remove_file(&log_path);
    }

    #[test]
    fn repeated_unidentified_failsafe_skips_logged_once() {
        let wl = load_real_whitelist();
        let state = Arc::new(RwLock::new(RuntimeState {
            monitoring_enabled: true,
            freeze_on_hit: true,
            notifications_enabled: false,
            allowed_programs: Vec::new(),
            whitelist: Some(wl),
            whitelist_error: None,
            whitelist_path: None,
        }));
        let log_path =
            std::env::temp_dir().join(format!("fypos-unknown-dedup-{}.jsonl", std::process::id()));
        let _ = fs::remove_file(&log_path);
        let store = LogStore::new(&log_path);
        let responder =
            Responder::new_shared(state, windows_ctx(), store.clone()).with_firewall_rules(false);

        let unknown = ProcessInfo {
            pid: 5555,
            creation_time: Some(777),
            process_name: String::new(),
            exe_path: None,
            ..Default::default()
        };

        assert!(matches!(
            responder
                .handle_decoy_hit(&unknown, "home-passwords")
                .unwrap(),
            HitOutcome::SkippedFailSafe { .. }
        ));
        assert!(matches!(
            responder
                .handle_decoy_hit(&unknown, "home-passwords")
                .unwrap(),
            HitOutcome::SkippedFailSafe { .. }
        ));
        assert_eq!(store.read_all().unwrap().len(), 1);

        // Distinct decoy touched still logs once.
        assert!(matches!(
            responder.handle_decoy_hit(&unknown, "brave").unwrap(),
            HitOutcome::SkippedFailSafe { .. }
        ));
        assert_eq!(store.read_all().unwrap().len(), 2);

        let _ = fs::remove_file(&log_path);
    }

    #[test]
    fn spoofed_fypos_ui_exe_is_never_whitelisted_by_filename() {
        let wl = load_real_whitelist();
        let state = Arc::new(RwLock::new(RuntimeState {
            monitoring_enabled: true,
            freeze_on_hit: true,
            notifications_enabled: false,
            allowed_programs: Vec::new(),
            whitelist: Some(wl),
            whitelist_error: None,
            whitelist_path: None,
        }));
        let log_path =
            std::env::temp_dir().join(format!("fypos-ui-spoof-{}.jsonl", std::process::id()));
        let store = LogStore::new(&log_path);
        let responder = Responder::new_shared(state, windows_ctx(), store);

        // Regression test: nothing is exempted by filename (even "fypos-ui.exe").
        let spoofed_ui = ProcessInfo {
            pid: std::process::id().wrapping_add(12345),
            creation_time: Some(999),
            process_name: "fypos-ui.exe".to_string(),
            exe_path: Some(r"C:\Users\Alice\AppData\Local\Temp\fypos-ui.exe".to_string()),
            ..Default::default()
        };
        assert_eq!(responder.evaluate(&spoofed_ui), SafetyDecision::Actionable);
    }

    #[test]
    fn tier_a_verification_error_fails_safe_while_bad_sig_freezes() {
        let wl = load_real_whitelist();
        let ctx = windows_ctx();
        let me = 99999;

        // Tier A in exact protected path with operational verification error -> FailSafeSkip!
        let err_decision = evaluate_process_safety_ext(
            1234,
            me,
            "conhost.exe",
            Some(r"C:\Windows\System32\conhost.exe"),
            None,
            Some("sharing violation"),
            &wl,
            &ctx,
        );
        assert!(matches!(err_decision, SafetyDecision::FailSafeSkip { .. }));

        // Same binary with NO error (unsigned / bad signature) -> Actionable!
        let bad_sig_decision = evaluate_process_safety_ext(
            1234,
            me,
            "conhost.exe",
            Some(r"C:\Windows\System32\conhost.exe"),
            None,
            None,
            &wl,
            &ctx,
        );
        assert_eq!(bad_sig_decision, SafetyDecision::Actionable);

        // Fake path with verification error is NOT Tier A -> still Actionable!
        let fake_path_decision = evaluate_process_safety_ext(
            1234,
            me,
            "conhost.exe",
            Some(r"C:\Users\Alice\AppData\Local\Temp\conhost.exe"),
            None,
            Some("sharing violation"),
            &wl,
            &ctx,
        );
        assert_eq!(fake_path_decision, SafetyDecision::Actionable);
    }

    #[test]
    fn dry_run_logs_would_freeze_without_suspending() {
        let wl = load_real_whitelist();
        let state = Arc::new(RwLock::new(RuntimeState {
            monitoring_enabled: true,
            freeze_on_hit: true,
            notifications_enabled: false,
            allowed_programs: Vec::new(),
            whitelist: Some(wl),
            whitelist_error: None,
            whitelist_path: None,
        }));
        let log_path =
            std::env::temp_dir().join(format!("fypos-dry-run-{}.jsonl", std::process::id()));
        let _ = fs::remove_file(&log_path);
        let store = LogStore::new(&log_path);
        let responder = Responder::new_shared(state, windows_ctx(), store.clone())
            .with_firewall_rules(false)
            .with_dry_run(true);

        let fake_proc = ProcessInfo {
            pid: 42424,
            creation_time: Some(888),
            process_name: "stealer.exe".to_string(),
            exe_path: Some(r"C:\Users\Alice\AppData\Local\Temp\stealer.exe".to_string()),
            ..Default::default()
        };
        assert!(matches!(
            responder
                .handle_decoy_hit(&fake_proc, "home-passwords")
                .unwrap(),
            HitOutcome::WouldFreeze { .. }
        ));
        let events = store.read_all().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].action, EventAction::Logged);
        assert!(events[0]
            .parent_process
            .as_deref()
            .is_some_and(|p| p.contains("would freeze")));
        let _ = fs::remove_file(&log_path);
    }

    #[cfg(windows)]
    #[test]
    fn real_windows_tier_a_and_b_binaries_are_all_allowed() {
        let wl = load_real_whitelist();
        let ctx = PathContext::from_system();
        let me = 999999;

        let mut candidates: Vec<PathBuf> = vec![
            // Tier A
            r"C:\Windows\System32\conhost.exe".into(),
            r"C:\Windows\System32\svchost.exe".into(),
            r"C:\Windows\System32\csrss.exe".into(),
            r"C:\Windows\System32\wininit.exe".into(),
            r"C:\Windows\System32\winlogon.exe".into(),
            r"C:\Windows\System32\services.exe".into(),
            r"C:\Windows\System32\lsass.exe".into(),
            r"C:\Windows\System32\smss.exe".into(),
            r"C:\Windows\System32\dwm.exe".into(),
            r"C:\Windows\System32\fontdrvhost.exe".into(),
            r"C:\Windows\System32\sihost.exe".into(),
            r"C:\Windows\System32\ctfmon.exe".into(),
            r"C:\Windows\System32\audiodg.exe".into(),
            r"C:\Windows\System32\OpenConsole.exe".into(),
            r"C:\Windows\explorer.exe".into(),
            // Tier B
            r"C:\Windows\System32\SearchIndexer.exe".into(),
            r"C:\Windows\System32\SearchProtocolHost.exe".into(),
            r"C:\Windows\System32\SearchFilterHost.exe".into(),
            r"C:\Windows\System32\SecurityHealthService.exe".into(),
            r"C:\Windows\System32\smartscreen.exe".into(),
            r"C:\Windows\servicing\TrustedInstaller.exe".into(),
            r"C:\Windows\System32\CompatTelRunner.exe".into(),
            r"C:\Windows\System32\VSSVC.exe".into(),
            r"C:\Windows\System32\wbengine.exe".into(),
            r"C:\Windows\System32\fhmanagew.exe".into(),
            r"C:\Windows\System32\sdclt.exe".into(),
            r"C:\Program Files\Windows Defender\MsMpEng.exe".into(),
            r"C:\Program Files\Windows Defender\MpCmdRun.exe".into(),
            r"C:\Program Files\Windows Defender Advanced Threat Protection\MsSense.exe".into(),
            r"C:\Program Files\Microsoft OneDrive\OneDrive.exe".into(),
            r"C:\Program Files (x86)\Dropbox\Client\Dropbox.exe".into(),
        ];

        // Also locate newest Defender Platform binaries if present.
        let platform_root = Path::new(r"C:\ProgramData\Microsoft\Windows Defender\Platform");
        if let Ok(entries) = fs::read_dir(platform_root) {
            let mut dirs: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_dir())
                .collect();
            dirs.sort();
            if let Some(latest) = dirs.last() {
                for name in [
                    "MsMpEng.exe",
                    "MpDefenderCoreService.exe",
                    "NisSrv.exe",
                    "MpCmdRun.exe",
                ] {
                    candidates.push(latest.join(name));
                }
            }
        }

        // Also locate newest TiWorker.exe under WinSxS if present.
        let winsxs = Path::new(r"C:\Windows\WinSxS");
        if let Ok(entries) = fs::read_dir(winsxs) {
            for e in entries.flatten() {
                let p = e.path().join("TiWorker.exe");
                if p.is_file() {
                    candidates.push(p);
                    break;
                }
            }
        }

        let mut checked = 0usize;
        let mut failures = Vec::new();
        for path in candidates {
            if !path.is_file() {
                continue;
            }
            checked += 1;
            let sig = verify_authenticode(&path);
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            let valid_signer = if sig.is_valid {
                sig.signer.as_deref()
            } else {
                None
            };
            let decision = evaluate_process_safety_ext(
                12345,
                me,
                &name,
                Some(&path.to_string_lossy()),
                valid_signer,
                sig.error.as_deref(),
                &wl,
                &ctx,
            );
            println!(
                "  {} | kind={} | valid={} | status=0x{:08X} | signer={:?} | decision={:?}",
                path.display(),
                sig.kind.as_str(),
                sig.is_valid,
                sig.verify_status,
                sig.signer,
                decision
            );
            if !matches!(decision, SafetyDecision::Allow { .. }) {
                failures.push(format!("{} -> {:?}", path.display(), decision));
            }
        }

        assert!(checked > 0, "expected to find at least one Windows binary");
        assert!(
            failures.is_empty(),
            "installed Tier A/B binaries were NOT allowed:\n{}",
            failures.join("\n")
        );
    }
}
