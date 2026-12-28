//! Runtime configuration and standard FYPOS filesystem paths.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub const DATA_DIR: &str = r"C:\ProgramData\FYPOS";
pub const CONFIG_PATH: &str = r"C:\ProgramData\FYPOS\config.toml";
pub const EVENTS_LOG_PATH: &str = r"C:\ProgramData\FYPOS\events.jsonl";
pub const QUARANTINE_DIR: &str = r"C:\ProgramData\FYPOS\quarantine";
pub const DECOY_MANIFEST_PATH: &str = r"C:\ProgramData\FYPOS\decoys_manifest.json";
pub const DECOY_STATUS_PATH: &str = r"C:\ProgramData\FYPOS\decoy_status.json";
pub const DECOY_COMMANDS_DIR: &str = r"C:\ProgramData\FYPOS\decoy_commands";
pub const DAEMON_STATUS_PATH: &str = r"C:\ProgramData\FYPOS\daemon_status.json";
pub const DAEMON_LOG_PATH: &str = r"C:\ProgramData\FYPOS\daemon.log";
pub const SELF_CHECK_STATUS_PATH: &str = r"C:\ProgramData\FYPOS\self_check_status.json";

/// Persisted result of the most recent `fypos-daemon --test-fire` self-check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfCheckStatus {
    pub passed: bool,
    pub completed_at: String,
    pub summary: String,
}

impl SelfCheckStatus {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read self-check status from {}", path.display()))?;
        serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse self-check status at {}", path.display()))
    }

    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).with_context(|| {
                    format!("failed to create self-check dir {}", parent.display())
                })?;
            }
        }
        let raw =
            serde_json::to_string_pretty(self).context("failed to serialize self-check status")?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, &raw)
            .with_context(|| format!("failed to write temp self-check status {}", tmp.display()))?;
        if fs::rename(&tmp, path).is_err() {
            fs::write(path, &raw)
                .with_context(|| format!("failed to write self-check status {}", path.display()))?;
            let _ = fs::remove_file(&tmp);
        }
        Ok(())
    }
}

/// Maximum age (seconds) before a daemon heartbeat is considered stale / not running.
pub const DAEMON_HEARTBEAT_STALE_SECS: u64 = 12;

/// Daemon-verified file status for an entry in `Config::allowed_programs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AllowedProgramFileStatus {
    Ok,
    Missing,
    Changed,
    Unknown,
}

/// Live runtime status written periodically by `fypos-daemon` to `daemon_status.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub pid: u32,
    pub updated_at_unix: u64,
    pub updated_at: String,
    pub monitoring_enabled: bool,
    pub etw_running: bool,
    pub armed_decoys: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Map of normalized allowed-program path -> daemon-verified file status.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub allowed_program_statuses: BTreeMap<String, AllowedProgramFileStatus>,
}

impl DaemonStatus {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read daemon status from {}", path.display()))?;
        serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse daemon status at {}", path.display()))
    }

    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("failed to create status dir {}", parent.display()))?;
            }
        }
        let raw =
            serde_json::to_string_pretty(self).context("failed to serialize daemon status")?;
        // Atomic temp-file write prevents the UI from reading half-written JSON.
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, &raw)
            .with_context(|| format!("failed to write temp status file {}", tmp.display()))?;
        if fs::rename(&tmp, path).is_err() {
            fs::write(path, &raw)
                .with_context(|| format!("failed to write status file {}", path.display()))?;
            let _ = fs::remove_file(&tmp);
        }
        Ok(())
    }
}

/// Real protection state displayed in the UI header and Settings tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtectionState {
    Protected,
    NotRunning,
    Off,
    NoDecoysArmed,
    Error(String),
}

impl ProtectionState {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Protected => "Protected",
            Self::NotRunning => "Not running",
            Self::Off => "Off",
            Self::NoDecoysArmed => "No decoys armed",
            Self::Error(_) => "Error",
        }
    }
}

/// Classify the true protection state from config, heartbeat status, and armed count.
pub fn classify_protection_state(
    config_monitoring: bool,
    status: Option<&DaemonStatus>,
    now_unix: u64,
    armed_manifest_count: usize,
) -> ProtectionState {
    if !config_monitoring {
        return ProtectionState::Off;
    }

    let Some(st) = status else {
        return ProtectionState::NotRunning;
    };

    if now_unix.saturating_sub(st.updated_at_unix) > DAEMON_HEARTBEAT_STALE_SECS {
        return ProtectionState::NotRunning;
    }

    if let Some(err) = st.error.as_deref().filter(|s| !s.trim().is_empty()) {
        return ProtectionState::Error(err.to_string());
    }

    if !st.monitoring_enabled {
        return ProtectionState::Off;
    }

    if !st.etw_running {
        return ProtectionState::Error("ETW monitor is not running".to_string());
    }

    if st.armed_decoys == 0 && armed_manifest_count == 0 {
        return ProtectionState::NoDecoysArmed;
    }

    ProtectionState::Protected
}

pub const DEFAULT_DECOYS_SPEC_PATH: &str = "specs/decoys.toml";
pub const DEFAULT_WHITELIST_SPEC_PATH: &str = "specs/whitelist.toml";

/// Resolve a declarative spec file (`decoys.toml` or `whitelist.toml`).
///
/// Search order:
/// 1. `<exe_dir>\specs\<filename>` (works under SCM / Task Scheduler regardless of CWD).
/// 2. `specs\<filename>` relative to the current working directory (dev runs).
pub fn resolve_spec_path(filename: &str) -> Result<PathBuf> {
    let mut searched = Vec::new();

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let beside_exe = dir.join("specs").join(filename);
            if beside_exe.exists() {
                return Ok(beside_exe);
            }
            searched.push(beside_exe.display().to_string());
        }
    }

    let cwd_rel = PathBuf::from("specs").join(filename);
    if cwd_rel.exists() {
        return Ok(cwd_rel);
    }
    searched.push(cwd_rel.display().to_string());

    anyhow::bail!(
        "spec file '{filename}' not found (searched: {})",
        searched.join(", ")
    )
}

/// A program explicitly trusted by the user under "Always allow".
///
/// Matched by BOTH normalized executable path and lowercase hex SHA-256 hash so
/// a changed, updated, or replaced executable is NOT silently trusted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowedProgram {
    pub path: String,
    pub sha256: String,
    /// Optional UTC ISO-8601 timestamp recorded when the program was added.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added_at: Option<String>,
}

/// Result of checking whether an executable matches `Config::allowed_programs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AllowCheck {
    /// Both normalized path and SHA-256 digest matched.
    Allowed,
    /// Path matched, but the file hash changed (e.g. updated or replaced).
    HashChanged { expected: String, actual: String },
    /// Path is not present in `allowed_programs`.
    NotListed,
}

/// Normalize a Windows executable path for case-insensitive comparison.
pub fn normalize_exe_path(path: &str) -> String {
    path.trim().replace('/', "\\").to_ascii_lowercase()
}

/// Check an executable path and its SHA-256 digest against `allowed_programs`.
pub fn check_allowed_program(
    exe_path: &str,
    actual_sha256: Option<&str>,
    allowed: &[AllowedProgram],
) -> AllowCheck {
    let target = normalize_exe_path(exe_path);
    let Some(entry) = allowed
        .iter()
        .find(|p| normalize_exe_path(&p.path) == target)
    else {
        return AllowCheck::NotListed;
    };
    let expected = entry.sha256.trim().to_ascii_lowercase();
    match actual_sha256.map(|h| h.trim().to_ascii_lowercase()) {
        Some(actual) if !expected.is_empty() && actual == expected => AllowCheck::Allowed,
        Some(actual) => AllowCheck::HashChanged { expected, actual },
        None => AllowCheck::HashChanged {
            expected,
            actual: "unavailable".to_string(),
        },
    }
}

/// Top-level FYPOS configuration persisted to `C:\ProgramData\FYPOS\config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Whether active ETW monitoring is enabled.
    pub monitoring_enabled: bool,
    /// Whether suspicious non-whitelisted processes should be frozen via `NtSuspendProcess`.
    pub freeze_on_hit: bool,
    /// Whether desktop notifications are shown on detection events.
    pub notifications_enabled: bool,
    /// Whether automatic updates are checked.
    pub auto_update_enabled: bool,
    /// Enabled decoy IDs from `specs/decoys.toml`. Empty means use spec defaults.
    pub enabled_decoys: Vec<String>,
    /// Legacy path-only field kept for backwards-compatible TOML loading (no longer grants trust).
    #[serde(default)]
    pub trusted_paths: Vec<String>,
    /// Optional manual path overrides configured in the UI (`decoy_id -> root_or_file_path`).
    /// Must remain after scalar/array fields for TOML serialization compatibility.
    #[serde(default)]
    pub custom_decoy_paths: BTreeMap<String, String>,
    /// Programs explicitly trusted under "Always allow" (matched by path AND SHA-256).
    /// Must remain after scalar/array fields as a TOML array of tables.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_programs: Vec<AllowedProgram>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            monitoring_enabled: true,
            freeze_on_hit: true,
            notifications_enabled: true,
            auto_update_enabled: false,
            enabled_decoys: Vec::new(),
            trusted_paths: Vec::new(),
            custom_decoy_paths: BTreeMap::new(),
            allowed_programs: Vec::new(),
        }
    }
}

impl Config {
    /// Add or update an "Always allow" entry keyed by normalized path + exact SHA-256.
    pub fn allow_program(&mut self, path: impl Into<String>, sha256: impl Into<String>) {
        self.allow_program_at(path, sha256, None);
    }

    /// Add or update an "Always allow" entry with an optional UTC ISO-8601 `added_at` timestamp.
    pub fn allow_program_at(
        &mut self,
        path: impl Into<String>,
        sha256: impl Into<String>,
        added_at: Option<String>,
    ) {
        let path = path.into();
        let sha256 = sha256.into().trim().to_ascii_lowercase();
        let target = normalize_exe_path(&path);
        if let Some(existing) = self
            .allowed_programs
            .iter_mut()
            .find(|p| normalize_exe_path(&p.path) == target)
        {
            existing.path = path;
            existing.sha256 = sha256;
            if added_at.is_some() {
                existing.added_at = added_at;
            }
        } else {
            self.allowed_programs.push(AllowedProgram {
                path,
                sha256,
                added_at,
            });
        }
    }

    /// Remove an "Always allow" entry by path (case-insensitive). Returns true if removed.
    pub fn remove_allowed_program(&mut self, path: &str) -> bool {
        let target = normalize_exe_path(path);
        let before = self.allowed_programs.len();
        self.allowed_programs
            .retain(|p| normalize_exe_path(&p.path) != target);
        self.allowed_programs.len() < before
    }
    /// Ensure `C:\ProgramData\FYPOS\`, `quarantine\`, and `decoy_commands\` exist.
    pub fn ensure_data_dirs() -> Result<()> {
        fs::create_dir_all(DATA_DIR)
            .with_context(|| format!("failed to create data dir {DATA_DIR}"))?;
        fs::create_dir_all(QUARANTINE_DIR)
            .with_context(|| format!("failed to create quarantine dir {QUARANTINE_DIR}"))?;
        fs::create_dir_all(DECOY_COMMANDS_DIR)
            .with_context(|| format!("failed to create decoy commands dir {DECOY_COMMANDS_DIR}"))
    }

    /// Ensure data directories exist and restrict write access to SYSTEM & Administrators only.
    pub fn ensure_data_dirs_locked() -> Result<()> {
        Self::ensure_data_dirs()?;
        lock_down_data_dir(DATA_DIR)
    }

    /// Load configuration from the default `C:\ProgramData\FYPOS\config.toml` path.
    pub fn load_default() -> Result<Self> {
        Self::load(CONFIG_PATH)
    }

    /// Save configuration to the default `C:\ProgramData\FYPOS\config.toml` path.
    pub fn save_default(&self) -> Result<()> {
        self.save(CONFIG_PATH)
    }

    /// Load configuration from disk, returning defaults if the file does not exist yet.
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read config from {}", path.display()))?;
        toml::from_str(&raw)
            .with_context(|| format!("failed to parse config at {}", path.display()))
    }

    /// Persist configuration atomically to disk, creating parent directories if needed.
    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("failed to create config dir {}", parent.display()))?;
            }
        }
        let raw = toml::to_string_pretty(self).context("failed to serialize config to TOML")?;
        let tmp = path.with_extension("toml.tmp");
        fs::write(&tmp, &raw)
            .with_context(|| format!("failed to write temp config file {}", tmp.display()))?;
        if fs::rename(&tmp, path).is_err() {
            fs::write(path, &raw)
                .with_context(|| format!("failed to write config to {}", path.display()))?;
            let _ = fs::remove_file(&tmp);
        }
        Ok(())
    }
}

/// Safe upper bound (UTF-16 code units) for Windows `CreateProcessW` / `ShellExecuteExW`
/// command lines (actual OS limit is 32,767 chars; leave headroom for executable & quoting).
pub const MAX_WINDOWS_CMDLINE_CHARS: usize = 30_000;

/// Build arguments for `takeown.exe` that assign ownership to the Administrators group
/// (`/A`) for a single path without `/R` (never traverses junctions or symlinks).
pub fn build_takeown_args(path: &Path) -> Vec<String> {
    vec![
        "/F".to_string(),
        path.to_string_lossy().to_string(),
        "/A".to_string(),
    ]
}

/// Build locale-independent `icacls` arguments for the **root directory only** (no `/T`, no `/C`):
/// breaks inheritance and grants Full Control only to `SYSTEM` (`S-1-5-18`) and `Administrators`
/// (`S-1-5-32-544`), and Read+Execute only to `Users` (`S-1-5-32-545`).
pub fn build_icacls_root_acl_args(dir: &Path) -> Vec<String> {
    vec![
        dir.to_string_lossy().to_string(),
        "/inheritance:r".to_string(),
        "/grant:r".to_string(),
        "*S-1-5-18:(OI)(CI)F".to_string(),
        "*S-1-5-32-544:(OI)(CI)F".to_string(),
        "*S-1-5-32-545:(OI)(CI)RX".to_string(),
    ]
}

/// Build `icacls` arguments that reset a single child file or folder to inherit the parent's ACL
/// (no explicit `(OI)(CI)` grants placed on files).
pub fn build_icacls_reset_args(path: &Path) -> Vec<String> {
    vec![path.to_string_lossy().to_string(), "/reset".to_string()]
}

/// Check whether `path` is a symlink or Windows reparse point (junction, mount point, etc.).
pub fn is_symlink_or_reparse(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

/// Set ownership of `dir` and every descendant to Administrators (`*S-1-5-32-544`), apply the
/// protected ACL to `dir` ONLY, and reset every child file/folder so it inherits cleanly without
/// `(OI)(CI)` ACEs on files. Refuses junctions/symlinks and fails visibly on any step error.
#[cfg(windows)]
pub fn lock_down_data_dir(dir: impl AsRef<Path>) -> Result<()> {
    let dir = dir.as_ref();
    if is_symlink_or_reparse(dir) {
        anyhow::bail!(
            "refusing to lock down symlink or junction at {}",
            dir.display()
        );
    }
    if !dir.exists() {
        anyhow::bail!("data directory does not exist: {}", dir.display());
    }

    // 1. Root folder: take ownership for Administrators (handles a folder pre-created by a
    //    standard user even if Administrators was stripped from its DACL), then set protected ACL.
    run_checked_tool("takeown", &build_takeown_args(dir), "takeown (root)")?;
    run_checked_tool(
        "icacls",
        &build_icacls_root_acl_args(dir),
        "icacls (root ACL)",
    )?;

    // 2. Top-down no-follow walk: take ownership + reset every child so it inherits from `dir`.
    lock_down_children_no_follow(dir)
}

#[cfg(windows)]
fn lock_down_children_no_follow(parent: &Path) -> Result<()> {
    let entries = fs::read_dir(parent)
        .with_context(|| format!("failed to enumerate directory {}", parent.display()))?;
    for entry_res in entries {
        let entry =
            entry_res.with_context(|| format!("failed to read entry in {}", parent.display()))?;
        let path = entry.path();
        if is_symlink_or_reparse(&path) {
            anyhow::bail!(
                "refusing to follow or modify symlink/junction inside FYPOS data dir: {}",
                path.display()
            );
        }
        let meta = fs::symlink_metadata(&path)
            .with_context(|| format!("failed to stat {}", path.display()))?;

        // Set owner to Administrators and reset ACL to inherit cleanly from parent.
        run_checked_tool("takeown", &build_takeown_args(&path), "takeown (child)")?;
        run_checked_tool("icacls", &build_icacls_reset_args(&path), "icacls (reset)")?;

        if meta.is_dir() {
            lock_down_children_no_follow(&path)?;
        }
    }
    Ok(())
}

/// Construct a `std::process::Command` that does not flash a console window on Windows
/// (sets `CREATE_NO_WINDOW` = `0x0800_0000`).
pub fn silent_command(program: impl AsRef<std::ffi::OsStr>) -> std::process::Command {
    let mut cmd = std::process::Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

#[cfg(windows)]
fn run_checked_tool(program: &str, args: &[String], label: &str) -> Result<()> {
    let out = silent_command(program)
        .args(args)
        .output()
        .with_context(|| format!("failed to invoke {label}: {program} {}", args.join(" ")))?;
    if !out.status.success() {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        anyhow::bail!(
            "{label} failed ({}) for args {:?}: {} {}",
            out.status,
            args,
            stdout.trim(),
            stderr.trim()
        );
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn lock_down_data_dir(_dir: impl AsRef<Path>) -> Result<()> {
    Ok(())
}

/// Ensure the full quoted Windows command line fits safely under `MAX_WINDOWS_CMDLINE_CHARS`.
pub fn check_windows_cmdline_len(exe: &Path, args: &[&str]) -> Result<()> {
    let exe_str = exe.to_string_lossy();
    let exe_quoted = quote_windows_arg(&exe_str);
    let params = join_windows_args(args);
    let total_utf16 = exe_quoted.encode_utf16().count()
        + if params.is_empty() {
            0
        } else {
            1 + params.encode_utf16().count()
        };
    if total_utf16 > MAX_WINDOWS_CMDLINE_CHARS {
        anyhow::bail!(
            "command line too long ({total_utf16} UTF-16 chars; limit {MAX_WINDOWS_CMDLINE_CHARS})"
        );
    }
    Ok(())
}

/// Quote a single argument following Windows `CommandLineToArgvW` escaping rules.
pub fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            other => {
                out.extend(std::iter::repeat_n('\\', backslashes));
                backslashes = 0;
                out.push(other);
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

/// Join CLI arguments into a properly escaped Windows parameter string.
pub fn join_windows_args(args: &[&str]) -> String {
    args.iter()
        .map(|a| quote_windows_arg(a))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Return `true` when the current Windows process token is elevated (Administrator).
#[cfg(windows)]
pub fn is_current_process_elevated() -> bool {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token = HANDLE::default();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
        return false;
    }
    let mut elevation = TOKEN_ELEVATION::default();
    let mut return_len = 0u32;
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some((&mut elevation as *mut TOKEN_ELEVATION).cast()),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut return_len,
        )
    }
    .is_ok();
    unsafe {
        let _ = CloseHandle(token);
    }
    ok && elevation.TokenIsElevated != 0
}

#[cfg(not(windows))]
pub fn is_current_process_elevated() -> bool {
    false
}

/// Launch `exe` with `args` elevated via UAC (`ShellExecuteExW` `"runas"`) if the current
/// process is not already elevated, and optionally wait for it to finish and check its exit code.
#[cfg(windows)]
pub fn run_elevated(exe: &Path, args: &[&str], wait: bool) -> Result<()> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_CANCELLED};
    use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE};
    use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};

    check_windows_cmdline_len(exe, args)?;

    if is_current_process_elevated() {
        if wait {
            let out = silent_command(exe)
                .args(args)
                .output()
                .with_context(|| format!("failed to run {}", exe.display()))?;
            if !out.status.success() {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let msg = if err.is_empty() {
                    format!("process exited with {}", out.status)
                } else {
                    err
                };
                anyhow::bail!("{msg}");
            }
        } else {
            silent_command(exe)
                .args(args)
                .spawn()
                .with_context(|| format!("failed to spawn {}", exe.display()))?;
        }
        return Ok(());
    }

    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let file: Vec<u16> = format!("{}\0", exe.display()).encode_utf16().collect();
    let param_str = join_windows_args(args);
    let params: Vec<u16> = format!("{param_str}\0").encode_utf16().collect();

    let mut sei = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(params.as_ptr()),
        nShow: 0, // SW_HIDE
        ..Default::default()
    };

    if unsafe { ShellExecuteExW(&mut sei) }.is_err() {
        let code = unsafe { GetLastError() };
        if code == ERROR_CANCELLED {
            anyhow::bail!("UAC prompt was cancelled. Administrator permission is required.");
        }
        anyhow::bail!(
            "failed to request elevation for {} (error {code:?})",
            exe.display()
        );
    }

    let hproc = sei.hProcess;
    if wait && !hproc.is_invalid() {
        unsafe {
            WaitForSingleObject(hproc, INFINITE);
        }
        let mut exit_code = 0u32;
        let got_code = unsafe { GetExitCodeProcess(hproc, &mut exit_code) }.is_ok();
        unsafe {
            let _ = CloseHandle(hproc);
        }
        if got_code && exit_code != 0 {
            anyhow::bail!("elevated helper exited with code {exit_code}");
        }
    } else if !hproc.is_invalid() {
        unsafe {
            let _ = CloseHandle(hproc);
        }
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn run_elevated(_exe: &Path, _args: &[&str], _wait: bool) -> Result<()> {
    anyhow::bail!("elevation is only supported on Windows")
}

/// Resolve the PNG icon file used for Windows Toast notifications (`AppUserModelId\FYPOS\IconUri`).
///
/// Works for both installed builds (`<exe_dir>\fypos-toast.png`) and dev/test runs
/// (`crates/fypos-ui/assets/icon-small-bold-256.png`).
pub fn resolve_toast_icon_png() -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("fypos-toast.png"));
            candidates.push(dir.join("icon-small-bold-256.png"));
        }
        // Walk ancestors so dev binaries and deeply nested Cargo test outputs all find the asset.
        for ancestor in exe.ancestors().skip(1).take(6) {
            candidates.push(ancestor.join(r"crates\fypos-ui\assets\icon-small-bold-256.png"));
        }
    }
    candidates.push(PathBuf::from(
        r"crates\fypos-ui\assets\icon-small-bold-256.png",
    ));
    candidates.push(PathBuf::from(r"..\fypos-ui\assets\icon-small-bold-256.png"));
    candidates.into_iter().find_map(|p| {
        if p.exists() {
            let abs = fs::canonicalize(&p).unwrap_or(p);
            let s = abs.to_string_lossy();
            let clean = s.strip_prefix(r"\\?\").unwrap_or(&s).to_string();
            Some(PathBuf::from(clean))
        } else {
            None
        }
    })
}

/// Validate that an `--error-file` path is strictly a brand-new `fypos-err-*.txt` file
/// directly inside `allowed_temp_dir` (never overwrites, never writes elsewhere).
pub fn validate_error_file_path(path: &Path, allowed_temp_dir: &Path) -> Result<()> {
    if is_symlink_or_reparse(path) {
        anyhow::bail!(
            "refusing to use symlink/reparse error file {}",
            path.display()
        );
    }
    if path.exists() {
        anyhow::bail!(
            "refusing to overwrite existing error file {}",
            path.display()
        );
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .context("error file path missing valid filename")?;
    if !name.starts_with("fypos-err-") || !name.ends_with(".txt") || name.contains(['\\', '/']) {
        anyhow::bail!("invalid error file name '{name}'");
    }
    let parent = path
        .parent()
        .context("error file path missing parent directory")?;
    if is_symlink_or_reparse(parent) {
        anyhow::bail!(
            "refusing to write error file inside symlink/reparse directory {}",
            parent.display()
        );
    }
    let canon_parent = fs::canonicalize(parent)
        .with_context(|| format!("error file parent directory invalid: {}", parent.display()))?;
    let canon_temp = fs::canonicalize(allowed_temp_dir)
        .with_context(|| format!("temp directory invalid: {}", allowed_temp_dir.display()))?;
    if !canon_parent
        .to_string_lossy()
        .eq_ignore_ascii_case(&canon_temp.to_string_lossy())
    {
        anyhow::bail!(
            "error file must be directly inside temp directory {} (got {})",
            canon_temp.display(),
            canon_parent.display()
        );
    }
    Ok(())
}

/// Check `icacls` output text to determine whether a standard user/group has write, modify,
/// or full control rights on a directory or file.
pub fn icacls_grants_standard_user_write(icacls_stdout: &str) -> bool {
    const STANDARD_PRINCIPALS: &[&str] = &[
        "builtin\\users",
        "\\users:",
        "everyone:",
        "nt authority\\authenticated users:",
        "authenticated users:",
        "*s-1-5-32-545:",
        "*s-1-5-11:",
        "*s-1-1-0:",
    ];
    for line in icacls_stdout.lines() {
        let lower = line.trim().to_ascii_lowercase();
        let matches_principal =
            STANDARD_PRINCIPALS.iter().any(|p| lower.contains(p)) || lower.starts_with("users:");
        if !matches_principal {
            continue;
        }
        // Ignore pure read-only grants; flag any write/modify/full/delete/take-ownership rights.
        if lower.contains("(f)")
            || lower.contains("(m)")
            || lower.contains("(w)")
            || lower.contains("(wd)")
            || lower.contains("(ad)")
            || lower.contains("(wo)")
            || lower.contains("(dc)")
            || lower.contains("(d)")
            || lower.contains("(wea)")
            || lower.contains("(wa)")
            || lower.contains("full")
        {
            return true;
        }
    }
    false
}

/// Check whether `exe_path` resides in an admin-only directory safe for installing an elevated
/// scheduled task (`Err(plain_reason)` if standard users can write to it or it is unverified).
pub fn validate_elevated_install_path(exe_path: &Path) -> Result<(), String> {
    let raw = exe_path.to_string_lossy();
    if raw.trim().is_empty() {
        return Err("fypos-daemon.exe path is empty.".to_string());
    }
    if !exe_path.exists() || !exe_path.is_file() {
        return Err(format!("fypos-daemon.exe was not found at '{raw}'."));
    }
    if is_symlink_or_reparse(exe_path) {
        return Err(
            "fypos-daemon.exe is a symlink or reparse point, which is unsafe for an elevated task."
                .to_string(),
        );
    }
    let Some(parent) = exe_path.parent() else {
        return Err("Could not determine the folder containing fypos-daemon.exe.".to_string());
    };
    if is_symlink_or_reparse(parent) {
        return Err(
            "The folder containing fypos-daemon.exe is a symlink or reparse point.".to_string(),
        );
    }

    let lower_parent = parent
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    for unsafe_marker in [
        "\\users\\",
        "\\temp\\",
        "\\downloads\\",
        "\\desktop\\",
        "\\target\\debug",
        "\\target\\release",
        "\\programdata\\",
    ] {
        if lower_parent.contains(unsafe_marker)
            || lower_parent.ends_with(unsafe_marker.trim_end_matches('\\'))
        {
            return Err(
                "Standard users can write to this folder, so another program could replace fypos-daemon.exe and run as administrator. Move FYPOS to C:\\Program Files\\FYPOS (or use the installer)."
                    .to_string(),
            );
        }
    }

    #[cfg(windows)]
    {
        let out = silent_command("icacls")
            .arg(parent)
            .output()
            .map_err(|e| format!("Could not verify folder permissions with icacls: {e}"))?;
        if !out.status.success() {
            return Err(
                "Could not verify permissions on the folder containing fypos-daemon.exe."
                    .to_string(),
            );
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        if icacls_grants_standard_user_write(&stdout) {
            return Err(
                "Standard users can write to this folder, so another program could replace fypos-daemon.exe and run as administrator. Move FYPOS to C:\\Program Files\\FYPOS (or use the installer)."
                    .to_string(),
            );
        }
    }

    Ok(())
}

/// Pure check returning `true` only when `exe_path` strictly matches one of the expected
/// protected `<root>\FYPOS\fypos-daemon.exe` paths (case-insensitive, no traversal or UNC).
pub fn is_exact_fypos_install_path_with_roots(exe_path: &Path, program_files_roots: &[&str]) -> bool {
    let raw = exe_path.to_string_lossy().trim().replace('/', "\\");
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    if stripped.starts_with(r"\\")
        || stripped.contains(r"\..\")
        || stripped.ends_with(r"\..")
        || stripped.contains(r"\.\")
    {
        return false;
    }
    let lower = stripped.to_ascii_lowercase();
    program_files_roots.iter().any(|root| {
        let norm_root = root
            .trim()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        !norm_root.is_empty() && lower == format!(r"{norm_root}\fypos\fypos-daemon.exe")
    })
}

/// Pure check returning `true` only when `exe_path` strictly matches an expected Windows
/// Program Files FYPOS daemon install path (`%ProgramFiles%`, `%ProgramW6432%`, or
/// `%ProgramFiles(x86)%`; falls back to `C:\Program Files` and `C:\Program Files (x86)`).
pub fn is_exact_fypos_install_path(exe_path: &Path) -> bool {
    let mut roots: Vec<String> = Vec::new();
    for var in ["ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                roots.push(trimmed.to_string());
            }
        }
    }
    if roots.is_empty() {
        roots.push(r"C:\Program Files".to_string());
        roots.push(r"C:\Program Files (x86)".to_string());
    }
    let refs: Vec<&str> = roots.iter().map(String::as_str).collect();
    is_exact_fypos_install_path_with_roots(exe_path, &refs)
}

/// Check whether `exe_path` is an installed `fypos-daemon.exe` inside a standard admin-only
/// Program Files location (used to validate FYPOS's own scheduled task).
pub fn is_installed_fypos_daemon_path(exe_path: &Path) -> bool {
    is_exact_fypos_install_path(exe_path) && validate_elevated_install_path(exe_path).is_ok()
}

/// Register the `AppUserModelId` under `HKCU\Software\Classes\AppUserModelId\<app_id>`
/// so Windows Toast notifications display cleanly during both installed and dev runs
/// (requires no administrator rights).
#[cfg(windows)]
pub fn register_app_user_model_id(
    app_id: &str,
    display_name: &str,
    icon_path: Option<&Path>,
) -> Result<()> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE,
        REG_OPTION_NON_VOLATILE, REG_SZ,
    };

    let subkey: Vec<u16> = format!(r"Software\Classes\AppUserModelId\{app_id}")
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut hkey = HKEY::default();
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            0,
            None,
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            None,
            &mut hkey,
            None,
        )
    };
    if status.is_err() {
        anyhow::bail!("RegCreateKeyExW failed for AppUserModelId '{app_id}': {status:?}");
    }

    let set_sz = |value_name: &str, value: &str| -> Result<()> {
        let name_w: Vec<u16> = value_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let data_w: Vec<u16> = value.encode_utf16().chain(std::iter::once(0)).collect();
        let bytes: &[u8] =
            unsafe { std::slice::from_raw_parts(data_w.as_ptr().cast(), data_w.len() * 2) };
        let res = unsafe { RegSetValueExW(hkey, PCWSTR(name_w.as_ptr()), 0, REG_SZ, Some(bytes)) };
        if res.is_err() {
            anyhow::bail!("RegSetValueExW({value_name}) failed: {res:?}");
        }
        Ok(())
    };

    let res = (|| {
        set_sz("DisplayName", display_name)?;
        if let Some(icon) = icon_path.filter(|p| p.exists()) {
            set_sz("IconUri", &icon.to_string_lossy())?;
        }
        Ok(())
    })();

    unsafe {
        let _ = RegCloseKey(hkey);
    }
    res
}

#[cfg(not(windows))]
pub fn register_app_user_model_id(
    _app_id: &str,
    _display_name: &str,
    _icon_path: Option<&Path>,
) -> Result<()> {
    Ok(())
}
