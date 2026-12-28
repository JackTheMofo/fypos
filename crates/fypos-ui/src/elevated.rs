//! Elevated write helpers so the UI never mutates `C:\ProgramData\FYPOS\` directly
//! when running as a standard (non-admin) user.

use anyhow::{Context, Result};
use fypos_core::{
    check_windows_cmdline_len, is_symlink_or_reparse, run_elevated, sha256_hex,
    validate_elevated_install_path, validate_error_file_path, AlwaysAllowRequest, Config,
    DecoyCommandEnvelope, DecoyManifest, EventRecord, StartupBaseline, StartupDiff, StartupEntry,
    StartupScanBundle, StartupScanRequest,
};
use serde::Serialize;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::theme::detect_daemon_exe_path;

fn daemon_exe() -> Result<PathBuf> {
    detect_daemon_exe_path()
        .context("could not locate fypos-daemon.exe next to fypos-ui.exe or in target\\debug")
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Write `value` as JSON into a fresh `create_new` temp file and return `(path, sha256_hex)`
/// so the elevated daemon helper can verify the exact bytes before parsing.
fn write_verified_temp_json<T: Serialize>(prefix: &str, value: &T) -> Result<(PathBuf, String)> {
    let json =
        serde_json::to_vec(value).with_context(|| format!("failed to serialize {prefix}"))?;
    let digest = sha256_hex(&json);
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let tmp_path = std::env::temp_dir().join(format!(
        "fypos-{prefix}-{}-{nonce}.json",
        std::process::id()
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .with_context(|| format!("failed to create temp {prefix} {}", tmp_path.display()))?;
    file.write_all(&json)?;
    drop(file);
    Ok((tmp_path, digest))
}

fn invoke_verified_temp_helper<T: Serialize>(flag: &str, prefix: &str, value: &T) -> Result<()> {
    let (tmp_path, digest) = write_verified_temp_json(prefix, value)?;
    let tmp_str = tmp_path.to_string_lossy().to_string();
    let res = run_daemon_elevated(&[flag, &tmp_str, &digest], true);
    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

/// Run a `fypos-daemon.exe` subcommand elevated (directly if already admin, or via UAC `runas`).
///
/// When `wait == true`, passes `--error-file <temp_path>` so real failure reasons cross the
/// UAC elevation boundary instead of collapsing to `"elevated helper exited with code 1"`.
pub fn run_daemon_elevated(args: &[&str], wait: bool) -> Result<()> {
    let exe = daemon_exe()?;
    if !wait {
        check_windows_cmdline_len(&exe, args)?;
        return run_elevated(&exe, args, false);
    }

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let err_path =
        std::env::temp_dir().join(format!("fypos-err-{}-{nonce}.txt", std::process::id()));
    validate_error_file_path(&err_path, &std::env::temp_dir())
        .context("failed to prepare temp error file")?;
    let err_str = err_path.to_string_lossy().to_string();

    let mut full_args: Vec<&str> = Vec::with_capacity(args.len() + 2);
    full_args.push("--error-file");
    full_args.push(&err_str);
    full_args.extend_from_slice(args);

    check_windows_cmdline_len(&exe, &full_args)?;
    let res = run_elevated(&exe, &full_args, true);
    let reason = read_helper_error_file(&err_path);
    let _ = fs::remove_file(&err_path);

    match res {
        Ok(()) => Ok(()),
        Err(err) => {
            if let Some(real_reason) = reason {
                let err_text = format!("{err:#}");
                if err_text
                    .to_ascii_lowercase()
                    .contains("uac prompt was cancelled")
                {
                    Err(err)
                } else {
                    anyhow::bail!("{real_reason}")
                }
            } else {
                Err(err)
            }
        }
    }
}

fn read_helper_error_file(path: &Path) -> Option<String> {
    if !path.exists() || is_symlink_or_reparse(path) {
        return None;
    }
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Save `config.toml` through the elevated daemon helper using a hex-encoded JSON argument
/// (no temp-file swap window). Fails clearly if the payload would exceed Windows command-line limits.
pub fn save_config_elevated(config: &Config) -> Result<()> {
    let json = serde_json::to_vec(config).context("failed to serialize config")?;
    let payload = encode_hex(&json);
    run_daemon_elevated(&["--save-config-hex", &payload], true)
        .context("config.toml is too large or failed to save")
}

/// Atomically execute "Always allow" in ONE UAC prompt: verify hash, resume if live,
/// remove firewall block, update `config.toml`, append `Trusted` event, and lock ACLs.
pub fn always_allow_elevated(req: &AlwaysAllowRequest) -> Result<()> {
    let json = serde_json::to_vec(req).context("failed to serialize always-allow request")?;
    let payload = encode_hex(&json);
    run_daemon_elevated(&["--always-allow-hex", &payload], true)
}

/// Append one UI-permitted `EventRecord` (`trusted` with path + SHA-256) to `events.jsonl`.
#[allow(dead_code)]
pub fn append_event_elevated(event: &EventRecord) -> Result<()> {
    let json = serde_json::to_vec(event).context("failed to serialize event")?;
    let payload = encode_hex(&json);
    run_daemon_elevated(&["--append-event-hex", &payload], true)
}

/// Execute a decoy command exclusively inside `fypos-daemon` (forwarded to the live
/// daemon PID if running so the helper never touches decoy files or triggers ETW).
pub fn run_decoy_command_elevated(envelope: &DecoyCommandEnvelope) -> Result<()> {
    let exe = daemon_exe()?;
    let json = serde_json::to_vec(envelope).context("failed to serialize decoy command")?;
    let payload = encode_hex(&json);
    if check_windows_cmdline_len(&exe, &["--decoy-cmd-hex", &payload]).is_ok() {
        run_elevated(&exe, &["--decoy-cmd-hex", &payload], true)
    } else {
        invoke_verified_temp_helper("--decoy-cmd-file", "decoy-cmd", envelope)
    }
}

/// Save `decoys_manifest.json` through the elevated daemon helper with SHA-256 verification.
#[allow(dead_code)]
pub fn save_manifest_elevated(manifest: &DecoyManifest) -> Result<()> {
    invoke_verified_temp_helper("--save-manifest", "manifest", manifest)
}

/// Save both `startup_baseline.json` and `startup_diff.json` in one elevated UAC step.
pub fn save_startup_scan_elevated(baseline: &StartupBaseline, diff: &StartupDiff) -> Result<()> {
    let bundle = StartupScanBundle {
        baseline: baseline.clone(),
        diff: diff.clone(),
    };
    invoke_verified_temp_helper("--save-startup-scan", "startup-scan", &bundle)
}

/// Run the machine-wide startup & scheduled-task scan elevated and save both baseline and diff
/// in ONE UAC prompt, keeping current-user entries tied to the logged-in user.
pub fn scan_startup_elevated(req: &StartupScanRequest) -> Result<()> {
    invoke_verified_temp_helper("--scan-startup-and-save", "startup-scan-req", req)
}

/// Current FYPOS autostart installation state (checked read-only, no UAC needed).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InstallState {
    pub task_installed: bool,
    pub service_installed: bool,
}

impl InstallState {
    pub fn any_installed(self) -> bool {
        self.task_installed || self.service_installed
    }

    pub fn summary(self) -> &'static str {
        match (self.task_installed, self.service_installed) {
            (true, true) => "Installed (scheduled task + legacy service)",
            (true, false) => "Installed (elevated scheduled task)",
            (false, true) => "Legacy Windows Service detected",
            (false, false) => "Not installed",
        }
    }
}

/// Query whether the `FYPOS` scheduled task or a legacy `FYPOS` Windows service is installed.
pub fn detect_install_state() -> InstallState {
    let task_installed = fypos_core::silent_command("schtasks")
        .args(["/Query", "/TN", "FYPOS"])
        .output()
        .is_ok_and(|o| o.status.success());
    let service_installed = fypos_core::silent_command("sc")
        .args(["query", "FYPOS"])
        .output()
        .is_ok_and(|o| o.status.success());
    InstallState {
        task_installed,
        service_installed,
    }
}

/// Build arguments for `schtasks.exe` to register the elevated logon task.
pub fn build_schtasks_create_args(exe_path: &str) -> Vec<String> {
    vec![
        "/Create".to_string(),
        "/TN".to_string(),
        "FYPOS".to_string(),
        "/SC".to_string(),
        "ONLOGON".to_string(),
        "/RL".to_string(),
        "HIGHEST".to_string(),
        "/TR".to_string(),
        format!("\"{exe_path}\" --daemon"),
        "/F".to_string(),
    ]
}

/// Install the elevated `FYPOS` scheduled task at logon via UAC.
///
/// Refuses to install if `fypos-daemon.exe` resides in a folder standard users can write to.
pub fn install_task_elevated(daemon_exe_path: &str) -> Result<()> {
    let exe = Path::new(daemon_exe_path.trim());
    if let Err(reason) = validate_elevated_install_path(exe) {
        anyhow::bail!("{reason}");
    }
    let owned_args = build_schtasks_create_args(daemon_exe_path.trim());
    let arg_refs: Vec<&str> = owned_args.iter().map(String::as_str).collect();
    run_elevated(Path::new("schtasks.exe"), &arg_refs, true)
}

/// Remove the `FYPOS` scheduled task and clean up any legacy `FYPOS` Windows service via UAC.
pub fn uninstall_autostart_elevated() -> Result<()> {
    run_daemon_elevated(&["--uninstall-autostart"], true)
}

/// Remove tracked unmodified decoys, scheduled task, and any legacy Windows service in one UAC step.
pub fn uninstall_all_elevated() -> Result<()> {
    run_daemon_elevated(&["--uninstall-all"], true)
}

/// Back up and disable/remove a startup entry in one UAC step via the elevated daemon helper.
pub fn disable_startup_entry_elevated(entry: &StartupEntry) -> Result<()> {
    invoke_verified_temp_helper("--disable-startup-entry", "disable-startup", entry)
}

/// Restore a backed-up startup entry by ID via the elevated daemon helper.
pub fn restore_startup_backup_elevated(backup_id: &str) -> Result<()> {
    run_daemon_elevated(&["--restore-startup-backup", backup_id], true)
}

/// Permanently delete a `.quarantined` file via the elevated daemon helper.
pub fn delete_quarantine_elevated(quarantined_path: &Path) -> Result<()> {
    let name = quarantined_path
        .file_name()
        .context("invalid quarantine file path")?
        .to_string_lossy()
        .to_string();
    run_daemon_elevated(&["--delete-quarantine", &name], true)
}

/// Restore a `.quarantined` file strictly to the daemon-recorded original path (no overwrite).
pub fn restore_quarantine_elevated(quarantined_path: &Path) -> Result<()> {
    let name = quarantined_path
        .file_name()
        .context("invalid quarantine file path")?
        .to_string_lossy()
        .to_string();
    run_daemon_elevated(&["--restore-quarantine", &name], true)
}

/// Start `fypos-daemon` elevated (tries Windows Service, then Scheduled Task, then `--daemon`).
pub fn start_daemon_elevated_blocking() -> Result<String> {
    let exe = daemon_exe()?;

    // Check whether the Windows service exists before invoking `sc start` under UAC.
    let service_exists = fypos_core::silent_command("sc")
        .args(["query", "FYPOS"])
        .output()
        .is_ok_and(|o| o.status.success());
    if service_exists {
        run_elevated(Path::new("sc.exe"), &["start", "FYPOS"], true)
            .context("failed to start Windows Service 'FYPOS'")?;
        return Ok("Starting Windows Service 'FYPOS'...".to_string());
    }

    // Check whether the scheduled task exists before invoking `schtasks /Run`.
    let task_exists = fypos_core::silent_command("schtasks")
        .args(["/Query", "/TN", "FYPOS"])
        .output()
        .is_ok_and(|o| o.status.success());
    if task_exists {
        run_elevated(Path::new("schtasks.exe"), &["/Run", "/TN", "FYPOS"], true)
            .context("failed to run Scheduled Task 'FYPOS'")?;
        return Ok("Starting Scheduled Task 'FYPOS'...".to_string());
    }

    run_elevated(&exe, &["--daemon"], false)
        .with_context(|| format!("failed to start {} --daemon", exe.display()))?;
    Ok(format!("Starting {} --daemon...", exe.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_hex_produces_lowercase_pairs() {
        assert_eq!(encode_hex(&[]), "");
        assert_eq!(encode_hex(&[0x00, 0x0a, 0xff]), "000aff");
    }

    #[test]
    fn schtasks_create_launches_daemon_mode_with_quotes() {
        let args = build_schtasks_create_args(r"C:\Program Files\FYPOS\fypos-daemon.exe");
        assert_eq!(args[7], "/TR");
        assert_eq!(
            args[8],
            r#""C:\Program Files\FYPOS\fypos-daemon.exe" --daemon"#
        );
    }

    #[test]
    fn install_state_summary_reflects_task_and_legacy_service() {
        assert_eq!(
            InstallState {
                task_installed: false,
                service_installed: false
            }
            .summary(),
            "Not installed"
        );
        assert_eq!(
            InstallState {
                task_installed: true,
                service_installed: false
            }
            .summary(),
            "Installed (elevated scheduled task)"
        );
        assert_eq!(
            InstallState {
                task_installed: false,
                service_installed: true
            }
            .summary(),
            "Legacy Windows Service detected"
        );
        assert_eq!(
            InstallState {
                task_installed: true,
                service_installed: true
            }
            .summary(),
            "Installed (scheduled task + legacy service)"
        );
    }
}
