#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! FYPOS background daemon / Windows Service entrypoint.
//!
//! Supported modes:
//! - Default (no flags): run under the Windows Service Control Manager (`windows-service`).
//! - `--daemon`: headless background mode for elevated Scheduled Tasks (no console window).
//! - `--stop`: cleanly stop the running daemon and its ETW trace session.
//! - `--console`: run interactively as a standalone elevated CLI process (press Enter to stop).
//! - `--dry-run`: log "would freeze" only without suspending or firewall-blocking processes.
//! - `--test-fire`: safely verify decoy detection, suspension, logging, and resume using a
//!   harmless child process and temporary file (bypasses live ETW and does not add firewall rules).

mod etw;
mod notify;
mod responder;
mod updater;

use anyhow::{Context, Result};
use fypos_core::config::{
    is_current_process_elevated, is_symlink_or_reparse, lock_down_data_dir, resolve_spec_path,
    silent_command, CONFIG_PATH, DAEMON_LOG_PATH, DAEMON_STATUS_PATH, DATA_DIR, DECOY_COMMANDS_DIR,
    DECOY_MANIFEST_PATH, DECOY_STATUS_PATH, EVENTS_LOG_PATH, QUARANTINE_DIR,
};
use fypos_core::{
    can_always_allow_event, cleanup_unsafe_leveldb_decoys, collect_unnotified_startup_alerts,
    compute_background_startup_scan, is_unsafe_leveldb_decoy_path, is_valid_sha256_hex,
    looks_like_absolute_windows_path, merge_startup_scans, normalize_exe_path, now_local_date,
    now_utc_iso8601, quarantine_meta_path, remove_entry_from_snapshots, restore_missing_decoys,
    restore_startup_backup, save_startup_backup, scan_machine_startup_with_stats,
    scan_system_startup_with_stats, sha256_file, sha256_hex, AllowedProgram,
    AllowedProgramFileStatus, AlwaysAllowRequest, Config, DaemonStatus, DecoyCommand,
    DecoyCommandEnvelope, DecoyCommandResult, DecoyEntryStatus, DecoyManager, DecoyManifest,
    DecoyRestoreState, DecoySpec, DecoyStatusSnapshot, EventAction, EventRecord, LogStore,
    PathContext, PlantFileOutcome, QuarantineMetadata, RemoveOutcome, SelfCheckStatus,
    StartupBackup, StartupBaseline, StartupDiff, StartupEntry, StartupNotifyState,
    StartupScanBundle, StartupScanRequest, VerifyOutcome, WhitelistSpec, DECOY_RESTORE_STATE_PATH,
    MAX_AUTO_RESTORES_PER_DAY, SELF_CHECK_STATUS_PATH, STARTUP_BACKUP_DIR, STARTUP_BASELINE_PATH,
    STARTUP_DIFF_PATH, STARTUP_NOTIFY_STATE_PATH,
};
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const SERVICE_NAME: &str = "FYPOS";
const SINGLE_INSTANCE_MUTEX: &str = "Global\\FYPOS-Daemon-SingleInstance";
const SHUTDOWN_EVENT_NAME: &str = "Global\\FYPOS-Daemon-Shutdown";
const DAEMON_LOG_MAX_BYTES: u64 = 5 * 1024 * 1024;
const RELOAD_POLL_INTERVAL: Duration = Duration::from_millis(350);
const STATUS_WRITE_INTERVAL: Duration = Duration::from_secs(2);
const DECOY_VERIFY_INTERVAL: Duration = Duration::from_secs(15);
const STARTUP_INITIAL_SCAN_DELAY: Duration = Duration::from_secs(5);
const STARTUP_AUTO_SCAN_INTERVAL: Duration = Duration::from_secs(15 * 60);

static DAEMON_LOG_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
static CONSOLE_SHUTDOWN_FLAG: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Append a timestamped line to `path` (best-effort, rotating to `<path>.old` when `max_bytes` is reached).
fn append_log_line_to(path: &Path, max_bytes: u64, level: &str, message: &str) {
    if is_symlink_or_reparse(path) {
        return;
    }
    if let Ok(meta) = fs::metadata(path) {
        if meta.len() >= max_bytes {
            let rotated = path.with_extension("log.old");
            let _ = fs::remove_file(&rotated);
            let _ = fs::rename(path, &rotated);
        }
    }
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
        let ts = now_utc_iso8601();
        let pid = std::process::id();
        let _ = writeln!(file, "[{ts}] [PID {pid}] [{level}] {message}");
    }
}

/// Append a timestamped line to `C:\ProgramData\FYPOS\daemon.log` (best-effort, rotates at 5 MB).
fn log_daemon(level: &str, message: &str) {
    let _guard = DAEMON_LOG_LOCK.lock().ok();
    append_log_line_to(Path::new(DAEMON_LOG_PATH), DAEMON_LOG_MAX_BYTES, level, message);
}

/// On Windows release builds (`windows_subsystem = "windows"`), attach to the parent
/// terminal so `--dry-run`, `--console`, `--help`, and other CLI flags still print output
/// without opening a new console window when launched headless or from Task Scheduler.
#[cfg(windows)]
fn attach_parent_console_if_needed(args: &[String]) {
    let is_service = args.is_empty();
    let is_pure_daemon = args.iter().any(|a| a == "--daemon")
        && !args.iter().any(|a| a == "--dry-run" || a == "--console");
    if is_service || is_pure_daemon {
        return;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn AttachConsole(dw_process_id: u32) -> i32;
        fn GetStdHandle(n_std_handle: u32) -> isize;
        fn SetStdHandle(n_std_handle: u32, h_handle: isize) -> i32;
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *const std::ffi::c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: isize,
        ) -> isize;
    }

    const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
    const STD_INPUT_HANDLE: u32 = (-10i32) as u32;
    const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;
    const STD_ERROR_HANDLE: u32 = (-12i32) as u32;
    const INVALID_HANDLE: isize = -1;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const OPEN_EXISTING: u32 = 3;

    let is_valid = |h: isize| h != 0 && h != INVALID_HANDLE;
    let out_valid = unsafe { is_valid(GetStdHandle(STD_OUTPUT_HANDLE)) };
    let err_valid = unsafe { is_valid(GetStdHandle(STD_ERROR_HANDLE)) };
    let in_valid = unsafe { is_valid(GetStdHandle(STD_INPUT_HANDLE)) };
    if out_valid && err_valid && in_valid {
        return;
    }

    if unsafe { AttachConsole(ATTACH_PARENT_PROCESS) } == 0 {
        return;
    }

    if !out_valid || !err_valid {
        let conout: Vec<u16> = "CONOUT$\0".encode_utf16().collect();
        let h_out = unsafe {
            CreateFileW(
                conout.as_ptr(),
                GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                0,
            )
        };
        if is_valid(h_out) {
            if !out_valid {
                unsafe {
                    SetStdHandle(STD_OUTPUT_HANDLE, h_out);
                }
            }
            if !err_valid {
                unsafe {
                    SetStdHandle(STD_ERROR_HANDLE, h_out);
                }
            }
        }
    }
    if !in_valid {
        let conin: Vec<u16> = "CONIN$\0".encode_utf16().collect();
        let h_in = unsafe {
            CreateFileW(
                conin.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                0,
            )
        };
        if is_valid(h_in) {
            unsafe {
                SetStdHandle(STD_INPUT_HANDLE, h_in);
            }
        }
    }
}

#[cfg(not(windows))]
fn attach_parent_console_if_needed(_args: &[String]) {}

/// Named manual-reset Windows event allowing `--stop` (installer/uninstaller) to shut down
/// a running headless daemon gracefully so it stops its ETW session cleanly.
#[cfg(windows)]
struct ShutdownEventGuard(windows::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl ShutdownEventGuard {
    fn create() -> Option<Self> {
        use windows::core::PCWSTR;
        use windows::Win32::System::Threading::{CreateEventW, ResetEvent};

        let wide: Vec<u16> = SHUTDOWN_EVENT_NAME
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let handle = unsafe { CreateEventW(None, true, false, PCWSTR(wide.as_ptr())) }.ok()?;
        unsafe {
            let _ = ResetEvent(handle);
        }
        Some(Self(handle))
    }

    fn is_signaled(&self) -> bool {
        use windows::Win32::Foundation::WAIT_OBJECT_0;
        use windows::Win32::System::Threading::WaitForSingleObject;

        unsafe { WaitForSingleObject(self.0, 0) == WAIT_OBJECT_0 }
    }
}

#[cfg(windows)]
impl Drop for ShutdownEventGuard {
    fn drop(&mut self) {
        use windows::Win32::Foundation::CloseHandle;
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

#[cfg(not(windows))]
struct ShutdownEventGuard;

#[cfg(not(windows))]
impl ShutdownEventGuard {
    fn create() -> Option<Self> {
        Some(Self)
    }

    fn is_signaled(&self) -> bool {
        false
    }
}

#[cfg(windows)]
fn signal_shutdown_event() -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenEventW, SetEvent, SYNCHRONIZATION_ACCESS_RIGHTS,
    };

    const EVENT_MODIFY_STATE: u32 = 0x0002;
    let wide: Vec<u16> = SHUTDOWN_EVENT_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    match unsafe {
        OpenEventW(
            SYNCHRONIZATION_ACCESS_RIGHTS(EVENT_MODIFY_STATE),
            false,
            PCWSTR(wide.as_ptr()),
        )
    } {
        Ok(handle) => {
            let ok = unsafe { SetEvent(handle) }.is_ok();
            unsafe {
                let _ = CloseHandle(handle);
            }
            ok
        }
        Err(_) => false,
    }
}

#[cfg(not(windows))]
fn signal_shutdown_event() -> bool {
    false
}

/// Gracefully stop any running `fypos-daemon` instance and ensure the ETW session is stopped.
fn stop_running_daemon() -> Result<String> {
    let mut actions = Vec::new();
    let signalled = signal_shutdown_event();
    if signalled {
        actions.push("sent shutdown signal".to_string());
        let deadline = Instant::now() + Duration::from_secs(6);
        while is_live_daemon_running() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(150));
        }
    }

    if is_live_daemon_running() {
        let my_pid = std::process::id();
        let _ = silent_command("taskkill")
            .args([
                "/IM",
                "fypos-daemon.exe",
                "/F",
                "/FI",
                &format!("PID ne {my_pid}"),
            ])
            .output();
        actions.push("terminated remaining daemon process".to_string());
        let deadline = Instant::now() + Duration::from_secs(2);
        while is_live_daemon_running() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(150));
        }
    }

    match etw::stop_etw_session_by_name(etw::TRACE_SESSION_NAME) {
        Ok(()) => actions.push("stopped ETW session".to_string()),
        Err(err) => {
            log_daemon(
                "WARN",
                &format!("stop_etw_session_by_name failed during --stop: {err:#}"),
            );
            return Err(err);
        }
    }

    let _ = fs::remove_file(DAEMON_STATUS_PATH);
    let summary = if actions.is_empty() {
        "FYPOS daemon was not running.".to_string()
    } else {
        format!("Stopped FYPOS daemon ({}).", actions.join(", "))
    };
    log_daemon("INFO", &summary);
    Ok(summary)
}

/// Remove only unchanged, non-symlink files explicitly recorded in `decoys_manifest.json`.
/// Never requires `specs/decoys.toml` so uninstall works even if program files were modified
/// or missing, and never touches real user files or modified decoys.
fn remove_unmodified_manifest_decoys(manifest_path: &Path) -> Result<(usize, usize)> {
    let mut manifest = DecoyManifest::load(manifest_path).unwrap_or_default();
    if manifest.files.is_empty() {
        return Ok((0, 0));
    }
    let decoy_ids: Vec<String> = manifest
        .files
        .values()
        .map(|f| f.decoy_id.clone())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    let manager = DecoyManager::new(DecoySpec::default());
    let mut removed = 0usize;
    let mut skipped = 0usize;
    for id in decoy_ids {
        if let Ok(report) = manager.remove_decoy(&id, &mut manifest, false) {
            for o in report.outcomes {
                match o {
                    RemoveOutcome::Removed { .. } => removed += 1,
                    RemoveOutcome::SkippedModified { .. } => skipped += 1,
                    RemoveOutcome::AlreadyMissing { .. } => {}
                }
            }
        }
    }
    manifest.save(manifest_path)?;
    if manifest.files.is_empty() {
        let _ = fs::remove_file(DECOY_RESTORE_STATE_PATH);
    }
    Ok((removed, skipped))
}

#[cfg(windows)]
fn install_console_ctrl_handler() {
    #[link(name = "kernel32")]
    extern "system" {
        fn SetConsoleCtrlHandler(
            handler: Option<unsafe extern "system" fn(u32) -> i32>,
            add: i32,
        ) -> i32;
    }

    unsafe extern "system" fn handler(_ctrl_type: u32) -> i32 {
        CONSOLE_SHUTDOWN_FLAG.store(true, std::sync::atomic::Ordering::SeqCst);
        1
    }

    CONSOLE_SHUTDOWN_FLAG.store(false, std::sync::atomic::Ordering::SeqCst);
    unsafe {
        let _ = SetConsoleCtrlHandler(Some(handler), 1);
    }
}

#[cfg(not(windows))]
fn install_console_ctrl_handler() {
    CONSOLE_SHUTDOWN_FLAG.store(false, std::sync::atomic::Ordering::SeqCst);
}

/// Check whether a live `fypos-daemon` currently owns the single-instance mutex.
#[cfg(windows)]
fn is_live_daemon_running() -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{OpenMutexW, SYNCHRONIZATION_ACCESS_RIGHTS};

    const SYNCHRONIZE: u32 = 0x0010_0000;
    let wide: Vec<u16> = SINGLE_INSTANCE_MUTEX
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    match unsafe {
        OpenMutexW(
            SYNCHRONIZATION_ACCESS_RIGHTS(SYNCHRONIZE),
            false,
            PCWSTR(wide.as_ptr()),
        )
    } {
        Ok(h) => {
            unsafe {
                let _ = CloseHandle(h);
            }
            true
        }
        Err(_) => false,
    }
}

#[cfg(not(windows))]
fn is_live_daemon_running() -> bool {
    false
}

fn validate_decoy_cmd_id(id: &str) -> Result<String> {
    if id.is_empty()
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        anyhow::bail!("invalid decoy command id '{id}'");
    }
    Ok(id.to_string())
}

fn spec_with_custom_overrides(
    base: &DecoySpec,
    overrides: &std::collections::BTreeMap<String, String>,
) -> DecoySpec {
    let mut spec = base.clone();
    for entry in &mut spec.decoys {
        if let Some(custom) = overrides.get(&entry.id) {
            let trimmed = custom.trim();
            if trimmed.is_empty() {
                continue;
            }
            if entry.files.len() == 1 {
                entry.files[0].path = trimmed.to_string();
            } else {
                for f in &mut entry.files {
                    if let Some(name) = Path::new(&f.path).file_name() {
                        f.path = Path::new(trimmed).join(name).to_string_lossy().to_string();
                    }
                }
            }
        }
    }
    spec
}

/// Verify every tracked decoy inside `fypos-daemon` and persist `decoy_status.json`
/// (including `existing_untracked_paths` so `fypos-ui` never calls `exists()` on decoy paths).
fn verify_all_decoys_to_status(
    manifest: &DecoyManifest,
    spec: &DecoySpec,
    path_ctx: &PathContext,
    status_path: &Path,
) -> Result<DecoyStatusSnapshot> {
    let manager = DecoyManager::new(spec.clone());
    let now = now_utc_iso8601();
    let mut ids: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for pf in manifest.files.values() {
        ids.insert(pf.decoy_id.clone());
    }
    let mut entries = std::collections::BTreeMap::new();
    for id in ids {
        let report = manager.verify_decoy(&id, manifest);
        let mut verified = 0usize;
        let mut modified = 0usize;
        let mut missing = 0usize;
        for o in &report.outcomes {
            match o {
                VerifyOutcome::Verified { .. } => verified += 1,
                VerifyOutcome::Modified { .. } => modified += 1,
                VerifyOutcome::Missing { .. } => missing += 1,
            }
        }
        entries.insert(
            id.clone(),
            DecoyEntryStatus {
                decoy_id: id,
                verified,
                modified,
                missing,
                verified_at: now.clone(),
            },
        );
    }

    // Record candidate decoy paths that already exist as real user files OR are LevelDB-managed
    // names inside a real app's LevelDB directory (checked only by daemon).
    let mut existing_untracked = std::collections::BTreeSet::new();
    let mut protected_leveldb = std::collections::BTreeSet::new();
    for det in manager.detect_all(path_ctx) {
        for f in det.resolved_files {
            if manifest.get_by_path(&f.path).is_some() {
                continue;
            }
            let norm = f.path.to_string_lossy().to_ascii_lowercase();
            if f.path.exists() {
                existing_untracked.insert(norm);
            } else if is_unsafe_leveldb_decoy_path(&f.path, manifest) {
                protected_leveldb.insert(norm);
            }
        }
    }

    let snapshot = DecoyStatusSnapshot {
        updated_at: now,
        entries,
        existing_untracked_paths: existing_untracked.into_iter().collect(),
        protected_leveldb_paths: protected_leveldb.into_iter().collect(),
    };
    snapshot.save(status_path)?;
    Ok(snapshot)
}

/// Execute a [`DecoyCommandEnvelope`] inside the calling daemon process (self-exempt by PID).
fn execute_decoy_command(
    envelope: &DecoyCommandEnvelope,
    manifest_path: &Path,
    status_path: &Path,
    path_ctx: &PathContext,
) -> DecoyCommandResult {
    let run = || -> Result<String> {
        let spec_path = resolve_spec_path("decoys.toml")?;
        let base_spec = DecoySpec::load(&spec_path)?;
        let effective_spec = spec_with_custom_overrides(&base_spec, &envelope.custom_decoy_paths);
        let manager = DecoyManager::new(effective_spec.clone());
        let mut manifest = DecoyManifest::load(manifest_path).unwrap_or_default();

        let msg = match &envelope.command {
            DecoyCommand::Plant { decoy_id } => {
                let report = manager.plant_decoy(decoy_id, path_ctx, &mut manifest)?;
                manifest.save(manifest_path)?;
                let planted = report
                    .outcomes
                    .iter()
                    .filter(|o| matches!(o, PlantFileOutcome::Planted { .. }))
                    .count();
                let skipped = report
                    .outcomes
                    .iter()
                    .filter(|o| {
                        matches!(
                            o,
                            PlantFileOutcome::SkippedExisting { .. }
                                | PlantFileOutcome::SkippedProtectedLevelDb { .. }
                        )
                    })
                    .count();
                format!("Armed '{decoy_id}': created {planted} file(s), skipped {skipped} existing/protected file(s).")
            }
            DecoyCommand::ArmRecommended { decoy_ids } => {
                let mut planted = 0usize;
                let mut skipped = 0usize;
                for id in decoy_ids {
                    if let Ok(report) = manager.plant_decoy(id, path_ctx, &mut manifest) {
                        for o in report.outcomes {
                            match o {
                                PlantFileOutcome::Planted { .. } => planted += 1,
                                PlantFileOutcome::SkippedExisting { .. }
                                | PlantFileOutcome::SkippedProtectedLevelDb { .. } => skipped += 1,
                                PlantFileOutcome::AlreadyPlanted { .. } => {}
                            }
                        }
                    }
                }
                manifest.save(manifest_path)?;
                format!("Armed recommended decoys: created {planted} file(s), skipped {skipped} existing/protected file(s).")
            }
            DecoyCommand::Remove { decoy_id, force } => {
                let report = manager.remove_decoy(decoy_id, &mut manifest, *force)?;
                manifest.save(manifest_path)?;
                if manifest.files_for_decoy(decoy_id).is_empty() {
                    if let Ok(mut rs) = DecoyRestoreState::load(DECOY_RESTORE_STATE_PATH) {
                        if rs.clear_decoy(decoy_id) {
                            let _ = rs.save(DECOY_RESTORE_STATE_PATH);
                        }
                    }
                }
                let removed = report
                    .outcomes
                    .iter()
                    .filter(|o| matches!(o, RemoveOutcome::Removed { .. }))
                    .count();
                let skipped = report
                    .outcomes
                    .iter()
                    .filter(|o| matches!(o, RemoveOutcome::SkippedModified { .. }))
                    .count();
                format!("Removed '{decoy_id}': removed {removed} file(s), skipped {skipped} modified file(s).")
            }
            DecoyCommand::RemoveAll { decoy_ids } => {
                let mut removed = 0usize;
                let mut skipped = 0usize;
                let mut rs = DecoyRestoreState::load(DECOY_RESTORE_STATE_PATH).unwrap_or_default();
                let mut rs_dirty = false;
                for id in decoy_ids {
                    if let Ok(report) = manager.remove_decoy(id, &mut manifest, false) {
                        for o in report.outcomes {
                            match o {
                                RemoveOutcome::Removed { .. } => removed += 1,
                                RemoveOutcome::SkippedModified { .. } => skipped += 1,
                                RemoveOutcome::AlreadyMissing { .. } => {}
                            }
                        }
                    }
                    if manifest.files_for_decoy(id).is_empty() && rs.clear_decoy(id) {
                        rs_dirty = true;
                    }
                }
                manifest.save(manifest_path)?;
                if rs_dirty {
                    let _ = rs.save(DECOY_RESTORE_STATE_PATH);
                }
                format!("Removed {removed} decoy file(s); skipped {skipped} modified file(s).")
            }
            DecoyCommand::ResetRestoreAndPlant { decoy_id } => {
                if let Ok(mut rs) = DecoyRestoreState::load(DECOY_RESTORE_STATE_PATH) {
                    if rs.clear_decoy(decoy_id) {
                        let _ = rs.save(DECOY_RESTORE_STATE_PATH);
                    }
                }
                let report = manager.plant_decoy(decoy_id, path_ctx, &mut manifest)?;
                manifest.save(manifest_path)?;
                let planted = report
                    .outcomes
                    .iter()
                    .filter(|o| matches!(o, PlantFileOutcome::Planted { .. }))
                    .count();
                let skipped = report
                    .outcomes
                    .iter()
                    .filter(|o| {
                        matches!(
                            o,
                            PlantFileOutcome::SkippedExisting { .. }
                                | PlantFileOutcome::SkippedProtectedLevelDb { .. }
                        )
                    })
                    .count();
                format!("Restored and kept '{decoy_id}' armed: created {planted} file(s), skipped {skipped} existing/protected file(s).")
            }
            DecoyCommand::VerifyAll => {
                let snap =
                    verify_all_decoys_to_status(&manifest, &effective_spec, path_ctx, status_path)?;
                return Ok(format!(
                    "Verified {} armed decoy group(s).",
                    snap.entries.len()
                ));
            }
        };

        verify_all_decoys_to_status(&manifest, &effective_spec, path_ctx, status_path)?;
        Ok(msg)
    };

    match run() {
        Ok(message) => DecoyCommandResult {
            id: envelope.id.clone(),
            ok: true,
            message,
        },
        Err(err) => DecoyCommandResult {
            id: envelope.id.clone(),
            ok: false,
            message: format!("{err:#}"),
        },
    }
}

/// Process any queued `*.cmd.json` files inside the live daemon's own PID.
fn process_pending_decoy_commands(
    cmd_dir: &Path,
    manifest_path: &Path,
    status_path: &Path,
    path_ctx: &PathContext,
) -> bool {
    let Ok(entries) = fs::read_dir(cmd_dir) else {
        return false;
    };
    let mut processed = false;
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.ends_with(".cmd.json") || is_symlink_or_reparse(&path) {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(envelope) = serde_json::from_str::<DecoyCommandEnvelope>(&raw) else {
            let _ = fs::remove_file(&path);
            continue;
        };
        let Ok(safe_id) = validate_decoy_cmd_id(&envelope.id) else {
            let _ = fs::remove_file(&path);
            continue;
        };
        let result = execute_decoy_command(&envelope, manifest_path, status_path, path_ctx);
        let res_path = cmd_dir.join(format!("{safe_id}.result.json"));
        if let Ok(json) = serde_json::to_string_pretty(&result) {
            let tmp = cmd_dir.join(format!("{safe_id}.result.json.tmp"));
            if fs::write(&tmp, &json).is_ok() && fs::rename(&tmp, &res_path).is_err() {
                let _ = fs::write(&res_path, &json);
                let _ = fs::remove_file(&tmp);
            }
        }
        let _ = fs::remove_file(&path);
        processed = true;
    }
    processed
}

/// Forward a decoy command to the running daemon (so this helper PID never touches decoys),
/// or execute directly only when no live daemon holds the singleton mutex.
fn handle_decoy_cmd_cli(envelope: DecoyCommandEnvelope) -> Result<()> {
    let safe_id = validate_decoy_cmd_id(&envelope.id)?;
    Config::ensure_data_dirs()?;

    if is_live_daemon_running() {
        let cmd_dir = Path::new(DECOY_COMMANDS_DIR);
        let cmd_path = cmd_dir.join(format!("{safe_id}.cmd.json"));
        let res_path = cmd_dir.join(format!("{safe_id}.result.json"));
        let json = serde_json::to_vec_pretty(&envelope)?;
        let tmp = cmd_dir.join(format!("{safe_id}.cmd.json.tmp"));
        fs::write(&tmp, &json)?;
        if fs::rename(&tmp, &cmd_path).is_err() {
            fs::write(&cmd_path, &json)?;
            let _ = fs::remove_file(&tmp);
        }
        lock_down_data_dir(DATA_DIR)?;

        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            if res_path.exists() && !is_symlink_or_reparse(&res_path) {
                let raw = fs::read_to_string(&res_path)?;
                let _ = fs::remove_file(&res_path);
                let result: DecoyCommandResult = serde_json::from_str(&raw)?;
                if result.ok {
                    eprintln!("{}", result.message);
                    return Ok(());
                }
                anyhow::bail!("{}", result.message);
            }
            std::thread::sleep(Duration::from_millis(120));
        }
        let _ = fs::remove_file(&cmd_path);
        anyhow::bail!("timed out waiting for live FYPOS daemon to execute decoy command");
    }

    let result = execute_decoy_command(
        &envelope,
        Path::new(DECOY_MANIFEST_PATH),
        Path::new(DECOY_STATUS_PATH),
        &PathContext::from_system(),
    );
    lock_down_data_dir(DATA_DIR)?;
    if result.ok {
        eprintln!("{}", result.message);
        Ok(())
    } else {
        anyhow::bail!("{}", result.message);
    }
}

/// Holds the global named mutex ensuring only one live `fypos-daemon` instance runs.
#[cfg(windows)]
struct SingleInstanceGuard(windows::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl SingleInstanceGuard {
    fn acquire(name: &str) -> Result<Self> {
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
        use windows::Win32::System::Threading::CreateMutexW;

        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let handle = unsafe { CreateMutexW(None, false, PCWSTR(wide.as_ptr())) }
            .with_context(|| format!("CreateMutexW failed for {name}"))?;
        let last_err = unsafe { GetLastError() };
        if last_err == ERROR_ALREADY_EXISTS {
            unsafe {
                let _ = CloseHandle(handle);
            }
            anyhow::bail!("FYPOS daemon is already running.");
        }
        Ok(Self(handle))
    }
}

#[cfg(windows)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        use windows::Win32::Foundation::CloseHandle;
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

#[cfg(not(windows))]
struct SingleInstanceGuard;

#[cfg(not(windows))]
impl SingleInstanceGuard {
    fn acquire(_name: &str) -> Result<Self> {
        Ok(Self)
    }
}

fn ensure_admin(action: &str) -> Result<()> {
    if cfg!(windows) && !is_current_process_elevated() {
        anyhow::bail!("administrator privileges are required for {action}");
    }
    Ok(())
}

fn decode_hex_json<T: serde::de::DeserializeOwned>(hex_str: &str, label: &str) -> Result<T> {
    let bytes =
        decode_hex_bytes(hex_str).with_context(|| format!("invalid hex payload for {label}"))?;
    serde_json::from_slice(&bytes).with_context(|| format!("invalid JSON payload for {label}"))
}

fn decode_hex_bytes(hex_str: &str) -> Result<Vec<u8>> {
    let s = hex_str.trim();
    if !s.len().is_multiple_of(2) {
        anyhow::bail!("hex string has odd length");
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for pair in bytes.as_chunks::<2>().0 {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| anyhow::anyhow!("invalid hex digit"))?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| anyhow::anyhow!("invalid hex digit"))?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

fn validate_quarantine_filename(name: &str) -> Result<PathBuf> {
    let p = Path::new(name);
    let mut comps = p.components();
    let Some(Component::Normal(file)) = comps.next() else {
        anyhow::bail!("invalid quarantine filename '{name}'");
    };
    if comps.next().is_some() {
        anyhow::bail!("quarantine filename must not contain path separators: '{name}'");
    }
    let file_str = file.to_string_lossy();
    if !file_str.ends_with(".quarantined") {
        anyhow::bail!("quarantine filename must end with .quarantined: '{name}'");
    }
    Ok(PathBuf::from(QUARANTINE_DIR).join(file))
}

fn read_verified_temp_json<T: serde::de::DeserializeOwned>(
    src_path: &Path,
    expected_sha256: &str,
    label: &str,
) -> Result<T> {
    if is_symlink_or_reparse(src_path) {
        anyhow::bail!(
            "refusing to read symlink/reparse point {}",
            src_path.display()
        );
    }
    if !is_valid_sha256_hex(expected_sha256) {
        anyhow::bail!("invalid expected SHA-256 digest for {label}");
    }
    let bytes = fs::read(src_path)
        .with_context(|| format!("failed to read {label} from {}", src_path.display()))?;
    let actual_sha = sha256_hex(&bytes);
    if actual_sha != expected_sha256.trim().to_ascii_lowercase() {
        anyhow::bail!(
            "{label} SHA-256 mismatch (expected {expected_sha256}, got {actual_sha}); file may have been swapped before elevated read"
        );
    }
    let parsed = serde_json::from_slice(&bytes)
        .with_context(|| format!("invalid JSON for {label} in {}", src_path.display()))?;
    let temp_dir = std::env::temp_dir();
    if src_path.starts_with(&temp_dir) {
        let _ = fs::remove_file(src_path);
    }
    Ok(parsed)
}

/// Persist an `AlwaysAllowRequest` atomically to `config_path` and `log_store`,
/// rolling back `config_path` if appending the `Trusted` event fails so neither file is
/// left half-applied.
fn apply_always_allow_state(
    req: &AlwaysAllowRequest,
    config_path: &Path,
    log_store: &LogStore,
) -> Result<()> {
    if !looks_like_absolute_windows_path(&req.exe_path) {
        anyhow::bail!("exe_path must be a concrete absolute Windows path");
    }
    if !is_valid_sha256_hex(&req.sha256) {
        anyhow::bail!("sha256 must be a valid 64-character hex digest");
    }
    let normalized_sha = req.sha256.trim().to_ascii_lowercase();
    let exe_path = Path::new(&req.exe_path);
    if exe_path.exists() {
        let actual = sha256_file(exe_path)
            .with_context(|| format!("failed to verify SHA-256 of {}", exe_path.display()))?;
        if actual != normalized_sha {
            anyhow::bail!(
                "file changed since confirmation (expected {normalized_sha}, got {actual}); aborting Always allow"
            );
        }
    }

    let previous_raw = if config_path.exists() {
        Some(fs::read(config_path).with_context(|| {
            format!(
                "failed to read existing config at {}",
                config_path.display()
            )
        })?)
    } else {
        None
    };

    let mut cfg = Config::load(config_path)?;
    cfg.allow_program_at(
        req.exe_path.clone(),
        normalized_sha.clone(),
        Some(now_utc_iso8601()),
    );
    cfg.save(config_path)?;

    let process_name = if req.process_name.trim().is_empty() {
        exe_path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| req.exe_path.clone())
    } else {
        req.process_name.clone()
    };
    let trust_record = EventRecord {
        timestamp: now_utc_iso8601(),
        file_path: req.exe_path.clone(),
        sha256: Some(normalized_sha),
        parent_process: None,
        command_line: None,
        decoy_touched: req.decoy_touched.clone(),
        action: EventAction::Trusted,
        pid: req.pid,
        process_start_time: req.process_start_time,
        process_name,
    };

    if let Err(err) = log_store.append(&trust_record) {
        // Roll back config.toml so Always allow is never half-applied.
        match previous_raw {
            Some(bytes) => {
                let _ = fs::write(config_path, bytes);
            }
            None => {
                let _ = fs::remove_file(config_path);
            }
        }
        return Err(err).context("failed to append Trusted event; rolled back config.toml");
    }
    Ok(())
}

/// Restrict `--append-event-hex` to only the event types the UI legitimately records.
fn validate_ui_appended_event(event: &EventRecord) -> Result<()> {
    if event.action != EventAction::Trusted {
        anyhow::bail!(
            "UI helper may only append 'trusted' events (rejected {:?})",
            event.action
        );
    }
    if !can_always_allow_event(event) {
        anyhow::bail!("'trusted' event must include a concrete absolute path and valid SHA-256");
    }
    Ok(())
}

fn validate_startup_backup_id(id: &str) -> Result<PathBuf> {
    if id.is_empty()
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        || id.contains("..")
    {
        anyhow::bail!("invalid startup backup id '{id}'");
    }
    Ok(PathBuf::from(STARTUP_BACKUP_DIR).join(format!("{id}.json")))
}

/// Restore a quarantined file ONLY to the daemon-recorded `original_path`, never overwriting.
fn restore_quarantine_from_metadata(quarantined_path: &Path) -> Result<PathBuf> {
    if is_symlink_or_reparse(quarantined_path) {
        anyhow::bail!(
            "refusing to restore symlink/reparse point {}",
            quarantined_path.display()
        );
    }
    let meta_path = quarantine_meta_path(quarantined_path);
    if is_symlink_or_reparse(&meta_path) {
        anyhow::bail!(
            "refusing to read symlink/reparse metadata {}",
            meta_path.display()
        );
    }
    let meta = QuarantineMetadata::load(&meta_path).with_context(|| {
        format!(
            "missing or invalid daemon quarantine metadata at {} (cannot restore without recorded original path)",
            meta_path.display()
        )
    })?;
    if !looks_like_absolute_windows_path(&meta.original_path) {
        anyhow::bail!(
            "recorded original path is not an absolute Windows path: '{}'",
            meta.original_path
        );
    }
    let dest = PathBuf::from(&meta.original_path);
    if is_symlink_or_reparse(&dest) {
        anyhow::bail!(
            "refusing to restore over symlink/reparse point {}",
            dest.display()
        );
    }
    if dest.exists() {
        anyhow::bail!(
            "refusing to overwrite existing file at original path {}",
            dest.display()
        );
    }
    let bytes = fs::read(quarantined_path)
        .with_context(|| format!("failed to read {}", quarantined_path.display()))?;
    if let Some(expected) = meta.sha256.as_deref() {
        let actual = sha256_hex(&bytes);
        if actual != expected.trim().to_ascii_lowercase() {
            anyhow::bail!(
                "quarantined file SHA-256 mismatch (expected {expected}, got {actual}); aborting restore"
            );
        }
    }
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create restore directory {}", parent.display()))?;
    }
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&dest)
        .with_context(|| format!("refusing to overwrite or open {}", dest.display()))?;
    out.write_all(&bytes)
        .with_context(|| format!("failed to write restored file {}", dest.display()))?;
    drop(out);

    fs::remove_file(quarantined_path).with_context(|| {
        format!(
            "restored file, but failed to remove {}",
            quarantined_path.display()
        )
    })?;
    let _ = fs::remove_file(&meta_path);
    Ok(dest)
}

#[cfg(windows)]
windows_service::define_windows_service!(ffi_service_main, service_main);

fn extract_error_file_arg(raw_args: &[String]) -> (Option<PathBuf>, Vec<String>) {
    if raw_args.first().map(String::as_str) == Some("--error-file") && raw_args.len() >= 2 {
        return (Some(PathBuf::from(&raw_args[1])), raw_args[2..].to_vec());
    }
    (None, raw_args.to_vec())
}

fn write_error_file(path: &Path, err_msg: &str) {
    if fypos_core::validate_error_file_path(path, &std::env::temp_dir()).is_err() {
        return;
    }
    let capped: String = err_msg.chars().take(4096).collect();
    if let Ok(mut file) = OpenOptions::new().write(true).create_new(true).open(path) {
        let _ = file.write_all(capped.as_bytes());
    }
}

fn main() -> Result<()> {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let (error_file, args) = extract_error_file_arg(&raw_args);
    attach_parent_console_if_needed(&args);
    let res = dispatch_cli(&args);
    if let Err(ref err) = res {
        log_daemon("ERROR", &format!("{err:#}"));
        if let Some(ref path) = error_file {
            write_error_file(path, &format!("{err:#}"));
        }
    }
    res
}

fn dispatch_cli(args: &[String]) -> Result<()> {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("FYPOS daemon v{}", env!("CARGO_PKG_VERSION"));
        println!("Usage: fypos-daemon.exe [FLAG]");
        println!("  --daemon              Run headless background monitor (no window)");
        println!("  --dry-run             Run in dry-run mode (log 'would freeze' only)");
        println!("  --console             Run interactively in current terminal");
        println!("  --stop                Stop the running daemon and ETW session");
        println!("  --test-fire           Run harmless responder self-check");
        println!("  --emergency-resume    Resume all frozen processes and clear firewall rules");
        println!("  --uninstall-autostart Remove scheduled task and legacy Windows service");
        println!("  --uninstall-all       Remove unchanged planted decoys and autostart entries");
        println!("  --version, -V         Print version");
        return Ok(());
    }

    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("fypos-daemon {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    if args.iter().any(|a| a == "--stop") {
        ensure_admin("--stop")?;
        let summary = stop_running_daemon()?;
        eprintln!("{summary}");
        return Ok(());
    }

    if args.first().map(String::as_str) == Some("--test-fire-child") {
        let target = args
            .get(1)
            .context("--test-fire-child requires a target file path")?;
        return run_test_fire_child(target);
    }

    if args.iter().any(|a| a == "--emergency-resume") {
        ensure_admin("--emergency-resume")?;
        return run_emergency_resume();
    }

    if args.first().map(String::as_str) == Some("--test-fire-to-file") {
        let out_path = PathBuf::from(
            args.get(1)
                .context("--test-fire-to-file requires <output_path>")?,
        );
        if is_symlink_or_reparse(&out_path) {
            anyhow::bail!(
                "refusing to write symlink/reparse point {}",
                out_path.display()
            );
        }
        let report = run_test_fire_collect()?;
        fs::write(&out_path, &report).with_context(|| {
            format!("failed to write test-fire report to {}", out_path.display())
        })?;
        return Ok(());
    }

    if args.iter().any(|a| a == "--test-fire") {
        return run_test_fire();
    }

    if matches!(
        args.first().map(String::as_str),
        Some("--resume-pid") | Some("--allow-once")
    ) {
        ensure_admin("--allow-once")?;
        let pid: u32 = args
            .get(1)
            .context("--allow-once requires <pid> <exe_path> [start_time] [decoy]")?
            .parse()
            .context("invalid PID")?;
        let exe_path = args
            .get(2)
            .context("--allow-once requires <pid> <exe_path> [start_time] [decoy]")?;
        let start_time: Option<u64> = args.get(3).and_then(|s| {
            if s == "0" || s.is_empty() {
                None
            } else {
                s.parse().ok()
            }
        });
        let decoy = args.get(4).map(String::as_str).unwrap_or("unknown");
        Config::ensure_data_dirs()?;
        let log_store = LogStore::new(EVENTS_LOG_PATH);
        let outcome =
            responder::resume_process_verified(pid, exe_path, start_time, decoy, &log_store)?;
        lock_down_data_dir(DATA_DIR)?;
        match outcome {
            responder::ResumeVerifiedOutcome::Resumed { firewall_removed } => {
                let msg = format!(
                    "Allowed once: resumed PID {pid} ({exe_path}) and verified running. Firewall rule removed: {firewall_removed}."
                );
                log_daemon("INFO", &msg);
                eprintln!("{msg}");
            }
            responder::ResumeVerifiedOutcome::AlreadyExited => {
                let msg = format!(
                    "Process already exited (PID {pid}, {exe_path}); marked as ended."
                );
                log_daemon("INFO", &msg);
                eprintln!("[INFO] {msg}");
            }
        }
        return Ok(());
    }

    if args.first().map(String::as_str) == Some("--quarantine-pid") {
        ensure_admin("--quarantine-pid")?;
        let pid: u32 = args
            .get(1)
            .context("--quarantine-pid requires <pid> <exe_path> <decoy> [start_time]")?
            .parse()
            .context("invalid PID")?;
        let exe_path = args
            .get(2)
            .context("--quarantine-pid requires <pid> <exe_path> <decoy> [start_time]")?;
        let decoy = args.get(3).map(String::as_str).unwrap_or("unknown");
        let start_time: Option<u64> = args.get(4).and_then(|s| {
            if s == "0" || s.is_empty() {
                None
            } else {
                s.parse().ok()
            }
        });
        Config::ensure_data_dirs()?;
        let log_store = LogStore::new(EVENTS_LOG_PATH);
        let dest = responder::terminate_and_quarantine_verified(
            pid,
            std::path::Path::new(exe_path),
            start_time,
            std::path::Path::new(QUARANTINE_DIR),
            decoy,
            &log_store,
        )?;
        lock_down_data_dir(DATA_DIR)?;
        eprintln!("Quarantined PID {pid} to {}", dest.display());
        return Ok(());
    }

    if args.first().map(String::as_str) == Some("--unblock-exe") {
        ensure_admin("--unblock-exe")?;
        let exe_path = args.get(1).context("--unblock-exe requires <exe_path>")?;
        responder::unblock_executable_outbound(exe_path)?;
        eprintln!("Removed outbound firewall block rule for {exe_path}");
        return Ok(());
    }

    if args.first().map(String::as_str) == Some("--always-allow-hex") {
        ensure_admin("--always-allow-hex")?;
        let hex_payload = args
            .get(1)
            .context("--always-allow-hex requires a hex-encoded JSON AlwaysAllowRequest")?;
        let req: AlwaysAllowRequest = decode_hex_json(hex_payload, "AlwaysAllowRequest")?;
        if !looks_like_absolute_windows_path(&req.exe_path) {
            anyhow::bail!("exe_path must be a concrete absolute Windows path");
        }
        if !is_valid_sha256_hex(&req.sha256) {
            anyhow::bail!("sha256 must be a valid 64-character hex digest");
        }
        let normalized_sha = req.sha256.trim().to_ascii_lowercase();
        let exe_path = Path::new(&req.exe_path);
        if exe_path.exists() {
            let actual = sha256_file(exe_path)
                .with_context(|| format!("failed to verify SHA-256 of {}", exe_path.display()))?;
            if actual != normalized_sha {
                anyhow::bail!(
                    "file changed since confirmation (expected {normalized_sha}, got {actual}); aborting Always allow"
                );
            }
        }
        Config::ensure_data_dirs()?;
        let log_store = LogStore::new(EVENTS_LOG_PATH);
        if req.resume_live && req.pid > 0 {
            if responder::is_pid_exited(req.pid) {
                log_daemon(
                    "INFO",
                    &format!(
                        "Process already exited (PID {}, {}); skipping resume and completing Always allow.",
                        req.pid, req.exe_path
                    ),
                );
            } else {
                let info = responder::resolve_process_info(req.pid);
                if !responder::pid_matches_expected_path(info.exe_path.as_deref(), &req.exe_path) {
                    if responder::is_pid_exited(req.pid) {
                        log_daemon(
                            "INFO",
                            &format!(
                                "Process already exited (PID {}, {}); skipping resume and completing Always allow.",
                                req.pid, req.exe_path
                            ),
                        );
                    } else {
                        anyhow::bail!(
                            "PID {} no longer matches '{}'; refusing to resume",
                            req.pid,
                            req.exe_path
                        );
                    }
                } else if let Some(expected_start) = req.process_start_time {
                    if info.creation_time != Some(expected_start) {
                        if responder::is_pid_exited(req.pid) {
                            log_daemon(
                                "INFO",
                                &format!(
                                    "Process already exited (PID {}, {}); skipping resume and completing Always allow.",
                                    req.pid, req.exe_path
                                ),
                            );
                        } else {
                            anyhow::bail!(
                                "PID {} start time changed; refusing to resume",
                                req.pid
                            );
                        }
                    } else {
                        responder::resume_process(req.pid)?;
                        if !fypos_core::is_process_alive_matching(
                            req.pid,
                            &req.exe_path,
                            req.process_start_time,
                        ) && !responder::is_pid_exited(req.pid)
                        {
                            anyhow::bail!(
                                "PID {} is no longer running after resume attempt",
                                req.pid
                            );
                        }
                    }
                } else {
                    responder::resume_process(req.pid)?;
                    if !fypos_core::is_process_alive_matching(
                        req.pid,
                        &req.exe_path,
                        req.process_start_time,
                    ) && !responder::is_pid_exited(req.pid)
                    {
                        anyhow::bail!("PID {} is no longer running after resume attempt", req.pid);
                    }
                }
            }
        }
        apply_always_allow_state(&req, Path::new(CONFIG_PATH), &log_store)?;
        // Remove firewall rule only after config.toml and events.jsonl both succeeded
        // (best-effort because log-only events may have no firewall rule).
        let _ = responder::unblock_executable_outbound(&req.exe_path);
        lock_down_data_dir(DATA_DIR)?;
        eprintln!(
            "Always allowed '{}' (path + SHA-256). If it updates, allow it again.",
            req.exe_path
        );
        return Ok(());
    }

    if args.first().map(String::as_str) == Some("--decoy-cmd-hex") {
        ensure_admin("--decoy-cmd-hex")?;
        let hex_payload = args
            .get(1)
            .context("--decoy-cmd-hex requires a hex-encoded JSON DecoyCommandEnvelope")?;
        let envelope: DecoyCommandEnvelope = decode_hex_json(hex_payload, "DecoyCommandEnvelope")?;
        return handle_decoy_cmd_cli(envelope);
    }

    if args.first().map(String::as_str) == Some("--decoy-cmd-file") {
        ensure_admin("--decoy-cmd-file")?;
        let src_path = PathBuf::from(
            args.get(1)
                .context("--decoy-cmd-file requires <json_path> <expected_sha256>")?,
        );
        let expected_sha = args
            .get(2)
            .context("--decoy-cmd-file requires <json_path> <expected_sha256>")?;
        let envelope: DecoyCommandEnvelope =
            read_verified_temp_json(&src_path, expected_sha, "DecoyCommandEnvelope")?;
        return handle_decoy_cmd_cli(envelope);
    }

    if args.first().map(String::as_str) == Some("--lock-data-dir") {
        ensure_admin("--lock-data-dir")?;
        Config::ensure_data_dirs_locked()?;
        eprintln!("Locked down {DATA_DIR} permissions (SYSTEM/Administrators write, Users read).");
        return Ok(());
    }

    if args.first().map(String::as_str) == Some("--save-config-hex") {
        ensure_admin("--save-config-hex")?;
        let hex_payload = args
            .get(1)
            .context("--save-config-hex requires a hex-encoded JSON Config")?;
        let cfg: Config = decode_hex_json(hex_payload, "Config")?;
        Config::ensure_data_dirs()?;
        cfg.save(CONFIG_PATH)?;
        lock_down_data_dir(DATA_DIR)?;
        eprintln!("Saved {CONFIG_PATH}.");
        return Ok(());
    }

    if args.first().map(String::as_str) == Some("--save-manifest") {
        ensure_admin("--save-manifest")?;
        let src_path = PathBuf::from(
            args.get(1)
                .context("--save-manifest requires <manifest_json_path> <expected_sha256>")?,
        );
        let expected_sha = args
            .get(2)
            .context("--save-manifest requires <manifest_json_path> <expected_sha256>")?;
        let manifest: DecoyManifest =
            read_verified_temp_json(&src_path, expected_sha, "DecoyManifest")?;
        Config::ensure_data_dirs()?;
        manifest.save(DECOY_MANIFEST_PATH)?;
        lock_down_data_dir(DATA_DIR)?;
        eprintln!("Saved {DECOY_MANIFEST_PATH}.");
        return Ok(());
    }

    if args.first().map(String::as_str) == Some("--append-event-hex") {
        ensure_admin("--append-event-hex")?;
        let hex_payload = args
            .get(1)
            .context("--append-event-hex requires a hex-encoded JSON EventRecord")?;
        let event: EventRecord = decode_hex_json(hex_payload, "EventRecord")?;
        validate_ui_appended_event(&event)?;
        Config::ensure_data_dirs()?;
        LogStore::new(EVENTS_LOG_PATH).append(&event)?;
        lock_down_data_dir(DATA_DIR)?;
        eprintln!("Appended event to {EVENTS_LOG_PATH}.");
        return Ok(());
    }

    if args.first().map(String::as_str) == Some("--save-startup-baseline") {
        ensure_admin("--save-startup-baseline")?;
        let src_path = PathBuf::from(
            args.get(1)
                .context("--save-startup-baseline requires <json_path> <expected_sha256>")?,
        );
        let expected_sha = args
            .get(2)
            .context("--save-startup-baseline requires <json_path> <expected_sha256>")?;
        let baseline: StartupBaseline =
            read_verified_temp_json(&src_path, expected_sha, "StartupBaseline")?;
        Config::ensure_data_dirs()?;
        baseline.save(STARTUP_BASELINE_PATH)?;
        lock_down_data_dir(DATA_DIR)?;
        eprintln!("Saved {STARTUP_BASELINE_PATH}.");
        return Ok(());
    }

    if args.first().map(String::as_str) == Some("--save-startup-scan") {
        ensure_admin("--save-startup-scan")?;
        let src_path = PathBuf::from(
            args.get(1)
                .context("--save-startup-scan requires <json_path> <expected_sha256>")?,
        );
        let expected_sha = args
            .get(2)
            .context("--save-startup-scan requires <json_path> <expected_sha256>")?;
        let bundle: StartupScanBundle =
            read_verified_temp_json(&src_path, expected_sha, "StartupScanBundle")?;
        Config::ensure_data_dirs()?;
        bundle.baseline.save(STARTUP_BASELINE_PATH)?;
        bundle.diff.save(STARTUP_DIFF_PATH)?;
        lock_down_data_dir(DATA_DIR)?;
        eprintln!("Saved startup baseline and diff.");
        return Ok(());
    }

    if args.first().map(String::as_str) == Some("--scan-startup-and-save") {
        ensure_admin("--scan-startup-and-save")?;
        let src_path = PathBuf::from(
            args.get(1)
                .context("--scan-startup-and-save requires <json_path> <expected_sha256>")?,
        );
        let expected_sha = args
            .get(2)
            .context("--scan-startup-and-save requires <json_path> <expected_sha256>")?;
        let req: StartupScanRequest =
            read_verified_temp_json(&src_path, expected_sha, "StartupScanRequest")?;
        // Keep current-user entries and user path vars tied to the logged-in user, while
        // scanning machine-wide Registry keys, ProgramData Startup, and System32\Tasks elevated.
        let mut scan_ctx = PathContext::from_system();
        for (k, v) in &req.user_env {
            scan_ctx.set_var(k, v);
        }
        let (machine_entries, unreadable_tasks) = scan_machine_startup_with_stats(&scan_ctx);
        let current = merge_startup_scans(req.user_entries, machine_entries);
        let accepted_baseline = req
            .previous_baseline
            .or_else(|| StartupBaseline::load(STARTUP_BASELINE_PATH).ok());
        let (new_baseline, mut diff) =
            compute_background_startup_scan(accepted_baseline.as_ref(), &current, &scan_ctx);
        diff.unreadable_tasks_count = unreadable_tasks;
        Config::ensure_data_dirs()?;
        let saved_count = if let Some(base) = new_baseline {
            let len = base.entries.len();
            base.save(STARTUP_BASELINE_PATH)?;
            len
        } else {
            accepted_baseline.map(|b| b.entries.len()).unwrap_or(0)
        };
        diff.save(STARTUP_DIFF_PATH)?;
        lock_down_data_dir(DATA_DIR)?;
        eprintln!(
            "Elevated startup scan saved ({saved_count} baseline entries, {} new, {} modified, {} suspicious, {unreadable_tasks} unreadable task item(s)).",
            diff.added.len(),
            diff.modified.len(),
            diff.suspicious.len()
        );
        return Ok(());
    }

    if args.first().map(String::as_str) == Some("--save-startup-diff") {
        ensure_admin("--save-startup-diff")?;
        let src_path = PathBuf::from(
            args.get(1)
                .context("--save-startup-diff requires <json_path> <expected_sha256>")?,
        );
        let expected_sha = args
            .get(2)
            .context("--save-startup-diff requires <json_path> <expected_sha256>")?;
        let diff: StartupDiff = read_verified_temp_json(&src_path, expected_sha, "StartupDiff")?;
        Config::ensure_data_dirs()?;
        diff.save(STARTUP_DIFF_PATH)?;
        lock_down_data_dir(DATA_DIR)?;
        eprintln!("Saved {STARTUP_DIFF_PATH}.");
        return Ok(());
    }

    if args.first().map(String::as_str) == Some("--save-startup-backup") {
        ensure_admin("--save-startup-backup")?;
        let src_path = PathBuf::from(
            args.get(1)
                .context("--save-startup-backup requires <json_path> <expected_sha256>")?,
        );
        let expected_sha = args
            .get(2)
            .context("--save-startup-backup requires <json_path> <expected_sha256>")?;
        let entry: StartupEntry = read_verified_temp_json(&src_path, expected_sha, "StartupEntry")?;
        Config::ensure_data_dirs()?;
        let backup = save_startup_backup(&entry, Path::new(STARTUP_BACKUP_DIR))?;
        lock_down_data_dir(DATA_DIR)?;
        eprintln!("Saved startup backup {}.", backup.id);
        return Ok(());
    }

    if args.first().map(String::as_str) == Some("--restore-startup-backup") {
        ensure_admin("--restore-startup-backup")?;
        let id = args
            .get(1)
            .context("--restore-startup-backup requires <backup_id>")?;
        let meta_path = validate_startup_backup_id(id)?;
        if is_symlink_or_reparse(&meta_path) {
            anyhow::bail!(
                "refusing to read symlink/reparse backup {}",
                meta_path.display()
            );
        }
        let raw = fs::read_to_string(&meta_path)
            .with_context(|| format!("failed to read backup {}", meta_path.display()))?;
        let backup: StartupBackup = serde_json::from_str(&raw)
            .with_context(|| format!("invalid backup JSON at {}", meta_path.display()))?;
        restore_startup_backup(&backup, Path::new(STARTUP_BACKUP_DIR))?;
        lock_down_data_dir(DATA_DIR)?;
        eprintln!("Restored startup backup {id}.");
        return Ok(());
    }

    if args.first().map(String::as_str) == Some("--disable-startup-entry") {
        ensure_admin("--disable-startup-entry")?;
        let src_path = PathBuf::from(
            args.get(1)
                .context("--disable-startup-entry requires <json_path> <expected_sha256>")?,
        );
        let expected_sha = args
            .get(2)
            .context("--disable-startup-entry requires <json_path> <expected_sha256>")?;
        let entry: StartupEntry = read_verified_temp_json(&src_path, expected_sha, "StartupEntry")?;
        Config::ensure_data_dirs()?;
        if !startup_entry_exists(&entry) {
            prune_entry_from_disk_snapshots(&entry);
            lock_down_data_dir(DATA_DIR)?;
            anyhow::bail!("Already removed: '{}' no longer exists.", entry.name);
        }
        let backup = save_startup_backup(&entry, Path::new(STARTUP_BACKUP_DIR))?;
        match disable_startup_entry_admin(&entry) {
            Ok(()) => {
                prune_entry_from_disk_snapshots(&entry);
                lock_down_data_dir(DATA_DIR)?;
                eprintln!(
                    "Disabled/removed '{}' (backup saved as {}).",
                    entry.name, backup.id
                );
                return Ok(());
            }
            Err(err) => {
                let err_str = format!("{err:#}");
                if is_not_found_tool_error(&err_str) {
                    let _ = fs::remove_file(
                        Path::new(STARTUP_BACKUP_DIR).join(format!("{}.json", backup.id)),
                    );
                    if let Some(bak_file) = &backup.backup_file {
                        let _ = fs::remove_file(bak_file);
                    }
                    prune_entry_from_disk_snapshots(&entry);
                    lock_down_data_dir(DATA_DIR)?;
                    anyhow::bail!("Already removed: '{}' no longer exists.", entry.name);
                }
                return Err(err.context(format!("backup retained as {}", backup.id)));
            }
        }
    }

    if args.first().map(String::as_str) == Some("--uninstall-autostart") {
        ensure_admin("--uninstall-autostart")?;
        let summary = uninstall_autostart_admin()?;
        eprintln!("{summary}");
        return Ok(());
    }

    if args.first().map(String::as_str) == Some("--uninstall-all") {
        ensure_admin("--uninstall-all")?;
        if is_live_daemon_running() {
            let manifest = DecoyManifest::load(DECOY_MANIFEST_PATH).unwrap_or_default();
            let decoy_ids: Vec<String> = manifest
                .files
                .values()
                .map(|f| f.decoy_id.clone())
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect();
            if !decoy_ids.is_empty() {
                let nonce = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos();
                let cfg = Config::load(CONFIG_PATH).unwrap_or_default();
                let env = DecoyCommandEnvelope {
                    id: format!("uninstall-{}-{nonce}", std::process::id()),
                    command: DecoyCommand::RemoveAll { decoy_ids },
                    custom_decoy_paths: cfg.custom_decoy_paths,
                };
                handle_decoy_cmd_cli(env)?;
            }
        } else {
            let (removed, skipped) =
                remove_unmodified_manifest_decoys(Path::new(DECOY_MANIFEST_PATH))?;
            let msg = format!(
                "Removed {removed} unchanged decoy file(s); skipped {skipped} modified/symlinked file(s)."
            );
            log_daemon("INFO", &msg);
            eprintln!("{msg}");
        }
        let summary = uninstall_autostart_admin()?;
        let _ = fs::remove_file(DAEMON_STATUS_PATH);
        log_daemon("INFO", &summary);
        eprintln!("{summary}");
        return Ok(());
    }

    if args.first().map(String::as_str) == Some("--delete-quarantine") {
        ensure_admin("--delete-quarantine")?;
        let name = args
            .get(1)
            .context("--delete-quarantine requires <filename.quarantined>")?;
        let full = validate_quarantine_filename(name)?;
        if is_symlink_or_reparse(&full) {
            anyhow::bail!(
                "refusing to delete symlink/reparse point {}",
                full.display()
            );
        }
        fs::remove_file(&full).with_context(|| format!("failed to delete {}", full.display()))?;
        let meta_path = quarantine_meta_path(&full);
        if meta_path.exists() && !is_symlink_or_reparse(&meta_path) {
            let _ = fs::remove_file(&meta_path);
        }
        eprintln!("Permanently deleted {}.", full.display());
        return Ok(());
    }

    if args.first().map(String::as_str) == Some("--restore-quarantine") {
        ensure_admin("--restore-quarantine")?;
        let name = args
            .get(1)
            .context("--restore-quarantine requires <filename.quarantined>")?;
        if args.len() > 2 {
            anyhow::bail!(
                "--restore-quarantine accepts only <filename.quarantined>; destination is always the daemon-recorded original path"
            );
        }
        let full = validate_quarantine_filename(name)?;
        let dest = restore_quarantine_from_metadata(&full)?;
        eprintln!("Restored {} to {}.", full.display(), dest.display());
        return Ok(());
    }

    if args.iter().any(|a| a == "--console") {
        let dry_run = args.iter().any(|a| a == "--dry-run");
        return run_console(dry_run);
    }

    if args.iter().any(|a| a == "--daemon") || args.iter().any(|a| a == "--dry-run") {
        let dry_run = args.iter().any(|a| a == "--dry-run");
        return run_daemon(dry_run);
    }

    run_as_service()
}

fn prune_entry_from_disk_snapshots(entry: &StartupEntry) {
    let key = entry.key();
    let mut base = StartupBaseline::load(STARTUP_BASELINE_PATH).ok();
    let mut diff = StartupDiff::load(STARTUP_DIFF_PATH).ok();
    remove_entry_from_snapshots(base.as_mut(), diff.as_mut(), &key);
    if let Some(b) = base {
        let _ = b.save(STARTUP_BASELINE_PATH);
    }
    if let Some(d) = diff {
        let _ = d.save(STARTUP_DIFF_PATH);
    }
}

fn startup_entry_exists(entry: &StartupEntry) -> bool {
    use fypos_core::StartupSource;
    match entry.source {
        StartupSource::RegistryHkcuRun => silent_command("reg")
            .args([
                "query",
                r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                "/v",
                &entry.name,
            ])
            .output()
            .is_ok_and(|o| o.status.success()),
        StartupSource::RegistryHkcuRunOnce => silent_command("reg")
            .args([
                "query",
                r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                "/v",
                &entry.name,
            ])
            .output()
            .is_ok_and(|o| o.status.success()),
        StartupSource::RegistryHklmRun => silent_command("reg")
            .args([
                "query",
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                "/v",
                &entry.name,
            ])
            .output()
            .is_ok_and(|o| o.status.success()),
        StartupSource::RegistryHklmRunOnce => silent_command("reg")
            .args([
                "query",
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                "/v",
                &entry.name,
            ])
            .output()
            .is_ok_and(|o| o.status.success()),
        StartupSource::StartupFolderUser | StartupSource::StartupFolderProgramData => {
            Path::new(&entry.command).exists()
        }
        StartupSource::ScheduledTask => silent_command("schtasks")
            .args(["/Query", "/TN", &entry.name])
            .output()
            .is_ok_and(|o| o.status.success()),
    }
}

fn is_not_found_tool_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("unable to find")
        || lower.contains("cannot find")
        || lower.contains("does not exist")
        || lower.contains("not found")
        || lower.contains("already removed")
}

fn delete_reg_value_admin(key: &str, value_name: &str) -> Result<()> {
    let out = silent_command("reg")
        .args(["delete", key, "/v", value_name, "/f"])
        .output()
        .context("failed to run reg.exe")?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let detail = if !stderr.is_empty() { stderr } else { stdout };
    if is_not_found_tool_error(&detail) {
        anyhow::bail!("Already removed: registry value '{value_name}' no longer exists.");
    }
    let code = out.status.code().unwrap_or(1);
    anyhow::bail!("reg.exe exited with code {code}: {detail}");
}

fn disable_startup_entry_admin(entry: &StartupEntry) -> Result<()> {
    use fypos_core::StartupSource;
    match entry.source {
        StartupSource::RegistryHkcuRun => delete_reg_value_admin(
            r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            &entry.name,
        ),
        StartupSource::RegistryHkcuRunOnce => delete_reg_value_admin(
            r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            &entry.name,
        ),
        StartupSource::RegistryHklmRun => delete_reg_value_admin(
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            &entry.name,
        ),
        StartupSource::RegistryHklmRunOnce => delete_reg_value_admin(
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            &entry.name,
        ),
        StartupSource::StartupFolderUser | StartupSource::StartupFolderProgramData => {
            let p = Path::new(&entry.command);
            if is_symlink_or_reparse(p) {
                anyhow::bail!("refusing to remove symlink/reparse point {}", p.display());
            }
            fs::remove_file(p).with_context(|| format!("failed to remove {}", p.display()))
        }
        StartupSource::ScheduledTask => {
            let out = silent_command("schtasks")
                .args(["/Change", "/TN", &entry.name, "/DISABLE"])
                .output()
                .context("failed to run schtasks.exe")?;
            if out.status.success() {
                return Ok(());
            }
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let detail = if !stderr.is_empty() { stderr } else { stdout };
            if is_not_found_tool_error(&detail) {
                anyhow::bail!(
                    "Already removed: scheduled task '{}' no longer exists.",
                    entry.name
                );
            }
            let code = out.status.code().unwrap_or(1);
            anyhow::bail!("schtasks.exe exited with code {code}: {detail}");
        }
    }
}

/// Remove the elevated `FYPOS` scheduled task and clean up any legacy `FYPOS` Windows Service.
fn uninstall_autostart_admin() -> Result<String> {
    let mut actions = Vec::new();
    let mut errors = Vec::new();

    // Remove scheduled task if present.
    let task_exists = silent_command("schtasks")
        .args(["/Query", "/TN", SERVICE_NAME])
        .output()
        .is_ok_and(|o| o.status.success());
    if task_exists {
        let out = silent_command("schtasks")
            .args(["/Delete", "/TN", SERVICE_NAME, "/F"])
            .output()
            .context("failed to run schtasks.exe")?;
        if out.status.success() {
            actions.push("removed startup task".to_string());
        } else {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let code = out.status.code().unwrap_or(1);
            errors.push(format!(
                "schtasks /Delete exited with code {code}: {stderr}"
            ));
        }
    }

    // Clean up any legacy FYPOS Windows Service if present.
    let service_exists = silent_command("sc")
        .args(["query", SERVICE_NAME])
        .output()
        .is_ok_and(|o| o.status.success());
    if service_exists {
        let _ = silent_command("sc").args(["stop", SERVICE_NAME]).output();
        let out = silent_command("sc")
            .args(["delete", SERVICE_NAME])
            .output()
            .context("failed to run sc.exe")?;
        if out.status.success() {
            actions.push("removed legacy Windows service".to_string());
        } else {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let code = out.status.code().unwrap_or(1);
            errors.push(format!("sc.exe delete exited with code {code}: {stderr}"));
        }
    }

    if !errors.is_empty() {
        anyhow::bail!("{}", errors.join(" | "));
    }
    if actions.is_empty() {
        Ok("No FYPOS startup task or legacy service was installed.".to_string())
    } else {
        Ok(format!("Uninstalled: {}.", actions.join(", ")))
    }
}

fn load_whitelist_resolved() -> Result<(PathBuf, WhitelistSpec)> {
    let path = resolve_spec_path("whitelist.toml")?;
    let spec = WhitelistSpec::load(&path)?;
    Ok((path, spec))
}

fn report_whitelist_error(err: &str, log_store: &LogStore, notifications_enabled: bool) {
    tracing::error!(error = %err, "whitelist load failed; disabling process suspension");
    log_daemon(
        "ERROR",
        &format!("Whitelist failed to load — freezing disabled for safety: {err}"),
    );
    eprintln!("[FYPOS ERROR] Whitelist failed to load — freezing is disabled for safety: {err}");
    let record = EventRecord {
        timestamp: now_utc_iso8601(),
        file_path: "specs/whitelist.toml".to_string(),
        sha256: None,
        parent_process: None,
        command_line: None,
        decoy_touched: "whitelist-load-error".to_string(),
        action: EventAction::Logged,
        pid: std::process::id(),
        process_start_time: fypos_core::get_process_start_time(std::process::id()),
        process_name: format!("whitelist error: {err}"),
    };
    let _ = log_store.append(&record);
    notify::Notifier::new(notifications_enabled).notify_action_taken(
        "FYPOS Safety Gate",
        "Whitelist Error",
        &format!("Freezing disabled until fixed: {err}"),
    );
}

struct LiveRuntime {
    config_path: PathBuf,
    manifest_path: PathBuf,
    state: Arc<RwLock<responder::RuntimeState>>,
    index: Arc<RwLock<etw::DecoyPathIndex>>,
    armed_count: Arc<std::sync::atomic::AtomicUsize>,
    responder: Arc<responder::Responder>,
    log_store: LogStore,
    config_stamp: responder::FileStamp,
    manifest_stamp: responder::FileStamp,
    whitelist_stamp: responder::FileStamp,
    events_stamp: responder::FileStamp,
    seen_event_count: usize,
    auto_update_enabled: bool,
    notifications_enabled: bool,
    allowed_program_statuses: std::collections::BTreeMap<String, AllowedProgramFileStatus>,
}

/// Verify each allowed program's file existence and SHA-256 inside `fypos-daemon` so
/// `fypos-ui` never touches or hashes executables directly.
fn verify_allowed_programs(
    allowed: &[AllowedProgram],
) -> std::collections::BTreeMap<String, AllowedProgramFileStatus> {
    let mut out = std::collections::BTreeMap::new();
    for prog in allowed {
        let key = normalize_exe_path(&prog.path);
        let p = Path::new(&prog.path);
        let status = if !p.exists() {
            AllowedProgramFileStatus::Missing
        } else {
            let expected = prog.sha256.trim().to_ascii_lowercase();
            match sha256_file(p) {
                Ok(actual) if !expected.is_empty() && actual == expected => {
                    AllowedProgramFileStatus::Ok
                }
                Ok(_) => AllowedProgramFileStatus::Changed,
                Err(_) => AllowedProgramFileStatus::Unknown,
            }
        };
        out.insert(key, status);
    }
    out
}

impl LiveRuntime {
    fn load(
        config_path: PathBuf,
        manifest_path: PathBuf,
        log_path: PathBuf,
        dry_run: bool,
    ) -> Self {
        let log_store = LogStore::new(&log_path);
        let config = Config::load(&config_path).unwrap_or_else(|err| {
            eprintln!(
                "[FYPOS WARN] Failed to load config {}: {err}",
                config_path.display()
            );
            Config::default()
        });
        let manifest = DecoyManifest::load(&manifest_path).unwrap_or_else(|err| {
            eprintln!(
                "[FYPOS WARN] Failed to load manifest {}: {err}",
                manifest_path.display()
            );
            DecoyManifest::default()
        });
        let wl_res = load_whitelist_resolved();
        let wl_path_opt = wl_res.as_ref().ok().map(|(p, _)| p.clone());
        let wl_err_opt = wl_res.as_ref().err().map(|e| e.to_string());
        if let Some(err) = &wl_err_opt {
            report_whitelist_error(err, &log_store, config.notifications_enabled);
        }

        let mut initial_state = responder::RuntimeState::from_loaded(
            config.monitoring_enabled,
            config.freeze_on_hit,
            config.notifications_enabled,
            wl_res,
        );
        initial_state.allowed_programs = config.allowed_programs.clone();
        let state = Arc::new(RwLock::new(initial_state));
        let built_index = etw::DecoyPathIndex::from_manifest(&manifest);
        let armed_count = Arc::new(std::sync::atomic::AtomicUsize::new(built_index.len()));
        let index = Arc::new(RwLock::new(built_index));
        let responder = Arc::new(
            responder::Responder::new_shared(
                Arc::clone(&state),
                PathContext::from_system(),
                log_store.clone(),
            )
            .with_dry_run(dry_run),
        );

        let wl_stamp = wl_path_opt
            .as_deref()
            .map(responder::FileStamp::of)
            .unwrap_or(responder::FileStamp {
                exists: false,
                len: 0,
                modified: None,
            });
        let initial_events_len = log_store.read_all().map(|e| e.len()).unwrap_or(0);

        // Defer SHA-256 verification of allowed programs until after ETW monitoring starts
        // so sign-in protection comes online immediately.
        Self {
            config_stamp: responder::FileStamp::of(&config_path),
            manifest_stamp: responder::FileStamp::of(&manifest_path),
            whitelist_stamp: wl_stamp,
            events_stamp: responder::FileStamp::of(&log_path),
            seen_event_count: initial_events_len,
            config_path,
            manifest_path,
            state,
            index,
            armed_count,
            responder,
            log_store,
            auto_update_enabled: config.auto_update_enabled,
            notifications_enabled: config.notifications_enabled,
            allowed_program_statuses: std::collections::BTreeMap::new(),
        }
    }

    fn refresh_allowed_program_statuses(&mut self) {
        if let Ok(allowed) = self.state.read().map(|g| g.allowed_programs.clone()) {
            self.allowed_program_statuses = verify_allowed_programs(&allowed);
        }
    }

    fn monitoring_enabled(&self) -> bool {
        self.state
            .read()
            .map(|g| g.monitoring_enabled)
            .unwrap_or(false)
    }

    fn reload_if_changed(&mut self) {
        let new_cfg_stamp = responder::FileStamp::of(&self.config_path);
        if new_cfg_stamp != self.config_stamp {
            match Config::load(&self.config_path) {
                Ok(cfg) => {
                    if let Ok(mut g) = self.state.write() {
                        g.monitoring_enabled = cfg.monitoring_enabled;
                        g.freeze_on_hit = cfg.freeze_on_hit;
                        g.notifications_enabled = cfg.notifications_enabled;
                        g.allowed_programs = cfg.allowed_programs.clone();
                    }
                    self.auto_update_enabled = cfg.auto_update_enabled;
                    self.notifications_enabled = cfg.notifications_enabled;
                    self.allowed_program_statuses = verify_allowed_programs(&cfg.allowed_programs);
                    tracing::info!(
                        monitoring = cfg.monitoring_enabled,
                        freeze = cfg.freeze_on_hit,
                        "reloaded config.toml"
                    );
                }
                Err(err) => {
                    eprintln!("[FYPOS WARN] Failed to reload config: {err}");
                }
            }
            self.config_stamp = new_cfg_stamp;
        }

        let new_manifest_stamp = responder::FileStamp::of(&self.manifest_path);
        if new_manifest_stamp != self.manifest_stamp {
            match DecoyManifest::load(&self.manifest_path) {
                Ok(manifest) => {
                    let new_idx = etw::DecoyPathIndex::from_manifest(&manifest);
                    let count = new_idx.len();
                    if let Ok(mut idx) = self.index.write() {
                        *idx = new_idx;
                    }
                    self.armed_count
                        .store(count, std::sync::atomic::Ordering::Relaxed);
                    tracing::info!(decoys = count, "reloaded decoys_manifest.json");
                }
                Err(err) => {
                    eprintln!("[FYPOS WARN] Failed to reload decoy manifest: {err}");
                }
            }
            self.manifest_stamp = new_manifest_stamp;
        }

        let wl_candidate = resolve_spec_path("whitelist.toml").ok();
        let new_wl_stamp = wl_candidate
            .as_deref()
            .map(responder::FileStamp::of)
            .unwrap_or(responder::FileStamp {
                exists: false,
                len: 0,
                modified: None,
            });
        if new_wl_stamp != self.whitelist_stamp {
            let wl_res = load_whitelist_resolved();
            match wl_res {
                Ok((path, wl)) => {
                    if let Ok(mut g) = self.state.write() {
                        g.whitelist = Some(wl);
                        g.whitelist_error = None;
                        g.whitelist_path = Some(path);
                    }
                    tracing::info!("reloaded whitelist.toml");
                }
                Err(err) => {
                    let msg = err.to_string();
                    if let Ok(mut g) = self.state.write() {
                        g.whitelist = None;
                        g.whitelist_error = Some(msg.clone());
                        g.whitelist_path = None;
                    }
                    report_whitelist_error(&msg, &self.log_store, self.notifications_enabled);
                }
            }
            self.whitelist_stamp = new_wl_stamp;
        }

        // Watch events.jsonl for newly appended "Allow once" (Resumed) records so the running
        // daemon clears `handled_processes` and applies the brief cooldown window.
        let new_events_stamp = responder::FileStamp::of(self.log_store.path());
        if new_events_stamp != self.events_stamp {
            if let Ok(events) = self.log_store.read_all() {
                if events.len() > self.seen_event_count {
                    let now = Instant::now();
                    for ev in &events[self.seen_event_count..] {
                        if ev.action == EventAction::Resumed {
                            self.responder
                                .record_allow_once(ev.pid, ev.process_start_time, now);
                        }
                    }
                }
                self.seen_event_count = events.len();
            }
            self.events_stamp = new_events_stamp;
        }
    }
}

fn run_background_startup_scan_once(notifications_enabled: bool) {
    let t0 = Instant::now();
    let ctx = PathContext::from_system();
    let (current, unreadable_tasks) = scan_system_startup_with_stats(&ctx);
    let accepted = StartupBaseline::load(STARTUP_BASELINE_PATH).ok();
    let (new_baseline, mut diff) =
        compute_background_startup_scan(accepted.as_ref(), &current, &ctx);
    diff.unreadable_tasks_count = unreadable_tasks;

    let initial_baseline = new_baseline.is_some();
    if let Some(base) = new_baseline {
        if let Err(err) = base.save(STARTUP_BASELINE_PATH) {
            log_daemon(
                "WARN",
                &format!("Failed to save initial startup baseline: {err:#}"),
            );
            return;
        }
    }
    if let Err(err) = diff.save(STARTUP_DIFF_PATH) {
        log_daemon(
            "WARN",
            &format!("Failed to save startup diff: {err:#}"),
        );
        return;
    }

    let mut notify_state = StartupNotifyState::load(STARTUP_NOTIFY_STATE_PATH).unwrap_or_default();
    let (alerts, state_dirty) = collect_unnotified_startup_alerts(&diff, &mut notify_state);
    if state_dirty {
        if let Err(err) = notify_state.save(STARTUP_NOTIFY_STATE_PATH) {
            log_daemon(
                "WARN",
                &format!("Failed to save startup notify state: {err:#}"),
            );
        }
    }
    let notifier = notify::Notifier::new(notifications_enabled);
    for (name, source, reasons) in &alerts {
        notifier.notify_suspicious_startup(name, source, reasons);
    }

    log_daemon(
        "INFO",
        &format!(
            "Background startup scan complete (initial_baseline={initial_baseline}, entries={}, added={}, modified={}, suspicious={}, unreadable_tasks={unreadable_tasks}, notified={}, scan_ms={})",
            current.entries.len(),
            diff.added.len(),
            diff.modified.len(),
            diff.suspicious.len(),
            alerts.len(),
            t0.elapsed().as_millis()
        ),
    );
}

fn spawn_startup_auto_scan_thread(
    stop_rx: mpsc::Receiver<()>,
    notifications_enabled: Arc<std::sync::atomic::AtomicBool>,
) {
    std::thread::spawn(move || {
        // Short initial delay so sign-in disk churn settles and ETW is already live.
        match stop_rx.recv_timeout(STARTUP_INITIAL_SCAN_DELAY) {
            Ok(()) | Err(RecvTimeoutError::Disconnected) => return,
            Err(RecvTimeoutError::Timeout) => {}
        }
        loop {
            if CONSOLE_SHUTDOWN_FLAG.load(std::sync::atomic::Ordering::SeqCst) {
                return;
            }
            let notif = notifications_enabled.load(std::sync::atomic::Ordering::Relaxed);
            run_background_startup_scan_once(notif);
            match stop_rx.recv_timeout(STARTUP_AUTO_SCAN_INTERVAL) {
                Ok(()) | Err(RecvTimeoutError::Disconnected) => return,
                Err(RecvTimeoutError::Timeout) => {}
            }
        }
    });
}

fn spawn_update_check(enabled: bool, notifications_enabled: bool) {
    if !enabled {
        return;
    }
    let updater = updater::Updater::new(true);
    let notifier = notify::Notifier::new(notifications_enabled);
    std::thread::spawn(move || {
        if let Err(err) = updater.check_for_updates(&notifier) {
            tracing::debug!(%err, "background update check failed");
        }
    });
}

fn write_daemon_status(runtime: &LiveRuntime, etw_running: bool, etw_error: Option<&str>) {
    let wl_error = runtime
        .state
        .read()
        .ok()
        .and_then(|g| g.whitelist_error.clone());
    let armed_decoys = runtime.index.read().map(|i| i.len()).unwrap_or(0);
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let error = wl_error.or_else(|| etw_error.map(str::to_string));

    let status = DaemonStatus {
        pid: std::process::id(),
        updated_at_unix: now_unix,
        updated_at: now_utc_iso8601(),
        monitoring_enabled: runtime.monitoring_enabled(),
        etw_running,
        armed_decoys,
        error,
        allowed_program_statuses: runtime.allowed_program_statuses.clone(),
    };
    if let Err(err) = status.save(DAEMON_STATUS_PATH) {
        tracing::debug!(%err, "failed to write daemon_status.json heartbeat");
    }
}

fn run_event_loop(
    mut runtime: LiveRuntime,
    shutdown_rx: mpsc::Receiver<()>,
    _instance_guard: SingleInstanceGuard,
) -> Result<()> {
    let startup_t0 = Instant::now();
    let lock_t0 = Instant::now();
    Config::ensure_data_dirs_locked().with_context(|| {
        format!("failed to lock down {DATA_DIR} ACLs; refusing to run with unsafe permissions")
    })?;
    let lock_ms = lock_t0.elapsed().as_millis();

    let shutdown_event = ShutdownEventGuard::create();
    log_daemon(
        "INFO",
        &format!(
            "FYPOS daemon v{} event loop starting (monitoring={}, decoys={})",
            env!("CARGO_PKG_VERSION"),
            runtime.monitoring_enabled(),
            runtime
                .armed_count
                .load(std::sync::atomic::Ordering::Relaxed)
        ),
    );

    let mut monitor: Option<etw::EtwMonitor> = None;
    let mut last_etw_error: Option<String> = None;
    let sync_monitor = |runtime: &LiveRuntime,
                        monitor: &mut Option<etw::EtwMonitor>,
                        last_etw_error: &mut Option<String>| {
        if runtime.monitoring_enabled() {
            if monitor.is_none() {
                let etw_t0 = Instant::now();
                match etw::EtwMonitor::start_with_recovery(
                    Arc::clone(&runtime.index),
                    Arc::clone(&runtime.armed_count),
                    Arc::clone(&runtime.responder),
                    true,
                ) {
                    Ok(m) => {
                        let etw_ms = etw_t0.elapsed().as_millis();
                        let decoys = runtime
                            .armed_count
                            .load(std::sync::atomic::Ordering::Relaxed);
                        log_daemon(
                            "INFO",
                            &format!(
                                "ETW file monitor started (decoys={decoys}, etw_start_ms={etw_ms})"
                            ),
                        );
                        *monitor = Some(m);
                        *last_etw_error = None;
                    }
                    Err(err) => {
                        let msg = err.to_string();
                        log_daemon("ERROR", &format!("Failed to start ETW monitor: {msg}"));
                        eprintln!("[FYPOS ERROR] Failed to start ETW monitor: {msg}");
                        tracing::error!(error = %msg, "failed to start ETW monitor");
                        *last_etw_error = Some(msg);
                    }
                }
            }
        } else {
            if let Some(m) = monitor.take() {
                log_daemon("INFO", "Monitoring disabled; stopping ETW monitor");
                let _ = m.stop();
            }
            *last_etw_error = None;
        }
    };

    // Start ETW monitoring BEFORE slow initial scans/hashing so there is no protection gap
    // right after sign-in.
    sync_monitor(&runtime, &mut monitor, &mut last_etw_error);
    write_daemon_status(&runtime, monitor.is_some(), last_etw_error.as_deref());
    log_daemon(
        "INFO",
        &format!(
            "Monitoring startup finished (active={}, lock_ms={lock_ms}, total_startup_ms={})",
            monitor.is_some(),
            startup_t0.elapsed().as_millis()
        ),
    );

    notify::ensure_toast_app_id_registered();
    spawn_update_check(runtime.auto_update_enabled, runtime.notifications_enabled);

    let startup_notifications = Arc::new(std::sync::atomic::AtomicBool::new(
        runtime.notifications_enabled,
    ));
    let (startup_stop_tx, startup_stop_rx) = mpsc::channel::<()>();
    spawn_startup_auto_scan_thread(startup_stop_rx, Arc::clone(&startup_notifications));

    let path_ctx = PathContext::from_system();
    let refresh_decoy_status = |manifest_path: &Path| {
        let Ok(manifest) = DecoyManifest::load(manifest_path) else {
            return;
        };
        let Ok(spec_path) = resolve_spec_path("decoys.toml") else {
            return;
        };
        let Ok(base_spec) = DecoySpec::load(&spec_path) else {
            return;
        };
        let cfg = Config::load(CONFIG_PATH).unwrap_or_default();
        let eff_spec = spec_with_custom_overrides(&base_spec, &cfg.custom_decoy_paths);
        if let Err(err) = verify_all_decoys_to_status(
            &manifest,
            &eff_spec,
            &path_ctx,
            Path::new(DECOY_STATUS_PATH),
        ) {
            tracing::warn!(%err, "failed to update decoy_status.json");
        }
    };

    let check_and_restore = |manifest_path: &Path| -> bool {
        let Ok(mut manifest) = DecoyManifest::load(manifest_path) else {
            return false;
        };
        if manifest.files.is_empty() {
            if let Ok(mut rs) = DecoyRestoreState::load(DECOY_RESTORE_STATE_PATH) {
                if !rs.decoys.is_empty() {
                    rs.decoys.clear();
                    let _ = rs.save(DECOY_RESTORE_STATE_PATH);
                }
            }
            return false;
        }
        let Ok(spec_path) = resolve_spec_path("decoys.toml") else {
            return false;
        };
        let Ok(base_spec) = DecoySpec::load(&spec_path) else {
            return false;
        };
        let cfg = Config::load(CONFIG_PATH).unwrap_or_default();
        let eff_spec = spec_with_custom_overrides(&base_spec, &cfg.custom_decoy_paths);
        let mut restore_state =
            DecoyRestoreState::load(DECOY_RESTORE_STATE_PATH).unwrap_or_default();
        let today = now_local_date();
        let summary = restore_missing_decoys(
            &mut manifest,
            &eff_spec,
            &path_ctx,
            &mut restore_state,
            &today,
        );
        for skipped_path in &summary.skipped_unsafe_leveldb {
            log_daemon(
                "INFO",
                &format!(
                    "Dropped unsafe LevelDB decoy from manifest (real app folder): {}",
                    skipped_path.display()
                ),
            );
        }
        if summary.manifest_dirty {
            if let Err(err) = manifest.save(manifest_path) {
                tracing::warn!(%err, "failed to save manifest after decoy auto-restore");
            }
        }
        if summary.state_dirty {
            if let Err(err) = restore_state.save(DECOY_RESTORE_STATE_PATH) {
                tracing::warn!(%err, "failed to save decoy_restore_state.json");
            }
        }
        if summary.restored.is_empty() && summary.newly_paused.is_empty() {
            return !summary.skipped_unsafe_leveldb.is_empty();
        }
        let log_store = LogStore::new(EVENTS_LOG_PATH);
        let notifier = notify::Notifier::new(cfg.notifications_enabled);
        for (decoy_id, file_path, attempt) in &summary.restored_files {
            log_daemon(
                "INFO",
                &format!(
                    "Decoy restored (decoy={decoy_id}, attempt={attempt}/{MAX_AUTO_RESTORES_PER_DAY}, path={})",
                    file_path.display()
                ),
            );
        }
        for decoy_id in &summary.restored {
            let first_path = summary
                .restored_files
                .iter()
                .find(|(id, _, _)| id == decoy_id)
                .map(|(_, p, _)| p.to_string_lossy().to_string())
                .unwrap_or_default();
            let _ = log_store.append(&EventRecord {
                timestamp: now_utc_iso8601(),
                file_path: first_path,
                sha256: None,
                parent_process: Some(
                    "Restored a decoy you or a program deleted. To remove it for good, disarm it in FYPOS.".to_string(),
                ),
                command_line: None,
                decoy_touched: decoy_id.clone(),
                action: EventAction::DecoyRestored,
                pid: 0,
                process_start_time: None,
                process_name: "FYPOS".to_string(),
            });
            notifier.notify_decoy_restored();
        }
        for decoy_id in &summary.newly_paused {
            log_daemon(
                "WARN",
                &format!(
                    "Decoy auto-restore paused after {MAX_AUTO_RESTORES_PER_DAY} deletions today (decoy={decoy_id})"
                ),
            );
            let _ = log_store.append(&EventRecord {
                timestamp: now_utc_iso8601(),
                file_path: String::new(),
                sha256: None,
                parent_process: Some(
                    "Deleted 3 times today; auto-restore paused until you choose in FYPOS."
                        .to_string(),
                ),
                command_line: None,
                decoy_touched: decoy_id.clone(),
                action: EventAction::DecoyRestorePaused,
                pid: 0,
                process_start_time: None,
                process_name: "FYPOS".to_string(),
            });
            notifier.notify_decoy_restore_paused(decoy_id);
        }
        true
    };

    // Clean up any previously planted, unchanged LevelDB-managed decoy files inside real
    // app folders (Discord, PTB, Canary, Atomic, browsers) without touching real/modified files.
    if let Ok(mut manifest) = DecoyManifest::load(&runtime.manifest_path) {
        let (deleted, preserved) = cleanup_unsafe_leveldb_decoys(&mut manifest);
        if !deleted.is_empty() || !preserved.is_empty() {
            for p in &deleted {
                log_daemon(
                    "INFO",
                    &format!(
                        "Cleaned up unsafe LevelDB decoy inside real app folder: {}",
                        p.display()
                    ),
                );
            }
            for p in &preserved {
                log_daemon(
                    "WARN",
                    &format!(
                        "Untracked modified/symlink LevelDB file left untouched in real app folder: {}",
                        p.display()
                    ),
                );
            }
            if let Err(err) = manifest.save(&runtime.manifest_path) {
                log_daemon(
                    "WARN",
                    &format!("Failed to save manifest after LevelDB cleanup: {err:#}"),
                );
            }
            runtime.reload_if_changed();
        }
    }

    // Process any commands queued before daemon start, restore missing armed decoys, and
    // publish initial decoy/allowed-program verification status (after ETW is already live).
    let verify_t0 = Instant::now();
    process_pending_decoy_commands(
        Path::new(DECOY_COMMANDS_DIR),
        &runtime.manifest_path,
        Path::new(DECOY_STATUS_PATH),
        &path_ctx,
    );
    runtime.reload_if_changed();
    check_and_restore(&runtime.manifest_path);
    refresh_decoy_status(&runtime.manifest_path);
    runtime.refresh_allowed_program_statuses();
    log_daemon(
        "INFO",
        &format!(
            "Initial verification complete (verify_ms={})",
            verify_t0.elapsed().as_millis()
        ),
    );

    sync_monitor(&runtime, &mut monitor, &mut last_etw_error);
    write_daemon_status(&runtime, monitor.is_some(), last_etw_error.as_deref());
    let mut last_status_write = Instant::now();
    let mut last_verify = Instant::now();
    let mut prev_manifest_stamp = runtime.manifest_stamp.clone();

    loop {
        if CONSOLE_SHUTDOWN_FLAG.load(std::sync::atomic::Ordering::SeqCst)
            || shutdown_event.as_ref().is_some_and(|e| e.is_signaled())
        {
            log_daemon("INFO", "Shutdown signal received; exiting event loop");
            break;
        }
        match shutdown_rx.recv_timeout(RELOAD_POLL_INTERVAL) {
            Ok(()) | Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {
                if CONSOLE_SHUTDOWN_FLAG.load(std::sync::atomic::Ordering::SeqCst)
                    || shutdown_event.as_ref().is_some_and(|e| e.is_signaled())
                {
                    log_daemon("INFO", "Shutdown signal received; exiting event loop");
                    break;
                }
                let ran_cmd = process_pending_decoy_commands(
                    Path::new(DECOY_COMMANDS_DIR),
                    &runtime.manifest_path,
                    Path::new(DECOY_STATUS_PATH),
                    &path_ctx,
                );
                runtime.reload_if_changed();
                startup_notifications.store(
                    runtime.notifications_enabled,
                    std::sync::atomic::Ordering::Relaxed,
                );
                let manifest_changed = runtime.manifest_stamp != prev_manifest_stamp;
                if last_verify.elapsed() >= DECOY_VERIFY_INTERVAL {
                    let restored_or_paused = check_and_restore(&runtime.manifest_path);
                    refresh_decoy_status(&runtime.manifest_path);
                    runtime.refresh_allowed_program_statuses();
                    if restored_or_paused {
                        runtime.reload_if_changed();
                    }
                    prev_manifest_stamp = runtime.manifest_stamp.clone();
                    last_verify = Instant::now();
                } else if manifest_changed || ran_cmd {
                    refresh_decoy_status(&runtime.manifest_path);
                    runtime.refresh_allowed_program_statuses();
                    prev_manifest_stamp = runtime.manifest_stamp.clone();
                    last_verify = Instant::now();
                }
                sync_monitor(&runtime, &mut monitor, &mut last_etw_error);
                if ran_cmd
                    || manifest_changed
                    || last_status_write.elapsed() >= STATUS_WRITE_INTERVAL
                {
                    write_daemon_status(&runtime, monitor.is_some(), last_etw_error.as_deref());
                    last_status_write = Instant::now();
                }
            }
        }
    }

    let _ = startup_stop_tx.send(());
    if let Some(m) = monitor {
        log_daemon("INFO", "Stopping ETW session");
        eprintln!("Stopping ETW session...");
        if let Err(err) = m.stop() {
            log_daemon("WARN", &format!("Failed to stop ETW session cleanly: {err}"));
            tracing::warn!(%err, "failed to stop ETW session cleanly on exit");
            eprintln!("[FYPOS WARN] Failed to stop ETW session cleanly: {err}");
        }
    }
    let _ = fs::remove_file(DAEMON_STATUS_PATH);
    log_daemon("INFO", "FYPOS daemon stopped cleanly");
    Ok(())
}

/// Headless background mode for elevated Scheduled Tasks (no stdin/console dependency).
fn run_daemon(dry_run: bool) -> Result<()> {
    let guard = SingleInstanceGuard::acquire(SINGLE_INSTANCE_MUTEX)?;
    install_console_ctrl_handler();
    if dry_run {
        let msg = "[FYPOS DRY-RUN] Logging 'would freeze' only — NO processes will be suspended or firewall-blocked.";
        log_daemon("INFO", msg);
        eprintln!("{msg}");
    }
    let runtime = LiveRuntime::load(
        PathBuf::from(CONFIG_PATH),
        PathBuf::from(DECOY_MANIFEST_PATH),
        PathBuf::from(EVENTS_LOG_PATH),
        dry_run,
    );
    let (_shutdown_tx, shutdown_rx) = mpsc::channel::<()>();
    run_event_loop(runtime, shutdown_rx, guard)
}

fn run_console(dry_run: bool) -> Result<()> {
    let guard = SingleInstanceGuard::acquire(SINGLE_INSTANCE_MUTEX)?;
    install_console_ctrl_handler();
    let runtime = LiveRuntime::load(
        PathBuf::from(CONFIG_PATH),
        PathBuf::from(DECOY_MANIFEST_PATH),
        PathBuf::from(EVENTS_LOG_PATH),
        dry_run,
    );
    let decoy_count = runtime.index.read().map(|i| i.len()).unwrap_or(0);
    let wl_status = runtime
        .state
        .read()
        .ok()
        .and_then(|g| g.whitelist_error.clone())
        .map(|e| format!("ERROR ({e})"))
        .unwrap_or_else(|| "OK".to_string());

    if dry_run {
        let msg = "[FYPOS DRY-RUN] Logging 'would freeze' only — NO processes will be suspended or firewall-blocked.";
        log_daemon("INFO", msg);
        eprintln!("{msg}");
    }
    eprintln!(
        "FYPOS daemon starting in console mode (monitoring={}, dry_run={}, whitelist={}, decoys={})",
        runtime.monitoring_enabled(),
        dry_run,
        wl_status,
        decoy_count
    );
    eprintln!("Press Enter to stop...");

    let (shutdown_tx, shutdown_rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let _ = io::stdin().lock().read_line(&mut line);
        let _ = shutdown_tx.send(());
    });

    run_event_loop(runtime, shutdown_rx, guard)?;
    eprintln!("FYPOS daemon stopped cleanly.");
    Ok(())
}

#[cfg(windows)]
fn run_as_service() -> Result<()> {
    windows_service::service_dispatcher::start(SERVICE_NAME, ffi_service_main).context(
        "failed to start Windows Service dispatcher (use --daemon for Scheduled Tasks or --console for interactive runs)",
    )
}

#[cfg(not(windows))]
fn run_as_service() -> Result<()> {
    run_daemon()
}

#[cfg(windows)]
fn service_main(_arguments: Vec<OsString>) {
    if let Err(err) = run_service() {
        tracing::error!(%err, "FYPOS service exited with error");
    }
}

#[cfg(windows)]
fn run_service() -> Result<()> {
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};

    let (shutdown_tx, shutdown_rx) = mpsc::channel();
    let event_handler = move |control_event| -> ServiceControlHandlerResult {
        match control_event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = shutdown_tx.send(());
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };

    let status_handle = service_control_handler::register(SERVICE_NAME, event_handler)
        .context("failed to register service control handler")?;

    let status = |state, controls_accepted| ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::from_secs(5),
        process_id: None,
    };

    status_handle.set_service_status(status(
        ServiceState::StartPending,
        ServiceControlAccept::empty(),
    ))?;

    let guard = SingleInstanceGuard::acquire(SINGLE_INSTANCE_MUTEX)?;
    let runtime = LiveRuntime::load(
        PathBuf::from(CONFIG_PATH),
        PathBuf::from(DECOY_MANIFEST_PATH),
        PathBuf::from(EVENTS_LOG_PATH),
        false,
    );

    status_handle.set_service_status(status(
        ServiceState::Running,
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
    ))?;

    let res = run_event_loop(runtime, shutdown_rx, guard);

    status_handle.set_service_status(status(
        ServiceState::StopPending,
        ServiceControlAccept::empty(),
    ))?;
    status_handle
        .set_service_status(status(ServiceState::Stopped, ServiceControlAccept::empty()))?;
    res
}

/// Emergency recovery command (no UI required): resumes every unresolved frozen process
/// recorded in `events.jsonl` and deletes all `"FYPOS Block ..."` outbound firewall rules.
fn run_emergency_resume() -> Result<()> {
    let log_store = LogStore::new(EVENTS_LOG_PATH);
    let events = log_store.read_all().unwrap_or_default();
    let held = fypos_core::unresolved_frozen_incidents(&events);
    let mut resumed_count = 0usize;
    let mut skipped_count = 0usize;
    let mut failed_count = 0usize;

    for ev in held {
        if !fypos_core::is_process_alive_matching(ev.pid, &ev.file_path, ev.process_start_time) {
            skipped_count += 1;
            continue;
        }
        match responder::resume_process_verified(
            ev.pid,
            &ev.file_path,
            ev.process_start_time,
            &ev.decoy_touched,
            &log_store,
        ) {
            Ok(_) => {
                resumed_count += 1;
                eprintln!("[PASS] Resumed PID {} ({})", ev.pid, ev.file_path);
            }
            Err(err) => {
                failed_count += 1;
                eprintln!(
                    "[FAIL] Could not resume PID {} ({}): {err}",
                    ev.pid, ev.file_path
                );
            }
        }
    }

    let fw_removed = match responder::remove_all_fypos_firewall_rules() {
        Ok(n) => {
            eprintln!("[PASS] Removed {n} FYPOS firewall block rule(s).");
            n
        }
        Err(err) => {
            eprintln!("[FAIL] Could not remove FYPOS firewall rules: {err}");
            0
        }
    };

    if is_current_process_elevated() && Path::new(DATA_DIR).exists() {
        let _ = lock_down_data_dir(DATA_DIR);
    }
    eprintln!(
        "Emergency resume complete: resumed={resumed_count}, already_exited={skipped_count}, failed={failed_count}, firewall_rules_removed={fw_removed}."
    );
    if failed_count > 0 {
        anyhow::bail!("{failed_count} frozen process(es) could not be resumed");
    }
    Ok(())
}

/// Harmless self-test helper: creates a temp decoy file, spawns `--test-fire-child` to open it,
/// runs the responder (bypassing live ETW and without adding firewall rules), verifies
/// suspension + JSONL logging, resumes the child, persists `self_check_status.json`, and cleans up.
fn run_test_fire() -> Result<()> {
    let report = run_test_fire_collect()?;
    eprint!("{report}");
    Ok(())
}

fn run_test_fire_collect() -> Result<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut passed_all = true;
    let mut push = |line: String| {
        if line.starts_with("[FAIL]") {
            passed_all = false;
        }
        lines.push(line);
    };

    push(
        "[INFO] Test Fire bypasses live ETW monitoring and tests the responder pipeline directly."
            .to_string(),
    );
    let temp_dir = std::env::temp_dir().join(format!("fypos-test-fire-{}", std::process::id()));
    fs::create_dir_all(&temp_dir)?;
    let decoy_path: PathBuf = temp_dir.join("passwords.txt");
    let log_path: PathBuf = temp_dir.join("test_events.jsonl");
    fs::write(&decoy_path, b"FYPOS_TEST_FIRE_DECOY")?;

    let wl_res = load_whitelist_resolved();
    let wl_ok = wl_res.is_ok();
    let log_store = LogStore::new(&log_path);
    if let Err(err) = &wl_res {
        report_whitelist_error(&err.to_string(), &log_store, false);
        push(format!("[FAIL] Loaded specs/whitelist.toml: {err}"));
    } else {
        push("[PASS] Loaded specs/whitelist.toml".to_string());
    }

    let state = Arc::new(RwLock::new(responder::RuntimeState::from_loaded(
        true, true, false, wl_res,
    )));
    let responder =
        responder::Responder::new_shared(state, PathContext::from_system(), log_store.clone())
            .with_firewall_rules(false);

    let mut index = etw::DecoyPathIndex::default();
    index.insert(decoy_path.to_string_lossy(), "test-fire-decoy");
    let matched_id = index
        .match_path(&decoy_path.to_string_lossy())
        .context("DecoyPathIndex failed to match temp decoy path")?
        .to_string();
    push("[PASS] Matched temp decoy path in DecoyPathIndex".to_string());

    // Verify self-protection first.
    let self_info = responder::resolve_process_info(std::process::id());
    let self_outcome = responder.handle_decoy_hit(&self_info, &matched_id)?;
    if matches!(
        self_outcome,
        responder::HitOutcome::AllowedWhitelisted { .. }
            | responder::HitOutcome::SkippedFailSafe { .. }
    ) {
        push("[PASS] Self-protection gate refused to suspend fypos-daemon".to_string());
    } else {
        push(format!(
            "[FAIL] Self-protection gate returned unexpected outcome: {self_outcome:?}"
        ));
    }

    // Spawn harmless child that opens the decoy file and waits.
    let exe = std::env::current_exe().context("failed to locate current exe")?;
    let mut child = Command::new(&exe)
        .arg("--test-fire-child")
        .arg(&decoy_path)
        .stdout(Stdio::piped())
        .spawn()
        .context("failed to spawn --test-fire-child")?;

    let child_pid = child.id();
    let mut opened = false;
    if let Some(stdout) = child.stdout.take() {
        let mut reader = io::BufReader::new(stdout);
        let mut ready = String::new();
        let _ = reader.read_line(&mut ready);
        opened = ready.trim() == "OPENED";
    }
    if opened {
        push(format!(
            "[PASS] Harmless child process (PID {child_pid}) opened temp decoy"
        ));
    } else {
        push(format!(
            "[FAIL] Harmless child process (PID {child_pid}) did not signal OPENED"
        ));
    }

    let child_info = responder::resolve_process_info(child_pid);
    let outcome = responder.handle_decoy_hit(&child_info, &matched_id)?;

    if wl_ok && matches!(outcome, responder::HitOutcome::Frozen { .. }) {
        push("[PASS] Suspended child process via NtSuspendProcess".to_string());
        match responder::resume_process(child_pid) {
            Ok(()) => push("[PASS] Resumed child process via NtResumeProcess".to_string()),
            Err(err) => push(format!("[FAIL] Resuming child process failed: {err}")),
        }
    } else if !wl_ok && matches!(outcome, responder::HitOutcome::SkippedFailSafe { .. }) {
        push("[PASS] Fail-safe skipped suspension because whitelist failed to load".to_string());
    } else {
        push(format!("[FAIL] Unexpected responder outcome: {outcome:?}"));
    }

    let _ = child.kill();
    let _ = child.wait();

    let events = log_store.read_all()?;
    if !events.is_empty() {
        push(format!(
            "[PASS] Logged {} event(s) to temporary JSONL",
            events.len()
        ));
    } else {
        push("[FAIL] No event was written to temporary JSONL".to_string());
    }

    let _ = fs::remove_dir_all(&temp_dir);

    drop(push);
    let pass_count = lines.iter().filter(|l| l.starts_with("[PASS]")).count();
    let fail_count = lines.iter().filter(|l| l.starts_with("[FAIL]")).count();
    let summary = format!("{pass_count} passed, {fail_count} failed");
    let status = SelfCheckStatus {
        passed: passed_all && wl_ok,
        completed_at: now_utc_iso8601(),
        summary,
    };
    if let Err(err) = status.save(SELF_CHECK_STATUS_PATH) {
        lines.push(format!(
            "[WARN] Could not persist {SELF_CHECK_STATUS_PATH}: {err}"
        ));
    } else if is_current_process_elevated() {
        let _ = lock_down_data_dir(DATA_DIR);
    }

    Ok(lines.join("\n") + "\n")
}

fn run_test_fire_child(target: &str) -> Result<()> {
    let _ = fs::read(target)?;
    println!("OPENED");
    std::thread::sleep(Duration::from_secs(10));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fypos_core::PlantedFile;

    #[test]
    fn live_runtime_reloads_config_and_manifest_changes() {
        let dir = std::env::temp_dir().join(format!("fypos-reload-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let cfg_path = dir.join("config.toml");
        let manifest_path = dir.join("decoys_manifest.json");
        let log_path = dir.join("events.jsonl");

        let initial_cfg = Config {
            monitoring_enabled: true,
            freeze_on_hit: true,
            ..Default::default()
        };
        initial_cfg.save(&cfg_path).unwrap();
        DecoyManifest::default().save(&manifest_path).unwrap();

        let mut rt = LiveRuntime::load(cfg_path.clone(), manifest_path.clone(), log_path, false);
        assert!(rt.monitoring_enabled());
        assert_eq!(rt.index.read().unwrap().len(), 0);

        // Update config.toml and decoys_manifest.json (changing file length guarantees stamp diff).
        let updated_cfg = Config {
            monitoring_enabled: false,
            freeze_on_hit: false,
            ..Default::default()
        };
        updated_cfg.save(&cfg_path).unwrap();

        let mut manifest = DecoyManifest::default();
        manifest.insert(PlantedFile {
            decoy_id: "home-passwords".to_string(),
            role: "password-list".to_string(),
            path: r"C:\Users\Alice\passwords.txt".to_string(),
            sha256: "abc".to_string(),
            planted_at: "2026-12-24T12:00:00Z".to_string(),
        });
        manifest.save(&manifest_path).unwrap();

        rt.reload_if_changed();
        assert!(!rt.monitoring_enabled());
        assert!(!rt.state.read().unwrap().freeze_on_hit);
        assert_eq!(rt.index.read().unwrap().len(), 1);
        assert_eq!(
            rt.index
                .read()
                .unwrap()
                .match_path(r"C:\Users\Alice\passwords.txt"),
            Some("home-passwords")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn report_whitelist_error_does_not_panic_on_missing_log_dir() {
        let temp_log =
            std::env::temp_dir().join(format!("fypos-wl-err-{}.jsonl", std::process::id()));
        let store = LogStore::new(&temp_log);
        report_whitelist_error("missing whitelist.toml", &store, false);
        let events = store.read_all().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].decoy_touched, "whitelist-load-error");
        let _ = fs::remove_file(&temp_log);
    }

    #[test]
    fn hex_json_decoding_and_quarantine_filename_validation() {
        let cfg = Config {
            monitoring_enabled: false,
            ..Default::default()
        };
        let json = serde_json::to_vec(&cfg).unwrap();
        let hex_payload: String = json.iter().map(|b| format!("{b:02x}")).collect();
        let decoded: Config = decode_hex_json(&hex_payload, "Config").unwrap();
        assert_eq!(decoded, cfg);
        assert!(decode_hex_json::<Config>("zz", "Config").is_err());

        // Strict quarantine filename checks prevent path traversal.
        assert!(validate_quarantine_filename("123_bad.exe.quarantined").is_ok());
        assert!(validate_quarantine_filename(r"..\bad.exe.quarantined").is_err());
        assert!(validate_quarantine_filename(r"C:\bad.exe.quarantined").is_err());
        assert!(validate_quarantine_filename("sub/bad.exe.quarantined").is_err());
        assert!(validate_quarantine_filename("not_quarantined.exe").is_err());

        // Startup backup ID check prevents path traversal.
        assert!(validate_startup_backup_id("1700000000_MyApp.lnk").is_ok());
        assert!(validate_startup_backup_id(r"..\evil").is_err());
        assert!(validate_startup_backup_id("a/b").is_err());
    }

    #[test]
    fn verified_temp_json_rejects_swapped_file_and_checks_ui_event_types() {
        let dir = std::env::temp_dir().join(format!("fypos-verify-json-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let tmp = dir.join("manifest.json");
        let bytes = serde_json::to_vec(&DecoyManifest::default()).unwrap();
        let good_sha = sha256_hex(&bytes);
        fs::write(&tmp, &bytes).unwrap();

        // Tamper with file after digest was computed -> must fail.
        let tampered = b"{\"files\":{\"evil\":{\"decoy_id\":\"x\",\"role\":\"x\",\"path\":\"x\",\"sha256\":\"x\",\"planted_at\":\"x\"}}}";
        fs::write(&tmp, tampered).unwrap();
        assert!(
            read_verified_temp_json::<DecoyManifest>(&tmp, &good_sha, "DecoyManifest").is_err()
        );

        // Exact matching bytes succeed.
        fs::write(&tmp, &bytes).unwrap();
        assert!(read_verified_temp_json::<DecoyManifest>(&tmp, &good_sha, "DecoyManifest").is_ok());

        // --append-event-hex allows ONLY EventAction::Trusted with valid absolute path + SHA-256.
        let base_event = EventRecord {
            timestamp: "2026-12-26T05:30:00Z".to_string(),
            file_path: r"C:\Tools\reader.exe".to_string(),
            sha256: Some("aa".repeat(32)),
            parent_process: None,
            command_line: None,
            decoy_touched: "home-passwords".to_string(),
            action: EventAction::Trusted,
            pid: 1234,
            process_start_time: Some(500),
            process_name: "reader.exe".to_string(),
        };
        assert!(validate_ui_appended_event(&base_event).is_ok());
        for bad in [
            EventAction::Frozen,
            EventAction::Quarantined,
            EventAction::Resumed,
            EventAction::AllowedWhitelisted,
            EventAction::Logged,
        ] {
            let mut ev = base_event.clone();
            ev.action = bad;
            assert!(validate_ui_appended_event(&ev).is_err());
        }
        let mut no_hash = base_event.clone();
        no_hash.sha256 = None;
        assert!(validate_ui_appended_event(&no_hash).is_err());

        // Quarantine restore requires daemon metadata and never overwrites existing file.
        let qfile = dir.join("aaa_sample.exe.quarantined");
        let qbytes = b"sample-exe-bytes";
        fs::write(&qfile, qbytes).unwrap();
        assert!(restore_quarantine_from_metadata(&qfile).is_err());

        let orig = dir.join("restored_sample.exe");
        let meta = QuarantineMetadata {
            original_path: orig.to_string_lossy().to_string(),
            sha256: Some(sha256_hex(qbytes)),
            quarantined_at: "2026-12-26T05:30:00Z".to_string(),
            pid: 1234,
            decoy_touched: "home-passwords".to_string(),
        };
        meta.save(quarantine_meta_path(&qfile)).unwrap();

        // Existing file blocks overwrite.
        fs::write(&orig, b"EXISTING").unwrap();
        assert!(restore_quarantine_from_metadata(&qfile).is_err());
        assert_eq!(fs::read(&orig).unwrap(), b"EXISTING");

        // Removing existing file lets restore succeed and cleans up sidecar.
        fs::remove_file(&orig).unwrap();
        assert_eq!(restore_quarantine_from_metadata(&qfile).unwrap(), orig);
        assert_eq!(fs::read(&orig).unwrap(), qbytes);
        assert!(!qfile.exists());
        assert!(!quarantine_meta_path(&qfile).exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn always_allow_state_verifies_hash_and_rolls_back_on_log_failure() {
        let dir = std::env::temp_dir().join(format!("fypos-always-allow-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let exe = dir.join("reader.exe");
        let exe_bytes = b"trusted-reader-binary";
        fs::write(&exe, exe_bytes).unwrap();
        let good_sha = sha256_hex(exe_bytes);

        let cfg_path = dir.join("config.toml");
        let initial_cfg = Config::default();
        initial_cfg.save(&cfg_path).unwrap();

        // 1. Hash mismatch aborts without modifying config.toml or events.jsonl.
        let bad_log = LogStore::new(dir.join("events.jsonl"));
        let bad_req = AlwaysAllowRequest {
            exe_path: exe.to_string_lossy().to_string(),
            sha256: "ff".repeat(32),
            decoy_touched: "home-passwords".to_string(),
            pid: 100,
            process_start_time: Some(200),
            process_name: "reader.exe".to_string(),
            resume_live: false,
        };
        assert!(apply_always_allow_state(&bad_req, &cfg_path, &bad_log).is_err());
        assert!(Config::load(&cfg_path).unwrap().allowed_programs.is_empty());

        // 2. If appending the Trusted event fails (log path is a directory), config.toml rolls back.
        let dir_as_log = dir.join("events_is_dir");
        fs::create_dir_all(&dir_as_log).unwrap();
        let good_req = AlwaysAllowRequest {
            sha256: good_sha.clone(),
            ..bad_req
        };
        assert!(
            apply_always_allow_state(&good_req, &cfg_path, &LogStore::new(&dir_as_log)).is_err()
        );
        assert!(
            Config::load(&cfg_path).unwrap().allowed_programs.is_empty(),
            "config.toml must roll back when events.jsonl append fails"
        );

        // 3. Valid request updates both config.toml and events.jsonl atomically and records added_at.
        apply_always_allow_state(&good_req, &cfg_path, &bad_log).unwrap();
        let loaded = Config::load(&cfg_path).unwrap();
        assert_eq!(loaded.allowed_programs.len(), 1);
        assert_eq!(loaded.allowed_programs[0].sha256, good_sha);
        assert!(loaded.allowed_programs[0].added_at.is_some());
        let events = bad_log.read_all().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].action, EventAction::Trusted);

        // 4. verify_allowed_programs reports Ok, Changed, and Missing accurately.
        let statuses = verify_allowed_programs(&loaded.allowed_programs);
        let key = normalize_exe_path(&exe.to_string_lossy());
        assert_eq!(statuses.get(&key), Some(&AllowedProgramFileStatus::Ok));

        fs::write(&exe, b"updated-reader-binary").unwrap();
        let changed = verify_allowed_programs(&loaded.allowed_programs);
        assert_eq!(changed.get(&key), Some(&AllowedProgramFileStatus::Changed));

        fs::remove_file(&exe).unwrap();
        let missing = verify_allowed_programs(&loaded.allowed_programs);
        assert_eq!(missing.get(&key), Some(&AllowedProgramFileStatus::Missing));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract_error_file_arg_and_not_found_detection() {
        let args = vec![
            "--error-file".to_string(),
            r"C:\Temp\err.txt".to_string(),
            "--disable-startup-entry".to_string(),
            "a.json".to_string(),
        ];
        let (err_file, rest) = extract_error_file_arg(&args);
        assert_eq!(err_file, Some(PathBuf::from(r"C:\Temp\err.txt")));
        assert_eq!(rest, vec!["--disable-startup-entry", "a.json"]);

        assert!(is_not_found_tool_error(
            "ERROR: The system was unable to find the specified registry key or value."
        ));
        assert!(is_not_found_tool_error(
            "ERROR: The specified task name \"FYPOSTest\" does not exist in the system."
        ));
        assert!(!is_not_found_tool_error("ERROR: Access is denied."));
    }

    #[test]
    fn remove_unmodified_manifest_decoys_preserves_modified_and_real_files() {
        let dir = std::env::temp_dir().join(format!(
            "fypos-uninstall-decoys-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let untouched = dir.join("decoy_untouched.txt");
        let untouched_bytes = b"FYPOS_UNTOUCHED_DECOY";
        fs::write(&untouched, untouched_bytes).unwrap();

        let modified = dir.join("decoy_modified.txt");
        fs::write(&modified, b"USER_EDITED_THIS").unwrap();

        let real_file = dir.join("real_user_file.txt");
        fs::write(&real_file, b"REAL_USER_DATA").unwrap();

        let manifest_path = dir.join("decoys_manifest.json");
        let mut manifest = DecoyManifest::default();
        manifest.insert(PlantedFile {
            decoy_id: "home-passwords".to_string(),
            role: "password-list".to_string(),
            path: untouched.to_string_lossy().to_string(),
            sha256: sha256_hex(untouched_bytes),
            planted_at: "2026-12-28T00:00:00Z".to_string(),
        });
        manifest.insert(PlantedFile {
            decoy_id: "home-passwords".to_string(),
            role: "password-list".to_string(),
            path: modified.to_string_lossy().to_string(),
            sha256: sha256_hex(b"ORIGINAL_DECOY_BYTES"),
            planted_at: "2026-12-28T00:00:00Z".to_string(),
        });
        manifest.save(&manifest_path).unwrap();

        let (removed, skipped) = remove_unmodified_manifest_decoys(&manifest_path).unwrap();
        assert_eq!(removed, 1);
        assert_eq!(skipped, 1);
        assert!(!untouched.exists(), "unchanged decoy must be removed");
        assert!(modified.exists(), "modified file must be preserved");
        assert!(real_file.exists(), "untracked real file must be preserved");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn daemon_log_rotates_when_exceeding_max_bytes() {
        let dir = std::env::temp_dir().join(format!("fypos-log-rotate-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let log_path = dir.join("daemon.log");
        let rotated_path = dir.join("daemon.log.old");

        // Write enough lines with a small threshold to trigger rotation.
        for i in 0..20 {
            append_log_line_to(&log_path, 256, "INFO", &format!("message number {i:03} padding padding"));
        }

        assert!(log_path.exists());
        assert!(rotated_path.exists(), "expected rotated daemon.log.old");
        let active_len = fs::metadata(&log_path).unwrap().len();
        let old_len = fs::metadata(&rotated_path).unwrap().len();
        assert!(active_len < 512, "active log should stay bounded: {active_len}");
        assert!(old_len >= 256, "rotated log should hold previous chunk: {old_len}");

        let _ = fs::remove_dir_all(&dir);
    }
}
