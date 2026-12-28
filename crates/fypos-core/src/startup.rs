//! Daemon startup mode and persistence/autostart baseline scanner.
//!
//! Captures snapshots of:
//! - Registry `Run` / `RunOnce` keys (`HKCU` and `HKLM`)
//! - User and `ProgramData` Startup folders
//! - Scheduled Tasks under `C:\Windows\System32\Tasks`
//!
//! Diffs current state against a saved baseline and flags suspicious new/modified entries.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::decoys::PathContext;
use crate::log_store::{now_utc_iso8601, sha256_file};
use crate::signature::verify_authenticode;

pub const STARTUP_BASELINE_PATH: &str = r"C:\ProgramData\FYPOS\startup_baseline.json";
pub const STARTUP_DIFF_PATH: &str = r"C:\ProgramData\FYPOS\startup_diff.json";
pub const STARTUP_BACKUP_DIR: &str = r"C:\ProgramData\FYPOS\startup_backups";
pub const STARTUP_NOTIFY_STATE_PATH: &str = r"C:\ProgramData\FYPOS\startup_notify_state.json";

/// Persisted set of already-notified startup entry signatures so daemon restarts
/// never re-toast the same new/modified/suspicious entry while changes still notify.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupNotifyState {
    #[serde(default)]
    pub notified_signatures: std::collections::BTreeSet<String>,
}

impl StartupNotifyState {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read startup notify state {}", path.display()))?;
        serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse startup notify state {}", path.display()))
    }

    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        write_json_pretty(path.as_ref(), self, "startup notify state")
    }
}

/// Stable notification signature for a startup alert (`kind`: `"suspicious"`, `"new"`, or `"modified"`).
pub fn startup_entry_notify_signature(kind: &str, entry: &StartupEntry) -> String {
    format!(
        "{kind}|{:?}|{}|{}|{}",
        entry.source,
        entry.name.to_ascii_lowercase(),
        entry.command,
        entry.sha256.as_deref().unwrap_or("")
    )
}

/// Compute the result of a startup scan without ever silently accepting new entries
/// into an existing baseline.
///
/// - When `accepted_baseline` is `None` (first install), returns `(Some(current), diff)` where
///   `diff = diff_baselines(current, current, ctx)` so pre-existing suspicious entries are STILL
///   flagged immediately and nothing becomes `trusted = true`.
/// - When `accepted_baseline` is `Some(prev)`, returns `(None, diff_baselines(prev, current, ctx))`
///   so `startup_baseline.json` is never overwritten and new/modified entries stay visible until
///   the user reviews them.
pub fn compute_background_startup_scan(
    accepted_baseline: Option<&StartupBaseline>,
    current: &StartupBaseline,
    ctx: &PathContext,
) -> (Option<StartupBaseline>, StartupDiff) {
    match accepted_baseline {
        Some(prev) => (None, diff_baselines(prev, current, ctx)),
        None => {
            let mut initial = current.clone();
            for entry in &mut initial.entries {
                entry.trusted = false;
            }
            let diff = diff_baselines(&initial, &initial, ctx);
            (Some(initial), diff)
        }
    }
}

/// Determine which startup alerts in `diff` have not yet been notified, update `notify_state`
/// (pruning resolved signatures so re-added entries notify again), and return
/// `(entry_name, source_label, reasons)` tuples for toast notifications.
pub fn collect_unnotified_startup_alerts(
    diff: &StartupDiff,
    notify_state: &mut StartupNotifyState,
) -> (Vec<(String, String, Vec<String>)>, bool) {
    collect_unnotified_startup_alerts_with_trust_check(diff, notify_state, is_trusted_fypos_task)
}

/// Testable core of [`collect_unnotified_startup_alerts`] accepting a custom trust predicate.
pub fn collect_unnotified_startup_alerts_with_trust_check(
    diff: &StartupDiff,
    notify_state: &mut StartupNotifyState,
    is_trusted_task: impl Fn(&StartupEntry) -> bool,
) -> (Vec<(String, String, Vec<String>)>, bool) {
    let mut active_sigs = std::collections::BTreeSet::new();
    let mut alerts = Vec::new();
    let mut seen_keys = std::collections::BTreeSet::new();
    let mut dirty = false;

    for susp in &diff.suspicious {
        if is_trusted_task(&susp.entry) {
            continue;
        }
        let sig = startup_entry_notify_signature("suspicious", &susp.entry);
        seen_keys.insert(susp.entry.key());
        active_sigs.insert(sig.clone());
        if notify_state.notified_signatures.insert(sig) {
            dirty = true;
            alerts.push((
                susp.entry.name.clone(),
                susp.entry.source.label().to_string(),
                susp.reasons.clone(),
            ));
        }
    }

    for entry in &diff.added {
        if is_trusted_task(entry) || seen_keys.contains(&entry.key()) {
            continue;
        }
        let sig = startup_entry_notify_signature("new", entry);
        seen_keys.insert(entry.key());
        active_sigs.insert(sig.clone());
        if notify_state.notified_signatures.insert(sig) {
            dirty = true;
            alerts.push((
                entry.name.clone(),
                entry.source.label().to_string(),
                vec!["new startup entry detected".to_string()],
            ));
        }
    }

    for (_, new_entry) in &diff.modified {
        if is_trusted_task(new_entry) || seen_keys.contains(&new_entry.key()) {
            continue;
        }
        let sig = startup_entry_notify_signature("modified", new_entry);
        seen_keys.insert(new_entry.key());
        active_sigs.insert(sig.clone());
        if notify_state.notified_signatures.insert(sig) {
            dirty = true;
            alerts.push((
                new_entry.name.clone(),
                new_entry.source.label().to_string(),
                vec!["startup entry changed".to_string()],
            ));
        }
    }

    let before_len = notify_state.notified_signatures.len();
    notify_state
        .notified_signatures
        .retain(|s| active_sigs.contains(s));
    if notify_state.notified_signatures.len() != before_len {
        dirty = true;
    }

    (alerts, dirty)
}

/// Restorable backup saved before disabling or removing a startup entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupBackup {
    pub id: String,
    pub backed_up_at: String,
    pub entry: StartupEntry,
    /// Copied file path inside `startup_backups\` for Startup Folder entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_file: Option<String>,
}

/// Save a restorable backup for `entry` under `backup_dir`.
///
/// For Startup Folder items, the file itself is copied into `backup_dir` before removal.
pub fn save_startup_backup(entry: &StartupEntry, backup_dir: &Path) -> Result<StartupBackup> {
    fs::create_dir_all(backup_dir)
        .with_context(|| format!("failed to create backup dir {}", backup_dir.display()))?;

    let safe_name: String = entry
        .name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let ts_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let id = format!("{ts_unix}_{safe_name}");

    let backup_file = match entry.source {
        StartupSource::StartupFolderUser | StartupSource::StartupFolderProgramData => {
            let src = Path::new(&entry.command);
            if src.exists() && src.is_file() {
                let dst = backup_dir.join(format!("{id}.bak"));
                fs::copy(src, &dst).with_context(|| {
                    format!(
                        "failed to back up startup file {} to {}",
                        src.display(),
                        dst.display()
                    )
                })?;
                Some(dst.to_string_lossy().to_string())
            } else {
                None
            }
        }
        _ => None,
    };

    let backup = StartupBackup {
        id: id.clone(),
        backed_up_at: now_utc_iso8601(),
        entry: entry.clone(),
        backup_file,
    };
    let meta_path = backup_dir.join(format!("{id}.json"));
    write_json_pretty(&meta_path, &backup, "startup backup")?;
    Ok(backup)
}

/// Load all saved startup backups from `backup_dir` (newest first).
pub fn list_startup_backups(backup_dir: &Path) -> Vec<StartupBackup> {
    let Ok(read_dir) = fs::read_dir(backup_dir) else {
        return Vec::new();
    };
    let mut backups = Vec::new();
    for item in read_dir.flatten() {
        let path = item.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if let Ok(raw) = fs::read_to_string(&path) {
            if let Ok(b) = serde_json::from_str::<StartupBackup>(&raw) {
                backups.push(b);
            }
        }
    }
    backups.sort_by(|a, b| b.backed_up_at.cmp(&a.backed_up_at));
    backups
}

/// Restore a backed-up startup entry (Registry Run/RunOnce, Startup folder file, or Task).
pub fn restore_startup_backup(backup: &StartupBackup, backup_dir: &Path) -> Result<()> {
    let entry = &backup.entry;
    match entry.source {
        StartupSource::RegistryHkcuRun => restore_reg_value(
            r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            &entry.name,
            &entry.command,
        )?,
        StartupSource::RegistryHkcuRunOnce => restore_reg_value(
            r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            &entry.name,
            &entry.command,
        )?,
        StartupSource::RegistryHklmRun => restore_reg_value(
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            &entry.name,
            &entry.command,
        )?,
        StartupSource::RegistryHklmRunOnce => restore_reg_value(
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            &entry.name,
            &entry.command,
        )?,
        StartupSource::StartupFolderUser | StartupSource::StartupFolderProgramData => {
            let Some(bak_path_str) = &backup.backup_file else {
                anyhow::bail!("no backup file recorded for '{}'", entry.name);
            };
            let bak_path = Path::new(bak_path_str);
            let dst = Path::new(&entry.command);
            if dst.exists() {
                anyhow::bail!("destination already exists: {}", dst.display());
            }
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(bak_path, dst).with_context(|| {
                format!(
                    "failed to restore {} to {}",
                    bak_path.display(),
                    dst.display()
                )
            })?;
            let _ = fs::remove_file(bak_path);
        }
        StartupSource::ScheduledTask => {
            let status = crate::config::silent_command("schtasks")
                .args(["/Change", "/TN", &entry.name, "/ENABLE"])
                .status()
                .context("failed to run schtasks /ENABLE")?;
            if !status.success() {
                anyhow::bail!("schtasks /ENABLE exited with {status} (elevation may be required)");
            }
        }
    }

    let meta_path = backup_dir.join(format!("{}.json", backup.id));
    let _ = fs::remove_file(meta_path);
    Ok(())
}

fn restore_reg_value(key: &str, name: &str, command: &str) -> Result<()> {
    let status = crate::config::silent_command("reg")
        .args(["add", key, "/v", name, "/t", "REG_SZ", "/d", command, "/f"])
        .status()
        .context("failed to run reg.exe add")?;
    if !status.success() {
        anyhow::bail!("reg.exe add exited with {status} (elevation may be required)");
    }
    Ok(())
}

/// How `fypos-daemon` is configured to launch automatically on Windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupMode {
    Disabled,
    #[default]
    WindowsService,
    ScheduledTask,
}

impl StartupMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Disabled => "Disabled",
            Self::WindowsService => "Windows Service",
            Self::ScheduledTask => "Scheduled Task",
        }
    }
}

/// Source location where a startup persistence entry was observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupSource {
    RegistryHkcuRun,
    RegistryHkcuRunOnce,
    RegistryHklmRun,
    RegistryHklmRunOnce,
    StartupFolderUser,
    StartupFolderProgramData,
    ScheduledTask,
}

impl StartupSource {
    pub fn label(self) -> &'static str {
        match self {
            Self::RegistryHkcuRun => "HKCU\\...\\Run",
            Self::RegistryHkcuRunOnce => "HKCU\\...\\RunOnce",
            Self::RegistryHklmRun => "HKLM\\...\\Run",
            Self::RegistryHklmRunOnce => "HKLM\\...\\RunOnce",
            Self::StartupFolderUser => "User Startup Folder",
            Self::StartupFolderProgramData => "ProgramData Startup Folder",
            Self::ScheduledTask => "Scheduled Task",
        }
    }
}

/// A single captured autostart entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupEntry {
    pub source: StartupSource,
    pub name: String,
    pub command: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_valid: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    /// Resolved target path when this entry is a `.lnk` shortcut.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_path: Option<String>,
    /// Arguments stored inside a `.lnk` shortcut (or parsed from the entry).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments: Option<String>,
    /// Explicitly trusted by the user in the Startup tab.
    #[serde(default)]
    pub trusted: bool,
}

impl StartupEntry {
    /// Stable identity key used when diffing baselines.
    pub fn key(&self) -> (StartupSource, String) {
        (self.source, self.name.to_ascii_lowercase())
    }
}

/// Baseline snapshot persisted to `C:\ProgramData\FYPOS\startup_baseline.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StartupBaseline {
    pub captured_at: String,
    pub entries: Vec<StartupEntry>,
}

impl StartupBaseline {
    pub fn load_default() -> Result<Self> {
        Self::load(STARTUP_BASELINE_PATH)
    }

    pub fn save_default(&self) -> Result<()> {
        self.save(STARTUP_BASELINE_PATH)
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read startup baseline {}", path.display()))?;
        serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse startup baseline {}", path.display()))
    }

    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        write_json_pretty(path.as_ref(), self, "startup baseline")
    }
}

/// A newly added or modified startup entry flagged as suspicious with reasons.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuspiciousEntry {
    pub entry: StartupEntry,
    pub reasons: Vec<String>,
}

/// Diff between a saved baseline and a fresh scan, persisted to `startup_diff.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StartupDiff {
    pub scanned_at: String,
    pub baseline_captured_at: String,
    pub added: Vec<StartupEntry>,
    pub removed: Vec<StartupEntry>,
    pub modified: Vec<(StartupEntry, StartupEntry)>,
    pub suspicious: Vec<SuspiciousEntry>,
    /// Number of scheduled task files/folders that could not be read (e.g. access denied).
    #[serde(default)]
    pub unreadable_tasks_count: usize,
}

impl StartupDiff {
    pub fn load_default() -> Result<Self> {
        Self::load(STARTUP_DIFF_PATH)
    }

    pub fn save_default(&self) -> Result<()> {
        self.save(STARTUP_DIFF_PATH)
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read startup diff {}", path.display()))?;
        serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse startup diff {}", path.display()))
    }

    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        write_json_pretty(path.as_ref(), self, "startup diff")
    }
}

fn write_json_pretty<T: Serialize>(path: &Path, value: &T, label: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).with_context(|| {
                format!("failed to create dir for {label}: {}", parent.display())
            })?;
        }
    }
    let raw = serde_json::to_string_pretty(value)
        .with_context(|| format!("failed to serialize {label}"))?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, &raw)
        .with_context(|| format!("failed to write temp {label}: {}", tmp.display()))?;
    if fs::rename(&tmp, path).is_err() {
        fs::write(path, &raw)
            .with_context(|| format!("failed to write {label}: {}", path.display()))?;
        let _ = fs::remove_file(&tmp);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Diffing and suspicious-entry heuristics (pure & unit-testable)
// ---------------------------------------------------------------------------

/// Combined baseline + diff persisted atomically in one elevated helper call.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StartupScanBundle {
    pub baseline: StartupBaseline,
    pub diff: StartupDiff,
}

/// Request sent from the non-elevated UI to the elevated daemon helper so current-user
/// entries stay tied to the logged-in user while machine-wide tasks are read with admin rights.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StartupScanRequest {
    pub user_entries: Vec<StartupEntry>,
    #[serde(default)]
    pub user_env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_baseline: Option<StartupBaseline>,
}

/// Build the updated baseline from the current live scan, dropping any entries that no longer
/// exist on Windows while preserving `trusted: true` ONLY for unchanged entries.
///
/// Dropping removed entries ensures that if a removed entry is later re-added, it is detected
/// as **new and untrusted**.
pub fn merge_and_prune_baseline(
    previous: &StartupBaseline,
    current: &StartupBaseline,
) -> StartupBaseline {
    let prev_map: BTreeMap<(StartupSource, String), &StartupEntry> =
        previous.entries.iter().map(|e| (e.key(), e)).collect();
    let entries = current
        .entries
        .iter()
        .map(|entry| {
            let mut updated = entry.clone();
            if let Some(old) = prev_map.get(&entry.key()) {
                let unchanged = old.command == entry.command
                    && old.sha256 == entry.sha256
                    && old.target_path == entry.target_path
                    && old.arguments == entry.arguments;
                updated.trusted = old.trusted && unchanged;
            } else {
                updated.trusted = false;
            }
            updated
        })
        .collect();
    StartupBaseline {
        captured_at: current.captured_at.clone(),
        entries,
    }
}

/// Remove a specific entry from in-memory baseline/diff snapshots (e.g. after removal or when
/// discovered already removed on disk).
pub fn remove_entry_from_snapshots(
    baseline: Option<&mut StartupBaseline>,
    diff: Option<&mut StartupDiff>,
    key: &(StartupSource, String),
) {
    if let Some(base) = baseline {
        base.entries.retain(|e| &e.key() != key);
    }
    if let Some(d) = diff {
        d.added.retain(|e| &e.key() != key);
        d.modified.retain(|(_, new_e)| &new_e.key() != key);
        d.suspicious.retain(|s| &s.entry.key() != key);
    }
}

/// Compare `current` against `baseline` and flag suspicious added/modified entries.
pub fn diff_baselines(
    baseline: &StartupBaseline,
    current: &StartupBaseline,
    ctx: &PathContext,
) -> StartupDiff {
    diff_baselines_with_trust_check(baseline, current, ctx, is_trusted_fypos_task)
}

/// Testable core of [`diff_baselines`] accepting a custom trusted-FYPOS-task predicate.
pub fn diff_baselines_with_trust_check(
    baseline: &StartupBaseline,
    current: &StartupBaseline,
    ctx: &PathContext,
    is_trusted_task: impl Fn(&StartupEntry) -> bool,
) -> StartupDiff {
    let base_map: BTreeMap<(StartupSource, String), &StartupEntry> =
        baseline.entries.iter().map(|e| (e.key(), e)).collect();
    let curr_map: BTreeMap<(StartupSource, String), &StartupEntry> =
        current.entries.iter().map(|e| (e.key(), e)).collect();

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut modified = Vec::new();
    let mut suspicious = Vec::new();

    for (key, entry) in &curr_map {
        // FYPOS's own verified scheduled task is never flagged as new, modified (e.g. after an
        // upgrade replaces fypos-daemon.exe), or suspicious. Look-alikes fail is_trusted_task
        // and continue through normal diff & suspicious checks.
        if is_trusted_task(entry) {
            continue;
        }
        match base_map.get(key) {
            None => {
                let reasons = assess_suspicious_entry(entry, ctx);
                if !reasons.is_empty() {
                    suspicious.push(SuspiciousEntry {
                        entry: (*entry).clone(),
                        reasons,
                    });
                }
                added.push((*entry).clone());
            }
            Some(old) => {
                let changed = old.command != entry.command
                    || old.sha256 != entry.sha256
                    || old.target_path != entry.target_path
                    || old.arguments != entry.arguments;
                if changed {
                    modified.push(((*old).clone(), (*entry).clone()));
                }
                // Run suspicious checks on EVERY entry (including the first baseline).
                // An unchanged entry is skipped only if the user explicitly trusted it.
                if changed || !old.trusted {
                    let reasons = assess_suspicious_entry(entry, ctx);
                    if !reasons.is_empty() {
                        suspicious.push(SuspiciousEntry {
                            entry: (*entry).clone(),
                            reasons,
                        });
                    }
                }
            }
        }
    }

    for (key, entry) in &base_map {
        if !curr_map.contains_key(key) {
            removed.push((*entry).clone());
        }
    }

    StartupDiff {
        scanned_at: current.captured_at.clone(),
        baseline_captured_at: baseline.captured_at.clone(),
        added,
        removed,
        modified,
        suspicious,
        unreadable_tasks_count: 0,
    }
}

/// Strictly split a command line into `(executable_path, trimmed_args)` for trust verification.
///
/// Rejects unmatched quotes or non-`.exe` unquoted prefixes.
fn split_command_and_args(command: &str) -> Option<(String, String)> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(after_open) = trimmed.strip_prefix('"') {
        let close_idx = after_open.find('"')?;
        let exe = after_open[..close_idx].trim();
        if exe.is_empty() {
            return None;
        }
        let rest = after_open[close_idx + 1..].trim();
        return Some((exe.to_string(), rest.to_string()));
    }
    let lower = trimmed.to_ascii_lowercase();
    let exe_pos = lower.find(".exe")?;
    let end = exe_pos + 4;
    let boundary_ok = end == trimmed.len() || trimmed[end..].starts_with(char::is_whitespace);
    if !boundary_ok {
        return None;
    }
    let exe = trimmed[..end].trim();
    let rest = trimmed[end..].trim();
    if exe.is_empty() {
        return None;
    }
    Some((exe.to_string(), rest.to_string()))
}

fn normalize_for_exact_compare(raw: &str) -> String {
    let s = raw.trim().replace('/', "\\");
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
    stripped.to_ascii_lowercase()
}

/// Testable core of [`is_trusted_fypos_task`] accepting a custom protected-install path check.
pub fn is_trusted_fypos_task_with_path_check(
    entry: &StartupEntry,
    is_protected_install_exe: impl Fn(&Path) -> bool,
) -> bool {
    if entry.source != StartupSource::ScheduledTask {
        return false;
    }
    let clean_name = entry.name.trim().trim_start_matches(['\\', '/']);
    if !clean_name.eq_ignore_ascii_case("fypos") {
        return false;
    }
    let Some((cmd_exe, cmd_args)) = split_command_and_args(&entry.command) else {
        return false;
    };
    let norm_cmd_exe = normalize_for_exact_compare(&cmd_exe);
    if let Some(ep) = entry.executable_path.as_deref() {
        if normalize_for_exact_compare(ep) != norm_cmd_exe {
            return false;
        }
    }
    if let Some(tp) = entry.target_path.as_deref() {
        if normalize_for_exact_compare(tp) != norm_cmd_exe {
            return false;
        }
    }
    let args_ok = match entry
        .arguments
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => cmd_args.eq_ignore_ascii_case("--daemon"),
        Some(extra) => cmd_args.is_empty() && extra.eq_ignore_ascii_case("--daemon"),
    };
    if !args_ok {
        return false;
    }
    let clean_path = cmd_exe.trim().replace('/', "\\");
    let clean_path = clean_path.strip_prefix(r"\\?\").unwrap_or(&clean_path);
    is_protected_install_exe(Path::new(clean_path))
}

/// Return `true` if `entry` is FYPOS's own scheduled task pointing strictly to the installed,
/// admin-only `fypos-daemon.exe` invoked with exact argument `--daemon`.
pub fn is_trusted_fypos_task(entry: &StartupEntry) -> bool {
    is_trusted_fypos_task_with_path_check(entry, crate::config::is_installed_fypos_daemon_path)
}

/// Normalize a startup executable path before checking existence or folder permissions:
/// strips surrounding quotes (before and after env expansion), expands `%VAR%` environment
/// variables, strips Windows `\\?\` / `\\?\UNC\` extended-length prefixes, and turns `/` into `\`.
pub fn normalize_startup_exe_path(raw: &str, ctx: &PathContext) -> Option<String> {
    let mut s = raw.trim().to_string();
    if s.is_empty() {
        return None;
    }
    if let Some(stripped) = s.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
        s = stripped.trim().to_string();
    }
    s = ctx.expand_env(&s);
    if let Some(stripped) = s.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
        s = stripped.trim().to_string();
    }
    s = s.replace('/', "\\");
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        s = format!(r"\\{rest}");
    } else if let Some(rest) = s.strip_prefix(r"\\?\unc\") {
        s = format!(r"\\{rest}");
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        s = rest.to_string();
    }
    let s = s.trim();
    if s.is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

/// Pure check deciding whether a missing program path sits in an admin-only folder.
///
/// Rejects known user-writable locations immediately; otherwise inspects the provided
/// `icacls` output and fails safe (`false`) when ACLs cannot be verified.
pub fn is_admin_only_missing_path_with_acl(
    path_str: &str,
    ctx: &PathContext,
    icacls_stdout: Option<&str>,
) -> bool {
    let Some(norm) = normalize_startup_exe_path(path_str, ctx) else {
        return false;
    };
    let parent = match Path::new(&norm).parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => return false,
    };
    let lower_parent = ensure_trailing_slash(&parent.to_string_lossy().to_ascii_lowercase());

    // Any known user-writable location is never admin-only (something could be placed there later).
    for marker in [
        "\\users\\",
        "\\temp\\",
        "\\tmp\\",
        "\\downloads\\",
        "\\desktop\\",
        "\\target\\debug\\",
        "\\target\\release\\",
        "\\programdata\\",
    ] {
        if lower_parent.contains(marker) {
            return false;
        }
    }
    for var in ["USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP"] {
        if let Some(val) = ctx.get_var(var) {
            let root = ensure_trailing_slash(&val.replace('/', "\\").to_ascii_lowercase());
            if lower_parent.starts_with(&root) {
                return false;
            }
        }
    }

    match icacls_stdout {
        Some(stdout) => !crate::config::icacls_grants_standard_user_write(stdout),
        None => false,
    }
}

/// Check whether a missing program path sits in an admin-only folder by checking user-writable
/// markers and running `icacls` on the nearest existing ancestor directory.
pub fn is_admin_only_missing_path(path_str: &str, ctx: &PathContext) -> bool {
    let Some(norm) = normalize_startup_exe_path(path_str, ctx) else {
        return false;
    };
    // Fast fail for known user-writable paths before touching the filesystem or spawning icacls.
    if !is_admin_only_missing_path_with_acl(&norm, ctx, Some("")) {
        return false;
    }

    #[cfg(windows)]
    {
        let mut cur = Path::new(&norm).parent();
        while let Some(dir) = cur {
            if dir.as_os_str().is_empty() {
                break;
            }
            if dir.exists() {
                if crate::config::is_symlink_or_reparse(dir) {
                    return false;
                }
                let Ok(out) = crate::config::silent_command("icacls").arg(dir).output() else {
                    return false;
                };
                if !out.status.success() {
                    return false;
                }
                let stdout = String::from_utf8_lossy(&out.stdout);
                return is_admin_only_missing_path_with_acl(&norm, ctx, Some(&stdout));
            }
            cur = dir.parent();
        }
        false
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Return the normalized executable/target path for a startup entry, handling quotes,
/// environment variables, and `\\?\` extended-length prefixes.
fn resolved_entry_exe_path(entry: &StartupEntry, ctx: &PathContext) -> Option<String> {
    let expanded_cmd = ctx.expand_env(&entry.command);
    let candidate = entry
        .target_path
        .as_deref()
        .or(entry.executable_path.as_deref())
        .and_then(|p| normalize_startup_exe_path(p, ctx))
        .or_else(|| {
            extract_executable_path(&expanded_cmd).and_then(|p| normalize_startup_exe_path(&p, ctx))
        });
    candidate
}

/// Return `true` when a startup entry points to a missing program in an admin-only folder
/// (so the UI can display a neutral `"Leftover: program not found"` label).
pub fn is_missing_admin_only_leftover(entry: &StartupEntry, ctx: &PathContext) -> bool {
    if entry.signature_valid.is_some() || is_trusted_fypos_task(entry) {
        return false;
    }
    let Some(exe) = resolved_entry_exe_path(entry, ctx) else {
        return false;
    };
    !Path::new(&exe).exists() && is_admin_only_missing_path(&exe, ctx)
}

/// Evaluate heuristics on a startup entry and return all matching suspicion reasons.
pub fn assess_suspicious_entry(entry: &StartupEntry, ctx: &PathContext) -> Vec<String> {
    assess_suspicious_entry_inner(entry, ctx, None, None)
}

/// Deterministic variant of [`assess_suspicious_entry`] for tests (explicit missing status and
/// optional `icacls` output).
pub fn assess_suspicious_entry_with_acl(
    entry: &StartupEntry,
    ctx: &PathContext,
    program_is_missing: bool,
    icacls_stdout: Option<&str>,
) -> Vec<String> {
    assess_suspicious_entry_inner(entry, ctx, Some(program_is_missing), icacls_stdout)
}

fn assess_suspicious_entry_inner(
    entry: &StartupEntry,
    ctx: &PathContext,
    missing_override: Option<bool>,
    icacls_override: Option<&str>,
) -> Vec<String> {
    if is_trusted_fypos_task(entry) {
        return Vec::new();
    }
    let mut reasons = Vec::new();
    let clean_name = entry.name.trim().trim_start_matches(['\\', '/']);
    if entry.source == StartupSource::ScheduledTask && clean_name.eq_ignore_ascii_case("fypos") {
        reasons.push(
            "FYPOS task does not match the installed, admin-only fypos-daemon.exe --daemon command"
                .to_string(),
        );
    }
    let expanded_cmd = ctx.expand_env(&entry.command);
    let expanded_args = entry
        .arguments
        .as_deref()
        .map(|a| ctx.expand_env(a))
        .unwrap_or_default();
    let combined_cmd = if expanded_args.trim().is_empty() {
        expanded_cmd.clone()
    } else {
        format!("{expanded_cmd} {expanded_args}")
    };
    let cmd_args_lower = combined_cmd.to_ascii_lowercase();
    let cmd_lower = cmd_args_lower.replace('/', "\\");
    let exe_expanded = resolved_entry_exe_path(entry, ctx);
    let exe_lower = exe_expanded
        .as_deref()
        .map(|p| p.replace('/', "\\").to_ascii_lowercase())
        .unwrap_or_default();

    let is_validly_signed = entry.signature_valid == Some(true);

    // 1. Suspicious target paths (%TEMP%, %TMP%, %LOCALAPPDATA%\Temp, \Downloads\ always flagged;
    //    %APPDATA% is NOT flagged alone for validly signed programs).
    let mut bad_roots: Vec<(&str, String)> = Vec::new();
    for (label, var) in [("%TEMP%", "TEMP"), ("%TMP%", "TMP")] {
        if let Some(val) = ctx.get_var(var) {
            bad_roots.push((
                label,
                ensure_trailing_slash(&val.replace('/', "\\").to_ascii_lowercase()),
            ));
        }
    }
    if !is_validly_signed {
        if let Some(val) = ctx.get_var("APPDATA") {
            bad_roots.push((
                "%APPDATA%",
                ensure_trailing_slash(&val.replace('/', "\\").to_ascii_lowercase()),
            ));
        }
    }
    if let Some(local) = ctx.get_var("LOCALAPPDATA") {
        let local_temp = format!(
            "{}temp\\",
            ensure_trailing_slash(&local.replace('/', "\\").to_ascii_lowercase())
        );
        bad_roots.push(("%LOCALAPPDATA%\\Temp", local_temp));
    }

    for (label, root) in &bad_roots {
        if exe_lower.starts_with(root) || cmd_lower.contains(root) {
            reasons.push(format!("runs from suspicious location ({label})"));
        }
    }
    if exe_lower.contains("\\downloads\\") || cmd_lower.contains("\\downloads\\") {
        reasons.push("runs from Downloads folder".to_string());
    }

    // 2. Script interpreters / encoded execution / LOLBins.
    let exe_base = exe_lower.rsplit('\\').next().unwrap_or(&exe_lower);
    let is_powershell_encoded = (exe_base == "powershell.exe"
        || exe_base == "pwsh.exe"
        || cmd_args_lower.contains("powershell.exe")
        || cmd_args_lower.contains("powershell ")
        || cmd_args_lower.contains("pwsh.exe"))
        && (cmd_args_lower.contains(" -enc")
            || cmd_args_lower.contains(" -encodedcommand")
            || cmd_args_lower.contains(" -e "));
    if is_powershell_encoded {
        reasons.push("invokes encoded PowerShell command".to_string());
    }

    if (exe_base == "cmd.exe" || cmd_args_lower.contains("cmd.exe"))
        && (cmd_args_lower.contains(" /c ") || cmd_args_lower.ends_with(" /c"))
    {
        reasons.push("invokes cmd.exe /c".to_string());
    }

    for interp in ["wscript.exe", "cscript.exe", "mshta.exe"] {
        if exe_base == interp || cmd_lower.contains(interp) {
            reasons.push(format!("invokes script interpreter ({interp})"));
        }
    }

    // 3. Missing or invalid Authenticode signature (distinguish missing programs from bad/failed verification).
    match entry.signature_valid {
        Some(false) => {
            reasons.push("lacks a valid Authenticode signature".to_string());
        }
        None => {
            if let Some(ref exe) = exe_expanded {
                let is_missing = missing_override.unwrap_or_else(|| !Path::new(exe).exists());
                if is_missing {
                    let admin_only = match icacls_override {
                        Some(_) => is_admin_only_missing_path_with_acl(exe, ctx, icacls_override),
                        None => is_admin_only_missing_path(exe, ctx),
                    };
                    if !admin_only {
                        reasons.push(
                            "program not found in a user-writable folder (another program could be placed there later)"
                                .to_string(),
                        );
                    }
                } else {
                    reasons.push("Authenticode signature could not be verified".to_string());
                }
            }
        }
        Some(true) => {}
    }

    reasons
}

fn ensure_trailing_slash(s: &str) -> String {
    if s.ends_with('\\') {
        s.to_string()
    } else {
        format!("{s}\\")
    }
}

/// Extract the leading executable or script path from a Windows command line.
pub fn extract_executable_path(command: &str) -> Option<String> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Some(after_quote) = trimmed.strip_prefix('"') {
        if let Some(end) = after_quote.find('"') {
            let candidate = after_quote[..end].trim();
            if !candidate.is_empty() {
                return Some(candidate.to_string());
            }
        }
    }

    // Match common executable/script extensions even when unquoted paths contain spaces.
    let lower = trimmed.to_ascii_lowercase();
    for ext in [
        ".exe", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".scr",
    ] {
        if let Some(pos) = lower.find(ext) {
            let end = pos + ext.len();
            let boundary_ok = end == trimmed.len()
                || trimmed[end..].starts_with(char::is_whitespace)
                || trimmed[end..].starts_with('"');
            if boundary_ok {
                return Some(trimmed[..end].trim().to_string());
            }
        }
    }

    trimmed
        .split_whitespace()
        .next()
        .map(str::to_string)
        .filter(|s| !s.is_empty())
}

// ---------------------------------------------------------------------------
// Live Windows startup scanning
// ---------------------------------------------------------------------------

/// Scan Registry Run/RunOnce, Startup folders, and Scheduled Tasks into a `StartupBaseline`.
pub fn scan_system_startup(ctx: &PathContext) -> StartupBaseline {
    scan_system_startup_with_stats(ctx).0
}

/// Scan only current-user startup sources (`HKCU` Run/RunOnce and user Startup folder).
///
/// Run this in the logged-in user's session so UAC elevation with a different admin account
/// never substitutes the admin's `HKCU` or `%APPDATA%`.
pub fn scan_current_user_startup(ctx: &PathContext) -> Vec<StartupEntry> {
    let mut entries = Vec::new();
    #[cfg(windows)]
    scan_registry_run_keys(ctx, true, false, &mut entries);
    if let Some(appdata) = ctx.get_var("APPDATA") {
        let user_dir =
            PathBuf::from(appdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup");
        scan_startup_folder(
            &user_dir,
            StartupSource::StartupFolderUser,
            ctx,
            &mut entries,
        );
    }
    entries
}

/// Scan machine-wide startup sources (`HKLM` Run/RunOnce, `ProgramData` Startup folder, and
/// Scheduled Tasks under `%SystemRoot%\System32\Tasks`).
pub fn scan_machine_startup_with_stats(ctx: &PathContext) -> (Vec<StartupEntry>, usize) {
    let mut entries = Vec::new();
    let mut unreadable_tasks = 0usize;
    #[cfg(windows)]
    scan_registry_run_keys(ctx, false, true, &mut entries);
    if let Some(program_data) = ctx.get_var("ProgramData") {
        let common_dir =
            PathBuf::from(program_data).join(r"Microsoft\Windows\Start Menu\Programs\Startup");
        scan_startup_folder(
            &common_dir,
            StartupSource::StartupFolderProgramData,
            ctx,
            &mut entries,
        );
    }
    let sysroot = ctx.get_var("SystemRoot").unwrap_or(r"C:\Windows");
    let tasks_dir = PathBuf::from(sysroot).join(r"System32\Tasks");
    scan_scheduled_tasks_dir(
        &tasks_dir,
        &tasks_dir,
        ctx,
        &mut entries,
        &mut unreadable_tasks,
    );
    (entries, unreadable_tasks)
}

/// Merge current-user entries (from the logged-in user) with machine-wide entries (from an
/// elevated scan) into a single [`StartupBaseline`].
pub fn merge_startup_scans(
    mut user_entries: Vec<StartupEntry>,
    machine_entries: Vec<StartupEntry>,
) -> StartupBaseline {
    user_entries.extend(machine_entries);
    StartupBaseline {
        captured_at: now_utc_iso8601(),
        entries: user_entries,
    }
}

/// Like [`scan_system_startup`], also returning how many scheduled task files/folders could not
/// be read (e.g. because administrator permission is required).
pub fn scan_system_startup_with_stats(ctx: &PathContext) -> (StartupBaseline, usize) {
    let user_entries = scan_current_user_startup(ctx);
    let (machine_entries, unreadable_tasks) = scan_machine_startup_with_stats(ctx);
    (
        merge_startup_scans(user_entries, machine_entries),
        unreadable_tasks,
    )
}

/// Parsed target information from a Windows `.lnk` (MS-SHLLINK) shortcut file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LnkTarget {
    pub target_path: Option<String>,
    pub arguments: Option<String>,
}

/// Resolve a `.lnk` file on disk into its target path and arguments.
pub fn resolve_lnk_shortcut(path: &Path) -> Option<LnkTarget> {
    let bytes = fs::read(path).ok()?;
    let mut parsed = parse_lnk_shortcut(&bytes)?;
    if let Some(ref rel) = parsed.target_path {
        // Resolve relative shortcut targets relative to the `.lnk` directory.
        let p = Path::new(rel);
        if !p.is_absolute() {
            if let Some(parent) = path.parent() {
                parsed.target_path = Some(parent.join(p).to_string_lossy().to_string());
            }
        }
    }
    Some(parsed)
}

/// Pure MS-SHLLINK binary parser extracting target path and arguments from a `.lnk` file.
pub fn parse_lnk_shortcut(bytes: &[u8]) -> Option<LnkTarget> {
    // ShellLinkHeader is exactly 0x4C bytes.
    if bytes.len() < 0x4C {
        return None;
    }
    let header_size = u32::from_le_bytes(bytes[0..4].try_into().ok()?);
    if header_size != 0x4C {
        return None;
    }
    const CLSID_SHELL_LINK: [u8; 16] = [
        0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x46,
    ];
    if bytes[4..20] != CLSID_SHELL_LINK {
        return None;
    }

    let flags = u32::from_le_bytes(bytes[0x14..0x18].try_into().ok()?);
    const HAS_LINK_TARGET_ID_LIST: u32 = 0x01;
    const HAS_LINK_INFO: u32 = 0x02;
    const HAS_NAME: u32 = 0x04;
    const HAS_RELATIVE_PATH: u32 = 0x08;
    const HAS_WORKING_DIR: u32 = 0x10;
    const HAS_ARGUMENTS: u32 = 0x20;
    const IS_UNICODE: u32 = 0x80;

    let mut pos = 0x4Cusize;

    // 1. Optional LinkTargetIDList.
    if (flags & HAS_LINK_TARGET_ID_LIST) != 0 {
        if pos + 2 > bytes.len() {
            return None;
        }
        let id_list_size = u16::from_le_bytes(bytes[pos..pos + 2].try_into().ok()?) as usize;
        pos = pos.checked_add(2 + id_list_size)?;
        if pos > bytes.len() {
            return None;
        }
    }

    // 2. Optional LinkInfo (contains LocalBasePath + CommonPathSuffix).
    let mut target_path: Option<String> = None;
    if (flags & HAS_LINK_INFO) != 0 {
        if pos + 4 > bytes.len() {
            return None;
        }
        let info_size = u32::from_le_bytes(bytes[pos..pos + 4].try_into().ok()?) as usize;
        if info_size < 0x1C || pos + info_size > bytes.len() {
            return None;
        }
        let info = &bytes[pos..pos + info_size];
        let info_hdr_size = u32::from_le_bytes(info[4..8].try_into().ok()?) as usize;
        let info_flags = u32::from_le_bytes(info[8..12].try_into().ok()?);
        const VOLUME_ID_AND_LOCAL_BASE_PATH: u32 = 0x01;
        if (info_flags & VOLUME_ID_AND_LOCAL_BASE_PATH) != 0 {
            let mut base = None;
            let mut suffix = None;
            if info_hdr_size >= 0x24 && info.len() >= 0x24 {
                let base_off_u = u32::from_le_bytes(info[0x1C..0x20].try_into().ok()?) as usize;
                let suf_off_u = u32::from_le_bytes(info[0x20..0x24].try_into().ok()?) as usize;
                if base_off_u > 0 && base_off_u < info.len() {
                    base = read_null_utf16(&info[base_off_u..]);
                }
                if suf_off_u > 0 && suf_off_u < info.len() {
                    suffix = read_null_utf16(&info[suf_off_u..]);
                }
            }
            if base.is_none() {
                let base_off = u32::from_le_bytes(info[0x10..0x14].try_into().ok()?) as usize;
                let suf_off = u32::from_le_bytes(info[0x18..0x1C].try_into().ok()?) as usize;
                if base_off > 0 && base_off < info.len() {
                    base = read_null_ascii(&info[base_off..]);
                }
                if suf_off > 0 && suf_off < info.len() {
                    suffix = read_null_ascii(&info[suf_off..]);
                }
            }
            if let Some(b) = base.filter(|s| !s.is_empty()) {
                let s = suffix.unwrap_or_default();
                target_path = Some(if s.is_empty() { b } else { format!("{b}{s}") });
            }
        }
        pos += info_size;
    }

    // 3. StringData entries (in fixed spec order).
    let is_unicode = (flags & IS_UNICODE) != 0;
    let read_string = |cursor: &mut usize| -> Option<String> {
        if *cursor + 2 > bytes.len() {
            return None;
        }
        let count = u16::from_le_bytes(bytes[*cursor..*cursor + 2].try_into().ok()?) as usize;
        *cursor += 2;
        if is_unicode {
            let byte_len = count.checked_mul(2)?;
            if *cursor + byte_len > bytes.len() {
                return None;
            }
            let u16s: Vec<u16> = bytes[*cursor..*cursor + byte_len]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            *cursor += byte_len;
            Some(String::from_utf16_lossy(&u16s))
        } else {
            if *cursor + count > bytes.len() {
                return None;
            }
            let s = bytes[*cursor..*cursor + count]
                .iter()
                .map(|&b| b as char)
                .collect();
            *cursor += count;
            Some(s)
        }
    };

    if (flags & HAS_NAME) != 0 {
        let _ = read_string(&mut pos);
    }
    let mut relative_path = None;
    if (flags & HAS_RELATIVE_PATH) != 0 {
        relative_path = read_string(&mut pos);
    }
    if (flags & HAS_WORKING_DIR) != 0 {
        let _ = read_string(&mut pos);
    }
    let mut arguments = None;
    if (flags & HAS_ARGUMENTS) != 0 {
        arguments = read_string(&mut pos).filter(|s| !s.trim().is_empty());
    }

    if target_path.is_none() {
        target_path = relative_path.filter(|s| !s.trim().is_empty());
    }
    if target_path.is_none() && arguments.is_none() {
        return None;
    }

    Some(LnkTarget {
        target_path,
        arguments,
    })
}

fn read_null_ascii(slice: &[u8]) -> Option<String> {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    if end == 0 {
        return None;
    }
    Some(slice[..end].iter().map(|&b| b as char).collect())
}

fn read_null_utf16(slice: &[u8]) -> Option<String> {
    let u16s: Vec<u16> = slice
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    let end = u16s.iter().position(|&c| c == 0).unwrap_or(u16s.len());
    if end == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&u16s[..end]))
}

fn build_entry(
    source: StartupSource,
    name: String,
    command: String,
    ctx: &PathContext,
) -> StartupEntry {
    let expanded_cmd = ctx.expand_env(&command);
    let raw_exe =
        extract_executable_path(&expanded_cmd).and_then(|p| normalize_startup_exe_path(&p, ctx));

    // Resolve `.lnk` shortcuts so signature, hash, path, and arguments reflect the real target.
    let (executable_path, target_path, arguments) = if let Some(ref exe) = raw_exe {
        if exe.to_ascii_lowercase().ends_with(".lnk") {
            if let Some(lnk) = resolve_lnk_shortcut(Path::new(exe)) {
                let norm_target = lnk
                    .target_path
                    .as_deref()
                    .and_then(|t| normalize_startup_exe_path(t, ctx));
                let resolved_exe = norm_target.clone().or_else(|| raw_exe.clone());
                (resolved_exe, norm_target, lnk.arguments)
            } else {
                (raw_exe, None, None)
            }
        } else {
            (raw_exe, None, None)
        }
    } else {
        (None, None, None)
    };

    let (sha256, signature_valid, signer) = if let Some(ref exe) = executable_path {
        let p = Path::new(exe);
        if p.exists() && p.is_file() {
            let hash = sha256_file(p).ok();
            let sig = verify_authenticode(p);
            (hash, Some(sig.is_valid), sig.signer)
        } else {
            (None, None, None)
        }
    } else {
        (None, None, None)
    };

    StartupEntry {
        source,
        name,
        command,
        executable_path,
        sha256,
        signature_valid,
        signer,
        target_path,
        arguments,
        trusted: false,
    }
}

fn scan_startup_folder(
    dir: &Path,
    source: StartupSource,
    ctx: &PathContext,
    out: &mut Vec<StartupEntry>,
) {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return;
    };
    for entry in read_dir.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if name.eq_ignore_ascii_case("desktop.ini") {
            continue;
        }
        let command = path.to_string_lossy().to_string();
        out.push(build_entry(source, name, command, ctx));
    }
}

/// Decode Windows Task Scheduler XML bytes (handles UTF-16LE/BE with BOM, BOM-less UTF-16LE,
/// UTF-8 BOM, and plain UTF-8).
pub fn decode_task_xml_bytes(bytes: &[u8]) -> Option<String> {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let u16s: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        return String::from_utf16(&u16s).ok();
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let u16s: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .collect();
        return String::from_utf16(&u16s).ok();
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8(bytes[3..].to_vec()).ok();
    }
    if bytes.len() >= 4 && bytes.len().is_multiple_of(2) {
        let sample = bytes.len().min(64);
        let odd_zeros = bytes[..sample]
            .iter()
            .skip(1)
            .step_by(2)
            .filter(|&&b| b == 0)
            .count();
        if odd_zeros * 4 >= sample {
            let u16s: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            if let Ok(s) = String::from_utf16(&u16s) {
                return Some(s);
            }
        }
    }
    String::from_utf8(bytes.to_vec()).ok()
}

/// Filter out built-in Windows OS task folders so the Startup list stays focused on user/app tasks.
pub fn is_builtin_windows_task(rel_name: &str) -> bool {
    let lower = rel_name
        .trim()
        .replace('/', "\\")
        .trim_start_matches('\\')
        .to_ascii_lowercase();
    lower.starts_with(r"microsoft\windows\")
        || lower.starts_with(r"microsoft\windows defender\")
        || lower.starts_with(r"microsoft\xblgamesave\")
}

fn scan_scheduled_tasks_dir(
    root: &Path,
    dir: &Path,
    ctx: &PathContext,
    out: &mut Vec<StartupEntry>,
    unreadable_tasks: &mut usize,
) {
    let read_dir = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_) => {
            *unreadable_tasks += 1;
            return;
        }
    };
    for entry in read_dir.flatten() {
        let path = entry.path();
        let rel_name = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .to_string();
        if path.is_dir() {
            if is_builtin_windows_task(&format!("{rel_name}\\")) {
                continue;
            }
            scan_scheduled_tasks_dir(root, &path, ctx, out, unreadable_tasks);
            continue;
        }
        if !path.is_file() || is_builtin_windows_task(&rel_name) {
            continue;
        }
        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(_) => {
                *unreadable_tasks += 1;
                continue;
            }
        };
        let Some(xml) = decode_task_xml_bytes(&bytes) else {
            *unreadable_tasks += 1;
            continue;
        };
        if let Some(enabled) = extract_xml_tag(&xml, "Enabled") {
            if enabled.eq_ignore_ascii_case("false") {
                continue;
            }
        }
        let Some(cmd) = extract_xml_tag(&xml, "Command") else {
            continue;
        };
        let args = extract_xml_tag(&xml, "Arguments").unwrap_or_default();
        let full_cmd = if args.trim().is_empty() {
            cmd
        } else {
            format!("{cmd} {args}")
        };
        out.push(build_entry(
            StartupSource::ScheduledTask,
            rel_name,
            full_cmd,
            ctx,
        ));
    }
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    let val = xml[start..end].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.replace("&amp;", "&").replace("&quot;", "\""))
    }
}

#[cfg(windows)]
fn scan_registry_run_keys(
    ctx: &PathContext,
    include_hkcu: bool,
    include_hklm: bool,
    out: &mut Vec<StartupEntry>,
) {
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
    use windows::Win32::System::Registry::{
        RegCloseKey, RegEnumValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
        KEY_READ, REG_EXPAND_SZ, REG_SZ,
    };

    let targets = [
        (
            include_hkcu,
            HKEY_CURRENT_USER,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            StartupSource::RegistryHkcuRun,
        ),
        (
            include_hkcu,
            HKEY_CURRENT_USER,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            StartupSource::RegistryHkcuRunOnce,
        ),
        (
            include_hklm,
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            StartupSource::RegistryHklmRun,
        ),
        (
            include_hklm,
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            StartupSource::RegistryHklmRunOnce,
        ),
    ];

    for (enabled, root, subkey, source) in targets {
        if !enabled {
            continue;
        }
        let wide_key: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
        let mut hkey = HKEY::default();
        if unsafe {
            RegOpenKeyExW(
                root,
                PCWSTR::from_raw(wide_key.as_ptr()),
                0,
                KEY_READ,
                &mut hkey,
            )
        } != ERROR_SUCCESS
        {
            continue;
        }

        let mut index = 0u32;
        loop {
            let mut name_buf = vec![0u16; 512];
            let mut name_len = name_buf.len() as u32;
            let mut data_buf = vec![0u8; 4096];
            let mut data_len = data_buf.len() as u32;
            let mut value_type = 0u32;

            let status = unsafe {
                RegEnumValueW(
                    hkey,
                    index,
                    PWSTR(name_buf.as_mut_ptr()),
                    &mut name_len,
                    None,
                    Some(&mut value_type),
                    Some(data_buf.as_mut_ptr()),
                    Some(&mut data_len),
                )
            };
            index += 1;

            if status == ERROR_NO_MORE_ITEMS {
                break;
            }
            if status != ERROR_SUCCESS {
                continue;
            }
            if value_type != REG_SZ.0 && value_type != REG_EXPAND_SZ.0 {
                continue;
            }

            let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let u16_data: Vec<u16> = data_buf[..data_len as usize]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            let end = u16_data
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(u16_data.len());
            let command = String::from_utf16_lossy(&u16_data[..end]);

            out.push(build_entry(source, name, command, ctx));
        }

        unsafe {
            let _ = RegCloseKey(hkey);
        }
    }
}
