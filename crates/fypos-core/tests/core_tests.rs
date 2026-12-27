use fypos_core::{
    assess_suspicious_entry, build_icacls_reset_args, build_icacls_root_acl_args,
    build_takeown_args, can_always_allow_event, check_windows_cmdline_len,
    classify_protection_state, collapse_duplicate_events, decode_task_xml_bytes, diff_baselines,
    event_display_program_label, extract_executable_path, format_unix_local,
    icacls_grants_standard_user_write, is_builtin_windows_task, is_trusted_fypos_task,
    is_unidentified_event, join_windows_args, list_startup_backups, merge_and_prune_baseline,
    now_utc_iso8601, parse_lnk_shortcut, parse_utc_iso8601, quarantine_meta_path,
    quote_windows_arg, remove_entry_from_snapshots, restore_startup_backup, save_startup_backup,
    sha256_hex, unresolved_frozen_event_indices, unresolved_frozen_incidents,
    validate_elevated_install_path, validate_error_file_path, verify_authenticode, Config,
    DaemonStatus, DecoyCommand, DecoyCommandEnvelope, DecoyEntryStatus, DecoyManager,
    DecoyManifest, DecoySpec, DecoyStatusSnapshot, EventAction, EventRecord, LogStore, PathContext,
    PlantFileOutcome, ProtectionState, QuarantineMetadata, RemoveOutcome, StartupBaseline,
    StartupDiff, StartupEntry, StartupSource, VerifyOutcome, WhitelistSpec,
    MAX_WINDOWS_CMDLINE_CHARS,
};
use std::fs;
use std::path::PathBuf;
use tempfile::TempDir;

fn repo_spec_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("specs")
        .join(name)
}

fn test_path_context(root: &TempDir) -> PathContext {
    let base = root.path();
    let mut ctx = PathContext::with_env([
        (
            "USERPROFILE",
            base.join("User").to_string_lossy().to_string(),
        ),
        (
            "APPDATA",
            base.join("User\\AppData\\Roaming")
                .to_string_lossy()
                .to_string(),
        ),
        (
            "LOCALAPPDATA",
            base.join("User\\AppData\\Local")
                .to_string_lossy()
                .to_string(),
        ),
        (
            "ProgramFiles",
            base.join("Program Files").to_string_lossy().to_string(),
        ),
        (
            "ProgramFiles(x86)",
            base.join("Program Files (x86)")
                .to_string_lossy()
                .to_string(),
        ),
        (
            "ProgramData",
            base.join("ProgramData").to_string_lossy().to_string(),
        ),
        (
            "SystemRoot",
            base.join("Windows").to_string_lossy().to_string(),
        ),
    ]);
    ctx.steam_path = Some(
        base.join("User\\AppData\\Local\\Programs\\Steam")
            .to_string_lossy()
            .to_string(),
    );
    ctx
}

#[test]
fn parses_real_decoys_and_whitelist_specs() {
    let decoys = DecoySpec::load(repo_spec_path("decoys.toml")).expect("parse decoys.toml");
    assert!(!decoys.variables.is_empty());
    assert!(!decoys.pools.is_empty());
    assert!(!decoys.browser_secrets.chromium.is_empty());
    assert!(!decoys.chromium_wallet_addons.is_empty());
    assert!(!decoys.firefox_wallet_addons.is_empty());
    assert!(decoys.get("brave").is_some());
    assert!(decoys.get("steam").is_some());
    assert!(decoys.get("metamask").is_some());
    assert!(!decoys.wallet_apps.is_empty());

    let steam = decoys.get("steam").unwrap();
    assert_eq!(steam.registry.len(), 1);
    assert_eq!(steam.registry[0].value, "SteamPath");

    let whitelist =
        WhitelistSpec::load(repo_spec_path("whitelist.toml")).expect("parse whitelist.toml");
    assert!(whitelist.is_protected_name("System"));
    assert!(whitelist.is_protected_name("LSASS.EXE"));
    assert!(whitelist.is_protected_name("explorer.exe"));
    assert!(whitelist.is_protected_name("MsMpEng.exe"));
    assert!(!whitelist.is_protected_name("totally_not_whitelisted.exe"));
    assert!(!whitelist.known_readers.is_empty());
    assert!(whitelist.is_trusted_vendor_signer("ESET, spol. s r.o."));
    assert!(whitelist.is_trusted_vendor_signer("Veeam Software Group GmbH"));
    assert!(!whitelist.is_trusted_vendor_signer("Unknown Publisher"));
}

#[test]
fn expands_windows_env_vars_and_spec_placeholders() {
    let decoys = DecoySpec::load(repo_spec_path("decoys.toml")).expect("parse decoys.toml");
    let ctx = PathContext::with_env([
        ("USERPROFILE", r"C:\Users\Alice"),
        ("APPDATA", r"C:\Users\Alice\AppData\Roaming"),
        ("LOCALAPPDATA", r"C:\Users\Alice\AppData\Local"),
        ("ProgramFiles", r"C:\Program Files"),
        ("ProgramFiles(x86)", r"C:\Program Files (x86)"),
    ]);

    // Case-insensitive env expansion, preserving unknown vars.
    assert_eq!(
        ctx.expand_env(r"%localappdata%\Test\%unknown%\data"),
        r"C:\Users\Alice\AppData\Local\Test\%unknown%\data"
    );

    // Entry-scoped {user-data} + {leveldb:...} expansion.
    let brave = decoys.get("brave").unwrap();
    let login_data = ctx.expand_spec_path(&brave.files[1].path, &decoys, Some(brave));
    assert_eq!(
        login_data,
        r"C:\Users\Alice\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Login Data"
    );
    let leveldb = ctx.expand_spec_path(&brave.files[5].path, &decoys, Some(brave));
    assert!(leveldb.ends_with(r"Local Storage\leveldb\000003.log"));

    // `{pick:key:pool}` expansion is deterministic and draws from the spec pool.
    let home_pw = decoys.get("home-passwords").unwrap();
    let pw1 = ctx.expand_spec_path(&home_pw.files[0].path, &decoys, Some(home_pw));
    let pw2 = ctx.expand_spec_path(&home_pw.files[0].path, &decoys, Some(home_pw));
    assert_eq!(pw1, pw2);
    assert!(pw1.starts_with(r"C:\Users\Alice\"));
    let filename = pw1.rsplit('\\').next().unwrap();
    assert!(decoys.pools["passwords"].iter().any(|p| p == filename));

    // `{decoy-browser}` and `{firefox-default}` and `{inner-first:...}` expansions.
    let metamask = decoys.get("metamask").unwrap();
    let mm_path = ctx.expand_spec_path(&metamask.files[0].path, &decoys, Some(metamask));
    assert!(mm_path.starts_with(r"C:\Users\Alice\AppData\Local\Vivaldi\User Data\Default\"));

    let firefox = decoys.get("firefox").unwrap();
    let ff_logins = ctx.expand_spec_path(&firefox.files[1].path, &decoys, Some(firefox));
    assert!(ff_logins.contains("w7d2kq9p.default-release-1"));

    let inner = decoys.get("inner-discord").unwrap();
    let inner_path = ctx.expand_spec_path(&inner.files[0].path, &decoys, Some(inner));
    assert!(inner_path.ends_with(r"Local Storage\leveldb\000000-1.ldb"));

    // Registry `slash-lower` formatting for Steam.
    let steam = decoys.get("steam").unwrap();
    let steam_val = ctx.format_registry_value(&steam.registry[0], &decoys, steam);
    assert_eq!(steam_val, "c:/users/alice/appdata/local/programs/steam");
}

#[test]
fn decoy_manager_detects_plants_verifies_and_safely_removes() {
    let temp = TempDir::new().unwrap();
    let ctx = test_path_context(&temp);
    let decoys = DecoySpec::load(repo_spec_path("decoys.toml")).unwrap();
    let manager = DecoyManager::new(decoys);
    let mut manifest = DecoyManifest::default();

    // Auto-detect wildcard marker (Roblox).
    let fake_roblox_exe = temp
        .path()
        .join(r"User\AppData\Local\Roblox\Versions\version-abc123\RobloxPlayerBeta.exe");
    fs::create_dir_all(fake_roblox_exe.parent().unwrap()).unwrap();
    fs::write(&fake_roblox_exe, b"stub").unwrap();
    let roblox = manager.detect_entry(manager.spec().get("roblox").unwrap(), &ctx);
    assert!(roblox.is_app_installed);
    assert_eq!(roblox.installed_markers.len(), 1);

    // Pre-create a real user file where `brave` Local State would go; plant must NOT overwrite it.
    let brave_local_state = temp
        .path()
        .join(r"User\AppData\Local\BraveSoftware\Brave-Browser\User Data\Local State");
    fs::create_dir_all(brave_local_state.parent().unwrap()).unwrap();
    fs::write(&brave_local_state, b"REAL_USER_DATA").unwrap();

    // Plant Brave decoys.
    let report = manager.plant_decoy("brave", &ctx, &mut manifest).unwrap();
    assert!(matches!(
        &report.outcomes[0],
        PlantFileOutcome::SkippedExisting { path } if path == &brave_local_state
    ));
    assert_eq!(fs::read(&brave_local_state).unwrap(), b"REAL_USER_DATA");

    // Verify planted Login Data has a genuine SQLite 3 header & schema.
    let login_data = temp
        .path()
        .join(r"User\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Login Data");
    let db_bytes = fs::read(&login_data).unwrap();
    assert!(db_bytes.starts_with(b"SQLite format 3\0"));
    assert!(db_bytes.windows(6).any(|w| w == b"logins"));
    assert!(db_bytes.len() >= 4096 * 3);

    // Re-planting is idempotent.
    let report2 = manager.plant_decoy("brave", &ctx, &mut manifest).unwrap();
    assert!(report2.outcomes.iter().any(|o| matches!(
        o,
        PlantFileOutcome::AlreadyPlanted { path } if path == &login_data
    )));

    // Verify passes initially.
    let verified = manager.verify_decoy("brave", &manifest);
    assert!(verified.all_verified());

    // Tamper with Login Data -> verify detects Modified, non-force remove skips it.
    fs::write(&login_data, b"TAMPERED").unwrap();
    let after_tamper = manager.verify_decoy("brave", &manifest);
    assert!(after_tamper.outcomes.iter().any(|o| matches!(
        o,
        VerifyOutcome::Modified { path, .. } if path == &login_data
    )));

    let rm_safe = manager.remove_decoy("brave", &mut manifest, false).unwrap();
    assert!(rm_safe.outcomes.iter().any(|o| matches!(
        o,
        RemoveOutcome::SkippedModified { path } if path == &login_data
    )));
    assert!(login_data.exists());
    // Untracked real user file must still exist untouched.
    assert!(brave_local_state.exists());
    assert_eq!(fs::read(&brave_local_state).unwrap(), b"REAL_USER_DATA");

    // Force remove cleans up the tampered tracked file, still never touching real user data.
    let rm_force = manager.remove_decoy("brave", &mut manifest, true).unwrap();
    assert!(rm_force.outcomes.iter().any(|o| matches!(
        o,
        RemoveOutcome::Removed { path } if path == &login_data
    )));
    assert!(!login_data.exists());
    assert!(brave_local_state.exists());

    // Manifest save/load round-trip.
    let manifest_path = temp.path().join("decoys_manifest.json");
    manifest.save(&manifest_path).unwrap();
    let reloaded = DecoyManifest::load(&manifest_path).unwrap();
    assert!(reloaded.files_for_decoy("brave").is_empty());
}

#[test]
fn config_and_events_jsonl_round_trip() {
    let temp = TempDir::new().unwrap();

    // Config save/load round-trip (empty and populated allowed_programs + custom_decoy_paths).
    let cfg_path = temp.path().join("config.toml");
    let cfg = Config {
        monitoring_enabled: false,
        freeze_on_hit: true,
        notifications_enabled: false,
        auto_update_enabled: true,
        enabled_decoys: vec!["brave".to_string(), "steam".to_string()],
        custom_decoy_paths: Default::default(),
        trusted_paths: Default::default(),
        allowed_programs: Default::default(),
    };
    cfg.save(&cfg_path).unwrap();
    let loaded_cfg = Config::load(&cfg_path).unwrap();
    assert_eq!(loaded_cfg, cfg);

    let mut populated_cfg = cfg.clone();
    populated_cfg
        .custom_decoy_paths
        .insert("brave".to_string(), r"D:\Custom\Brave".to_string());
    populated_cfg.allow_program(r"C:\Tools\reader.exe", "ab".repeat(32));
    populated_cfg.save(&cfg_path).unwrap();
    let loaded_populated = Config::load(&cfg_path).unwrap();
    assert_eq!(loaded_populated, populated_cfg);

    // Events JSONL append-only round-trip.
    let log_path = temp.path().join("events.jsonl");
    let store = LogStore::new(&log_path);
    let ts = now_utc_iso8601();
    assert!(ts.ends_with('Z') && ts.len() == 20);

    let e1 = EventRecord {
        timestamp: ts.clone(),
        file_path: r"C:\Temp\stealer.exe".to_string(),
        sha256: Some(sha256_hex(b"sample-binary")),
        parent_process: Some(r"C:\Windows\explorer.exe".to_string()),
        command_line: Some(r#""C:\Temp\stealer.exe" --dump"#.to_string()),
        decoy_touched: "brave".to_string(),
        action: EventAction::Frozen,
        pid: 4242,
        process_start_time: Some(133_800_000_000_000_000),
        process_name: "stealer.exe".to_string(),
    };
    let e2 = EventRecord {
        timestamp: ts,
        file_path: r"C:\Windows\System32\SearchProtocolHost.exe".to_string(),
        sha256: None,
        parent_process: Some("SearchIndexer.exe".to_string()),
        command_line: None,
        decoy_touched: "home-passwords".to_string(),
        action: EventAction::AllowedWhitelisted,
        pid: 1337,
        process_start_time: None,
        process_name: "SearchProtocolHost.exe".to_string(),
    };

    store.append(&e1).unwrap();
    store.append(&e2).unwrap();

    let raw = fs::read_to_string(&log_path).unwrap();
    assert_eq!(raw.lines().count(), 2);

    let read_back = store.read_all().unwrap();
    assert_eq!(read_back, vec![e1, e2]);
}

#[test]
fn startup_scanner_diff_and_suspicious_heuristics() {
    let ctx = PathContext::with_env([
        ("TEMP", r"C:\Users\Alice\AppData\Local\Temp"),
        ("TMP", r"C:\Users\Alice\AppData\Local\Temp"),
        ("APPDATA", r"C:\Users\Alice\AppData\Roaming"),
        ("LOCALAPPDATA", r"C:\Users\Alice\AppData\Local"),
        ("ProgramFiles", r"C:\Program Files"),
        ("SystemRoot", r"C:\Windows"),
    ]);

    assert_eq!(
        extract_executable_path(r#""C:\Program Files\App\app.exe" --silent"#).as_deref(),
        Some(r"C:\Program Files\App\app.exe")
    );
    assert_eq!(
        extract_executable_path(r"powershell.exe -enc SQBFAFgA").as_deref(),
        Some("powershell.exe")
    );

    let legit_signed = StartupEntry {
        source: StartupSource::RegistryHklmRun,
        name: "SecurityHealth".to_string(),
        command: r"C:\Windows\System32\SecurityHealthSystray.exe".to_string(),
        executable_path: Some(r"C:\Windows\System32\SecurityHealthSystray.exe".to_string()),
        sha256: Some("aaaa".to_string()),
        signature_valid: Some(true),
        signer: Some("Microsoft Windows".to_string()),
        target_path: None,
        arguments: None,
        trusted: false,
    };

    let unchanged = StartupEntry {
        source: StartupSource::RegistryHkcuRun,
        name: "OneDrive".to_string(),
        command: r#""C:\Program Files\OneDrive\OneDrive.exe" /background"#.to_string(),
        executable_path: Some(r"C:\Program Files\OneDrive\OneDrive.exe".to_string()),
        sha256: Some("bbbb".to_string()),
        signature_valid: Some(true),
        signer: Some("Microsoft Corporation".to_string()),
        target_path: None,
        arguments: None,
        trusted: false,
    };

    let removed_entry = StartupEntry {
        source: StartupSource::StartupFolderUser,
        name: "OldApp.lnk".to_string(),
        command: r"C:\Users\Alice\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\OldApp.lnk".to_string(),
        executable_path: None,
        sha256: None,
        signature_valid: None,
        signer: None,
        target_path: None,
        arguments: None,
        trusted: false,
    };

    let suspicious_temp = StartupEntry {
        source: StartupSource::RegistryHkcuRun,
        name: "Updater".to_string(),
        command: r"%LOCALAPPDATA%\Temp\dropper.exe --persist".to_string(),
        executable_path: Some(r"C:\Users\Alice\AppData\Local\Temp\dropper.exe".to_string()),
        sha256: Some("cccc".to_string()),
        signature_valid: Some(false),
        signer: None,
        target_path: None,
        arguments: None,
        trusted: false,
    };

    let suspicious_ps = StartupEntry {
        source: StartupSource::ScheduledTask,
        name: "SyncTask".to_string(),
        command: r"powershell.exe -NoP -W Hidden -enc ZQBjAGgAbwA=".to_string(),
        executable_path: Some("powershell.exe".to_string()),
        sha256: None,
        signature_valid: Some(true),
        signer: Some("Microsoft Windows".to_string()),
        target_path: None,
        arguments: None,
        trusted: false,
    };

    let suspicious_wscript = StartupEntry {
        source: StartupSource::RegistryHkcuRunOnce,
        name: "Helper".to_string(),
        command: r"wscript.exe C:\Users\Alice\Downloads\run.vbs".to_string(),
        executable_path: Some(r"C:\Windows\System32\wscript.exe".to_string()),
        sha256: None,
        signature_valid: Some(true),
        signer: Some("Microsoft Windows".to_string()),
        target_path: None,
        arguments: None,
        trusted: false,
    };

    let suspicious_cmd = StartupEntry {
        source: StartupSource::RegistryHkcuRun,
        name: "CmdRun".to_string(),
        command: r"cmd.exe /c %APPDATA%\stage.bat".to_string(),
        executable_path: Some(r"C:\Windows\System32\cmd.exe".to_string()),
        sha256: None,
        signature_valid: Some(true),
        signer: Some("Microsoft Windows".to_string()),
        target_path: None,
        arguments: None,
        trusted: false,
    };

    let suspicious_mshta = StartupEntry {
        source: StartupSource::ScheduledTask,
        name: "HtaTask".to_string(),
        command: r"mshta.exe https://example.invalid/p.hta".to_string(),
        executable_path: Some("mshta.exe".to_string()),
        sha256: None,
        signature_valid: Some(true),
        signer: Some("Microsoft Windows".to_string()),
        target_path: None,
        arguments: None,
        trusted: false,
    };

    let baseline = StartupBaseline {
        captured_at: "2026-12-24T10:00:00Z".to_string(),
        entries: vec![
            legit_signed.clone(),
            unchanged.clone(),
            removed_entry.clone(),
        ],
    };
    let current = StartupBaseline {
        captured_at: "2026-12-24T12:00:00Z".to_string(),
        entries: vec![
            legit_signed,
            unchanged,
            suspicious_temp.clone(),
            suspicious_ps.clone(),
            suspicious_wscript.clone(),
            suspicious_cmd.clone(),
            suspicious_mshta.clone(),
        ],
    };

    assert!(assess_suspicious_entry(&current.entries[0], &ctx).is_empty());

    let diff = diff_baselines(&baseline, &current, &ctx);
    assert_eq!(diff.added.len(), 5);
    assert_eq!(diff.removed.len(), 1);
    assert_eq!(diff.suspicious.len(), 5);

    let temp_reasons = assess_suspicious_entry(&suspicious_temp, &ctx);
    assert!(temp_reasons
        .iter()
        .any(|r| r.contains("Temp") || r.contains("TEMP")));
    assert!(temp_reasons.iter().any(|r| r.contains("Authenticode")));

    let ps_reasons = assess_suspicious_entry(&suspicious_ps, &ctx);
    assert!(ps_reasons.iter().any(|r| r.contains("PowerShell")));

    let ws_reasons = assess_suspicious_entry(&suspicious_wscript, &ctx);
    assert!(ws_reasons.iter().any(|r| r.contains("wscript.exe")));
    assert!(ws_reasons.iter().any(|r| r.contains("Downloads")));

    let cmd_reasons = assess_suspicious_entry(&suspicious_cmd, &ctx);
    assert!(cmd_reasons.iter().any(|r| r.contains("cmd.exe /c")));

    let mshta_reasons = assess_suspicious_entry(&suspicious_mshta, &ctx);
    assert!(mshta_reasons.iter().any(|r| r.contains("mshta.exe")));

    // Persistence round-trip for baseline and diff JSON files.
    let temp = TempDir::new().unwrap();
    let base_path = temp.path().join("startup_baseline.json");
    let diff_path = temp.path().join("startup_diff.json");
    baseline.save(&base_path).unwrap();
    diff.save(&diff_path).unwrap();
    assert_eq!(StartupBaseline::load(&base_path).unwrap().entries.len(), 3);
    assert_eq!(StartupDiff::load(&diff_path).unwrap().suspicious.len(), 5);
}

#[cfg(windows)]
#[test]
fn authenticode_handles_unsigned_temp_file() {
    let temp = TempDir::new().unwrap();
    let dummy = temp.path().join("unsigned.exe");
    fs::write(&dummy, b"not a signed pe").unwrap();
    let sig = verify_authenticode(&dummy);
    assert!(!sig.is_valid);
    assert!(sig.signer.is_none());
}

#[test]
fn classifies_all_protection_states() {
    let now = 1_700_000_100;
    let healthy = DaemonStatus {
        pid: 1234,
        updated_at_unix: now - 2,
        updated_at: "2026-12-24T12:00:00Z".to_string(),
        monitoring_enabled: true,
        etw_running: true,
        armed_decoys: 5,
        error: None,
        allowed_program_statuses: Default::default(),
    };

    assert_eq!(
        classify_protection_state(false, Some(&healthy), now, 5),
        ProtectionState::Off
    );
    assert_eq!(
        classify_protection_state(true, None, now, 5),
        ProtectionState::NotRunning
    );

    let stale = DaemonStatus {
        updated_at_unix: now - 60,
        ..healthy.clone()
    };
    assert_eq!(
        classify_protection_state(true, Some(&stale), now, 5),
        ProtectionState::NotRunning
    );

    let err_status = DaemonStatus {
        error: Some("whitelist missing".to_string()),
        ..healthy.clone()
    };
    assert_eq!(
        classify_protection_state(true, Some(&err_status), now, 5),
        ProtectionState::Error("whitelist missing".to_string())
    );

    let etw_stopped = DaemonStatus {
        etw_running: false,
        ..healthy.clone()
    };
    assert!(matches!(
        classify_protection_state(true, Some(&etw_stopped), now, 5),
        ProtectionState::Error(_)
    ));

    let no_decoys = DaemonStatus {
        armed_decoys: 0,
        ..healthy.clone()
    };
    assert_eq!(
        classify_protection_state(true, Some(&no_decoys), now, 0),
        ProtectionState::NoDecoysArmed
    );

    assert_eq!(
        classify_protection_state(true, Some(&healthy), now, 5),
        ProtectionState::Protected
    );

    // DaemonStatus atomic save/load round-trip.
    let temp = TempDir::new().unwrap();
    let status_path = temp.path().join("daemon_status.json");
    healthy.save(&status_path).unwrap();
    assert_eq!(DaemonStatus::load(&status_path).unwrap(), healthy);
}

#[test]
fn startup_backup_save_list_and_restore_folder_file() {
    let temp = TempDir::new().unwrap();
    let backup_dir = temp.path().join("startup_backups");
    let startup_file = temp.path().join("MyApp.lnk");
    fs::write(&startup_file, b"SHORTCUT_BYTES").unwrap();

    let entry = StartupEntry {
        source: StartupSource::StartupFolderUser,
        name: "MyApp.lnk".to_string(),
        command: startup_file.to_string_lossy().to_string(),
        executable_path: Some(startup_file.to_string_lossy().to_string()),
        sha256: None,
        signature_valid: Some(false),
        signer: None,
        target_path: None,
        arguments: None,
        trusted: false,
    };

    let backup = save_startup_backup(&entry, &backup_dir).unwrap();
    assert!(backup.backup_file.is_some());
    assert_eq!(list_startup_backups(&backup_dir).len(), 1);

    // Simulate removal, verify restore brings back the exact file and clears metadata.
    fs::remove_file(&startup_file).unwrap();
    assert!(!startup_file.exists());

    // Refuse to overwrite if destination already exists.
    fs::write(&startup_file, b"EXISTING").unwrap();
    assert!(restore_startup_backup(&backup, &backup_dir).is_err());
    assert_eq!(fs::read(&startup_file).unwrap(), b"EXISTING");

    fs::remove_file(&startup_file).unwrap();
    restore_startup_backup(&backup, &backup_dir).unwrap();
    assert_eq!(fs::read(&startup_file).unwrap(), b"SHORTCUT_BYTES");
    assert!(list_startup_backups(&backup_dir).is_empty());
}

#[test]
fn first_baseline_flags_suspicious_entries_until_explicitly_trusted() {
    let mut env = std::collections::BTreeMap::new();
    env.insert(
        "LOCALAPPDATA".to_string(),
        r"C:\Users\Alice\AppData\Local".to_string(),
    );
    let ctx = PathContext::with_env(env);

    let suspicious = StartupEntry {
        source: StartupSource::RegistryHkcuRun,
        name: "AlreadyHere".to_string(),
        command: r"%LOCALAPPDATA%\Temp\agent.exe --silent".to_string(),
        executable_path: Some(r"C:\Users\Alice\AppData\Local\Temp\agent.exe".to_string()),
        sha256: Some("dead".to_string()),
        signature_valid: Some(false),
        signer: None,
        target_path: None,
        arguments: None,
        trusted: false,
    };
    let clean = StartupEntry {
        source: StartupSource::RegistryHklmRun,
        name: "SecurityHealth".to_string(),
        command: r"C:\Windows\System32\SecurityHealthSystray.exe".to_string(),
        executable_path: Some(r"C:\Windows\System32\SecurityHealthSystray.exe".to_string()),
        sha256: Some("beef".to_string()),
        signature_valid: Some(true),
        signer: Some("Microsoft Windows".to_string()),
        target_path: None,
        arguments: None,
        trusted: false,
    };

    // First baseline scan diffs baseline against itself: added is empty, suspicious is NOT!
    let base = StartupBaseline {
        captured_at: "2026-12-27T08:00:00Z".to_string(),
        entries: vec![suspicious.clone(), clean.clone()],
    };
    let first_diff = diff_baselines(&base, &base, &ctx);
    assert!(first_diff.added.is_empty());
    assert_eq!(first_diff.suspicious.len(), 1);
    assert_eq!(first_diff.suspicious[0].entry.name, "AlreadyHere");

    // Explicitly trusting the exact entry clears it while unchanged.
    let mut trusted_base = base.clone();
    trusted_base.entries[0].trusted = true;
    let after_trust = diff_baselines(&trusted_base, &base, &ctx);
    assert!(after_trust.suspicious.is_empty());

    // Changing the command or hash re-flags it even if previously trusted.
    let mut modified_curr = base;
    modified_curr.entries[0].sha256 = Some("cafe".to_string());
    let after_modify = diff_baselines(&trusted_base, &modified_curr, &ctx);
    assert_eq!(after_modify.suspicious.len(), 1);
}

#[test]
fn resolve_toast_icon_png_finds_dev_asset() {
    let icon = fypos_core::resolve_toast_icon_png();
    assert!(icon.is_some(), "expected dev toast PNG to be discoverable");
    let p = icon.unwrap();
    assert!(p.exists());
    assert_eq!(p.extension().and_then(|e| e.to_str()), Some("png"));
    assert!(!p.to_string_lossy().starts_with(r"\\?\"));
}

#[test]
fn signed_appdata_is_not_flagged_while_temp_downloads_and_scripts_are() {
    let mut env = std::collections::BTreeMap::new();
    env.insert(
        "APPDATA".to_string(),
        r"C:\Users\Alice\AppData\Roaming".to_string(),
    );
    env.insert(
        "LOCALAPPDATA".to_string(),
        r"C:\Users\Alice\AppData\Local".to_string(),
    );
    let ctx = PathContext::with_env(env);

    // Validly signed program in %APPDATA% -> NOT flagged.
    let signed_appdata = StartupEntry {
        source: StartupSource::RegistryHkcuRun,
        name: "SignedApp".to_string(),
        command: r"C:\Users\Alice\AppData\Roaming\LegitApp\app.exe --tray".to_string(),
        executable_path: Some(r"C:\Users\Alice\AppData\Roaming\LegitApp\app.exe".to_string()),
        sha256: Some("1234".to_string()),
        signature_valid: Some(true),
        signer: Some("Legit Inc".to_string()),
        target_path: None,
        arguments: None,
        trusted: false,
    };
    assert!(assess_suspicious_entry(&signed_appdata, &ctx).is_empty());

    // Unsigned program in %APPDATA% -> still flagged.
    let unsigned_appdata = StartupEntry {
        signature_valid: Some(false),
        signer: None,
        ..signed_appdata.clone()
    };
    let reasons = assess_suspicious_entry(&unsigned_appdata, &ctx);
    assert!(reasons.iter().any(|r| r.contains("%APPDATA%")));

    // Signed program in %LOCALAPPDATA%\Temp -> still flagged.
    let signed_temp = StartupEntry {
        command: r"C:\Users\Alice\AppData\Local\Temp\tool.exe".to_string(),
        executable_path: Some(r"C:\Users\Alice\AppData\Local\Temp\tool.exe".to_string()),
        ..signed_appdata.clone()
    };
    assert!(assess_suspicious_entry(&signed_temp, &ctx)
        .iter()
        .any(|r| r.contains("Temp")));

    // Signed program in Downloads -> still flagged.
    let signed_dl = StartupEntry {
        command: r"C:\Users\Alice\Downloads\setup.exe".to_string(),
        executable_path: Some(r"C:\Users\Alice\Downloads\setup.exe".to_string()),
        ..signed_appdata
    };
    assert!(assess_suspicious_entry(&signed_dl, &ctx)
        .iter()
        .any(|r| r.contains("Downloads")));
}

#[test]
fn parse_lnk_shortcut_extracts_target_and_arguments_and_reflags_changes() {
    let mut buf = vec![0u8; 0x4C];
    buf[0..4].copy_from_slice(&0x4Cu32.to_le_bytes());
    buf[4..20].copy_from_slice(&[
        0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x46,
    ]);
    // HasLinkInfo (0x02) | HasArguments (0x20) | IsUnicode (0x80)
    buf[0x14..0x18].copy_from_slice(&(0x02u32 | 0x20u32 | 0x80u32).to_le_bytes());

    let target_bytes = b"C:\\Windows\\System32\\powershell.exe\0";
    let mut info = vec![0u8; 0x1C];
    let info_size = (0x1C + target_bytes.len() + 1) as u32;
    info[0..4].copy_from_slice(&info_size.to_le_bytes());
    info[4..8].copy_from_slice(&0x1Cu32.to_le_bytes());
    info[8..12].copy_from_slice(&0x01u32.to_le_bytes());
    info[0x10..0x14].copy_from_slice(&0x1Cu32.to_le_bytes());
    info[0x18..0x1C].copy_from_slice(&(0x1Cu32 + target_bytes.len() as u32).to_le_bytes());
    info.extend_from_slice(target_bytes);
    info.push(0);
    buf.extend_from_slice(&info);

    let args_str = "-enc ZQBjAGgAbwA=";
    let args_u16: Vec<u16> = args_str.encode_utf16().collect();
    buf.extend_from_slice(&(args_u16.len() as u16).to_le_bytes());
    for u in args_u16 {
        buf.extend_from_slice(&u.to_le_bytes());
    }

    let parsed = parse_lnk_shortcut(&buf).expect("should parse synthetic .lnk");
    assert_eq!(
        parsed.target_path.as_deref(),
        Some(r"C:\Windows\System32\powershell.exe")
    );
    assert_eq!(parsed.arguments.as_deref(), Some("-enc ZQBjAGgAbwA="));

    let ctx = PathContext::with_env(std::collections::BTreeMap::<String, String>::new());
    let base_entry = StartupEntry {
        source: StartupSource::StartupFolderUser,
        name: "MyLink.lnk".to_string(),
        command: r"C:\Startup\MyLink.lnk".to_string(),
        executable_path: Some(r"C:\Tools\good.exe".to_string()),
        sha256: Some("aaaa".to_string()),
        signature_valid: Some(true),
        signer: Some("Good Corp".to_string()),
        target_path: Some(r"C:\Tools\good.exe".to_string()),
        arguments: Some("--safe".to_string()),
        trusted: true,
    };
    let mut changed_args = base_entry.clone();
    changed_args.executable_path = parsed.target_path.clone();
    changed_args.target_path = parsed.target_path;
    changed_args.arguments = parsed.arguments;
    let base = StartupBaseline {
        captured_at: "2026-12-27T08:00:00Z".to_string(),
        entries: vec![base_entry],
    };
    let curr = StartupBaseline {
        captured_at: "2026-12-27T09:00:00Z".to_string(),
        entries: vec![changed_args],
    };
    let diff = diff_baselines(&base, &curr, &ctx);
    assert_eq!(diff.modified.len(), 1);
    assert_eq!(diff.suspicious.len(), 1);
    assert!(diff.suspicious[0]
        .reasons
        .iter()
        .any(|r| r.contains("PowerShell")));
}

#[test]
fn merge_and_prune_baseline_drops_removed_so_readd_is_new_and_untrusted() {
    let ctx = PathContext::with_env(std::collections::BTreeMap::<String, String>::new());
    let fypostest = StartupEntry {
        source: StartupSource::RegistryHkcuRun,
        name: "FYPOSTest".to_string(),
        command: r"C:\Temp\f.exe".to_string(),
        executable_path: Some(r"C:\Temp\f.exe".to_string()),
        sha256: Some("aaaa".to_string()),
        signature_valid: Some(false),
        signer: None,
        target_path: None,
        arguments: None,
        trusted: true,
    };
    let keep = StartupEntry {
        source: StartupSource::RegistryHklmRun,
        name: "SecurityHealth".to_string(),
        command: r"C:\Windows\System32\SecurityHealthSystray.exe".to_string(),
        executable_path: Some(r"C:\Windows\System32\SecurityHealthSystray.exe".to_string()),
        sha256: Some("bbbb".to_string()),
        signature_valid: Some(true),
        signer: Some("Microsoft Windows".to_string()),
        target_path: None,
        arguments: None,
        trusted: true,
    };

    let base = StartupBaseline {
        captured_at: "2026-12-27T08:00:00Z".to_string(),
        entries: vec![fypostest.clone(), keep.clone()],
    };
    // FYPOSTest was removed from Windows.
    let current = StartupBaseline {
        captured_at: "2026-12-27T09:00:00Z".to_string(),
        entries: vec![keep.clone()],
    };

    let pruned = merge_and_prune_baseline(&base, &current);
    assert_eq!(pruned.entries.len(), 1);
    assert_eq!(pruned.entries[0].name, "SecurityHealth");
    assert!(pruned.entries[0].trusted);

    // Later, FYPOSTest is re-added -> counts as NEW and UNTRUSTED (suspicious).
    let mut readded_entry = fypostest;
    readded_entry.trusted = false;
    let readded_scan = StartupBaseline {
        captured_at: "2026-12-27T10:00:00Z".to_string(),
        entries: vec![keep, readded_entry.clone()],
    };
    let after_readd = diff_baselines(&pruned, &readded_scan, &ctx);
    assert_eq!(after_readd.added.len(), 1);
    assert_eq!(after_readd.added[0].name, "FYPOSTest");
    assert!(!after_readd.added[0].trusted);
    assert_eq!(after_readd.suspicious.len(), 1);

    // Also verify remove_entry_from_snapshots clears an entry from both structs.
    let mut b = readded_scan;
    let mut d = after_readd;
    remove_entry_from_snapshots(Some(&mut b), Some(&mut d), &readded_entry.key());
    assert!(b.entries.iter().all(|e| e.name != "FYPOSTest"));
    assert!(d.added.is_empty());
    assert!(d.suspicious.is_empty());
}

#[test]
fn decode_task_xml_bytes_handles_utf16le_utf16be_and_utf8() {
    let xml = "<Task><Actions><Exec><Command>C:\\Tools\\app.exe</Command></Exec></Actions></Task>";

    // UTF-16LE with BOM.
    let mut utf16le = vec![0xFF, 0xFE];
    for u in xml.encode_utf16() {
        utf16le.extend_from_slice(&u.to_le_bytes());
    }
    assert_eq!(decode_task_xml_bytes(&utf16le).as_deref(), Some(xml));

    // UTF-16BE with BOM.
    let mut utf16be = vec![0xFE, 0xFF];
    for u in xml.encode_utf16() {
        utf16be.extend_from_slice(&u.to_be_bytes());
    }
    assert_eq!(decode_task_xml_bytes(&utf16be).as_deref(), Some(xml));

    // Plain UTF-8.
    assert_eq!(decode_task_xml_bytes(xml.as_bytes()).as_deref(), Some(xml));

    // Built-in Windows task filter.
    assert!(is_builtin_windows_task(
        r"Microsoft\Windows\Defrag\ScheduledDefrag"
    ));
    assert!(is_builtin_windows_task(
        r"\Microsoft\Windows Defender\Windows Defender Scheduled Scan"
    ));
    assert!(!is_builtin_windows_task("FYPOS"));
    assert!(!is_builtin_windows_task(r"GoogleUpdateTaskMachineCore"));
}

#[test]
fn validate_error_file_path_allows_only_new_temp_files() {
    let temp = TempDir::new().unwrap();
    let fresh = temp.path().join("fypos-err-123-456.txt");
    assert!(validate_error_file_path(&fresh, temp.path()).is_ok());

    // Reject existing file (never overwrite).
    fs::write(&fresh, b"existing").unwrap();
    assert!(validate_error_file_path(&fresh, temp.path()).is_err());

    // Reject wrong filename.
    let bad_name = temp.path().join("other.txt");
    assert!(validate_error_file_path(&bad_name, temp.path()).is_err());

    // Reject file outside temp dir / inside subdir.
    let sub = temp.path().join("sub");
    fs::create_dir_all(&sub).unwrap();
    let nested = sub.join("fypos-err-123-789.txt");
    assert!(validate_error_file_path(&nested, temp.path()).is_err());
}

#[test]
fn icacls_and_install_path_reject_user_writable_folders() {
    let safe_acl = r"
C:\Program Files\FYPOS NT AUTHORITY\SYSTEM:(I)(OI)(CI)(F)
                       BUILTIN\Administrators:(I)(OI)(CI)(F)
                       BUILTIN\Users:(I)(OI)(CI)(RX)
";
    assert!(!icacls_grants_standard_user_write(safe_acl));

    let unsafe_acl = r"
C:\Tools\FYPOS BUILTIN\Users:(OI)(CI)(M)
               BUILTIN\Administrators:(OI)(CI)(F)
";
    assert!(icacls_grants_standard_user_write(unsafe_acl));

    let everyone_write = r"C:\Tools Everyone:(W)";
    assert!(icacls_grants_standard_user_write(everyone_write));

    // A temp directory holding a fake fypos-daemon.exe must be rejected.
    let temp = TempDir::new().unwrap();
    let exe = temp.path().join("fypos-daemon.exe");
    fs::write(&exe, b"exe").unwrap();
    assert!(validate_elevated_install_path(&exe).is_err());
}

#[test]
fn fypos_task_is_untrusted_outside_admin_only_install_path() {
    let ctx = PathContext::with_env(std::collections::BTreeMap::<String, String>::new());
    let fake_fypos_task = StartupEntry {
        source: StartupSource::ScheduledTask,
        name: "FYPOS".to_string(),
        command: r#""C:\Users\Alice\Downloads\fypos-daemon.exe" --daemon"#.to_string(),
        executable_path: Some(r"C:\Users\Alice\Downloads\fypos-daemon.exe".to_string()),
        sha256: Some("aaaa".to_string()),
        signature_valid: Some(false),
        signer: None,
        target_path: None,
        arguments: None,
        trusted: false,
    };
    assert!(!is_trusted_fypos_task(&fake_fypos_task));
    assert!(assess_suspicious_entry(&fake_fypos_task, &ctx)
        .iter()
        .any(|r| r.contains("installed, admin-only fypos-daemon.exe")));
}

#[test]
fn unresolved_incidents_and_local_time_formatting() {
    let make = |pid: u32, start: Option<u64>, path: &str, action: EventAction| EventRecord {
        timestamp: "2026-12-25T11:58:00Z".to_string(),
        file_path: path.to_string(),
        sha256: None,
        parent_process: None,
        command_line: None,
        decoy_touched: "home-passwords".to_string(),
        action,
        pid,
        process_start_time: start,
        process_name: "reader.exe".to_string(),
    };

    let events = vec![
        make(100, Some(1000), r"C:\Temp\reader.exe", EventAction::Frozen),
        make(100, Some(1000), r"C:\Temp\reader.exe", EventAction::Resumed),
        make(200, Some(2000), r"C:\Temp\reader.exe", EventAction::Frozen),
        make(
            200,
            Some(2000),
            r"C:\Temp\reader.exe",
            EventAction::Quarantined,
        ),
        // Reused PID 100 with a different start time stays unresolved!
        make(100, Some(9999), r"C:\Temp\reader.exe", EventAction::Frozen),
    ];

    let held = unresolved_frozen_incidents(&events);
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].process_start_time, Some(9999));

    // UTC -> IST (+05:30) and negative offset (-08:00).
    let secs = parse_utc_iso8601("2026-12-25T11:58:00Z").unwrap();
    assert_eq!(
        format_unix_local(secs, 5 * 3600 + 30 * 60),
        "2026-12-25 17:28:00"
    );
    assert_eq!(format_unix_local(secs, -8 * 3600), "2026-12-25 03:58:00");
}

#[test]
fn icacls_owner_reset_args_cmdline_limits_and_quarantine_meta() {
    let root = std::path::Path::new(r"C:\ProgramData\FYPOS");
    let child_file = std::path::Path::new(r"C:\ProgramData\FYPOS\config.toml");

    // takeown assigns Administrators (/A) without /R (never follows junctions/symlinks).
    let takeown = build_takeown_args(root);
    assert_eq!(takeown, vec!["/F", r"C:\ProgramData\FYPOS", "/A"]);
    assert!(!takeown.iter().any(|a| a.eq_ignore_ascii_case("/R")));

    // Root ACL uses /inheritance:r and no /T or /C.
    let root_acl = build_icacls_root_acl_args(root);
    assert_eq!(root_acl[0], r"C:\ProgramData\FYPOS");
    assert!(root_acl.contains(&"/inheritance:r".to_string()));
    assert!(root_acl.contains(&"*S-1-5-18:(OI)(CI)F".to_string()));
    assert!(root_acl.contains(&"*S-1-5-32-544:(OI)(CI)F".to_string()));
    assert!(root_acl.contains(&"*S-1-5-32-545:(OI)(CI)RX".to_string()));
    assert!(!root_acl.iter().any(|a| a.eq_ignore_ascii_case("/T")));
    assert!(!root_acl.iter().any(|a| a.eq_ignore_ascii_case("/C")));
    assert!(!root_acl.iter().any(|a| a.contains("S-1-3-0")));

    // Child files/folders only get /reset (no explicit (OI)(CI) grants on files).
    let reset = build_icacls_reset_args(child_file);
    assert_eq!(reset, vec![r"C:\ProgramData\FYPOS\config.toml", "/reset"]);
    assert!(!reset
        .iter()
        .any(|a| a.contains("(OI)") || a.contains("(CI)")));

    assert_eq!(quote_windows_arg("simple"), "simple");
    assert_eq!(
        quote_windows_arg(r"C:\Program Files\FYPOS\fypos-daemon.exe"),
        r#""C:\Program Files\FYPOS\fypos-daemon.exe""#
    );
    assert_eq!(
        join_windows_args(&[
            "--restore-quarantine",
            "a b.quarantined",
            r"C:\dir with space\"
        ]),
        r#"--restore-quarantine "a b.quarantined" "C:\dir with space\\""#
    );

    // Command-line length guard rejects payloads exceeding MAX_WINDOWS_CMDLINE_CHARS.
    let exe = std::path::Path::new(r"C:\Program Files\FYPOS\fypos-daemon.exe");
    assert!(check_windows_cmdline_len(exe, &["--save-config-hex", "aabb"]).is_ok());
    let huge = "a".repeat(MAX_WINDOWS_CMDLINE_CHARS + 1);
    assert!(check_windows_cmdline_len(exe, &["--save-config-hex", &huge]).is_err());

    // Quarantine metadata sidecar round-trip.
    let temp = TempDir::new().unwrap();
    let qpath = temp.path().join("abc_bad.exe.quarantined");
    let mpath = quarantine_meta_path(&qpath);
    assert!(mpath
        .to_string_lossy()
        .ends_with("abc_bad.exe.quarantined.meta.json"));
    let meta = QuarantineMetadata {
        original_path: r"C:\Temp\bad.exe".to_string(),
        sha256: Some("aa".repeat(32)),
        quarantined_at: "2026-12-26T05:30:00Z".to_string(),
        pid: 1234,
        decoy_touched: "home-passwords".to_string(),
    };
    meta.save(&mpath).unwrap();
    assert_eq!(QuarantineMetadata::load(&mpath).unwrap(), meta);
}

#[test]
fn unidentified_events_label_dedup_and_always_allow_gate() {
    let valid_hash = "ab".repeat(32);
    let unknown_1 = EventRecord {
        timestamp: "2026-12-26T05:00:10Z".to_string(),
        file_path: "".to_string(),
        sha256: None,
        parent_process: None,
        command_line: None,
        decoy_touched: "home-passwords".to_string(),
        action: EventAction::Logged,
        pid: 4321,
        process_start_time: Some(500),
        process_name: "".to_string(),
    };
    let unknown_2 = EventRecord {
        timestamp: "2026-12-26T05:00:05Z".to_string(),
        ..unknown_1.clone()
    };
    let unknown_zero = EventRecord {
        pid: 0,
        process_name: "unknown".to_string(),
        file_path: "unknown".to_string(),
        ..unknown_1.clone()
    };
    let identified_no_hash = EventRecord {
        timestamp: "2026-12-26T05:00:04Z".to_string(),
        file_path: r"C:\Temp\reader.exe".to_string(),
        sha256: None,
        parent_process: None,
        command_line: None,
        decoy_touched: "home-passwords".to_string(),
        action: EventAction::Frozen,
        pid: 9001,
        process_start_time: Some(900),
        process_name: "reader.exe".to_string(),
    };
    let identified_with_hash = EventRecord {
        sha256: Some(valid_hash),
        ..identified_no_hash.clone()
    };

    assert!(is_unidentified_event(&unknown_1));
    assert!(is_unidentified_event(&unknown_zero));
    assert!(!is_unidentified_event(&identified_no_hash));
    assert_eq!(
        event_display_program_label(&unknown_1),
        "Unknown program (PID 4321)"
    );
    assert_eq!(
        event_display_program_label(&unknown_zero),
        "Unknown program"
    );
    assert_eq!(
        event_display_program_label(&identified_with_hash),
        "reader.exe"
    );

    // Always allow requires BOTH concrete absolute path AND valid 64-char hex SHA-256.
    assert!(!can_always_allow_event(&unknown_1));
    assert!(!can_always_allow_event(&identified_no_hash));
    assert!(can_always_allow_event(&identified_with_hash));

    // Repeated unidentified entries collapse into one row with repeat_count = 2.
    let collapsed =
        collapse_duplicate_events(&[unknown_1, identified_with_hash, unknown_2, unknown_zero]);
    assert_eq!(collapsed.len(), 3);
    assert_eq!(collapsed[0].repeat_count, 2);
    assert_eq!(collapsed[0].event.timestamp, "2026-12-26T05:00:10Z");
    assert_eq!(collapsed[1].repeat_count, 1);
    assert_eq!(collapsed[1].event.process_name, "reader.exe");
    assert_eq!(collapsed[2].repeat_count, 1);
    assert_eq!(collapsed[2].event.pid, 0);
}

#[test]
fn unresolved_frozen_indices_only_returns_latest_after_allow_once() {
    let make = |ts: &str, action: EventAction| EventRecord {
        timestamp: ts.to_string(),
        file_path: r"C:\Temp\reader.exe".to_string(),
        sha256: Some("aa".repeat(32)),
        parent_process: None,
        command_line: None,
        decoy_touched: "home-passwords".to_string(),
        action,
        pid: 4242,
        process_start_time: Some(12345),
        process_name: "reader.exe".to_string(),
    };

    // Frozen -> Allow once (Resumed) -> Frozen again: ONLY index 2 must be active.
    let events = vec![
        make("2026-12-26T06:00:01Z", EventAction::Frozen),
        make("2026-12-26T06:00:10Z", EventAction::Resumed),
        make("2026-12-26T06:00:20Z", EventAction::Frozen),
    ];
    let indices = unresolved_frozen_event_indices(&events);
    assert_eq!(indices, vec![2]);
}

#[test]
fn decoy_status_snapshot_and_command_round_trip() {
    let temp = TempDir::new().unwrap();
    let status_path = temp.path().join("decoy_status.json");
    let mut entries = std::collections::BTreeMap::new();
    entries.insert(
        "home-passwords".to_string(),
        DecoyEntryStatus {
            decoy_id: "home-passwords".to_string(),
            verified: 1,
            modified: 0,
            missing: 0,
            verified_at: "2026-12-26T06:00:00Z".to_string(),
        },
    );
    let snap = DecoyStatusSnapshot {
        updated_at: "2026-12-26T06:00:00Z".to_string(),
        entries,
        existing_untracked_paths: vec![r"c:\users\alice\password list.txt".to_string()],
    };
    snap.save(&status_path).unwrap();
    assert_eq!(DecoyStatusSnapshot::load(&status_path).unwrap(), snap);

    let sc_path = temp.path().join("self_check_status.json");
    let sc = fypos_core::SelfCheckStatus {
        passed: true,
        completed_at: "2026-12-26T06:05:00Z".to_string(),
        summary: "6 passed, 0 failed".to_string(),
    };
    sc.save(&sc_path).unwrap();
    assert_eq!(fypos_core::SelfCheckStatus::load(&sc_path).unwrap(), sc);

    let env = DecoyCommandEnvelope {
        id: "cmd-1".to_string(),
        command: DecoyCommand::Plant {
            decoy_id: "home-passwords".to_string(),
        },
        custom_decoy_paths: Default::default(),
    };
    let json = serde_json::to_vec(&env).unwrap();
    let back: DecoyCommandEnvelope = serde_json::from_slice(&json).unwrap();
    assert_eq!(back, env);
}
