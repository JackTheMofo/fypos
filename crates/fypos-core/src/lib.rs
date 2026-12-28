//! Shared core library for FYPOS (config, decoy specs, event logging, signatures, startup).

pub mod config;
pub mod decoys;
pub mod log_store;
pub mod signature;
pub mod startup;

pub use config::{
    build_icacls_reset_args, build_icacls_root_acl_args, build_takeown_args, check_allowed_program,
    check_windows_cmdline_len, classify_protection_state, icacls_grants_standard_user_write,
    is_current_process_elevated, is_exact_fypos_install_path,
    is_exact_fypos_install_path_with_roots, is_installed_fypos_daemon_path, is_symlink_or_reparse,
    join_windows_args, lock_down_data_dir, normalize_exe_path, quote_windows_arg,
    register_app_user_model_id, resolve_spec_path, resolve_toast_icon_png, run_elevated,
    silent_command, validate_elevated_install_path, validate_error_file_path, AllowCheck,
    AllowedProgram, AllowedProgramFileStatus, Config, DaemonStatus, ProtectionState,
    SelfCheckStatus, CONFIG_PATH, DAEMON_HEARTBEAT_STALE_SECS, DAEMON_LOG_PATH, DAEMON_STATUS_PATH,
    DATA_DIR, DECOY_COMMANDS_DIR, DECOY_MANIFEST_PATH, DECOY_STATUS_PATH,
    DEFAULT_DECOYS_SPEC_PATH, DEFAULT_WHITELIST_SPEC_PATH, EVENTS_LOG_PATH,
    MAX_WINDOWS_CMDLINE_CHARS, QUARANTINE_DIR, SELF_CHECK_STATUS_PATH,
};
pub use decoys::{
    cleanup_unsafe_leveldb_decoys, is_app_dependent_entry, is_leveldb_managed_filename,
    is_real_leveldb_dir, is_unsafe_leveldb_decoy_path, lookup_steam_path, restore_missing_decoys,
    DecoyCommand, DecoyCommandEnvelope, DecoyCommandResult, DecoyEntry, DecoyEntryStatus,
    DecoyFile, DecoyManager, DecoyManifest, DecoyRegistryEntry, DecoyRestoreRecord,
    DecoyRestoreState, DecoySpec, DecoyStatusSnapshot, DetectedDecoy, PathContext,
    PlantFileOutcome, PlantReport, PlantedFile, RemoveOutcome, RemoveReport, RestoreMissingSummary,
    VerifyOutcome, VerifyReport, WhitelistSpec, DECOY_RESTORE_STATE_PATH,
    MAX_AUTO_RESTORES_PER_DAY,
};
pub use log_store::{
    can_always_allow_event, collapse_duplicate_events, count_live_held_processes,
    event_display_program_label, event_incident_key, format_unix_local, format_utc_iso_as_local,
    get_process_start_time, is_process_alive_matching, is_unidentified_event, is_valid_sha256_hex,
    local_utc_offset_secs, looks_like_absolute_windows_path, now_local_date, now_local_display,
    now_utc_iso8601, parse_utc_iso8601, quarantine_meta_path, sha256_file, sha256_hex,
    unresolved_frozen_event_indices, unresolved_frozen_incidents, AlwaysAllowRequest, DisplayEvent,
    EventAction, EventRecord, LogStore, QuarantineMetadata,
};
pub use signature::{verify_authenticode, SignatureInfo, SignatureKind};
pub use startup::{
    assess_suspicious_entry, assess_suspicious_entry_with_acl, collect_unnotified_startup_alerts,
    collect_unnotified_startup_alerts_with_trust_check, compute_background_startup_scan,
    decode_task_xml_bytes, diff_baselines, diff_baselines_with_trust_check,
    extract_executable_path, is_admin_only_missing_path, is_admin_only_missing_path_with_acl,
    is_builtin_windows_task, is_missing_admin_only_leftover, is_trusted_fypos_task,
    is_trusted_fypos_task_with_path_check,
    list_startup_backups, merge_and_prune_baseline, merge_startup_scans,
    normalize_startup_exe_path, parse_lnk_shortcut, remove_entry_from_snapshots,
    resolve_lnk_shortcut, restore_startup_backup, save_startup_backup, scan_current_user_startup,
    scan_machine_startup_with_stats, scan_system_startup, scan_system_startup_with_stats,
    startup_entry_notify_signature, LnkTarget, StartupBackup, StartupBaseline, StartupDiff,
    StartupEntry, StartupMode, StartupNotifyState, StartupScanBundle, StartupScanRequest,
    StartupSource, SuspiciousEntry, STARTUP_BACKUP_DIR, STARTUP_BASELINE_PATH, STARTUP_DIFF_PATH,
    STARTUP_NOTIFY_STATE_PATH,
};
