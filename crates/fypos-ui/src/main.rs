#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Portable FYPOS configuration GUI built with `egui` / `eframe` (no webview).
//!
//! Communicates exclusively through `C:\ProgramData\FYPOS\` state and external CLI actions,
//! keeping `fypos-ui` decoupled from `fypos-daemon` internals.

mod decoys_tab;
mod elevated;
mod history_tab;
mod home_tab;
mod icons;
mod settings_tab;
mod startup_tab;
mod theme;

use eframe::egui::{self, Color32, Margin, RichText, Rounding, Stroke, TextureHandle, Vec2};
use fypos_core::{
    classify_protection_state, count_live_held_processes, resolve_spec_path,
    AllowedProgramFileStatus, Config, DaemonStatus, DecoyManifest, DecoySpec, LogStore,
    ProtectionState, StartupBaseline, StartupDiff, CONFIG_PATH, DAEMON_LOG_PATH,
    DAEMON_STATUS_PATH, DECOY_MANIFEST_PATH, EVENTS_LOG_PATH, STARTUP_BASELINE_PATH,
    STARTUP_DIFF_PATH,
};
use std::collections::BTreeMap;
#[cfg(debug_assertions)]
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use decoys_tab::DecoysTab;
use history_tab::HistoryTab;
use home_tab::{render_home, HomeAction, HomeStats};
use settings_tab::SettingsTab;
use startup_tab::StartupTab;
use theme::{
    apply_fypos_theme, badge, classify_admin_error, load_png_texture, load_png_white_mask,
    load_window_icon, render_app_notice, AppNotice, NoticeAction, AMBER, BAD_BG, BAD_FG, BG,
    BORDER, RED, SELECTED_BG, SIDEBAR_BG, TEAL_BRIGHT, TEXT_PRIMARY, TEXT_SECONDARY, WARN_BG,
    WARN_FG, WOLF_MARK_PNG, WORDMARK_PNG,
};

const SIDEBAR_EXPANDED_W: f32 = 208.0_f32;
const SIDEBAR_COLLAPSED_W: f32 = 60.0_f32;
const SIDEBAR_COLLAPSE_BREAKPOINT: f32 = 960.0_f32;
const DAEMON_START_TIMEOUT: Duration = Duration::from_secs(12);

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    exists: bool,
    len: u64,
    modified: Option<SystemTime>,
}

impl FileStamp {
    fn of(path: &str) -> Self {
        match std::fs::metadata(path) {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Screen {
    Home,
    Decoys,
    Activity,
    Startup,
    Settings,
}

impl Screen {
    fn label(self) -> &'static str {
        match self {
            Self::Home => "Home",
            Self::Decoys => "Decoys",
            Self::Activity => "Activity",
            Self::Startup => "Startup",
            Self::Settings => "Settings",
        }
    }

    fn all() -> [Self; 5] {
        [
            Self::Home,
            Self::Decoys,
            Self::Activity,
            Self::Startup,
            Self::Settings,
        ]
    }
}

#[cfg(debug_assertions)]
struct ScreenshotRequest {
    output_path: PathBuf,
    frames_waited: u8,
    requested: bool,
}

#[derive(Debug, Clone)]
enum DaemonStartBanner {
    Idle,
    Starting {
        started_at: Instant,
        message: String,
    },
}

struct FyposApp {
    active_screen: Screen,
    config: Config,
    protection_state: ProtectionState,
    armed_decoys_count: usize,
    held_processes_count: usize,
    startup_scanned: bool,
    startup_entry_count: usize,
    suspicious_startup_count: usize,
    new_startup_count: usize,
    self_check_passed: bool,
    allowed_program_statuses: BTreeMap<String, AllowedProgramFileStatus>,
    last_status_poll: Option<Instant>,
    events_stamp: FileStamp,
    decoy_status_stamp: FileStamp,
    restore_state_stamp: FileStamp,
    self_check_stamp: FileStamp,
    startup_baseline_stamp: FileStamp,
    startup_diff_stamp: FileStamp,
    alerted_paused_restore_ids: Vec<String>,
    daemon_start_banner: DaemonStartBanner,
    daemon_start_rx: Option<Receiver<Result<String, String>>>,
    app_notice: Option<AppNotice>,
    wordmark_tex: Option<TextureHandle>,
    wolf_tex: Option<TextureHandle>,
    wolf_mask_tex: Option<TextureHandle>,
    icon_cache: icons::IconCache,
    decoys_tab: DecoysTab,
    history_tab: HistoryTab,
    startup_tab: StartupTab,
    settings_tab: SettingsTab,
    #[cfg(debug_assertions)]
    screenshot: Option<ScreenshotRequest>,
}

impl FyposApp {
    fn new(cc: &eframe::CreationContext<'_>, cli: &CliArgs) -> Self {
        apply_fypos_theme(&cc.egui_ctx);
        #[cfg(debug_assertions)]
        if let Some(ppp) = cli.scale {
            cc.egui_ctx.set_pixels_per_point(ppp);
        }
        let wordmark_tex = load_png_texture(&cc.egui_ctx, "fypos-wordmark", WORDMARK_PNG);
        let wolf_tex = load_png_texture(&cc.egui_ctx, "fypos-wolf", WOLF_MARK_PNG);
        let wolf_mask_tex = load_png_white_mask(&cc.egui_ctx, "fypos-wolf-mask", WOLF_MARK_PNG);
        #[allow(unused_mut)]
        let mut config = Config::load(CONFIG_PATH).unwrap_or_default();
        let spec = load_decoys_spec();
        #[allow(unused_mut)]
        let mut decoys_tab = DecoysTab::new(&config, spec);
        #[allow(unused_mut)]
        let mut settings_tab = SettingsTab::new();
        #[allow(unused_mut)]
        let mut preview_allowed_statuses: Option<
            BTreeMap<String, AllowedProgramFileStatus>,
        > = None;
        #[allow(unused_mut)]
        let mut startup_tab = StartupTab::new();
        #[allow(unused_mut)]
        let mut initial_notice: Option<AppNotice> = None;
        #[cfg(debug_assertions)]
        {
            if cli.preview_startup {
                use fypos_core::{
                    StartupBaseline, StartupDiff, StartupEntry, StartupSource, SuspiciousEntry,
                };
                let e_susp = StartupEntry {
                    source: StartupSource::RegistryHkcuRun,
                    name: "UpdaterHelper_9F3A1122".to_string(),
                    command:
                        r"C:\Users\alice\AppData\Local\Temp\updater_agent.exe --silent --persist"
                            .to_string(),
                    executable_path: Some(
                        r"C:\Users\alice\AppData\Local\Temp\updater_agent.exe".to_string(),
                    ),
                    sha256: Some(
                        "cafebabe00112233445566778899aabbccddeeff00112233445566778899aabb"
                            .to_string(),
                    ),
                    signature_valid: Some(false),
                    signer: None,
                    target_path: None,
                    arguments: None,
                    trusted: false,
                };
                let e_edge = StartupEntry {
                    source: StartupSource::RegistryHkcuRun,
                    name: "MicrosoftEdgeAutoLaunch_68F7A9B3C4D5".to_string(),
                    command: r#""C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --no-startup-window --win-session-start"#.to_string(),
                    executable_path: Some(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe".to_string()),
                    sha256: Some("a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90".to_string()),
                    signature_valid: Some(true),
                    signer: Some("Microsoft Corporation".to_string()),
                    target_path: None,
                    arguments: None,
                    trusted: false,
                };
                let e_lm = StartupEntry {
                    source: StartupSource::StartupFolderUser,
                    name: "electron.app.LM Studio".to_string(),
                    command: r"C:\Users\alice\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\LM Studio.lnk".to_string(),
                    executable_path: Some(r"C:\Users\alice\AppData\Local\Programs\LM Studio\LM Studio.exe".to_string()),
                    sha256: Some("223344556677889900aabbccddeeff11223344556677889900aabbccddeeff11".to_string()),
                    signature_valid: Some(true),
                    signer: Some("LM Studio".to_string()),
                    target_path: Some(r"C:\Users\alice\AppData\Local\Programs\LM Studio\LM Studio.exe".to_string()),
                    arguments: Some("--minimized".to_string()),
                    trusted: false,
                };
                let e_sec = StartupEntry {
                    source: StartupSource::RegistryHklmRun,
                    name: "SecurityHealth".to_string(),
                    command: r"C:\Windows\System32\SecurityHealthSystray.exe".to_string(),
                    executable_path: Some(
                        r"C:\Windows\System32\SecurityHealthSystray.exe".to_string(),
                    ),
                    sha256: Some(
                        "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff"
                            .to_string(),
                    ),
                    signature_valid: Some(true),
                    signer: Some("Microsoft Windows".to_string()),
                    target_path: None,
                    arguments: None,
                    trusted: false,
                };
                let base = StartupBaseline {
                    captured_at: "2026-12-27T08:15:00Z".to_string(),
                    entries: vec![e_edge, e_lm, e_susp.clone(), e_sec],
                };
                let diff = StartupDiff {
                    scanned_at: "2026-12-27T09:10:00Z".to_string(),
                    baseline_captured_at: "2026-12-27T08:15:00Z".to_string(),
                    added: Vec::new(),
                    removed: Vec::new(),
                    modified: Vec::new(),
                    suspicious: vec![SuspiciousEntry {
                        entry: e_susp,
                        reasons: vec![
                            "runs from suspicious location (%LOCALAPPDATA%\\Temp)".to_string(),
                            "lacks a valid Authenticode signature".to_string(),
                        ],
                    }],
                    unreadable_tasks_count: 0,
                };
                startup_tab.set_preview_data(base, diff, "LM Studio");
            }
            if cli.preview_notice_alert {
                initial_notice = Some(AppNotice::alert(
                    "Scan found 1 suspicious startup entry.",
                    None,
                    Some((NoticeAction::OpenStartupFlagged, "Review")),
                ));
            }
            if cli.preview_notice_success {
                initial_notice = Some(AppNotice::success("Installed the elevated startup task."));
            }
            if cli.show_uninstalled {
                decoys_tab.set_show_uninstalled(true);
            }
            if let Some(q) = cli.search.clone() {
                decoys_tab.set_search(q);
            }
            if cli.preview_advanced {
                settings_tab.expand_advanced_for_preview(elevated::InstallState {
                    task_installed: false,
                    service_installed: false,
                });
            }
            if cli.preview_notice_error {
                let mut n = classify_admin_error(
                    "install",
                    "UAC prompt was cancelled. Administrator permission is required. (ERROR_CANCELLED)",
                );
                n.details_open = true;
                initial_notice = Some(n);
            }
            if cli.preview_allowed {
                let p1 = r"C:\Program Files\My Security Utilities\Portable Backup Suite\Tools\Subfolder\Archive\Version 4\Build 1204\bin\reader.exe";
                let p2 = r"C:\Users\alice\Downloads\scripts\helper.exe";
                let p3 = r"C:\Tools\old_utility.exe";
                config.allowed_programs.clear();
                config.allow_program_at(
                    p1,
                    "a3f1b8c2d4e5067890abcdef1234567890abcdef1234567890abcdef12345678",
                    Some("2026-12-20T09:15:00Z".to_string()),
                );
                config.allow_program_at(
                    p2,
                    "deadbeef00112233445566778899aabbccddeeff00112233445566778899aabb",
                    Some("2026-12-26T18:40:00Z".to_string()),
                );
                config.allow_program_at(
                    p3,
                    "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
                    None,
                );
                settings_tab.expand_allowed_detail_for_preview(p1);
                settings_tab.set_confirm_remove_for_preview(p2);
                let mut map = BTreeMap::new();
                map.insert(
                    fypos_core::normalize_exe_path(p1),
                    AllowedProgramFileStatus::Ok,
                );
                map.insert(
                    fypos_core::normalize_exe_path(p2),
                    AllowedProgramFileStatus::Changed,
                );
                map.insert(
                    fypos_core::normalize_exe_path(p3),
                    AllowedProgramFileStatus::Missing,
                );
                preview_allowed_statuses = Some(map);
            }
        }

        let mut app = Self {
            active_screen: cli.screen,
            protection_state: ProtectionState::NotRunning,
            armed_decoys_count: 0,
            held_processes_count: 0,
            startup_scanned: false,
            startup_entry_count: 0,
            suspicious_startup_count: 0,
            new_startup_count: 0,
            self_check_passed: false,
            allowed_program_statuses: BTreeMap::new(),
            last_status_poll: None,
            events_stamp: FileStamp::of(EVENTS_LOG_PATH),
            decoy_status_stamp: FileStamp::of(fypos_core::DECOY_STATUS_PATH),
            restore_state_stamp: FileStamp::of(fypos_core::DECOY_RESTORE_STATE_PATH),
            self_check_stamp: FileStamp::of(fypos_core::SELF_CHECK_STATUS_PATH),
            startup_baseline_stamp: FileStamp::of(STARTUP_BASELINE_PATH),
            startup_diff_stamp: FileStamp::of(STARTUP_DIFF_PATH),
            alerted_paused_restore_ids: Vec::new(),
            daemon_start_banner: DaemonStartBanner::Idle,
            daemon_start_rx: None,
            app_notice: initial_notice,
            wordmark_tex,
            wolf_tex,
            wolf_mask_tex,
            icon_cache: icons::IconCache::default(),
            decoys_tab,
            history_tab: HistoryTab::new(),
            startup_tab,
            settings_tab,
            config,
            #[cfg(debug_assertions)]
            screenshot: cli.screenshot.clone().map(|output_path| ScreenshotRequest {
                output_path,
                frames_waited: 0,
                requested: false,
            }),
        };
        app.poll_daemon_status();
        #[cfg(debug_assertions)]
        if cli.preview_home_startup_alert {
            app.protection_state = ProtectionState::Protected;
            app.armed_decoys_count = 12;
            app.held_processes_count = 0;
            app.suspicious_startup_count = 1;
            app.startup_scanned = true;
            app.startup_entry_count = 4;
            app.self_check_passed = true;
        }
        if let Some(map) = preview_allowed_statuses {
            app.allowed_program_statuses = map;
        }
        app
    }

    fn poll_daemon_status(&mut self) -> bool {
        let mut changed = false;
        let new_events_stamp = FileStamp::of(EVENTS_LOG_PATH);
        if new_events_stamp != self.events_stamp {
            self.events_stamp = new_events_stamp;
            self.history_tab.refresh();
            changed = true;
        }
        let new_decoy_status_stamp = FileStamp::of(fypos_core::DECOY_STATUS_PATH);
        let new_restore_state_stamp = FileStamp::of(fypos_core::DECOY_RESTORE_STATE_PATH);
        if new_decoy_status_stamp != self.decoy_status_stamp
            || new_restore_state_stamp != self.restore_state_stamp
        {
            self.decoy_status_stamp = new_decoy_status_stamp;
            self.restore_state_stamp = new_restore_state_stamp;
            self.decoys_tab.refresh(&self.config);
            changed = true;
        }
        let paused_ids = self.decoys_tab.paused_restore_ids().to_vec();
        if !paused_ids.is_empty() && paused_ids != self.alerted_paused_restore_ids {
            if self.app_notice.is_none() {
                let first_name = crate::theme::display_name_for_decoy(&paused_ids[0]);
                let msg = if paused_ids.len() == 1 {
                    format!(
                        "{first_name} was deleted 3 times today. Auto-restore is paused — choose to keep it armed or disarm it."
                    )
                } else {
                    format!(
                        "{} decoys were deleted 3 times today. Auto-restore is paused — review them in Decoys.",
                        paused_ids.len()
                    )
                };
                self.app_notice = Some(AppNotice::alert(
                    msg,
                    None,
                    Some((NoticeAction::OpenDecoys, "Review")),
                ));
                self.alerted_paused_restore_ids = paused_ids;
                changed = true;
            }
        } else if paused_ids.is_empty() && !self.alerted_paused_restore_ids.is_empty() {
            self.alerted_paused_restore_ids.clear();
        }

        let new_self_check_stamp = FileStamp::of(fypos_core::SELF_CHECK_STATUS_PATH);
        if new_self_check_stamp != self.self_check_stamp {
            self.self_check_stamp = new_self_check_stamp;
            changed = true;
        }
        let new_baseline_stamp = FileStamp::of(STARTUP_BASELINE_PATH);
        let new_diff_stamp = FileStamp::of(STARTUP_DIFF_PATH);
        if new_baseline_stamp != self.startup_baseline_stamp
            || new_diff_stamp != self.startup_diff_stamp
        {
            self.startup_baseline_stamp = new_baseline_stamp;
            self.startup_diff_stamp = new_diff_stamp;
            self.startup_tab.reload();
            changed = true;
        }

        let status = DaemonStatus::load(DAEMON_STATUS_PATH).ok();
        let armed_count = DecoyManifest::load(DECOY_MANIFEST_PATH)
            .map(|m| m.files.len())
            .unwrap_or(0);
        let held_count = LogStore::new(EVENTS_LOG_PATH)
            .read_all()
            .map(|events| count_live_held_processes(&events))
            .unwrap_or(0);
        let baseline = StartupBaseline::load(STARTUP_BASELINE_PATH).ok();
        let startup_diff = StartupDiff::load(STARTUP_DIFF_PATH).ok();
        let suspicious_startup_count = startup_diff
            .as_ref()
            .map(|d| {
                d.suspicious
                    .iter()
                    .filter(|s| !fypos_core::is_trusted_fypos_task(&s.entry))
                    .count()
            })
            .unwrap_or(0);
        let new_startup_count = startup_diff
            .as_ref()
            .map(|d| {
                d.added
                    .iter()
                    .filter(|e| !fypos_core::is_trusted_fypos_task(e))
                    .count()
                    + d.modified
                        .iter()
                        .filter(|(_, new_e)| !fypos_core::is_trusted_fypos_task(new_e))
                        .count()
            })
            .unwrap_or(0);
        let self_check_passed =
            fypos_core::SelfCheckStatus::load(fypos_core::SELF_CHECK_STATUS_PATH)
                .map(|s| s.passed)
                .unwrap_or(false);
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        if self.armed_decoys_count != armed_count
            || self.held_processes_count != held_count
            || self.self_check_passed != self_check_passed
            || self.suspicious_startup_count != suspicious_startup_count
            || self.new_startup_count != new_startup_count
        {
            changed = true;
        }
        self.armed_decoys_count = armed_count;
        self.held_processes_count = held_count;
        self.startup_scanned = baseline.is_some();
        self.startup_entry_count = baseline.map(|b| b.entries.len()).unwrap_or(0);
        self.suspicious_startup_count = suspicious_startup_count;
        self.new_startup_count = new_startup_count;
        self.self_check_passed = self_check_passed;
        let new_allowed_statuses = status
            .as_ref()
            .map(|s| s.allowed_program_statuses.clone())
            .unwrap_or_default();
        if new_allowed_statuses != self.allowed_program_statuses {
            self.allowed_program_statuses = new_allowed_statuses;
            changed = true;
        }
        self.protection_state = classify_protection_state(
            self.config.monitoring_enabled,
            status.as_ref(),
            now_unix,
            armed_count,
        );
        self.last_status_poll = Some(Instant::now());
        changed
    }

    fn try_start_daemon(&mut self) {
        if matches!(self.daemon_start_banner, DaemonStartBanner::Starting { .. }) {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.daemon_start_rx = Some(rx);
        self.daemon_start_banner = DaemonStartBanner::Starting {
            started_at: Instant::now(),
            message: "Waiting for UAC approval to start FYPOS daemon...".to_string(),
        };
        thread::spawn(move || {
            let res = elevated::start_daemon_elevated_blocking().map_err(|e| format!("{e:#}"));
            let _ = tx.send(res);
        });
    }

    fn poll_daemon_start(&mut self) {
        if let Some(rx) = &self.daemon_start_rx {
            if let Ok(result) = rx.try_recv() {
                self.daemon_start_rx = None;
                match result {
                    Ok(msg) => {
                        // Keep the amber "Starting" banner until the daemon actually reports ready.
                        self.daemon_start_banner = DaemonStartBanner::Starting {
                            started_at: Instant::now(),
                            message: msg,
                        };
                    }
                    Err(err) => {
                        self.app_notice = Some(classify_admin_error("start protection", &err));
                        self.daemon_start_banner = DaemonStartBanner::Idle;
                    }
                }
            }
        }

        if let DaemonStartBanner::Starting { started_at, .. } = &self.daemon_start_banner {
            if !self.config.monitoring_enabled {
                self.daemon_start_banner = DaemonStartBanner::Idle;
            } else if matches!(
                self.protection_state,
                ProtectionState::Protected | ProtectionState::NoDecoysArmed
            ) {
                self.daemon_start_banner = DaemonStartBanner::Idle;
                self.app_notice = Some(AppNotice::success("FYPOS daemon is running."));
            } else if let ProtectionState::Error(err) = &self.protection_state {
                self.app_notice = Some(classify_admin_error("start protection", err));
                self.daemon_start_banner = DaemonStartBanner::Idle;
            } else if self.daemon_start_rx.is_none() && started_at.elapsed() >= DAEMON_START_TIMEOUT
            {
                let mut detail = format!(
                    "FYPOS daemon did not report ready within {} seconds. Check Settings or run Test Fire.",
                    DAEMON_START_TIMEOUT.as_secs()
                );
                if let Some(tail) = read_daemon_log_tail(DAEMON_LOG_PATH, 8) {
                    detail.push_str("\n\nRecent daemon.log:\n");
                    detail.push_str(&tail);
                }
                self.app_notice = Some(AppNotice::error(
                    "Couldn't start protection: the daemon did not respond in time.",
                    Some(detail),
                ));
                self.daemon_start_banner = DaemonStartBanner::Idle;
            }
        }
    }

    #[cfg(debug_assertions)]
    fn handle_screenshot(&mut self, ctx: &egui::Context) {
        let Some(req) = self.screenshot.as_mut() else {
            return;
        };

        let captured = ctx.input(|i| {
            i.events.iter().find_map(|ev| match ev {
                egui::Event::Screenshot { image, .. } => Some(image.clone()),
                _ => None,
            })
        });

        if let Some(img) = captured {
            let [w, h] = img.size;
            let mut rgba = Vec::with_capacity(w * h * 4);
            for px in &img.pixels {
                rgba.extend_from_slice(&px.to_srgba_unmultiplied());
            }
            if let Some(parent) = req.output_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = image::save_buffer(
                &req.output_path,
                &rgba,
                w as u32,
                h as u32,
                image::ColorType::Rgba8,
            );
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            self.screenshot = None;
            return;
        }

        req.frames_waited = req.frames_waited.saturating_add(1);
        if !req.requested && req.frames_waited >= 3 {
            req.requested = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(Default::default()));
        }
        ctx.request_repaint();
    }

    #[cfg(not(debug_assertions))]
    fn handle_screenshot(&mut self, _ctx: &egui::Context) {}
}

fn load_decoys_spec() -> Result<DecoySpec, String> {
    let path = resolve_spec_path("decoys.toml").map_err(|e| e.to_string())?;
    DecoySpec::load(&path).map_err(|e| e.to_string())
}

impl eframe::App for FyposApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self
            .last_status_poll
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(1))
            && self.poll_daemon_status()
        {
            ctx.request_repaint();
        }
        ctx.request_repaint_after(Duration::from_secs(1));

        let mut save_config = false;
        let mut reload_config = false;
        let mut refresh_decoys = false;
        let mut start_daemon = false;

        let win_w = ctx.screen_rect().width();
        let collapsed = win_w < SIDEBAR_COLLAPSE_BREAKPOINT;
        let sidebar_w = if collapsed {
            SIDEBAR_COLLAPSED_W
        } else {
            SIDEBAR_EXPANDED_W
        };

        // Left sidebar (replaces top tabs). Collapses to icon rail on narrow/840x540/150% windows.
        let win_h = ctx.screen_rect().height();
        let compact_v = win_h < 600.0_f32;
        egui::SidePanel::left("fypos_sidebar")
            .exact_width(sidebar_w)
            .resizable(false)
            .frame(
                egui::Frame::none()
                    .fill(SIDEBAR_BG)
                    .stroke(Stroke::new(1.0_f32, BORDER))
                    .inner_margin(Margin::symmetric(
                        if collapsed { 8.0_f32 } else { 14.0_f32 },
                        if compact_v { 12.0_f32 } else { 18.0_f32 },
                    )),
            )
            .show(ctx, |ui| {
                // Footer protection state reserved bottom-up first so it is NEVER clipped at any
                // window height or DPI scaling.
                let version = concat!("v", env!("CARGO_PKG_VERSION"));
                let (state_text, state_col) = sidebar_state_label(
                    &self.protection_state,
                    self.held_processes_count,
                    self.suspicious_startup_count + self.new_startup_count,
                );
                let footer_h = if collapsed {
                    28.0_f32
                } else {
                    let font = egui::FontId::new(14.0_f32, egui::FontFamily::Proportional);
                    let wrap_w = ui.available_width().max(40.0_f32);
                    let state_galley =
                        ui.painter()
                            .layout(state_text.to_string(), font, state_col, wrap_w);
                    (state_galley.size().y + 24.0_f32).max(46.0_f32)
                };
                let panel_rect = ui.max_rect();
                let footer_rect = egui::Rect::from_min_max(
                    egui::pos2(
                        panel_rect.left(),
                        (panel_rect.bottom() - footer_h).max(panel_rect.top()),
                    ),
                    panel_rect.right_bottom(),
                );
                let main_rect = egui::Rect::from_min_max(
                    panel_rect.min,
                    egui::pos2(
                        panel_rect.right(),
                        (footer_rect.top() - 8.0_f32).max(panel_rect.top()),
                    ),
                );

                // Top section: brand + navigation items (scrolls only if window is ultra-short).
                ui.allocate_new_ui(egui::UiBuilder::new().max_rect(main_rect), |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt("sidebar_nav_scroll")
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            if collapsed {
                                let (rect, resp) = ui.allocate_exact_size(
                                    Vec2::new(ui.available_width(), 34.0_f32),
                                    egui::Sense::hover(),
                                );
                                if let Some(tex) = &self.wolf_tex {
                                    ui.painter().image(
                                        tex.id(),
                                        egui::Rect::from_center_size(
                                            rect.center(),
                                            Vec2::splat(28.0_f32),
                                        ),
                                        egui::Rect::from_min_max(
                                            egui::pos2(0.0, 0.0),
                                            egui::pos2(1.0, 1.0),
                                        ),
                                        Color32::WHITE,
                                    );
                                }
                                resp.on_hover_text("FYPOS");
                            } else if let Some(tex) = &self.wordmark_tex {
                                let size = tex.size_vec2();
                                let target_w = 132.0_f32;
                                let target_h = (size.y / size.x.max(1.0_f32)) * target_w;
                                ui.add(egui::Image::new((tex.id(), Vec2::new(target_w, target_h))));
                            } else {
                                ui.label(theme::heading_text("FYPOS", 20.0_f32));
                            }

                            ui.add_space(if compact_v { 14.0_f32 } else { 24.0_f32 });

                            let row_h = if compact_v { 34.0_f32 } else { 40.0_f32 };
                            for screen in Screen::all() {
                                let active = self.active_screen == screen;
                                let fill = if active {
                                    SELECTED_BG
                                } else {
                                    Color32::TRANSPARENT
                                };
                                let text_col = if active { TEXT_PRIMARY } else { TEXT_SECONDARY };
                                let row_w = ui.available_width();
                                let (rect, resp) = ui.allocate_exact_size(
                                    Vec2::new(row_w, row_h),
                                    egui::Sense::click(),
                                );
                                let bg = if active {
                                    fill
                                } else if resp.hovered() {
                                    Color32::from_rgb(12, 22, 48)
                                } else {
                                    Color32::TRANSPARENT
                                };
                                ui.painter().rect_filled(rect, Rounding::same(6.0_f32), bg);

                                if collapsed {
                                    draw_nav_icon(ui.painter(), rect.center(), screen, text_col);
                                    if resp.on_hover_text(screen.label()).clicked() {
                                        self.active_screen = screen;
                                    }
                                } else {
                                    draw_nav_icon(
                                        ui.painter(),
                                        egui::pos2(rect.left() + 18.0_f32, rect.center().y),
                                        screen,
                                        text_col,
                                    );
                                    let font = if active {
                                        egui::FontId::new(14.0_f32, theme::inter_semi_family())
                                    } else {
                                        egui::FontId::new(14.0_f32, egui::FontFamily::Proportional)
                                    };
                                    ui.painter().text(
                                        egui::pos2(rect.left() + 36.0_f32, rect.center().y),
                                        egui::Align2::LEFT_CENTER,
                                        screen.label(),
                                        font,
                                        text_col,
                                    );
                                    if resp.clicked() {
                                        self.active_screen = screen;
                                    }
                                }
                                ui.add_space(if compact_v { 2.0_f32 } else { 4.0_f32 });
                            }
                        });
                });

                // Bottom section: protection status + version.
                ui.allocate_new_ui(egui::UiBuilder::new().max_rect(footer_rect), |ui| {
                    ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                        if collapsed {
                            let (dot_rect, dot_resp) = ui.allocate_exact_size(
                                Vec2::new(ui.available_width(), 24.0_f32),
                                egui::Sense::hover(),
                            );
                            theme::draw_hexagon(
                                ui.painter(),
                                dot_rect.center(),
                                6.0_f32,
                                state_col,
                                Stroke::NONE,
                            );
                            dot_resp.on_hover_text(format!("{state_text} ({version})"));
                        } else {
                            ui.label(RichText::new(version).color(TEXT_SECONDARY));
                            ui.add_space(2.0_f32);
                            ui.add(
                                egui::Label::new(RichText::new(state_text).color(state_col)).wrap(),
                            );
                        }
                    });
                });
            });

        // Status / progress / error banners visible on whichever screen is active.
        self.poll_daemon_start();
        if let DaemonStartBanner::Starting { message, .. } = &self.daemon_start_banner {
            ctx.request_repaint_after(Duration::from_millis(250));
            egui::TopBottomPanel::top("fypos_starting_banner")
                .frame(
                    egui::Frame::none()
                        .fill(WARN_BG)
                        .stroke(Stroke::new(1.0_f32, AMBER))
                        .inner_margin(Margin::symmetric(16.0_f32, 8.0_f32)),
                )
                .show(ctx, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        badge(ui, "Starting", WARN_FG, WARN_BG);
                        ui.label(RichText::new(message).color(WARN_FG));
                    });
                });
        } else if let ProtectionState::Error(err) = &self.protection_state {
            egui::TopBottomPanel::top("fypos_error_banner")
                .frame(
                    egui::Frame::none()
                        .fill(BAD_BG)
                        .stroke(Stroke::new(1.0_f32, RED))
                        .inner_margin(Margin::symmetric(16.0_f32, 8.0_f32)),
                )
                .show(ctx, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        badge(ui, "Daemon Error", BAD_FG, BAD_BG);
                        ui.label(RichText::new(err).color(BAD_FG));
                    });
                });
        }

        // Main content area on flat #060913 canvas.
        egui::CentralPanel::default()
            .frame(
                egui::Frame::none()
                    .fill(BG)
                    .inner_margin(Margin::symmetric(24.0_f32, 20.0_f32)),
            )
            .show(ctx, |ui| {
                // Single shared notification near the top of the current screen.
                if let Some(notice) = self.app_notice.as_mut() {
                    let res = render_app_notice(ui, notice);
                    if let Some(action) = res.action {
                        match action {
                            NoticeAction::OpenStartupFlagged => {
                                self.startup_tab.focus_flagged();
                                self.active_screen = Screen::Startup;
                            }
                            NoticeAction::OpenDecoys => {
                                self.active_screen = Screen::Decoys;
                            }
                        }
                    }
                    if res.dismiss {
                        self.app_notice = None;
                    }
                    ui.add_space(12.0_f32);
                }

                match self.active_screen {
                    Screen::Home => {
                        let stats = HomeStats {
                            armed_decoys: self.armed_decoys_count,
                            held_processes: self.held_processes_count,
                            startup_scanned: self.startup_scanned,
                            startup_entry_count: self.startup_entry_count,
                            suspicious_startup_count: self.suspicious_startup_count
                                + self.new_startup_count,
                            self_check_passed: self.self_check_passed,
                        };
                        match render_home(
                            ui,
                            &self.protection_state,
                            &stats,
                            self.wolf_tex.as_ref(),
                            self.wolf_mask_tex.as_ref(),
                        ) {
                            HomeAction::None => {}
                            HomeAction::TurnOnProtection => {
                                self.config.monitoring_enabled = true;
                                save_config = true;
                                start_daemon = true;
                            }
                            HomeAction::PauseProtection => {
                                self.config.monitoring_enabled = false;
                                save_config = true;
                            }
                            HomeAction::OpenDecoys => self.active_screen = Screen::Decoys,
                            HomeAction::OpenActivity => self.active_screen = Screen::Activity,
                            HomeAction::OpenStartupScan => self.active_screen = Screen::Startup,
                            HomeAction::OpenTestFire => self.active_screen = Screen::Settings,
                        }
                    }
                    Screen::Decoys => self.decoys_tab.ui(
                        ui,
                        &mut self.config,
                        &mut self.icon_cache,
                        &mut save_config,
                    ),
                    Screen::Activity => self.history_tab.ui(
                        ui,
                        &mut self.config,
                        &mut self.icon_cache,
                        &mut reload_config,
                    ),
                    Screen::Startup => {
                        if let Some(notice) = self.startup_tab.ui(ui) {
                            self.app_notice = Some(notice);
                        }
                    }
                    Screen::Settings => {
                        let actions = self.settings_tab.ui(
                            ui,
                            &mut self.config,
                            &self.protection_state,
                            self.armed_decoys_count,
                            &self.allowed_program_statuses,
                            &mut self.icon_cache,
                        );
                        save_config |= actions.save_config;
                        refresh_decoys |= actions.refresh_decoys;
                        start_daemon |= actions.start_daemon;
                        if let Some(notice) = actions.notice {
                            self.app_notice = Some(notice);
                        }
                    }
                }
            });

        if reload_config {
            self.config = Config::load(CONFIG_PATH).unwrap_or_default();
            self.poll_daemon_status();
        }
        if save_config {
            match elevated::save_config_elevated(&self.config) {
                Ok(()) => {}
                Err(err) => {
                    self.app_notice =
                        Some(classify_admin_error("save settings", &format!("{err:#}")));
                    // Reload persisted config so UI never claims unsaved protection changes applied.
                    self.config = Config::load(CONFIG_PATH).unwrap_or_default();
                    start_daemon = false;
                }
            }
            self.poll_daemon_status();
        }
        if start_daemon {
            self.try_start_daemon();
        }
        if refresh_decoys {
            self.decoys_tab.refresh(&self.config);
            self.poll_daemon_status();
        }

        self.handle_screenshot(ctx);
    }
}

fn sidebar_state_label(
    state: &ProtectionState,
    held_count: usize,
    suspicious_startup_count: usize,
) -> (&'static str, Color32) {
    if held_count > 0 {
        return (
            if held_count == 1 {
                "1 process held"
            } else {
                "Processes held"
            },
            RED,
        );
    }
    match state {
        ProtectionState::Protected if suspicious_startup_count > 0 => ("Check startup", AMBER),
        ProtectionState::Protected => ("Protected", TEAL_BRIGHT),
        ProtectionState::NotRunning | ProtectionState::Off | ProtectionState::NoDecoysArmed => {
            ("Not protected", AMBER)
        }
        ProtectionState::Error(_) => ("Error", RED),
    }
}

/// Minimal geometric vector icons matching the hexagon/flat-line visual language.
fn draw_nav_icon(painter: &egui::Painter, center: egui::Pos2, screen: Screen, color: Color32) {
    let s = Stroke::new(1.5_f32, color);
    match screen {
        Screen::Home => {
            theme::draw_hexagon(painter, center, 6.5_f32, Color32::TRANSPARENT, s);
        }
        Screen::Decoys => {
            painter.rect_stroke(
                egui::Rect::from_center_size(center, Vec2::new(11.0_f32, 11.0_f32)),
                2.0_f32,
                s,
            );
            painter.circle_filled(center, 2.0_f32, color);
        }
        Screen::Activity => {
            let pts = [
                egui::pos2(center.x - 6.0, center.y),
                egui::pos2(center.x - 2.5, center.y - 4.5),
                egui::pos2(center.x + 2.0, center.y + 4.5),
                egui::pos2(center.x + 6.0, center.y),
            ];
            for w in pts.windows(2) {
                painter.line_segment([w[0], w[1]], s);
            }
        }
        Screen::Startup => {
            painter.line_segment(
                [
                    egui::pos2(center.x, center.y + 5.5),
                    egui::pos2(center.x, center.y - 5.5),
                ],
                s,
            );
            painter.line_segment(
                [
                    egui::pos2(center.x - 4.5, center.y - 1.0),
                    egui::pos2(center.x, center.y - 5.5),
                ],
                s,
            );
            painter.line_segment(
                [
                    egui::pos2(center.x + 4.5, center.y - 1.0),
                    egui::pos2(center.x, center.y - 5.5),
                ],
                s,
            );
        }
        Screen::Settings => {
            painter.circle_stroke(center, 5.5_f32, s);
            painter.circle_filled(center, 2.0_f32, color);
        }
    }
}

struct CliArgs {
    screen: Screen,
    size: Vec2,
    #[cfg(debug_assertions)]
    screenshot: Option<PathBuf>,
    #[cfg(debug_assertions)]
    show_uninstalled: bool,
    #[cfg(debug_assertions)]
    search: Option<String>,
    #[cfg(debug_assertions)]
    scale: Option<f32>,
    #[cfg(debug_assertions)]
    preview_allowed: bool,
    #[cfg(debug_assertions)]
    preview_advanced: bool,
    #[cfg(debug_assertions)]
    preview_notice_error: bool,
    #[cfg(debug_assertions)]
    preview_notice_success: bool,
    #[cfg(debug_assertions)]
    preview_notice_alert: bool,
    #[cfg(debug_assertions)]
    preview_startup: bool,
    #[cfg(debug_assertions)]
    preview_home_startup_alert: bool,
}

#[cfg(debug_assertions)]
fn parse_cli_args() -> CliArgs {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut screen = Screen::Home;
    let mut size = Vec2::new(1280.0_f32, 800.0_f32);
    let mut screenshot = None;
    let mut show_uninstalled = false;
    let mut search = None;
    let mut scale = None;
    let mut preview_allowed = false;
    let mut preview_advanced = false;
    let mut preview_notice_error = false;
    let mut preview_notice_success = false;
    let mut preview_notice_alert = false;
    let mut preview_startup = false;
    let mut preview_home_startup_alert = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--screen" if i + 1 < args.len() => {
                screen = match args[i + 1].to_ascii_lowercase().as_str() {
                    "home" => Screen::Home,
                    "decoys" => Screen::Decoys,
                    "activity" | "history" => Screen::Activity,
                    "startup" => Screen::Startup,
                    "settings" => Screen::Settings,
                    _ => Screen::Home,
                };
                i += 2;
            }
            "--width" if i + 1 < args.len() => {
                if let Ok(w) = args[i + 1].parse::<f32>() {
                    size.x = w.max(840.0_f32);
                }
                i += 2;
            }
            "--height" if i + 1 < args.len() => {
                if let Ok(h) = args[i + 1].parse::<f32>() {
                    size.y = h.max(540.0_f32);
                }
                i += 2;
            }
            "--screenshot" if i + 1 < args.len() => {
                screenshot = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--show-uninstalled" => {
                show_uninstalled = true;
                i += 1;
            }
            "--search" if i + 1 < args.len() => {
                search = Some(args[i + 1].clone());
                i += 2;
            }
            "--scale" if i + 1 < args.len() => {
                if let Ok(s) = args[i + 1].parse::<f32>() {
                    scale = Some(s.clamp(1.0_f32, 3.0_f32));
                }
                i += 2;
            }
            "--preview-allowed" => {
                preview_allowed = true;
                i += 1;
            }
            "--preview-advanced" => {
                preview_advanced = true;
                i += 1;
            }
            "--preview-notice-error" => {
                preview_notice_error = true;
                i += 1;
            }
            "--preview-notice-success" => {
                preview_notice_success = true;
                i += 1;
            }
            "--preview-notice-alert" => {
                preview_notice_alert = true;
                i += 1;
            }
            "--preview-startup" => {
                preview_startup = true;
                i += 1;
            }
            "--preview-home-startup-alert" => {
                preview_home_startup_alert = true;
                i += 1;
            }
            _ => i += 1,
        }
    }

    CliArgs {
        screen,
        size,
        screenshot,
        show_uninstalled,
        search,
        scale,
        preview_allowed,
        preview_advanced,
        preview_notice_error,
        preview_notice_success,
        preview_notice_alert,
        preview_startup,
        preview_home_startup_alert,
    }
}

#[cfg(not(debug_assertions))]
fn parse_cli_args() -> CliArgs {
    CliArgs {
        screen: Screen::Home,
        size: Vec2::new(1280.0_f32, 800.0_f32),
    }
}

fn read_daemon_log_tail(path: &str, max_lines: usize) -> Option<String> {
    let raw = std::fs::read_to_string(path).ok()?;
    let lines: Vec<&str> = raw.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.is_empty() {
        return None;
    }
    let start = lines.len().saturating_sub(max_lines);
    Some(lines[start..].join("\n"))
}

fn build_viewport(size: Vec2) -> egui::ViewportBuilder {
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([size.x, size.y])
        .with_min_inner_size([840.0_f32, 540.0_f32]);
    if let Some(icon) = load_window_icon() {
        viewport = viewport.with_icon(icon);
    }
    viewport
}

#[cfg(windows)]
fn build_wgpu_options(force_software: bool) -> eframe::egui_wgpu::WgpuConfiguration {
    use eframe::egui_wgpu::{WgpuConfiguration, WgpuSetup};
    use std::sync::Arc;

    let backends = wgpu::Backends::DX12;
    if !force_software {
        return WgpuConfiguration {
            wgpu_setup: WgpuSetup::CreateNew {
                supported_backends: backends,
                power_preference: wgpu::PowerPreference::LowPower,
                device_descriptor: Arc::new(|adapter| wgpu::DeviceDescriptor {
                    label: Some("fypos-ui"),
                    required_limits: wgpu::Limits::downlevel_defaults()
                        .using_resolution(adapter.limits()),
                    ..Default::default()
                }),
            },
            ..Default::default()
        };
    }

    // Explicit WARP / software fallback adapter for VMs with 3D acceleration disabled.
    let instance = wgpu::Instance::new(wgpu::InstanceDescriptor {
        backends,
        ..Default::default()
    });
    let adapter = pollster::block_on(instance.request_adapter(&wgpu::RequestAdapterOptions {
        power_preference: wgpu::PowerPreference::LowPower,
        compatible_surface: None,
        force_fallback_adapter: true,
    }));
    if let Some(adapter) = adapter {
        let device_res = pollster::block_on(adapter.request_device(
            &wgpu::DeviceDescriptor {
                label: Some("fypos-ui-software"),
                required_limits: wgpu::Limits::downlevel_defaults()
                    .using_resolution(adapter.limits()),
                ..Default::default()
            },
            None,
        ));
        if let Ok((device, queue)) = device_res {
            return WgpuConfiguration {
                wgpu_setup: WgpuSetup::Existing {
                    instance: Arc::new(instance),
                    adapter: Arc::new(adapter),
                    device: Arc::new(device),
                    queue: Arc::new(queue),
                },
                ..Default::default()
            };
        }
    }

    WgpuConfiguration {
        wgpu_setup: WgpuSetup::CreateNew {
            supported_backends: backends,
            power_preference: wgpu::PowerPreference::LowPower,
            device_descriptor: Arc::new(|adapter| wgpu::DeviceDescriptor {
                label: Some("fypos-ui"),
                required_limits: wgpu::Limits::downlevel_defaults()
                    .using_resolution(adapter.limits()),
                ..Default::default()
            }),
        },
        ..Default::default()
    }
}

#[cfg(windows)]
fn show_fatal_message_box(title: &str, message: &str) {
    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(
            hwnd: isize,
            lp_text: *const u16,
            lp_caption: *const u16,
            u_type: u32,
        ) -> i32;
    }

    const MB_OK: u32 = 0x0000_0000;
    const MB_ICONERROR: u32 = 0x0000_0010;
    let title_w: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    let msg_w: Vec<u16> = message.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        MessageBoxW(0, msg_w.as_ptr(), title_w.as_ptr(), MB_OK | MB_ICONERROR);
    }
}

#[cfg(not(windows))]
fn show_fatal_message_box(title: &str, message: &str) {
    eprintln!("{title}: {message}");
}

fn try_run_renderer(
    label: &str,
    options: eframe::NativeOptions,
    cli: &CliArgs,
) -> std::result::Result<(), String> {
    let cli_copy = CliArgs {
        screen: cli.screen,
        size: cli.size,
        #[cfg(debug_assertions)]
        screenshot: cli.screenshot.clone(),
        #[cfg(debug_assertions)]
        show_uninstalled: cli.show_uninstalled,
        #[cfg(debug_assertions)]
        search: cli.search.clone(),
        #[cfg(debug_assertions)]
        scale: cli.scale,
        #[cfg(debug_assertions)]
        preview_allowed: cli.preview_allowed,
        #[cfg(debug_assertions)]
        preview_advanced: cli.preview_advanced,
        #[cfg(debug_assertions)]
        preview_notice_error: cli.preview_notice_error,
        #[cfg(debug_assertions)]
        preview_notice_success: cli.preview_notice_success,
        #[cfg(debug_assertions)]
        preview_notice_alert: cli.preview_notice_alert,
        #[cfg(debug_assertions)]
        preview_startup: cli.preview_startup,
        #[cfg(debug_assertions)]
        preview_home_startup_alert: cli.preview_home_startup_alert,
    };
    eframe::run_native(
        "FYPOS",
        options,
        Box::new(move |cc| Ok(Box::new(FyposApp::new(cc, &cli_copy)))),
    )
    .map_err(|e| format!("{label}: {e}"))
}

fn main() {
    let cli = parse_cli_args();
    // Register AppUserModelId with PNG IconUri for dev runs too so Windows Toasts show the icon.
    let icon_path = fypos_core::resolve_toast_icon_png();
    let _ = fypos_core::register_app_user_model_id("FYPOS", "FYPOS", icon_path.as_deref());

    let forced = std::env::var("FYPOS_RENDERER")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase());
    let mut errors: Vec<String> = Vec::new();

    let want_glow = forced.as_deref().is_none_or(|f| f == "glow");
    if want_glow {
        let options = eframe::NativeOptions {
            viewport: build_viewport(cli.size),
            renderer: eframe::Renderer::Glow,
            run_and_return: true,
            ..Default::default()
        };
        match try_run_renderer("OpenGL (glow)", options, &cli) {
            Ok(()) => return,
            Err(err) => {
                eprintln!("[FYPOS WARN] {err}; trying Direct3D 12 fallback...");
                errors.push(err);
            }
        }
    }

    #[cfg(windows)]
    {
        let want_wgpu = forced.as_deref().is_none_or(|f| f == "wgpu");
        if want_wgpu {
            let options = eframe::NativeOptions {
                viewport: build_viewport(cli.size),
                renderer: eframe::Renderer::Wgpu,
                wgpu_options: build_wgpu_options(false),
                run_and_return: true,
                ..Default::default()
            };
            match try_run_renderer("Direct3D 12 (wgpu)", options, &cli) {
                Ok(()) => return,
                Err(err) => {
                    eprintln!("[FYPOS WARN] {err}; trying Direct3D 12 software fallback (WARP)...");
                    errors.push(err);
                }
            }
        }

        let want_warp = forced.as_deref().is_none_or(|f| f == "warp" || f == "wgpu");
        if want_warp {
            let options = eframe::NativeOptions {
                viewport: build_viewport(cli.size),
                renderer: eframe::Renderer::Wgpu,
                wgpu_options: build_wgpu_options(true),
                run_and_return: true,
                ..Default::default()
            };
            match try_run_renderer("Direct3D 12 Software (WARP)", options, &cli) {
                Ok(()) => return,
                Err(err) => {
                    eprintln!("[FYPOS ERROR] {err}");
                    errors.push(err);
                }
            }
        }
    }

    let detail = if errors.is_empty() {
        "No compatible graphics backend was enabled.".to_string()
    } else {
        errors.join("\n")
    };
    let msg = format!(
        "FYPOS could not open its window on this system.\n\nDetails:\n{detail}\n\nTry enabling 3D acceleration or updating your graphics driver."
    );
    show_fatal_message_box("FYPOS — Unable to Start", &msg);
    std::process::exit(1);
}
