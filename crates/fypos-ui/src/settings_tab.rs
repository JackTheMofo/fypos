//! Tab 4: Settings — unified protection status + "Turn on protection", manual options under
//! "Advanced", admin-rights note, and structured per-step Test Fire output.

use eframe::egui::{self, RichText, ScrollArea, Stroke};
use fypos_core::{
    format_utc_iso_as_local, normalize_exe_path, AllowedProgramFileStatus, Config, ProtectionState,
    CONFIG_PATH, DATA_DIR,
};
use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use crate::elevated::{
    detect_install_state, install_task_elevated, uninstall_all_elevated,
    uninstall_autostart_elevated, InstallState,
};
use crate::icons::{IconCache, ICON_DISPLAY_PX};
use crate::theme::{
    badge, card_frame, classify_admin_error, confirm_dialog, detect_daemon_exe_path,
    middle_truncate, text_link, AppNotice, ConfirmAction, BAD_BG, BAD_FG, BG, BORDER, NEUTRAL_BG,
    NEUTRAL_FG, OK_BG, OK_FG, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY, WARN_BG, WARN_FG,
};

#[derive(Debug, Clone, Default)]
pub struct SettingsActions {
    pub save_config: bool,
    pub refresh_decoys: bool,
    pub start_daemon: bool,
    pub notice: Option<AppNotice>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TestFireStep {
    passed: bool,
    text: String,
}

pub struct SettingsTab {
    install_state: InstallState,
    daemon_exe_path: String,
    cached_install_path_check: (String, Result<(), String>),
    test_fire_rx: Option<Receiver<String>>,
    test_fire_raw: Option<String>,
    test_fire_steps: Vec<TestFireStep>,
    confirm_uninstall_all: bool,
    confirm_remove_allowed: Option<String>,
    expanded_allowed_details: HashSet<String>,
    copied_feedback: Option<(String, Instant)>,
    #[cfg(debug_assertions)]
    advanced_default_open: bool,
}

impl SettingsTab {
    pub fn new() -> Self {
        let daemon_exe_path = detect_daemon_exe_path()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        let cached_check = fypos_core::validate_elevated_install_path(Path::new(&daemon_exe_path))
            .map_err(|e| format!("{e:#}"));
        Self {
            install_state: detect_install_state(),
            cached_install_path_check: (daemon_exe_path.clone(), cached_check),
            daemon_exe_path,
            test_fire_rx: None,
            test_fire_raw: None,
            test_fire_steps: Vec::new(),
            confirm_uninstall_all: false,
            confirm_remove_allowed: None,
            expanded_allowed_details: HashSet::new(),
            copied_feedback: None,
            #[cfg(debug_assertions)]
            advanced_default_open: false,
        }
    }

    pub fn refresh_install_state(&mut self) {
        self.install_state = detect_install_state();
        let check = fypos_core::validate_elevated_install_path(Path::new(&self.daemon_exe_path))
            .map_err(|e| format!("{e:#}"));
        self.cached_install_path_check = (self.daemon_exe_path.clone(), check);
    }

    fn install_path_error(&mut self) -> Option<String> {
        if self.cached_install_path_check.0 != self.daemon_exe_path {
            let check =
                fypos_core::validate_elevated_install_path(Path::new(&self.daemon_exe_path))
                    .map_err(|e| format!("{e:#}"));
            self.cached_install_path_check = (self.daemon_exe_path.clone(), check);
        }
        self.cached_install_path_check.1.as_ref().err().cloned()
    }

    #[cfg(debug_assertions)]
    pub fn expand_allowed_detail_for_preview(&mut self, path: &str) {
        self.expanded_allowed_details
            .insert(normalize_exe_path(path));
    }

    #[cfg(debug_assertions)]
    pub fn set_confirm_remove_for_preview(&mut self, path: &str) {
        self.confirm_remove_allowed = Some(normalize_exe_path(path));
    }

    #[cfg(debug_assertions)]
    pub fn expand_advanced_for_preview(&mut self, state: InstallState) {
        self.advanced_default_open = true;
        self.install_state = state;
    }

    pub fn ui(
        &mut self,
        ui: &mut egui::Ui,
        config: &mut Config,
        protection_state: &ProtectionState,
        armed_decoys_count: usize,
        allowed_program_statuses: &BTreeMap<String, AllowedProgramFileStatus>,
        icons: &mut IconCache,
    ) -> SettingsActions {
        let mut actions = SettingsActions::default();
        let save_config = &mut actions.save_config;
        let refresh_decoys = &mut actions.refresh_decoys;
        let start_daemon = &mut actions.start_daemon;
        let notice = &mut actions.notice;
        if let Some(rx) = &self.test_fire_rx {
            if let Ok(output) = rx.try_recv() {
                self.test_fire_steps = parse_test_fire_steps(&output);
                self.test_fire_raw = Some(output);
                self.test_fire_rx = None;
            }
        }

        ui.heading("Settings");
        ui.add_space(6.0_f32);

        ScrollArea::vertical()
            .id_salt("settings_scroll")
            .show(ui, |ui| {
                // Consistent full width for every Settings card (accounting for card_frame padding + scrollbar).
                let card_inner_w = (ui.available_width() - 38.0_f32 - 8.0_f32).max(220.0_f32);

                // One unified protection status card.
                card_frame().show(ui, |ui| {
                    ui.set_width(card_inner_w);
                    ui.set_max_width(card_inner_w);
                    crate::theme::row_centered_wrapped(ui, |ui| {
                        ui.label(RichText::new("Protection Status").strong());
                        match protection_state {
                            ProtectionState::Protected => badge(ui, "Protected", OK_FG, OK_BG),
                            ProtectionState::NotRunning => badge(ui, "Not running", BAD_FG, BAD_BG),
                            ProtectionState::Off => badge(ui, "Off", NEUTRAL_FG, NEUTRAL_BG),
                            ProtectionState::NoDecoysArmed => {
                                badge(ui, "No decoys armed", WARN_FG, WARN_BG)
                            }
                            ProtectionState::Error(_) => badge(ui, "Error", BAD_FG, BAD_BG),
                        }
                    });
                    ui.add_space(6.0_f32);

                    match protection_state {
                        ProtectionState::Protected => {
                            ui.label(
                                RichText::new(
                                    "FYPOS is running and actively watching your armed decoys.",
                                )
                                .color(OK_FG),
                            );
                        }
                        ProtectionState::NoDecoysArmed => {
                            ui.label(
                                RichText::new(
                                    "The daemon is running, but no decoys are armed yet. Open the Decoys tab and click 'Arm recommended'.",
                                )
                                .color(WARN_FG),
                            );
                        }
                        ProtectionState::Error(err) => {
                            ui.label(RichText::new(err).color(BAD_FG));
                        }
                        ProtectionState::Off | ProtectionState::NotRunning => {
                            ui.label(
                                RichText::new(
                                    "Turn on protection to enable monitoring and start the background daemon.",
                                )
                                .color(TEXT_MUTED),
                            );
                        }
                    }

                    ui.add_space(8.0_f32);
                    ui.horizontal_wrapped(|ui| {
                        if !matches!(protection_state, ProtectionState::Protected) {
                            if ui
                                .button(RichText::new("Turn on protection").color(OK_FG).strong())
                                .clicked()
                            {
                                config.monitoring_enabled = true;
                                *save_config = true;
                                *start_daemon = true;
                            }
                        } else if ui.button("Pause protection").clicked() {
                            config.monitoring_enabled = false;
                            *save_config = true;
                        }
                    });
                });

                ui.add_space(8.0_f32);

                // Test Fire card with explicit ETW bypass disclosure and pass/fail steps.
                card_frame().show(ui, |ui| {
                    ui.set_width(card_inner_w);
                    ui.set_max_width(card_inner_w);
                    crate::theme::row_centered_wrapped(ui, |ui| {
                        ui.label(RichText::new("Test Fire (Self-Check)").strong());
                        if self.test_fire_rx.is_some() {
                            badge(ui, "running...", NEUTRAL_FG, NEUTRAL_BG);
                        } else if !self.test_fire_steps.is_empty() {
                            let all_ok = self.test_fire_steps.iter().all(|s| s.passed);
                            if all_ok {
                                badge(ui, "all passed", OK_FG, OK_BG);
                            } else {
                                badge(ui, "check failed steps", BAD_FG, BAD_BG);
                            }
                        }
                    });
                    ui.add_space(4.0_f32);
                    ui.label(
                        RichText::new(
                            "Note: Test Fire exercises the whitelist gate, suspension, logging, and resume pipeline directly - it bypasses live ETW file monitoring.",
                        )
                        .color(WARN_FG),
                    );
                    ui.add_space(6.0_f32);
                    let running = self.test_fire_rx.is_some();
                    if ui
                        .add_enabled(!running, egui::Button::new("Test Fire"))
                        .clicked()
                    {
                        self.start_test_fire();
                    }

                    if !self.test_fire_steps.is_empty() {
                        ui.add_space(8.0_f32);
                        for step in &self.test_fire_steps {
                            crate::theme::row_centered_wrapped(ui, |ui| {
                                if step.passed {
                                    badge(ui, "PASS", OK_FG, OK_BG);
                                } else {
                                    badge(ui, "FAIL", BAD_FG, BAD_BG);
                                }
                                ui.label(&step.text);
                            });
                        }
                    }

                    if let Some(raw) = &self.test_fire_raw {
                        ui.add_space(4.0_f32);
                        egui::CollapsingHeader::new(
                            RichText::new("Raw output").color(TEXT_MUTED),
                        )
                        .default_open(false)
                        .show(ui, |ui| {
                            ui.label(RichText::new(raw).monospace().color(TEXT_MUTED));
                        });
                    }
                });

                ui.add_space(8.0_f32);

                // Allowed programs card ("Always allow" list keyed by path + SHA-256).
                card_frame().show(ui, |ui| {
                    ui.set_width(card_inner_w);
                    ui.set_max_width(card_inner_w);
                    let count = config.allowed_programs.len();
                    crate::theme::row_centered_wrapped(ui, |ui| {
                        ui.label(RichText::new("Allowed programs").strong());
                        if count > 0 {
                            badge(ui, &count.to_string(), NEUTRAL_FG, NEUTRAL_BG);
                        }
                    });
                    ui.add_space(4.0_f32);
                    ui.label(
                        RichText::new(
                            "Matched by exact path and SHA-256. If a program updates or its file changes, you will need to allow it again.",
                        )
                        .color(TEXT_MUTED),
                    );
                    ui.add_space(10.0_f32);

                    if count == 0 {
                        egui::Frame::none()
                            .fill(BG)
                            .stroke(Stroke::new(1.0_f32, BORDER))
                            .rounding(egui::Rounding::same(6.0_f32))
                            .inner_margin(egui::Margin::symmetric(14.0_f32, 14.0_f32))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                let (icon_rect, _) = ui.allocate_exact_size(
                                    egui::vec2(ui.available_width(), 28.0_f32),
                                    egui::Sense::hover(),
                                );
                                let ic = egui::pos2(
                                    icon_rect.left() + ICON_DISPLAY_PX * 0.5_f32,
                                    icon_rect.center().y,
                                );
                                icons.paint_icon_name(ui, ic, "file", TEXT_MUTED);
                                ui.painter().text(
                                    egui::pos2(
                                        icon_rect.left() + ICON_DISPLAY_PX + 10.0_f32,
                                        icon_rect.center().y,
                                    ),
                                    egui::Align2::LEFT_CENTER,
                                    "No allowed programs yet.",
                                    egui::FontId::new(14.0_f32, crate::theme::inter_semi_family()),
                                    TEXT_PRIMARY,
                                );
                                ui.add_space(4.0_f32);
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(
                                            "When you choose \"Always allow\" on a held program in Activity, that exact file will appear here so FYPOS won't freeze it again.",
                                        )
                                        .color(TEXT_MUTED),
                                    )
                                    .wrap(),
                                );
                            });
                    } else {
                        // Clear expired copy confirmation toast.
                        if let Some((_, at)) = &self.copied_feedback {
                            if at.elapsed() > Duration::from_millis(1600) {
                                self.copied_feedback = None;
                            }
                        }

                        let programs = config.allowed_programs.clone();
                        for (idx, prog) in programs.iter().enumerate() {
                            let key = normalize_exe_path(&prog.path);
                            let (file_name, folder) = split_file_and_folder(&prog.path);
                            let warning = allowed_program_warning(
                                allowed_program_statuses.get(&key).copied(),
                            );
                            let is_expanded = self.expanded_allowed_details.contains(&key);

                            let row_w = ui.available_width();
                            let row_h = 48.0_f32;
                            let (row_rect, _) = ui.allocate_exact_size(
                                egui::vec2(row_w, row_h),
                                egui::Sense::hover(),
                            );
                            let cy = row_rect.center().y;

                            // Left icon centered vertically across the two-line name/folder block.
                            let icon_center = egui::pos2(
                                row_rect.left() + ICON_DISPLAY_PX * 0.5_f32,
                                cy,
                            );
                            icons.paint_icon_name(ui, icon_center, "file", TEXT_SECONDARY);

                            // Right side: "Details" toggle link + "Remove" button, vertically centered.
                            let btn_pad_x = ui.spacing().button_padding.x * 2.0_f32;
                            let remove_text_w = ui
                                .painter()
                                .layout_no_wrap(
                                    "Remove".to_string(),
                                    egui::FontId::new(14.0_f32, crate::theme::inter_semi_family()),
                                    TEXT_PRIMARY,
                                )
                                .size()
                                .x;
                            let remove_btn_size =
                                egui::vec2((remove_text_w + btn_pad_x + 4.0_f32).max(86.0_f32), 32.0_f32);
                            let remove_rect = egui::Rect::from_min_size(
                                egui::pos2(
                                    row_rect.right() - remove_btn_size.x,
                                    cy - remove_btn_size.y * 0.5_f32,
                                ),
                                remove_btn_size,
                            );
                            let details_label = if is_expanded { "Hide details" } else { "Details" };
                            let details_w = ui
                                .painter()
                                .layout_no_wrap(
                                    details_label.to_string(),
                                    egui::FontId::new(14.0_f32, crate::theme::inter_medium_family()),
                                    TEXT_PRIMARY,
                                )
                                .size()
                                .x
                                + 8.0_f32;
                            let details_h = 24.0_f32;
                            let details_rect = egui::Rect::from_min_size(
                                egui::pos2(
                                    remove_rect.left() - 14.0_f32 - details_w,
                                    cy - details_h * 0.5_f32,
                                ),
                                egui::vec2(details_w, details_h),
                            );

                            let text_left = row_rect.left() + ICON_DISPLAY_PX + 12.0_f32;
                            let text_right = (details_rect.left() - 12.0_f32).max(text_left + 40.0_f32);
                            let text_w = (text_right - text_left).max(40.0_f32);

                            // Top line: bold file name + optional warning badge (Missing / Changed).
                            let name_font =
                                egui::FontId::new(14.5_f32, crate::theme::inter_semi_family());
                            let top_cy = cy - 9.0_f32;
                            let name_galley =
                                ui.painter().layout_no_wrap(file_name.to_string(), name_font, TEXT_PRIMARY);
                            let name_w = name_galley.size().x;
                            ui.painter().galley(
                                egui::pos2(text_left, top_cy - name_galley.size().y * 0.5_f32),
                                name_galley,
                                TEXT_PRIMARY,
                            );

                            if let Some((badge_text, tooltip)) = warning {
                                let b_font =
                                    egui::FontId::new(12.0_f32, crate::theme::inter_semi_family());
                                let b_galley = ui.painter().layout_no_wrap(
                                    badge_text.to_string(),
                                    b_font,
                                    WARN_FG,
                                );
                                let b_size = egui::vec2(
                                    b_galley.size().x + 14.0_f32,
                                    (b_galley.size().y + 4.0_f32).max(20.0_f32),
                                );
                                let bx = text_left + name_w + 8.0_f32;
                                if bx + b_size.x <= text_right {
                                    let b_rect = egui::Rect::from_min_size(
                                        egui::pos2(bx, top_cy - b_size.y * 0.5_f32),
                                        b_size,
                                    );
                                    ui.painter().rect(
                                        b_rect,
                                        egui::Rounding::same(4.0_f32),
                                        WARN_BG,
                                        Stroke::new(1.0_f32, WARN_FG),
                                    );
                                    ui.painter().galley(
                                        egui::pos2(
                                            b_rect.center().x - b_galley.size().x * 0.5_f32,
                                            b_rect.center().y - b_galley.size().y * 0.5_f32,
                                        ),
                                        b_galley,
                                        WARN_FG,
                                    );
                                    ui.interact(
                                        b_rect,
                                        ui.make_persistent_id(("allowed_warn", &key)),
                                        egui::Sense::hover(),
                                    )
                                    .on_hover_text(tooltip);
                                }
                            }

                            // Bottom line: muted folder path, shortened in the middle to fit width.
                            let bot_cy = cy + 10.0_f32;
                            let approx_chars = ((text_w / 6.9_f32).floor() as usize).max(18);
                            let short_folder = middle_truncate(&folder, approx_chars);
                            let folder_font =
                                egui::FontId::new(12.5_f32, egui::FontFamily::Proportional);
                            let folder_galley = ui.painter().layout_no_wrap(
                                short_folder,
                                folder_font,
                                TEXT_MUTED,
                            );
                            ui.painter().galley(
                                egui::pos2(text_left, bot_cy - folder_galley.size().y * 0.5_f32),
                                folder_galley,
                                TEXT_MUTED,
                            );

                            // Interactive Details link.
                            let details_resp = ui.allocate_new_ui(
                                egui::UiBuilder::new().max_rect(details_rect),
                                |ui| text_link(ui, details_label),
                            );
                            if details_resp.inner.clicked() {
                                if is_expanded {
                                    self.expanded_allowed_details.remove(&key);
                                } else {
                                    self.expanded_allowed_details.insert(key.clone());
                                }
                            }

                            // Interactive right-aligned, vertically centered Remove button.
                            let remove_resp = ui.allocate_new_ui(
                                egui::UiBuilder::new().max_rect(remove_rect),
                                |ui| {
                                    ui.add_sized(
                                        remove_btn_size,
                                        egui::Button::new("Remove").wrap_mode(egui::TextWrapMode::Extend),
                                    )
                                },
                            );
                            if remove_resp.inner.clicked() {
                                self.confirm_remove_allowed = Some(key.clone());
                            }

                            // Expandable Details inset: full path + Copy, SHA-256 + Copy, date added if recorded.
                            if is_expanded {
                                ui.add_space(6.0_f32);
                                egui::Frame::none()
                                    .fill(BG)
                                    .stroke(Stroke::new(1.0_f32, BORDER))
                                    .rounding(egui::Rounding::same(6.0_f32))
                                    .inner_margin(egui::Margin::symmetric(12.0_f32, 10.0_f32))
                                    .show(ui, |ui| {
                                        let inset_w = ui.available_width();
                                        ui.set_width(inset_w);
                                        let label_w = 76.0_f32;
                                        let copy_w = 74.0_f32;
                                        let gap = 12.0_f32;
                                        let val_w = (inset_w - label_w - copy_w - gap * 2.0_f32)
                                            .max(80.0_f32);

                                        let mut draw_detail_row =
                                            |ui: &mut egui::Ui,
                                             label: &str,
                                             value: &str,
                                             copy_id: Option<String>| {
                                                ui.horizontal(|ui| {
                                                    ui.allocate_ui_with_layout(
                                                        egui::vec2(label_w, 24.0_f32),
                                                        egui::Layout::left_to_right(
                                                            egui::Align::Center,
                                                        ),
                                                        |ui| {
                                                            ui.label(
                                                                RichText::new(label)
                                                                    .color(TEXT_MUTED),
                                                            );
                                                        },
                                                    );
                                                    ui.add_space(gap * 0.5_f32);
                                                    ui.allocate_ui_with_layout(
                                                        egui::vec2(val_w, 24.0_f32),
                                                        egui::Layout::left_to_right(
                                                            egui::Align::Center,
                                                        ),
                                                        |ui| {
                                                            ui.set_width(val_w);
                                                            ui.add(
                                                                egui::Label::new(
                                                                    RichText::new(value)
                                                                        .monospace()
                                                                        .color(TEXT_SECONDARY),
                                                                )
                                                                .wrap(),
                                                            );
                                                        },
                                                    );
                                                    ui.add_space(gap * 0.5_f32);
                                                    if let Some(cid) = copy_id {
                                                        ui.with_layout(
                                                            egui::Layout::right_to_left(
                                                                egui::Align::Center,
                                                            ),
                                                            |ui| {
                                                                let copied = self
                                                                    .copied_feedback
                                                                    .as_ref()
                                                                    .is_some_and(|(id, _)| {
                                                                        id == &cid
                                                                    });
                                                                let btn = ui.add_sized(
                                                                    egui::vec2(copy_w, 28.0_f32),
                                                                    egui::Button::new(if copied {
                                                                        "Copied"
                                                                    } else {
                                                                        "Copy"
                                                                    })
                                                                    .wrap_mode(
                                                                        egui::TextWrapMode::Extend,
                                                                    ),
                                                                );
                                                                if btn.clicked() {
                                                                    ui.ctx().copy_text(
                                                                        value.to_string(),
                                                                    );
                                                                    self.copied_feedback = Some((
                                                                        cid,
                                                                        Instant::now(),
                                                                    ));
                                                                }
                                                            },
                                                        );
                                                    }
                                                });
                                            };

                                        draw_detail_row(
                                            ui,
                                            "Full path",
                                            &prog.path,
                                            Some(format!("path:{key}")),
                                        );
                                        ui.add_space(6.0_f32);
                                        draw_detail_row(
                                            ui,
                                            "SHA-256",
                                            &prog.sha256,
                                            Some(format!("sha:{key}")),
                                        );
                                        if let Some(added_at) = prog
                                            .added_at
                                            .as_deref()
                                            .filter(|s| !s.trim().is_empty())
                                        {
                                            ui.add_space(6.0_f32);
                                            draw_detail_row(
                                                ui,
                                                "Added",
                                                &format_utc_iso_as_local(added_at),
                                                None,
                                            );
                                        }
                                    });
                            }

                            // Divider ONLY between rows (never above first or below last).
                            if idx + 1 < programs.len() {
                                ui.add_space(8.0_f32);
                                let div_w = ui.available_width();
                                let (div_rect, _) = ui.allocate_exact_size(
                                    egui::vec2(div_w, 1.0_f32),
                                    egui::Sense::hover(),
                                );
                                ui.painter().line_segment(
                                    [
                                        egui::pos2(div_rect.left(), div_rect.center().y),
                                        egui::pos2(div_rect.right(), div_rect.center().y),
                                    ],
                                    Stroke::new(1.0_f32, BORDER),
                                );
                                ui.add_space(8.0_f32);
                            }
                        }
                    }
                });

                ui.add_space(8.0_f32);

                // Manual options collapsed under Advanced.
                card_frame().show(ui, |ui| {
                    ui.set_width(card_inner_w);
                    ui.set_max_width(card_inner_w);
                    #[cfg(debug_assertions)]
                    let open_adv = self.advanced_default_open;
                    #[cfg(not(debug_assertions))]
                    let open_adv = false;
                    egui::CollapsingHeader::new(RichText::new("Advanced").strong())
                        .default_open(open_adv)
                        .show(ui, |ui| {
                            ui.add_space(4.0_f32);
                            ui.label(
                                RichText::new(
                                    "Administrator permission (UAC) is requested for installing or removing the startup task, uninstalling decoys, live ETW monitoring, firewall rules, and disabling system startup entries.",
                                )
                                .color(TEXT_MUTED),
                            );
                            ui.add_space(8.0_f32);
                            ui.separator();
                            ui.add_space(8.0_f32);

                            if ui
                                .checkbox(
                                    &mut config.freeze_on_hit,
                                    "Freeze non-whitelisted processes on decoy hit (never whitelisted)",
                                )
                                .changed()
                            {
                                *save_config = true;
                            }
                            if ui
                                .checkbox(
                                    &mut config.notifications_enabled,
                                    "Show Windows Toast notifications",
                                )
                                .changed()
                            {
                                *save_config = true;
                            }
                            if ui
                                .checkbox(
                                    &mut config.auto_update_enabled,
                                    "Check for updates via GitHub Releases API",
                                )
                                .changed()
                            {
                                *save_config = true;
                            }

                            ui.add_space(8.0_f32);
                            ui.separator();
                            ui.add_space(8.0_f32);

                            ui.horizontal(|ui| {
                                let label_resp =
                                    ui.label(RichText::new("fypos-daemon.exe:").color(TEXT_MUTED));
                                let browse_w = 88.0_f32;
                                let edit_w = (ui.available_width() - browse_w - 10.0_f32)
                                    .max(120.0_f32);
                                let _ = label_resp;
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.daemon_exe_path)
                                        .desired_width(edit_w),
                                );
                                if ui
                                    .add_sized(
                                        egui::vec2(browse_w, 30.0_f32),
                                        egui::Button::new("Browse..."),
                                    )
                                    .clicked()
                                {
                                    if let Some(p) = rfd::FileDialog::new()
                                        .add_filter("Executable", &["exe"])
                                        .pick_file()
                                    {
                                        self.daemon_exe_path = p.to_string_lossy().to_string();
                                    }
                                }
                            });
                            let install_path_err = self.install_path_error();
                            if let Some(ref reason) = install_path_err {
                                ui.add_space(4.0_f32);
                                ui.label(
                                    RichText::new(format!("Can't install startup task: {reason}"))
                                        .color(WARN_FG),
                                );
                            }
                            ui.add_space(8.0_f32);
                            crate::theme::row_centered_wrapped(ui, |ui| {
                                ui.label(RichText::new("Startup task:").color(TEXT_MUTED));
                                let (fg, bg) = if self.install_state.task_installed {
                                    (OK_FG, OK_BG)
                                } else if self.install_state.service_installed {
                                    (WARN_FG, WARN_BG)
                                } else {
                                    (NEUTRAL_FG, NEUTRAL_BG)
                                };
                                badge(ui, self.install_state.summary(), fg, bg);
                                if ui.small_button("Refresh").clicked() {
                                    self.refresh_install_state();
                                }
                            });
                            ui.add_space(6.0_f32);
                            ui.horizontal_wrapped(|ui| {
                                let can_install = !self.install_state.task_installed
                                    && install_path_err.is_none();
                                let install_resp = ui.add_enabled(
                                    can_install,
                                    egui::Button::new("Install startup task (at logon)"),
                                );
                                if !can_install {
                                    let tip = if self.install_state.task_installed {
                                        "The startup task is already installed."
                                    } else {
                                        install_path_err.as_deref().unwrap_or(
                                            "fypos-daemon.exe is not in an admin-only folder.",
                                        )
                                    };
                                    install_resp.on_disabled_hover_text(tip);
                                } else if install_resp.clicked() {
                                    match install_task_elevated(&self.daemon_exe_path) {
                                        Ok(()) => {
                                            *notice = Some(AppNotice::success(
                                                "Installed the elevated startup task.",
                                            ));
                                        }
                                        Err(err) => {
                                            *notice = Some(classify_admin_error(
                                                "install",
                                                &format!("{err:#}"),
                                            ));
                                        }
                                    }
                                    self.refresh_install_state();
                                }

                                let can_uninstall_task = self.install_state.any_installed();
                                let uninstall_label = if self.install_state.service_installed
                                    && !self.install_state.task_installed
                                {
                                    "Remove legacy service"
                                } else if self.install_state.service_installed {
                                    "Uninstall task & legacy service"
                                } else {
                                    "Uninstall startup task"
                                };
                                let uninstall_resp = ui.add_enabled(
                                    can_uninstall_task,
                                    egui::Button::new(uninstall_label),
                                );
                                if !can_uninstall_task {
                                    uninstall_resp.on_disabled_hover_text(
                                        "No FYPOS startup task or legacy service is installed.",
                                    );
                                } else if uninstall_resp.clicked() {
                                    match uninstall_autostart_elevated() {
                                        Ok(()) => {
                                            *notice = Some(AppNotice::success(
                                                "Removed the FYPOS startup task.",
                                            ));
                                        }
                                        Err(err) => {
                                            *notice = Some(classify_admin_error(
                                                "uninstall",
                                                &format!("{err:#}"),
                                            ));
                                        }
                                    }
                                    self.refresh_install_state();
                                }
                            });

                            ui.add_space(8.0_f32);
                            ui.label(
                                RichText::new(format!(
                                    "Data dir: {DATA_DIR}   |   Config: {CONFIG_PATH}"
                                ))
                                .color(TEXT_MUTED)
                                .monospace(),
                            );

                            ui.add_space(10.0_f32);
                            ui.separator();
                            ui.add_space(8.0_f32);

                            let can_uninstall_all =
                                self.install_state.any_installed() || armed_decoys_count > 0;
                            if self.confirm_uninstall_all {
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(
                                        RichText::new(
                                            "Remove the startup task, any legacy FYPOS service, and all unmodified tracked decoys?",
                                        )
                                        .color(BAD_FG),
                                    );
                                    if ui
                                        .button(RichText::new("Confirm Uninstall").color(BAD_FG))
                                        .clicked()
                                    {
                                        match uninstall_all_elevated() {
                                            Ok(()) => {
                                                *refresh_decoys = true;
                                                *notice = Some(AppNotice::success(
                                                    "Uninstalled startup entries and removed tracked decoys.",
                                                ));
                                            }
                                            Err(err) => {
                                                *notice = Some(classify_admin_error(
                                                    "uninstall",
                                                    &format!("{err:#}"),
                                                ));
                                            }
                                        }
                                        self.refresh_install_state();
                                        self.confirm_uninstall_all = false;
                                    }
                                    if ui.button("Cancel").clicked() {
                                        self.confirm_uninstall_all = false;
                                    }
                                });
                            } else {
                                let btn = ui.add_enabled(
                                    can_uninstall_all,
                                    egui::Button::new(
                                        RichText::new("Uninstall daemon & remove all decoys")
                                            .color(if can_uninstall_all {
                                                BAD_FG
                                            } else {
                                                TEXT_MUTED
                                            }),
                                    ),
                                );
                                if !can_uninstall_all {
                                    btn.on_disabled_hover_text(
                                        "Nothing is installed and no decoys are armed.",
                                    );
                                } else if btn.clicked() {
                                    self.confirm_uninstall_all = true;
                                }
                            }
                        });
                });
            });

        // Centered confirmation dialog for removing an allowed program.
        if let Some(confirm_key) = self.confirm_remove_allowed.clone() {
            let target_prog = config
                .allowed_programs
                .iter()
                .find(|p| normalize_exe_path(&p.path) == confirm_key)
                .cloned();
            let Some(prog) = target_prog else {
                self.confirm_remove_allowed = None;
                return actions;
            };
            let (title, body) = remove_allowed_dialog_copy(&prog.path);
            match confirm_dialog(ui.ctx(), "confirm_remove_allowed", &title, &body, "Remove") {
                ConfirmAction::Confirm => {
                    let (file_name, _) = split_file_and_folder(&prog.path);
                    config.remove_allowed_program(&prog.path);
                    self.expanded_allowed_details.remove(&confirm_key);
                    self.confirm_remove_allowed = None;
                    *save_config = true;
                    *notice = Some(AppNotice::success(format!(
                        "Removed {file_name} from Allowed programs."
                    )));
                }
                ConfirmAction::Cancel => {
                    self.confirm_remove_allowed = None;
                }
                ConfirmAction::None => {}
            }
        }

        actions
    }

    fn start_test_fire(&mut self) {
        let exe = self.daemon_exe_path.trim().to_string();
        if exe.is_empty() || !Path::new(&exe).exists() {
            self.test_fire_steps = vec![TestFireStep {
                passed: false,
                text: "fypos-daemon.exe not found. Set its path under Advanced.".to_string(),
            }];
            self.test_fire_raw = None;
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.test_fire_rx = Some(rx);
        self.test_fire_raw = None;
        self.test_fire_steps.clear();

        thread::spawn(move || {
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let report_path = std::env::temp_dir().join(format!("fypos-test-fire-{nonce}.txt"));
            let report_str = report_path.to_string_lossy().to_string();
            let res = fypos_core::run_elevated(
                Path::new(&exe),
                &["--test-fire-to-file", &report_str],
                true,
            );
            let text = match res {
                Ok(()) => std::fs::read_to_string(&report_path).unwrap_or_else(|e| {
                    format!("[FAIL] Test Fire finished, but report could not be read: {e}")
                }),
                Err(err) => format!("[FAIL] Failed to run Test Fire: {err:#}"),
            };
            let _ = std::fs::remove_file(&report_path);
            let _ = tx.send(text);
        });
    }
}

fn parse_test_fire_steps(output: &str) -> Vec<TestFireStep> {
    output
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("[PASS]") {
                Some(TestFireStep {
                    passed: true,
                    text: rest.trim().to_string(),
                })
            } else {
                trimmed.strip_prefix("[FAIL]").map(|rest| TestFireStep {
                    passed: false,
                    text: rest.trim().to_string(),
                })
            }
        })
        .collect()
}

/// Copy for the centered remove-allowed-program confirmation dialog.
fn remove_allowed_dialog_copy(exe_path: &str) -> (String, String) {
    let (file_name, _) = split_file_and_folder(exe_path);
    (
        format!("Remove {file_name}?"),
        "FYPOS will freeze it again if it opens a decoy.".to_string(),
    )
}

/// Split a Windows executable path into `(file_name, folder)`.
fn split_file_and_folder(path: &str) -> (&str, String) {
    let trimmed = path.trim();
    if let Some(idx) = trimmed.rfind(['\\', '/']) {
        let name = &trimmed[idx + 1..];
        let dir = if idx == 0 {
            &trimmed[..1]
        } else if idx == 2 && trimmed.as_bytes().get(1) == Some(&b':') {
            &trimmed[..3]
        } else {
            &trimmed[..idx]
        };
        if !name.is_empty() {
            return (name, dir.to_string());
        }
    }
    (trimmed, String::new())
}

/// Map daemon-reported allowed-program file status to an optional `(badge_label, tooltip)`.
fn allowed_program_warning(
    status: Option<AllowedProgramFileStatus>,
) -> Option<(&'static str, &'static str)> {
    match status {
        Some(AllowedProgramFileStatus::Missing) => Some((
            "Missing",
            "This file was not found on disk when last checked by fypos-daemon.",
        )),
        Some(AllowedProgramFileStatus::Changed) => Some((
            "Changed",
            "This file's SHA-256 no longer matches the allowed hash. FYPOS will freeze it if it touches a decoy.",
        )),
        Some(AllowedProgramFileStatus::Ok | AllowedProgramFileStatus::Unknown) | None => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_file_and_folder_handles_windows_paths_and_roots() {
        assert_eq!(
            split_file_and_folder(r"C:\Users\alice\Downloads\tools\reader.exe"),
            ("reader.exe", r"C:\Users\alice\Downloads\tools".to_string())
        );
        assert_eq!(
            split_file_and_folder(r"C:\tool.exe"),
            ("tool.exe", r"C:\".to_string())
        );
        assert_eq!(
            split_file_and_folder("plain.exe"),
            ("plain.exe", String::new())
        );
    }

    #[test]
    fn middle_truncate_preserves_head_and_tail_on_unicode_boundaries() {
        let short = r"C:\Tools";
        assert_eq!(middle_truncate(short, 20), short);

        let long = r"C:\Users\alice\Very\Long\Nested\Folder\Structure\For\Testing\bin";
        let truncated = middle_truncate(long, 32);
        assert_eq!(truncated.chars().count(), 32);
        assert!(truncated.starts_with(r"C:\Users\alice"));
        assert!(truncated.contains('…'));
        assert!(truncated.ends_with(r"Testing\bin"));

        let unicode = "C:\\Üser\\αβγδεζηθ\\folder\\sub\\end";
        let u_trunc = middle_truncate(unicode, 16);
        assert_eq!(u_trunc.chars().count(), 16);
        assert!(u_trunc.contains('…'));
    }

    #[test]
    fn remove_allowed_dialog_copy_uses_actual_filename() {
        let (title, body) = remove_allowed_dialog_copy(r"C:\Users\alice\Downloads\looper.exe");
        assert_eq!(title, "Remove looper.exe?");
        assert_eq!(body, "FYPOS will freeze it again if it opens a decoy.");
    }

    #[test]
    fn allowed_program_warning_mapping_never_shows_ok_or_unknown() {
        assert_eq!(allowed_program_warning(None), None);
        assert_eq!(
            allowed_program_warning(Some(AllowedProgramFileStatus::Ok)),
            None
        );
        assert_eq!(
            allowed_program_warning(Some(AllowedProgramFileStatus::Unknown)),
            None
        );
        assert_eq!(
            allowed_program_warning(Some(AllowedProgramFileStatus::Missing)).map(|(l, _)| l),
            Some("Missing")
        );
        assert_eq!(
            allowed_program_warning(Some(AllowedProgramFileStatus::Changed)).map(|(l, _)| l),
            Some("Changed")
        );
    }

    #[test]
    fn classify_admin_error_handles_uac_cancel_and_exit_code() {
        let cancel = classify_admin_error(
            "install",
            "UAC prompt was cancelled. Administrator permission is required.",
        );
        assert_eq!(cancel.kind, crate::theme::NoticeKind::Error);
        assert_eq!(
            cancel.message,
            "Couldn't install: administrator permission was not given."
        );
        assert!(cancel.details.unwrap().contains("UAC prompt was cancelled"));

        let exit = classify_admin_error("uninstall", "elevated helper exited with code 5");
        assert_eq!(exit.kind, crate::theme::NoticeKind::Error);
        assert_eq!(exit.message, "Couldn't uninstall.");
        assert!(exit.details.unwrap().contains("code 5"));
    }

    #[test]
    fn parses_test_fire_pass_fail_lines() {
        let raw = "[INFO] bypasses ETW\n[PASS] Loaded whitelist\n[FAIL] Suspend failed\n";
        let steps = parse_test_fire_steps(raw);
        assert_eq!(steps.len(), 2);
        assert!(steps[0].passed);
        assert_eq!(steps[0].text, "Loaded whitelist");
        assert!(!steps[1].passed);
        assert_eq!(steps[1].text, "Suspend failed");
    }
}
