//! Tab 3: Startup — unified searchable persistence list, suspicious-first ordering,
//! friendly names, local timestamps, Details toggle with Copy, and UAC-backed Disable/Remove.

use eframe::egui::{self, RichText, ScrollArea, Stroke};
use fypos_core::{
    compute_background_startup_scan, format_utc_iso_as_local, is_missing_admin_only_leftover,
    is_trusted_fypos_task, list_startup_backups, remove_entry_from_snapshots,
    scan_current_user_startup, scan_system_startup_with_stats, PathContext, StartupBackup,
    StartupBaseline, StartupDiff, StartupEntry, StartupScanRequest, StartupSource,
    STARTUP_BACKUP_DIR, STARTUP_BASELINE_PATH, STARTUP_DIFF_PATH,
};
use std::collections::HashSet;
use std::path::Path;
use std::time::{Duration, Instant};

use crate::theme::{
    badge, card_frame, classify_admin_error, confirm_dialog_with_detail, middle_truncate_path,
    text_link, AppNotice, ConfirmAction, NoticeAction, BAD_BG, BAD_FG, BG, BORDER, NEUTRAL_BG,
    NEUTRAL_FG, OK_BG, OK_FG, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY, WARN_BG, WARN_FG,
};

const TRUST_WARNING_COPY: &str =
    "Only trust programs you installed and recognise. FYPOS stops flagging it unless it changes.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum RowBucket {
    Suspicious = 0,
    NewOrModified = 1,
    Baseline = 2,
}

#[derive(Debug, Clone)]
struct DisplayStartupRow {
    bucket: RowBucket,
    key_id: String,
    friendly_name: String,
    entry: StartupEntry,
    reasons: Vec<String>,
}

pub struct StartupTab {
    baseline: Option<StartupBaseline>,
    diff: Option<StartupDiff>,
    backups: Vec<StartupBackup>,
    search: String,
    expanded_details: HashSet<String>,
    copied_feedback: Option<(String, Instant)>,
    confirm_trust: Option<StartupEntry>,
    confirm_disable: Option<StartupEntry>,
    confirm_restore_backup: Option<String>,
    partial_scan_note: Option<String>,
    leftover_keys: HashSet<String>,
    path_ctx: PathContext,
}

impl StartupTab {
    pub fn new() -> Self {
        let mut this = Self {
            baseline: None,
            diff: None,
            backups: Vec::new(),
            search: String::new(),
            expanded_details: HashSet::new(),
            copied_feedback: None,
            confirm_trust: None,
            confirm_disable: None,
            confirm_restore_backup: None,
            partial_scan_note: None,
            leftover_keys: HashSet::new(),
            path_ctx: PathContext::from_system(),
        };
        this.reload();
        this
    }

    pub fn focus_flagged(&mut self) {
        self.search.clear();
    }

    fn refresh_leftover_cache(&mut self) {
        self.leftover_keys.clear();
        if let Some(base) = &self.baseline {
            for e in &base.entries {
                if is_missing_admin_only_leftover(e, &self.path_ctx) {
                    self.leftover_keys.insert(entry_key_id(e));
                }
            }
        }
        if let Some(diff) = &self.diff {
            for e in &diff.added {
                if is_missing_admin_only_leftover(e, &self.path_ctx) {
                    self.leftover_keys.insert(entry_key_id(e));
                }
            }
        }
    }

    pub fn reload(&mut self) {
        self.baseline = StartupBaseline::load(STARTUP_BASELINE_PATH).ok();
        self.diff = StartupDiff::load(STARTUP_DIFF_PATH).ok();
        self.backups = list_startup_backups(Path::new(STARTUP_BACKUP_DIR));
        self.refresh_leftover_cache();
    }

    #[cfg(debug_assertions)]
    pub fn set_preview_data(
        &mut self,
        baseline: StartupBaseline,
        diff: StartupDiff,
        expand_key_substr: &str,
    ) {
        self.expanded_details.clear();
        for e in &baseline.entries {
            if e.name.contains(expand_key_substr) {
                self.expanded_details.insert(entry_key_id(e));
            }
        }
        self.baseline = Some(baseline);
        self.diff = Some(diff);
        self.backups.clear();
        self.refresh_leftover_cache();
    }

    fn scan_now(&mut self) -> Option<AppNotice> {
        // Capture current-user startup entries in the logged-in user's session so UAC elevation
        // (even with a different admin account) keeps HKCU and %APPDATA% tied to this user.
        let user_entries = scan_current_user_startup(&self.path_ctx);
        let req = StartupScanRequest {
            user_entries,
            user_env: self.path_ctx.relevant_path_env(),
            previous_baseline: self.baseline.clone(),
        };
        match crate::elevated::scan_startup_elevated(&req) {
            Ok(()) => {
                self.partial_scan_note = None;
                self.reload();
                if let Some(diff) = &self.diff {
                    if !diff.suspicious.is_empty() {
                        let susp = diff.suspicious.len();
                        return Some(AppNotice::alert(
                            format!(
                                "Scan found {susp} suspicious startup entr{}.",
                                if susp == 1 { "y" } else { "ies" }
                            ),
                            None,
                            Some((NoticeAction::OpenStartupFlagged, "Review")),
                        ));
                    }
                    let count = self.baseline.as_ref().map(|b| b.entries.len()).unwrap_or(0);
                    return Some(AppNotice::success(format!(
                        "Scan complete ({count} entries): {} added, {} modified, {} removed.",
                        diff.added.len(),
                        diff.modified.len(),
                        diff.removed.len()
                    )));
                }
                Some(AppNotice::success("Elevated startup scan complete."))
            }
            Err(err) => {
                let err_str = format!("{err:#}");
                if err_str
                    .to_ascii_lowercase()
                    .contains("uac prompt was cancelled")
                {
                    // Fall back to a non-elevated partial scan in memory without overwriting the
                    // last saved full baseline on disk.
                    let (partial, unreadable_tasks) =
                        scan_system_startup_with_stats(&self.path_ctx);
                    let (new_base, mut diff) = compute_background_startup_scan(
                        self.baseline.as_ref(),
                        &partial,
                        &self.path_ctx,
                    );
                    let display_base = new_base.or_else(|| self.baseline.clone()).unwrap_or(partial);
                    diff.unreadable_tasks_count = unreadable_tasks;
                    self.baseline = Some(display_base);
                    self.diff = Some(diff);
                    self.refresh_leftover_cache();
                    self.partial_scan_note = Some(
                        "Administrator permission wasn't given — showing partial results. Scheduled tasks weren't checked."
                            .to_string(),
                    );
                    return Some(AppNotice::alert(
                        "Administrator permission wasn't given — showing partial results. Scheduled tasks weren't checked.",
                        Some(err_str),
                        None,
                    ));
                }
                Some(classify_admin_error("scan startup entries", &err_str))
            }
        }
    }

    fn trust_entry(&mut self, entry: &StartupEntry) -> Option<AppNotice> {
        let mut base = self.baseline.clone().unwrap_or_default();
        let mut trusted_entry = entry.clone();
        trusted_entry.trusted = true;
        let target_key = trusted_entry.key();
        if let Some(existing) = base.entries.iter_mut().find(|e| e.key() == target_key) {
            *existing = trusted_entry;
        } else {
            base.entries.push(trusted_entry);
        }
        // Keep any other unreviewed new/modified/suspicious entries visible in diff.
        let mut diff = self.diff.clone().unwrap_or_default();
        diff.added.retain(|e| e.key() != target_key);
        diff.modified.retain(|(_, new_e)| new_e.key() != target_key);
        diff.suspicious.retain(|s| s.entry.key() != target_key);
        if let Err(err) = crate::elevated::save_startup_scan_elevated(&base, &diff) {
            return Some(classify_admin_error(
                "update startup baseline",
                &format!("{err:#}"),
            ));
        }
        self.baseline = Some(base);
        self.diff = Some(diff);
        Some(AppNotice::success(format!(
            "Trusted '{}'.",
            friendly_startup_name(&entry.name, entry.executable_path.as_deref())
        )))
    }

    fn disable_or_remove_entry(&mut self, entry: &StartupEntry) -> Option<AppNotice> {
        self.confirm_disable = None;
        if is_trusted_fypos_task(entry) {
            return Some(AppNotice::alert(
                "FYPOS's own startup task cannot be removed here. Open Settings → Advanced and use \"Uninstall startup task\".",
                None,
                None,
            ));
        }
        let label = friendly_startup_name(&entry.name, entry.executable_path.as_deref());
        let key = entry.key();
        match crate::elevated::disable_startup_entry_elevated(entry) {
            Ok(()) => {
                self.reload();
                remove_entry_from_snapshots(self.baseline.as_mut(), self.diff.as_mut(), &key);
                Some(AppNotice::success(format!(
                    "Disabled/removed '{label}' (a restorable backup was saved)."
                )))
            }
            Err(err) => {
                let err_str = format!("{err:#}");
                self.reload();
                if err_str.to_ascii_lowercase().contains("already removed") {
                    remove_entry_from_snapshots(self.baseline.as_mut(), self.diff.as_mut(), &key);
                    Some(AppNotice::success(format!(
                        "Already removed: '{label}' was no longer present."
                    )))
                } else {
                    Some(classify_admin_error(
                        &format!("disable '{label}'"),
                        &err_str,
                    ))
                }
            }
        }
    }

    fn restore_backup(&mut self, backup: &StartupBackup) -> Option<AppNotice> {
        self.confirm_restore_backup = None;
        let label =
            friendly_startup_name(&backup.entry.name, backup.entry.executable_path.as_deref());
        match crate::elevated::restore_startup_backup_elevated(&backup.id) {
            Ok(()) => {
                self.reload();
                let _ = self.scan_now();
                Some(AppNotice::success(format!("Restored '{label}'.")))
            }
            Err(err) => Some(classify_admin_error(
                &format!("restore '{label}'"),
                &format!("{err:#}"),
            )),
        }
    }

    fn build_display_rows(&self) -> Vec<DisplayStartupRow> {
        self.build_display_rows_with_trust_check(is_trusted_fypos_task)
    }

    fn build_display_rows_with_trust_check(
        &self,
        is_trusted_task: impl Fn(&StartupEntry) -> bool,
    ) -> Vec<DisplayStartupRow> {
        let removed_keys: HashSet<(StartupSource, String)> = self
            .diff
            .as_ref()
            .map(|d| d.removed.iter().map(StartupEntry::key).collect())
            .unwrap_or_default();

        let mut by_key: std::collections::BTreeMap<(StartupSource, String), DisplayStartupRow> =
            std::collections::BTreeMap::new();

        if let Some(base) = &self.baseline {
            for e in &base.entries {
                if removed_keys.contains(&e.key()) {
                    continue;
                }
                by_key.insert(
                    e.key(),
                    DisplayStartupRow {
                        bucket: RowBucket::Baseline,
                        key_id: entry_key_id(e),
                        friendly_name: friendly_startup_name(&e.name, e.executable_path.as_deref()),
                        entry: e.clone(),
                        reasons: Vec::new(),
                    },
                );
            }
        }

        if let Some(diff) = &self.diff {
            for e in &diff.added {
                if is_trusted_task(e) {
                    by_key.entry(e.key()).or_insert_with(|| DisplayStartupRow {
                        bucket: RowBucket::Baseline,
                        key_id: entry_key_id(e),
                        friendly_name: friendly_startup_name(&e.name, e.executable_path.as_deref()),
                        entry: e.clone(),
                        reasons: Vec::new(),
                    });
                    continue;
                }
                let row = by_key.entry(e.key()).or_insert_with(|| DisplayStartupRow {
                    bucket: RowBucket::NewOrModified,
                    key_id: entry_key_id(e),
                    friendly_name: friendly_startup_name(&e.name, e.executable_path.as_deref()),
                    entry: e.clone(),
                    reasons: Vec::new(),
                });
                row.bucket = RowBucket::NewOrModified;
                row.entry = e.clone();
            }
            for (_, new_e) in &diff.modified {
                if is_trusted_task(new_e) {
                    by_key
                        .entry(new_e.key())
                        .or_insert_with(|| DisplayStartupRow {
                            bucket: RowBucket::Baseline,
                            key_id: entry_key_id(new_e),
                            friendly_name: friendly_startup_name(
                                &new_e.name,
                                new_e.executable_path.as_deref(),
                            ),
                            entry: new_e.clone(),
                            reasons: Vec::new(),
                        });
                    continue;
                }
                let row = by_key
                    .entry(new_e.key())
                    .or_insert_with(|| DisplayStartupRow {
                        bucket: RowBucket::NewOrModified,
                        key_id: entry_key_id(new_e),
                        friendly_name: friendly_startup_name(
                            &new_e.name,
                            new_e.executable_path.as_deref(),
                        ),
                        entry: new_e.clone(),
                        reasons: Vec::new(),
                    });
                row.bucket = RowBucket::NewOrModified;
                row.entry = new_e.clone();
            }
            for s in &diff.suspicious {
                if is_trusted_task(&s.entry) {
                    by_key
                        .entry(s.entry.key())
                        .or_insert_with(|| DisplayStartupRow {
                            bucket: RowBucket::Baseline,
                            key_id: entry_key_id(&s.entry),
                            friendly_name: friendly_startup_name(
                                &s.entry.name,
                                s.entry.executable_path.as_deref(),
                            ),
                            entry: s.entry.clone(),
                            reasons: Vec::new(),
                        });
                    continue;
                }
                let key_id = entry_key_id(&s.entry);
                let reasons: Vec<String> = if self.leftover_keys.contains(&key_id) {
                    s.reasons
                        .iter()
                        .filter(|r| !r.contains("signature could not be verified"))
                        .cloned()
                        .collect()
                } else {
                    s.reasons.clone()
                };
                if reasons.is_empty() && self.leftover_keys.contains(&key_id) {
                    let row = by_key
                        .entry(s.entry.key())
                        .or_insert_with(|| DisplayStartupRow {
                            bucket: RowBucket::Baseline,
                            key_id: key_id.clone(),
                            friendly_name: friendly_startup_name(
                                &s.entry.name,
                                s.entry.executable_path.as_deref(),
                            ),
                            entry: s.entry.clone(),
                            reasons: Vec::new(),
                        });
                    row.bucket = RowBucket::Baseline;
                    row.entry = s.entry.clone();
                    row.reasons.clear();
                    continue;
                }
                let row = by_key
                    .entry(s.entry.key())
                    .or_insert_with(|| DisplayStartupRow {
                        bucket: RowBucket::Suspicious,
                        key_id,
                        friendly_name: friendly_startup_name(
                            &s.entry.name,
                            s.entry.executable_path.as_deref(),
                        ),
                        entry: s.entry.clone(),
                        reasons: Vec::new(),
                    });
                row.bucket = RowBucket::Suspicious;
                row.entry = s.entry.clone();
                row.reasons = reasons;
            }
        }

        let mut rows: Vec<DisplayStartupRow> = by_key.into_values().collect();
        rows.sort_by(|a, b| {
            a.bucket
                .cmp(&b.bucket)
                .then_with(|| {
                    a.friendly_name
                        .to_ascii_lowercase()
                        .cmp(&b.friendly_name.to_ascii_lowercase())
                })
                .then_with(|| a.entry.name.cmp(&b.entry.name))
        });
        rows
    }

    pub fn ui(&mut self, ui: &mut egui::Ui) -> Option<AppNotice> {
        let mut notice: Option<AppNotice> = None;

        // Clear expired Copy feedback.
        if let Some((_, at)) = &self.copied_feedback {
            if at.elapsed() > Duration::from_millis(1600) {
                self.copied_feedback = None;
            }
        }

        ui.horizontal(|ui| {
            ui.heading("Startup");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Scan now").clicked() {
                    notice = self.scan_now();
                }
                if ui.button("Reload").clicked() {
                    self.reload();
                }
            });
        });

        ui.add_space(4.0_f32);
        let base_ts = self
            .baseline
            .as_ref()
            .map(|b| format_utc_iso_as_local(&b.captured_at))
            .unwrap_or_else(|| "Not captured yet".to_string());
        let scan_ts = self
            .diff
            .as_ref()
            .map(|d| format_utc_iso_as_local(&d.scanned_at))
            .unwrap_or_else(|| "Never".to_string());
        ui.label(
            RichText::new(format!("Baseline: {base_ts}   |   Last scan: {scan_ts}"))
                .color(TEXT_MUTED),
        );
        if let Some(partial_note) = &self.partial_scan_note {
            ui.add_space(2.0_f32);
            ui.label(RichText::new(partial_note).color(WARN_FG));
        } else if let Some(unreadable) = self
            .diff
            .as_ref()
            .map(|d| d.unreadable_tasks_count)
            .filter(|&c| c > 0)
        {
            ui.add_space(2.0_f32);
            ui.label(
                RichText::new(format!(
                    "{unreadable} scheduled task folder(s)/file(s) couldn't be read without administrator permission."
                ))
                .color(WARN_FG),
            );
        }
        ui.add_space(8.0_f32);

        // Search bar.
        ui.horizontal(|ui| {
            ui.label(RichText::new("Search:").color(TEXT_MUTED));
            let w = (ui.available_width() - 8.0_f32).clamp(180.0_f32, 340.0_f32);
            ui.add(
                egui::TextEdit::singleline(&mut self.search)
                    .desired_width(w)
                    .hint_text("Filter by app name, source, path, or reason..."),
            );
        });
        ui.add_space(8.0_f32);

        let mut trust_req: Option<StartupEntry> = None;
        let mut disable_exec: Option<StartupEntry> = None;
        let mut restore_exec: Option<StartupBackup> = None;

        let all_rows = self.build_display_rows();
        let search_lower = self.search.trim().to_ascii_lowercase();
        let visible_rows: Vec<&DisplayStartupRow> = all_rows
            .iter()
            .filter(|r| {
                if search_lower.is_empty() {
                    return true;
                }
                r.friendly_name.to_ascii_lowercase().contains(&search_lower)
                    || r.entry.name.to_ascii_lowercase().contains(&search_lower)
                    || short_source_label(r.entry.source)
                        .to_ascii_lowercase()
                        .contains(&search_lower)
                    || r.entry.command.to_ascii_lowercase().contains(&search_lower)
                    || r.entry
                        .executable_path
                        .as_deref()
                        .is_some_and(|p| p.to_ascii_lowercase().contains(&search_lower))
                    || r.reasons
                        .iter()
                        .any(|rs| rs.to_ascii_lowercase().contains(&search_lower))
            })
            .collect();

        let has_scan = self.diff.is_some() && self.baseline.is_some();
        let (header_label, header_fg, header_bg) = startup_header_badge(has_scan, &all_rows);

        ScrollArea::vertical()
            .id_salt("startup_tab_scroll")
            .show(ui, |ui| {
                let card_inner_w = (ui.available_width() - 38.0_f32 - 8.0_f32).max(220.0_f32);

                // Unified Startup Entries card (suspicious first, then new, then baseline).
                card_frame().show(ui, |ui| {
                    ui.set_width(card_inner_w);
                    ui.set_max_width(card_inner_w);
                    crate::theme::row_centered_wrapped(ui, |ui| {
                        ui.label(RichText::new("Startup Entries").strong());
                        badge(ui, &header_label, header_fg, header_bg);
                        ui.label(
                            RichText::new(format!("({} shown)", visible_rows.len()))
                                .color(TEXT_MUTED),
                        );
                    });
                    ui.add_space(6.0_f32);
                    ui.separator();
                    ui.add_space(6.0_f32);

                    if !has_scan && all_rows.is_empty() {
                        ui.label(
                            RichText::new(
                                "Not scanned yet. Click \"Scan now\" to capture and check every startup entry.",
                            )
                            .color(TEXT_MUTED),
                        );
                    } else if visible_rows.is_empty() {
                        ui.label(
                            RichText::new("No startup entries match your search.")
                                .color(TEXT_MUTED),
                        );
                    } else {
                        for (idx, row) in visible_rows.iter().enumerate() {
                            let is_expanded = self.expanded_details.contains(&row.key_id);
                            let is_fypos_own_task = is_trusted_fypos_task(&row.entry);
                            let is_flagged = row.bucket == RowBucket::Suspicious;
                            let is_new = row.bucket == RowBucket::NewOrModified;

                            let row_w = ui.available_width();
                            let btn_pad_x = ui.spacing().button_padding.x * 2.0_f32;
                            let action_label = if is_fypos_own_task {
                                "Manage in Settings"
                            } else {
                                "Disable / Remove"
                            };
                            let action_text_w = ui
                                .painter()
                                .layout_no_wrap(
                                    action_label.to_string(),
                                    egui::FontId::new(13.0_f32, crate::theme::inter_semi_family()),
                                    TEXT_PRIMARY,
                                )
                                .size()
                                .x;
                            let disable_btn_w = if is_fypos_own_task {
                                action_text_w + 8.0_f32
                            } else {
                                action_text_w + btn_pad_x.max(20.0_f32)
                            };
                            let trust_btn_w = if !is_fypos_own_task && (is_flagged || is_new) {
                                68.0_f32
                            } else {
                                0.0_f32
                            };
                            let details_label = if is_expanded {
                                "Hide details"
                            } else {
                                "Details"
                            };
                            let details_w = ui
                                .painter()
                                .layout_no_wrap(
                                    details_label.to_string(),
                                    egui::FontId::new(
                                        14.0_f32,
                                        crate::theme::inter_medium_family(),
                                    ),
                                    TEXT_PRIMARY,
                                )
                                .size()
                                .x
                                + 8.0_f32;
                            let right_w = disable_btn_w
                                + details_w
                                + 14.0_f32
                                + if trust_btn_w > 0.0 {
                                    trust_btn_w + 8.0_f32
                                } else {
                                    0.0_f32
                                };
                            let left_w = (row_w - right_w - 14.0_f32).max(160.0_f32);

                            ui.horizontal(|ui| {
                                ui.allocate_ui_with_layout(
                                    egui::vec2(left_w, 0.0_f32),
                                    egui::Layout::top_down(egui::Align::LEFT),
                                    |ui| {
                                        ui.set_max_width(left_w);
                                        crate::theme::row_centered_wrapped(ui, |ui| {
                                            ui.label(
                                                RichText::new(&row.friendly_name)
                                                    .strong()
                                                    .color(TEXT_PRIMARY),
                                            );
                                            if is_flagged {
                                                badge(ui, "Suspicious", BAD_FG, BAD_BG);
                                            } else if is_new {
                                                badge(ui, "New", WARN_FG, WARN_BG);
                                            } else if row.entry.trusted || is_fypos_own_task {
                                                badge(ui, "Trusted", OK_FG, OK_BG);
                                            }
                                            badge(
                                                ui,
                                                short_source_label(row.entry.source),
                                                NEUTRAL_FG,
                                                NEUTRAL_BG,
                                            );
                                            match row.entry.signature_valid {
                                                Some(true) => badge(ui, "signed", OK_FG, OK_BG),
                                                Some(false) if !is_fypos_own_task => {
                                                    badge(ui, "unsigned", WARN_FG, WARN_BG)
                                                }
                                                Some(false) => {}
                                                None if self
                                                    .leftover_keys
                                                    .contains(&row.key_id) =>
                                                {
                                                    badge(
                                                        ui,
                                                        "Leftover: program not found",
                                                        NEUTRAL_FG,
                                                        NEUTRAL_BG,
                                                    )
                                                }
                                                None => {}
                                            }
                                        });
                                        let display_path = row
                                            .entry
                                            .target_path
                                            .as_deref()
                                            .or(row.entry.executable_path.as_deref())
                                            .unwrap_or(&row.entry.command);
                                        let max_chars =
                                            ((left_w / 7.2_f32).floor() as usize).max(24);
                                        ui.label(
                                            RichText::new(middle_truncate_path(
                                                display_path,
                                                max_chars,
                                            ))
                                            .color(TEXT_MUTED)
                                            .monospace(),
                                        );
                                        if is_flagged && !row.reasons.is_empty() {
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(format!(
                                                        "Reason: {}",
                                                        row.reasons.join("; ")
                                                    ))
                                                    .color(WARN_FG),
                                                )
                                                .wrap(),
                                            );
                                        }
                                    },
                                );

                                // Align Details, Trust, and Disable / Remove strictly on ONE line.
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        let row_h = 30.0_f32;
                                        let (controls_rect, _) = ui.allocate_exact_size(
                                            egui::vec2(right_w, row_h),
                                            egui::Sense::hover(),
                                        );
                                        let ccy = controls_rect.center().y;
                                        let mut rx = controls_rect.right();

                                        let disable_rect = egui::Rect::from_min_size(
                                            egui::pos2(rx - disable_btn_w, ccy - row_h * 0.5_f32),
                                            egui::vec2(disable_btn_w, row_h),
                                        );
                                        if is_fypos_own_task {
                                            ui.allocate_new_ui(
                                                egui::UiBuilder::new().max_rect(disable_rect),
                                                |ui| {
                                                    ui.with_layout(
                                                        egui::Layout::right_to_left(
                                                            egui::Align::Center,
                                                        ),
                                                        |ui| {
                                                            ui.label(
                                                                RichText::new(action_label)
                                                                    .color(TEXT_MUTED),
                                                            )
                                                            .on_hover_text(
                                                                "To disable or remove FYPOS's own startup task, open Settings → Advanced and click \"Uninstall startup task\".",
                                                            );
                                                        },
                                                    );
                                                },
                                            );
                                        } else {
                                            let disable_resp = ui.allocate_new_ui(
                                                egui::UiBuilder::new().max_rect(disable_rect),
                                                |ui| {
                                                    let disable_btn = egui::Button::new(
                                                        RichText::new(action_label)
                                                            .font(egui::FontId::new(
                                                                13.0_f32,
                                                                crate::theme::inter_semi_family(),
                                                            ))
                                                            .color(if is_flagged {
                                                                BAD_FG
                                                            } else {
                                                                TEXT_PRIMARY
                                                            }),
                                                    )
                                                    .wrap_mode(egui::TextWrapMode::Extend)
                                                    .min_size(egui::vec2(disable_btn_w, row_h));
                                                    ui.add(disable_btn)
                                                },
                                            );
                                            if disable_resp.inner.clicked() {
                                                self.confirm_disable = Some(row.entry.clone());
                                            }
                                        }
                                        rx = disable_rect.left();

                                        if !is_fypos_own_task && (is_flagged || is_new) {
                                            rx -= 8.0_f32;
                                            let trust_rect = egui::Rect::from_min_size(
                                                egui::pos2(rx - trust_btn_w, ccy - row_h * 0.5_f32),
                                                egui::vec2(trust_btn_w, row_h),
                                            );
                                            let trust_resp = ui.allocate_new_ui(
                                                egui::UiBuilder::new().max_rect(trust_rect),
                                                |ui| {
                                                    ui.add_sized(
                                                        egui::vec2(trust_btn_w, row_h),
                                                        egui::Button::new("Trust")
                                                            .wrap_mode(egui::TextWrapMode::Extend),
                                                    )
                                                    .on_hover_text(TRUST_WARNING_COPY)
                                                },
                                            );
                                            if trust_resp.inner.clicked() {
                                                self.confirm_trust = Some(row.entry.clone());
                                            }
                                            rx = trust_rect.left();
                                        }

                                        rx -= 10.0_f32;
                                        let d_h = 24.0_f32;
                                        let details_rect = egui::Rect::from_min_size(
                                            egui::pos2(rx - details_w, ccy - d_h * 0.5_f32),
                                            egui::vec2(details_w, d_h),
                                        );
                                        let details_resp = ui.allocate_new_ui(
                                            egui::UiBuilder::new().max_rect(details_rect),
                                            |ui| text_link(ui, details_label),
                                        );
                                        if details_resp.inner.clicked() {
                                            if is_expanded {
                                                self.expanded_details.remove(&row.key_id);
                                            } else {
                                                self.expanded_details.insert(row.key_id.clone());
                                            }
                                        }
                                    },
                                );
                            });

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
                                        let label_w = 88.0_f32;
                                        let copy_w = 72.0_f32;
                                        let gap = 12.0_f32;
                                        let val_w = (inset_w - label_w - copy_w - gap * 2.0_f32)
                                            .max(80.0_f32);

                                        let mut detail_row =
                                            |ui: &mut egui::Ui,
                                             label: &str,
                                             value: &str,
                                             copy_id: Option<String>| {
                                                ui.horizontal(|ui| {
                                                    ui.allocate_ui_with_layout(
                                                        egui::vec2(label_w, 22.0_f32),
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
                                                    ui.allocate_ui_with_layout(
                                                        egui::vec2(val_w, 22.0_f32),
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
                                                                if ui
                                                                    .add_sized(
                                                                        egui::vec2(
                                                                            copy_w, 26.0_f32,
                                                                        ),
                                                                        egui::Button::new(
                                                                            if copied {
                                                                                "Copied"
                                                                            } else {
                                                                                "Copy"
                                                                            },
                                                                        )
                                                                        .wrap_mode(
                                                                            egui::TextWrapMode::Extend,
                                                                        ),
                                                                    )
                                                                    .clicked()
                                                                {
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

                                        detail_row(ui, "Entry name", &row.entry.name, None);
                                        ui.add_space(4.0_f32);
                                        detail_row(ui, "Source", row.entry.source.label(), None);
                                        if let Some(target) = &row.entry.target_path {
                                            ui.add_space(4.0_f32);
                                            detail_row(
                                                ui,
                                                "Target",
                                                target,
                                                Some(format!("tgt:{}", row.key_id)),
                                            );
                                        }
                                        if let Some(args) = &row.entry.arguments {
                                            ui.add_space(4.0_f32);
                                            detail_row(ui, "Arguments", args, None);
                                        }
                                        ui.add_space(4.0_f32);
                                        detail_row(
                                            ui,
                                            if row.entry.target_path.is_some() {
                                                "Shortcut"
                                            } else {
                                                "Command"
                                            },
                                            &row.entry.command,
                                            Some(format!("cmd:{}", row.key_id)),
                                        );
                                        if let Some(sha) = &row.entry.sha256 {
                                            ui.add_space(4.0_f32);
                                            detail_row(
                                                ui,
                                                "SHA-256",
                                                sha,
                                                Some(format!("sha:{}", row.key_id)),
                                            );
                                        }
                                        if let Some(signer) = &row.entry.signer {
                                            ui.add_space(4.0_f32);
                                            detail_row(ui, "Publisher", signer, None);
                                        }
                                    });
                            }

                            // Divider ONLY between rows.
                            if idx + 1 < visible_rows.len() {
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

                // Saved backups card.
                if !self.backups.is_empty() {
                    ui.add_space(10.0_f32);
                    card_frame().show(ui, |ui| {
                        ui.set_width(card_inner_w);
                        ui.set_max_width(card_inner_w);
                        ui.label(
                            RichText::new(format!(
                                "Removed / Disabled Backups ({})",
                                self.backups.len()
                            ))
                            .strong(),
                        );
                        ui.add_space(6.0_f32);
                        ui.separator();
                        ui.add_space(6.0_f32);

                        for (idx, b) in self.backups.iter().enumerate() {
                            let label = friendly_startup_name(
                                &b.entry.name,
                                b.entry.executable_path.as_deref(),
                            );
                            ui.horizontal(|ui| {
                                ui.vertical(|ui| {
                                    crate::theme::row_centered_wrapped(ui, |ui| {
                                        ui.label(RichText::new(&label).strong());
                                        badge(
                                            ui,
                                            short_source_label(b.entry.source),
                                            NEUTRAL_FG,
                                            NEUTRAL_BG,
                                        );
                                    });
                                    ui.label(
                                        RichText::new(format!(
                                            "Backed up {}",
                                            format_utc_iso_as_local(&b.backed_up_at)
                                        ))
                                        .color(TEXT_MUTED),
                                    );
                                });
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.button("Restore").clicked() {
                                            self.confirm_restore_backup = Some(b.id.clone());
                                        }
                                    },
                                );
                            });
                            if idx + 1 < self.backups.len() {
                                ui.add_space(6.0_f32);
                                ui.separator();
                                ui.add_space(6.0_f32);
                            }
                        }
                    });
                }
            });

        // Centered confirmation dialog for Trust.
        if let Some(target) = self.confirm_trust.clone() {
            let label = friendly_startup_name(&target.name, target.executable_path.as_deref());
            let detail_text = target.target_path.as_deref().unwrap_or(&target.command);
            match confirm_dialog_with_detail(
                ui.ctx(),
                "confirm_trust_startup",
                &format!("Trust {label}?"),
                TRUST_WARNING_COPY,
                Some(detail_text),
                "Trust",
            ) {
                ConfirmAction::Confirm => {
                    trust_req = Some(target);
                    self.confirm_trust = None;
                }
                ConfirmAction::Cancel => {
                    self.confirm_trust = None;
                }
                ConfirmAction::None => {}
            }
        }

        // Centered confirmation dialog for Disable / Remove (backup always saved first).
        if let Some(target) = self.confirm_disable.clone() {
            let label = friendly_startup_name(&target.name, target.executable_path.as_deref());
            match confirm_dialog_with_detail(
                ui.ctx(),
                "confirm_disable_startup",
                &format!("Disable or remove {label}?"),
                "A restorable backup will be saved before disabling or removing this entry.",
                Some(&format!("{}  —  {}", target.source.label(), target.command)),
                "Disable / Remove",
            ) {
                ConfirmAction::Confirm => {
                    disable_exec = Some(target);
                }
                ConfirmAction::Cancel => {
                    self.confirm_disable = None;
                }
                ConfirmAction::None => {}
            }
        }

        // Centered confirmation dialog for restoring a saved backup.
        if let Some(backup_id) = self.confirm_restore_backup.clone() {
            if let Some(b) = self.backups.iter().find(|x| x.id == backup_id).cloned() {
                let label =
                    friendly_startup_name(&b.entry.name, b.entry.executable_path.as_deref());
                match confirm_dialog_with_detail(
                    ui.ctx(),
                    "confirm_restore_startup_backup",
                    &format!("Restore {label}?"),
                    "FYPOS will restore this saved startup entry from backup.",
                    Some(&b.entry.command),
                    "Restore",
                ) {
                    ConfirmAction::Confirm => {
                        restore_exec = Some(b);
                    }
                    ConfirmAction::Cancel => {
                        self.confirm_restore_backup = None;
                    }
                    ConfirmAction::None => {}
                }
            } else {
                self.confirm_restore_backup = None;
            }
        }

        if let Some(entry) = trust_req {
            notice = self.trust_entry(&entry);
        }
        if let Some(entry) = disable_exec {
            notice = self.disable_or_remove_entry(&entry);
        }
        if let Some(backup) = restore_exec {
            notice = self.restore_backup(&backup);
        }
        notice
    }
}

fn startup_header_badge(
    has_scan: bool,
    rows: &[DisplayStartupRow],
) -> (String, egui::Color32, egui::Color32) {
    if !has_scan {
        return ("Not scanned".to_string(), NEUTRAL_FG, NEUTRAL_BG);
    }
    let susp_count = rows
        .iter()
        .filter(|r| r.bucket == RowBucket::Suspicious)
        .count();
    let new_count = rows
        .iter()
        .filter(|r| r.bucket == RowBucket::NewOrModified)
        .count();
    if susp_count > 0 && new_count > 0 {
        (
            format!("{susp_count} suspicious, {new_count} new"),
            BAD_FG,
            BAD_BG,
        )
    } else if susp_count > 0 {
        (format!("{susp_count} suspicious"), BAD_FG, BAD_BG)
    } else if new_count > 0 {
        (format!("{new_count} new"), WARN_FG, WARN_BG)
    } else {
        ("clean".to_string(), OK_FG, OK_BG)
    }
}

fn entry_key_id(entry: &StartupEntry) -> String {
    format!("{:?}:{}", entry.source, entry.name.to_ascii_lowercase())
}

fn short_source_label(source: StartupSource) -> &'static str {
    match source {
        StartupSource::RegistryHkcuRun => "HKCU Run",
        StartupSource::RegistryHkcuRunOnce => "HKCU RunOnce",
        StartupSource::RegistryHklmRun => "HKLM Run",
        StartupSource::RegistryHklmRunOnce => "HKLM RunOnce",
        StartupSource::StartupFolderUser => "Startup Folder",
        StartupSource::StartupFolderProgramData => "All Users Startup",
        StartupSource::ScheduledTask => "Scheduled Task",
    }
}

/// Convert noisy Windows startup entry names (e.g. `MicrosoftEdgeAutoLaunch_68F7A9...`) into
/// clean, human-readable names while keeping the raw name available under `Details`.
pub fn friendly_startup_name(raw_name: &str, exe_path: Option<&str>) -> String {
    let trimmed = raw_name.trim();
    let trimmed = if trimmed.to_ascii_lowercase().starts_with("electron.app.") {
        &trimmed["electron.app.".len()..]
    } else {
        trimmed
    };
    let lower = trimmed.to_ascii_lowercase();

    if lower.starts_with("microsoftedgeautolaunch") || lower.starts_with("msedgeautolaunch") {
        return "Microsoft Edge".to_string();
    }
    if lower.starts_with("googlechromeautolaunch") {
        return "Google Chrome".to_string();
    }
    if lower.starts_with("bravesoftwareautolaunch") {
        return "Brave Browser".to_string();
    }
    if lower.starts_with("onedrivesetup") || lower == "onedrive" {
        return "Microsoft OneDrive".to_string();
    }
    if lower == "securityhealth" || lower == "securityhealthsystray" {
        return "Windows Security".to_string();
    }
    if lower == "discord" {
        return "Discord".to_string();
    }
    if lower == "steam" {
        return "Steam".to_string();
    }
    if lower == "spotify" {
        return "Spotify".to_string();
    }
    if lower == "fypos" {
        return "FYPOS protection".to_string();
    }

    // Fallback: strip .lnk/.exe and trailing _<hex hash> (6+ hex chars).
    let no_ext = trimmed
        .strip_suffix(".lnk")
        .or_else(|| trimmed.strip_suffix(".LNK"))
        .or_else(|| trimmed.strip_suffix(".exe"))
        .or_else(|| trimmed.strip_suffix(".EXE"))
        .unwrap_or(trimmed);

    let stripped = match no_ext.rsplit_once('_') {
        Some((head, tail))
            if tail.len() >= 6
                && tail.chars().all(|c| c.is_ascii_hexdigit())
                && !head.trim().is_empty() =>
        {
            head
        }
        _ => no_ext,
    };

    let candidate = if stripped.is_empty() {
        exe_path
            .and_then(|p| Path::new(p).file_stem())
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| trimmed.to_string())
    } else {
        stripped.replace('_', " ")
    };

    // Strip redundant "AutoLaunch" suffix after removing hashes.
    let candidate = candidate
        .strip_suffix("AutoLaunch")
        .or_else(|| candidate.strip_suffix("Auto Launch"))
        .unwrap_or(&candidate)
        .trim();
    if candidate.is_empty() {
        trimmed.to_string()
    } else {
        candidate.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn friendly_startup_name_cleans_noisy_registry_names() {
        assert_eq!(
            friendly_startup_name(
                "MicrosoftEdgeAutoLaunch_68F7A9B3C4D5E6F7A8B9",
                Some(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
            ),
            "Microsoft Edge"
        );
        assert_eq!(
            friendly_startup_name("GoogleChromeAutoLaunch_A1B2C3D4E5F6", None),
            "Google Chrome"
        );
        assert_eq!(
            friendly_startup_name("OneDriveSetup", None),
            "Microsoft OneDrive"
        );
        assert_eq!(
            friendly_startup_name("CustomHelper_DEADBEEF1234", None),
            "CustomHelper"
        );
        assert_eq!(friendly_startup_name("MyApp.lnk", None), "MyApp");
        assert_eq!(
            friendly_startup_name("SecurityHealth", None),
            "Windows Security"
        );
        assert_eq!(
            friendly_startup_name("electron.app.LM Studio", None),
            "LM Studio"
        );
        assert_eq!(friendly_startup_name("FYPOS", None), "FYPOS protection");
    }

    #[test]
    fn middle_truncate_path_always_keeps_file_name() {
        let p = r"C:\Users\alice\AppData\Local\Programs\SomeVeryLongVendorName\Application\bin\tool.exe";
        let short = middle_truncate_path(p, 42);
        assert!(short.ends_with(r"\tool.exe"), "got {short}");
        assert!(short.contains('…'), "got {short}");
        assert!(short.chars().count() <= 42, "len={}", short.chars().count());
    }

    #[test]
    fn startup_rows_order_suspicious_before_new_and_baseline() {
        let mut tab = StartupTab::new();
        let clean = StartupEntry {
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
        let flagged = StartupEntry {
            source: StartupSource::RegistryHkcuRun,
            name: "ZzzUpdater".to_string(),
            command: r"C:\Users\Alice\Downloads\dropper.exe".to_string(),
            executable_path: Some(r"C:\Users\Alice\Downloads\dropper.exe".to_string()),
            sha256: Some("bbbb".to_string()),
            signature_valid: Some(false),
            signer: None,
            target_path: None,
            arguments: None,
            trusted: false,
        };
        tab.baseline = Some(StartupBaseline {
            captured_at: "2026-12-27T08:00:00Z".to_string(),
            entries: vec![clean, flagged.clone()],
        });
        tab.diff = Some(StartupDiff {
            scanned_at: "2026-12-27T08:00:00Z".to_string(),
            baseline_captured_at: "2026-12-27T08:00:00Z".to_string(),
            added: vec![],
            removed: vec![],
            modified: vec![],
            suspicious: vec![fypos_core::SuspiciousEntry {
                entry: flagged,
                reasons: vec!["runs from Downloads folder".to_string()],
            }],
            unreadable_tasks_count: 0,
        });

        let rows = tab.build_display_rows();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].entry.name, "ZzzUpdater");
        assert_eq!(rows[0].bucket, RowBucket::Suspicious);
        assert_eq!(rows[1].entry.name, "SecurityHealth");
        assert_eq!(rows[1].bucket, RowBucket::Baseline);
    }

    #[test]
    fn display_rows_hide_removed_entries_even_in_stale_baseline() {
        let mut tab = StartupTab::new();
        let removed = StartupEntry {
            source: StartupSource::RegistryHkcuRun,
            name: "FYPOSTest".to_string(),
            command: r"C:\Temp\test.exe".to_string(),
            executable_path: Some(r"C:\Temp\test.exe".to_string()),
            sha256: Some("aaaa".to_string()),
            signature_valid: Some(false),
            signer: None,
            target_path: None,
            arguments: None,
            trusted: false,
        };
        let live = StartupEntry {
            source: StartupSource::RegistryHklmRun,
            name: "SecurityHealth".to_string(),
            command: r"C:\Windows\System32\SecurityHealthSystray.exe".to_string(),
            executable_path: Some(r"C:\Windows\System32\SecurityHealthSystray.exe".to_string()),
            sha256: Some("bbbb".to_string()),
            signature_valid: Some(true),
            signer: Some("Microsoft Windows".to_string()),
            target_path: None,
            arguments: None,
            trusted: false,
        };
        tab.baseline = Some(StartupBaseline {
            captured_at: "2026-12-27T08:00:00Z".to_string(),
            entries: vec![removed.clone(), live],
        });
        tab.diff = Some(StartupDiff {
            scanned_at: "2026-12-27T09:00:00Z".to_string(),
            baseline_captured_at: "2026-12-27T08:00:00Z".to_string(),
            added: vec![],
            removed: vec![removed],
            modified: vec![],
            suspicious: vec![],
            unreadable_tasks_count: 0,
        });

        let rows = tab.build_display_rows();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].entry.name, "SecurityHealth");
    }

    #[test]
    fn stale_suspicious_leftover_is_demoted_to_neutral_baseline() {
        let mut tab = StartupTab::new();
        let leftover = StartupEntry {
            source: StartupSource::RegistryHklmRun,
            name: "OldVendor".to_string(),
            command: r#""C:\Program Files\OldVendor\old.exe""#.to_string(),
            executable_path: Some(r"C:\Program Files\OldVendor\old.exe".to_string()),
            sha256: None,
            signature_valid: None,
            signer: None,
            target_path: None,
            arguments: None,
            trusted: false,
        };
        tab.leftover_keys.insert(entry_key_id(&leftover));
        tab.baseline = Some(StartupBaseline {
            captured_at: "2026-12-27T08:00:00Z".to_string(),
            entries: vec![leftover.clone()],
        });
        tab.diff = Some(StartupDiff {
            scanned_at: "2026-12-27T09:00:00Z".to_string(),
            baseline_captured_at: "2026-12-27T08:00:00Z".to_string(),
            added: vec![],
            removed: vec![],
            modified: vec![],
            suspicious: vec![fypos_core::SuspiciousEntry {
                entry: leftover,
                reasons: vec!["Authenticode signature could not be verified".to_string()],
            }],
            unreadable_tasks_count: 0,
        });

        let rows = tab.build_display_rows();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].bucket, RowBucket::Baseline);
        assert!(rows[0].reasons.is_empty());
    }

    #[test]
    fn header_badge_matches_rows_including_modified_and_trusted_fypos_task() {
        let mut tab = StartupTab::new();
        let fypos_old = StartupEntry {
            source: StartupSource::ScheduledTask,
            name: "FYPOS".to_string(),
            command: r#""C:\Program Files\FYPOS\fypos-daemon.exe" --daemon"#.to_string(),
            executable_path: Some(r"C:\Program Files\FYPOS\fypos-daemon.exe".to_string()),
            sha256: Some("aa".repeat(32)),
            signature_valid: Some(false),
            signer: None,
            target_path: None,
            arguments: None,
            trusted: false,
        };
        let fypos_new = StartupEntry {
            sha256: Some("bb".repeat(32)),
            ..fypos_old.clone()
        };
        let other_old = StartupEntry {
            source: StartupSource::RegistryHkcuRun,
            name: "SomeApp".to_string(),
            command: r"C:\Tools\app.exe".to_string(),
            executable_path: Some(r"C:\Tools\app.exe".to_string()),
            sha256: Some("cc".repeat(32)),
            signature_valid: Some(true),
            signer: Some("Vendor".to_string()),
            target_path: None,
            arguments: None,
            trusted: true,
        };
        let other_new = StartupEntry {
            sha256: Some("dd".repeat(32)),
            ..other_old.clone()
        };
        let roots = [r"C:\Program Files", r"C:\Program Files (x86)"];
        let trust_fn = |e: &StartupEntry| {
            fypos_core::is_trusted_fypos_task_with_path_check(e, |p| {
                fypos_core::is_exact_fypos_install_path_with_roots(p, &roots)
            })
        };

        // Case 1: Only stale trusted FYPOS task in diff.modified -> stays Baseline and badge is "clean".
        tab.baseline = Some(StartupBaseline {
            captured_at: "2026-12-28T08:00:00Z".to_string(),
            entries: vec![fypos_old.clone()],
        });
        tab.diff = Some(StartupDiff {
            scanned_at: "2026-12-28T09:00:00Z".to_string(),
            baseline_captured_at: "2026-12-28T08:00:00Z".to_string(),
            added: vec![],
            removed: vec![],
            modified: vec![(fypos_old.clone(), fypos_new.clone())],
            suspicious: vec![],
            unreadable_tasks_count: 0,
        });
        let rows = tab.build_display_rows_with_trust_check(trust_fn);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].bucket, RowBucket::Baseline);
        assert_eq!(startup_header_badge(true, &rows).0, "clean");

        // Case 2: Non-FYPOS modified entry (added is empty!) -> row is NewOrModified AND badge is "1 new" (never "clean").
        tab.baseline = Some(StartupBaseline {
            captured_at: "2026-12-28T08:00:00Z".to_string(),
            entries: vec![fypos_old, other_old.clone()],
        });
        tab.diff = Some(StartupDiff {
            scanned_at: "2026-12-28T09:00:00Z".to_string(),
            baseline_captured_at: "2026-12-28T08:00:00Z".to_string(),
            added: vec![],
            removed: vec![],
            modified: vec![(other_old, other_new)],
            suspicious: vec![],
            unreadable_tasks_count: 0,
        });
        let rows = tab.build_display_rows_with_trust_check(trust_fn);
        assert_eq!(rows[0].entry.name, "SomeApp");
        assert_eq!(rows[0].bucket, RowBucket::NewOrModified);
        assert_eq!(startup_header_badge(true, &rows).0, "1 new");
        assert_eq!(rows[1].entry.name, "FYPOS");
        assert_eq!(rows[1].bucket, RowBucket::Baseline);
    }
}
