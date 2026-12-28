//! Tab 1: Decoys — searchable collapsible categories, Arm recommended preview,
//! readable names (same IDs), state-valid actions, real local-time Last Verified, no clipping.

use eframe::egui::{self, RichText, ScrollArea, Stroke};
use fypos_core::{
    format_utc_iso_as_local, now_local_display, Config, DecoyCommand, DecoyCommandEnvelope,
    DecoyManager, DecoyManifest, DecoyRestoreState, DecoySpec, DecoyStatusSnapshot, DetectedDecoy,
    PathContext, DECOY_MANIFEST_PATH, DECOY_RESTORE_STATE_PATH, DECOY_STATUS_PATH,
};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

use crate::icons::{IconCache, ICON_DISPLAY_PX};
use crate::theme::{
    badge, card_frame, display_name_for_decoy, outline_teal_button, paint_badge_right_centered,
    primary_teal_button, toggle_switch_at, ACCENT, BAD_BG, BAD_FG, BORDER, NEUTRAL_BG, NEUTRAL_FG,
    OK_BG, OK_FG, SURFACE, TEXT_MUTED, TEXT_PRIMARY, WARN_BG, WARN_FG,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecoyState {
    Armed,
    Partial,
    Protected,
    NotSet,
    Tampered,
}

impl DecoyState {
    fn label(self) -> &'static str {
        match self {
            Self::Armed => "Armed",
            Self::Partial => "Partial",
            Self::Protected => "Protected",
            Self::NotSet => "Not Set",
            Self::Tampered => "Tampered",
        }
    }

    fn colors(self) -> (egui::Color32, egui::Color32) {
        match self {
            Self::Armed => (OK_FG, OK_BG),
            Self::Partial => (WARN_FG, WARN_BG),
            Self::Protected => (NEUTRAL_FG, NEUTRAL_BG),
            Self::NotSet => (NEUTRAL_FG, NEUTRAL_BG),
            Self::Tampered => (BAD_FG, BAD_BG),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecoyFileKind {
    Planted,
    SkippedRealFile,
    SkippedLevelDb,
    NotPlanted,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct DecoyFileSummary {
    planted: usize,
    skipped_real: usize,
    skipped_leveldb: usize,
    not_planted: usize,
}

impl DecoyFileSummary {
    fn can_arm_missing(self) -> bool {
        self.not_planted > 0
    }

    fn total_skipped(self) -> usize {
        self.skipped_real + self.skipped_leveldb
    }

    fn is_all_protected(self) -> bool {
        self.planted == 0 && self.not_planted == 0 && self.total_skipped() > 0
    }

    fn summary_text(self) -> Option<String> {
        if self.is_all_protected() {
            return Some("protected real files, no decoy possible".to_string());
        }
        let mut parts = Vec::new();
        if self.planted > 0 || self.total_skipped() > 0 {
            parts.push(format!("{} planted", self.planted));
        }
        let skipped = self.total_skipped();
        if skipped > 0 {
            parts.push(format!(
                "{skipped} skipped: real file{}",
                if skipped == 1 { "" } else { "s" }
            ));
        }
        if self.not_planted > 0 && (self.planted > 0 || skipped > 0) {
            parts.push(format!("{} not planted", self.not_planted));
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts.join(", "))
        }
    }
}

fn companion_embedded_bait_id(decoy_id: &str) -> Option<&'static str> {
    match decoy_id {
        "discord" => Some("inner-discord"),
        "discord-ptb" => Some("inner-discord-ptb"),
        "discord-canary" => Some("inner-discord-canary"),
        _ => None,
    }
}

fn classify_decoy_file(
    path: &std::path::Path,
    manifest: &DecoyManifest,
    existing_untracked_paths: &std::collections::HashSet<String>,
    protected_leveldb_paths: &std::collections::HashSet<String>,
) -> DecoyFileKind {
    if manifest.get_by_path(path).is_some() {
        return DecoyFileKind::Planted;
    }
    let norm = path.to_string_lossy().to_ascii_lowercase();
    if existing_untracked_paths.contains(&norm) {
        DecoyFileKind::SkippedRealFile
    } else if protected_leveldb_paths.contains(&norm) {
        DecoyFileKind::SkippedLevelDb
    } else {
        DecoyFileKind::NotPlanted
    }
}

fn summarize_decoy_files(
    det: &DetectedDecoy,
    manifest: &DecoyManifest,
    existing_untracked_paths: &std::collections::HashSet<String>,
    protected_leveldb_paths: &std::collections::HashSet<String>,
) -> DecoyFileSummary {
    let mut s = DecoyFileSummary::default();
    for f in &det.resolved_files {
        match classify_decoy_file(
            &f.path,
            manifest,
            existing_untracked_paths,
            protected_leveldb_paths,
        ) {
            DecoyFileKind::Planted => s.planted += 1,
            DecoyFileKind::SkippedRealFile => s.skipped_real += 1,
            DecoyFileKind::SkippedLevelDb => s.skipped_leveldb += 1,
            DecoyFileKind::NotPlanted => s.not_planted += 1,
        }
    }
    s
}

#[derive(Debug, Clone)]
struct DecoyRow {
    detected: DetectedDecoy,
    display_name: String,
    state: DecoyState,
    file_summary: DecoyFileSummary,
    enabled: bool,
    detail_note: Option<String>,
    last_verified_local: Option<String>,
}

#[derive(Debug, Clone)]
struct RecommendedPreviewItem {
    decoy_id: String,
    display_name: String,
    to_create: Vec<PathBuf>,
    to_skip_existing: Vec<PathBuf>,
}

pub struct DecoysTab {
    base_spec: DecoySpec,
    spec_load_error: Option<String>,
    manifest: DecoyManifest,
    path_ctx: PathContext,
    rows: Vec<DecoyRow>,
    selected_id: Option<String>,
    search: String,
    show_uninstalled: bool,
    include_uninstalled_recommended: bool,
    last_verified_by_id: HashMap<String, String>,
    existing_untracked_paths: std::collections::HashSet<String>,
    protected_leveldb_paths: std::collections::HashSet<String>,
    paused_restore_ids: Vec<String>,
    last_refresh_local: String,
    recommended_preview: Option<Vec<RecommendedPreviewItem>>,
    status_message: Option<String>,
}

impl DecoysTab {
    pub fn new(config: &Config, spec: Result<DecoySpec, String>) -> Self {
        let (base_spec, spec_load_error) = match spec {
            Ok(s) => (s, None),
            Err(e) => (DecoySpec::default(), Some(e)),
        };
        let manifest = DecoyManifest::load(DECOY_MANIFEST_PATH).unwrap_or_default();
        let path_ctx = PathContext::from_system();

        let mut this = Self {
            base_spec,
            spec_load_error,
            manifest,
            path_ctx,
            rows: Vec::new(),
            selected_id: None,
            search: String::new(),
            show_uninstalled: false,
            include_uninstalled_recommended: false,
            last_verified_by_id: HashMap::new(),
            existing_untracked_paths: std::collections::HashSet::new(),
            protected_leveldb_paths: std::collections::HashSet::new(),
            paused_restore_ids: Vec::new(),
            last_refresh_local: "Never".to_string(),
            recommended_preview: None,
            status_message: None,
        };
        this.refresh(config);
        this
    }

    #[cfg(debug_assertions)]
    pub fn set_show_uninstalled(&mut self, show: bool) {
        self.show_uninstalled = show;
    }

    #[cfg(debug_assertions)]
    pub fn set_search(&mut self, query: String) {
        self.search = query;
    }

    pub fn paused_restore_ids(&self) -> &[String] {
        &self.paused_restore_ids
    }

    pub fn refresh(&mut self, config: &Config) {
        self.manifest = DecoyManifest::load(DECOY_MANIFEST_PATH).unwrap_or_default();
        // Verification is performed exclusively by fypos-daemon so fypos-ui NEVER opens or
        // hashes decoy files (avoiding self-freeze without any filename exemption).
        let status_snapshot = DecoyStatusSnapshot::load(DECOY_STATUS_PATH).unwrap_or_default();
        let restore_state = DecoyRestoreState::load(DECOY_RESTORE_STATE_PATH).unwrap_or_default();
        self.paused_restore_ids = restore_state
            .paused_ids()
            .into_iter()
            .filter(|id| !self.manifest.files_for_decoy(id).is_empty())
            .collect();
        self.existing_untracked_paths = status_snapshot
            .existing_untracked_paths
            .iter()
            .cloned()
            .collect();
        self.protected_leveldb_paths = status_snapshot
            .protected_leveldb_paths
            .iter()
            .cloned()
            .collect();
        let effective_spec = spec_with_overrides(&self.base_spec, &config.custom_decoy_paths);
        let manager = DecoyManager::new(effective_spec);
        let detected = manager.detect_all(&self.path_ctx);
        let refreshed_now = now_local_display();

        let mut rows = Vec::with_capacity(detected.len());
        for det in detected {
            let tracked = self.manifest.files_for_decoy(&det.id);
            let file_summary = summarize_decoy_files(
                &det,
                &self.manifest,
                &self.existing_untracked_paths,
                &self.protected_leveldb_paths,
            );
            let (state, detail_note, last_verified_local) = if tracked.is_empty() {
                if file_summary.is_all_protected() {
                    (
                        DecoyState::Protected,
                        file_summary.summary_text(),
                        self.last_verified_by_id.get(&det.id).cloned(),
                    )
                } else {
                    let note = if file_summary.total_skipped() > 0 {
                        file_summary.summary_text()
                    } else {
                        None
                    };
                    (
                        DecoyState::NotSet,
                        note,
                        self.last_verified_by_id.get(&det.id).cloned(),
                    )
                }
            } else if let Some(st) = status_snapshot.entries.get(&det.id) {
                let local_ts = format_utc_iso_as_local(&st.verified_at);
                self.last_verified_by_id
                    .insert(det.id.clone(), local_ts.clone());
                if st.modified > 0 || st.missing > 0 {
                    (
                        DecoyState::Tampered,
                        Some(format!(
                            "{} ok, {} modified, {} missing",
                            st.verified, st.modified, st.missing
                        )),
                        Some(local_ts),
                    )
                } else if st.verified < det.resolved_files.len() {
                    let note = if file_summary.total_skipped() > 0 {
                        file_summary.summary_text()
                    } else {
                        Some(format!(
                            "{}/{} files armed",
                            st.verified,
                            det.resolved_files.len()
                        ))
                    };
                    (DecoyState::Partial, note, Some(local_ts))
                } else {
                    (DecoyState::Armed, None, Some(local_ts))
                }
            } else {
                // Armed in manifest, waiting for daemon to publish decoy_status.json.
                (
                    DecoyState::Armed,
                    Some("Awaiting daemon verification".to_string()),
                    self.last_verified_by_id.get(&det.id).cloned(),
                )
            };

            let display_name = display_name_for_decoy(&det.id);
            let enabled = !tracked.is_empty();
            rows.push(DecoyRow {
                detected: det,
                display_name,
                state,
                file_summary,
                enabled,
                detail_note,
                last_verified_local,
            });
        }

        if self.selected_id.is_none() {
            self.selected_id = rows.first().map(|r| r.detected.id.clone());
        }
        self.rows = rows;
        self.last_refresh_local = refreshed_now;
    }

    fn make_command_envelope(command: DecoyCommand, config: &Config) -> DecoyCommandEnvelope {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        DecoyCommandEnvelope {
            id: format!("{}-{nonce}", std::process::id()),
            command,
            custom_decoy_paths: config.custom_decoy_paths.clone(),
        }
    }

    fn build_recommended_preview(&self) -> Vec<RecommendedPreviewItem> {
        let mut items = Vec::new();
        for row in &self.rows {
            if row.state == DecoyState::Armed {
                continue;
            }
            if !is_recommended_eligible(
                row.detected.default,
                &row.detected.category,
                row.detected.is_embedded,
                row.detected.is_app_installed,
                self.include_uninstalled_recommended,
            ) {
                continue;
            }

            let mut to_create = Vec::new();
            let mut to_skip_existing = Vec::new();
            for file in &row.detected.resolved_files {
                let norm = file.path.to_string_lossy().to_ascii_lowercase();
                if self.manifest.get_by_path(&file.path).is_some() {
                    continue;
                }
                // Check daemon-reported existing real files & protected LevelDB paths.
                if self.existing_untracked_paths.contains(&norm)
                    || self.protected_leveldb_paths.contains(&norm)
                {
                    to_skip_existing.push(file.path.clone());
                } else {
                    to_create.push(file.path.clone());
                }
            }
            if !to_create.is_empty() || !to_skip_existing.is_empty() {
                items.push(RecommendedPreviewItem {
                    decoy_id: row.detected.id.clone(),
                    display_name: row.display_name.clone(),
                    to_create,
                    to_skip_existing,
                });
            }
        }
        items
    }

    fn arm_recommended(&mut self, config: &Config) {
        let Some(preview) = self.recommended_preview.take() else {
            return;
        };
        let decoy_ids: Vec<String> = preview.into_iter().map(|i| i.decoy_id).collect();
        let env = Self::make_command_envelope(DecoyCommand::ArmRecommended { decoy_ids }, config);
        match crate::elevated::run_decoy_command_elevated(&env) {
            Ok(()) => {
                self.status_message = Some(
                    "Armed recommended decoys via daemon (existing real files are never overwritten)."
                        .to_string(),
                );
            }
            Err(err) => {
                self.status_message = Some(format!("Arm recommended failed: {err:#}"));
            }
        }
        self.refresh(config);
    }

    fn plant(&mut self, decoy_id: &str, config: &Config) {
        let env = Self::make_command_envelope(
            DecoyCommand::Plant {
                decoy_id: decoy_id.to_string(),
            },
            config,
        );
        match crate::elevated::run_decoy_command_elevated(&env) {
            Ok(()) => {
                self.status_message = Some(format!(
                    "Armed '{}' via daemon.",
                    display_name_for_decoy(decoy_id)
                ));
            }
            Err(err) => {
                self.status_message = Some(format!("Arm failed for '{decoy_id}': {err:#}"));
            }
        }
        self.refresh(config);
    }

    fn remove(&mut self, decoy_id: &str, config: &Config, force: bool) {
        let env = Self::make_command_envelope(
            DecoyCommand::Remove {
                decoy_id: decoy_id.to_string(),
                force,
            },
            config,
        );
        match crate::elevated::run_decoy_command_elevated(&env) {
            Ok(()) => {
                self.status_message = Some(format!(
                    "Removed '{}' via daemon.",
                    display_name_for_decoy(decoy_id)
                ));
            }
            Err(err) => {
                self.status_message = Some(format!("Remove failed for '{decoy_id}': {err:#}"));
            }
        }
        self.refresh(config);
    }

    pub fn ui(
        &mut self,
        ui: &mut egui::Ui,
        config: &mut Config,
        icons: &mut IconCache,
        save_config: &mut bool,
    ) {
        if let Some(err) = &self.spec_load_error {
            card_frame().show(ui, |ui| {
                ui.label(
                    RichText::new(format!("Could not load specs/decoys.toml: {err}")).color(BAD_FG),
                );
            });
            ui.add_space(8.0_f32);
        }

        // Ask the user on screen when a decoy was deleted 3 times today and auto-restore paused.
        let mut restore_keep_id: Option<String> = None;
        let mut restore_disarm_id: Option<String> = None;
        for paused_id in &self.paused_restore_ids {
            let name = display_name_for_decoy(paused_id);
            card_frame().show(ui, |ui| {
                crate::theme::row_centered_wrapped(ui, |ui| {
                    badge(ui, "Action needed", WARN_FG, WARN_BG);
                    ui.label(
                        RichText::new(format!(
                            "{name} was deleted 3 times today, so FYPOS stopped restoring it. Keep it armed or disarm it?"
                        ))
                        .color(TEXT_PRIMARY),
                    );
                });
                ui.add_space(6.0_f32);
                ui.horizontal_wrapped(|ui| {
                    if primary_teal_button(ui, "Restore & keep armed").clicked() {
                        restore_keep_id = Some(paused_id.clone());
                    }
                    if ui.button("Disarm").clicked() {
                        restore_disarm_id = Some(paused_id.clone());
                    }
                });
            });
            ui.add_space(8.0_f32);
        }
        if let Some(id) = restore_keep_id {
            let env = Self::make_command_envelope(
                DecoyCommand::ResetRestoreAndPlant {
                    decoy_id: id.clone(),
                },
                config,
            );
            match crate::elevated::run_decoy_command_elevated(&env) {
                Ok(()) => {
                    self.status_message = Some(format!(
                        "Restored '{}' and resumed auto-restore.",
                        display_name_for_decoy(&id)
                    ));
                }
                Err(err) => {
                    self.status_message = Some(format!("Restore failed for '{id}': {err:#}"));
                }
            }
            self.refresh(config);
        } else if let Some(id) = restore_disarm_id {
            self.remove(&id, config, false);
        }

        // Top toolbar: Arm recommended, search, show uninstalled toggle.
        let pending_rec_count = self
            .build_recommended_preview()
            .into_iter()
            .filter(|item| !item.to_create.is_empty())
            .count();
        let mut open_preview = false;
        let mut confirm_preview = false;
        crate::theme::row_centered_wrapped(ui, |ui| {
            let rec_resp = if pending_rec_count > 0 {
                primary_teal_button(ui, &format!("Arm recommended ({pending_rec_count})"))
            } else {
                outline_teal_button(ui, "Recommended armed")
            };
            if rec_resp.clicked() {
                open_preview = true;
            }
            ui.separator();
            ui.label(RichText::new("Search:").color(TEXT_MUTED));
            ui.add(
                egui::TextEdit::singleline(&mut self.search)
                    .desired_width(190.0_f32)
                    .hint_text("Filter decoys..."),
            );
            ui.checkbox(&mut self.show_uninstalled, "Show uninstalled apps");
        });
        if open_preview {
            self.recommended_preview = Some(self.build_recommended_preview());
        }
        ui.add_space(8.0_f32);

        // Non-overwriting preview card for Arm recommended.
        let mut cancel_preview = false;
        let mut rebuild_preview = false;
        if let Some(preview) = &self.recommended_preview {
            let total_create: usize = preview.iter().map(|i| i.to_create.len()).sum();
            let total_skip: usize = preview.iter().map(|i| i.to_skip_existing.len()).sum();
            card_frame().show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Preview: Arm Recommended").strong());
                    badge(ui, &format!("{total_create} new file(s)"), OK_FG, OK_BG);
                    if total_skip > 0 {
                        badge(
                            ui,
                            &format!("{total_skip} skipped (real files protected)"),
                            WARN_FG,
                            WARN_BG,
                        );
                    }
                });
                ui.label(
                    RichText::new("Existing files not planted by FYPOS are NEVER overwritten.")
                        .color(TEXT_MUTED),
                );
                if ui
                    .checkbox(
                        &mut self.include_uninstalled_recommended,
                        "Also create honeypot folders for uninstalled apps",
                    )
                    .changed()
                {
                    rebuild_preview = true;
                }
                ui.add_space(4.0_f32);
                ScrollArea::vertical()
                    .id_salt("recommended_preview_scroll")
                    .max_height(150.0_f32)
                    .show(ui, |ui| {
                        ui.vertical(|ui| {
                            if preview.is_empty() {
                                ui.label(
                                    RichText::new(
                                        "All recommended decoys for this scope are already armed.",
                                    )
                                    .color(OK_FG),
                                );
                            }
                            for item in preview {
                                ui.label(RichText::new(&item.display_name).strong());
                                for p in &item.to_create {
                                    ui.label(
                                        RichText::new(format!("  + {}", p.display()))
                                            .color(OK_FG)
                                            .monospace(),
                                    );
                                }
                                for p in &item.to_skip_existing {
                                    ui.label(
                                        RichText::new(format!(
                                            "  ~ SKIP (exists): {}",
                                            p.display()
                                        ))
                                        .color(WARN_FG)
                                        .monospace(),
                                    );
                                }
                            }
                        });
                    });
                ui.add_space(6.0_f32);
                ui.horizontal(|ui| {
                    if total_create > 0 && ui.button("Confirm & Arm").clicked() {
                        confirm_preview = true;
                    }
                    if ui.button("Cancel").clicked() {
                        cancel_preview = true;
                    }
                });
            });
            ui.add_space(8.0_f32);
        }
        if rebuild_preview {
            self.recommended_preview = Some(self.build_recommended_preview());
        }
        if cancel_preview {
            self.recommended_preview = None;
        }
        if confirm_preview {
            self.arm_recommended(config);
        }

        let armed_count = self
            .rows
            .iter()
            .filter(|r| matches!(r.state, DecoyState::Armed | DecoyState::Partial))
            .count();
        let tampered_count = self
            .rows
            .iter()
            .filter(|r| r.state == DecoyState::Tampered)
            .count();
        let total_count = self.rows.len();

        let mut pending_toggle: Option<(String, bool)> = None;
        let mut pending_plant: Option<String> = None;
        let mut pending_remove: Option<(String, bool)> = None;
        let mut pending_override: Option<(String, Option<String>)> = None;
        let mut do_refresh = false;

        let search_lower = self.search.trim().to_ascii_lowercase();
        let card_chrome_w = 38.0_f32; // Margin::same(18.0) * 2 + Stroke(1.0) * 2
        let card_chrome_h = 38.0_f32;
        let total_w = ui.available_width().max(240.0_f32);
        let bottom_bar_reserve = 72.0_f32;
        let available_h = (ui.available_height() - bottom_bar_reserve).max(200.0_f32);
        let col_gap = 12.0_f32;
        let stacked = total_w < 780.0_f32;

        // Precompute filtered & categorized rows once.
        let mut by_category: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (idx, row) in self.rows.iter().enumerate() {
            let is_standalone =
                row.detected.category == "Files" || row.detected.category == "Credentials";
            let visible_by_install = self.show_uninstalled
                || is_standalone
                || row.detected.is_app_installed
                || row.state != DecoyState::NotSet
                || !search_lower.is_empty();
            if !visible_by_install {
                continue;
            }
            if !search_lower.is_empty() {
                let hit = row
                    .display_name
                    .to_ascii_lowercase()
                    .contains(&search_lower)
                    || row.detected.id.to_ascii_lowercase().contains(&search_lower)
                    || row
                        .detected
                        .category
                        .to_ascii_lowercase()
                        .contains(&search_lower)
                    || row.detected.resolved_files.iter().any(|f| {
                        f.path
                            .to_string_lossy()
                            .to_ascii_lowercase()
                            .contains(&search_lower)
                    });
                if !hit {
                    continue;
                }
            }
            by_category
                .entry(row.detected.category.clone())
                .or_default()
                .push(idx);
        }

        let render_list = |this: &mut Self,
                           icons: &mut IconCache,
                           pending_toggle: &mut Option<(String, bool)>,
                           ui: &mut egui::Ui,
                           panel_w: f32,
                           max_scroll_h: f32| {
            let inner_w = (panel_w - card_chrome_w).max(160.0_f32);
            card_frame().show(ui, |ui| {
                ui.set_width(inner_w);
                ui.set_max_width(inner_w);
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Decoys & Detected Apps").strong());
                    ui.label(RichText::new(format!("({total_count} total)")).color(TEXT_MUTED));
                });
                ui.add_space(6.0_f32);
                ui.separator();
                ui.add_space(4.0_f32);

                ScrollArea::vertical()
                    .id_salt("decoys_list_scroll")
                    .auto_shrink([false, stacked])
                    .max_height(max_scroll_h.max(120.0_f32))
                    .show(ui, |ui| {
                        ui.vertical(|ui| {
                            if by_category.is_empty() {
                                ui.label(
                                    RichText::new("No decoys match the current filter.")
                                        .color(TEXT_MUTED),
                                );
                                return;
                            }

                            let row_w = (ui.available_width() - 8.0_f32).max(160.0_f32);
                            for (category, indices) in &by_category {
                                egui::CollapsingHeader::new(
                                    RichText::new(format!("{category} ({})", indices.len()))
                                        .strong(),
                                )
                                .default_open(true)
                                .show(ui, |ui| {
                                    for &idx in indices {
                                        let row = &mut this.rows[idx];
                                        let is_selected =
                                            this.selected_id.as_deref() == Some(&row.detected.id);
                                        let row_h = 40.0_f32;
                                        let (row_rect, _) = ui.allocate_exact_size(
                                            egui::vec2(row_w, row_h),
                                            egui::Sense::hover(),
                                        );
                                        let cy = row_rect.center().y;

                                        let row_stroke = if is_selected {
                                            Stroke::new(1.0_f32, ACCENT)
                                        } else {
                                            Stroke::new(1.0_f32, BORDER)
                                        };
                                        let row_fill = if is_selected {
                                            egui::Color32::from_rgb(16, 22, 32)
                                        } else {
                                            SURFACE
                                        };
                                        ui.painter().rect(
                                            row_rect,
                                            egui::Rounding::same(4.0_f32),
                                            row_fill,
                                            row_stroke,
                                        );

                                        // 1. Toggle switch centered on cy.
                                        let toggle_size = egui::vec2(36.0_f32, 18.0_f32);
                                        let toggle_rect = egui::Rect::from_min_size(
                                            egui::pos2(
                                                row_rect.left() + 10.0_f32,
                                                cy - toggle_size.y * 0.5_f32,
                                            ),
                                            toggle_size,
                                        );
                                        let toggle_id = ui
                                            .make_persistent_id(("decoy_toggle", &row.detected.id));
                                        if toggle_switch_at(
                                            ui,
                                            toggle_rect,
                                            toggle_id,
                                            &mut row.enabled,
                                        ) {
                                            *pending_toggle =
                                                Some((row.detected.id.clone(), row.enabled));
                                        }

                                        // 2. Row select hit target (everything right of the toggle).
                                        let select_rect = egui::Rect::from_min_max(
                                            egui::pos2(
                                                toggle_rect.right() + 4.0_f32,
                                                row_rect.top(),
                                            ),
                                            row_rect.max,
                                        );
                                        let select_id = ui
                                            .make_persistent_id(("decoy_select", &row.detected.id));
                                        let select_resp = ui.interact(
                                            select_rect,
                                            select_id,
                                            egui::Sense::click(),
                                        );
                                        if select_resp.clicked() {
                                            this.selected_id = Some(row.detected.id.clone());
                                        }

                                        // 3. 24px icon centered on cy.
                                        let icon_center = egui::pos2(
                                            toggle_rect.right()
                                                + 12.0_f32
                                                + ICON_DISPLAY_PX * 0.5_f32,
                                            cy,
                                        );
                                        icons.paint_centered(
                                            ui,
                                            icon_center,
                                            &row.detected.id,
                                            Some(&row.detected.category),
                                            TEXT_MUTED,
                                        );

                                        // 4. Status badge right-aligned and centered on cy.
                                        let (fg, bg) = row.state.colors();
                                        let badge_right_x = row_rect.right() - 10.0_f32;
                                        let badge_font = egui::FontId::new(
                                            12.0_f32,
                                            crate::theme::inter_semi_family(),
                                        );
                                        let badge_galley_w = ui
                                            .painter()
                                            .layout_no_wrap(
                                                row.state.label().to_string(),
                                                badge_font,
                                                fg,
                                            )
                                            .size()
                                            .x
                                            + 16.0_f32;
                                        paint_badge_right_centered(
                                            ui,
                                            badge_right_x,
                                            cy,
                                            row.state.label(),
                                            fg,
                                            bg,
                                        );

                                        // 5. Display name left-aligned and centered on cy (clipped
                                        // cleanly before badge if row is narrow).
                                        let name_left =
                                            icon_center.x + ICON_DISPLAY_PX * 0.5_f32 + 12.0_f32;
                                        let name_right = (badge_right_x - badge_galley_w - 8.0_f32)
                                            .max(name_left);
                                        let name_font = egui::FontId::new(
                                            14.0_f32,
                                            if row.detected.is_app_installed {
                                                crate::theme::inter_semi_family()
                                            } else {
                                                egui::FontFamily::Proportional
                                            },
                                        );
                                        let name_col = if is_selected {
                                            TEXT_PRIMARY
                                        } else {
                                            egui::Color32::from_rgb(220, 228, 244)
                                        };
                                        let mut job = egui::text::LayoutJob::simple_singleline(
                                            row.display_name.clone(),
                                            name_font,
                                            name_col,
                                        );
                                        job.wrap = egui::text::TextWrapping {
                                            max_width: (name_right - name_left).max(0.0_f32),
                                            max_rows: 1,
                                            break_anywhere: false,
                                            overflow_character: Some('…'),
                                        };
                                        let name_galley = ui.painter().layout_job(job);
                                        let name_pos = egui::pos2(
                                            name_left,
                                            cy - name_galley.size().y * 0.5_f32,
                                        );
                                        ui.painter().galley(name_pos, name_galley, name_col);

                                        ui.add_space(4.0_f32);
                                    }
                                });
                                ui.add_space(4.0_f32);
                            }
                        });
                    });
            });
        };

        let render_inspector = |this: &Self,
                                icons: &mut IconCache,
                                pending_plant: &mut Option<String>,
                                pending_remove: &mut Option<(String, bool)>,
                                pending_override: &mut Option<(String, Option<String>)>,
                                ui: &mut egui::Ui,
                                panel_w: f32,
                                max_paths_h: f32| {
            let inner_w = (panel_w - card_chrome_w).max(160.0_f32);
            card_frame().show(ui, |ui| {
                ui.set_width(inner_w);
                ui.set_max_width(inner_w);
                ui.label(RichText::new("Inspector").strong());
                ui.add_space(6.0_f32);
                ui.separator();
                ui.add_space(8.0_f32);

                let selected = this
                    .selected_id
                    .as_deref()
                    .and_then(|id| this.rows.iter().find(|r| r.detected.id == id));

                let Some(row) = selected else {
                    ui.label(RichText::new("Select a decoy from the list.").color(TEXT_MUTED));
                    return;
                };

                // Header row with icon, title, and badge(s) centered on one line.
                let hdr_w = ui.available_width();
                let (hdr_rect, _) =
                    ui.allocate_exact_size(egui::vec2(hdr_w, 30.0_f32), egui::Sense::hover());
                let hcy = hdr_rect.center().y;
                let mut cursor_x = hdr_rect.left();
                let icon_c = egui::pos2(cursor_x + ICON_DISPLAY_PX * 0.5_f32, hcy);
                icons.paint_centered(
                    ui,
                    icon_c,
                    &row.detected.id,
                    Some(&row.detected.category),
                    TEXT_MUTED,
                );
                cursor_x += ICON_DISPLAY_PX + 10.0_f32;
                let title_font = egui::FontId::new(19.0_f32, crate::theme::heading_family());
                let title_galley =
                    ui.painter()
                        .layout_no_wrap(row.display_name.clone(), title_font, TEXT_PRIMARY);
                ui.painter().galley(
                    egui::pos2(cursor_x, hcy - title_galley.size().y * 0.5_f32),
                    title_galley.clone(),
                    TEXT_PRIMARY,
                );
                cursor_x += title_galley.size().x + 10.0_f32;
                let (fg, bg) = row.state.colors();
                let b_font = egui::FontId::new(12.0_f32, crate::theme::inter_semi_family());
                let b_w = ui
                    .painter()
                    .layout_no_wrap(row.state.label().to_string(), b_font.clone(), fg)
                    .size()
                    .x
                    + 16.0_f32;
                if cursor_x + b_w <= hdr_rect.right() {
                    paint_badge_right_centered(ui, cursor_x + b_w, hcy, row.state.label(), fg, bg);
                    cursor_x += b_w + 6.0_f32;
                }
                if row.detected.is_app_installed {
                    let d_w = ui
                        .painter()
                        .layout_no_wrap("detected".to_string(), b_font, OK_FG)
                        .size()
                        .x
                        + 16.0_f32;
                    if cursor_x + d_w <= hdr_rect.right() {
                        paint_badge_right_centered(
                            ui,
                            cursor_x + d_w,
                            hcy,
                            "detected",
                            OK_FG,
                            OK_BG,
                        );
                    }
                }

                ui.add_space(4.0_f32);
                ui.label(
                    RichText::new(format!("ID: {}", row.detected.id))
                        .color(TEXT_MUTED)
                        .monospace(),
                );

                if let Some(note) = &row.detail_note {
                    ui.add_space(2.0_f32);
                    ui.add(egui::Label::new(RichText::new(note).color(WARN_FG)).wrap());
                }

                ui.add_space(10.0_f32);
                egui::Grid::new("decoy_inspector_grid")
                    .num_columns(2)
                    .spacing([12.0_f32, 6.0_f32])
                    .show(ui, |ui| {
                        ui.label(RichText::new("Category").color(TEXT_MUTED));
                        ui.label(&row.detected.category);
                        ui.end_row();

                        ui.label(RichText::new("Kind").color(TEXT_MUTED));
                        ui.label(&row.detected.kind);
                        ui.end_row();

                        ui.label(RichText::new("Last Verified").color(TEXT_MUTED));
                        let verified_label = row
                            .last_verified_local
                            .as_deref()
                            .unwrap_or("Not yet verified");
                        ui.add(egui::Label::new(RichText::new(verified_label).monospace()).wrap());
                        ui.end_row();

                        ui.label(RichText::new("Location").color(TEXT_MUTED));
                        crate::theme::row_centered_wrapped(ui, |ui| {
                            if let Some(custom) = config.custom_decoy_paths.get(&row.detected.id) {
                                ui.add(egui::Label::new(RichText::new(custom).monospace()).wrap());
                                if ui.button("Reset").clicked() {
                                    *pending_override = Some((row.detected.id.clone(), None));
                                }
                            } else {
                                ui.label(RichText::new("Auto-detected").color(TEXT_MUTED));
                            }
                            if ui.button("Browse...").clicked() {
                                if let Some(folder) = rfd::FileDialog::new().pick_folder() {
                                    *pending_override = Some((
                                        row.detected.id.clone(),
                                        Some(folder.to_string_lossy().to_string()),
                                    ));
                                }
                            }
                        });
                        ui.end_row();
                    });

                ui.add_space(10.0_f32);
                ui.label(RichText::new("Exact Path(s) on Disk").color(TEXT_MUTED));
                ui.add_space(4.0_f32);
                ScrollArea::vertical()
                    .id_salt("decoy_paths_scroll")
                    .max_height(max_paths_h.max(72.0_f32))
                    .show(ui, |ui| {
                        for file in &row.detected.resolved_files {
                            let kind = classify_decoy_file(
                                &file.path,
                                &this.manifest,
                                &this.existing_untracked_paths,
                                &this.protected_leveldb_paths,
                            );
                            let path_str = file.path.to_string_lossy();
                            ui.horizontal_wrapped(|ui| {
                                match kind {
                                    DecoyFileKind::Planted => {
                                        badge(ui, "planted", OK_FG, OK_BG);
                                    }
                                    DecoyFileKind::SkippedRealFile => {
                                        badge(ui, "skipped: real file", WARN_FG, WARN_BG);
                                    }
                                    DecoyFileKind::SkippedLevelDb => {
                                        badge(ui, "skipped: LevelDB file", WARN_FG, WARN_BG);
                                    }
                                    DecoyFileKind::NotPlanted => {
                                        badge(ui, "not planted", NEUTRAL_FG, NEUTRAL_BG);
                                    }
                                }
                                let col = match kind {
                                    DecoyFileKind::Planted => TEXT_PRIMARY,
                                    DecoyFileKind::SkippedRealFile
                                    | DecoyFileKind::SkippedLevelDb => WARN_FG,
                                    DecoyFileKind::NotPlanted => TEXT_MUTED,
                                };
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(path_str.as_ref()).monospace().color(col),
                                    )
                                    .wrap(),
                                );
                            });
                            ui.add_space(2.0_f32);
                        }
                    });

                ui.add_space(12.0_f32);
                // Only show valid actions for the decoy's current state.
                // Never offer "Arm" / "Arm missing" when all remaining paths are real/protected files.
                ui.horizontal_wrapped(|ui| match row.state {
                    DecoyState::NotSet => {
                        if ui.button("Arm").clicked() {
                            *pending_plant = Some(row.detected.id.clone());
                        }
                    }
                    DecoyState::Protected => {}
                    DecoyState::Armed => {
                        if ui.button("Remove").clicked() {
                            *pending_remove = Some((row.detected.id.clone(), false));
                        }
                    }
                    DecoyState::Partial => {
                        if row.file_summary.can_arm_missing() {
                            if ui.button("Arm missing").clicked() {
                                *pending_plant = Some(row.detected.id.clone());
                            }
                        }
                        if ui.button("Remove").clicked() {
                            *pending_remove = Some((row.detected.id.clone(), false));
                        }
                    }
                    DecoyState::Tampered => {
                        if ui.button("Replant").clicked() {
                            *pending_plant = Some(row.detected.id.clone());
                        }
                        if ui.button("Remove").clicked() {
                            *pending_remove = Some((row.detected.id.clone(), false));
                        }
                        if ui
                            .button(RichText::new("Force Remove").color(BAD_FG))
                            .clicked()
                        {
                            *pending_remove = Some((row.detected.id.clone(), true));
                        }
                    }
                });

                if row.state == DecoyState::Protected
                    || (row.state == DecoyState::Partial
                        && !row.file_summary.can_arm_missing()
                        && row.file_summary.total_skipped() > 0)
                {
                    ui.add_space(6.0_f32);
                    ui.add(
                        egui::Label::new(
                            RichText::new(
                                "All remaining paths are existing real files or LevelDB-managed files and were left untouched.",
                            )
                            .color(TEXT_MUTED),
                        )
                        .wrap(),
                    );
                }

                // Offer optional experimental embedded bait for partial/protected Discord decoys.
                if matches!(row.state, DecoyState::Partial | DecoyState::Protected)
                    && row.file_summary.total_skipped() > 0
                {
                    if let Some(bait_id) = companion_embedded_bait_id(&row.detected.id) {
                        if let Some(bait_row) =
                            this.rows.iter().find(|r| r.detected.id == bait_id)
                        {
                            ui.add_space(10.0_f32);
                            egui::Frame::none()
                                .fill(crate::theme::BG)
                                .stroke(Stroke::new(1.0_f32, BORDER))
                                .rounding(egui::Rounding::same(6.0_f32))
                                .inner_margin(egui::Margin::same(12.0_f32))
                                .show(ui, |ui| {
                                    crate::theme::row_centered_wrapped(ui, |ui| {
                                        badge(ui, "Experimental", WARN_FG, WARN_BG);
                                        ui.label(
                                            RichText::new("Embedded bait").strong(),
                                        );
                                    });
                                    ui.add_space(4.0_f32);
                                    if bait_row.state == DecoyState::NotSet {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(
                                                    "Experimental: adds a decoy file inside Discord's own data folder.",
                                                )
                                                .color(TEXT_MUTED),
                                            )
                                            .wrap(),
                                        );
                                        ui.add_space(6.0_f32);
                                        if ui.button("Add embedded bait").clicked() {
                                            *pending_plant = Some(bait_id.to_string());
                                        }
                                    } else {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(
                                                    "Embedded bait is armed inside Discord's data folder.",
                                                )
                                                .color(OK_FG),
                                            )
                                            .wrap(),
                                        );
                                        ui.add_space(6.0_f32);
                                        if ui.button("Remove embedded bait").clicked() {
                                            *pending_remove = Some((bait_id.to_string(), false));
                                        }
                                    }
                                });
                        }
                    }
                }

                if let Some(msg) = &this.status_message {
                    ui.add_space(8.0_f32);
                    ui.add(egui::Label::new(RichText::new(msg).color(TEXT_MUTED)).wrap());
                }
            });
        };

        if stacked {
            ScrollArea::vertical()
                .id_salt("decoys_stacked_scroll")
                .auto_shrink([false, false])
                .max_height(available_h)
                .show(ui, |ui| {
                    let full_w = ui.available_width().max(200.0_f32);
                    render_list(self, icons, &mut pending_toggle, ui, full_w, 260.0_f32);
                    ui.add_space(10.0_f32);
                    render_inspector(
                        self,
                        icons,
                        &mut pending_plant,
                        &mut pending_remove,
                        &mut pending_override,
                        ui,
                        full_w,
                        160.0_f32,
                    );
                });
        } else {
            let left_w = ((total_w - col_gap) * 0.54_f32).floor();
            let right_w = (total_w - left_w - col_gap).max(200.0_f32);
            let list_scroll_h = (available_h - card_chrome_h - 40.0_f32).max(120.0_f32);
            let insp_paths_h = (available_h - card_chrome_h - 245.0_f32).max(80.0_f32);

            ui.horizontal_top(|ui| {
                ui.allocate_ui_with_layout(
                    egui::vec2(left_w, available_h),
                    egui::Layout::top_down(egui::Align::LEFT),
                    |ui| {
                        render_list(self, icons, &mut pending_toggle, ui, left_w, list_scroll_h);
                    },
                );
                ui.add_space(col_gap);
                ui.allocate_ui_with_layout(
                    egui::vec2(right_w, available_h),
                    egui::Layout::top_down(egui::Align::LEFT),
                    |ui| {
                        ScrollArea::vertical()
                            .id_salt("decoy_inspector_scroll")
                            .auto_shrink([false, true])
                            .max_height(available_h)
                            .show(ui, |ui| {
                                render_inspector(
                                    self,
                                    icons,
                                    &mut pending_plant,
                                    &mut pending_remove,
                                    &mut pending_override,
                                    ui,
                                    right_w,
                                    insp_paths_h,
                                );
                            });
                    },
                );
            });
        }

        ui.add_space(8.0_f32);

        // Bottom health-check bar.
        let bar_inner_w = (total_w - card_chrome_w).max(160.0_f32);
        card_frame().show(ui, |ui| {
            ui.set_width(bar_inner_w);
            ui.set_max_width(bar_inner_w);
            crate::theme::row_centered_wrapped(ui, |ui| {
                let (fg, bg) = if tampered_count > 0 {
                    (BAD_FG, BAD_BG)
                } else if armed_count > 0 {
                    (OK_FG, OK_BG)
                } else {
                    (NEUTRAL_FG, NEUTRAL_BG)
                };
                badge(ui, &format!("{armed_count} / {total_count} armed"), fg, bg);
                if tampered_count > 0 {
                    badge(ui, &format!("{tampered_count} tampered"), BAD_FG, BAD_BG);
                }
                ui.label(
                    RichText::new(format!("Refreshed {}", self.last_refresh_local))
                        .color(TEXT_MUTED),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Refresh").clicked() {
                        do_refresh = true;
                    }
                });
            });
        });

        if let Some((id, enable)) = pending_toggle {
            if enable {
                self.plant(&id, config);
            } else {
                self.remove(&id, config, false);
            }
        }
        if let Some(id) = pending_plant {
            self.plant(&id, config);
        }
        if let Some((id, force)) = pending_remove {
            self.remove(&id, config, force);
        }
        if let Some((id, maybe_path)) = pending_override {
            match maybe_path {
                Some(p) => {
                    config.custom_decoy_paths.insert(id, p);
                }
                None => {
                    config.custom_decoy_paths.remove(&id);
                }
            }
            *save_config = true;
            self.refresh(config);
        }
        if do_refresh {
            self.refresh(config);
        }
    }
}

fn spec_with_overrides(base: &DecoySpec, overrides: &BTreeMap<String, String>) -> DecoySpec {
    if overrides.is_empty() {
        return base.clone();
    }
    let mut spec = base.clone();
    for entry in &mut spec.decoys {
        if let Some(custom) = overrides.get(&entry.id) {
            if entry.root.is_some() {
                entry.root = Some(custom.clone());
            }
            if entry.user_data.is_some() {
                entry.user_data = Some(custom.clone());
            }
            if entry.inside.is_some() {
                entry.inside = Some(custom.clone());
            }
            if entry.within.is_some() {
                entry.within = Some(custom.clone());
            }
            if entry.root.is_none()
                && entry.user_data.is_none()
                && entry.inside.is_none()
                && entry.within.is_none()
                && !entry.files.is_empty()
            {
                let file_name = std::path::Path::new(&entry.files[0].path)
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "passwords.txt".to_string());
                entry.files[0].path = format!("{custom}\\{file_name}");
            }
        }
    }
    spec
}

/// Decide whether a decoy belongs in the "Arm recommended" preview.
///
/// By default (`include_uninstalled = false`), only generic credential/file lures
/// (`Files` / `Credentials`) and detected/installed apps are queued.
/// Uninstalled app honeypots are included only when explicitly opted in.
fn is_recommended_eligible(
    is_default: bool,
    category: &str,
    is_embedded: bool,
    is_app_installed: bool,
    include_uninstalled: bool,
) -> bool {
    // Embedded/experimental bait is never added via "Arm recommended".
    if is_embedded {
        return false;
    }
    let is_generic_lure = category == "Files" || category == "Credentials";
    if is_generic_lure {
        return true;
    }
    if !is_default {
        return false;
    }
    is_app_installed || include_uninstalled
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recommended_scope_excludes_uninstalled_and_embedded_bait() {
        // Generic credential/file lures always included (including SSH, AWS, Git, Desktop/Docs).
        assert!(is_recommended_eligible(true, "Files", false, false, false));
        assert!(is_recommended_eligible(
            true,
            "Credentials",
            false,
            false,
            false
        ));
        assert!(is_recommended_eligible(
            false,
            "Credentials",
            false,
            false,
            false
        ));

        // Uninstalled apps (e.g. Exodus, Electrum, Atomic, Telegram) excluded by default.
        assert!(!is_recommended_eligible(
            true, "Wallets", false, false, false
        ));
        assert!(!is_recommended_eligible(true, "Apps", false, false, false));
        assert!(!is_recommended_eligible(
            true, "Browsers", false, false, false
        ));

        // Installed apps included by default.
        assert!(is_recommended_eligible(true, "Apps", false, true, false));
        assert!(is_recommended_eligible(
            true, "Browsers", false, true, false
        ));

        // Embedded bait is NEVER included in "Arm recommended" (even installed or opt-in).
        assert!(!is_recommended_eligible(true, "Apps", true, true, false));
        assert!(!is_recommended_eligible(true, "Apps", true, true, true));
        assert!(!is_recommended_eligible(
            true, "Browsers", true, true, false
        ));
        assert!(!is_recommended_eligible(
            true, "Browsers", true, false, true
        ));

        // Opt-in checkbox includes non-embedded uninstalled honeypots.
        assert!(is_recommended_eligible(true, "Wallets", false, false, true));
        assert!(is_recommended_eligible(true, "Apps", false, false, true));
    }

    #[test]
    fn decoy_file_summary_reports_skipped_real_files_and_gates_arm_missing() {
        let mut manifest = DecoyManifest::default();
        manifest.insert(fypos_core::PlantedFile {
            decoy_id: "discord".to_string(),
            role: "discord-ldb".to_string(),
            path: r"C:\Users\Alice\AppData\Roaming\discord\Local Storage\leveldb\000005.ldb"
                .to_string(),
            sha256: "abc".to_string(),
            planted_at: "2026-12-28T00:00:00Z".to_string(),
        });
        let mut existing = std::collections::HashSet::new();
        existing.insert(
            r"c:\users\alice\appdata\roaming\discord\local storage\leveldb\current".to_string(),
        );
        existing.insert(
            r"c:\users\alice\appdata\roaming\discord\local storage\leveldb\lock".to_string(),
        );
        existing.insert(r"c:\users\alice\appdata\roaming\discord\local state".to_string());

        let det = DetectedDecoy {
            id: "discord".to_string(),
            category: "Apps".to_string(),
            kind: "decoy".to_string(),
            default: true,
            is_embedded: false,
            installed_markers: vec![],
            installed_hosts: vec![],
            steam_path: None,
            is_app_installed: true,
            resolved_files: vec![
                fypos_core::decoys::ResolvedDecoyFile {
                    role: "discord-ldb".to_string(),
                    audit: true,
                    text: false,
                    path: PathBuf::from(
                        r"C:\Users\Alice\AppData\Roaming\discord\Local Storage\leveldb\000005.ldb",
                    ),
                },
                fypos_core::decoys::ResolvedDecoyFile {
                    role: "leveldb-current".to_string(),
                    audit: true,
                    text: false,
                    path: PathBuf::from(
                        r"C:\Users\Alice\AppData\Roaming\discord\Local Storage\leveldb\CURRENT",
                    ),
                },
                fypos_core::decoys::ResolvedDecoyFile {
                    role: "empty".to_string(),
                    audit: false,
                    text: false,
                    path: PathBuf::from(
                        r"C:\Users\Alice\AppData\Roaming\discord\Local Storage\leveldb\LOCK",
                    ),
                },
                fypos_core::decoys::ResolvedDecoyFile {
                    role: "discord-local-state".to_string(),
                    audit: true,
                    text: false,
                    path: PathBuf::from(r"C:\Users\Alice\AppData\Roaming\discord\Local State"),
                },
            ],
        };

        let summary = summarize_decoy_files(&det, &manifest, &existing, &std::collections::HashSet::new());
        assert_eq!(summary.planted, 1);
        assert_eq!(summary.skipped_real, 3);
        assert_eq!(summary.not_planted, 0);
        assert!(!summary.can_arm_missing());
        assert_eq!(
            summary.summary_text().as_deref(),
            Some("1 planted, 3 skipped: real files")
        );
        assert_eq!(companion_embedded_bait_id("discord"), Some("inner-discord"));
        assert_eq!(
            companion_embedded_bait_id("discord-ptb"),
            Some("inner-discord-ptb")
        );
        assert_eq!(
            companion_embedded_bait_id("discord-canary"),
            Some("inner-discord-canary")
        );
        assert_eq!(companion_embedded_bait_id("chrome"), None);

        // Removing one real file from existing set makes it plantable again.
        existing.remove(r"c:\users\alice\appdata\roaming\discord\local state");
        let summary2 = summarize_decoy_files(&det, &manifest, &existing, &std::collections::HashSet::new());
        assert_eq!(summary2.not_planted, 1);
        assert!(summary2.can_arm_missing());
        assert_eq!(
            summary2.summary_text().as_deref(),
            Some("1 planted, 2 skipped: real files, 1 not planted")
        );

        // All files real or LevelDB-managed with 0 planted -> "protected real files, no decoy possible".
        let empty_manifest = DecoyManifest::default();
        let mut ldb_protected = std::collections::HashSet::new();
        ldb_protected.insert(
            r"c:\users\alice\appdata\roaming\discord\local storage\leveldb\000005.ldb".to_string(),
        );
        existing.insert(r"c:\users\alice\appdata\roaming\discord\local state".to_string());
        let summary3 =
            summarize_decoy_files(&det, &empty_manifest, &existing, &ldb_protected);
        assert!(summary3.is_all_protected());
        assert!(!summary3.can_arm_missing());
        assert_eq!(
            summary3.summary_text().as_deref(),
            Some("protected real files, no decoy possible")
        );
    }
}
