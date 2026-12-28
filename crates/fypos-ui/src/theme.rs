//! FYPOS redesign theme — flat deep-navy surfaces, 1px borders, teal/amber/red accents,
//! embedded OFL fonts (Chakra Petch, Inter, JetBrains Mono), and geometric hexagon motifs.
//!
//! No gradients, glow, or blur anywhere.

use eframe::egui::{
    self, Color32, ColorImage, FontData, FontDefinitions, FontFamily, FontId, Margin, Pos2,
    RichText, Rounding, Shadow, Stroke, TextureHandle, TextureOptions, Vec2, Visuals,
};
use std::f32::consts::PI;

// ---------------------------------------------------------------------------
// Palette
// ---------------------------------------------------------------------------

pub const BG: Color32 = Color32::from_rgb(0x06, 0x09, 0x13); // #060913
pub const SIDEBAR_BG: Color32 = Color32::from_rgb(0x0A, 0x0E, 0x27); // #0A0E27
pub const CARD_BG: Color32 = Color32::from_rgb(0x0B, 0x10, 0x24); // #0B1024
pub const SELECTED_BG: Color32 = Color32::from_rgb(0x0D, 0x2B, 0x45); // #0D2B45

pub const BORDER: Color32 = Color32::from_rgb(0x1C, 0x25, 0x47); // #1C2547
pub const BORDER_STRONG: Color32 = Color32::from_rgb(0x2B, 0x37, 0x66); // #2B3766

pub const TEAL_LINE: Color32 = Color32::from_rgb(0x00, 0x97, 0xB1); // #0097B1
pub const TEAL_BRIGHT: Color32 = Color32::from_rgb(0x3F, 0xD0, 0xE8); // #3FD0E8

pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(0xEC, 0xF2, 0xF8); // #ECF2F8
pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(0xAA, 0xB6, 0xD3); // #AAB6D3

pub const AMBER: Color32 = Color32::from_rgb(0xFF, 0xB8, 0x4D); // #FFB84D
pub const RED: Color32 = Color32::from_rgb(0xFF, 0x7A, 0x85); // #FF7A85

// Backwards-compatible aliases used by existing tab modules until each screen is migrated.
pub const TEXT_MUTED: Color32 = TEXT_SECONDARY;
pub const ACCENT: Color32 = TEAL_BRIGHT;
pub const SURFACE: Color32 = CARD_BG;
pub const OK_FG: Color32 = TEAL_BRIGHT;
pub const OK_BG: Color32 = SELECTED_BG;
pub const WARN_FG: Color32 = AMBER;
pub const WARN_BG: Color32 = Color32::from_rgb(0x1F, 0x18, 0x0C);
pub const BAD_FG: Color32 = RED;
pub const BAD_BG: Color32 = Color32::from_rgb(0x24, 0x10, 0x16);
pub const NEUTRAL_FG: Color32 = TEXT_SECONDARY;
pub const NEUTRAL_BG: Color32 = Color32::from_rgb(0x13, 0x1A, 0x33);

// ---------------------------------------------------------------------------
// Embedded assets (fonts + brand icons)
// ---------------------------------------------------------------------------

const FONT_HEADING_BOLD: &[u8] = include_bytes!("../assets/fonts/ChakraPetch-Bold.ttf");
const FONT_HEADING_SEMI: &[u8] = include_bytes!("../assets/fonts/ChakraPetch-SemiBold.ttf");
const FONT_INTER_REGULAR: &[u8] = include_bytes!("../assets/fonts/Inter-Regular.ttf");
const FONT_INTER_MEDIUM: &[u8] = include_bytes!("../assets/fonts/Inter-Medium.ttf");
const FONT_INTER_SEMI: &[u8] = include_bytes!("../assets/fonts/Inter-SemiBold.ttf");
const FONT_JETBRAINS_MONO: &[u8] = include_bytes!("../assets/fonts/JetBrainsMono-Regular.ttf");

pub const WORDMARK_PNG: &[u8] = include_bytes!("../assets/wordmark-light.png");
pub const WOLF_MARK_PNG: &[u8] = include_bytes!("../assets/icon-teal-512.png");
pub const WINDOW_ICON_PNG: &[u8] = include_bytes!("../assets/icon-small-bold-256.png");

pub fn heading_family() -> FontFamily {
    FontFamily::Name("heading".into())
}

pub fn heading_semi_family() -> FontFamily {
    FontFamily::Name("heading-semi".into())
}

pub fn inter_medium_family() -> FontFamily {
    FontFamily::Name("inter-medium".into())
}

pub fn inter_semi_family() -> FontFamily {
    FontFamily::Name("inter-semi".into())
}

pub fn heading_text(text: impl Into<String>, size: f32) -> RichText {
    RichText::new(text)
        .font(FontId::new(size, heading_family()))
        .color(TEXT_PRIMARY)
}

pub fn heading_semi_text(text: impl Into<String>, size: f32) -> RichText {
    RichText::new(text)
        .font(FontId::new(size, heading_semi_family()))
        .color(TEXT_PRIMARY)
}

pub fn section_eyebrow(text: &str, color: Color32) -> RichText {
    RichText::new(text.to_ascii_uppercase())
        .font(FontId::new(12.0_f32, inter_semi_family()))
        .color(color)
}

pub fn install_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    fonts.font_data.insert(
        "chakra-bold".to_owned(),
        FontData::from_static(FONT_HEADING_BOLD).into(),
    );
    fonts.font_data.insert(
        "chakra-semi".to_owned(),
        FontData::from_static(FONT_HEADING_SEMI).into(),
    );
    fonts.font_data.insert(
        "inter-regular".to_owned(),
        FontData::from_static(FONT_INTER_REGULAR).into(),
    );
    fonts.font_data.insert(
        "inter-medium".to_owned(),
        FontData::from_static(FONT_INTER_MEDIUM).into(),
    );
    fonts.font_data.insert(
        "inter-semi".to_owned(),
        FontData::from_static(FONT_INTER_SEMI).into(),
    );
    fonts.font_data.insert(
        "jetbrains-mono".to_owned(),
        FontData::from_static(FONT_JETBRAINS_MONO).into(),
    );

    fonts
        .families
        .entry(FontFamily::Proportional)
        .or_default()
        .insert(0, "inter-regular".to_owned());
    fonts
        .families
        .entry(FontFamily::Monospace)
        .or_default()
        .insert(0, "jetbrains-mono".to_owned());
    fonts.families.insert(
        heading_family(),
        vec!["chakra-bold".to_owned(), "inter-regular".to_owned()],
    );
    fonts.families.insert(
        heading_semi_family(),
        vec!["chakra-semi".to_owned(), "inter-regular".to_owned()],
    );
    fonts.families.insert(
        inter_medium_family(),
        vec!["inter-medium".to_owned(), "inter-regular".to_owned()],
    );
    fonts.families.insert(
        inter_semi_family(),
        vec!["inter-semi".to_owned(), "inter-regular".to_owned()],
    );

    ctx.set_fonts(fonts);
}

pub fn apply_fypos_theme(ctx: &egui::Context) {
    install_fonts(ctx);

    // Always force dark theme regardless of Windows light/dark mode preference.
    ctx.set_theme(egui::Theme::Dark);

    let mut visuals = Visuals::dark();

    visuals.dark_mode = true;
    visuals.window_fill = BG;
    visuals.panel_fill = BG;
    visuals.extreme_bg_color = BG;
    visuals.faint_bg_color = CARD_BG;
    visuals.code_bg_color = BG;

    // Flat UI only: disable all drop shadows, glow, and blur.
    visuals.window_shadow = Shadow::NONE;
    visuals.popup_shadow = Shadow::NONE;

    // Ensure secondary text stays readable at #AAB6D3 (9.3:1 on #0B1024).
    visuals.override_text_color = None;
    visuals.hyperlink_color = TEAL_BRIGHT;
    visuals.warn_fg_color = AMBER;
    visuals.error_fg_color = RED;

    visuals.window_stroke = Stroke::new(1.0_f32, BORDER_STRONG);
    visuals.window_rounding = Rounding::same(8.0_f32);

    visuals.widgets.noninteractive.bg_fill = CARD_BG;
    visuals.widgets.noninteractive.weak_bg_fill = CARD_BG;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);

    visuals.widgets.inactive.bg_fill = CARD_BG;
    visuals.widgets.inactive.weak_bg_fill = CARD_BG;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER_STRONG);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.inactive.rounding = Rounding::same(6.0_f32);

    visuals.widgets.hovered.bg_fill = SELECTED_BG;
    visuals.widgets.hovered.weak_bg_fill = SELECTED_BG;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, TEAL_LINE);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.hovered.rounding = Rounding::same(6.0_f32);

    visuals.widgets.active.bg_fill = SELECTED_BG;
    visuals.widgets.active.weak_bg_fill = SELECTED_BG;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, TEAL_BRIGHT);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.active.rounding = Rounding::same(6.0_f32);

    visuals.selection.bg_fill = SELECTED_BG;
    visuals.selection.stroke = Stroke::new(1.0_f32, TEAL_LINE);

    let mut style = (*ctx.style_of(egui::Theme::Dark)).clone();
    style.visuals = visuals;
    style.text_styles = [
        (
            egui::TextStyle::Heading,
            FontId::new(22.0_f32, heading_family()),
        ),
        (
            egui::TextStyle::Body,
            FontId::new(14.0_f32, FontFamily::Proportional),
        ),
        (
            egui::TextStyle::Button,
            FontId::new(14.0_f32, inter_semi_family()),
        ),
        (
            egui::TextStyle::Small,
            FontId::new(12.5_f32, FontFamily::Proportional),
        ),
        (
            egui::TextStyle::Monospace,
            FontId::new(13.0_f32, FontFamily::Monospace),
        ),
    ]
    .into();
    style.spacing.item_spacing = Vec2::new(8.0_f32, 8.0_f32);
    style.spacing.button_padding = Vec2::new(14.0_f32, 8.0_f32);

    // Apply the FYPOS dark style to BOTH themes so even if anything queries Theme::Light
    // (e.g. during an OS ThemeChanged event), text and surfaces remain readable.
    ctx.set_style_of(egui::Theme::Dark, style.clone());
    ctx.set_style_of(egui::Theme::Light, style);
}

pub fn load_window_icon() -> Option<egui::IconData> {
    let img = image::load_from_memory(WINDOW_ICON_PNG).ok()?.into_rgba8();
    let (width, height) = img.dimensions();
    Some(egui::IconData {
        rgba: img.into_raw(),
        width,
        height,
    })
}

pub fn load_png_texture(ctx: &egui::Context, name: &str, bytes: &[u8]) -> Option<TextureHandle> {
    let img = image::load_from_memory(bytes).ok()?.into_rgba8();
    let size = [img.width() as usize, img.height() as usize];
    let color_image = ColorImage::from_rgba_unmultiplied(size, img.as_raw());
    Some(ctx.load_texture(name, color_image, TextureOptions::LINEAR))
}

/// Load a PNG's alpha channel as a pure white mask so it can be tinted accurately to any
/// colour (e.g. amber `#FFB84D` or red `#FF7A85`) without multiplying against baked-in teal pixels.
pub fn load_png_white_mask(ctx: &egui::Context, name: &str, bytes: &[u8]) -> Option<TextureHandle> {
    let mut img = image::load_from_memory(bytes).ok()?.into_rgba8();
    for px in img.pixels_mut() {
        px[0] = 255;
        px[1] = 255;
        px[2] = 255;
    }
    let size = [img.width() as usize, img.height() as usize];
    let color_image = ColorImage::from_rgba_unmultiplied(size, img.as_raw());
    Some(ctx.load_texture(name, color_image, TextureOptions::LINEAR))
}

// ---------------------------------------------------------------------------
// Surfaces, buttons, badges, and hexagon motifs
// ---------------------------------------------------------------------------

/// Flat card container (`#0B1024`, 1px `#1C2547` border, 8px radius).
pub fn card_frame() -> egui::Frame {
    card_frame_bordered(BORDER)
}

/// Flat card container with an explicit 1px border color (e.g. `AMBER`, `RED`, `TEAL_LINE`).
pub fn card_frame_bordered(border_color: Color32) -> egui::Frame {
    egui::Frame::none()
        .fill(CARD_BG)
        .stroke(Stroke::new(1.0_f32, border_color))
        .rounding(Rounding::same(8.0_f32))
        .inner_margin(Margin::same(18.0_f32))
}

/// Primary solid `#3FD0E8` button with dark `#060913` text.
pub fn primary_teal_button(ui: &mut egui::Ui, label: &str) -> egui::Response {
    let btn = egui::Button::new(
        RichText::new(label)
            .font(FontId::new(14.0_f32, inter_semi_family()))
            .color(BG),
    )
    .fill(TEAL_BRIGHT)
    .stroke(Stroke::new(1.0_f32, TEAL_BRIGHT))
    .rounding(Rounding::same(6.0_f32))
    .min_size(Vec2::new(0.0_f32, 36.0_f32));
    ui.add(btn)
}

/// Outlined button with 1px `#0097B1` border (used in Decoys inspector / Self-check).
#[allow(dead_code)]
pub fn outline_teal_button(ui: &mut egui::Ui, label: &str) -> egui::Response {
    let btn = egui::Button::new(
        RichText::new(label)
            .font(FontId::new(14.0_f32, inter_semi_family()))
            .color(TEXT_PRIMARY),
    )
    .fill(CARD_BG)
    .stroke(Stroke::new(1.0_f32, TEAL_LINE))
    .rounding(Rounding::same(6.0_f32))
    .min_size(Vec2::new(0.0_f32, 36.0_f32));
    ui.add(btn)
}

/// Solid red incident button (`#FF7A85` fill, `#060913` text — used for Quarantine only).
#[allow(dead_code)]
pub fn incident_danger_button(ui: &mut egui::Ui, label: &str) -> egui::Response {
    let btn = egui::Button::new(
        RichText::new(label)
            .font(FontId::new(14.0_f32, inter_semi_family()))
            .color(BG),
    )
    .fill(RED)
    .stroke(Stroke::new(1.0_f32, RED))
    .rounding(Rounding::same(6.0_f32))
    .min_size(Vec2::new(0.0_f32, 36.0_f32));
    ui.add(btn)
}

/// Compact inline pill badge (flat fill, 1px hairline border, mathematically centered text).
pub fn badge(ui: &mut egui::Ui, text: &str, fg: Color32, bg: Color32) {
    let font = FontId::new(12.0_f32, inter_semi_family());
    let galley = ui.painter().layout_no_wrap(text.to_string(), font, fg);
    let pad = Vec2::new(8.0_f32, 3.0_f32);
    let desired = Vec2::new(
        galley.size().x + pad.x * 2.0_f32,
        (galley.size().y + pad.y * 2.0_f32).max(22.0_f32),
    );
    let (rect, _) = ui.allocate_exact_size(desired, egui::Sense::hover());
    paint_badge_in_rect(ui.painter(), rect, galley, fg, bg);
}

/// Paint a badge right-aligned to `right_x` and vertically centered on `cy`.
pub fn paint_badge_right_centered(
    ui: &egui::Ui,
    right_x: f32,
    cy: f32,
    text: &str,
    fg: Color32,
    bg: Color32,
) {
    let font = FontId::new(12.0_f32, inter_semi_family());
    let galley = ui.painter().layout_no_wrap(text.to_string(), font, fg);
    let pad = Vec2::new(8.0_f32, 3.0_f32);
    let size = Vec2::new(
        galley.size().x + pad.x * 2.0_f32,
        (galley.size().y + pad.y * 2.0_f32).max(22.0_f32),
    );
    let rect = egui::Rect::from_min_size(Pos2::new(right_x - size.x, cy - size.y * 0.5_f32), size);
    paint_badge_in_rect(ui.painter(), rect, galley, fg, bg);
}

fn paint_badge_in_rect(
    painter: &egui::Painter,
    rect: egui::Rect,
    galley: std::sync::Arc<egui::Galley>,
    fg: Color32,
    bg: Color32,
) {
    painter.rect(rect, Rounding::same(4.0_f32), bg, Stroke::new(1.0_f32, fg));
    let text_pos = Pos2::new(
        rect.center().x - galley.size().x * 0.5_f32,
        rect.center().y - galley.size().y * 0.5_f32,
    );
    painter.galley(text_pos, galley, fg);
}

/// Draw a flat-top regular hexagon centered at `center` (matches the FYPOS wordmark motif).
pub fn draw_hexagon(
    painter: &egui::Painter,
    center: Pos2,
    radius: f32,
    fill: Color32,
    stroke: Stroke,
) {
    let mut points = Vec::with_capacity(6);
    for i in 0..6 {
        let angle = (i as f32) * (PI / 3.0_f32);
        points.push(Pos2::new(
            center.x + radius * angle.cos(),
            center.y + radius * angle.sin(),
        ));
    }
    painter.add(egui::Shape::convex_polygon(points, fill, stroke));
}

/// Small hexagon list bullet.
#[allow(dead_code)]
pub fn hex_bullet(ui: &mut egui::Ui, color: Color32, size: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
    draw_hexagon(
        ui.painter(),
        rect.center(),
        size * 0.45_f32,
        color,
        Stroke::NONE,
    );
}

/// Crisp vector check icon centered inside its allocated square slot (no font-glyph dependency).
pub fn draw_check_icon(ui: &mut egui::Ui, size: f32, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
    let c = rect.center();
    let r = size * 0.34_f32;
    let stroke = Stroke::new(1.8_f32, color);
    let p1 = Pos2::new(c.x - r, c.y + r * 0.05_f32);
    let p2 = Pos2::new(c.x - r * 0.25_f32, c.y + r * 0.72_f32);
    let p3 = Pos2::new(c.x + r, c.y - r * 0.65_f32);
    ui.painter().line_segment([p1, p2], stroke);
    ui.painter().line_segment([p2, p3], stroke);
}

/// Left-to-right row layout with every item vertically centered on one shared centerline.
#[allow(dead_code)]
pub fn row_centered<R>(
    ui: &mut egui::Ui,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> egui::InnerResponse<R> {
    let row_h = ui.spacing().interact_size.y.max(24.0_f32);
    ui.allocate_ui_with_layout(
        Vec2::new(ui.available_width(), row_h),
        egui::Layout::left_to_right(egui::Align::Center),
        add_contents,
    )
}

/// Wrapping left-to-right row layout with every item vertically centered on one shared centerline
/// without expanding vertically to consume remaining panel height.
pub fn row_centered_wrapped<R>(
    ui: &mut egui::Ui,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> egui::InnerResponse<R> {
    let row_h = ui.spacing().interact_size.y.max(24.0_f32);
    ui.allocate_ui_with_layout(
        Vec2::new(ui.available_width(), row_h),
        egui::Layout::left_to_right(egui::Align::Center).with_main_wrap(true),
        add_contents,
    )
}

/// Result returned by [`confirm_dialog`] / [`confirm_dialog_with_detail`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmAction {
    None,
    Confirm,
    Cancel,
}

/// Centered modal confirmation dialog over a dimmed backdrop.
///
/// Uses a neutral border, quiet `Cancel`, and solid teal confirm button so amber and red
/// stay reserved for real warnings and incidents. Pressing `Esc` closes and returns
/// [`ConfirmAction::Cancel`].
pub fn confirm_dialog(
    ctx: &egui::Context,
    id_salt: &str,
    title: &str,
    body: &str,
    confirm_label: &str,
) -> ConfirmAction {
    confirm_dialog_with_detail(ctx, id_salt, title, body, None, confirm_label)
}

/// Like [`confirm_dialog`], with an optional monospace detail line (e.g. a file path).
pub fn confirm_dialog_with_detail(
    ctx: &egui::Context,
    id_salt: &str,
    title: &str,
    body: &str,
    detail: Option<&str>,
    confirm_label: &str,
) -> ConfirmAction {
    if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        return ConfirmAction::Cancel;
    }

    let screen = ctx.screen_rect();
    let backdrop_id = egui::Id::new((id_salt, "backdrop"));
    egui::Area::new(backdrop_id)
        .order(egui::Order::Middle)
        .fixed_pos(screen.min)
        .show(ctx, |ui| {
            let (rect, _resp) = ui.allocate_exact_size(screen.size(), egui::Sense::click());
            ui.painter().rect_filled(
                rect,
                Rounding::ZERO,
                Color32::from_rgba_unmultiplied(6, 9, 19, 185),
            );
        });

    let dialog_w = (screen.width() - 48.0_f32).clamp(260.0_f32, 420.0_f32);
    let mut action = ConfirmAction::None;

    egui::Area::new(egui::Id::new((id_salt, "modal")))
        .order(egui::Order::Foreground)
        .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
        .show(ctx, |ui| {
            egui::Frame::none()
                .fill(CARD_BG)
                .stroke(Stroke::new(1.0_f32, BORDER_STRONG))
                .rounding(Rounding::same(10.0_f32))
                .inner_margin(Margin::same(22.0_f32))
                .show(ui, |ui| {
                    let inner_w = (dialog_w - 46.0_f32).max(200.0_f32);
                    ui.set_width(inner_w);
                    ui.set_max_width(inner_w);

                    ui.label(heading_text(title, 20.0_f32));
                    ui.add_space(10.0_f32);
                    ui.add(
                        egui::Label::new(
                            RichText::new(body)
                                .font(FontId::new(14.0_f32, FontFamily::Proportional))
                                .color(TEXT_SECONDARY),
                        )
                        .wrap(),
                    );
                    if let Some(detail_text) = detail.filter(|s| !s.trim().is_empty()) {
                        ui.add_space(10.0_f32);
                        egui::Frame::none()
                            .fill(BG)
                            .stroke(Stroke::new(1.0_f32, BORDER))
                            .rounding(Rounding::same(6.0_f32))
                            .inner_margin(Margin::symmetric(10.0_f32, 8.0_f32))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(detail_text)
                                            .monospace()
                                            .color(TEXT_SECONDARY),
                                    )
                                    .wrap(),
                                );
                            });
                    }

                    ui.add_space(20.0_f32);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if primary_teal_button(ui, confirm_label).clicked() {
                            action = ConfirmAction::Confirm;
                        }
                        ui.add_space(8.0_f32);
                        let cancel_btn = egui::Button::new(
                            RichText::new("Cancel")
                                .font(FontId::new(14.0_f32, inter_medium_family()))
                                .color(TEXT_SECONDARY),
                        )
                        .fill(Color32::TRANSPARENT)
                        .stroke(Stroke::new(1.0_f32, BORDER_STRONG))
                        .rounding(Rounding::same(6.0_f32))
                        .min_size(Vec2::new(0.0_f32, 36.0_f32));
                        if ui.add(cancel_btn).clicked() {
                            action = ConfirmAction::Cancel;
                        }
                    });
                });
        });

    action
}

/// Duration after which non-error (success) status banners auto-dismiss.
pub const NOTICE_AUTO_DISMISS: std::time::Duration = std::time::Duration::from_secs(6);

/// Visual severity for [`AppNotice`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeKind {
    Success,
    Alert,
    Error,
}

/// Optional action button displayed inside an [`AppNotice`] banner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeAction {
    OpenStartupFlagged,
    OpenDecoys,
}

/// Result returned by [`render_app_notice`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NoticeResult {
    pub dismiss: bool,
    pub action: Option<NoticeAction>,
}

/// Shared notification banner shown near the top of the current screen.
#[derive(Debug, Clone)]
pub struct AppNotice {
    pub kind: NoticeKind,
    pub message: String,
    pub details: Option<String>,
    pub details_open: bool,
    pub action: Option<NoticeAction>,
    pub action_label: Option<&'static str>,
    pub created_at: std::time::Instant,
}

impl AppNotice {
    pub fn success(message: impl Into<String>) -> Self {
        Self {
            kind: NoticeKind::Success,
            message: message.into(),
            details: None,
            details_open: false,
            action: None,
            action_label: None,
            created_at: std::time::Instant::now(),
        }
    }

    pub fn alert(
        message: impl Into<String>,
        details: Option<String>,
        action: Option<(NoticeAction, &'static str)>,
    ) -> Self {
        Self {
            kind: NoticeKind::Alert,
            message: message.into(),
            details,
            details_open: false,
            action: action.map(|(a, _)| a),
            action_label: action.map(|(_, l)| l),
            created_at: std::time::Instant::now(),
        }
    }

    pub fn error(message: impl Into<String>, details: Option<String>) -> Self {
        Self {
            kind: NoticeKind::Error,
            message: message.into(),
            details,
            details_open: false,
            action: None,
            action_label: None,
            created_at: std::time::Instant::now(),
        }
    }

    /// Return `true` when this notice has expired (successes expire after ~6s; alerts & errors stay).
    pub fn is_expired(&self) -> bool {
        self.kind == NoticeKind::Success && self.created_at.elapsed() >= NOTICE_AUTO_DISMISS
    }
}

/// Convert a technical elevation/command error into a plain-English [`AppNotice`] with the
/// raw exit code / error preserved under `Details`.
pub fn classify_admin_error(action_verb: &str, err: &str) -> AppNotice {
    let trimmed = err.trim();
    let lower = trimmed.to_ascii_lowercase();
    let message = if lower.contains("uac prompt was cancelled")
        || lower.contains("error_cancelled")
        || lower.contains("administrator permission is required")
    {
        format!("Couldn't {action_verb}: administrator permission was not given.")
    } else if lower.contains("could not locate fypos-daemon.exe") || lower.contains("not found") {
        format!("Couldn't {action_verb}: {trimmed}")
    } else if !trimmed.is_empty() && !lower.starts_with("elevated helper exited with code") {
        let single_line = trimmed.lines().next().unwrap_or(trimmed).trim();
        format!("Couldn't {action_verb}: {single_line}")
    } else {
        format!("Couldn't {action_verb}.")
    };
    AppNotice::error(message, Some(trimmed.to_string()))
}

/// Render the shared top notification banner.
pub fn render_app_notice(ui: &mut egui::Ui, notice: &mut AppNotice) -> NoticeResult {
    if notice.is_expired() {
        return NoticeResult {
            dismiss: true,
            action: None,
        };
    }
    if notice.kind == NoticeKind::Success {
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(250));
    }

    let (accent, fill, badge_text) = match notice.kind {
        NoticeKind::Error => (RED, BAD_BG, "Error"),
        NoticeKind::Alert => (AMBER, WARN_BG, "Alert"),
        NoticeKind::Success => (TEAL_BRIGHT, SELECTED_BG, "Done"),
    };
    let mut result = NoticeResult::default();
    egui::Frame::none()
        .fill(fill)
        .stroke(Stroke::new(1.0_f32, accent))
        .rounding(Rounding::same(8.0_f32))
        .inner_margin(Margin::symmetric(14.0_f32, 10.0_f32))
        .show(ui, |ui| {
            let row_w = ui.available_width();
            ui.set_width(row_w);

            let dismiss_label = "Dismiss";
            let btn_pad_x = ui.spacing().button_padding.x * 2.0_f32;
            let dismiss_w = ui
                .painter()
                .layout_no_wrap(
                    dismiss_label.to_string(),
                    FontId::new(13.0_f32, inter_semi_family()),
                    TEXT_PRIMARY,
                )
                .size()
                .x
                + btn_pad_x
                + 8.0_f32;
            let action_btn_w = if let Some(lbl) = notice.action_label {
                ui.painter()
                    .layout_no_wrap(
                        lbl.to_string(),
                        FontId::new(13.0_f32, inter_semi_family()),
                        BG,
                    )
                    .size()
                    .x
                    + btn_pad_x
                    + 8.0_f32
            } else {
                0.0_f32
            };
            let toggle_label = if notice.details_open {
                "Hide details"
            } else {
                "Details"
            };
            let details_w = if notice.details.is_some() {
                ui.painter()
                    .layout_no_wrap(
                        toggle_label.to_string(),
                        FontId::new(14.0_f32, inter_medium_family()),
                        TEAL_BRIGHT,
                    )
                    .size()
                    .x
                    + 12.0_f32
            } else {
                0.0_f32
            };

            let badge_w = ui
                .painter()
                .layout_no_wrap(
                    badge_text.to_string(),
                    FontId::new(12.0_f32, inter_semi_family()),
                    accent,
                )
                .size()
                .x
                + 16.0_f32;

            let right_total = dismiss_w
                + if action_btn_w > 0.0 {
                    action_btn_w + 8.0
                } else {
                    0.0
                }
                + if details_w > 0.0 {
                    details_w + 10.0
                } else {
                    0.0
                };
            let msg_max_w = (row_w - badge_w - right_total - 24.0_f32).max(80.0_f32);
            let msg_galley = ui.painter().layout(
                notice.message.clone(),
                FontId::new(14.0_f32, FontFamily::Proportional),
                TEXT_PRIMARY,
                msg_max_w,
            );
            let row_h = msg_galley.size().y.max(30.0_f32);
            let (row_rect, _) =
                ui.allocate_exact_size(Vec2::new(row_w, row_h), egui::Sense::hover());
            let cy = row_rect.center().y;

            // Left: badge + message vertically centered on cy.
            paint_badge_right_centered(ui, row_rect.left() + badge_w, cy, badge_text, accent, fill);
            ui.painter().galley(
                Pos2::new(
                    row_rect.left() + badge_w + 10.0_f32,
                    cy - msg_galley.size().y * 0.5_f32,
                ),
                msg_galley,
                TEXT_PRIMARY,
            );

            // Right: active-looking Dismiss, optional Review button, optional Details link.
            let btn_h = 28.0_f32;
            let mut right_edge = row_rect.right();
            let dismiss_rect = egui::Rect::from_min_size(
                Pos2::new(right_edge - dismiss_w, cy - btn_h * 0.5_f32),
                Vec2::new(dismiss_w, btn_h),
            );
            let dismiss_resp =
                ui.allocate_new_ui(egui::UiBuilder::new().max_rect(dismiss_rect), |ui| {
                    let btn = egui::Button::new(
                        RichText::new(dismiss_label)
                            .font(FontId::new(13.0_f32, inter_semi_family()))
                            .color(TEXT_PRIMARY),
                    )
                    .fill(CARD_BG)
                    .stroke(Stroke::new(1.0_f32, TEAL_LINE))
                    .rounding(Rounding::same(6.0_f32))
                    .wrap_mode(egui::TextWrapMode::Extend)
                    .min_size(Vec2::new(dismiss_w, btn_h));
                    ui.add(btn)
                });
            if dismiss_resp.inner.clicked() {
                result.dismiss = true;
            }
            right_edge = dismiss_rect.left();

            if let (Some(act), Some(act_lbl)) = (notice.action, notice.action_label) {
                right_edge -= 8.0_f32;
                let act_rect = egui::Rect::from_min_size(
                    Pos2::new(right_edge - action_btn_w, cy - btn_h * 0.5_f32),
                    Vec2::new(action_btn_w, btn_h),
                );
                let act_col = if notice.kind == NoticeKind::Alert {
                    AMBER
                } else {
                    TEAL_BRIGHT
                };
                let act_resp =
                    ui.allocate_new_ui(egui::UiBuilder::new().max_rect(act_rect), |ui| {
                        let btn = egui::Button::new(
                            RichText::new(act_lbl)
                                .font(FontId::new(13.0_f32, inter_semi_family()))
                                .color(BG),
                        )
                        .fill(act_col)
                        .stroke(Stroke::new(1.0_f32, act_col))
                        .rounding(Rounding::same(6.0_f32))
                        .wrap_mode(egui::TextWrapMode::Extend)
                        .min_size(Vec2::new(action_btn_w, btn_h));
                        ui.add(btn)
                    });
                if act_resp.inner.clicked() {
                    result.action = Some(act);
                    result.dismiss = true;
                }
                right_edge = act_rect.left();
            }

            if notice.details.is_some() {
                let d_h = 24.0_f32;
                right_edge -= 10.0_f32;
                let details_rect = egui::Rect::from_min_size(
                    Pos2::new(right_edge - details_w, cy - d_h * 0.5_f32),
                    Vec2::new(details_w, d_h),
                );
                let details_resp = ui
                    .allocate_new_ui(egui::UiBuilder::new().max_rect(details_rect), |ui| {
                        text_link(ui, toggle_label)
                    });
                if details_resp.inner.clicked() {
                    notice.details_open = !notice.details_open;
                }
            }

            if notice.details_open {
                if let Some(details) = &notice.details {
                    ui.add_space(8.0_f32);
                    egui::Frame::none()
                        .fill(BG)
                        .stroke(Stroke::new(1.0_f32, BORDER))
                        .rounding(Rounding::same(6.0_f32))
                        .inner_margin(Margin::symmetric(10.0_f32, 8.0_f32))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.add(
                                egui::Label::new(
                                    RichText::new(details).monospace().color(TEXT_SECONDARY),
                                )
                                .wrap(),
                            );
                        });
                }
            }
        });
    result
}

/// Shorten a Windows path in the middle while **always preserving the file name**.
pub fn middle_truncate_path(path: &str, max_chars: usize) -> String {
    if path.chars().count() <= max_chars || max_chars < 12 {
        return path.to_string();
    }
    let Some(sep_idx) = path.rfind(['\\', '/']) else {
        return middle_truncate(path, max_chars);
    };
    let dir = &path[..sep_idx];
    let sep = &path[sep_idx..sep_idx + 1];
    let file = &path[sep_idx + 1..];
    let file_len = file.chars().count();
    let dir_budget = max_chars.saturating_sub(file_len + 1);
    if dir_budget < 6 {
        return middle_truncate(path, max_chars);
    }
    format!("{}{sep}{file}", middle_truncate(dir, dir_budget))
}

/// Shorten a long string in the middle with an ellipsis (`…`), preserving head and tail on
/// Unicode char boundaries.
pub fn middle_truncate(text: &str, max_chars: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= max_chars || max_chars < 5 {
        return text.to_string();
    }
    let keep = max_chars - 1;
    let head_len = (keep * 3) / 5;
    let tail_len = keep - head_len;
    let mut out = String::with_capacity(max_chars + 2);
    for &ch in &chars[..head_len] {
        out.push(ch);
    }
    out.push('…');
    for &ch in &chars[chars.len() - tail_len..] {
        out.push(ch);
    }
    out
}

/// Minimal pill toggle switch returning `true` when toggled.
#[allow(dead_code)]
pub fn toggle_switch(ui: &mut egui::Ui, on: &mut bool) -> bool {
    let desired = Vec2::new(36.0_f32, 18.0_f32);
    let (rect, response) = ui.allocate_exact_size(desired, egui::Sense::click());
    interact_toggle_switch(ui, rect, response, on)
}

/// Draw and handle an interactive pill toggle switch at exact logical rect `rect`.
pub fn toggle_switch_at(ui: &mut egui::Ui, rect: egui::Rect, id: egui::Id, on: &mut bool) -> bool {
    let response = ui.interact(rect, id, egui::Sense::click());
    interact_toggle_switch(ui, rect, response, on)
}

fn interact_toggle_switch(
    ui: &mut egui::Ui,
    rect: egui::Rect,
    mut response: egui::Response,
    on: &mut bool,
) -> bool {
    if response.clicked() {
        *on = !*on;
        response.mark_changed();
    }

    let bg = if *on { SELECTED_BG } else { CARD_BG };
    let border = if *on { TEAL_BRIGHT } else { BORDER_STRONG };
    let knob = if *on { TEAL_BRIGHT } else { TEXT_SECONDARY };

    let painter = ui.painter();
    painter.rect(rect, 9.0_f32, bg, Stroke::new(1.0_f32, border));

    let radius = 6.0_f32;
    let x = if *on {
        rect.right() - radius - 3.0_f32
    } else {
        rect.left() + radius + 3.0_f32
    };
    painter.circle_filled(Pos2::new(x, rect.center().y), radius, knob);

    response.changed()
}

/// Shared text-link component: pointing-hand cursor, non-selectable text, soft teal hover glow,
/// distinct pressed state, and keyboard focus ring.
pub fn text_link(ui: &mut egui::Ui, label: &str) -> egui::Response {
    let galley = ui.painter().layout_no_wrap(
        label.to_string(),
        FontId::new(14.0_f32, inter_medium_family()),
        TEAL_BRIGHT,
    );
    let pad = Vec2::new(4.0_f32, 2.0_f32);
    let desired = galley.size() + pad * 2.0_f32;
    let (rect, mut resp) = ui.allocate_exact_size(desired, egui::Sense::click());
    resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);

    // Keyboard activation when focused (Enter or Space).
    if resp.has_focus()
        && ui.input(|i| i.key_pressed(egui::Key::Enter) || i.key_pressed(egui::Key::Space))
    {
        resp.mark_changed();
    }

    let hovered = resp.hovered();
    let pressed = resp.is_pointer_button_down_on();
    let focused = resp.has_focus();

    let (fg, bg_opt, underline) = if pressed {
        (
            Color32::from_rgb(130, 232, 248),
            Some(SELECTED_BG),
            Some(Stroke::new(1.5_f32, TEAL_BRIGHT)),
        )
    } else if hovered {
        (
            TEAL_BRIGHT,
            Some(Color32::from_rgba_unmultiplied(63, 208, 232, 28)),
            Some(Stroke::new(1.0_f32, TEAL_BRIGHT)),
        )
    } else {
        (TEAL_BRIGHT, None, None)
    };

    if let Some(bg) = bg_opt {
        ui.painter().rect_filled(rect, Rounding::same(4.0_f32), bg);
    }
    if focused {
        ui.painter().rect_stroke(
            rect,
            Rounding::same(4.0_f32),
            Stroke::new(1.0_f32, TEAL_BRIGHT),
        );
    }

    let text_pos = Pos2::new(rect.left() + pad.x, rect.top() + pad.y);
    let text_galley = ui.painter().layout_no_wrap(
        label.to_string(),
        FontId::new(14.0_f32, inter_medium_family()),
        fg,
    );
    let text_bottom = text_pos.y + text_galley.size().y;
    ui.painter().galley(text_pos, text_galley, fg);
    if let Some(stroke) = underline {
        ui.painter().line_segment(
            [
                Pos2::new(text_pos.x, text_bottom + 1.0_f32),
                Pos2::new(rect.right() - pad.x, text_bottom + 1.0_f32),
            ],
            stroke,
        );
    }

    resp
}

/// Convert an internal decoy ID into a readable display label without changing the ID itself.
pub fn display_name_for_decoy(id: &str) -> String {
    match id {
        "aws" => "AWS Credentials".to_string(),
        "keepass" => "KeePass Database".to_string(),
        "rdp-file" => "Remote Desktop (RDP)".to_string(),
        "ssh-backup" => "SSH Backup Key".to_string(),
        "git-credentials" => "Git Credentials".to_string(),
        "opera-gx" => "Opera GX".to_string(),
        "discord-ptb" => "Discord PTB".to_string(),
        "discord-canary" => "Discord Canary".to_string(),
        "inner-discord" => "Discord (Embedded Bait)".to_string(),
        "inner-discord-ptb" => "Discord PTB (Embedded Bait)".to_string(),
        "inner-discord-canary" => "Discord Canary (Embedded Bait)".to_string(),
        "mremoteng" => "mRemoteNG".to_string(),
        "winscp" => "WinSCP".to_string(),
        "openvpn" => "OpenVPN".to_string(),
        "filezilla" => "FileZilla".to_string(),
        "obs" => "OBS Studio".to_string(),
        "metamask" => "MetaMask".to_string(),
        "chrome-first" => "Chrome (Primary Bait Profile)".to_string(),
        "edge-first" => "Edge (Primary Bait Profile)".to_string(),
        "brave-first" => "Brave (Primary Bait Profile)".to_string(),
        "test-fire-decoy" => "Test Fire Decoy".to_string(),
        other => other
            .split('-')
            .filter(|p| !p.is_empty())
            .map(|word| {
                let mut chars = word.chars();
                match chars.next() {
                    Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
                    None => String::new(),
                }
            })
            .collect::<Vec<_>>()
            .join(" "),
    }
}

/// Locate `fypos-daemon.exe` next to `fypos-ui.exe` or under `target\debug\`.
pub fn detect_daemon_exe_path() -> Option<std::path::PathBuf> {
    if let Ok(me) = std::env::current_exe() {
        if let Some(dir) = me.parent() {
            let sibling = dir.join("fypos-daemon.exe");
            if sibling.exists() {
                return Some(sibling);
            }
        }
    }
    let debug = std::path::PathBuf::from(r"target\debug\fypos-daemon.exe");
    if debug.exists() {
        return Some(debug);
    }
    None
}

/// Compute WCAG 2.1 contrast ratio between two sRGB `Color32` colors.
#[cfg(test)]
pub fn contrast_ratio(a: Color32, b: Color32) -> f32 {
    let la = relative_luminance(a);
    let lb = relative_luminance(b);
    let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
    (hi + 0.05_f32) / (lo + 0.05_f32)
}

#[cfg(test)]
fn relative_luminance(c: Color32) -> f32 {
    fn chan(v: u8) -> f32 {
        let s = v as f32 / 255.0_f32;
        if s <= 0.04045_f32 {
            s / 12.92_f32
        } else {
            ((s + 0.055_f32) / 1.055_f32).powf(2.4_f32)
        }
    }
    0.2126_f32 * chan(c.r()) + 0.7152_f32 * chan(c.g()) + 0.0722_f32 * chan(c.b())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secondary_text_meets_wcag_aa_on_every_surface() {
        for (name, bg) in [
            ("BG", BG),
            ("SIDEBAR_BG", SIDEBAR_BG),
            ("CARD_BG", CARD_BG),
            ("SELECTED_BG", SELECTED_BG),
        ] {
            let ratio_sec = contrast_ratio(TEXT_SECONDARY, bg);
            assert!(
                ratio_sec >= 4.5_f32,
                "TEXT_SECONDARY on {name} has ratio {ratio_sec:.2} (< 4.5)"
            );
            let ratio_pri = contrast_ratio(TEXT_PRIMARY, bg);
            assert!(
                ratio_pri >= 7.0_f32,
                "TEXT_PRIMARY on {name} has ratio {ratio_pri:.2} (< 7.0)"
            );
        }
    }

    #[test]
    fn accents_meet_wcag_aa_on_card_and_bg() {
        for fg_name in ["TEAL_BRIGHT", "AMBER", "RED"] {
            let fg = match fg_name {
                "TEAL_BRIGHT" => TEAL_BRIGHT,
                "AMBER" => AMBER,
                _ => RED,
            };
            assert!(
                contrast_ratio(fg, CARD_BG) >= 4.5_f32,
                "{fg_name} on CARD_BG"
            );
            assert!(contrast_ratio(fg, BG) >= 4.5_f32, "{fg_name} on BG");
        }
    }

    #[test]
    fn app_notice_auto_dismisses_success_only() {
        let mut ok = AppNotice::success("Done");
        assert!(!ok.is_expired());
        ok.created_at =
            std::time::Instant::now() - (NOTICE_AUTO_DISMISS + std::time::Duration::from_secs(1));
        assert!(ok.is_expired());

        let mut err = AppNotice::error("Failed", Some("code 5".to_string()));
        err.created_at = std::time::Instant::now() - std::time::Duration::from_secs(3600);
        assert!(!err.is_expired(), "errors must stay until dismissed");
    }

    #[test]
    fn apply_fypos_theme_forces_dark_even_with_system_light_mode() {
        let ctx = egui::Context::default();
        let light_input = egui::RawInput {
            system_theme: Some(egui::Theme::Light),
            ..Default::default()
        };
        let _ = ctx.run(light_input.clone(), |ctx| {
            apply_fypos_theme(ctx);
        });
        // Run a second frame with system_theme = Light to verify egui stays locked to Dark.
        let _ = ctx.run(light_input, |ctx| {
            assert_eq!(ctx.theme(), egui::Theme::Dark);
            assert!(ctx.style().visuals.dark_mode);
            assert_eq!(ctx.style().visuals.panel_fill, BG);
            assert_eq!(ctx.style().visuals.widgets.inactive.fg_stroke.color, TEXT_PRIMARY);
        });

        assert_eq!(ctx.theme(), egui::Theme::Dark);
        for theme in [egui::Theme::Dark, egui::Theme::Light] {
            let style = ctx.style_of(theme);
            assert!(
                style.visuals.dark_mode,
                "{theme:?} style must have dark_mode=true"
            );
            assert_eq!(style.visuals.panel_fill, BG);
            assert_eq!(style.visuals.window_fill, BG);
            assert_eq!(style.visuals.widgets.inactive.fg_stroke.color, TEXT_PRIMARY);
            assert_eq!(
                style.visuals.widgets.noninteractive.fg_stroke.color,
                TEXT_PRIMARY
            );
        }
    }
}
