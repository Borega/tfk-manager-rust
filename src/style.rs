//! Shared look: palette, spacing, type scale and the widgets every page builds on.
use eframe::egui::{self, Color32, CornerRadius, FontId, RichText, Stroke, TextStyle, Ui};
use egui_extras::TableBuilder;

// Palette. Contrast (WCAG): TEXT 14.1:1 on BG, 11.6:1 on PANEL; MUTED 8.9:1 on BG, 7.4:1 on PANEL.
pub const BG: Color32 = Color32::from_rgb(13, 25, 30);
pub const SIDEBAR: Color32 = Color32::from_rgb(16, 33, 38);
pub const PANEL: Color32 = Color32::from_rgb(24, 43, 48);
pub const SURFACE: Color32 = Color32::from_rgb(34, 58, 64);
pub const BORDER: Color32 = Color32::from_rgb(46, 74, 80);
pub const TEXT: Color32 = Color32::from_rgb(218, 231, 233);
pub const MUTED: Color32 = Color32::from_rgb(167, 187, 190);
pub const MINT: Color32 = Color32::from_rgb(113, 221, 193);
pub const SUCCESS: Color32 = MINT;
pub const WARNING: Color32 = Color32::from_rgb(255, 192, 113);
pub const DANGER: Color32 = Color32::from_rgb(240, 150, 150);
const SELECTION: Color32 = Color32::from_rgb(36, 80, 74);
const PRIMARY_FILL: Color32 = Color32::from_rgb(36, 94, 84);
const DANGER_FILL: Color32 = Color32::from_rgb(150, 45, 45);

// Spacing scale (points).
pub const SPACE_XS: f32 = 4.0;
pub const SPACE_SM: f32 = 8.0;
pub const SPACE_MD: f32 = 12.0;
pub const SPACE_LG: f32 = 18.0;
pub const SPACE_XL: f32 = 24.0;

// Type scale.
pub const TITLE_SIZE: f32 = 26.0;
pub const SECTION_SIZE: f32 = 17.0;
pub const BODY_SIZE: f32 = 13.5;

pub const ROW_HEIGHT: f32 = 30.0;
pub const HEADER_HEIGHT: f32 = 32.0;
pub const FIELD_WIDTH: f32 = 360.0;
const CONTROL_HEIGHT: f32 = 30.0;

/// Apply the theme once at startup.
pub fn apply(ctx: &egui::Context) {
    ctx.set_theme(egui::Theme::Dark);
    ctx.global_style_mut(|s| {
        use egui::FontFamily::{Monospace, Proportional};
        s.text_styles = [
            (TextStyle::Small, FontId::new(11.0, Proportional)),
            (TextStyle::Body, FontId::new(BODY_SIZE, Proportional)),
            (TextStyle::Button, FontId::new(BODY_SIZE, Proportional)),
            (TextStyle::Monospace, FontId::new(13.0, Monospace)),
            (TextStyle::Heading, FontId::new(SECTION_SIZE, Proportional)),
        ]
        .into();
        let sp = &mut s.spacing;
        sp.item_spacing = egui::vec2(SPACE_SM, SPACE_SM);
        sp.button_padding = egui::vec2(SPACE_MD, SPACE_XS);
        sp.interact_size.y = CONTROL_HEIGHT;
        sp.menu_margin = egui::Margin::same(SPACE_SM as i8);
        sp.window_margin = egui::Margin::same(SPACE_LG as i8);

        let v = &mut s.visuals;
        v.panel_fill = BG;
        v.window_fill = PANEL;
        v.window_stroke = Stroke::new(1.0, BORDER);
        v.window_corner_radius = CornerRadius::same(10);
        // Text fields sit darker than both the page and cards.
        v.extreme_bg_color = Color32::from_rgb(8, 17, 21);
        v.faint_bg_color = SIDEBAR;
        v.hyperlink_color = MINT;
        v.warn_fg_color = WARNING;
        v.error_fg_color = DANGER;
        v.weak_text_color = Some(MUTED);
        v.selection.bg_fill = SELECTION;
        // Also the text colour of selected buttons (5.5:1 on SELECTION) and the focused text field outline.
        v.selection.stroke = Stroke::new(1.5, MINT);
        let w = &mut v.widgets;
        w.noninteractive.fg_stroke.color = TEXT;
        w.noninteractive.bg_stroke.color = BORDER;
        for (state, fill) in [
            (&mut w.inactive, SURFACE),
            (&mut w.hovered, BORDER),
            (&mut w.active, BORDER),
            (&mut w.open, SURFACE),
        ] {
            state.weak_bg_fill = fill;
            state.bg_fill = fill;
            state.corner_radius = CornerRadius::same(6);
        }
        w.inactive.fg_stroke.color = TEXT;
        w.inactive.bg_stroke = Stroke::new(1.0, BORDER);
        w.hovered.fg_stroke.color = Color32::WHITE;
        w.hovered.bg_stroke = Stroke::new(1.0, MUTED);
        // Keyboard focus (and press) use the active style: a clear 2 px accent ring.
        w.active.fg_stroke.color = Color32::WHITE;
        w.active.bg_stroke = Stroke::new(2.0, MINT);
    });
}

/// Page title with an optional muted one-line subtitle.
pub fn page_header(ui: &mut Ui, title: &str, subtitle: &str) {
    ui.label(RichText::new(title).size(TITLE_SIZE).color(TEXT).strong());
    if !subtitle.is_empty() {
        ui.label(RichText::new(subtitle).color(MUTED));
    }
    ui.add_space(SPACE_MD);
}

/// Section title inside a card or page.
pub fn section(ui: &mut Ui, title: &str) {
    ui.label(RichText::new(title).size(SECTION_SIZE).strong().color(TEXT));
}

/// A full-width panel grouping one section.
pub fn card<R>(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui) -> R) -> egui::InnerResponse<R> {
    let response = egui::Frame::new()
        .fill(PANEL)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(10)
        .inner_margin(16)
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            add_contents(ui)
        });
    ui.add_space(SPACE_MD);
    response
}

/// The main action of a section.
pub fn primary_button(text: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(text).color(Color32::WHITE).strong()).fill(PRIMARY_FILL)
}

/// Destructive actions: delete, stop, apply live, replace trust. White on red is 7.8:1.
pub fn danger_button(text: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(text).color(Color32::WHITE).strong()).fill(DANGER_FILL)
}

#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    Neutral,
    Success,
    Warning,
    Danger,
}
pub fn kind_color(kind: Kind) -> Color32 {
    match kind {
        Kind::Neutral => MUTED,
        Kind::Success => SUCCESS,
        Kind::Warning => WARNING,
        Kind::Danger => DANGER,
    }
}

/// Small rounded label tinted by status.
pub fn status_chip(ui: &mut Ui, kind: Kind, text: &str) -> egui::Response {
    let color = kind_color(kind);
    egui::Frame::new()
        .fill(color.gamma_multiply(0.14))
        .stroke(Stroke::new(1.0, color.gamma_multiply(0.5)))
        .corner_radius(10)
        .inner_margin(egui::Margin::symmetric(8, 2))
        .show(ui, |ui| ui.label(RichText::new(text).color(color)))
        .inner
}

/// Muted placeholder for lists and tables without rows.
pub fn empty_state(ui: &mut Ui, text: &str) {
    ui.add_space(SPACE_LG);
    ui.vertical_centered(|ui| ui.label(RichText::new(text).color(MUTED)));
    ui.add_space(SPACE_LG);
}

/// Inline error message, red-tinted.
pub fn error_banner(ui: &mut Ui, text: &str) {
    egui::Frame::new()
        .fill(DANGER.gamma_multiply(0.12))
        .stroke(Stroke::new(1.0, DANGER.gamma_multiply(0.6)))
        .corner_radius(6)
        .inner_margin(egui::Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(RichText::new(text).color(DANGER));
        });
}

/// Spinner plus a muted label for running work.
pub fn loading(ui: &mut Ui, text: &str) {
    ui.horizontal(|ui| {
        ui.spinner();
        ui.label(RichText::new(text).color(MUTED));
    });
}

/// Standard table: striped, vertically centred cells, standard row height via [`ROW_HEIGHT`].
pub fn table(ui: &mut Ui) -> TableBuilder<'_> {
    TableBuilder::new(ui)
        .striped(true)
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
}

/// Table column title.
pub fn header_text(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).strong().color(MUTED));
}

/// Label/field grid for forms; fields use [`field`] so all inputs line up.
pub fn form_grid(id: &str) -> egui::Grid {
    egui::Grid::new(id)
        .num_columns(2)
        .spacing([SPACE_LG, SPACE_SM])
        .min_col_width(150.0)
}

/// A fixed-width form input.
pub fn field(ui: &mut Ui, edit: egui::TextEdit<'_>) -> egui::Response {
    ui.add_sized(
        [FIELD_WIDTH, CONTROL_HEIGHT],
        edit.desired_width(FIELD_WIDTH)
            .align(egui::Align2::LEFT_CENTER),
    )
}
