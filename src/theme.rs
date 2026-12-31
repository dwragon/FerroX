//! Look of the whole window: a few palettes in the spirit of MobaXterm.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use eframe::egui::{
    self, Color32, Context, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin,
    Stroke, TextStyle, Ui, Vec2, Visuals,
};

pub struct Palette {
    /// Stable key in settings.toml.
    pub id: &'static str,
    pub name: &'static str,
    pub light: bool,
    bg_deep: u32,
    bg_app: u32,
    bg_panel: u32,
    bg_surface: u32,
    bg_elevated: u32,
    border: u32,
    fg: u32,
    muted: u32,
    faint: u32,
    accent: u32,
    accent_soft: u32,
    cyan: u32,
    green: u32,
    yellow: u32,
    red: u32,
    orange: u32,
    pink: u32,
    hover: u32,
}

/// The first one is the default.
pub const PALETTES: [Palette; 4] = [
    Palette {
        id: "moba",
        name: "Тёмная (как в Moba)",
        light: false,
        bg_deep: 0x171717,
        bg_app: 0x1e1e1e,
        bg_panel: 0x242424,
        bg_surface: 0x2b2b2b,
        bg_elevated: 0x373737,
        border: 0x474747,
        fg: 0xeeeeee,
        muted: 0xaaaaaa,
        faint: 0x787878,
        accent: 0x5ab0f0,
        accent_soft: 0x244969,
        cyan: 0x6fd3e8,
        green: 0x5fd96b,
        yellow: 0xf2c94c,
        red: 0xf05a50,
        orange: 0xf5a042,
        pink: 0xe07ad8,
        hover: 0x444444,
    },
    Palette {
        id: "dracula",
        name: "Dracula",
        light: false,
        bg_deep: 0x191a21,
        bg_app: 0x21222c,
        bg_panel: 0x262835,
        bg_surface: 0x282a36,
        bg_elevated: 0x383a4a,
        border: 0x4c4f69,
        fg: 0xf8f8f2,
        muted: 0xb4b7cc,
        faint: 0x7d84a8,
        accent: 0xbd93f9,
        accent_soft: 0x44475a,
        cyan: 0x8be9fd,
        green: 0x50fa7b,
        yellow: 0xf1fa8c,
        red: 0xff5555,
        orange: 0xffb86c,
        pink: 0xff79c6,
        hover: 0x44475a,
    },
    Palette {
        id: "black",
        name: "Чёрная (контрастная)",
        light: false,
        bg_deep: 0x000000,
        bg_app: 0x000000,
        bg_panel: 0x080808,
        bg_surface: 0x101010,
        bg_elevated: 0x1f1f1f,
        border: 0x5a5a5a,
        fg: 0xffffff,
        muted: 0xc8c8c8,
        faint: 0x909090,
        accent: 0x4fc3ff,
        accent_soft: 0x103a5c,
        cyan: 0x5fffff,
        green: 0x5fff5f,
        yellow: 0xffff5f,
        red: 0xff6b6b,
        orange: 0xffb04f,
        pink: 0xff7fff,
        hover: 0x2e2e2e,
    },
    Palette {
        id: "light",
        name: "Светлая",
        light: true,
        bg_deep: 0xe4e6ea,
        bg_app: 0xfafafa,
        bg_panel: 0xf0f1f3,
        bg_surface: 0xffffff,
        bg_elevated: 0xd5d9e0,
        border: 0xc4c8d0,
        fg: 0x1f2328,
        muted: 0x4f5661,
        faint: 0x737a85,
        accent: 0x0b62c4,
        accent_soft: 0xcfe3fb,
        cyan: 0x00707c,
        green: 0x17752a,
        yellow: 0x855c00,
        red: 0xc0261a,
        orange: 0xa65300,
        pink: 0x93278f,
        hover: 0xc9ced7,
    },
];

static PALETTE: AtomicUsize = AtomicUsize::new(0);

pub fn palette() -> &'static Palette {
    &PALETTES[PALETTE.load(Ordering::Relaxed) % PALETTES.len()]
}

fn rgb(value: u32) -> Color32 {
    let [_, r, g, b] = value.to_be_bytes();
    Color32::from_rgb(r, g, b)
}

pub fn bg_deep() -> Color32 {
    rgb(palette().bg_deep)
}

pub fn bg_app() -> Color32 {
    rgb(palette().bg_app)
}

pub fn bg_panel() -> Color32 {
    rgb(palette().bg_panel)
}

pub fn bg_surface() -> Color32 {
    rgb(palette().bg_surface)
}

pub fn bg_elevated() -> Color32 {
    rgb(palette().bg_elevated)
}

pub fn border() -> Color32 {
    rgb(palette().border)
}

pub fn fg() -> Color32 {
    rgb(palette().fg)
}

pub fn muted() -> Color32 {
    rgb(palette().muted)
}

pub fn faint() -> Color32 {
    rgb(palette().faint)
}

pub fn accent() -> Color32 {
    rgb(palette().accent)
}

pub fn accent_soft() -> Color32 {
    rgb(palette().accent_soft)
}

pub fn cyan() -> Color32 {
    rgb(palette().cyan)
}

pub fn green() -> Color32 {
    rgb(palette().green)
}

pub fn yellow() -> Color32 {
    rgb(palette().yellow)
}

pub fn red() -> Color32 {
    rgb(palette().red)
}

pub fn orange() -> Color32 {
    rgb(palette().orange)
}

pub fn pink() -> Color32 {
    rgb(palette().pink)
}

/// Switch the window to a saved theme; anything unknown means the default.
pub fn set(ctx: &Context, id: Option<&str>) {
    let index = PALETTES.iter().position(|p| Some(p.id) == id).unwrap_or(0);
    PALETTE.store(index, Ordering::Relaxed);
    apply_style(ctx);
    // Ask the window manager for a matching title bar.
    ctx.send_viewport_cmd(egui::ViewportCommand::SetTheme(if palette().light {
        egui::SystemTheme::Light
    } else {
        egui::SystemTheme::Dark
    }));
}

pub fn install(ctx: &Context) {
    install_fonts(ctx);
    apply_style(ctx);
}

const ICON_FONT: &str = "ferrox_icons";

pub fn icon_font(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name(ICON_FONT.into()))
}

/// A Phosphor glyph as widget text.
pub fn icon(glyph: &str, size: f32, color: Color32) -> egui::RichText {
    egui::RichText::new(glyph)
        .font(icon_font(size))
        .color(color)
}

/// An icon followed by a caption.
pub fn icon_label(glyph: &str, color: Color32, text: &str) -> egui::text::LayoutJob {
    let mut job = egui::text::LayoutJob::default();
    let format = |font_id, color| egui::TextFormat {
        font_id,
        color,
        valign: egui::Align::Center,
        ..Default::default()
    };
    job.append(glyph, 0.0, format(icon_font(15.0), color));
    let body = FontId::new(13.5, FontFamily::Proportional);
    job.append(text, 8.0, format(body, fg()));
    job
}

fn install_fonts(ctx: &Context) {
    let mut fonts = FontDefinitions::default();
    fonts.font_data.insert(
        "ferrox_inter".to_owned(),
        Arc::new(FontData::from_static(include_bytes!(
            "../assets/fonts/Inter-Variable.ttf"
        ))),
    );
    fonts.font_data.insert(
        "ferrox_jetbrains".to_owned(),
        Arc::new(FontData::from_static(include_bytes!(
            "../assets/fonts/JetBrainsMono-Regular.ttf"
        ))),
    );
    fonts.font_data.insert(
        "ferrox_jetbrains_bold".to_owned(),
        Arc::new(FontData::from_static(include_bytes!(
            "../assets/fonts/JetBrainsMono-Bold.ttf"
        ))),
    );
    if let Some(family) = fonts.families.get_mut(&FontFamily::Proportional) {
        family.insert(0, "ferrox_inter".to_owned());
        family.push("ferrox_jetbrains".to_owned());
    }
    if let Some(family) = fonts.families.get_mut(&FontFamily::Monospace) {
        family.insert(0, "ferrox_jetbrains".to_owned());
    }
    fonts.families.insert(
        FontFamily::Name("ferrox_brand".into()),
        vec!["ferrox_jetbrains_bold".to_owned()],
    );
    // A family of its own: the icon font also has Latin letters and shares
    // private-use code points with Inter.
    fonts.font_data.insert(
        ICON_FONT.to_owned(),
        Arc::new(egui_phosphor::Variant::Fill.font_data()),
    );
    fonts.families.insert(
        FontFamily::Name(ICON_FONT.into()),
        vec![ICON_FONT.to_owned()],
    );
    ctx.set_fonts(fonts);
}

fn apply_style(ctx: &Context) {
    ctx.set_theme(if palette().light {
        egui::Theme::Light
    } else {
        egui::Theme::Dark
    });
    let mut style = (*ctx.style()).clone();
    style.text_styles = [
        (
            TextStyle::Heading,
            FontId::new(26.0, FontFamily::Proportional),
        ),
        (TextStyle::Body, FontId::new(14.0, FontFamily::Proportional)),
        (
            TextStyle::Button,
            FontId::new(13.5, FontFamily::Proportional),
        ),
        (
            TextStyle::Small,
            FontId::new(11.5, FontFamily::Proportional),
        ),
        (
            TextStyle::Monospace,
            FontId::new(12.5, FontFamily::Monospace),
        ),
    ]
    .into();
    style.spacing.item_spacing = Vec2::new(8.0, 8.0);
    style.spacing.button_padding = Vec2::new(12.0, 7.0);
    style.spacing.window_margin = Margin::same(18);
    style.spacing.menu_margin = Margin::same(8);
    style.spacing.interact_size.y = 30.0;
    style.visuals = visuals();
    ctx.set_style(style);
}

fn visuals() -> Visuals {
    let mut v = if palette().light {
        Visuals::light()
    } else {
        Visuals::dark()
    };
    // No `override_text_color`: it also paints field hints like typed text.
    // Every widget state below already uses `fg()`.
    v.override_text_color = None;
    v.panel_fill = bg_app();
    v.window_fill = bg_surface();
    v.window_stroke = Stroke::new(1.0_f32, border());
    v.window_corner_radius = CornerRadius::same(8);
    v.menu_corner_radius = CornerRadius::same(5);
    v.popup_shadow = egui::epaint::Shadow {
        offset: [0, 8],
        blur: 24,
        spread: 0,
        color: Color32::from_black_alpha(100),
    };
    v.window_shadow = v.popup_shadow;
    v.extreme_bg_color = bg_deep();
    v.faint_bg_color = bg_surface();
    v.code_bg_color = bg_elevated();
    v.hyperlink_color = cyan();
    v.warn_fg_color = orange();
    v.error_fg_color = red();
    v.selection.bg_fill = accent_soft();
    v.selection.stroke = Stroke::new(1.0_f32, fg());

    v.widgets.noninteractive.bg_fill = bg_surface();
    v.widgets.noninteractive.weak_bg_fill = bg_surface();
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, border());
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, fg());
    v.widgets.noninteractive.corner_radius = CornerRadius::same(4);

    v.widgets.inactive.bg_fill = bg_elevated();
    v.widgets.inactive.weak_bg_fill = bg_elevated();
    v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, border());
    v.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, fg());
    v.widgets.inactive.corner_radius = CornerRadius::same(4);
    v.widgets.inactive.expansion = 0.0;

    v.widgets.hovered.bg_fill = rgb(palette().hover);
    v.widgets.hovered.weak_bg_fill = rgb(palette().hover);
    v.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, accent());
    v.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, fg());
    v.widgets.hovered.corner_radius = CornerRadius::same(4);
    v.widgets.hovered.expansion = 0.0;

    v.widgets.active.bg_fill = accent_soft();
    v.widgets.active.weak_bg_fill = accent_soft();
    v.widgets.active.bg_stroke = Stroke::new(1.0_f32, accent());
    v.widgets.active.fg_stroke = Stroke::new(1.0_f32, fg());
    v.widgets.active.corner_radius = CornerRadius::same(4);
    v.widgets.active.expansion = 0.0;

    v.widgets.open.bg_fill = bg_elevated();
    v.widgets.open.weak_bg_fill = bg_elevated();
    v.widgets.open.bg_stroke = Stroke::new(1.0_f32, accent());
    v.widgets.open.fg_stroke = Stroke::new(1.0_f32, fg());
    v.widgets.open.corner_radius = CornerRadius::same(4);
    v
}

pub fn primary_button(ui: &mut Ui, label: &str) -> egui::Response {
    ui.add(
        egui::Button::new(egui::RichText::new(label).color(bg_deep()).size(13.5))
            .fill(accent())
            .stroke(Stroke::new(1.0_f32, accent()))
            .corner_radius(CornerRadius::same(4))
            .min_size(Vec2::new(0.0, 34.0)),
    )
}

pub fn secondary_button(ui: &mut Ui, label: &str) -> egui::Response {
    ui.add(
        egui::Button::new(egui::RichText::new(label).color(fg()).size(13.0))
            .fill(bg_elevated())
            .stroke(Stroke::new(1.0_f32, border()))
            .corner_radius(CornerRadius::same(4)),
    )
}

pub fn danger_button(ui: &mut Ui, label: &str) -> egui::Response {
    ui.add(
        egui::Button::new(egui::RichText::new(label).color(bg_deep()).size(13.5))
            .fill(red())
            .stroke(Stroke::new(1.0_f32, red()))
            .corner_radius(CornerRadius::same(4))
            .min_size(Vec2::new(0.0, 34.0)),
    )
}

/// A small flat button for toolbar actions and tab close glyphs.
pub fn flat_button(ui: &mut Ui, label: &str, tint: Color32) -> egui::Response {
    ui.add(
        egui::Button::new(egui::RichText::new(label).color(tint).size(13.0))
            .fill(Color32::TRANSPARENT)
            .stroke(Stroke::NONE)
            .corner_radius(CornerRadius::same(6)),
    )
}

/// Restrained inline tag used for "SSH", "local", grouped metadata.
pub fn chip(ui: &mut Ui, label: &str, color: Color32) {
    egui::Frame::new()
        .fill(Color32::from_rgba_unmultiplied(
            color.r(),
            color.g(),
            color.b(),
            24,
        ))
        .corner_radius(CornerRadius::same(5))
        .inner_margin(Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(label).size(10.0).color(color));
        });
}
