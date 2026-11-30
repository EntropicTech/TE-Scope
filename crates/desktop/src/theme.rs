use eframe::egui::{self, Color32, Frame, Margin, RichText, Stroke, Ui};
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Base {
    Light,
    Dark,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(try_from = "String", into = "String")]
pub struct Hex(Color32);

impl TryFrom<String> for Hex {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let digits = value.strip_prefix('#').filter(|digits| {
            digits.len() == 6 && digits.bytes().all(|digit| digit.is_ascii_hexdigit())
        });
        let rgb = digits
            .and_then(|digits| u32::from_str_radix(digits, 16).ok())
            .ok_or("colors must use #RRGGBB notation")?;
        Ok(Self(Color32::from_rgb(
            (rgb >> 16) as u8,
            (rgb >> 8) as u8,
            rgb as u8,
        )))
    }
}

impl From<Hex> for String {
    fn from(Hex(color): Hex) -> Self {
        format!("#{:02X}{:02X}{:02X}", color.r(), color.g(), color.b())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Swatches<C> {
    pub canvas: C,
    pub sidebar: C,
    pub surface: C,
    pub border: C,
    pub text: C,
    pub muted: C,
    pub accent: C,
    pub success: C,
    pub warning: C,
    pub issue: C,
}

impl<C> Swatches<C> {
    fn map<D>(self, transform: impl Fn(C) -> D) -> Swatches<D> {
        Swatches {
            canvas: transform(self.canvas),
            sidebar: transform(self.sidebar),
            surface: transform(self.surface),
            border: transform(self.border),
            text: transform(self.text),
            muted: transform(self.muted),
            accent: transform(self.accent),
            success: transform(self.success),
            warning: transform(self.warning),
            issue: transform(self.issue),
        }
    }
}

pub type Palette = Swatches<Color32>;

#[derive(Clone, Copy)]
pub enum Tone {
    Neutral,
    Accent,
    Success,
    Warning,
    Issue,
}

impl Tone {
    const ALL: [Self; 5] = [
        Self::Neutral,
        Self::Accent,
        Self::Success,
        Self::Warning,
        Self::Issue,
    ];

    fn color(self, palette: Palette) -> Color32 {
        match self {
            Self::Neutral => palette.muted,
            Self::Accent => palette.accent,
            Self::Success => palette.success,
            Self::Warning => palette.warning,
            Self::Issue => palette.issue,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Profile<C> {
    pub version: u8,
    pub name: String,
    pub base: Base,
    pub colors: Swatches<C>,
}

pub type Template = Profile<Option<Hex>>;

impl Template {
    pub fn resolve(&self) -> Result<Palette, &'static str> {
        if self.version != 1 {
            return Err("Supported theme template version is 1.");
        }
        if self.name.trim() != self.name
            || self.name.is_empty()
            || self.name.chars().count() > 48
            || self.name.chars().any(char::is_control)
        {
            return Err(
                "Use a profile name of 1 to 48 characters without leading or trailing spaces.",
            );
        }
        let overrides = self.colors.map(|hex| hex.map(|color| color.0));
        let base = base_palette(self.base);
        let colors = Palette {
            canvas: overrides.canvas.unwrap_or(base.canvas),
            sidebar: overrides.sidebar.unwrap_or(base.sidebar),
            surface: overrides.surface.unwrap_or(base.surface),
            border: overrides.border.unwrap_or(base.border),
            text: overrides.text.unwrap_or(base.text),
            muted: overrides.muted.unwrap_or(base.muted),
            accent: overrides.accent.unwrap_or(base.accent),
            success: overrides.success.unwrap_or(base.success),
            warning: overrides.warning.unwrap_or(base.warning),
            issue: overrides.issue.unwrap_or(base.issue),
        };
        colors.validate(self.base)?;
        Ok(colors)
    }
}

static BASES: LazyLock<[Palette; 2]> = LazyLock::new(|| {
    [
        include_str!("../themes/light.json"),
        include_str!("../themes/dark.json"),
    ]
    .map(|json| {
        let profile: Profile<Hex> = serde_json::from_str(json).expect("built-in base theme JSON");
        profile.colors.map(|color| color.0)
    })
});

pub static PROFILES: LazyLock<[Template; 3]> = LazyLock::new(|| {
    [
        include_str!("../themes/amethyst.json"),
        include_str!("../themes/forest.json"),
        include_str!("../themes/sand.json"),
    ]
    .map(|json| serde_json::from_str(json).expect("built-in profile JSON"))
});

pub fn base_palette(base: Base) -> Palette {
    BASES[base as usize]
}

pub fn template_json(name: String, base: Base, colors: Palette) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec_pretty(&Profile {
        version: 1,
        name,
        base,
        colors: colors.map(Hex),
    })
}

pub struct ChartColors {
    pub cpu: Color32,
    pub memory: Color32,
    pub gpu: Color32,
    pub disk: Color32,
    pub network: Color32,
    pub power: Color32,
}

pub fn chart_colors(base: Base) -> ChartColors {
    match base {
        Base::Dark => ChartColors {
            cpu: Color32::from_rgb(110, 225, 211),
            memory: Color32::from_rgb(196, 169, 255),
            gpu: Color32::from_rgb(128, 181, 255),
            disk: Color32::from_rgb(244, 165, 201),
            network: Color32::from_rgb(135, 227, 171),
            power: Color32::from_rgb(255, 205, 136),
        },
        Base::Light => ChartColors {
            cpu: Color32::from_rgb(15, 99, 96),
            memory: Color32::from_rgb(91, 52, 145),
            gpu: Color32::from_rgb(32, 82, 151),
            disk: Color32::from_rgb(142, 42, 89),
            network: Color32::from_rgb(34, 97, 53),
            power: Color32::from_rgb(135, 75, 10),
        },
    }
}

impl Palette {
    fn validate(self, base: Base) -> Result<(), &'static str> {
        let enough = |foreground, background| contrast(foreground, background) >= 4.5;
        let backgrounds = [self.canvas, self.sidebar, self.surface];
        if !backgrounds
            .into_iter()
            .all(|bg| enough(self.text, bg) && enough(self.muted, bg))
        {
            return Err(
                "Text and muted text need at least 4.5:1 contrast on the canvas, sidebar, and surface.",
            );
        }
        if ![self.accent, self.success, self.warning, self.issue]
            .into_iter()
            .all(|color| backgrounds.into_iter().all(|bg| enough(color, bg)))
        {
            return Err(
                "Accent and status colors need at least 4.5:1 contrast on the canvas, sidebar, and surface.",
            );
        }
        let charts = chart_colors(base);
        if ![
            charts.cpu,
            charts.memory,
            charts.gpu,
            charts.disk,
            charts.network,
            charts.power,
        ]
        .into_iter()
        .all(|color| enough(color, self.surface))
        {
            return Err(
                "The surface needs more contrast with the chart colors. Use a lighter or darker surface, or change the base.",
            );
        }
        Ok(())
    }

    // Reduce the tint for custom palettes whose foreground already sits close to the contrast limit.
    fn tinted_surface(self, tint: Color32, foreground: Color32, strength: u8) -> Color32 {
        let mut weight = strength;
        while weight > 0 {
            let tinted = mix(self.surface, tint, weight);
            if contrast(foreground, tinted) >= 4.5 {
                return tinted;
            }
            weight /= 2;
        }
        self.surface
    }
}

fn mix(background: Color32, tint: Color32, weight: u8) -> Color32 {
    let mix = |bg: u8, fg: u8| {
        ((u16::from(bg) * (100 - u16::from(weight)) + u16::from(fg) * u16::from(weight)) / 100)
            as u8
    };
    Color32::from_rgb(
        mix(background.r(), tint.r()),
        mix(background.g(), tint.g()),
        mix(background.b(), tint.b()),
    )
}

fn contrast(first: Color32, second: Color32) -> f32 {
    let channel = |value: u8| {
        let value = f32::from(value) / 255.0;
        if value <= 0.04045 {
            value / 12.92
        } else {
            ((value + 0.055) / 1.055).powf(2.4)
        }
    };
    let luminance = |color: Color32| {
        0.2126 * channel(color.r()) + 0.7152 * channel(color.g()) + 0.0722 * channel(color.b())
    };
    let (first, second) = (luminance(first), luminance(second));
    (first.max(second) + 0.05) / (first.min(second) + 0.05)
}

#[derive(Clone, Copy)]
struct WindowColors {
    palette: Palette,
    primary_fill: Color32,
    status_fills: [Color32; 5],
}

impl WindowColors {
    fn new(palette: Palette) -> Self {
        Self {
            primary_fill: palette.tinted_surface(palette.accent, palette.accent, 18),
            status_fills: Tone::ALL.map(|tone| {
                let color = tone.color(palette);
                palette.tinted_surface(color, color, 14)
            }),
            palette,
        }
    }

    fn style(self, base: Base) -> egui::Style {
        let p = self.palette;
        let mut visuals = match base {
            Base::Light => egui::Visuals::light(),
            Base::Dark => egui::Visuals::dark(),
        };
        let highlight = p.tinted_surface(p.accent, p.text, 26);
        let active = p.tinted_surface(p.accent, p.text, 34);
        let inset = p.tinted_surface(p.text, p.text, 6);
        visuals.panel_fill = p.canvas;
        visuals.window_fill = p.surface;
        visuals.window_stroke = Stroke::new(1.0_f32, p.border);
        visuals.extreme_bg_color = p.canvas;
        visuals.faint_bg_color = inset;
        visuals.code_bg_color = inset;
        visuals.override_text_color = Some(p.text);
        visuals.hyperlink_color = p.accent;
        visuals.warn_fg_color = p.warning;
        visuals.error_fg_color = p.issue;
        visuals.selection.bg_fill = highlight;
        visuals.selection.stroke = Stroke::new(1.0_f32, p.accent);
        let widgets = &mut visuals.widgets;
        widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.border);
        widgets.inactive.weak_bg_fill = p.tinted_surface(p.text, p.text, 9);
        widgets.hovered.weak_bg_fill = p.tinted_surface(p.text, p.text, 16);
        widgets.active.weak_bg_fill = active;
        widgets.open.weak_bg_fill = highlight;
        for widget in [
            &mut widgets.inactive,
            &mut widgets.hovered,
            &mut widgets.active,
            &mut widgets.open,
        ] {
            widget.bg_fill = widget.weak_bg_fill;
            widget.fg_stroke.color = p.text;
        }
        widgets.hovered.bg_stroke = Stroke::new(1.0_f32, p.muted);
        widgets.active.bg_stroke = Stroke::new(1.0_f32, p.accent);
        widgets.open.bg_stroke = Stroke::new(1.0_f32, p.accent);
        let mut style = egui::Style {
            visuals,
            ..egui::Style::default()
        };
        style
            .text_styles
            .insert(egui::TextStyle::Small, egui::FontId::proportional(12.0));
        style.spacing.item_spacing = egui::vec2(9.0, 8.0);
        style.spacing.button_padding = egui::vec2(10.0, 5.0);
        style.spacing.interact_size.y = 28.0;
        style
    }
}

const COLORS: &str = "optimizer window colors";

pub fn install(ctx: &egui::Context, selected: Option<(Base, Palette)>) {
    let mut palettes = *BASES;
    if let Some((base, palette)) = selected {
        palettes[base as usize] = palette;
    }
    let colors = palettes.map(WindowColors::new);
    ctx.data_mut(|data| data.insert_temp(egui::Id::new(COLORS), colors));
    ctx.set_style_of(
        egui::Theme::Light,
        colors[Base::Light as usize].style(Base::Light),
    );
    ctx.set_style_of(
        egui::Theme::Dark,
        colors[Base::Dark as usize].style(Base::Dark),
    );
    let (preference, native) = match selected.map(|(base, _)| base) {
        Some(Base::Light) => (egui::ThemePreference::Light, egui::SystemTheme::Light),
        Some(Base::Dark) => (egui::ThemePreference::Dark, egui::SystemTheme::Dark),
        None => (
            egui::ThemePreference::System,
            egui::SystemTheme::SystemDefault,
        ),
    };
    ctx.set_theme(preference);
    ctx.send_viewport_cmd(egui::ViewportCommand::SetTheme(native));
    ctx.request_repaint();
}

pub fn active_base(ctx: &egui::Context) -> Base {
    match ctx.theme() {
        egui::Theme::Light => Base::Light,
        egui::Theme::Dark => Base::Dark,
    }
}

static DEFAULT_WINDOW_COLORS: LazyLock<[WindowColors; 2]> =
    LazyLock::new(|| BASES.map(WindowColors::new));

fn window_colors(ctx: &egui::Context) -> WindowColors {
    let colors = ctx.data(|data| data.get_temp::<[WindowColors; 2]>(egui::Id::new(COLORS)));
    colors.as_ref().unwrap_or(&DEFAULT_WINDOW_COLORS)[active_base(ctx) as usize]
}

pub fn palette(ctx: &egui::Context) -> Palette {
    window_colors(ctx).palette
}

pub fn panel(fill: Color32, margin: i8) -> Frame {
    Frame::new().fill(fill).inner_margin(Margin::same(margin))
}

pub fn card<T>(ui: &mut Ui, contents: impl FnOnce(&mut Ui) -> T) -> T {
    card_with_margin(ui, 15, contents)
}

pub fn card_with_margin<T>(ui: &mut Ui, margin: i8, contents: impl FnOnce(&mut Ui) -> T) -> T {
    let p = palette(ui.ctx());
    panel(p.surface, margin)
        .stroke(Stroke::new(1.0_f32, p.border))
        .corner_radius(10.0)
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            contents(ui)
        })
        .inner
}

pub fn title(ui: &mut Ui, title: &str) {
    ui.heading(RichText::new(title).size(28.0).strong());
}

pub fn section(ui: &mut Ui, title: impl Into<String>) {
    ui.heading(
        RichText::new(title)
            .size(19.0)
            .strong()
            .color(palette(ui.ctx()).accent),
    );
}

pub fn status(ui: &mut Ui, label: impl Into<String>, tone: Tone) -> egui::Response {
    let colors = window_colors(ui.ctx());
    Frame::new()
        .fill(colors.status_fills[tone as usize])
        .corner_radius(5.0)
        .inner_margin(Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.label(
                RichText::new(label)
                    .small()
                    .strong()
                    .color(tone.color(colors.palette)),
            )
        })
        .response
}

pub fn muted(ui: &mut Ui, label: impl Into<String>) {
    ui.label(RichText::new(label).color(palette(ui.ctx()).muted).small());
}

pub fn primary<'a>(ui: &Ui, label: &'a str) -> egui::Button<'a> {
    let style = window_colors(ui.ctx());
    egui::Button::new(RichText::new(label).strong().color(style.palette.accent))
        .fill(style.primary_fill)
        .stroke(Stroke::new(1.0_f32, style.palette.accent))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shipped_palettes_have_legible_text_and_round_trip_as_templates() {
        let profiles = [
            ("Light", Base::Light, base_palette(Base::Light)),
            ("Dark", Base::Dark, base_palette(Base::Dark)),
        ];
        for (name, base, palette) in profiles.into_iter().chain(PROFILES.iter().map(|profile| {
            (
                profile.name.as_str(),
                profile.base,
                profile.resolve().unwrap(),
            )
        })) {
            palette.validate(base).unwrap();
            let colors = WindowColors::new(palette);
            for tone in Tone::ALL {
                assert!(contrast(tone.color(palette), colors.status_fills[tone as usize]) >= 4.5);
            }
            let json = template_json(name.to_owned(), base, palette).unwrap();
            let exported: Template = serde_json::from_slice(&json).unwrap();
            assert_eq!(exported.resolve().unwrap(), palette);
        }
    }

    #[test]
    fn sparse_templates_inherit_and_reject_invalid_colors() {
        let json = r##"{"version":1,"name":"Copper","base":"dark","colors":{"accent":"#F0B686"}}"##;
        let mut template: Template = serde_json::from_str(json).unwrap();
        let palette = template.resolve().unwrap();
        assert_eq!(palette.surface, base_palette(Base::Dark).surface);
        assert_eq!(palette.accent, Color32::from_rgb(240, 182, 134));
        template.colors.accent = Some(Hex(palette.surface));
        assert!(template.resolve().is_err());
        assert!(serde_json::from_str::<Template>(&json.replace("F0B686", "F0B686FF")).is_err());
        assert!(serde_json::from_str::<Template>(&json.replace("accent", "acent")).is_err());
    }

    #[test]
    fn system_mode_uses_the_matching_custom_base_style() {
        let ctx = egui::Context::default();
        install(&ctx, None);
        for (base, reported) in [
            (Base::Dark, egui::Theme::Dark),
            (Base::Light, egui::Theme::Light),
        ] {
            let input = egui::RawInput {
                system_theme: Some(reported),
                ..Default::default()
            };
            let _ = ctx.run(input, |_| {
                assert_eq!(active_base(&ctx), base);
                assert_eq!(ctx.style().visuals.panel_fill, base_palette(base).canvas);
                assert_eq!(palette(&ctx), base_palette(base));
            });
        }
    }
}
