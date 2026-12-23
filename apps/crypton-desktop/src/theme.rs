//! Identidad visual y componentes reutilizables (especificación de interfaz,
//! `docs/ui/README.md` § 2–3 y § 9).
//!
//! Sobria y funcional: el color solo indica estado y siempre va acompañado
//! de texto o de un símbolo, para no depender únicamente de él.

use std::cell::Cell;

use eframe::egui::{
    self, Button, Color32, CornerRadius, Frame, Margin, RichText, Stroke, TextStyle, Ui,
};

// Marca: iguales en los dos modos, siempre sobre fondo azul marino o turquesa.
pub const NAVY: Color32 = rgb(0x14284B);
pub const TEAL: Color32 = rgb(0x1B8A8F);
pub const WHITE: Color32 = rgb(0xFFFFFF);
/// Fondo de la barra lateral y de las cabeceras de marca.
pub const NAVY_DARK: Color32 = rgb(0x0E1D38);
/// Elemento seleccionado o resaltado sobre fondo azul marino.
pub const NAVY_SOFT: Color32 = rgb(0x223D6A);
/// Texto secundario sobre fondo azul marino.
pub const ON_NAVY_MUTED: Color32 = rgb(0xA9B6C8);
/// Botón destructivo, con texto blanco.
const DANGER: Color32 = rgb(0xB71C1C);

const fn rgb(c: u32) -> Color32 {
    Color32::from_rgb((c >> 16) as u8, (c >> 8) as u8, c as u8)
}

/// Colores del contenido, que cambian con el modo. Los de estado conservan su
/// significado en los dos.
#[derive(Debug)]
struct Palette {
    paper: Color32,
    surface: Color32,
    line: Color32,
    ink: Color32,
    muted: Color32,
    title: Color32,
    ok: Color32,
    warn: Color32,
    err: Color32,
    info: Color32,
    ok_bg: Color32,
    warn_bg: Color32,
    err_bg: Color32,
    info_bg: Color32,
    faint: Color32,
    button: Color32,
    button_hover: Color32,
    selection: Color32,
    tile_hover: Color32,
}

const LIGHT: Palette = Palette {
    paper: rgb(0xF4F5F2),
    surface: rgb(0xFFFFFF),
    line: rgb(0xD9DEE5),
    ink: rgb(0x303844),
    muted: rgb(0x6B7480),
    title: NAVY,
    ok: rgb(0x2A752E),
    warn: rgb(0xA86200),
    err: rgb(0xB71C1C),
    info: rgb(0x1F5FA8),
    ok_bg: rgb(0xE6F2E7),
    warn_bg: rgb(0xFBF0DC),
    err_bg: rgb(0xF8E3E3),
    info_bg: rgb(0xE3ECF7),
    faint: rgb(0xECEEF1),
    button: rgb(0xE8EBEF),
    button_hover: rgb(0xDDE3EA),
    selection: rgb(0xC9E6E7),
    tile_hover: rgb(0xF2F8F8),
};

const DARK: Palette = Palette {
    paper: rgb(0x11161D),
    surface: rgb(0x1B222C),
    line: rgb(0x374250),
    ink: rgb(0xD9DFE7),
    muted: rgb(0x9DA8B6),
    title: rgb(0xC3D5F3),
    ok: rgb(0x7FCC89),
    warn: rgb(0xEFB65A),
    err: rgb(0xF29090),
    info: rgb(0x8ABAF1),
    ok_bg: rgb(0x1A3020),
    warn_bg: rgb(0x382B14),
    err_bg: rgb(0x3D2022),
    info_bg: rgb(0x1A2C44),
    faint: rgb(0x212A35),
    button: rgb(0x2A3441),
    button_hover: rgb(0x344050),
    selection: rgb(0x1D5257),
    tile_hover: rgb(0x212C37),
};

thread_local! {
    static IS_DARK: Cell<bool> = const { Cell::new(false) };
}

fn colors() -> &'static Palette {
    if IS_DARK.get() {
        &DARK
    } else {
        &LIGHT
    }
}

/// Fondo de la ventana.
pub fn paper() -> Color32 {
    colors().paper
}
/// Fondo de paneles y tarjetas.
pub fn surface() -> Color32 {
    colors().surface
}
/// Bordes y separadores.
pub fn line() -> Color32 {
    colors().line
}
/// Texto normal.
pub fn ink() -> Color32 {
    colors().ink
}
/// Texto secundario.
pub fn muted() -> Color32 {
    colors().muted
}
/// Títulos y nombres destacados sobre el contenido.
pub fn heading() -> Color32 {
    colors().title
}
pub fn ok() -> Color32 {
    colors().ok
}
pub fn warn() -> Color32 {
    colors().warn
}
pub fn err() -> Color32 {
    colors().err
}

/// Aspecto elegido en Configuración.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Appearance {
    #[default]
    Light,
    Dark,
    /// El del sistema operativo; claro si no lo indica.
    System,
}

impl Appearance {
    pub const ALL: [Self; 3] = [Self::Light, Self::Dark, Self::System];

    /// Nombre en el archivo de preferencias.
    pub fn code(self) -> &'static str {
        match self {
            Self::Light => "claro",
            Self::Dark => "oscuro",
            Self::System => "sistema",
        }
    }

    pub fn from_code(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.code() == code.trim())
    }

    pub fn is_dark(self, ctx: &egui::Context) -> bool {
        match self {
            Self::Light => false,
            Self::Dark => true,
            Self::System => ctx.system_theme() == Some(egui::Theme::Dark),
        }
    }
}

/// Nivel de un mensaje o estado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Info,
    Ok,
    Warn,
    Error,
}

impl Level {
    pub fn color(self) -> Color32 {
        match self {
            Level::Info => colors().info,
            Level::Ok => colors().ok,
            Level::Warn => colors().warn,
            Level::Error => colors().err,
        }
    }

    fn background(self) -> Color32 {
        match self {
            Level::Info => colors().info_bg,
            Level::Ok => colors().ok_bg,
            Level::Warn => colors().warn_bg,
            Level::Error => colors().err_bg,
        }
    }

    /// Símbolo que acompaña al color (accesibilidad: no solo color).
    pub fn symbol(self) -> &'static str {
        match self {
            Level::Info => "ℹ",
            Level::Ok => "✔",
            Level::Warn => "⚠",
            Level::Error => "✖",
        }
    }
}

/// Aplica la identidad visual, en claro u oscuro, a todos los estilos.
pub fn apply(ctx: &egui::Context, dark: bool) {
    IS_DARK.set(dark);
    let c = colors();
    ctx.set_theme(if dark {
        egui::Theme::Dark
    } else {
        egui::Theme::Light
    });
    ctx.all_styles_mut(|style| {
        use egui::FontFamily::{Monospace, Proportional};
        use egui::FontId;
        style.text_styles = [
            (TextStyle::Heading, FontId::new(17.0, Proportional)),
            (TextStyle::Body, FontId::new(13.0, Proportional)),
            (TextStyle::Button, FontId::new(13.0, Proportional)),
            (TextStyle::Small, FontId::new(11.0, Proportional)),
            (TextStyle::Monospace, FontId::new(12.0, Monospace)),
        ]
        .into();
        // Compacta: que quepa en una ventana pequeña sin perder legibilidad.
        style.spacing.item_spacing = egui::vec2(6.0, 4.0);
        style.spacing.button_padding = egui::vec2(8.0, 3.0);
        style.spacing.interact_size.y = 22.0;
        style.animation_time = 0.0; // sin animaciones decorativas

        let v = &mut style.visuals;
        v.dark_mode = dark;
        v.panel_fill = c.paper;
        v.window_fill = c.surface;
        v.window_stroke = Stroke::new(1.0, c.line);
        v.window_corner_radius = CornerRadius::same(6);
        v.window_shadow = egui::epaint::Shadow {
            offset: [0, 4],
            blur: 16,
            spread: 0,
            color: Color32::from_black_alpha(40),
        };
        v.popup_shadow = egui::epaint::Shadow::NONE;
        v.menu_corner_radius = CornerRadius::same(3);
        v.extreme_bg_color = if dark { c.paper } else { c.surface };
        v.faint_bg_color = c.faint;
        v.hyperlink_color = c.info;
        v.warn_fg_color = c.warn;
        v.error_fg_color = c.err;
        v.selection.bg_fill = c.selection;
        v.selection.stroke = Stroke::new(1.0, c.title);
        v.override_text_color = None;

        let w = &mut v.widgets;
        w.noninteractive.fg_stroke = Stroke::new(1.0, c.ink);
        w.noninteractive.bg_stroke = Stroke::new(1.0, c.line);
        w.noninteractive.bg_fill = c.surface;
        for (wv, fill, stroke) in [
            (&mut w.inactive, c.button, c.line),
            (&mut w.hovered, c.button_hover, TEAL),
            (&mut w.active, c.selection, TEAL),
            (&mut w.open, c.button_hover, TEAL),
        ] {
            wv.bg_fill = fill;
            wv.weak_bg_fill = fill;
            wv.bg_stroke = Stroke::new(1.0, stroke);
            wv.fg_stroke = Stroke::new(1.0, c.ink);
            wv.corner_radius = CornerRadius::same(4);
            wv.expansion = 0.0;
        }
    });
}

// ---------------------------------------------------------------- componentes

/// Título de pantalla con una línea de contexto.
pub fn screen_title(ui: &mut Ui, title: &str, subtitle: &str) {
    ui.label(RichText::new(title).size(19.0).color(heading()).strong());
    // Filete de acento bajo el título.
    let (rect, _) = ui.allocate_exact_size(egui::vec2(36.0, 3.0), egui::Sense::hover());
    ui.painter().rect_filled(rect, CornerRadius::same(1), TEAL);
    if !subtitle.is_empty() {
        ui.label(RichText::new(subtitle).small().color(muted()));
    }
    ui.add_space(6.0);
}

/// Marca de CRYPTON: escudo con cerradura, dibujado (sin imágenes externas).
pub fn logo(ui: &mut Ui, size: f32, fill: Color32, hole: Color32) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    let p = |x: f32, y: f32| rect.min + egui::vec2(x * size, y * size);
    let painter = ui.painter();
    painter.add(egui::Shape::convex_polygon(
        vec![
            p(0.5, 0.04),
            p(0.9, 0.18),
            p(0.88, 0.52),
            p(0.5, 0.96),
            p(0.12, 0.52),
            p(0.1, 0.18),
        ],
        fill,
        Stroke::NONE,
    ));
    painter.circle_filled(p(0.5, 0.42), 0.11 * size, hole);
    painter.add(egui::Shape::convex_polygon(
        vec![p(0.45, 0.45), p(0.55, 0.45), p(0.58, 0.7), p(0.42, 0.7)],
        hole,
        Stroke::NONE,
    ));
    resp
}

/// Panel delimitado con título.
pub fn card<R>(ui: &mut Ui, title: &str, add: impl FnOnce(&mut Ui) -> R) -> R {
    Frame::new()
        .fill(surface())
        .stroke(Stroke::new(1.0, line()))
        .corner_radius(CornerRadius::same(6))
        .shadow(egui::epaint::Shadow {
            offset: [0, 1],
            blur: 4,
            spread: 0,
            color: Color32::from_black_alpha(18),
        })
        .inner_margin(Margin::symmetric(12, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 4.0;
            if !title.is_empty() {
                ui.horizontal(|ui| {
                    let (rect, _) =
                        ui.allocate_exact_size(egui::vec2(3.0, 13.0), egui::Sense::hover());
                    ui.painter().rect_filled(rect, CornerRadius::same(1), TEAL);
                    ui.label(
                        RichText::new(title.to_uppercase())
                            .small()
                            .strong()
                            .color(heading()),
                    );
                });
                ui.add_space(2.0);
            }
            add(ui)
        })
        .inner
}

/// Caja de estado coloreada con símbolo y texto.
pub fn notice(ui: &mut Ui, level: Level, text: impl Into<String>) {
    Frame::new()
        .fill(level.background())
        .stroke(Stroke::new(1.0, level.color()))
        .corner_radius(CornerRadius::same(3))
        .inner_margin(Margin::symmetric(8, 4))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(level.symbol()).color(level.color()).strong());
                ui.label(RichText::new(text.into()).color(ink()));
            });
        });
}

/// Aviso con título y detalle debajo.
pub fn notice_with(
    ui: &mut Ui,
    level: Level,
    title: impl Into<String>,
    detail: impl FnOnce(&mut Ui),
) {
    Frame::new()
        .fill(level.background())
        .stroke(Stroke::new(1.0, level.color()))
        .corner_radius(CornerRadius::same(3))
        .inner_margin(Margin::symmetric(8, 4))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(level.symbol()).color(level.color()).strong());
                ui.label(RichText::new(title.into()).color(ink()).strong());
            });
            detail(ui);
        });
}

/// Etiqueta corta de estado («ACTIVA», «BLOQUEADA»…).
pub fn badge(ui: &mut Ui, level: Level, text: &str) {
    Frame::new()
        .fill(level.background())
        .stroke(Stroke::new(1.0, level.color()))
        .corner_radius(CornerRadius::same(2))
        .inner_margin(Margin::symmetric(6, 1))
        .show(ui, |ui| {
            ui.label(
                RichText::new(format!("{} {}", level.symbol(), text))
                    .small()
                    .strong()
                    .color(level.color()),
            );
        });
}

/// Fila «etiqueta: valor». El valor se parte en varias líneas si no cabe:
/// nunca se sale del panel.
pub fn kv(ui: &mut Ui, key: &str, value: impl Into<RichText>) {
    let value = value.into();
    kv_with(ui, key, |ui, _| {
        ui.add(egui::Label::new(value).wrap());
    });
}

/// Fila «etiqueta: contenido» con controles propios en el valor. El cierre
/// recibe el `Id` de la etiqueta para nombrar el control (accesibilidad).
pub fn kv_with<R>(ui: &mut Ui, key: &str, add: impl FnOnce(&mut Ui, egui::Id) -> R) -> R {
    let width = ui.available_width();
    // Con muy poco ancho la etiqueta va encima del valor.
    if width < 360.0 {
        let id = ui.label(RichText::new(key).small().color(muted())).id;
        return add(ui, id);
    }
    let key_width = (width * 0.28).clamp(96.0, 160.0);
    ui.horizontal_top(|ui| {
        let id = ui
            .allocate_ui_with_layout(
                egui::vec2(key_width, 0.0),
                egui::Layout::top_down(egui::Align::Min),
                |ui| {
                    ui.set_width(key_width);
                    ui.add(egui::Label::new(RichText::new(key).color(muted())).wrap())
                        .id
                },
            )
            .inner;
        ui.vertical(|ui| {
            ui.set_max_width(ui.available_width());
            add(ui, id)
        })
        .inner
    })
    .inner
}

/// Bloque de filas `kv` / `kv_with`.
pub fn kv_grid(ui: &mut Ui, _id: &str, add: impl FnOnce(&mut Ui)) {
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 5.0;
        add(ui);
    });
}

/// Mosaico de acceso a una sección: icono, título y descripción breve.
pub fn tile(ui: &mut Ui, width: f32, icon: &str, title: &str, desc: &str) -> egui::Response {
    let height = 74.0;
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(width, height), egui::Sense::click());
    let hovered = resp.hovered();
    let painter = ui.painter();
    painter.rect(
        rect,
        CornerRadius::same(6),
        if hovered {
            colors().tile_hover
        } else {
            surface()
        },
        Stroke::new(1.0, if hovered { TEAL } else { line() }),
        egui::StrokeKind::Inside,
    );
    let center = egui::pos2(rect.left() + 26.0, rect.top() + 26.0);
    painter.circle_filled(center, 14.0, NAVY);
    painter.text(
        center,
        egui::Align2::CENTER_CENTER,
        icon,
        egui::FontId::proportional(14.0),
        WHITE,
    );
    let left = rect.left() + 48.0;
    painter.text(
        egui::pos2(left, rect.top() + 12.0),
        egui::Align2::LEFT_TOP,
        title,
        egui::FontId::proportional(14.0),
        heading(),
    );
    let galley = painter.layout(
        desc.to_owned(),
        egui::FontId::proportional(11.0),
        muted(),
        rect.right() - left - 8.0,
    );
    painter.galley(egui::pos2(left, rect.top() + 32.0), galley, muted());
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Reparte `n` elementos en filas: ancho de cada uno para que quepan.
pub fn tile_width(available: f32, n: usize, min: f32, gap: f32) -> f32 {
    let per_row = (((available + gap) / (min + gap)).floor() as usize).clamp(1, n.max(1));
    (available - gap * (per_row as f32 - 1.0)) / per_row as f32
}

/// Botón de la acción principal de una pantalla.
pub fn primary(text: &str) -> Button<'static> {
    Button::new(RichText::new(text.to_owned()).color(WHITE).strong())
        .fill(TEAL)
        .stroke(Stroke::new(1.0, TEAL))
}

/// Botón de una acción destructiva o sensible.
pub fn danger(text: &str) -> Button<'static> {
    Button::new(RichText::new(text.to_owned()).color(WHITE).strong())
        .fill(DANGER)
        .stroke(Stroke::new(1.0, DANGER))
}

/// Indicador de pasos de un asistente: «1 Archivo › 2 Destinatarios › …».
pub fn stepper(ui: &mut Ui, steps: &[&str], current: usize) {
    ui.horizontal_wrapped(|ui| {
        for (i, s) in steps.iter().enumerate() {
            let (fg, strong) = match i.cmp(&current) {
                std::cmp::Ordering::Less => (ok(), false),
                std::cmp::Ordering::Equal => (heading(), true),
                std::cmp::Ordering::Greater => (muted(), false),
            };
            let mark = if i < current {
                "✔".to_owned()
            } else {
                (i + 1).to_string()
            };
            let mut t = RichText::new(format!("{mark}  {s}")).color(fg);
            if strong {
                t = t.strong().underline();
            }
            ui.label(t);
            if i + 1 < steps.len() {
                ui.label(RichText::new("›").color(muted()));
            }
        }
    });
    ui.add_space(3.0);
}

/// Campo de credencial oculto.
pub fn password_field(ui: &mut Ui, value: &mut String, hint: &str) -> egui::Response {
    ui.add(
        egui::TextEdit::singleline(value)
            .password(true)
            .hint_text(hint)
            .desired_width(260.0),
    )
}

/// Texto secundario.
pub fn hint(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).small().color(muted()));
}

/// Ruta en monoespaciada, seleccionable y recortada.
pub fn path_label(ui: &mut Ui, path: &std::path::Path) {
    ui.add(
        egui::Label::new(RichText::new(path.display().to_string()).monospace())
            .truncate()
            .selectable(true),
    )
    .on_hover_text(path.display().to_string());
}

/// Código QR de un texto. Siempre negro sobre blanco: así lo lee cualquier
/// cámara también en modo oscuro.
pub fn qr(ui: &mut Ui, text: &str, size: f32) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    let Ok(code) = qrcodegen::QrCode::encode_text(text, qrcodegen::QrCodeEcc::Medium) else {
        return resp;
    };
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::ZERO, Color32::WHITE);
    // Cuatro módulos de margen, como pide la norma.
    let n = code.size() + 8;
    let edge = |i: i32| (size * i as f32 / n as f32).round();
    for y in 0..code.size() {
        for x in 0..code.size() {
            if code.get_module(x, y) {
                let at = |x: i32, y: i32| rect.min + egui::vec2(edge(x + 4), edge(y + 4));
                painter.rect_filled(
                    egui::Rect::from_min_max(at(x, y), at(x + 1, y + 1)),
                    CornerRadius::ZERO,
                    Color32::BLACK,
                );
            }
        }
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    fn luminance(c: Color32) -> f32 {
        let l = |v: u8| {
            let v = f32::from(v) / 255.0;
            if v <= 0.04045 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * l(c.r()) + 0.7152 * l(c.g()) + 0.0722 * l(c.b())
    }

    /// Contraste WCAG 2.1: 4,5 para el texto en los dos modos.
    #[test]
    fn text_is_readable_in_both_modes() {
        for (mode, p) in [("claro", &LIGHT), ("oscuro", &DARK)] {
            for (what, fg, bg) in [
                ("texto", p.ink, p.surface),
                ("texto en fondo", p.ink, p.paper),
                ("texto en botón", p.ink, p.button_hover),
                ("texto en selección", p.ink, p.selection),
                ("título", p.title, p.surface),
                ("secundario", p.muted, p.surface),
                ("ok", p.ok, p.ok_bg),
                ("aviso", p.warn, p.surface),
                ("error", p.err, p.err_bg),
                ("error en botón", p.err, p.button),
                ("info", p.info, p.info_bg),
                ("aviso con texto", p.ink, p.warn_bg),
            ] {
                let (a, b) = (luminance(fg), luminance(bg));
                let ratio = (a.max(b) + 0.05) / (a.min(b) + 0.05);
                assert!(ratio >= 4.5, "{mode}, {what}: {ratio:.2}");
            }
        }
    }
}
