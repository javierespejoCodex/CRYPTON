//! Identidad visual y componentes reutilizables (especificación de interfaz,
//! `docs/ui/README.md` § 2–3 y § 9).
//!
//! Sobria y funcional: el color solo indica estado y siempre va acompañado
//! de texto o de un símbolo, para no depender únicamente de él.

use eframe::egui::{
    self, Button, Color32, CornerRadius, Frame, Margin, RichText, Stroke, TextStyle, Ui,
};

// Paleta institucional.
pub const NAVY: Color32 = Color32::from_rgb(0x14, 0x28, 0x4B);
pub const TEAL: Color32 = Color32::from_rgb(0x1B, 0x8A, 0x8F);
pub const PAPER: Color32 = Color32::from_rgb(0xF4, 0xF5, 0xF2);
pub const GREY: Color32 = Color32::from_rgb(0xD9, 0xDE, 0xE5);
pub const INK: Color32 = Color32::from_rgb(0x30, 0x38, 0x44);
pub const WHITE: Color32 = Color32::from_rgb(0xFF, 0xFF, 0xFF);
pub const MUTED: Color32 = Color32::from_rgb(0x6B, 0x74, 0x80);
/// Fondo de la barra lateral y de las cabeceras de marca.
pub const NAVY_DARK: Color32 = Color32::from_rgb(0x0E, 0x1D, 0x38);
/// Elemento seleccionado o resaltado sobre fondo azul marino.
pub const NAVY_SOFT: Color32 = Color32::from_rgb(0x22, 0x3D, 0x6A);
/// Texto secundario sobre fondo azul marino.
pub const ON_NAVY_MUTED: Color32 = Color32::from_rgb(0xA9, 0xB6, 0xC8);

// Colores funcionales (significado fijo).
pub const OK: Color32 = Color32::from_rgb(0x2E, 0x7D, 0x32);
pub const WARN: Color32 = Color32::from_rgb(0xA8, 0x62, 0x00);
pub const ERR: Color32 = Color32::from_rgb(0xB7, 0x1C, 0x1C);
pub const INFO: Color32 = Color32::from_rgb(0x1F, 0x5F, 0xA8);

const OK_BG: Color32 = Color32::from_rgb(0xE6, 0xF2, 0xE7);
const WARN_BG: Color32 = Color32::from_rgb(0xFB, 0xF0, 0xDC);
const ERR_BG: Color32 = Color32::from_rgb(0xF8, 0xE3, 0xE3);
const INFO_BG: Color32 = Color32::from_rgb(0xE3, 0xEC, 0xF7);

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
            Level::Info => INFO,
            Level::Ok => OK,
            Level::Warn => WARN,
            Level::Error => ERR,
        }
    }

    fn background(self) -> Color32 {
        match self {
            Level::Info => INFO_BG,
            Level::Ok => OK_BG,
            Level::Warn => WARN_BG,
            Level::Error => ERR_BG,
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

/// Aplica la identidad visual a todos los estilos.
pub fn apply(ctx: &egui::Context) {
    ctx.set_theme(egui::Theme::Light);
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
        v.dark_mode = false;
        v.panel_fill = PAPER;
        v.window_fill = WHITE;
        v.window_stroke = Stroke::new(1.0, GREY);
        v.window_corner_radius = CornerRadius::same(6);
        v.window_shadow = egui::epaint::Shadow {
            offset: [0, 4],
            blur: 16,
            spread: 0,
            color: Color32::from_black_alpha(40),
        };
        v.popup_shadow = egui::epaint::Shadow::NONE;
        v.menu_corner_radius = CornerRadius::same(3);
        v.extreme_bg_color = WHITE;
        v.faint_bg_color = Color32::from_rgb(0xEC, 0xEE, 0xF1);
        v.hyperlink_color = INFO;
        v.warn_fg_color = WARN;
        v.error_fg_color = ERR;
        v.selection.bg_fill = Color32::from_rgb(0xC9, 0xE6, 0xE7);
        v.selection.stroke = Stroke::new(1.0, NAVY);
        v.override_text_color = None;

        let w = &mut v.widgets;
        w.noninteractive.fg_stroke = Stroke::new(1.0, INK);
        w.noninteractive.bg_stroke = Stroke::new(1.0, GREY);
        w.noninteractive.bg_fill = WHITE;
        for (wv, fill, stroke) in [
            (&mut w.inactive, Color32::from_rgb(0xE8, 0xEB, 0xEF), GREY),
            (&mut w.hovered, Color32::from_rgb(0xDD, 0xE3, 0xEA), TEAL),
            (&mut w.active, Color32::from_rgb(0xC9, 0xE6, 0xE7), TEAL),
            (&mut w.open, Color32::from_rgb(0xDD, 0xE3, 0xEA), TEAL),
        ] {
            wv.bg_fill = fill;
            wv.weak_bg_fill = fill;
            wv.bg_stroke = Stroke::new(1.0, stroke);
            wv.fg_stroke = Stroke::new(1.0, INK);
            wv.corner_radius = CornerRadius::same(4);
            wv.expansion = 0.0;
        }
    });
}

// ---------------------------------------------------------------- componentes

/// Título de pantalla con una línea de contexto.
pub fn screen_title(ui: &mut Ui, title: &str, subtitle: &str) {
    ui.label(RichText::new(title).size(19.0).color(NAVY).strong());
    // Filete de acento bajo el título.
    let (rect, _) = ui.allocate_exact_size(egui::vec2(36.0, 3.0), egui::Sense::hover());
    ui.painter().rect_filled(rect, CornerRadius::same(1), TEAL);
    if !subtitle.is_empty() {
        ui.label(RichText::new(subtitle).small().color(MUTED));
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
        .fill(WHITE)
        .stroke(Stroke::new(1.0, GREY))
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
                            .color(NAVY),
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
                ui.label(RichText::new(text.into()).color(INK));
            });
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
        let id = ui.label(RichText::new(key).small().color(MUTED)).id;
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
                    ui.add(egui::Label::new(RichText::new(key).color(MUTED)).wrap())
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
            Color32::from_rgb(0xF2, 0xF8, 0xF8)
        } else {
            WHITE
        },
        Stroke::new(1.0, if hovered { TEAL } else { GREY }),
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
        NAVY,
    );
    let galley = painter.layout(
        desc.to_owned(),
        egui::FontId::proportional(11.0),
        MUTED,
        rect.right() - left - 8.0,
    );
    painter.galley(egui::pos2(left, rect.top() + 32.0), galley, MUTED);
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
        .fill(ERR)
        .stroke(Stroke::new(1.0, ERR))
}

/// Indicador de pasos de un asistente: «1 Archivo › 2 Destinatarios › …».
pub fn stepper(ui: &mut Ui, steps: &[&str], current: usize) {
    ui.horizontal_wrapped(|ui| {
        for (i, s) in steps.iter().enumerate() {
            let (fg, strong) = match i.cmp(&current) {
                std::cmp::Ordering::Less => (OK, false),
                std::cmp::Ordering::Equal => (NAVY, true),
                std::cmp::Ordering::Greater => (MUTED, false),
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
                ui.label(RichText::new("›").color(MUTED));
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
    ui.label(RichText::new(text).small().color(MUTED));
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
