//! Ventana de ayuda (F1). También con la sesión bloqueada: no enseña ningún dato.

use eframe::egui::{self, text::LayoutJob, FontId, RichText, TextFormat};

use super::CryptonApp;
use crate::help::{help, Card};
use crate::i18n::{self, tr, Lang};
use crate::theme::{self, Level};

#[derive(Debug, Default)]
pub(super) struct HelpWindow {
    pub open: bool,
    pub query: String,
    /// Título de la ficha abierta.
    pub card: Option<String>,
}

impl CryptonApp {
    pub(super) fn help_window(&mut self, ctx: &egui::Context) {
        if !self.help.open {
            return;
        }
        let mut open = true;
        let h = &mut self.help;
        let size = ctx.content_rect().size();
        egui::Window::new(RichText::new(tr("Ayuda")).strong().color(theme::heading()))
            .id(egui::Id::unique("crypton-help"))
            .open(&mut open)
            .collapsible(false)
            .pivot(egui::Align2::CENTER_CENTER)
            .default_pos(ctx.content_rect().center())
            .default_width(520.0_f32.min(size.x - 40.0))
            .max_width((size.x - 40.0).max(200.0))
            .max_height((size.y - 90.0).max(160.0))
            .show(ctx, |ui| {
                if i18n::lang() != Lang::Es {
                    theme::notice(ui, Level::Info, tr("La ayuda solo está en español."));
                }
                ui.horizontal(|ui| {
                    let label = ui.label(tr("Buscar:")).id;
                    let r = ui
                        .add(
                            egui::TextEdit::singleline(&mut h.query)
                                .hint_text(tr("escribe tu duda"))
                                .char_limit(300)
                                .desired_width(f32::INFINITY),
                        )
                        .labelled_by(label);
                    if r.changed() {
                        h.card = None;
                    }
                });
                ui.add_space(4.0);
                egui::ScrollArea::vertical()
                    .auto_shrink([false, true])
                    .show(ui, |ui| h.content(ui));
            });
        if !open {
            h.open = false;
        }
    }
}

impl HelpWindow {
    fn content(&mut self, ui: &mut egui::Ui) {
        if let Some(c) = self.card.as_ref().and_then(|t| help().get(t)) {
            if ui.button(tr("‹ Volver")).clicked() {
                self.card = None;
                return;
            }
            ui.add_space(4.0);
            show(ui, c);
            if !c.see.is_empty() {
                ui.add_space(6.0);
                ui.label(RichText::new(tr("Ver también")).strong());
                self.links(ui, &c.see);
            }
            return;
        }
        if self.query.trim().chars().count() < 3 {
            for (i, (topic, cards)) in help().topics.iter().enumerate() {
                egui::CollapsingHeader::new(RichText::new(topic).strong())
                    .default_open(i == 0)
                    .show(ui, |ui| self.links(ui, cards));
            }
            return;
        }
        let found = help().search(&self.query);
        if found.is_empty() {
            ui.label(tr("No lo encuentro. Prueba con otras palabras o borra la búsqueda para ver los temas."));
            return;
        }
        let titles: Vec<_> = found.iter().take(6).map(|c| c.title.clone()).collect();
        self.links(ui, &titles);
    }

    fn links(&mut self, ui: &mut egui::Ui, titles: &[String]) {
        for t in titles {
            if ui.link(t).clicked() {
                self.card = Some(t.clone());
            }
        }
    }
}

fn show(ui: &mut egui::Ui, card: &Card) {
    ui.label(RichText::new(&card.title).heading().color(theme::heading()));
    for line in card.text.lines().filter(|l| !l.trim().is_empty()) {
        let line = match line.strip_prefix("- ") {
            Some(rest) => format!("• {rest}"),
            None => line.to_owned(),
        };
        ui.add(egui::Label::new(styled(&line)).wrap());
        ui.add_space(2.0);
    }
}

/// `**negrita**`, `*cursiva*` y `` `código` ``. Lo demás es texto.
fn styled(line: &str) -> LayoutJob {
    let mut job = LayoutJob::default();
    let (size, ink) = (13.5, theme::ink());
    let normal = TextFormat::simple(FontId::proportional(size), ink);
    let mut strong = normal.clone();
    strong.color = theme::heading();
    strong.underline = egui::Stroke::NONE;
    let mut name = normal.clone();
    name.italics = true;
    let code = TextFormat::simple(FontId::monospace(size - 1.0), ink);
    let mut rest = line;
    while !rest.is_empty() {
        let next = [("**", &strong), ("*", &name), ("`", &code)]
            .into_iter()
            .find_map(|(mark, format)| {
                let body = rest.strip_prefix(mark)?;
                let end = body.find(mark).filter(|n| *n > 0)?;
                Some((&body[..end], format, &body[end + mark.len()..]))
            });
        if let Some((text, format, after)) = next {
            job.append(text, 0.0, format.clone());
            rest = after;
            continue;
        }
        // Hasta la siguiente marca, sin contar la que no se ha cerrado.
        let first = rest.chars().next().map_or(0, char::len_utf8);
        let n = rest[first..]
            .find(['*', '`'])
            .map_or(rest.len(), |n| n + first);
        job.append(&rest[..n], 0.0, normal.clone());
        rest = &rest[n..];
    }
    job
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ninguna ficha enseña marcas sin interpretar ni pierde texto.
    #[test]
    fn the_marks_are_not_shown() {
        assert_eq!(styled("a **b** *c* `d` * e").text, "a b c d * e");
        assert_eq!(styled("**").text, "**");
        assert_eq!(styled("*ñ").text, "*ñ");
        for c in &help().cards {
            for l in c.text.lines() {
                let shown = styled(l).text;
                assert!(!shown.contains(['*', '`']), "«{}»: {shown}", c.title);
            }
        }
    }
}
