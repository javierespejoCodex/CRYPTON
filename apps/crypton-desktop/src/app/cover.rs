//! Mientras se usa otra ventana, los textos privados no se dibujan. Protege de
//! quien mira la pantalla, no de un programa malicioso.

use eframe::egui::{self, RichText};

use super::{CryptonApp, Section};
use crate::i18n::tr;
use crate::theme;

#[derive(Debug, Default)]
pub(super) struct Cover {
    on: bool,
    /// Dónde se estaba escribiendo, para seguir ahí al volver.
    focus: Option<egui::Id>,
}

impl CryptonApp {
    /// La sección a la vista tiene mensajes, una nota, un texto abierto o la
    /// credencial sugerida, que también sale antes de crear el almacén.
    pub(super) fn private_text(&self) -> bool {
        if !self.suggested.is_empty() && (!self.active() || self.section == Section::Settings) {
            return true;
        }
        self.active()
            && match self.section {
                Section::Messages => true,
                Section::Encrypt => self.enc.note.is_some(),
                Section::Decrypt => self.dec.text.is_some(),
                _ => false,
            }
    }

    /// Una vez por fotograma, antes de dibujar la zona central.
    pub(super) fn update_cover(&mut self, ctx: &egui::Context) -> bool {
        let on = !self.prefs.never_cover && self.private_text() && !ctx.input(|i| i.focused);
        if on && !self.cover.on {
            self.cover.focus = ctx.memory(|m| m.focused());
        } else if !on && self.cover.on {
            if let Some(id) = self.cover.focus.take().filter(|_| self.private_text()) {
                ctx.memory_mut(|m| m.request_focus(id));
            }
        }
        self.cover.on = on;
        on
    }

    pub(super) fn cover_screen(&self, ui: &mut egui::Ui) {
        ui.vertical_centered(|ui| {
            ui.add_space((ui.available_height() / 3.0).max(10.0));
            let title = tr("Oculto mientras usas otra ventana");
            ui.label(RichText::new(title).heading().color(theme::heading()));
            ui.label(tr("Vuelve a CRYPTON para seguir donde estabas."));
            theme::hint(ui, tr("Se puede cambiar en Configuración."));
        });
    }
}
