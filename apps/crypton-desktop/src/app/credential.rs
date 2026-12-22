//! Ayudas para elegir una credencial nueva: valoración y sugerencia.

use crypton_api::{check_credential, suggest_passphrase, Strength};
use eframe::egui::{self, CornerRadius, RichText};

use super::clear;
use crate::i18n::{tr, tr_dyn, trf};
use crate::theme::{self, Level};

/// Dos campos (nueva y repetida) con su valoración debajo. Devuelve si la
/// credencial se puede usar.
pub(super) fn new_credential_fields(
    ui: &mut egui::Ui,
    value: &mut String,
    repeat: &mut String,
    suggested: &mut String,
    hints: [&str; 2],
) -> bool {
    theme::password_field(ui, value, hints[0]);
    meter(ui, value);
    theme::password_field(ui, repeat, hints[1]);
    if !repeat.is_empty() && value != repeat {
        theme::notice(ui, Level::Error, tr("Las credenciales no coinciden."));
    }
    if ui
        .small_button(tr("Sugerir una frase"))
        .on_hover_text(tr(
            "Siete palabras al azar: fáciles de recordar y muy difíciles de adivinar",
        ))
        .clicked()
    {
        if let Ok(s) = suggest_passphrase() {
            clear(suggested);
            clear(value);
            clear(repeat);
            for t in [&mut *suggested, &mut *value, &mut *repeat] {
                t.push_str(s.expose());
            }
        }
    }
    // Visible solo mientras es la que se va a usar.
    if !suggested.is_empty() && suggested == value {
        theme::notice(
            ui,
            Level::Info,
            tr("Apúntala y guárdala en un lugar seguro: no se volverá a mostrar."),
        );
        ui.add(
            egui::Label::new(RichText::new(suggested.as_str()).monospace().strong())
                .wrap()
                .selectable(true),
        );
    }
    check_credential(value).is_ok() && value == repeat
}

fn meter(ui: &mut egui::Ui, value: &str) {
    if value.is_empty() {
        theme::hint(
            ui,
            tr("Mejor una frase larga de palabras sin relación que una corta con símbolos."),
        );
        return;
    }
    let (filled, color, text) = match check_credential(value) {
        Err(why) => (0, theme::err(), trf("No sirve: {}.", &[&tr_dyn(why)])),
        Ok(Strength::Weak) => (
            1,
            theme::warn(),
            tr("Débil: añade más palabras.").to_owned(),
        ),
        Ok(Strength::Fair) => (
            2,
            theme::ink(),
            tr("Aceptable: con una o dos palabras más sería fuerte.").to_owned(),
        ),
        Ok(Strength::Good) => (3, theme::ok(), tr("Fuerte.").to_owned()),
    };
    ui.horizontal_wrapped(|ui| {
        for i in 0..3 {
            let (rect, _) = ui.allocate_exact_size(egui::vec2(28.0, 5.0), egui::Sense::hover());
            let fill = if i < filled { color } else { theme::line() };
            ui.painter().rect_filled(rect, CornerRadius::same(2), fill);
        }
        ui.label(RichText::new(text).small().color(color));
    });
}
