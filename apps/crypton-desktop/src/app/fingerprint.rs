//! Comprobar una huella con su titular: en palabras, completa y en QR.
//!
//! La marca de «comprobada» la pone un administrador y solo afirma que la
//! comparación se hizo: CRYPTON no puede saber quién leyó las palabras.

use crypton_api::Fingerprint;
use eframe::egui::{self, RichText};

use super::dialogs::modal;
use super::{kind_text, trust_text, CryptonApp};
use crate::i18n::{tr, trf};
use crate::theme::{self, Level};
use crate::worker::Job;

#[derive(Debug)]
pub(super) struct FingerprintDialog {
    pub fingerprint: Fingerprint,
    /// Lo que ha dictado o enviado la otra persona.
    pub claim: String,
    /// Comparada de viva voz, sin escribir nada.
    pub spoken: bool,
    /// Se han pedido las palabras de un contacto sin comprobar.
    pub shown: bool,
}

impl FingerprintDialog {
    pub fn new(fingerprint: Fingerprint) -> Self {
        Self {
            fingerprint,
            claim: String::new(),
            spoken: false,
            shown: false,
        }
    }
}

impl CryptonApp {
    pub(super) fn fingerprint_window(&mut self, ctx: &egui::Context) {
        let Some(d) = &mut self.fingerprint else {
            return;
        };
        let fp = d.fingerprint;
        let Some(id) = self
            .identities
            .iter()
            .find(|i| i.fingerprint == fp)
            .cloned()
        else {
            self.fingerprint = None;
            return;
        };
        let admin = self.me.as_ref().map(|m| m.role) == Some(crypton_api::Role::Admin);
        let idle = self.worker.busy().is_none();
        let mut close = false;
        // Marcar o desmarcar y, si se escribió, lo que hay que comparar.
        let mut mark: Option<(bool, Option<String>)> = None;
        let hex = fp.to_hex();
        // Primero lo que diga la otra persona: con la respuesta a la vista, basta
        // copiarla para que coincida.
        let to_check = !id.local && !id.verified && id.trust.is_active();
        let hidden = to_check && admin && !d.shown;
        modal(tr("Huella de la identidad")).show(ctx, |ui| {
            egui::ScrollArea::vertical()
                .max_height((ctx.content_rect().height() - 110.0).max(160.0))
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(&id.name).strong().color(theme::heading()));
                        ui.label(RichText::new(kind_text(id.local)).small().color(theme::muted()));
                        ui.label(trust_text(&id.trust));
                    });
                    ui.add_space(4.0);
                    if !hidden {
                        ui.horizontal_top(|ui| {
                            theme::qr(ui, &hex.to_uppercase(), 132.0)
                                .on_hover_text(tr("La huella completa: al leerlo con un móvil se puede enviar como texto."));
                            ui.vertical(|ui| {
                                theme::hint(ui, tr("En palabras, para leerlas en voz alta por filas:"));
                                for (n, row) in fp.words().chunks(4).enumerate() {
                                    ui.label(
                                        RichText::new(format!("{}  {}", n + 1, row.join(" ")))
                                            .monospace()
                                            .strong()
                                            .color(theme::ink()),
                                    );
                                }
                            });
                        });
                        let grouped: Vec<&str> = (0..hex.len()).step_by(8).map(|i| &hex[i..i + 8]).collect();
                        ui.add(
                            egui::Label::new(
                                RichText::new(grouped.join(" "))
                                    .monospace()
                                    .small()
                                    .color(theme::muted()),
                            )
                            .wrap()
                            .selectable(!to_check),
                        );
                        if !to_check && ui.small_button(tr("Copiar huella completa")).clicked() {
                            ctx.copy_text(hex.clone());
                        }
                    }
                    ui.separator();

                    if id.local {
                        ui.label(tr("Es tuya: léele las palabras a quien importe tu documento, por teléfono o en persona, para que compruebe que es el auténtico."));
                    } else if id.verified {
                        theme::notice(
                            ui,
                            Level::Ok,
                            if id.predecessor.is_some() {
                                tr("Huella comprobada, directamente o a través de la identidad anterior, que la avaló con su firma.")
                            } else {
                                tr("Huella comprobada con su titular.")
                            },
                        );
                        if admin
                            && ui
                                .add_enabled(idle, egui::Button::new(tr("Quitar la marca")))
                                .clicked()
                        {
                            mark = Some((false, None));
                        }
                    } else if !id.trust.is_active() {
                        theme::hint(ui, tr("Está revocada: ya no hace falta comprobarla."));
                    } else {
                        theme::notice(
                            ui,
                            Level::Warn,
                            tr("Sin comprobar. Llama a su titular o quedad en persona; no uses el mismo canal por el que te llegó el documento."),
                        );
                        if !admin {
                            theme::hint(ui, tr("La marca la pone un administrador."));
                            return;
                        }
                        let label = ui
                            .label(tr("Escribe o pega lo que te diga (las 16 palabras o la huella completa):"))
                            .id;
                        ui.add(
                            egui::TextEdit::multiline(&mut d.claim)
                                .desired_rows(2)
                                .desired_width(f32::INFINITY),
                        )
                        .labelled_by(label);
                        let typed = !d.claim.trim().is_empty();
                        let matches = fp.matches_claim(&d.claim);
                        if matches {
                            theme::notice(ui, Level::Ok, tr("Coincide por completo."));
                        } else if typed {
                            theme::notice(
                                ui,
                                Level::Error,
                                tr("Todavía no coincide. Si ya está completa, no es la misma identidad: no le cifres nada."),
                            );
                        } else if hidden {
                            if ui.button(tr("Prefiero comparar las palabras de viva voz")).clicked() {
                                d.shown = true;
                            }
                        } else {
                            ui.checkbox(
                                &mut d.spoken,
                                tr("Me ha leído las 16 palabras y son todas iguales"),
                            );
                        }
                        let ready = idle && (matches || (!typed && d.spoken));
                        if ui
                            .add_enabled(ready, theme::primary(tr("Marcar como comprobada")))
                            .clicked()
                        {
                            mark = Some((true, typed.then(|| d.claim.clone())));
                        }
                    }
                });
            ui.add_space(4.0);
            if ui.button(tr("Cerrar (Esc)")).clicked() {
                close = true;
            }
        });
        if let Some((verified, claim)) = mark {
            self.fingerprint = None;
            if let Some(credential) = self.session_credential() {
                self.submit(
                    ctx,
                    Job::VerifyContact {
                        credential,
                        fingerprint: fp,
                        verified,
                        claim,
                    },
                );
            }
        } else if close {
            self.fingerprint = None;
        }
    }
}

/// Aviso breve junto al nombre de un contacto.
pub(super) fn unverified_label(ui: &mut egui::Ui) {
    ui.label(
        RichText::new(tr("⚠ huella sin comprobar"))
            .small()
            .color(theme::warn()),
    )
    .on_hover_text(trf(
        "Compárala con su titular desde «{}» en Identidades",
        &[&tr("Huella…")],
    ));
}
