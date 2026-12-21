//! Asistente de descifrado (especificación § 7, CU-03).
//!
//! Orden: contenedor → estructura y versión → destinatario → autenticidad →
//! destino → descifrar → resultado. El núcleo solo escribe el archivo en
//! claro si todo verifica; si algo falla no queda ningún archivo.

use eframe::egui::{self, RichText};

use super::{
    dec_step, kind_text, signature_level, warn_if, CryptonApp, DecryptForm, Section, Target,
};
use crate::logic;
use crate::theme::{self, Level};
use crate::worker::Job;

impl CryptonApp {
    pub(super) fn decrypt_screen(&mut self, ui: &mut egui::Ui) {
        theme::screen_title(
            ui,
            "Descifrar",
            "Abre un contenedor CRP destinado a una de tus identidades.",
        );
        theme::stepper(ui, &dec_step::NAMES, self.dec.step);
        if let Some(e) = self.dec.error.clone() {
            theme::notice(ui, Level::Error, e);
            ui.add_space(3.0);
        }
        match self.dec.step {
            dec_step::SELECT | dec_step::VERIFY => self.dec_select_and_verify(ui),
            dec_step::DESTINATION => self.dec_destination(ui),
            dec_step::RUNNING => {
                theme::card(ui, "Descifrando", |ui| {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Verificando cada bloque y descifrando…");
                    });
                    theme::hint(
                        ui,
                        "El archivo en claro se escribe aparte y solo se coloca en su destino si todo el contenedor verifica.",
                    );
                });
            }
            _ => self.dec_result(ui),
        }
    }

    fn dec_select_and_verify(&mut self, ui: &mut egui::Ui) {
        let input = self.dec.input.clone();
        theme::card(ui, "Paso 1 · Contenedor", |ui| {
            match &input {
                Some(p) => {
                    theme::path_label(ui, p);
                }
                None => {
                    ui.label("Ningún contenedor seleccionado.");
                }
            }
            ui.horizontal(|ui| {
                let label = if input.is_some() {
                    "Cambiar contenedor…"
                } else {
                    "Seleccionar contenedor…"
                };
                if ui
                    .add_enabled(self.idle(), egui::Button::new(label))
                    .clicked()
                {
                    self.open_dialog(Target::DecryptInput, false);
                }
                theme::hint(ui, "o arrástralo a esta ventana.");
            });
        });
        let Some(input) = input else {
            return;
        };
        ui.add_space(4.0);
        let report = self.inspection_of(Some(&input)).cloned();
        let mut can_verify = false;
        theme::card(
            ui,
            "Paso 2 · Estructura, versión y destinatario",
            |ui| match &report {
                None => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Leyendo los metadatos públicos…");
                    });
                }
                Some(Err(e)) => theme::notice(ui, Level::Error, e.clone()),
                Some(Ok(r)) => {
                    theme::kv_grid(ui, "dec-inspect", |ui| {
                        theme::kv(
                            ui,
                            "Estructura",
                            RichText::new("✔ cabecera válida").color(theme::OK),
                        );
                        theme::kv(ui, "Versión", logic::crp_version_text(&r.info));
                        theme::kv(ui, "Tamaño", logic::human_bytes(r.container_len));
                        theme::kv(ui, "Destinatarios", r.recipients.len().to_string());
                    });
                    ui.add_space(4.0);
                    match logic::openable_by_me(r) {
                    Some(me) => {
                        theme::notice(
                            ui,
                            Level::Ok,
                            format!(
                                "Destinado a tu identidad «{}» ({}).",
                                me.name,
                                me.fingerprint.display_short()
                            ),
                        );
                        can_verify = true;
                    }
                    None => theme::notice(
                        ui,
                        Level::Error,
                        "Identidad no autorizada: ninguna identidad propia activa figura entre los destinatarios.",
                    ),
                }
                    theme::hint(
                    ui,
                    "Estos datos son públicos y aún no garantizan nada: la integridad y la autoría se comprueban en el paso siguiente.",
                );
                }
            },
        );
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    can_verify && self.idle(),
                    theme::primary("Verificar autenticidad"),
                )
                .on_hover_text(
                    "Comprueba la integridad de todo el contenedor y la firma, sin escribir nada",
                )
                .clicked()
            {
                if let Some(credential) = self.session_credential() {
                    self.dec.error = None;
                    self.dec.step = dec_step::VERIFY;
                    self.submit_from(
                        ui.ctx(),
                        Section::Decrypt,
                        Job::Verify {
                            credential,
                            input: input.clone(),
                        },
                    );
                }
            }
            if self.dec.step == dec_step::VERIFY && !self.idle() {
                ui.spinner();
                ui.label("Verificando…");
            }
        });
    }

    fn dec_destination(&mut self, ui: &mut egui::Ui) {
        let Some(v) = self.dec.verified.clone() else {
            self.dec.step = dec_step::SELECT;
            return;
        };
        let level = warn_if(signature_level(&v.signature), &v.warnings);
        theme::notice(
            ui,
            level,
            format!(
                "Contenedor íntegro, destinado a «{}». Autoría: {}.",
                v.recipient.name,
                v.signature.describe()
            ),
        );
        for w in &v.warnings {
            theme::notice(ui, Level::Warn, w.clone());
        }
        ui.add_space(4.0);
        theme::card(ui, "Paso 3 · Destino", |ui| {
            theme::kv_grid(ui, "dec-dest", |ui| {
                theme::kv(ui, "Contenido", logic::human_bytes(v.plaintext_len));
                ui.label(RichText::new("Guardar en").color(theme::MUTED));
                ui.horizontal(|ui| {
                    if let Some(o) = &self.dec.output {
                        theme::path_label(ui, o);
                    }
                    if ui.button("Cambiar…").clicked() {
                        self.open_dialog(Target::DecryptOutput, true);
                    }
                });
                ui.end_row();
            });
            ui.checkbox(
                &mut self.dec.overwrite,
                "Sobrescribir el destino si ya existe",
            );
            theme::hint(
                ui,
                "El contenido en claro quedará en este equipo: guárdalo solo en un lugar de confianza.",
            );
        });
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            if ui.button("Atrás").clicked() {
                self.dec.verified = None;
                self.dec.step = dec_step::SELECT;
            }
            let ready = self.dec.output.is_some() && self.idle();
            if ui
                .add_enabled(ready, theme::primary("Autorizar y descifrar"))
                .clicked()
            {
                if let (Some(credential), Some(input), Some(output)) = (
                    self.session_credential(),
                    self.dec.input.clone(),
                    self.dec.output.clone(),
                ) {
                    self.dec.error = None;
                    self.dec.step = dec_step::RUNNING;
                    let job = Job::Decrypt {
                        credential,
                        input,
                        output,
                        overwrite: self.dec.overwrite,
                    };
                    self.submit_from(ui.ctx(), Section::Decrypt, job);
                }
            }
        });
    }

    fn dec_result(&mut self, ui: &mut egui::Ui) {
        let Some(r) = self.dec.result.clone() else {
            self.dec.step = dec_step::SELECT;
            return;
        };
        theme::notice(ui, Level::Ok, "Contenedor verificado y descifrado.");
        ui.add_space(3.0);
        theme::card(ui, "Paso 5 · Resultado", |ui| {
            theme::kv_grid(ui, "dec-result", |ui| {
                theme::kv(
                    ui,
                    "Archivo",
                    RichText::new(r.output.display().to_string()).monospace(),
                );
                theme::kv(
                    ui,
                    "Tamaño",
                    format!(
                        "{} ({} bloques)",
                        logic::human_bytes(r.plaintext_len),
                        r.blocks
                    ),
                );
                theme::kv(
                    ui,
                    "Identidad receptora",
                    format!(
                        "{} ({}, {})",
                        r.recipient.name,
                        kind_text(r.recipient.local),
                        r.recipient.fingerprint.display_short()
                    ),
                );
                ui.label(RichText::new("Autoría").color(theme::MUTED));
                theme::badge(ui, signature_level(&r.signature), &r.signature.describe());
                ui.end_row();
            });
            for w in &r.warnings {
                theme::notice(ui, Level::Warn, w.clone());
            }
        });
        ui.add_space(4.0);
        if ui
            .add(theme::primary("Descifrar otro contenedor"))
            .clicked()
        {
            self.dec = DecryptForm::default();
        }
    }
}
