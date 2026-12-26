//! Asistente de descifrado (especificación § 7, CU-03).
//!
//! Orden: contenedor → estructura y versión → destinatario → autenticidad →
//! destino → descifrar → resultado. El núcleo solo escribe el archivo en
//! claro si todo verifica; si algo falla no queda ningún archivo.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crypton_api::{host::output_folder, DecryptReport};
use eframe::egui::{self, RichText};

use super::{
    dec_step, kind_text, signature_level, warn_if, CryptonApp, DecryptForm, Section, Target,
};
use crate::i18n::{self, tr, tr_dyn, trf};
use crate::logic;
use crate::theme::{self, Level};
use crate::worker::Job;

impl CryptonApp {
    pub(super) fn decrypt_screen(&mut self, ui: &mut egui::Ui) {
        theme::screen_title(
            ui,
            tr("Descifrar"),
            tr("Abre un contenedor CRP destinado a una de tus identidades."),
        );
        theme::stepper(ui, &dec_step::NAMES.map(tr), self.dec.step);
        if let Some(e) = self.dec.error.clone() {
            theme::notice(ui, Level::Error, e);
            ui.add_space(3.0);
        }
        match self.dec.step {
            dec_step::SELECT | dec_step::VERIFY if !self.dec.extra.is_empty() => {
                self.dec_batch_select(ui)
            }
            dec_step::SELECT | dec_step::VERIFY => self.dec_select_and_verify(ui),
            dec_step::DESTINATION => self.dec_destination(ui),
            dec_step::RUNNING => {
                theme::card(ui, tr("Descifrando"), |ui| {
                    self.running(ui, tr("Verificando cada bloque y descifrando…"));
                    theme::hint(
                        ui,
                        tr("El archivo en claro se escribe aparte y solo se coloca en su destino si todo el contenedor verifica."),
                    );
                });
            }
            _ if self.dec.batch.is_some() => self.dec_batch_result(ui),
            _ => self.dec_result(ui),
        }
    }

    fn dec_select_and_verify(&mut self, ui: &mut egui::Ui) {
        let input = self.dec.input.clone();
        theme::card(ui, tr("Paso 1 · Contenedor"), |ui| {
            match &input {
                Some(p) => {
                    theme::path_label(ui, p);
                }
                None => {
                    ui.label(tr("Ningún contenedor seleccionado."));
                }
            }
            ui.horizontal_wrapped(|ui| {
                let label = if input.is_some() {
                    tr("Cambiar contenedor…")
                } else {
                    tr("Seleccionar contenedores…")
                };
                if ui
                    .add_enabled(self.idle(), egui::Button::new(label))
                    .clicked()
                {
                    self.pick_containers();
                }
                theme::hint(
                    ui,
                    tr("Uno o varios, o una carpeta (sus .crp, sin subcarpetas). También puedes arrastrarlos aquí."),
                );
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
            tr("Paso 2 · Estructura, versión y destinatario"),
            |ui| match &report {
                None => {
                    ui.horizontal_wrapped(|ui| {
                        ui.spinner();
                        ui.label(tr("Leyendo los metadatos públicos…"));
                    });
                }
                Some(Err(e)) => theme::notice(ui, Level::Error, e.clone()),
                Some(Ok(r)) => {
                    theme::kv_grid(ui, "dec-inspect", |ui| {
                        theme::kv(
                            ui,
                            tr("Estructura"),
                            RichText::new(tr("✔ cabecera válida")).color(theme::ok()),
                        );
                        theme::kv(ui, tr("Versión"), logic::crp_version_text(&r.info));
                        theme::kv(ui, tr("Tamaño"), logic::human_bytes(r.container_len));
                        theme::kv(ui, tr("Destinatarios"), logic::recipients_text(&r.info));
                    });
                    ui.add_space(4.0);
                    match logic::access(r, &self.identities) {
                    logic::Access::Mine(me) => {
                        theme::notice(
                            ui,
                            Level::Ok,
                            trf("Destinado a tu identidad «{}» ({}).", &[&me.name, &me.fingerprint.display_short()]),
                        );
                        can_verify = true;
                    }
                    logic::Access::Unknown => {
                        theme::notice(
                            ui,
                            Level::Info,
                            tr("El contenedor no dice para quién es. Al verificarlo se prueba con tus identidades activas."),
                        );
                        can_verify = true;
                    }
                    logic::Access::No => theme::notice(
                        ui,
                        Level::Error,
                        tr("Identidad no autorizada: ninguna identidad propia activa puede abrir este contenedor."),
                    ),
                }
                    theme::hint(
                    ui,
                    tr("Estos datos son públicos y aún no garantizan nada: la integridad y la autoría se comprueban en el paso siguiente."),
                );
                }
            },
        );
        if can_verify && matches!(&report, Some(Ok(r)) if logic::may_be_message(&r.info)) {
            ui.add_space(4.0);
            theme::notice(
                ui,
                Level::Info,
                tr("Puede ser un mensaje de CRYPTON. Los mensajes no se descifran aquí."),
            );
            if ui
                .add_enabled(self.idle(), egui::Button::new(tr("Abrirlo en Mensajes")))
                .clicked()
            {
                self.receive_file(ui.ctx(), input.clone());
                return;
            }
        }
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    can_verify && self.idle(),
                    theme::primary(tr("Verificar autenticidad")),
                )
                .on_hover_text(tr(
                    "Comprueba la integridad de todo el contenedor y la firma, sin escribir nada",
                ))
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
                ui.vertical(|ui| self.running(ui, tr("Verificando…")));
            }
        });
    }

    fn pick_containers(&mut self) {
        self.target = Some(Target::DecryptInput);
        self.dialog.pick_multiple();
    }

    /// Lote: contenedores, destino y autorización en una sola pantalla. Cada
    /// contenedor se verifica entero antes de que aparezca su archivo.
    fn dec_batch_select(&mut self, ui: &mut egui::Ui) {
        let files: Vec<PathBuf> = self
            .dec
            .input
            .iter()
            .chain(self.dec.extra.iter())
            .cloned()
            .collect();
        theme::card(ui, tr("Contenedores"), |ui| {
            ui.label(RichText::new(trf("{} contenedores", &[&files.len()])).strong());
            const SHOWN: usize = 8;
            for p in files.iter().take(SHOWN) {
                theme::path_label(ui, p);
            }
            if files.len() > SHOWN {
                theme::hint(ui, &trf("y {} más.", &[&(files.len() - SHOWN)]));
            }
            if ui.button(tr("Cambiar…")).clicked() {
                self.pick_containers();
            }
        });
        ui.add_space(4.0);
        theme::card(ui, tr("Destino"), |ui| {
            match &self.dec.out_dir {
                Some(d) => theme::path_label(ui, d),
                None => {
                    ui.label(tr("Cada archivo, junto a su contenedor."));
                }
            }
            ui.horizontal_wrapped(|ui| {
                if ui.button(tr("Elegir carpeta…")).clicked() {
                    self.target = Some(Target::DecryptDir);
                    self.dialog.pick_directory();
                }
                if self.dec.out_dir.is_some() && ui.button(tr("Junto a cada contenedor")).clicked()
                {
                    self.dec.out_dir = None;
                }
            });
            ui.checkbox(
                &mut self.dec.overwrite,
                tr("Sobrescribir el destino si ya existe"),
            );
            ui.checkbox(
                &mut self.dec.require_signature,
                tr("Abrir solo los firmados por una identidad conocida y activa"),
            );
            theme::hint(
                ui,
                tr("El contenido en claro quedará en este equipo: guárdalo solo en un lugar de confianza."),
            );
        });
        ui.add_space(4.0);
        theme::hint(
            ui,
            tr("Cada contenedor se verifica por completo antes de escribir su archivo. Si uno falla, de él no se escribe nada y se sigue con los demás. La autoría de cada uno se muestra al terminar."),
        );
        if ui
            .add_enabled(
                self.idle(),
                theme::primary(tr("Autorizar, verificar y descifrar")),
            )
            .clicked()
        {
            if let Some(credential) = self.session_credential() {
                let dir = self.dec.out_dir.clone();
                let items = files
                    .into_iter()
                    .map(|p| {
                        let out = logic::batch_decrypt_output(&p, dir.as_deref());
                        (p, out)
                    })
                    .collect();
                self.dec.error = None;
                self.dec.step = dec_step::RUNNING;
                let job = Job::DecryptMany {
                    credential,
                    items,
                    overwrite: self.dec.overwrite,
                    require_signature: self.dec.require_signature,
                };
                self.submit_from(ui.ctx(), Section::Decrypt, job);
            }
        }
    }

    fn dec_batch_result(&mut self, ui: &mut egui::Ui) {
        let Some(b) = self.dec.batch.clone() else {
            return;
        };
        let total = b.reports.len() + b.failed.len() + b.pending;
        theme::notice(
            ui,
            if b.reports.len() == total {
                Level::Ok
            } else {
                Level::Warn
            },
            trf(
                "{} de {} contenedores descifrados.",
                &[&b.reports.len(), &total],
            ),
        );
        if b.pending > 0 {
            theme::notice(
                ui,
                Level::Info,
                trf("Cancelado: {} contenedor(es) sin procesar.", &[&b.pending]),
            );
        }
        if !b.failed.is_empty() {
            ui.add_space(3.0);
            theme::card(ui, tr("No se abrieron (no se ha escrito nada)"), |ui| {
                for (p, why) in &b.failed {
                    theme::path_label(ui, p);
                    ui.label(RichText::new(why).small().color(theme::err()));
                }
            });
        }
        if !b.reports.is_empty() {
            ui.add_space(3.0);
            theme::card(ui, tr("Archivos descifrados"), |ui| {
                for r in &b.reports {
                    theme::path_label(ui, &r.output);
                    ui.horizontal_wrapped(|ui| {
                        theme::badge(
                            ui,
                            signature_level(&r.signature),
                            &i18n::signature(&r.signature),
                        );
                        theme::hint(
                            ui,
                            &format!(
                                "{} · {}",
                                logic::human_bytes(r.plaintext_len),
                                r.recipient.name
                            ),
                        );
                    });
                }
                // El mismo aviso (p. ej. lista obsoleta) sale una sola vez.
                let warnings: BTreeSet<&String> =
                    b.reports.iter().flat_map(|r| &r.warnings).collect();
                for w in warnings {
                    theme::notice(ui, Level::Warn, tr_dyn(w));
                }
            });
        }
        self.unfinished_notice(ui, &b.reports);
        ui.add_space(4.0);
        if ui
            .add(theme::primary(tr("Descifrar otros contenedores")))
            .clicked()
        {
            self.dec = DecryptForm::default();
        }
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
            trf(
                "Contenedor íntegro, destinado a «{}». Autoría: {}.",
                &[&v.recipient.name, &i18n::signature(&v.signature)],
            ),
        );
        for w in &v.warnings {
            theme::notice(ui, Level::Warn, tr_dyn(w));
        }
        ui.add_space(4.0);
        theme::card(ui, tr("Paso 3 · Destino"), |ui| {
            theme::kv_grid(ui, "dec-dest", |ui| {
                theme::kv(ui, tr("Contenido"), logic::human_bytes(v.plaintext_len));
                theme::kv_with(ui, tr("Guardar en"), |ui, _| {
                    if let Some(o) = &self.dec.output {
                        theme::path_label(ui, o);
                    }
                    if ui.button(tr("Cambiar…")).clicked() {
                        self.open_dialog(Target::DecryptOutput, true);
                    }
                });
            });
            ui.checkbox(
                &mut self.dec.overwrite,
                tr("Sobrescribir el destino si ya existe"),
            );
            theme::hint(
                ui,
                tr("El contenido en claro quedará en este equipo: guárdalo solo en un lugar de confianza."),
            );
        });
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            if ui.button(tr("Atrás")).clicked() {
                self.dec.verified = None;
                self.dec.step = dec_step::SELECT;
            }
            let ready = self.dec.output.is_some() && self.idle();
            if ui
                .add_enabled(ready, theme::primary(tr("Autorizar y descifrar")))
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
        theme::notice(ui, Level::Ok, tr("Contenedor verificado y descifrado."));
        ui.add_space(3.0);
        theme::card(ui, tr("Paso 5 · Resultado"), |ui| {
            theme::kv_grid(ui, "dec-result", |ui| {
                theme::kv(
                    ui,
                    tr("Archivo"),
                    RichText::new(r.output.display().to_string()).monospace(),
                );
                theme::kv(
                    ui,
                    tr("Tamaño"),
                    trf(
                        "{} ({} bloques)",
                        &[&logic::human_bytes(r.plaintext_len), &r.blocks],
                    ),
                );
                theme::kv(
                    ui,
                    tr("Identidad receptora"),
                    format!(
                        "{} ({}, {})",
                        r.recipient.name,
                        kind_text(r.recipient.local),
                        r.recipient.fingerprint.display_short()
                    ),
                );
                theme::kv_with(ui, tr("Autoría"), |ui, _| {
                    theme::badge(
                        ui,
                        signature_level(&r.signature),
                        &i18n::signature(&r.signature),
                    );
                });
            });
            for w in &r.warnings {
                theme::notice(ui, Level::Warn, tr_dyn(w));
            }
        });
        self.unfinished_notice(ui, std::slice::from_ref(&r));
        ui.add_space(4.0);
        if ui
            .add(theme::primary(tr("Descifrar otro contenedor")))
            .clicked()
        {
            self.dec = DecryptForm::default();
        }
    }

    /// Restos de operaciones cortadas de golpe en las carpetas de destino: los
    /// de un descifrado llevan datos sin cifrar.
    fn unfinished_notice(&mut self, ui: &mut egui::Ui, reports: &[DecryptReport]) {
        // En un lote, vale lo último que se vio en cada carpeta.
        let folders: BTreeMap<&Path, usize> = reports
            .iter()
            .map(|r| (output_folder(&r.output), r.unfinished))
            .collect();
        for (folder, n) in folders.into_iter().filter(|(_, n)| *n > 0) {
            ui.add_space(3.0);
            theme::notice(
                ui,
                Level::Warn,
                trf(
                    "Restos de operaciones interrumpidas en esta carpeta: {}. Pueden llevar datos sin cifrar.",
                    &[&n],
                ),
            );
            theme::path_label(ui, folder);
            if ui
                .add_enabled(self.idle(), egui::Button::new(tr("Borrar los restos")))
                .clicked()
            {
                let folder = folder.to_path_buf();
                self.submit_from(ui.ctx(), Section::Decrypt, Job::RemoveUnfinished { folder });
            }
        }
    }
}
