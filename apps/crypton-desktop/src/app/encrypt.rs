//! Asistente de cifrado (especificación § 6, CU-01, CU-02, RNF-14).

use std::collections::BTreeSet;

use crypton_api::{Fingerprint, StaleAction};
use eframe::egui::{self, RichText};

use super::{enc_step, kind_text, trust_text, CryptonApp, EncryptForm, Section, Target};
use crate::logic;
use crate::theme::{self, Level};
use crate::worker::Job;

impl CryptonApp {
    pub(super) fn encrypt_screen(&mut self, ui: &mut egui::Ui) {
        theme::screen_title(
            ui,
            "Cifrar",
            "Crea un contenedor CRP que solo podrán abrir las identidades que elijas.",
        );
        if let Some(w) = self.revocation_warning() {
            let reject = self
                .revocation
                .as_ref()
                .is_some_and(|r| r.on_stale == StaleAction::Reject);
            theme::notice(
                ui,
                if reject { Level::Error } else { Level::Warn },
                format!(
                    "{w}{}",
                    if reject {
                        " La política rechaza cifrar a contactos hasta que llegue una lista nueva."
                    } else {
                        ""
                    }
                ),
            );
            ui.add_space(4.0);
        }
        theme::stepper(ui, &enc_step::NAMES, self.enc.step);

        // Quitar de la selección identidades que ya no existen o se revocaron.
        let valid: BTreeSet<Fingerprint> = self
            .identities
            .iter()
            .filter(|i| i.trust.is_active())
            .map(|i| i.fingerprint)
            .collect();
        self.enc.selected.retain(|f| valid.contains(f));
        // Firma: por defecto, la identidad activa.
        if !self.enc.sign_defaulted {
            if let Some(i) = self.current_identity() {
                self.enc.sign_as = Some(i.fingerprint);
                self.enc.sign_defaulted = true;
            }
        }
        if self
            .enc
            .sign_as
            .is_some_and(|fp| !self.own_active().iter().any(|i| i.fingerprint == fp))
        {
            self.enc.sign_as = None;
        }

        match self.enc.step {
            enc_step::FILE => self.enc_file(ui),
            enc_step::RECIPIENTS => self.enc_recipients(ui),
            enc_step::REVIEW => self.enc_review(ui),
            enc_step::RUNNING => {
                theme::card(ui, "Cifrando", |ui| {
                    self.running(ui, "Cifrando y escribiendo el contenedor…");
                    theme::hint(
                        ui,
                        "Si cancelas o se interrumpe, no queda ningún contenedor parcial: el archivo solo aparece cuando está completo.",
                    );
                });
            }
            _ => self.enc_result(ui),
        }
    }

    fn enc_file(&mut self, ui: &mut egui::Ui) {
        theme::card(ui, "Paso 1 · Archivo", |ui| {
            match &self.enc.input {
                Some(_) if !self.enc.extra.is_empty() => {
                    let files = self.enc_inputs();
                    let total: u64 = files
                        .iter()
                        .filter_map(|p| std::fs::metadata(p).ok())
                        .map(|m| m.len())
                        .sum();
                    ui.label(
                        RichText::new(format!(
                            "{} archivos · {}",
                            files.len(),
                            logic::human_bytes(total)
                        ))
                        .strong(),
                    );
                    const SHOWN: usize = 8;
                    for p in files.iter().take(SHOWN) {
                        theme::path_label(ui, p);
                    }
                    if files.len() > SHOWN {
                        theme::hint(ui, &format!("y {} más.", files.len() - SHOWN));
                    }
                    theme::hint(
                        ui,
                        "Cada archivo se cifra en su propio contenedor, junto al original y con la extensión .crp.",
                    );
                }
                Some(p) => {
                    theme::kv_grid(ui, "enc-file", |ui| {
                        theme::kv(
                            ui,
                            "Nombre",
                            p.file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_default(),
                        );
                        theme::kv(
                            ui,
                            "Tamaño",
                            self.enc
                                .input_size
                                .map(logic::human_bytes)
                                .unwrap_or_else(|| "desconocido".into()),
                        );
                        theme::kv(
                            ui,
                            "Ubicación",
                            p.parent()
                                .map(|d| d.display().to_string())
                                .unwrap_or_default(),
                        );
                    });
                }
                None => {
                    ui.label("Ningún archivo seleccionado.");
                }
            }
            ui.add_space(3.0);
            ui.horizontal_wrapped(|ui| {
                let label = if self.enc.input.is_some() {
                    "Cambiar…"
                } else {
                    "Seleccionar archivos…"
                };
                if ui.button(label).clicked() {
                    self.target = Some(Target::EncryptInput);
                    self.dialog.pick_multiple();
                }
                theme::hint(
                    ui,
                    "Uno o varios archivos, o una carpeta (sus archivos, sin subcarpetas). También puedes arrastrarlos aquí. No se cifra nada hasta el paso 4.",
                );
            });
        });
        ui.add_space(4.0);
        if ui
            .add_enabled(
                self.enc.input.is_some(),
                theme::primary("Siguiente: destinatarios"),
            )
            .clicked()
        {
            self.enc.step = enc_step::RECIPIENTS;
        }
    }

    fn enc_recipients(&mut self, ui: &mut egui::Ui) {
        let mut changed = false;
        theme::card(ui, "Paso 2 · Destinatarios", |ui| {
            if self.identities.is_empty() {
                theme::notice(
                    ui,
                    Level::Warn,
                    "No hay identidades: aprovisiona la tuya o importa contactos en Identidades.",
                );
                return;
            }
            ui.horizontal_wrapped(|ui| {
                ui.label("Buscar:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.enc.filter)
                        .hint_text("nombre o huella")
                        .desired_width(220.0),
                );
            });
            ui.add_space(4.0);
            let filter = self.enc.filter.trim().to_lowercase();
            // Una fila por identidad: se parte en varias líneas si no cabe.
            for id in &self.identities {
                if !filter.is_empty()
                    && !id.name.to_lowercase().contains(&filter)
                    && !id.fingerprint.to_hex().starts_with(&filter)
                {
                    continue;
                }
                let mut on = self.enc.selected.contains(&id.fingerprint);
                let enabled = id.trust.is_active();
                let label = if on {
                    RichText::new(&id.name).strong().color(theme::NAVY)
                } else {
                    RichText::new(&id.name)
                };
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(enabled, egui::Checkbox::new(&mut on, label))
                        .changed()
                    {
                        changed = true;
                        if on {
                            self.enc.selected.insert(id.fingerprint);
                        } else {
                            self.enc.selected.remove(&id.fingerprint);
                        }
                    }
                    ui.label(
                        RichText::new(format!(
                            "{} · {}",
                            kind_text(id.local),
                            id.fingerprint.display_short()
                        ))
                        .small()
                        .color(theme::MUTED),
                    );
                    ui.label(trust_text(&id.trust));
                    if logic::has_namesake(&self.identities, id) {
                        ui.label(
                            RichText::new("⚠ nombre repetido: comprueba la huella")
                                .small()
                                .color(theme::WARN),
                        );
                    }
                });
            }
        });
        if changed {
            self.enc.ack_warnings = false;
        }
        let selected: Vec<Fingerprint> = self.enc.selected.iter().copied().collect();
        let check = logic::check_recipients(&self.identities, &selected);
        ui.add_space(3.0);
        for w in &check.warnings {
            theme::notice(ui, Level::Warn, w.clone());
        }
        ui.add_space(3.0);
        ui.horizontal_wrapped(|ui| {
            if ui.button("Atrás").clicked() {
                self.enc.step = enc_step::FILE;
            }
            if ui
                .add_enabled(check.can_encrypt(), theme::primary("Siguiente: revisión"))
                .clicked()
            {
                self.enc.step = enc_step::REVIEW;
            }
            if !check.can_encrypt() {
                theme::hint(ui, &check.errors.join(" "));
            }
        });
    }

    fn enc_review(&mut self, ui: &mut egui::Ui) {
        let selected: Vec<Fingerprint> = self.enc.selected.iter().copied().collect();
        let check = logic::check_recipients(&self.identities, &selected);
        let signers: Vec<(Fingerprint, String)> = self
            .own_active()
            .iter()
            .map(|i| {
                (
                    i.fingerprint,
                    format!("{} ({})", i.name, i.fingerprint.display_short()),
                )
            })
            .collect();
        if let Some(e) = self.enc.error.clone() {
            theme::notice(ui, Level::Error, e);
            ui.add_space(3.0);
        }
        theme::card(ui, "Paso 3 · Revisión de la operación", |ui| {
            theme::kv_grid(ui, "enc-review", |ui| {
                let batch = !self.enc.extra.is_empty();
                if batch {
                    theme::kv(
                        ui,
                        "Archivos",
                        format!("{} (un contenedor por archivo)", self.enc_inputs().len()),
                    );
                } else {
                    theme::kv(
                        ui,
                        "Archivo",
                        self.enc
                            .input
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_default(),
                    );
                }
                let names: Vec<String> = self
                    .identities
                    .iter()
                    .filter(|i| self.enc.selected.contains(&i.fingerprint))
                    .map(|i| {
                        format!(
                            "{} ({}, {})",
                            i.name,
                            kind_text(i.local),
                            i.fingerprint.display_short()
                        )
                    })
                    .collect();
                theme::kv(ui, "Destinatarios", names.join("\n"));
                let before = self.enc.sign_as;
                theme::kv_with(ui, "Identidad emisora", |ui, label| {
                    super::pick_identity(ui, "enc-sign-as", label, &mut self.enc.sign_as, &signers);
                    if ui
                        .add_enabled(
                            self.enc.sign_as.is_some(),
                            egui::Button::new("Sin firma").small(),
                        )
                        .clicked()
                    {
                        self.enc.sign_as = None;
                    }
                    theme::hint(
                        ui,
                        if self.enc.sign_as.is_some() {
                            "Los destinatarios podrán comprobar que lo enviaste tú. Solo ellos ven quién firma."
                        } else {
                            "Sin firma: los destinatarios no podrán saber quién creó el contenedor."
                        },
                    );
                });
                if self.enc.sign_as != before {
                    self.enc.sign_defaulted = true;
                }
                theme::kv(
                    ui,
                    "Formato de salida",
                    logic::crp_output_version(self.enc.sign_as.is_some()),
                );
                theme::kv_with(ui, "Destino", |ui, _| {
                    if batch {
                        ui.label("Junto a cada archivo, con la extensión .crp");
                        return;
                    }
                    if let Some(o) = &self.enc.output {
                        theme::path_label(ui, o);
                    }
                    if ui.button("Cambiar…").clicked() {
                        self.target = Some(Target::EncryptOutput);
                        self.dialog.save_file();
                    }
                });
            });
            ui.checkbox(
                &mut self.enc.overwrite,
                "Sobrescribir el destino si ya existe",
            );
        });
        ui.add_space(3.0);
        let needs_ack = !check.warnings.is_empty();
        if needs_ack {
            for w in &check.warnings {
                theme::notice(ui, Level::Warn, w.clone());
            }
            ui.checkbox(
                &mut self.enc.ack_warnings,
                "He revisado los avisos y quiero continuar",
            );
        }
        ui.add_space(3.0);
        let account = self.me.as_ref().map(|m| m.name.clone()).unwrap_or_default();
        theme::hint(
            ui,
            &format!("Paso 4: se autoriza con la sesión activa de «{account}». El núcleo vuelve a comprobar tu credencial y tu rol."),
        );
        let batch = !self.enc.extra.is_empty();
        let ready = self.enc.input.is_some()
            && (batch || self.enc.output.is_some())
            && check.can_encrypt()
            && (!needs_ack || self.enc.ack_warnings)
            && self.idle();
        ui.horizontal_wrapped(|ui| {
            if ui.button("Atrás").clicked() {
                self.enc.step = enc_step::RECIPIENTS;
            }
            if ui
                .add_enabled(ready, theme::primary("Autorizar y cifrar"))
                .clicked()
            {
                if batch {
                    if let Some(credential) = self.session_credential() {
                        self.enc.error = None;
                        self.enc.step = enc_step::RUNNING;
                        let items = self
                            .enc_inputs()
                            .into_iter()
                            .map(|p| {
                                let out = logic::default_encrypt_output(&p);
                                (p, out)
                            })
                            .collect();
                        let job = Job::EncryptMany {
                            credential,
                            items,
                            recipients: selected.clone(),
                            sign_as: self.enc.sign_as,
                            overwrite: self.enc.overwrite,
                        };
                        self.submit_from(ui.ctx(), Section::Encrypt, job);
                    }
                } else if let (Some(credential), Some(input), Some(output)) = (
                    self.session_credential(),
                    self.enc.input.clone(),
                    self.enc.output.clone(),
                ) {
                    self.enc.error = None;
                    self.enc.step = enc_step::RUNNING;
                    let job = Job::Encrypt {
                        credential,
                        input,
                        output,
                        recipients: selected.clone(),
                        sign_as: self.enc.sign_as,
                        overwrite: self.enc.overwrite,
                    };
                    self.submit_from(ui.ctx(), Section::Encrypt, job);
                }
            }
        });
    }

    /// Todos los archivos que se van a cifrar (uno o un lote).
    fn enc_inputs(&self) -> Vec<std::path::PathBuf> {
        self.enc
            .input
            .iter()
            .chain(self.enc.extra.iter())
            .cloned()
            .collect()
    }

    fn enc_batch_result(&mut self, ui: &mut egui::Ui) {
        let Some(b) = &self.enc.batch else {
            return;
        };
        let level = if b.failed.is_some() {
            Level::Warn
        } else {
            Level::Ok
        };
        theme::notice(
            ui,
            level,
            format!(
                "{} archivos cifrados. Cada contenedor se escribió completo.",
                b.reports.len()
            ),
        );
        ui.add_space(3.0);
        if let Some((p, why)) = &b.failed {
            theme::notice(
                ui,
                Level::Error,
                format!(
                    "Se detuvo en {}: {why}. Quedaron sin cifrar {} archivo(s) más; no hay contenedores a medias.",
                    p.display(),
                    b.pending + 1
                ),
            );
            ui.add_space(3.0);
        }
        theme::card(ui, "Paso 5 · Resultado", |ui| {
            for r in &b.reports {
                theme::kv(
                    ui,
                    &logic::human_bytes(r.container_len),
                    RichText::new(r.output.display().to_string()).monospace(),
                );
            }
            if let Some(r) = b.reports.first() {
                ui.add_space(3.0);
                theme::hint(
                    ui,
                    &format!(
                        "Destinatarios: {}. Firma: {}.",
                        r.recipients
                            .iter()
                            .map(|i| i.name.clone())
                            .collect::<Vec<_>>()
                            .join(", "),
                        r.signed_by
                            .as_ref()
                            .map(|i| i.name.clone())
                            .unwrap_or_else(|| "sin firma".into())
                    ),
                );
            }
        });
        ui.add_space(3.0);
        if ui.add(theme::primary("Cifrar otros archivos")).clicked() {
            let sign_as = self.enc.sign_as;
            self.enc = EncryptForm {
                sign_as,
                sign_defaulted: true,
                ..EncryptForm::default()
            };
        }
    }

    fn enc_result(&mut self, ui: &mut egui::Ui) {
        if self.enc.batch.is_some() {
            self.enc_batch_result(ui);
            return;
        }
        let Some(r) = &self.enc.result else {
            self.enc.step = enc_step::FILE;
            return;
        };
        theme::notice(
            ui,
            Level::Ok,
            "Archivo cifrado. El contenedor se escribió completo.",
        );
        ui.add_space(3.0);
        let own_recipient = r.recipients.iter().any(|i| i.local);
        let output = r.output.clone();
        theme::card(ui, "Paso 5 · Resultado", |ui| {
            theme::kv_grid(ui, "enc-result", |ui| {
                theme::kv(
                    ui,
                    "Contenedor",
                    RichText::new(r.output.display().to_string()).monospace(),
                );
                theme::kv(
                    ui,
                    "Tamaño",
                    format!(
                        "{} → {} ({} bloques)",
                        logic::human_bytes(r.plaintext_len),
                        logic::human_bytes(r.container_len),
                        r.blocks
                    ),
                );
                theme::kv(
                    ui,
                    "Destinatarios",
                    r.recipients
                        .iter()
                        .map(|i| format!("{} ({})", i.name, i.fingerprint.display_short()))
                        .collect::<Vec<_>>()
                        .join("\n"),
                );
                theme::kv(
                    ui,
                    "Firma",
                    match &r.signed_by {
                        Some(i) => format!("{} ({})", i.name, i.fingerprint.display_short()),
                        None => "sin firma".into(),
                    },
                );
                theme::kv(
                    ui,
                    "SHA-256 del contenedor",
                    RichText::new(&r.container_sha256).monospace().small(),
                );
            });
            for w in &r.warnings {
                theme::notice(ui, Level::Warn, w.clone());
            }
        });
        ui.add_space(3.0);
        match &self.enc.verify {
            Some((lvl, text)) => theme::notice(ui, *lvl, text.clone()),
            None if own_recipient => theme::hint(
                ui,
                "La autenticidad del contenedor se puede comprobar ahora, porque eres uno de sus destinatarios.",
            ),
            None => theme::hint(
                ui,
                "No te incluiste como destinatario: solo los destinatarios pueden verificar el contenedor.",
            ),
        }
        ui.add_space(3.0);
        ui.horizontal_wrapped(|ui| {
            if own_recipient
                && self.enc.verify.is_none()
                && ui
                    .add_enabled(self.idle(), egui::Button::new("Verificar el contenedor"))
                    .clicked()
            {
                if let Some(credential) = self.session_credential() {
                    self.submit_from(
                        ui.ctx(),
                        Section::Encrypt,
                        Job::Verify {
                            credential,
                            input: output.clone(),
                        },
                    );
                }
            }
            if ui.add(theme::primary("Cifrar otro archivo")).clicked() {
                let sign_as = self.enc.sign_as;
                self.enc = EncryptForm {
                    sign_as,
                    sign_defaulted: true,
                    ..EncryptForm::default()
                };
            }
        });
    }
}
