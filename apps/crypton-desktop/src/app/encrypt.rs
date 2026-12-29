//! Asistente de cifrado (especificación § 6, CU-01, CU-02, RNF-14).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crypton_api::{Fingerprint, Secret, MAX_TEXT_LEN};
use eframe::egui::{self, RichText};

use super::fingerprint::unverified_label;
use super::{enc_step, kind_text, trust_text, CryptonApp, EncryptForm, Section, Target};
use crate::groups;
use crate::i18n::{tr, tr_dyn, trf};
use crate::logic;
use crate::theme::{self, Level};
use crate::worker::Job;

pub(super) fn note_id() -> egui::Id {
    egui::Id::unique("crypton-note-editor")
}

impl CryptonApp {
    /// Borra la nota, también de la memoria del editor.
    pub(super) fn drop_note(&mut self) {
        if self.enc.note.take().is_some() {
            self.wipe_note = true;
            self.enc.output = None;
        }
    }

    pub(super) fn start_note(&mut self) {
        self.enc.input = None;
        self.enc.extra.clear();
        self.enc.output = None;
        self.enc.overwrite = false;
        self.enc.error = None;
        // Con sitio de sobra: al crecer, el texto se copiaría a otra zona.
        self.enc.note = Some(Secret::new(String::with_capacity(16 * 1024)));
    }

    /// Hay algo que cifrar y, si es una nota, cabe.
    fn has_input(&self) -> bool {
        match &self.enc.note {
            Some(n) => (1..=MAX_TEXT_LEN).contains(&n.expose().len()),
            None => self.enc.input.is_some(),
        }
    }

    fn enc_note(&mut self, ui: &mut egui::Ui) {
        let mut discard = false;
        theme::card(ui, tr("Paso 1 · Nota"), |ui| {
            let Some(note) = &mut self.enc.note else {
                return;
            };
            let label = ui.label(tr("Escribe la nota:")).id;
            ui.add(
                egui::TextEdit::multiline(note.expose_mut())
                    .id(note_id())
                    .desired_rows(8)
                    .desired_width(f32::INFINITY),
            )
            .labelled_by(label);
            if note.expose().len() > MAX_TEXT_LEN {
                theme::notice(
                    ui,
                    Level::Error,
                    trf(
                        "La nota pasa de {} KiB. Guárdala en un archivo y cífralo.",
                        &[&(MAX_TEXT_LEN / 1024)],
                    ),
                );
            }
            theme::hint(
                ui,
                tr("Se cifra sin guardarla antes en el disco. Si la sesión se bloquea antes de cifrarla, se pierde."),
            );
            discard = ui.button(tr("Descartar la nota")).clicked();
        });
        if discard {
            self.drop_note();
        }
    }

    pub(super) fn encrypt_screen(&mut self, ui: &mut egui::Ui) {
        theme::screen_title(
            ui,
            tr("Cifrar"),
            tr("Crea un contenedor CRP que solo podrán abrir las identidades que elijas."),
        );
        if let Some(w) = self.revocation_warning() {
            let reject = self
                .revocation
                .as_ref()
                .is_some_and(|r| r.freshness.is_blocked());
            theme::notice(
                ui,
                if reject { Level::Error } else { Level::Warn },
                format!(
                    "{w}{}",
                    if reject {
                        tr(" No se puede cifrar a contactos hasta aplicar una lista reciente.")
                    } else {
                        ""
                    }
                ),
            );
            ui.add_space(4.0);
        }
        theme::stepper(ui, &enc_step::NAMES.map(tr), self.enc.step);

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
                theme::card(ui, tr("Cifrando"), |ui| {
                    self.running(ui, tr("Cifrando y escribiendo el contenedor…"));
                    theme::hint(
                        ui,
                        tr("Si cancelas o se interrumpe, no queda ningún contenedor parcial: el archivo solo aparece cuando está completo."),
                    );
                });
            }
            _ => self.enc_result(ui),
        }
    }

    fn enc_file(&mut self, ui: &mut egui::Ui) {
        if self.enc.note.is_some() {
            self.enc_note(ui);
        } else {
            self.enc_pick(ui);
        }
        ui.add_space(4.0);
        if ui
            .add_enabled(
                self.has_input(),
                theme::primary(tr("Siguiente: destinatarios")),
            )
            .clicked()
        {
            self.enc.step = enc_step::RECIPIENTS;
        }
    }

    fn enc_pick(&mut self, ui: &mut egui::Ui) {
        let mut write = false;
        theme::card(ui, tr("Paso 1 · Archivo"), |ui| {
            match &self.enc.input {
                Some(_) if !self.enc.extra.is_empty() => {
                    let files = self.enc_inputs();
                    let total: u64 = files
                        .iter()
                        .filter_map(|p| std::fs::metadata(p).ok())
                        .map(|m| m.len())
                        .sum();
                    ui.label(
                        RichText::new(trf(
                            "{} archivos · {}",
                            &[&files.len(), &logic::human_bytes(total)],
                        ))
                        .strong(),
                    );
                    const SHOWN: usize = 8;
                    for p in files.iter().take(SHOWN) {
                        theme::path_label(ui, p);
                    }
                    if files.len() > SHOWN {
                        theme::hint(ui, &trf("y {} más.", &[&(files.len() - SHOWN)]));
                    }
                    theme::hint(
                        ui,
                        tr("Cada archivo se cifra en su propio contenedor, junto al original y con la extensión .crp."),
                    );
                }
                Some(p) => {
                    theme::kv_grid(ui, "enc-file", |ui| {
                        theme::kv(
                            ui,
                            tr("Nombre"),
                            p.file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_default(),
                        );
                        theme::kv(
                            ui,
                            tr("Tamaño"),
                            self.enc
                                .input_size
                                .map(logic::human_bytes)
                                .unwrap_or_else(|| tr("desconocido").into()),
                        );
                        theme::kv(
                            ui,
                            tr("Ubicación"),
                            p.parent()
                                .map(|d| d.display().to_string())
                                .unwrap_or_default(),
                        );
                    });
                }
                None => {
                    ui.label(tr("Ningún archivo seleccionado."));
                }
            }
            ui.add_space(3.0);
            ui.horizontal_wrapped(|ui| {
                let label = if self.enc.input.is_some() {
                    tr("Cambiar…")
                } else {
                    tr("Seleccionar archivos…")
                };
                if ui.button(label).clicked() {
                    self.target = Some(Target::EncryptInput);
                    self.dialog.pick_multiple();
                }
                write = ui
                    .button(tr("Escribir una nota…"))
                    .on_hover_text(tr(
                        "Escribe un texto aquí y cífralo sin guardarlo antes en el disco",
                    ))
                    .clicked();
                theme::hint(
                    ui,
                    tr("Uno o varios archivos, o una carpeta (sus archivos, sin subcarpetas). También puedes arrastrarlos aquí. No se cifra nada hasta el paso 4."),
                );
            });
        });
        if write {
            self.start_note();
        }
    }

    fn enc_recipients(&mut self, ui: &mut egui::Ui) {
        let mut changed = false;
        theme::card(ui, tr("Paso 2 · Destinatarios"), |ui| {
            if self.identities.is_empty() {
                theme::notice(
                    ui,
                    Level::Warn,
                    tr("No hay identidades: aprovisiona la tuya o importa contactos en Identidades."),
                );
                return;
            }
            ui.horizontal_wrapped(|ui| {
                ui.label(tr("Buscar:"));
                ui.add(
                    egui::TextEdit::singleline(&mut self.enc.filter)
                        .hint_text(tr("nombre o huella"))
                        .desired_width(220.0),
                );
            });
            changed |= self.enc_groups(ui);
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
                    RichText::new(&id.name).strong().color(theme::heading())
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
                        .color(theme::muted()),
                    );
                    ui.label(trust_text(&id.trust));
                    if !id.verified && id.trust.is_active() {
                        unverified_label(ui);
                    }
                    if logic::has_namesake(&self.identities, id) {
                        ui.label(
                            RichText::new(tr("⚠ nombre repetido: comprueba la huella"))
                                .small()
                                .color(theme::warn()),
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
            theme::notice(ui, Level::Warn, tr_dyn(w));
        }
        ui.add_space(3.0);
        ui.horizontal_wrapped(|ui| {
            if ui.button(tr("Atrás")).clicked() {
                self.enc.step = enc_step::FILE;
            }
            if ui
                .add_enabled(
                    check.can_encrypt(),
                    theme::primary(tr("Siguiente: revisión")),
                )
                .clicked()
            {
                self.enc.step = enc_step::REVIEW;
            }
            if !check.can_encrypt() {
                theme::hint(ui, &check.errors.join(" "));
            }
        });
    }

    /// Atajos de selección: los últimos destinatarios y los grupos guardados.
    /// Solo marcan casillas; la revisión sigue mostrando a cada persona.
    fn enc_groups(&mut self, ui: &mut egui::Ui) -> bool {
        let mut add: Option<Vec<Fingerprint>> = None;
        let mut missing = vec![];
        let mut chosen = None;
        ui.horizontal_wrapped(|ui| {
            ui.label(tr("Marcar:"));
            if ui
                .add_enabled(
                    !self.last_recipients.is_empty(),
                    egui::Button::new(tr("Los de la última vez")).small(),
                )
                .on_hover_text(tr(
                    "Destinatarios del último cifrado de esta sesión. No se guardan en disco.",
                ))
                .clicked()
            {
                add = Some(self.last_recipients.iter().copied().collect());
            }
            for g in self.groups.iter() {
                if ui
                    .small_button(format!("{} ({})", g.name, g.members.len()))
                    .on_hover_text(tr("Marca a los miembros de este grupo"))
                    .clicked()
                {
                    let a = g.apply(&self.identities);
                    add = Some(a.usable);
                    missing = a.missing;
                    chosen = Some(g.name.clone());
                }
            }
            if ui
                .add_enabled(
                    !self.enc.selected.is_empty(),
                    egui::Button::new(tr("Quitar todos")).small(),
                )
                .clicked()
            {
                self.enc.selected.clear();
                add = Some(vec![]);
            }
        });
        if let Some(name) = chosen {
            if !missing.is_empty() {
                self.push(
                    Level::Warn,
                    trf(
                        "Del grupo «{}» no se marcaron, porque ya no están disponibles: {}.",
                        &[&name, &missing.join(", ")],
                    ),
                );
            }
            self.enc.group_name = name;
        }
        let changed = add.is_some();
        self.enc.selected.extend(add.into_iter().flatten());

        ui.horizontal_wrapped(|ui| {
            ui.label(tr("Grupo:"));
            ui.add(
                egui::TextEdit::singleline(&mut self.enc.group_name)
                    .hint_text(tr("nombre del grupo"))
                    .char_limit(groups::MAX_NAME)
                    .desired_width(160.0),
            );
            let name = self.enc.group_name.trim().to_owned();
            let exists = self.groups.get(&name).is_some();
            let ready = groups::valid_new_name(&name) && !self.enc.selected.is_empty();
            let label = if exists {
                tr("Actualizar con lo marcado")
            } else {
                tr("Guardar lo marcado")
            };
            if ui.add_enabled(ready, egui::Button::new(label)).clicked() {
                let mut g = self.groups.clone();
                if g.set(&name, self.enc.selected.iter().copied().collect()) {
                    self.store_groups(g, trf("Grupo «{}» guardado.", &[&name]));
                }
            }
            if exists && ui.button(tr("Eliminar grupo")).clicked() {
                let mut g = self.groups.clone();
                g.remove(&name);
                self.store_groups(g, trf("Grupo «{}» eliminado.", &[&name]));
                self.enc.group_name.clear();
            }
        });
        changed
    }

    fn store_groups(&mut self, groups: groups::Groups, done: String) {
        match groups.save(&self.home) {
            Ok(()) => {
                self.groups = groups;
                self.push(Level::Ok, done);
            }
            Err(e) => self.push(
                Level::Warn,
                trf(
                    "No se pudieron guardar los grupos: {}",
                    &[&tr_dyn(&e.to_string())],
                ),
            ),
        }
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
        theme::card(ui, tr("Paso 3 · Revisión de la operación"), |ui| {
            theme::kv_grid(ui, "enc-review", |ui| {
                let batch = !self.enc.extra.is_empty();
                if batch {
                    theme::kv(
                        ui,
                        tr("Archivos"),
                        trf(
                            "{} (un contenedor por archivo)",
                            &[&self.enc_inputs().len()],
                        ),
                    );
                } else {
                    theme::kv(
                        ui,
                        tr("Archivo"),
                        match &self.enc.input {
                            Some(p) => p.display().to_string(),
                            None => tr("Nota escrita aquí").into(),
                        },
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
                theme::kv(ui, tr("Destinatarios"), names.join("\n"));
                let before = self.enc.sign_as;
                theme::kv_with(ui, tr("Identidad emisora"), |ui, label| {
                    super::pick_identity(ui, "enc-sign-as", label, &mut self.enc.sign_as, &signers);
                    if ui
                        .add_enabled(
                            self.enc.sign_as.is_some(),
                            egui::Button::new(tr("Sin firma")).small(),
                        )
                        .clicked()
                    {
                        self.enc.sign_as = None;
                    }
                    theme::hint(
                        ui,
                        if self.enc.sign_as.is_some() {
                            tr("Los destinatarios podrán comprobar que lo enviaste tú. Solo ellos ven quién firma.")
                        } else {
                            tr("Sin firma: los destinatarios no podrán saber quién creó el contenedor.")
                        },
                    );
                });
                if self.enc.sign_as != before {
                    self.enc.sign_defaulted = true;
                }
                theme::kv(
                    ui,
                    tr("Formato de salida"),
                    logic::crp_output_version(self.enc.sign_as.is_some()),
                );
                theme::kv_with(ui, tr("Destino"), |ui, _| {
                    if batch {
                        ui.label(if self.enc.neutral_name {
                            tr("Junto a cada archivo, con un nombre neutro")
                        } else {
                            tr("Junto a cada archivo, con la extensión .crp")
                        });
                        return;
                    }
                    if let Some(o) = &self.enc.output {
                        theme::path_label(ui, o);
                    }
                    let label = match &self.enc.output {
                        Some(_) => tr("Cambiar…"),
                        None => tr("Elegir dónde guardarla…"),
                    };
                    if ui.button(label).clicked() {
                        self.target = Some(Target::EncryptOutput);
                        let name = &mut self.dialog.config_mut().default_file_name;
                        let usual = name.clone();
                        if self.enc.note.is_some() {
                            *name = tr("nota.txt.crp").into();
                        }
                        self.dialog.save_file();
                        self.dialog.config_mut().default_file_name = usual;
                    }
                });
            });
            if self.enc.input.is_some()
                && ui
                    .checkbox(
                        &mut self.enc.neutral_name,
                        tr("Ocultar el nombre del archivo"),
                    )
                    .on_hover_text(tr(
                        "El contenedor se llamará «documento-…», con la misma extensión. El destinatario tampoco verá el nombre original.",
                    ))
                    .changed()
            {
                self.enc.output = self.enc.input.as_ref().map(|p| self.enc_output(p, &[]));
                self.enc.overwrite = false;
            }
            ui.checkbox(
                &mut self.enc.overwrite,
                tr("Sobrescribir el destino si ya existe"),
            );
            ui.checkbox(
                &mut self.enc.hide_count,
                tr("Ocultar cuántos destinatarios hay"),
            )
            .on_hover_text(tr(
                "Añade destinatarios falsos hasta 4, 8, 16, 32 o 64. Nadie que no pueda abrir el contenedor distingue los verdaderos.",
            ));
            ui.checkbox(
                &mut self.enc.hybrid,
                tr("Protección post-cuántica (experimental)"),
            )
            .on_hover_text(tr(
                "Añade ML-KEM-768 a X25519, para que quien copie hoy el contenedor no pueda abrirlo en el futuro con un ordenador cuántico. Usa un estándar en borrador y una biblioteca sin auditar.",
            ));
        });
        ui.add_space(3.0);
        // No se degrada en silencio: si falta alguna clave, se dice y se para.
        let missing: Vec<&str> = self
            .identities
            .iter()
            .filter(|i| self.enc.selected.contains(&i.fingerprint) && !i.hybrid)
            .map(|i| i.name.as_str())
            .collect();
        let hybrid_ok = !self.enc.hybrid || missing.is_empty();
        if !hybrid_ok {
            theme::notice(
                ui,
                Level::Error,
                trf(
                    "Sin clave post-cuántica: {}. Hay que rotar esas identidades e importar su documento nuevo, o desmarcar la protección post-cuántica.",
                    &[&missing.join(", ")],
                ),
            );
        }
        let needs_ack = !check.warnings.is_empty();
        if needs_ack {
            for w in &check.warnings {
                theme::notice(ui, Level::Warn, tr_dyn(w));
            }
            ui.checkbox(
                &mut self.enc.ack_warnings,
                tr("He revisado los avisos y quiero continuar"),
            );
        }
        ui.add_space(3.0);
        let account = self.me.as_ref().map(|m| m.name.clone()).unwrap_or_default();
        theme::hint(
            ui,
            &trf("Paso 4: se autoriza con la sesión activa de «{}». El núcleo vuelve a comprobar tu credencial y tu rol.", &[&account]),
        );
        let batch = !self.enc.extra.is_empty();
        let ready = self.has_input()
            && (batch || self.enc.output.is_some())
            && check.can_encrypt()
            && hybrid_ok
            && (!needs_ack || self.enc.ack_warnings)
            && self.idle();
        ui.horizontal_wrapped(|ui| {
            if ui.button(tr("Atrás")).clicked() {
                self.enc.step = enc_step::RECIPIENTS;
            }
            if ui
                .add_enabled(ready, theme::primary(tr("Autorizar y cifrar")))
                .clicked()
            {
                if batch {
                    if let Some(credential) = self.session_credential() {
                        self.enc.error = None;
                        self.enc.step = enc_step::RUNNING;
                        let mut outputs = vec![];
                        for p in self.enc_inputs() {
                            outputs.push(self.enc_output(&p, &outputs));
                        }
                        let items = self.enc_inputs().into_iter().zip(outputs).collect();
                        let job = Job::EncryptMany {
                            credential,
                            items,
                            recipients: selected.clone(),
                            sign_as: self.enc.sign_as,
                            overwrite: self.enc.overwrite,
                            hide_recipient_count: self.enc.hide_count,
                            hybrid: self.enc.hybrid,
                        };
                        self.submit_from(ui.ctx(), Section::Encrypt, job);
                    }
                } else if let Some(text) = self.enc.note.clone() {
                    if let (Some(credential), Some(output)) =
                        (self.session_credential(), self.enc.output.clone())
                    {
                        self.enc.error = None;
                        self.enc.step = enc_step::RUNNING;
                        let job = Job::EncryptText {
                            credential,
                            text,
                            output,
                            recipients: selected.clone(),
                            sign_as: self.enc.sign_as,
                            overwrite: self.enc.overwrite,
                            hide_recipient_count: self.enc.hide_count,
                            hybrid: self.enc.hybrid,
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
                        hide_recipient_count: self.enc.hide_count,
                        hybrid: self.enc.hybrid,
                    };
                    self.submit_from(ui.ctx(), Section::Encrypt, job);
                }
            }
        });
    }

    /// Dónde se guarda el contenedor de `input` si no se elige otro sitio.
    fn enc_output(&self, input: &Path, taken: &[PathBuf]) -> PathBuf {
        if self.enc.neutral_name {
            logic::neutral_encrypt_output(input, taken)
        } else {
            logic::default_encrypt_output(input)
        }
    }

    /// Todos los archivos que se van a cifrar (uno o un lote).
    pub(super) fn enc_inputs(&self) -> Vec<PathBuf> {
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
            trf(
                "{} archivos cifrados. Cada contenedor se escribió completo.",
                &[&b.reports.len()],
            ),
        );
        ui.add_space(3.0);
        if let Some((p, why)) = &b.failed {
            theme::notice(
                ui,
                Level::Error,
                trf("Se detuvo en {}: {}. Quedaron sin cifrar {} archivo(s) más; no hay contenedores a medias.", &[&p.display(), &why, &(b.pending + 1)]),
            );
            ui.add_space(3.0);
        }
        theme::card(ui, tr("Paso 5 · Resultado"), |ui| {
            for (i, r) in b.reports.iter().enumerate() {
                // Con nombre neutro, hay que decir de qué archivo es cada uno.
                if let (true, Some((from, _))) =
                    (self.enc.neutral_name, self.enc.originals.pairs.get(i))
                {
                    theme::path_label(ui, from);
                }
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
                    &trf(
                        "Destinatarios: {}. Firma: {}.",
                        &[
                            &r.recipients
                                .iter()
                                .map(|i| i.name.clone())
                                .collect::<Vec<_>>()
                                .join(", "),
                            &r.signed_by
                                .as_ref()
                                .map(|i| i.name.clone())
                                .unwrap_or_else(|| tr("sin firma").into()),
                        ],
                    ),
                );
            }
        });
        ui.add_space(3.0);
        self.originals_card(ui);
        if ui
            .add(theme::primary(tr("Cifrar otros archivos")))
            .clicked()
        {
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
            tr("Archivo cifrado. El contenedor se escribió completo."),
        );
        ui.add_space(3.0);
        let own_recipient = r.recipients.iter().any(|i| i.local);
        let output = r.output.clone();
        theme::card(ui, tr("Paso 5 · Resultado"), |ui| {
            theme::kv_grid(ui, "enc-result", |ui| {
                theme::kv(
                    ui,
                    tr("Contenedor"),
                    RichText::new(r.output.display().to_string()).monospace(),
                );
                theme::kv(
                    ui,
                    tr("Tamaño"),
                    trf(
                        "{} › {} ({} bloques)",
                        &[
                            &logic::human_bytes(r.plaintext_len),
                            &logic::human_bytes(r.container_len),
                            &r.blocks,
                        ],
                    ),
                );
                theme::kv(
                    ui,
                    tr("Destinatarios"),
                    r.recipients
                        .iter()
                        .map(|i| format!("{} ({})", i.name, i.fingerprint.display_short()))
                        .collect::<Vec<_>>()
                        .join("\n"),
                );
                theme::kv(
                    ui,
                    tr("Firma"),
                    match &r.signed_by {
                        Some(i) => format!("{} ({})", i.name, i.fingerprint.display_short()),
                        None => tr("sin firma").into(),
                    },
                );
                if r.hybrid {
                    theme::kv(ui, tr("Protección post-cuántica"), tr("sí (experimental)"));
                }
                theme::kv(
                    ui,
                    tr("SHA-256 del contenedor"),
                    RichText::new(&r.container_sha256).monospace().small(),
                );
            });
            for w in &r.warnings {
                theme::notice(ui, Level::Warn, tr_dyn(w));
            }
        });
        ui.add_space(3.0);
        match &self.enc.verify {
            Some((lvl, text)) => theme::notice(ui, *lvl, text.clone()),
            None if own_recipient => theme::hint(
                ui,
                tr("La autenticidad del contenedor se puede comprobar ahora, porque eres uno de sus destinatarios."),
            ),
            None => theme::hint(
                ui,
                tr("No te incluiste como destinatario: solo los destinatarios pueden verificar el contenedor."),
            ),
        }
        ui.add_space(3.0);
        self.originals_card(ui);
        ui.horizontal_wrapped(|ui| {
            if own_recipient
                && self.enc.verify.is_none()
                && ui
                    .add_enabled(
                        self.idle(),
                        egui::Button::new(tr("Verificar el contenedor")),
                    )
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
            if ui.add(theme::primary(tr("Cifrar otro archivo"))).clicked() {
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
