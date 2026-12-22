//! Contenedores (especificación § 4.4): metadatos no secretos, versión,
//! compatibilidad, verificación de integridad e importación/exportación.

use std::path::PathBuf;

use crypton_api::portable;
use eframe::egui::{self, RichText};

use super::{kind_text, trust_text, CryptonApp, Section, Target};
use crate::i18n::{tr, trf};
use crate::logic;
use crate::theme::{self, Level};
use crate::worker::Job;

/// Carpeta `containers/` del medio portable, si se ejecuta desde uno.
pub(super) fn medium_containers_dir() -> Option<PathBuf> {
    let root = portable::portable_root()?;
    let dir = root.join("containers");
    dir.is_dir().then_some(dir)
}

impl CryptonApp {
    pub(super) fn containers_screen(&mut self, ui: &mut egui::Ui) {
        theme::screen_title(
            ui,
            tr("Contenedores"),
            tr("Consulta los datos públicos de un contenedor CRP sin descifrarlo."),
        );
        let medium = medium_containers_dir();
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(self.idle(), theme::primary(tr("Abrir contenedor…")))
                .clicked()
            {
                self.open_dialog(Target::InspectContainer, false);
            }
            if let Some(dir) = &medium {
                if ui
                    .add_enabled(self.idle(), egui::Button::new(tr("Importar al medio…")))
                    .on_hover_text(trf(
                        "Copia un contenedor a {} tras comprobar su estructura",
                        &[&dir.display()],
                    ))
                    .clicked()
                {
                    self.open_dialog(Target::ImportToMedium, false);
                }
            }
            theme::hint(ui, tr("También puedes arrastrar un .crp a esta ventana."));
        });
        ui.add_space(4.0);

        if let Some(dir) = &medium {
            let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
                .map(|rd| {
                    rd.filter_map(|e| e.ok().map(|e| e.path()))
                        .filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("crp")))
                        .collect()
                })
                .unwrap_or_default();
            files.sort();
            theme::card(ui, tr("En este medio"), |ui| {
                if files.is_empty() {
                    theme::hint(ui, &trf("No hay contenedores en {}.", &[&dir.display()]));
                }
                for f in files {
                    let name = f
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let size = std::fs::metadata(&f).map(|m| m.len()).unwrap_or(0);
                    ui.horizontal_wrapped(|ui| {
                        let sel = self.cont.path.as_ref() == Some(&f);
                        if ui.selectable_label(sel, name).clicked() && self.idle() {
                            self.inspect_container(ui.ctx(), f.clone());
                        }
                        ui.label(RichText::new(logic::human_bytes(size)).color(theme::muted()));
                    });
                }
            });
            ui.add_space(4.0);
        }

        let Some(path) = self.cont.path.clone() else {
            theme::card(ui, "", |ui| {
                ui.label(tr("Ningún contenedor abierto."));
                theme::hint(
                    ui,
                    tr("Se muestran solo metadatos públicos: versión, algoritmo, tamaño y número máximo de destinatarios. El contenido, el remitente y los destinatarios no se revelan."),
                );
            });
            return;
        };
        if let Some(e) = self.cont.error.clone() {
            theme::notice(ui, Level::Error, e);
            ui.add_space(3.0);
        }
        let report = self.inspection_of(Some(&path)).cloned();
        let mut openable = false;
        theme::card(ui, tr("Metadatos públicos"), |ui| {
            theme::path_label(ui, &path);
            ui.add_space(4.0);
            match &report {
                None => {
                    ui.horizontal_wrapped(|ui| {
                        ui.spinner();
                        ui.label(tr("Leyendo…"));
                    });
                }
                Some(Err(e)) => theme::notice(ui, Level::Error, e.clone()),
                Some(Ok(r)) => {
                    theme::kv_grid(ui, "cont-meta", |ui| {
                        theme::kv(ui, tr("Formato"), logic::crp_version_text(&r.info));
                        theme::kv_with(ui, tr("Compatibilidad"), |ui, _| {
                            theme::badge(ui, Level::Ok, tr("compatible con esta versión"));
                        });
                        theme::kv(
                            ui,
                            tr("Algoritmo"),
                            r.info
                                .suite_name
                                .map(str::to_owned)
                                .unwrap_or_else(|| format!("suite 0x{:04x}", r.info.suite)),
                        );
                        theme::kv(ui, tr("Tamaño"), logic::human_bytes(r.container_len));
                        theme::kv(
                            ui,
                            tr("Bloque"),
                            logic::human_bytes(u64::from(r.info.block_size)),
                        );
                        theme::kv(ui, tr("Cabecera"), format!("{} bytes", r.info.header_len));
                    });
                    ui.add_space(3.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(tr("Destinatarios")).strong());
                        ui.label(logic::recipients_text(&r.info));
                    });
                    if r.info.anonymous {
                        theme::hint(
                            ui,
                            tr("El contenedor no dice para quién es: solo lo sabe quien puede abrirlo."),
                        );
                    }
                    for (short, who) in &r.recipients {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(short).monospace().small());
                            match who {
                                Some(i) => {
                                    ui.label(format!("{} ({})", i.name, kind_text(i.local)));
                                    ui.label(trust_text(&i.trust));
                                }
                                None => {
                                    ui.label(
                                        RichText::new(tr("desconocido")).color(theme::muted()),
                                    );
                                }
                            }
                        });
                    }
                    openable = logic::access(r, &self.identities).can_try();
                }
            }
        });
        ui.add_space(4.0);
        let mut verify_clicked = false;
        theme::card(ui, tr("Integridad"), |ui| {
            match &self.cont.verify {
                Some((lvl, text)) => theme::notice(ui, *lvl, text.clone()),
                None if openable => theme::hint(
                    ui,
                    tr("La integridad y la autoría solo pueden comprobarse con una identidad destinataria. Esta comprobación no escribe ningún archivo."),
                ),
                None => theme::hint(
                    ui,
                    tr("Ninguna identidad propia activa puede abrirlo: la integridad no se puede comprobar desde aquí."),
                ),
            }
            if openable && self.has_keys() {
                verify_clicked = ui
                    .add_enabled(self.idle(), egui::Button::new(tr("Verificar integridad")))
                    .clicked();
            }
        });
        if verify_clicked {
            if let Some(credential) = self.session_credential() {
                self.cont.verify = None;
                self.cont.error = None;
                self.submit_from(
                    ui.ctx(),
                    Section::Containers,
                    Job::Verify {
                        credential,
                        input: path.clone(),
                    },
                );
            }
        }
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            if matches!(report, Some(Ok(_))) {
                if ui
                    .add_enabled(self.idle(), egui::Button::new(tr("Exportar copia…")))
                    .on_hover_text(tr("Copia el contenedor tal cual a otra ubicación"))
                    .clicked()
                {
                    self.open_dialog(Target::ExportContainer, true);
                }
                if openable && self.has_keys() && ui.add(theme::primary(tr("Descifrar…"))).clicked()
                {
                    self.section = Section::Decrypt;
                    self.set_decrypt_input(ui.ctx(), path.clone());
                }
            }
        });
    }
}
