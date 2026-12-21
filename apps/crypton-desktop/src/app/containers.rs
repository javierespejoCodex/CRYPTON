//! Contenedores (especificación § 4.4): metadatos no secretos, versión,
//! compatibilidad, verificación de integridad e importación/exportación.

use std::path::PathBuf;

use crypton_api::portable;
use eframe::egui::{self, RichText};

use super::{kind_text, trust_text, CryptonApp, Section, Target};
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
            "Contenedores",
            "Consulta los datos públicos de un contenedor CRP sin descifrarlo.",
        );
        let medium = medium_containers_dir();
        ui.horizontal(|ui| {
            if ui
                .add_enabled(self.idle(), theme::primary("Abrir contenedor…"))
                .clicked()
            {
                self.open_dialog(Target::InspectContainer, false);
            }
            if let Some(dir) = &medium {
                if ui
                    .add_enabled(self.idle(), egui::Button::new("Importar al medio…"))
                    .on_hover_text(format!(
                        "Copia un contenedor a {} tras comprobar su estructura",
                        dir.display()
                    ))
                    .clicked()
                {
                    self.open_dialog(Target::ImportToMedium, false);
                }
            }
            theme::hint(ui, "También puedes arrastrar un .crp a esta ventana.");
        });
        ui.add_space(8.0);

        if let Some(dir) = &medium {
            let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
                .map(|rd| {
                    rd.filter_map(|e| e.ok().map(|e| e.path()))
                        .filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("crp")))
                        .collect()
                })
                .unwrap_or_default();
            files.sort();
            theme::card(ui, "En este medio", |ui| {
                if files.is_empty() {
                    theme::hint(ui, &format!("No hay contenedores en {}.", dir.display()));
                }
                for f in files {
                    let name = f
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let size = std::fs::metadata(&f).map(|m| m.len()).unwrap_or(0);
                    ui.horizontal(|ui| {
                        let sel = self.cont.path.as_ref() == Some(&f);
                        if ui.selectable_label(sel, name).clicked() && self.idle() {
                            self.inspect_container(ui.ctx(), f.clone());
                        }
                        ui.label(RichText::new(logic::human_bytes(size)).color(theme::MUTED));
                    });
                }
            });
            ui.add_space(8.0);
        }

        let Some(path) = self.cont.path.clone() else {
            theme::card(ui, "", |ui| {
                ui.label("Ningún contenedor abierto.");
                theme::hint(
                    ui,
                    "Se muestran solo metadatos públicos: versión, algoritmo, tamaño y referencias de destinatarios. El contenido y el remitente no se revelan.",
                );
            });
            return;
        };
        if let Some(e) = self.cont.error.clone() {
            theme::notice(ui, Level::Error, e);
            ui.add_space(6.0);
        }
        let report = self.inspection_of(Some(&path)).cloned();
        let mut openable = false;
        theme::card(ui, "Metadatos públicos", |ui| {
            theme::path_label(ui, &path);
            ui.add_space(4.0);
            match &report {
                None => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Leyendo…");
                    });
                }
                Some(Err(e)) => theme::notice(ui, Level::Error, e.clone()),
                Some(Ok(r)) => {
                    theme::kv_grid(ui, "cont-meta", |ui| {
                        theme::kv(ui, "Formato", logic::crp_version_text(&r.info));
                        ui.label(RichText::new("Compatibilidad").color(theme::MUTED));
                        theme::badge(ui, Level::Ok, "compatible con esta versión");
                        ui.end_row();
                        theme::kv(
                            ui,
                            "Algoritmo",
                            r.info
                                .suite_name
                                .map(str::to_owned)
                                .unwrap_or_else(|| format!("suite 0x{:04x}", r.info.suite)),
                        );
                        theme::kv(ui, "Tamaño", logic::human_bytes(r.container_len));
                        theme::kv(
                            ui,
                            "Bloque",
                            logic::human_bytes(u64::from(r.info.block_size)),
                        );
                        theme::kv(ui, "Cabecera", format!("{} bytes", r.info.header_len));
                    });
                    ui.add_space(6.0);
                    ui.label(RichText::new("Destinatarios").strong());
                    egui::Grid::new("cont-recipients")
                        .striped(true)
                        .num_columns(3)
                        .spacing([14.0, 4.0])
                        .show(ui, |ui| {
                            for (short, who) in &r.recipients {
                                ui.label(RichText::new(short).monospace());
                                match who {
                                    Some(i) => {
                                        ui.label(format!("{} ({})", i.name, kind_text(i.local)));
                                        ui.label(trust_text(&i.trust));
                                    }
                                    None => {
                                        ui.label(RichText::new("desconocido").color(theme::MUTED));
                                        ui.label("");
                                    }
                                }
                                ui.end_row();
                            }
                        });
                    openable = logic::openable_by_me(r).is_some();
                }
            }
        });
        ui.add_space(8.0);
        let mut verify_clicked = false;
        theme::card(ui, "Integridad", |ui| {
            match &self.cont.verify {
                Some((lvl, text)) => theme::notice(ui, *lvl, text.clone()),
                None if openable => theme::hint(
                    ui,
                    "La integridad y la autoría solo pueden comprobarse con una identidad destinataria. Esta comprobación no escribe ningún archivo.",
                ),
                None => theme::hint(
                    ui,
                    "Ninguna identidad propia activa es destinataria: la integridad no se puede comprobar desde aquí.",
                ),
            }
            if openable && self.has_keys() {
                verify_clicked = ui
                    .add_enabled(self.idle(), egui::Button::new("Verificar integridad"))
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
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if matches!(report, Some(Ok(_))) {
                if ui
                    .add_enabled(self.idle(), egui::Button::new("Exportar copia…"))
                    .on_hover_text("Copia el contenedor tal cual a otra ubicación")
                    .clicked()
                {
                    self.open_dialog(Target::ExportContainer, true);
                }
                if openable && self.has_keys() && ui.add(theme::primary("Descifrar…")).clicked() {
                    self.section = Section::Decrypt;
                    self.set_decrypt_input(ui.ctx(), path.clone());
                }
            }
        });
    }
}
