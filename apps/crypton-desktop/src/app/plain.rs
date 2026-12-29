//! Lo que ha quedado sin cifrar en el disco durante la sesión: se recuerda para
//! poder borrarlo y se avisa al cerrar la aplicación.
//!
//! La lista solo está en la memoria y no se enseña con la sesión bloqueada: ahí
//! se dice cuántos archivos son, no cuáles.

use std::path::PathBuf;

use crypton_api::{DecryptReport, EncryptReport};
use eframe::egui::{self, ViewportCommand};

use super::dialogs::modal;
use super::{CryptonApp, Section};
use crate::i18n::{tr, trf};
use crate::logic;
use crate::theme::{self, Level};
use crate::worker::Job;

#[derive(Debug, Default)]
pub(super) struct PlainFiles {
    files: Vec<PathBuf>,
    /// Cuenta que los descifró: otra no ve la lista.
    account: Option<String>,
    /// Archivo cuyo borrado se está preguntando.
    pub ask: Option<PathBuf>,
    /// Borrado en marcha.
    removing: bool,
    error: Option<String>,
    /// Se ha pedido cerrar la ventana y se está avisando.
    pub leaving: bool,
    /// Cerrar aunque queden archivos.
    close_anyway: bool,
}

impl PlainFiles {
    pub fn lock(&mut self) {
        self.ask = None;
        self.error = None;
    }
}

/// Originales que siguen sin cifrar después de cifrarlos.
#[derive(Debug, Default)]
pub(super) struct Originals {
    /// Original y su contenedor.
    pub pairs: Vec<(PathBuf, PathBuf)>,
    /// Solo un destinatario puede comprobar el contenedor.
    mine: bool,
    pub asking: bool,
    pub removing: bool,
    pub result: Option<(Level, String)>,
}

impl Originals {
    pub fn new(inputs: Vec<PathBuf>, reports: &[EncryptReport]) -> Self {
        Self {
            pairs: inputs
                .into_iter()
                .zip(reports.iter().map(|r| r.output.clone()))
                .collect(),
            mine: reports
                .first()
                .is_some_and(|r| r.recipients.iter().any(|i| i.local)),
            ..Self::default()
        }
    }
}

impl CryptonApp {
    pub(super) fn note_plain(&mut self, reports: &[DecryptReport]) {
        for r in reports {
            self.note_plain_file(r.output.clone());
        }
    }

    pub(super) fn note_plain_file(&mut self, path: PathBuf) {
        let path = std::path::absolute(&path).unwrap_or(path);
        if logic::is_container(&path) || self.plain.files.contains(&path) {
            return;
        }
        self.plain.account = self.me.as_ref().map(|m| m.name.clone());
        self.plain.files.push(path);
    }

    /// Los que siguen en su sitio.
    pub(super) fn plain_files(&self) -> Vec<PathBuf> {
        let files = self.plain.files.iter();
        files.filter(|p| p.is_file()).cloned().collect()
    }

    /// Al entrar otra cuenta, la lista de la anterior se olvida.
    pub(super) fn plain_for_account(&mut self) {
        if self.plain.account != self.me.as_ref().map(|m| m.name.clone()) {
            self.plain = PlainFiles::default();
        }
    }

    pub(super) fn plain_removed(&mut self, path: &PathBuf) {
        self.plain.files.retain(|p| p != path);
        self.plain.removing = false;
        if self.active() {
            self.push(Level::Ok, trf("Archivo borrado: {}", &[&path.display()]));
        }
    }

    /// Con la sesión bloqueada: cuántos son, sin decir cuáles.
    pub(super) fn plain_count(&self, ui: &mut egui::Ui) {
        let n = self.plain_files().len();
        if n > 0 {
            ui.add_space(4.0);
            theme::notice(
                ui,
                Level::Warn,
                trf(
                    "Archivos descifrados que siguen en el disco: {}. Entra en tu cuenta para ver cuáles son.",
                    &[&n],
                ),
            );
        }
    }

    /// Un error que corresponde a un borrado de los de aquí.
    pub(super) fn plain_failed(&mut self, msg: &str) {
        if std::mem::take(&mut self.plain.removing) {
            self.plain.error = Some(msg.to_owned());
        }
        if std::mem::take(&mut self.enc.originals.removing) {
            self.enc.originals.result = Some((Level::Error, msg.to_owned()));
        }
    }

    /// Lista con un botón para borrar cada archivo. No dibuja nada si no hay.
    pub(super) fn plain_card(&mut self, ui: &mut egui::Ui) {
        let files = self.plain_files();
        if files.is_empty() {
            return;
        }
        theme::card(ui, tr("Archivos que has dejado sin cifrar"), |ui| {
            self.plain_list(ui, &files);
        });
        ui.add_space(4.0);
    }

    fn plain_list(&mut self, ui: &mut egui::Ui, files: &[PathBuf]) {
        if let Some(e) = &self.plain.error {
            theme::notice(ui, Level::Error, e.clone());
        }
        let (mut remove, mut forget) = (None, None);
        egui::ScrollArea::vertical()
            .id_salt("plain-files")
            .max_height(220.0)
            .show(ui, |ui| {
                for p in files {
                    theme::path_label(ui, p);
                    ui.horizontal_wrapped(|ui| {
                        if self.plain.ask.as_ref() == Some(p) {
                            ui.label(tr("¿Borrarlo para siempre?"));
                            let yes = egui::Button::new(tr("Sí, borrar"));
                            if ui.add_enabled(self.idle(), yes).clicked() {
                                remove = Some(p.clone());
                            }
                            if ui.button(tr("No")).clicked() {
                                self.plain.ask = None;
                            }
                        } else {
                            if ui.button(tr("Borrar…")).clicked() {
                                self.plain.ask = Some(p.clone());
                            }
                            if ui
                                .button(tr("Quitar de la lista"))
                                .on_hover_text(tr("No borra el archivo"))
                                .clicked()
                            {
                                forget = Some(p.clone());
                            }
                        }
                    });
                }
            });
        theme::hint(ui, no_erase());
        if let Some(path) = remove {
            self.plain.ask = None;
            self.plain.error = None;
            self.plain.removing = true;
            self.submit(ui.ctx(), Job::RemovePlain { path });
        }
        if let Some(path) = forget {
            self.plain.files.retain(|p| *p != path);
        }
    }

    /// Al pedir que se cierre la ventana: si queda algo sin cifrar, primero se
    /// avisa.
    pub(super) fn close_guard(&mut self, ctx: &egui::Context) {
        if !ctx.input(|i| i.viewport().close_requested())
            || self.plain.close_anyway
            || self.plain_files().is_empty()
        {
            return;
        }
        ctx.send_viewport_cmd(ViewportCommand::CancelClose);
        if !std::mem::replace(&mut self.plain.leaving, true) {
            ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(ViewportCommand::Focus);
        }
    }

    pub(super) fn plain_window(&mut self, ctx: &egui::Context) {
        if !self.plain.leaving {
            return;
        }
        let files = self.plain_files();
        if files.is_empty() && self.idle() {
            self.plain.leaving = false;
            self.plain.close_anyway = true;
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }
        let (mut stay, mut close) = (false, false);
        modal(tr("Quedan archivos sin cifrar")).show(ctx, |ui| {
            if self.active() {
                ui.label(tr(
                    "Los has descifrado en esta sesión y siguen en el disco:",
                ));
                self.plain_list(ui, &files);
            } else {
                self.plain_count(ui);
            }
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                stay = ui.add(theme::primary(tr("Volver"))).clicked();
                close = ui.button(tr("Cerrar sin borrarlos")).clicked();
            });
        });
        if stay {
            self.plain.leaving = false;
        } else if close {
            self.plain.close_anyway = true;
            ctx.send_viewport_cmd(ViewportCommand::Close);
        }
    }

    /// Tras cifrar: el original sigue sin cifrar y se ofrece borrarlo.
    pub(super) fn originals_card(&mut self, ui: &mut egui::Ui) {
        if let Some((level, text)) = &self.enc.originals.result {
            theme::notice(ui, *level, text.clone());
            ui.add_space(3.0);
        }
        if self.enc.originals.removing {
            self.running(ui, tr("Comprobando el contenedor antes de borrar…"));
            return;
        }
        let pairs: Vec<_> = self.enc.originals.pairs.clone();
        let pairs: Vec<_> = pairs.into_iter().filter(|(o, _)| o.is_file()).collect();
        if pairs.is_empty() {
            return;
        }
        let mut remove = false;
        theme::card(ui, tr("Los originales siguen sin cifrar"), |ui| {
            const SHOWN: usize = 4;
            for (o, _) in pairs.iter().take(SHOWN) {
                theme::path_label(ui, o);
            }
            if pairs.len() > SHOWN {
                theme::hint(ui, &trf("y {} más.", &[&(pairs.len() - SHOWN)]));
            }
            if !self.enc.originals.mine {
                theme::hint(
                    ui,
                    tr("No te incluiste como destinatario: CRYPTON no puede comprobar lo cifrado y no los borra."),
                );
            } else if self.enc.originals.asking {
                theme::notice(
                    ui,
                    Level::Warn,
                    tr("Se borrarán para siempre, sin pasar por la papelera. Antes se comprueba que puedes abrir cada contenedor y que contiene lo mismo. Guarda una copia de seguridad de tus claves: sin ellas no podrás recuperarlos."),
                );
                theme::hint(ui, no_erase());
                ui.horizontal_wrapped(|ui| {
                    let yes = egui::Button::new(tr("Comprobar y borrar"));
                    remove = ui.add_enabled(self.idle(), yes).clicked();
                    if ui.button(tr("No borrar")).clicked() {
                        self.enc.originals.asking = false;
                    }
                });
            } else if ui.button(tr("Borrar los originales…")).clicked() {
                self.enc.originals.asking = true;
            }
        });
        ui.add_space(3.0);
        if remove {
            if let Some(credential) = self.session_credential() {
                self.enc.originals.asking = false;
                self.enc.originals.result = None;
                self.enc.originals.removing = true;
                let job = Job::RemoveOriginals {
                    credential,
                    items: pairs,
                };
                self.submit_from(ui.ctx(), Section::Encrypt, job);
            }
        }
    }

    pub(super) fn originals_removed(&mut self, removed: usize, failed: &[(PathBuf, String)]) {
        let level = if failed.is_empty() {
            Level::Ok
        } else {
            Level::Warn
        };
        let mut text = trf("Originales borrados: {}.", &[&removed]);
        for (p, why) in failed {
            text.push('\n');
            text += &trf("No se ha borrado {}: {}", &[&p.display(), why]);
        }
        self.enc.originals.removing = false;
        // Si la sesión se bloqueó entretanto, no se enseña nada.
        if self.active() {
            self.push(level, text.clone());
            self.enc.originals.result = Some((level, text));
        }
        // Ya no hay nada que volver a cifrar.
        if removed > 0 {
            self.enc.input = None;
            self.enc.extra.clear();
            self.enc.output = None;
        }
    }
}

fn no_erase() -> &'static str {
    tr("Borrar un archivo no garantiza que no se pueda recuperar, sobre todo en un SSD o en un USB.")
}
