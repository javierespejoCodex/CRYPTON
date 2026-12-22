//! Primeros pasos y recordatorio de copia de seguridad, en Inicio.

use std::io::Write;
use std::path::Path;

use crypton_api::now_unix;
use eframe::egui::{self, RichText};

use super::{enc_step, CryptonApp, Section, Target};
use crate::i18n::{tr, tr_dyn, trf};
use crate::theme::{self, Level};

impl CryptonApp {
    /// Pasos: identidad propia, copia de seguridad y archivo de prueba.
    fn first_steps(&self) -> [bool; 3] {
        [
            self.identities.iter().any(|i| i.local),
            self.backup.last_unix.is_some(),
            self.prefs.tested,
        ]
    }

    /// Lo que el administrador tiene pendiente: la guía mientras no la acabe u
    /// oculte y, después, solo la copia cuando haga falta.
    pub(super) fn home_pending(&mut self, ui: &mut egui::Ui) {
        if !self.is_admin() {
            return;
        }
        let done = self.first_steps();
        if !self.prefs.steps_hidden && done.contains(&false) {
            self.first_steps_card(ui, done);
            ui.add_space(8.0);
        } else if let Some(why) = self.backup.reminder(now_unix()) {
            theme::notice(ui, Level::Warn, trf("Recordatorio: {}.", &[&tr_dyn(&why)]));
            if ui
                .add_enabled(self.idle(), egui::Button::new(tr("Hacer una copia ahora…")))
                .clicked()
            {
                self.open_dialog(Target::Backup, true);
            }
            ui.add_space(8.0);
        }
    }

    fn first_steps_card(&mut self, ui: &mut egui::Ui, done: [bool; 3]) {
        let idle = self.idle();
        let next = done.iter().position(|d| !d);
        let mut go: Option<usize> = None;
        let mut hide = false;
        theme::card(ui, tr("Primeros pasos"), |ui| {
            let steps = [
                (
                    tr("Crea tu identidad"),
                    tr("El par de claves con el que firmas y recibes archivos."),
                    tr("Crear identidad"),
                ),
                (
                    tr("Haz una copia de seguridad"),
                    tr("Si pierdes el almacén sin copia, pierdes el acceso a tus archivos cifrados. Guárdala en otro dispositivo."),
                    tr("Guardar copia…"),
                ),
                (
                    tr("Cifra un archivo de prueba"),
                    tr("Elige una carpeta: se crea allí un texto de ejemplo y lo cifras para ti."),
                    tr("Elegir carpeta…"),
                ),
            ];
            for (i, (name, why, action)) in steps.into_iter().enumerate() {
                ui.horizontal_wrapped(|ui| {
                    let (mark, color) = if done[i] {
                        ("✔".to_owned(), theme::ok())
                    } else {
                        (format!("{}.", i + 1), theme::heading())
                    };
                    ui.label(RichText::new(mark).strong().color(color));
                    ui.label(RichText::new(name).strong().color(color));
                    if next == Some(i) && ui.add_enabled(idle, theme::primary(action)).clicked() {
                        go = Some(i);
                    }
                });
                if !done[i] {
                    theme::hint(ui, why);
                }
            }
            ui.add_space(2.0);
            hide = ui
                .small_button(tr("Ocultar"))
                .on_hover_text(tr("No volver a mostrar los primeros pasos"))
                .clicked();
        });
        match go {
            Some(0) => self.section = Section::Identities,
            Some(1) => self.open_dialog(Target::Backup, true),
            Some(_) => {
                self.target = Some(Target::TestDir);
                self.dialog.pick_directory();
            }
            None => {}
        }
        if hide {
            self.prefs.steps_hidden = true;
            self.save_prefs();
        }
    }

    /// Crea el archivo de prueba y deja preparado su cifrado para uno mismo.
    /// Nunca escribe sobre un archivo que ya exista.
    pub(super) fn start_test_file(&mut self, dir: &Path) {
        let path = dir.join(tr("prueba-crypton.txt"));
        let text =
            tr("Archivo de prueba de CRYPTON. Cífralo, descífralo y bórralo cuando quieras.\n");
        let made = std::fs::File::options()
            .write(true)
            .create_new(true)
            .open(&path)
            .and_then(|mut f| f.write_all(text.as_bytes()));
        // Si es el de un intento anterior, sirve.
        if let Err(e) = made {
            if std::fs::read(&path).ok().as_deref() != Some(text.as_bytes()) {
                self.push(
                    Level::Error,
                    trf(
                        "No se ha podido crear {}: {}",
                        &[&path.display(), &tr_dyn(&e.to_string())],
                    ),
                );
                return;
            }
        }
        self.section = Section::Encrypt;
        self.set_encrypt_input(path);
        self.enc.selected.clear();
        self.enc
            .selected
            .extend(self.current_identity().map(|i| i.fingerprint));
        self.enc.step = enc_step::RECIPIENTS;
    }

    /// Ya ha cifrado algo: el último de los primeros pasos.
    pub(super) fn note_encrypted(&mut self) {
        if !self.prefs.tested {
            self.prefs.tested = true;
            self.save_prefs();
        }
    }
}
