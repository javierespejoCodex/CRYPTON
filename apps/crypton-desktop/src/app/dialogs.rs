//! Confirmaciones de acciones destructivas o sensibles (especificación § 10).

use crypton_api::portable::{self, InstallMode, Startup};
use crypton_api::{now_unix, RevocationReason};
use eframe::egui::{self, RichText};

use super::{CryptonApp, Target};
use crate::theme::{self, Level};
use crate::worker::Job;

fn modal(title: &str) -> egui::Window<'static> {
    egui::Window::new(RichText::new(title.to_owned()).strong().color(theme::NAVY))
        .collapsible(false)
        .resizable(false)
        .default_width(440.0)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
}

impl CryptonApp {
    pub(super) fn rotate_window(&mut self, ctx: &egui::Context) {
        let Some(r) = &mut self.rotate else { return };
        let mut close = false;
        let mut confirm = false;
        modal("Renovar identidad").show(ctx, |ui| {
            ui.label(format!(
                "Se creará una identidad nueva y «{}» ({}) quedará sustituida.",
                r.old_name,
                r.fingerprint.display_short()
            ));
            theme::notice(
                ui,
                Level::Warn,
                "La anterior seguirá descifrando lo que ya se te cifró, pero nadie podrá cifrarle contenedores nuevos.",
            );
            ui.horizontal_wrapped(|ui| {
                ui.label("Nombre de la nueva:");
                ui.text_edit_singleline(&mut r.new_name);
            });
            theme::hint(
                ui,
                "Después elige una carpeta: se guardarán allí el documento público nuevo y el registro de revocación firmado, para enviarlos a tus contactos.",
            );
            ui.horizontal_wrapped(|ui| {
                let ok = !r.new_name.trim().is_empty();
                if ui
                    .add_enabled(ok, theme::primary("Elegir carpeta y renovar…"))
                    .clicked()
                {
                    confirm = true;
                }
                if ui.button("Cancelar (Esc)").clicked() {
                    close = true;
                }
            });
        });
        if confirm {
            let fp = r.fingerprint;
            self.pending_rotate_name = r.new_name.trim().to_owned();
            self.rotate = None;
            self.target = Some(Target::RotateDir(fp));
            self.dialog.pick_directory();
        } else if close {
            self.rotate = None;
        }
    }

    pub(super) fn revoke_window(&mut self, ctx: &egui::Context) {
        let Some(r) = &mut self.revoke else { return };
        let mut close = false;
        let mut confirm = false;
        let title = if r.local {
            "Revocar identidad"
        } else {
            "Revocar contacto"
        };
        modal(title).show(ctx, |ui| {
            ui.label(format!(
                "Identidad: «{}» ({})",
                r.name,
                r.fingerprint.display_short()
            ));
            theme::notice(
                ui,
                Level::Error,
                if r.local {
                    "La revocación es irreversible: la identidad dejará de poder cifrar y descifrar."
                } else {
                    "La revocación es irreversible: no podrás cifrarle ni confiar en su firma. Para que otras instalaciones la apliquen, emite después una lista de revocación."
                },
            );
            let reasons: &[RevocationReason] = if r.local {
                &[
                    RevocationReason::Compromised,
                    RevocationReason::Superseded,
                    RevocationReason::Retired,
                ]
            } else {
                &[RevocationReason::Compromised, RevocationReason::Retired]
            };
            ui.horizontal_wrapped(|ui| {
                let label = ui.label("Motivo:").id;
                egui::ComboBox::from_id_salt("revoke-reason")
                    .selected_text(r.reason.to_string())
                    .show_ui(ui, |ui| {
                        for reason in reasons {
                            ui.selectable_value(&mut r.reason, *reason, reason.to_string());
                        }
                    })
                    .response
                    .labelled_by(label);
            });
            ui.label(format!("Escribe «{}» para confirmar:", r.name));
            ui.text_edit_singleline(&mut r.confirm_text);
            ui.horizontal_wrapped(|ui| {
                let ok = r.confirm_text == r.name;
                let label = if r.local {
                    "Revocar y guardar registro…"
                } else {
                    "Revocar contacto"
                };
                if ui.add_enabled(ok, theme::danger(label)).clicked() {
                    confirm = true;
                }
                if ui.button("Cancelar (Esc)").clicked() {
                    close = true;
                }
            });
        });
        if confirm {
            let (fp, reason, local) = (r.fingerprint, r.reason, r.local);
            self.revoke = None;
            if local {
                self.open_dialog(Target::RevokeRecord(fp, reason), true);
            } else if let Some(credential) = self.session_credential() {
                self.submit(
                    ctx,
                    Job::RevokeContact {
                        credential,
                        fingerprint: fp,
                        reason,
                    },
                );
            }
        } else if close {
            self.revoke = None;
        }
    }

    /// Reparación del software del medio desde su copia firmada (Guardian).
    pub(super) fn repair_window(&mut self, ctx: &egui::Context) {
        if !self.confirm_repair {
            return;
        }
        let root = match &self.startup {
            Startup::Intact(r) | Startup::Blocked(r) => r.root.clone(),
            Startup::NotPortable => {
                self.confirm_repair = false;
                return;
            }
        };
        let (Some(key), Some(rec)) = (
            portable::embedded_release_key(),
            portable::recovery_package(&root),
        ) else {
            self.confirm_repair = false;
            return;
        };
        let mut close = false;
        let mut go = false;
        modal("Reparar el software del medio").show(ctx, |ui| {
            ui.label("Se reinstalará el software desde la copia firmada:");
            theme::path_label(ui, &rec);
            theme::notice(
                ui,
                Level::Info,
                "Antes de copiar nada se verifica la firma con la clave de publicación incluida en esta compilación. Tus datos (claves, identidades y contenedores) no se tocan.",
            );
            theme::hint(ui, "Al terminar, cierra y vuelve a abrir CRYPTON.");
            ui.horizontal_wrapped(|ui| {
                if ui.add(theme::primary("Verificar y reparar")).clicked() {
                    go = true;
                }
                if ui.button("Cancelar (Esc)").clicked() {
                    close = true;
                }
            });
        });
        if go {
            self.confirm_repair = false;
            match portable::install(&rec, &root, &key, InstallMode::Repair) {
                Ok(rep) => {
                    self.push(
                        Level::Ok,
                        format!(
                            "Software reinstalado y verificado (versión {}). Cierra y vuelve a abrir CRYPTON.",
                            rep.installed
                        ),
                    );
                    self.last_check = Some((now_unix(), "reparación del software"));
                    self.startup = Startup::Intact(rep.after);
                }
                Err(e) => self.push(Level::Error, format!("No se ha podido reparar: {e}.")),
            }
        } else if close {
            self.confirm_repair = false;
        }
    }
}
