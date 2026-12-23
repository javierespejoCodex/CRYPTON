//! Confirmaciones de acciones destructivas o sensibles (especificación § 10).

use std::path::Path;

use crypton_api::guardian::{self, Done};
use crypton_api::portable::Startup;
use crypton_api::{now_unix, RevocationReason};
use eframe::egui::{self, RichText};

use super::{CryptonApp, Target};
use crate::i18n::{self, tr, tr_dyn, trf};
use crate::theme::{self, Level};
use crate::worker::Job;

pub(super) fn modal(title: &str) -> egui::Window<'static> {
    egui::Window::new(
        RichText::new(title.to_owned())
            .strong()
            .color(theme::heading()),
    )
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
        modal(tr("Renovar identidad")).show(ctx, |ui| {
            ui.label(trf("Se creará una identidad nueva y «{}» ({}) quedará sustituida.", &[&r.old_name, &r.fingerprint.display_short()]));
            theme::notice(
                ui,
                Level::Warn,
                tr("La anterior seguirá descifrando lo que ya se te cifró, pero nadie podrá cifrarle contenedores nuevos."),
            );
            ui.horizontal_wrapped(|ui| {
                let label = ui.label(tr("Nombre de la nueva:")).id;
                ui.text_edit_singleline(&mut r.new_name).labelled_by(label);
            });
            theme::hint(
                ui,
                tr("Después elige una carpeta: se guardará allí un solo archivo con la identidad nueva y la firma de la anterior que la avala. Envíalo a tus contactos: al importarlo se hace el cambio completo."),
            );
            ui.horizontal_wrapped(|ui| {
                let ok = !r.new_name.trim().is_empty();
                if ui
                    .add_enabled(ok, theme::primary(tr("Elegir carpeta y renovar…")))
                    .clicked()
                {
                    confirm = true;
                }
                if ui.button(tr("Cancelar (Esc)")).clicked() {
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
            tr("Revocar identidad")
        } else {
            tr("Revocar contacto")
        };
        modal(title).show(ctx, |ui| {
            ui.label(trf("Identidad: «{}» ({})", &[&r.name, &r.fingerprint.display_short()]));
            theme::notice(
                ui,
                Level::Error,
                if r.local {
                    tr("La revocación es irreversible: la identidad dejará de poder cifrar y descifrar.")
                } else {
                    tr("La revocación es irreversible: no podrás cifrarle ni confiar en su firma. Para que otras instalaciones la apliquen, emite después una lista de revocación.")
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
                let label = ui.label(tr("Motivo:")).id;
                egui::ComboBox::from_id_salt("revoke-reason")
                    .selected_text(i18n::reason(r.reason))
                    .show_ui(ui, |ui| {
                        for reason in reasons {
                            ui.selectable_value(&mut r.reason, *reason, i18n::reason(*reason));
                        }
                    })
                    .response
                    .labelled_by(label);
            });
            let label = ui
                .label(trf("Escribe «{}» para confirmar:", &[&r.name]))
                .id;
            ui.text_edit_singleline(&mut r.confirm_text)
                .labelled_by(label);
            ui.horizontal_wrapped(|ui| {
                let ok = r.confirm_text == r.name;
                let label = if r.local {
                    tr("Revocar y guardar registro…")
                } else {
                    tr("Revocar contacto")
                };
                if ui.add_enabled(ok, theme::danger(label)).clicked() {
                    confirm = true;
                }
                if ui.button(tr("Cancelar (Esc)")).clicked() {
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

    /// Plan de Guardian ya comprobado: se explica y se pide confirmación.
    pub(super) fn plan_window(&mut self, ctx: &egui::Context) {
        let Some(plan) = &self.plan else {
            return;
        };
        let mut close = false;
        let mut go = false;
        modal(tr("Confirmar la acción")).show(ctx, |ui| {
            self.advice_body(ui, plan.advice());
            ui.add_space(4.0);
            match plan.package() {
                Some((package, _)) => {
                    ui.label(tr("Se reinstalará el software desde la copia firmada:"));
                    theme::path_label(ui, package);
                    theme::notice(
                        ui,
                        Level::Info,
                        tr("Antes de copiar nada se verifica la firma con la clave de publicación incluida en esta compilación. Tus datos (claves, identidades y contenedores) no se tocan."),
                    );
                    theme::hint(ui, tr("Al terminar, cierra y vuelve a abrir CRYPTON."));
                }
                None => theme::notice(
                    ui,
                    Level::Info,
                    tr("Se borran solo restos de operaciones interrumpidas de CRYPTON. No se pueden recuperar, ni hacen falta."),
                ),
            }
            ui.horizontal_wrapped(|ui| {
                if ui.add(theme::primary(tr("Aplicar"))).clicked() {
                    go = true;
                }
                if ui.button(tr("Cancelar (Esc)")).clicked() {
                    close = true;
                }
            });
        });
        if go {
            self.apply_plan();
        } else if close {
            self.plan = None;
        }
    }

    /// Pide al motor un plan para `action`. No cambia nada.
    pub(super) fn prepare(&mut self, action: guardian::Action) {
        self.prepare_from(action, None);
    }

    /// Igual, reparando con el paquete que ha elegido la persona.
    pub(super) fn prepare_from(&mut self, action: guardian::Action, package: Option<&Path>) {
        let from = guardian::Sources {
            key: self.release_key.as_ref(),
            package,
        };
        let plan = guardian::plan(action, &self.snapshot(), from);
        match plan {
            Ok(p) => self.plan = Some(p),
            Err(why) => self.push(
                Level::Error,
                trf("No se puede hacer: {}.", &[&tr_dyn(why.text())]),
            ),
        }
    }

    /// Ejecuta el plan confirmado; el motor lo comprueba otra vez.
    pub(super) fn apply_plan(&mut self) {
        let Some(plan) = self.plan.take() else {
            return;
        };
        let done = guardian::execute(plan, &self.snapshot(), &self.home);
        match done {
            Ok(Done::Repaired(rep)) => {
                self.push(
                    Level::Ok,
                    trf("Software reinstalado y verificado (versión {}). Cierra y vuelve a abrir CRYPTON.", &[&rep.installed]),
                );
                self.last_check = Some((now_unix(), "reparación del software"));
                self.startup = Startup::Intact(rep.after);
            }
            Ok(Done::Cleaned(n)) => {
                self.push(Level::Ok, trf("Archivos temporales borrados: {}.", &[&n]));
                if let Some(h) = self.worker.health() {
                    self.health = Some(h);
                }
            }
            Err(e) => self.push(
                Level::Error,
                trf("No se ha hecho: {}.", &[&tr_dyn(&e.to_string())]),
            ),
        }
    }
}
