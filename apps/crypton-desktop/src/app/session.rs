//! Pantallas fuera de sesión: crear el almacén, desbloquear y software del
//! medio no íntegro (especificación § 8).

use crypton_api::portable::{self, InstallMode, MediumReport, Startup};
use crypton_api::{now_unix, Credential, Profile, SessionState, MIN_CREDENTIAL_LEN};
use eframe::egui::{self, RichText};

use super::{clear, CryptonApp, Target};
use crate::i18n::{self, tr, tr_dyn, trf};
use crate::theme::{self, Level};
use crate::worker::Job;

/// Ancho de la tarjeta central de las pantallas de acceso.
const ACCESS_WIDTH: f32 = 420.0;

/// Tarjeta de acceso: banda de marca en azul marino y formulario debajo.
fn access_card(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui)) {
    use egui::{CornerRadius, Frame, Margin, Stroke};
    let top = CornerRadius {
        nw: 8,
        ne: 8,
        sw: 0,
        se: 0,
    };
    let bottom = CornerRadius {
        nw: 0,
        ne: 0,
        sw: 8,
        se: 8,
    };
    ui.spacing_mut().item_spacing.y = 0.0;
    Frame::new()
        .fill(theme::NAVY)
        .corner_radius(top)
        .inner_margin(Margin::symmetric(20, 16))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                theme::logo(ui, 40.0, theme::TEAL, theme::NAVY);
                ui.add_space(6.0);
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("CRYPTON")
                            .size(22.0)
                            .strong()
                            .color(theme::WHITE),
                    );
                    ui.label(
                        RichText::new(tr("Cifrado de archivos sin conexión"))
                            .color(theme::ON_NAVY_MUTED),
                    );
                });
            });
        });
    Frame::new()
        .fill(theme::WHITE)
        .stroke(Stroke::new(1.0, theme::GREY))
        .corner_radius(bottom)
        .inner_margin(Margin::symmetric(20, 16))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 5.0;
            ui.with_layout(egui::Layout::top_down(egui::Align::Min), add);
        });
    ui.add_space(8.0);
    ui.label(
        RichText::new(tr("Úsalo solo en equipos de confianza."))
            .small()
            .color(theme::MUTED),
    );
}

impl CryptonApp {
    pub(super) fn init_screen(&mut self, ui: &mut egui::Ui) {
        ui.vertical_centered(|ui| {
            ui.add_space(20.0);
            ui.set_max_width(ACCESS_WIDTH);
            access_card(ui, |ui| {
                // Primer uso: almacén nuevo o copia de seguridad existente.
                ui.horizontal_wrapped(|ui| {
                    for (restore, text) in [(false, tr("Crear almacén nuevo")), (true, tr("Restaurar una copia"))] {
                        if ui
                            .selectable_label(self.restore.active == restore, text)
                            .clicked()
                            && self.restore.active != restore
                        {
                            self.restore.active = restore;
                            clear(&mut self.cred_input);
                            clear(&mut self.cred_confirm);
                            self.login_error = None;
                        }
                    }
                });
                ui.separator();
                if self.restore.active {
                    self.restore_form(ui);
                    return;
                }
                ui.label(RichText::new(tr("Crear el almacén de claves")).heading().color(theme::NAVY));
                theme::kv_grid(ui, "init-kv", |ui| {
                    theme::kv(ui, tr("Carpeta de datos"), self.home.display().to_string());
                });
                ui.add_space(3.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(tr("Perfil de ejecución:"));
                    for p in [Profile::Desktop, Profile::Portable, Profile::Minimal] {
                        ui.radio_value(&mut self.init_profile, p, p.name());
                    }
                });
                theme::hint(
                    ui,
                    tr("El perfil ajusta la protección de la credencial y el tamaño de bloque al tipo de equipo."),
                );
                ui.add_space(3.0);
                theme::password_field(
                    ui,
                    &mut self.cred_input,
                    &trf("Credencial nueva (mínimo {} caracteres)", &[&MIN_CREDENTIAL_LEN]),
                );
                theme::password_field(ui, &mut self.cred_confirm, tr("Repite la credencial"));
                let long_enough = self.cred_input.chars().count() >= MIN_CREDENTIAL_LEN;
                let same = self.cred_input == self.cred_confirm;
                if !self.cred_confirm.is_empty() && !same {
                    theme::notice(ui, Level::Error, tr("Las credenciales no coinciden."));
                }
                theme::notice(
                    ui,
                    Level::Warn,
                    tr("Se creará la cuenta «admin». Si pierdes su credencial y no hay otra cuenta de administrador, las claves no se pueden recuperar."),
                );
                ui.add_space(4.0);
                let enabled = long_enough && same && self.idle();
                if ui
                    .add_enabled(enabled, theme::primary(tr("Crear almacén")))
                    .clicked()
                {
                    let credential = Credential::new(std::mem::take(&mut self.cred_input));
                    clear(&mut self.cred_confirm);
                    let job = Job::Init {
                        home: self.home.clone(),
                        profile: self.init_profile,
                        credential,
                    };
                    self.submit(ui.ctx(), job);
                }
            });
        });
    }

    /// Restaurar una copia de seguridad en la carpeta de datos vacía. La
    /// copia sigue sellada con su credencial: hace falta la de una cuenta de
    /// administrador de la copia (y su archivo de clave, si lo tenía).
    fn restore_form(&mut self, ui: &mut egui::Ui) {
        ui.label(
            RichText::new(tr("Restaurar una copia de seguridad"))
                .heading()
                .color(theme::NAVY),
        );
        theme::hint(
            ui,
            tr("Recupera identidades, contactos, cuentas y configuración desde un archivo de copia hecho con «Guardar copia…»."),
        );
        theme::kv_grid(ui, "restore-kv", |ui| {
            theme::kv_with(ui, tr("Copia"), |ui, _| {
                match &self.restore.backup {
                    Some(p) => theme::path_label(ui, p),
                    None => {
                        ui.label(RichText::new(tr("sin elegir")).color(theme::MUTED));
                    }
                }
                if ui.button(tr("Elegir copia…")).clicked() {
                    self.target = Some(Target::RestoreBackup);
                    self.dialog.pick_file();
                }
            });
            theme::kv(ui, tr("Se restaura en"), self.home.display().to_string());
        });
        ui.add_space(3.0);
        ui.add(
            egui::TextEdit::singleline(&mut self.restore.account)
                .hint_text(tr("Cuenta (vacío si la copia solo tiene una)"))
                .desired_width(260.0),
        );
        let resp = theme::password_field(
            ui,
            &mut self.cred_input,
            tr("Credencial de administrador de la copia"),
        );
        let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        ui.horizontal_wrapped(|ui| {
            ui.label(tr("Archivo de clave:"));
            match &self.restore.key_file {
                Some(p) => {
                    theme::path_label(ui, p);
                    if ui.small_button(tr("Quitar")).clicked() {
                        self.restore.key_file = None;
                    }
                }
                None => {
                    ui.label(RichText::new(tr("ninguno")).color(theme::MUTED));
                }
            }
            if ui.small_button(tr("Elegir…")).clicked() {
                self.target = Some(Target::RestoreKeyFile);
                self.dialog.pick_file();
            }
        });
        theme::hint(
            ui,
            tr("Solo si la cuenta de la copia usaba archivo de clave."),
        );
        if let Some(e) = &self.login_error {
            theme::notice(ui, Level::Error, e.clone());
        }
        if let SessionState::Blocked { until } = self.session.state() {
            let left = until.saturating_sub(now_unix());
            theme::notice(
                ui,
                Level::Error,
                trf("Demasiados intentos fallidos. Espera {} s.", &[&left]),
            );
            return;
        }
        theme::notice(
            ui,
            Level::Info,
            tr("Las claves siguen selladas con la credencial de la copia: después entrarás con esa misma credencial."),
        );
        let can = self.restore.backup.is_some() && !self.cred_input.is_empty() && self.idle();
        let account = {
            let a = self.restore.account.trim();
            (!a.is_empty()).then(|| a.to_owned())
        };
        ui.add_space(2.0);
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(can, egui::Button::new(tr("Comprobar sin restaurar")))
                .on_hover_text(tr("Abre la copia con la credencial y comprueba que todas las claves se pueden desellar. No escribe nada."))
                .clicked()
            {
                if let Some(path) = self.restore.backup.clone() {
                    self.submit(
                        ui.ctx(),
                        Job::VerifyBackup {
                            account: account.clone(),
                            credential: Credential::new(self.cred_input.clone()),
                            key_file: self.restore.key_file.clone(),
                            path,
                        },
                    );
                }
            }
            if (ui.add_enabled(can, theme::primary(tr("Restaurar"))).clicked() || (enter && can))
                && can
            {
                if let Some(backup) = self.restore.backup.clone() {
                    let credential = Credential::new(std::mem::take(&mut self.cred_input));
                    self.login_error = None;
                    self.submit(
                        ui.ctx(),
                        Job::Restore {
                            home: self.home.clone(),
                            backup,
                            account,
                            credential,
                            key_file: self.restore.key_file.clone(),
                        },
                    );
                }
            }
        });
        if let Some(label) = self.worker.busy() {
            ui.horizontal_wrapped(|ui| {
                ui.spinner();
                ui.label(label);
            });
        }
    }

    pub(super) fn unlock_screen(&mut self, ui: &mut egui::Ui) {
        ui.vertical_centered(|ui| {
            ui.add_space(20.0);
            ui.set_max_width(ACCESS_WIDTH);
            access_card(ui, |ui| {
                ui.label(RichText::new(tr("Iniciar sesión")).heading().color(theme::NAVY));
                ui.add_space(2.0);
        if let Some(p) = self.pending_open.first() {
            let name = p.file_name().unwrap_or_default().to_string_lossy();
            theme::notice(
                ui,
                Level::Info,
                match self.pending_open.len() {
                    1 => trf("Inicia sesión para abrir «{}».", &[&name]),
                    n => trf(
                        "Inicia sesión para abrir «{}» y {} más.",
                        &[&name, &(n - 1)],
                    ),
                },
            );
        }
                if self.safe_error {
                    theme::notice(
                        ui,
                        Level::Error,
                        tr("La sesión se bloqueó porque su credencial dejó de ser válida. Vuelve a autenticarte."),
                    );
                }
                if let Some(e) = &self.login_error {
                    theme::notice(ui, Level::Error, e.clone());
                }
                if let SessionState::Blocked { until } = self.session.state() {
                    let left = until.saturating_sub(now_unix());
                    theme::notice(
                        ui,
                        Level::Error,
                        trf("Demasiados intentos fallidos. Espera {} s.", &[&left]),
                    );
                    return;
                }
                // Con varias cuentas hay que elegir con cuál se entra (CU-07).
                let several = self.accounts.len() > 1;
                if several {
                    let shown = self
                        .login_account
                        .clone()
                        .unwrap_or_else(|| tr("Elige tu cuenta").into());
                    ui.horizontal_wrapped(|ui| {
                        let label = ui.label(tr("Cuenta:")).id;
                        egui::ComboBox::from_id_salt("login-account")
                            .selected_text(shown)
                            .width(260.0)
                            .show_ui(ui, |ui| {
                                for a in &self.accounts {
                                    ui.selectable_value(
                                        &mut self.login_account,
                                        Some(a.name.clone()),
                                        format!("{} ({})", a.name, i18n::role(a.role)),
                                    );
                                }
                            })
                            .response
                            .labelled_by(label);
                    });
                } else {
                    self.login_account = None;
                    // Con una sola cuenta también se muestra con cuál se entra:
                    // la cuenta («admin») no es el nombre de la identidad.
                    if let Some(a) = self.accounts.first() {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(tr("Cuenta:"));
                            ui.label(
                                RichText::new(format!("{} ({})", a.name, i18n::role(a.role)))
                                    .strong()
                                    .color(theme::NAVY),
                            );
                        });
                    }
                }
                // Segundo factor (D-03 A): solo si la cuenta elegida lo exige.
                let chosen = match &self.login_account {
                    Some(n) => self.accounts.iter().find(|a| &a.name == n),
                    None if !several => self.accounts.first(),
                    None => None,
                };
                let needs_key_file = chosen.is_some_and(|a| a.key_file);
                if needs_key_file {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(tr("Archivo de clave:"));
                        match &self.login_key_file {
                            Some(p) => theme::path_label(ui, p),
                            None => {
                                ui.label(RichText::new(tr("sin elegir")).color(theme::MUTED));
                            }
                        }
                        if ui.button(tr("Elegir…")).clicked() {
                            self.target = Some(Target::LoginKeyFile);
                            self.dialog.pick_file();
                        }
                    });
                }
                let resp =
                    theme::password_field(ui, &mut self.cred_input, tr("Contraseña de la cuenta"));
                let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                let can = !self.cred_input.is_empty()
                    && self.idle()
                    && (!several || self.login_account.is_some())
                    && (!needs_key_file || self.login_key_file.is_some());
                theme::hint(
                    ui,
                    tr("Es la credencial de la cuenta, no el nombre de tu identidad. Tras 3 fallos hay que esperar unos segundos."),
                );
                ui.add_space(2.0);
                if (ui.add_enabled(can, theme::primary(tr("Desbloquear"))).clicked() || enter) && can {
                    let credential = Credential::new(std::mem::take(&mut self.cred_input));
                    let account = self.login_account.clone();
                    let key_file = if needs_key_file {
                        self.login_key_file.clone()
                    } else {
                        None
                    };
                    self.submit(
                        ui.ctx(),
                        Job::Unlock {
                            account,
                            credential,
                            key_file,
                        },
                    );
                }
                if let Some(label) = self.worker.busy() {
                    ui.horizontal_wrapped(|ui| {
                        ui.spinner();
                        ui.label(label);
                    });
                }
            });
        });
    }

    /// Software del medio no íntegro (ST-04): no se opera con claves; se
    /// ofrece reparar desde la copia firmada del medio.
    pub(super) fn blocked_screen(&mut self, ui: &mut egui::Ui, r: &MediumReport) {
        theme::screen_title(
            ui,
            tr("El software de este medio no es íntegro"),
            tr("CRYPTON no abre tus claves con un programa que puede estar alterado."),
        );
        theme::card(ui, tr("Problemas detectados"), |ui| {
            theme::kv_grid(ui, "blocked-kv", |ui| {
                theme::kv(ui, tr("Medio"), r.root.display().to_string());
            });
            for p in &r.problems {
                theme::notice(ui, Level::Error, tr_dyn(p));
            }
            for w in &r.warnings {
                theme::notice(ui, Level::Warn, tr_dyn(w));
            }
            ui.label(tr(
                "Tus datos (keystore/, identities/, containers/) no se han tocado.",
            ));
        });
        ui.add_space(4.0);
        theme::card(ui, tr("Recuperación controlada"), |ui| {
            let key = portable::embedded_release_key();
            let rec = portable::recovery_package(&r.root);
            match (key, rec) {
                (Some(key), Some(rec)) => {
                    ui.label(tr(
                        "Se puede reinstalar el software desde la copia firmada del medio:",
                    ));
                    theme::path_label(ui, &rec);
                    if ui.add(theme::primary(tr("Reparar el software"))).clicked() {
                        match portable::install(&rec, &r.root, &key, InstallMode::Repair) {
                            Ok(rep) => {
                                self.push(
                                    Level::Ok,
                                    trf("Software reinstalado y verificado (versión {}). Cierra y vuelve a abrir CRYPTON.", &[&rep.installed]),
                                );
                                self.last_check = Some((now_unix(), "reparación del software"));
                                self.startup = Startup::Intact(rep.after);
                            }
                            Err(e) => self.push(Level::Error, trf("No se pudo reparar: {}", &[&e])),
                        }
                    }
                }
                _ => {
                    ui.label(
                        tr("Repáralo desde una copia de confianza de CRYPTON: crypton medium repair --root <medio> --pubkey <clave de publicación>, o instala de nuevo un paquete firmado con crypton medium install."),
                    );
                }
            }
        });
    }
}
