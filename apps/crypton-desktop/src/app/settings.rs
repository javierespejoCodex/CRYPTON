//! Configuración (especificación § 4.8): preferencias, perfil, almacenamiento,
//! opciones de seguridad e información de versión.

use crypton_api::{now_unix, Credential, Fingerprint, Role, DAY_SECS, MIN_CREDENTIAL_LEN};
use eframe::egui::{self, RichText};

use super::credential::new_credential_fields;
use super::{clear, guardian::freshness_text, CryptonApp, Target};
use crate::i18n::{self, tr, tr_dyn, trf, Lang};
use crate::prefs::{LOCK_MINUTES, ZOOMS};
use crate::theme::{self, Appearance, Level};
use crate::worker::Job;

impl CryptonApp {
    pub(super) fn settings_screen(&mut self, ui: &mut egui::Ui) {
        theme::screen_title(
            ui,
            tr("Configuración"),
            tr("Preferencias, seguridad de tu cuenta y, si eres administrador, cuentas, copias y revocación."),
        );
        self.preferences_card(ui);
        ui.add_space(4.0);
        self.credential_card(ui);
        ui.add_space(4.0);
        self.key_file_card(ui);
        if self.is_admin() {
            ui.add_space(4.0);
            self.backup_card(ui);
            ui.add_space(4.0);
            self.accounts_card(ui);
            ui.add_space(4.0);
            self.revocation_card(ui);
        }
        ui.add_space(4.0);
        self.about_card(ui);
    }

    fn preferences_card(&mut self, ui: &mut egui::Ui) {
        theme::card(ui, tr("Preferencias"), |ui| {
            let mut lang = self.lang;
            ui.horizontal_wrapped(|ui| {
                // En los dos idiomas: se reconoce aunque no se lea el actual.
                let label = ui.label(tr("Idioma / Language:")).id;
                for l in Lang::ALL {
                    ui.radio_value(&mut lang, l, l.native_name())
                        .labelled_by(label);
                }
            });
            let zoom = self.zoom;
            ui.horizontal_wrapped(|ui| {
                ui.label(tr("Tamaño del texto:"));
                for (label, z) in [tr("Normal"), tr("Grande"), tr("Muy grande")]
                    .into_iter()
                    .zip(ZOOMS)
                {
                    ui.radio_value(&mut self.zoom, z, label);
                }
            });
            let before = self.prefs;
            let mut look = before.appearance.unwrap_or_default();
            ui.horizontal_wrapped(|ui| {
                ui.label(tr("Aspecto:"));
                for (a, label) in Appearance::ALL.into_iter().zip([
                    tr("Claro"),
                    tr("Oscuro"),
                    tr("El del sistema"),
                ]) {
                    ui.radio_value(&mut look, a, label);
                }
            });
            if look != before.appearance.unwrap_or_default() {
                self.prefs.appearance = Some(look);
            }
            let mut minutes = self.session.inactivity_timeout() / 60;
            ui.horizontal_wrapped(|ui| {
                ui.label(tr("Bloquear sin actividad tras:"))
                    .on_hover_text(tr(
                    "Con más tiempo, más rato queda abierta tu sesión si te levantas del equipo",
                ));
                for m in LOCK_MINUTES {
                    ui.radio_value(&mut minutes, m, format!("{m} min"));
                }
            });
            if minutes * 60 != self.session.inactivity_timeout() {
                self.session.set_inactivity_timeout(minutes * 60);
                self.prefs.lock_minutes = Some(minutes);
            }
            if cfg!(windows) {
                let mut hide = !self.prefs.allow_captures;
                ui.checkbox(&mut hide, tr("Ocultar CRYPTON en las capturas de pantalla"))
                    .on_hover_text(tr(
                        "Tampoco se ve al compartir la pantalla. Mensajes, las notas y los textos abiertos se ocultan siempre.",
                    ));
                self.prefs.allow_captures = !hide;
            }
            let mut cover = !self.prefs.never_cover;
            ui.checkbox(
                &mut cover,
                tr("Ocultar mensajes, notas y textos abiertos al usar otra ventana"),
            )
            .on_hover_text(tr("Para que no los lea quien mire tu pantalla."));
            self.prefs.never_cover = !cover;
            if lang != self.lang {
                self.set_language(lang);
            } else if zoom != self.zoom || before != self.prefs {
                self.save_prefs();
            }
            theme::hint(
                ui,
                tr("Las preferencias se guardan en esta carpeta de datos, fuera del almacén de claves."),
            );
            theme::kv_grid(ui, "prefs", |ui| {
                theme::kv(
                    ui,
                    tr("Perfil de ejecución"),
                    trf(
                        "{} (fijado al crear el almacén)",
                        &[&self.profile.map(|p| p.name()).unwrap_or("—")],
                    ),
                );
                theme::kv(ui, tr("Carpeta de datos"), self.home.display().to_string());
            });
            ui.add_space(4.0);
            ui.label(RichText::new(tr("Atajos de teclado")).strong());
            theme::kv_grid(ui, "shortcuts", |ui| {
                theme::kv(
                    ui,
                    "Ctrl+1 … Ctrl+8",
                    tr("ir a cada sección de la barra lateral"),
                );
                theme::kv(ui, "Ctrl+L", tr("bloquear la sesión"));
                theme::kv(ui, "F1", tr("abrir o cerrar la ayuda"));
                theme::kv(
                    ui,
                    tr("Tab / Mayús+Tab"),
                    tr("moverse entre controles; Espacio o Intro los activa"),
                );
                theme::kv(ui, "Esc", tr("cerrar el diálogo de confirmación abierto"));
            });
        });
    }

    fn credential_card(&mut self, ui: &mut egui::Ui) {
        let idle = self.idle();
        theme::card(ui, tr("Credencial de la cuenta"), |ui| {
            ui.label(trf("Cambia la credencial de tu cuenta «{}». Las demás cuentas, tus identidades y tus datos no cambian.", &[&self.me.as_ref().map(|m| m.name.as_str()).unwrap_or("?")]));
            theme::password_field(ui, &mut self.keys.current, tr("Credencial actual"));
            let usable = new_credential_fields(
                ui,
                &mut self.keys.new,
                &mut self.keys.confirm,
                &mut self.suggested,
                [
                    &trf(
                        "Credencial nueva (mínimo {} caracteres)",
                        &[&MIN_CREDENTIAL_LEN],
                    ),
                    tr("Repite la credencial nueva"),
                ],
            );
            let ready = idle && !self.keys.current.is_empty() && usable;
            if ui
                .add_enabled(ready, theme::primary(tr("Cambiar credencial")))
                .clicked()
            {
                let job = Job::ChangeCredential {
                    current: Credential::new(std::mem::take(&mut self.keys.current)),
                    new: Credential::new(std::mem::take(&mut self.keys.new)),
                };
                clear(&mut self.keys.confirm);
                clear(&mut self.suggested);
                self.submit(ui.ctx(), job);
            }
        });
    }

    /// Segundo factor de la cuenta en uso (alternativa A de D-03).
    fn key_file_card(&mut self, ui: &mut egui::Ui) {
        let idle = self.idle();
        let has = self.me.as_ref().is_some_and(|m| m.key_file);
        theme::card(ui, tr("Archivo de clave (segundo factor)"), |ui| {
            if has {
                theme::badge(ui, Level::Ok, tr("Exigido"));
                ui.label(tr("Tu cuenta exige un archivo de clave además de la credencial. Sin él no se abre, ni siquiera con la credencial."));
            } else {
                theme::badge(ui, Level::Info, tr("No exigido"));
                ui.label(tr("Un archivo de clave guardado fuera de este medio (otro USB, el móvil…) hace que quien se lleve el medio y conozca tu credencial siga sin poder abrir tu cuenta. Si lo pierdes, la cuenta no se abre: guarda una copia."));
            }
            theme::password_field(
                ui,
                &mut self.keys.factor_credential,
                tr("Credencial actual"),
            );
            let ready = idle && !self.keys.factor_credential.is_empty();
            ui.horizontal_wrapped(|ui| {
                let label = if has {
                    tr("Sustituir por uno nuevo…")
                } else {
                    tr("Crear archivo de clave…")
                };
                if ui.add_enabled(ready, egui::Button::new(label)).clicked() {
                    self.open_dialog(Target::NewKeyFile, true);
                }
                if has
                    && ui
                        .add_enabled(ready, egui::Button::new(tr("Dejar de exigirlo")))
                        .clicked()
                {
                    let credential =
                        Credential::new(std::mem::take(&mut self.keys.factor_credential));
                    self.submit(
                        ui.ctx(),
                        Job::SetKeyFile {
                            credential,
                            output: None,
                        },
                    );
                }
            });
        });
    }

    fn backup_card(&mut self, ui: &mut egui::Ui) {
        let idle = self.idle();
        theme::card(ui, tr("Copias de seguridad"), |ui| {
            ui.label(tr("Guarda en un archivo el almacén completo: identidades, contactos y claves privadas. Las claves siguen selladas con la credencial, así que la copia no sirve sin ella; guárdala igualmente en un lugar seguro y separado de la credencial."));
            let now = now_unix();
            match (self.backup.reminder(now), self.backup.last_unix) {
                (Some(why), _) => {
                    theme::notice(ui, Level::Warn, trf("Recordatorio: {}.", &[&tr_dyn(&why)]))
                }
                (None, Some(t)) => theme::hint(
                    ui,
                    &trf(
                        "Última copia desde esta carpeta: hace {} días.",
                        &[&(now.saturating_sub(t) / DAY_SECS)],
                    ),
                ),
                (None, None) => {}
            }
            if ui
                .add_enabled(idle, theme::primary(tr("Guardar copia…")))
                .clicked()
            {
                self.open_dialog(Target::Backup, true);
            }
            ui.add_space(3.0);
            ui.label(tr("Comprobar una copia sin restaurarla:"));
            theme::password_field(
                ui,
                &mut self.keys.backup_credential,
                tr("Credencial de la copia (vacío: la actual)"),
            );
            if ui
                .add_enabled(idle, egui::Button::new(tr("Comprobar copia…")))
                .on_hover_text(tr(
                    "Verifica que la copia se abre y que todas las claves se pueden desellar",
                ))
                .clicked()
            {
                self.open_dialog(Target::VerifyBackup, false);
            }
            theme::hint(
                ui,
                tr("Para restaurar una copia: abre CRYPTON en un equipo o carpeta sin almacén y elige «Restaurar una copia»."),
            );
        });
    }

    fn accounts_card(&mut self, ui: &mut egui::Ui) {
        let idle = self.idle();
        theme::card(ui, tr("Cuentas y roles"), |ui| {
            theme::hint(
                ui,
                tr("Usuario: cifra y descifra. Administrador: además identidades, contactos, copias y cuentas. Operador: solo diagnóstico, sin acceso a claves."),
            );
            let me = self.me.as_ref().map(|m| m.name.clone()).unwrap_or_default();
            let now = now_unix();
            let mut remove: Option<String> = None;
            let mut unblock: Option<String> = None;
            for a in &self.accounts {
                ui.horizontal_wrapped(|ui| {
                    ui.label(if a.name == me {
                        RichText::new(trf("{} (tú)", &[&a.name])).strong()
                    } else {
                        RichText::new(&a.name).strong()
                    });
                    ui.label(
                        RichText::new(format!(
                            "{} · {}",
                            i18n::role(a.role),
                            if a.key_file {
                                tr("con archivo de clave")
                            } else {
                                tr("sin segundo factor")
                            }
                        ))
                        .small()
                        .color(theme::muted()),
                    );
                    match a.locked_until_unix {
                        Some(t) => theme::badge(
                            ui,
                            Level::Error,
                            &trf("bloqueada {} s", &[&t.saturating_sub(now)]),
                        ),
                        None => theme::badge(ui, Level::Ok, tr("activa")),
                    }
                    if a.locked_until_unix.is_some() && ui.small_button(tr("Desbloquear")).clicked()
                    {
                        unblock = Some(a.name.clone());
                    }
                    if a.name != me
                        && ui
                            .add(
                                egui::Button::new(
                                    RichText::new(tr("Eliminar")).color(theme::err()),
                                )
                                .small(),
                            )
                            .on_hover_text(tr("Doble clic para eliminar la cuenta"))
                            .double_clicked()
                    {
                        remove = Some(a.name.clone());
                    }
                });
            }
            if let Some(credential) = (remove.is_some() || unblock.is_some())
                .then(|| self.session_credential())
                .flatten()
            {
                let job = match (remove, unblock) {
                    (Some(name), _) => Job::RemoveAccount { credential, name },
                    (None, Some(name)) => Job::UnblockAccount { credential, name },
                    (None, None) => unreachable!(),
                };
                self.submit(ui.ctx(), job);
            }

            ui.add_space(3.0);
            ui.label(RichText::new(tr("Nueva cuenta")).strong());
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.admin.new_name)
                        .hint_text(tr("nombre (letras, cifras, . _ -)"))
                        .desired_width(200.0),
                );
                for r in Role::ALL {
                    ui.radio_value(&mut self.admin.new_role, r, i18n::role(r));
                }
            });
            let usable = new_credential_fields(
                ui,
                &mut self.admin.new_credential,
                &mut self.admin.new_confirm,
                &mut self.suggested,
                [
                    &trf(
                        "Credencial de la cuenta (mínimo {} caracteres)",
                        &[&MIN_CREDENTIAL_LEN],
                    ),
                    tr("Repítela"),
                ],
            );
            let ready = idle && !self.admin.new_name.trim().is_empty() && usable;
            if ui
                .add_enabled(ready, egui::Button::new(tr("Crear cuenta")))
                .clicked()
            {
                if let Some(credential) = self.session_credential() {
                    let job = Job::AddAccount {
                        credential,
                        name: self.admin.new_name.trim().to_owned(),
                        role: self.admin.new_role,
                        new: Credential::new(std::mem::take(&mut self.admin.new_credential)),
                    };
                    clear(&mut self.admin.new_confirm);
                    clear(&mut self.suggested);
                    self.admin.new_name.clear();
                    self.submit(ui.ctx(), job);
                }
            }
        });
    }

    /// Política de revocación, autoridades y emisión de listas (ST-14).
    fn revocation_card(&mut self, ui: &mut egui::Ui) {
        let idle = self.idle();
        theme::card(ui, tr("Revocación"), |ui| {
            if let Some(st) = self.revocation.clone() {
                let (level, text) = freshness_text(&st);
                theme::notice(ui, level, text);
                ui.label(trf(
                    "Se avisa a partir de {} días y no se cifra a contactos a partir de {}{}.",
                    &[
                        &(st.warn_age_secs / DAY_SECS),
                        &(st.block_age_secs / DAY_SECS),
                        &if st.from_profile {
                            tr(" (plazos del perfil)")
                        } else {
                            ""
                        },
                    ],
                ));
                let mut remove: Option<Fingerprint> = None;
                for a in &st.authorities {
                    let name = a
                        .identity
                        .as_ref()
                        .map(|i| format!("{} [{}]", i.name, i18n::trust(&i.trust)))
                        .unwrap_or_else(|| tr("(desconocida)").into());
                    ui.horizontal_wrapped(|ui| {
                        ui.label(format!("{name} {}", a.fingerprint.display_short()));
                        ui.label(
                            RichText::new(match (a.last_sequence, a.last_issued_unix) {
                                (Some(s), Some(t)) => trf(
                                    "lista n.º {}, hace {} días",
                                    &[&s, &(now_unix().saturating_sub(t) / DAY_SECS)],
                                ),
                                _ => tr("sin listas aplicadas").into(),
                            })
                            .small()
                            .color(theme::muted()),
                        );
                        if ui.small_button(tr("Quitar")).clicked() {
                            remove = Some(a.fingerprint);
                        }
                    });
                }
                if let (Some(fingerprint), Some(credential)) = (remove, self.session_credential()) {
                    self.submit(
                        ui.ctx(),
                        Job::RemoveAuthority {
                            credential,
                            fingerprint,
                        },
                    );
                }
            }
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                let mut days = [None, None];
                for (k, (label, text)) in [
                    (tr("Avisar (días):"), &mut self.admin.warn_days),
                    (tr("Bloquear (días):"), &mut self.admin.block_days),
                ]
                .into_iter()
                .enumerate()
                {
                    let l = ui.label(label);
                    ui.add(egui::TextEdit::singleline(text).desired_width(50.0))
                        .labelled_by(l.id);
                    days[k] = text.trim().parse::<u64>().ok().filter(|d| *d > 0);
                }
                let [warn, block] = days;
                let mut job = None;
                if ui
                    .add_enabled(
                        idle && (warn.is_some() || block.is_some()),
                        egui::Button::new(tr("Fijar")),
                    )
                    .clicked()
                {
                    job = Some((warn.map(Some), block.map(Some)));
                }
                if ui
                    .add_enabled(idle, egui::Button::new(tr("Usar los del perfil")))
                    .clicked()
                {
                    job = Some((Some(None), Some(None)));
                }
                if let (Some((warn_days, block_days)), Some(credential)) =
                    (job, self.session_credential())
                {
                    self.submit(
                        ui.ctx(),
                        Job::SetRevocationPolicy {
                            credential,
                            warn_days,
                            block_days,
                        },
                    );
                }
            });

            // Autoridades: cualquier identidad activa que aún no lo sea.
            let current: Vec<Fingerprint> = self
                .revocation
                .as_ref()
                .map(|r| r.authorities.iter().map(|a| a.fingerprint).collect())
                .unwrap_or_default();
            let candidates: Vec<(Fingerprint, String)> = self
                .identities
                .iter()
                .filter(|i| i.trust.is_active() && !current.contains(&i.fingerprint))
                .map(|i| {
                    (
                        i.fingerprint,
                        format!("{} ({})", i.name, i.fingerprint.display_short()),
                    )
                })
                .collect();
            ui.horizontal_wrapped(|ui| {
                let label = ui.label(tr("Nueva autoridad:")).id;
                super::pick_identity(
                    ui,
                    "authority-pick",
                    label,
                    &mut self.admin.authority,
                    &candidates,
                );
                if ui
                    .add_enabled(
                        idle && self.admin.authority.is_some(),
                        egui::Button::new(tr("Confiar")),
                    )
                    .clicked()
                {
                    if let (Some(fingerprint), Some(credential)) =
                        (self.admin.authority.take(), self.session_credential())
                    {
                        self.submit(
                            ui.ctx(),
                            Job::AddAuthority {
                                credential,
                                fingerprint,
                            },
                        );
                    }
                }
            });

            // Emitir la lista de esta instalación.
            let issuers: Vec<(Fingerprint, String)> = self
                .own_active()
                .iter()
                .map(|i| {
                    (
                        i.fingerprint,
                        format!("{} ({})", i.name, i.fingerprint.display_short()),
                    )
                })
                .collect();
            ui.horizontal_wrapped(|ui| {
                let label = ui.label(tr("Emitir lista firmada por:")).id;
                super::pick_identity(ui, "issuer-pick", label, &mut self.admin.issuer, &issuers);
                if ui
                    .add_enabled(idle && self.admin.issuer.is_some(), egui::Button::new(tr("Emitir lista…")))
                    .on_hover_text(tr("Incluye todas las identidades revocadas como compromised o retired que conoce esta instalación"))
                    .clicked()
                {
                    if let Some(fp) = self.admin.issuer {
                        self.open_dialog(Target::IssueList(fp), true);
                    }
                }
            });
        });
    }

    fn about_card(&mut self, ui: &mut egui::Ui) {
        theme::card(ui, tr("Acerca de"), |ui| {
            theme::kv_grid(ui, "about", |ui| {
                theme::kv(ui, tr("Versión"), env!("CARGO_PKG_VERSION"));
                theme::kv(
                    ui,
                    tr("Formato de contenedor"),
                    tr("CRP 1.0 (también lee 0.1 y 0.2)"),
                );
                theme::kv(
                    ui,
                    tr("Plataforma"),
                    format!(
                        "{} / {} ({})",
                        self.platform.os,
                        self.platform.arch,
                        if self.platform.declared {
                            tr("declarada")
                        } else {
                            tr("no declarada")
                        }
                    ),
                );
                theme::kv(ui, tr("Especificación"), "BITCRAFT-CRYPTON-MT-001 v2.0");
            });
            theme::hint(
                ui,
                tr("No es un producto homologado ni certificado. Úsalo solo en equipos de confianza: un equipo comprometido puede capturar la credencial y el contenido en claro. Puedes usarlo gratis sin modificarlo, con fines no comerciales, y leer su código o probarlo en privado para revisarlo; no reutilizarlo, redistribuirlo ni atribuirte su autoría. Sin garantías: lo usas bajo tu responsabilidad (archivo LICENSE)."),
            );
        });
    }
}
