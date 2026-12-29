//! CRYPTON Guardian (especificación § 4.7): estado de los componentes,
//! diagnóstico, alertas, recomendaciones y recuperación controlada.
//!
//! Todo lo que se muestra sale de comprobaciones deterministas. Las causas y
//! recomendaciones las decide `crypton-guardian` con reglas fijas (ADR-0024);
//! aquí solo se traducen y se les añaden los nombres.

use crypton_api::guardian::{self, ActionClass, Advice, Severity};
use crypton_api::portable::{SignatureCheck, Startup};
use crypton_api::{now_unix, RevocationFreshness, RevocationStatus, Role, DAY_SECS};
use eframe::egui::{self, RichText};

use super::{CryptonApp, Section, Target};
use crate::i18n::{tr, tr_dyn, trf};
use crate::theme::{self, Level};
use crate::worker::Job;

impl CryptonApp {
    pub(super) fn guardian_screen(&mut self, ui: &mut egui::Ui) {
        theme::screen_title(
            ui,
            tr("Guardian"),
            tr("Comprobaciones deterministas del software, del almacén y de la revocación."),
        );
        let idle = self.idle();

        // --- Componentes
        theme::card(ui, tr("Estado de los componentes"), |ui| {
            theme::kv_grid(ui, "guardian-components", |ui| {
                let (lvl, text) = self.integrity_status();
                theme::kv_with(ui, tr("Software"), |ui, _| {
                    ui.horizontal_wrapped(|ui| {
                        theme::badge(ui, lvl, text);
                        ui.label(
                            RichText::new(self.software_detail())
                                .small()
                                .color(theme::muted()),
                        );
                    });
                });

                theme::kv_with(ui, tr("Sesión"), |ui, _| {
                    ui.horizontal_wrapped(|ui| {
                        let (lvl, text) = self.session_status();
                        theme::badge(ui, lvl, &text);
                        ui.label(
                            RichText::new(trf(
                                "Se bloquea sola tras {} min sin actividad.",
                                &[&(self.session.inactivity_timeout() / 60)],
                            ))
                            .small()
                            .color(theme::muted()),
                        );
                    });
                });

                theme::kv_with(ui, tr("Almacén de claves"), |ui, _| {
                    ui.horizontal_wrapped(|ui| {
                        match &self.diagnostic {
                            Some(d) if d.health.problems() == 0 => {
                                theme::badge(ui, Level::Ok, tr("Sin hallazgos"))
                            }
                            Some(d) => theme::badge(
                                ui,
                                Level::Warn,
                                &trf("{} hallazgos", &[&d.health.problems()]),
                            ),
                            None => theme::badge(ui, Level::Info, tr("Sin diagnosticar")),
                        }
                        ui.label(
                            RichText::new(tr("Claves selladas con tu credencial"))
                                .small()
                                .color(theme::muted()),
                        )
                        .on_hover_text(self.home.display().to_string());
                    });
                });

                theme::kv_with(ui, tr("Revocación"), |ui, _| {
                    ui.horizontal_wrapped(|ui| match &self.revocation {
                        Some(st) => {
                            let (lvl, text) = freshness_text(st);
                            theme::badge(
                                ui,
                                lvl,
                                match st.freshness {
                                    RevocationFreshness::NotConfigured => tr("Sin autoridades"),
                                    RevocationFreshness::Fresh { .. } => tr("Al día"),
                                    RevocationFreshness::Stale { .. } => tr("Obsoleta"),
                                },
                            );
                            ui.label(RichText::new(text).small().color(theme::muted()));
                        }
                        None => {
                            theme::badge(ui, Level::Info, tr("Desconocida"));
                            ui.label("");
                        }
                    });
                });

                theme::kv_with(ui, tr("Plataforma"), |ui, _| {
                    ui.horizontal_wrapped(|ui| {
                        if self.platform.declared {
                            theme::badge(ui, Level::Ok, tr("Declarada"));
                        } else {
                            theme::badge(ui, Level::Warn, tr("No declarada"));
                        }
                        ui.label(
                            RichText::new(format!("{} / {}", self.platform.os, self.platform.arch))
                                .small()
                                .color(theme::muted()),
                        );
                    });
                });
            });
            ui.add_space(3.0);
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(
                        !self.watch.is_running(),
                        egui::Button::new(tr("Comprobar ahora")),
                    )
                    .clicked()
                {
                    let ctx = ui.ctx().clone();
                    self.watch_now(&ctx, true);
                }
                if let Some((t, what)) = self.last_check {
                    theme::hint(
                        ui,
                        &trf(
                            "{}, hace {}",
                            &[&tr(what), &super::home::ago(now_unix().saturating_sub(t))],
                        ),
                    );
                }
            });
            theme::hint(
                ui,
                tr("Con la sesión abierta se repite cada minuto; los archivos de un medio portable, cada 10. No es un antivirus: quien controle este equipo puede engañarlo."),
            );
        });
        ui.add_space(4.0);

        // --- Diagnóstico
        theme::card(ui, tr("Diagnóstico del almacén"), |ui| {
            theme::hint(
                ui,
                tr("Revisa el almacén sin desellar ninguna clave: cuentas bloqueadas, revocación, temporales y eventos recientes."),
            );
            if ui
                .add_enabled(idle, theme::primary(tr("Ejecutar diagnóstico")))
                .clicked()
            {
                if let Some(credential) = self.session_credential() {
                    self.submit(ui.ctx(), Job::Diagnose { credential });
                }
            }
            if let Some(d) = &self.diagnostic {
                ui.add_space(3.0);
                theme::kv_grid(ui, "guardian-diag", |ui| {
                    theme::kv(
                        ui,
                        tr("Formato"),
                        trf("{} · perfil {}", &[&d.keystore_format, &d.profile]),
                    );
                    theme::kv(
                        ui,
                        tr("Identidades propias"),
                        trf(
                            "{} ({} activas)",
                            &[&d.identities_total, &d.identities_active],
                        ),
                    );
                    theme::kv(
                        ui,
                        tr("Contactos"),
                        trf("{} ({} activos)", &[&d.contacts_total, &d.contacts_active]),
                    );
                    theme::kv(ui, tr("Cuentas"), d.accounts.len().to_string());
                    theme::kv(
                        ui,
                        tr("Registro"),
                        trf(
                            "{} eventos · temporales sin borrar: {}",
                            &[&d.event_log_entries, &d.leftover_temp_files],
                        ),
                    );
                });
                match d.health.problems() {
                    0 => theme::notice(ui, Level::Ok, tr("Sin problemas detectados.")),
                    n => theme::notice(
                        ui,
                        Level::Warn,
                        trf("{} hallazgos: mira las recomendaciones.", &[&n]),
                    ),
                }
                if !d.recent_events.is_empty() {
                    egui::CollapsingHeader::new(tr("Últimos eventos"))
                        .default_open(false)
                        .show(ui, |ui| {
                            for e in &d.recent_events {
                                ui.label(RichText::new(e).monospace().small());
                            }
                        });
                }
            }
        });
        ui.add_space(4.0);

        // --- Recomendaciones (reglas fijas)
        let recs = self.advice();
        theme::card(ui, tr("Recomendaciones"), |ui| {
            theme::hint(
                ui,
                tr("Generadas por reglas fijas a partir de las comprobaciones anteriores. No son análisis de IA."),
            );
            if recs.is_empty() {
                theme::notice(ui, Level::Ok, tr("No hay recomendaciones pendientes."));
            }
            for a in &recs {
                self.advice_notice(ui, a);
            }
        });
        ui.add_space(4.0);

        // --- Alertas
        theme::card(ui, tr("Alertas de esta sesión"), |ui| {
            if self.messages.is_empty() {
                theme::hint(ui, tr("Ninguna."));
            }
            for (lvl, m) in self.messages.iter().rev() {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(lvl.symbol()).color(lvl.color()).strong());
                    ui.label(m);
                });
            }
        });
        ui.add_space(4.0);

        // --- Recuperación controlada
        theme::card(ui, tr("Recuperación controlada"), |ui| {
            theme::hint(
                ui,
                match &self.startup {
                    Startup::NotPortable => tr("Instalación local: la reparación del software se hace reinstalando CRYPTON."),
                    _ => tr("El programa del medio está íntegro. Si dejara de estarlo, CRYPTON se bloquea y ofrece reinstalarlo desde su copia firmada."),
                },
            );
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(idle, egui::Button::new(tr("Aplicar lista de revocación…")))
                    .on_hover_text(tr(
                        "Lista firmada por una autoridad; no exige autenticación",
                    ))
                    .clicked()
                {
                    self.open_dialog(Target::ImportList, false);
                }
                if self.is_admin() && ui.button(tr("Copias de seguridad…")).clicked() {
                    self.section = Section::Settings;
                }
            });
            theme::hint(
                ui,
                tr("Para restaurar una copia del almacén, abre CRYPTON en un equipo o carpeta sin almacén y elige «Restaurar una copia» (con la credencial de la copia)."),
            );
        });
        ui.add_space(4.0);

        self.copy_card(ui);

        // --- Rastros en este equipo (R13)
        theme::card(ui, tr("Rastros en este equipo"), |ui| {
            ui.label(
                tr("CRYPTON no guarda en el equipo ni tus archivos, ni sus nombres, ni tu credencial. El sistema sí registra que se ejecutó un programa."),
            );
            if cfg!(windows) {
                ui.add_space(3.0);
                theme::hint(
                    ui,
                    tr("Windows guarda la ruta de esta aplicación en la caché de la tarjeta gráfica (D3DSCache) y en el registro (MuiCache). Puedes borrar esas entradas; las de la sesión actual pueden estar en uso o volver a crearse: para borrarlas del todo, cierra la aplicación y ejecuta «crypton host clean-traces»."),
                );
                if ui
                    .button(tr("Limpiar rastros de CRYPTON"))
                    .on_hover_text(tr(
                        "Borra solo las entradas de CRYPTON; las de otros programas no se tocan.",
                    ))
                    .clicked()
                {
                    let r = crypton_api::host::clean_gpu_cache();
                    let msg = match (r.found, r.in_use) {
                        (0, _) => tr("No hay entradas de CRYPTON en la caché de la GPU.").to_owned(),
                        (_, 0) => trf("Caché de la GPU: {} entradas de CRYPTON borradas.", &[&r.removed]),
                        (_, n) => trf("Caché de la GPU: {} borradas; {} en uso por esta sesión (se borra con la aplicación cerrada: crypton host clean-traces).", &[&r.removed, &n]),
                    };
                    let m = crypton_api::host::clean_mui_cache();
                    let failed = m.unreadable || m.removed < m.found;
                    let registry = if failed {
                        tr("No se pudieron borrar todas las entradas del registro (MuiCache).")
                            .to_owned()
                    } else if m.found == 0 {
                        tr("No hay entradas de CRYPTON en el registro (MuiCache).").to_owned()
                    } else {
                        trf(
                            "Registro (MuiCache): {} entradas de CRYPTON borradas.",
                            &[&m.removed],
                        )
                    };
                    let level = if failed { Level::Warn } else { Level::Info };
                    self.push(level, format!("{msg} {registry}"));
                }
            }
            ui.add_space(3.0);
            theme::hint(
                ui,
                tr("Prefetch y otros registros de Windows no se pueden borrar desde CRYPTON. En un equipo ajeno, la CLI deja menos rastro que la aplicación de escritorio."),
            );
        });
    }

    fn software_detail(&self) -> String {
        match &self.startup {
            Startup::NotPortable => tr("Sin manifiesto: fuera de un medio CRYPTON.").into(),
            Startup::Intact(r) => trf(
                "Versión {} · {} archivos · {}",
                &[
                    &r.version
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "?".into()),
                    &r.files_checked,
                    &match &r.signature {
                        SignatureCheck::Verified { .. } => tr("firma verificada"),
                        _ => tr("firma sin comprobar"),
                    },
                ],
            ),
            Startup::Blocked(r) => r
                .problems
                .iter()
                .map(|p| tr_dyn(p))
                .collect::<Vec<_>>()
                .join(" "),
        }
    }

    /// Lo que Guardian puede ver: códigos y cantidades.
    pub(super) fn snapshot(&self) -> guardian::Snapshot<'_> {
        guardian::Snapshot {
            startup: &self.startup,
            platform_declared: self.platform.declared,
            keystore: self.health,
            storage: self.watch.storage,
            trend: self.watch.trend,
            session: self
                .me
                .as_ref()
                .filter(|_| self.active())
                .map(|me| guardian::SessionInfo {
                    role: me.role,
                    key_file: me.key_file,
                    diagnosed: self.diagnostic.is_some(),
                    conversations_damaged: self.mail.conversations_damaged(),
                    groups_damaged: self.mail.groups_damaged(),
                }),
        }
    }

    /// Causas probables según las reglas de Guardian.
    pub(super) fn advice(&self) -> Vec<Advice> {
        guardian::advise(&guardian::observe(&self.snapshot()))
    }

    /// Recomendación con su botón, si CRYPTON puede encargarse.
    fn advice_notice(&mut self, ui: &mut egui::Ui, a: &Advice) {
        let mut go = false;
        theme::notice_with(ui, advice_level(a), tr_dyn(a.cause.text()), |ui| {
            self.advice_detail(ui, a);
            // El motor decide si se puede; aquí solo se ofrece a quien puede.
            if a.action.class() == ActionClass::Software && self.role() != Some(Role::User) {
                go = ui.button(tr("Revisar y aplicar…")).clicked();
            }
        });
        ui.add_space(2.0);
        if go {
            self.prepare(a.action);
        }
    }

    /// Causa, evidencia y acción: nunca solo la conclusión (SC-07).
    pub(super) fn advice_body(&self, ui: &mut egui::Ui, a: &Advice) {
        theme::notice_with(ui, advice_level(a), tr_dyn(a.cause.text()), |ui| {
            self.advice_detail(ui, a)
        });
    }

    fn advice_detail(&self, ui: &mut egui::Ui, a: &Advice) {
        for e in &a.evidence {
            let mut line = tr_dyn(&e.text());
            let names =
                guardian::subjects(*e, &self.startup, &self.accounts, self.revocation.as_ref());
            if !names.is_empty() {
                line = format!("{line} {}", names.join(", "));
            }
            ui.label(RichText::new(format!("• {line}")).color(theme::muted()));
        }
        ui.label(RichText::new(tr_dyn(a.action.text())).color(theme::ink()));
    }
}

fn advice_level(a: &Advice) -> Level {
    match a.severity() {
        Severity::Info => Level::Info,
        Severity::Warning => Level::Warn,
        Severity::Error => Level::Error,
    }
}

pub(super) fn freshness_text(st: &RevocationStatus) -> (Level, String) {
    match st.freshness {
        RevocationFreshness::NotConfigured => (
            Level::Info,
            tr("Solo cuentan los registros firmados por cada titular.").into(),
        ),
        RevocationFreshness::Fresh { age_secs, .. } => (
            Level::Ok,
            trf(
                "Última lista de hace {} días (se avisa a partir de {}).",
                &[&(age_secs / DAY_SECS), &(st.warn_age_secs / DAY_SECS)],
            ),
        ),
        RevocationFreshness::Stale { blocked, .. } => (
            if blocked { Level::Error } else { Level::Warn },
            st.warning(now_unix())
                .map(|w| tr_dyn(&w))
                .unwrap_or_else(|| tr("Obsoleta.").into()),
        ),
    }
}
