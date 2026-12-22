//! CRYPTON Guardian (especificación § 4.7): estado de los componentes,
//! diagnóstico, alertas, recomendaciones y recuperación controlada.
//!
//! Todo lo que se muestra sale de comprobaciones deterministas. Las
//! recomendaciones son reglas fijas, no un modelo de IA (el asistente con IA
//! es trabajo futuro y, cuando exista, se distinguirá de estas).

use crypton_api::portable::{self, SignatureCheck, Startup};
use crypton_api::{now_unix, RevocationFreshness, RevocationStatus, DAY_SECS};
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
                            Some(d) if d.findings.is_empty() => {
                                theme::badge(ui, Level::Ok, tr("Sin hallazgos"))
                            }
                            Some(d) => theme::badge(
                                ui,
                                Level::Warn,
                                &trf("{} hallazgos", &[&d.findings.len()]),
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
                if d.findings.is_empty() {
                    theme::notice(ui, Level::Ok, tr("Sin problemas detectados."));
                }
                for f in &d.findings {
                    theme::notice(ui, Level::Warn, tr_dyn(f));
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
        let recs = self.recommendations();
        theme::card(ui, tr("Recomendaciones"), |ui| {
            theme::hint(
                ui,
                tr("Generadas por reglas fijas a partir de las comprobaciones anteriores. No son análisis de IA."),
            );
            if recs.is_empty() {
                theme::notice(ui, Level::Ok, tr("No hay recomendaciones pendientes."));
            }
            for (lvl, text) in &recs {
                theme::notice(ui, *lvl, text.clone());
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
            let root = match &self.startup {
                Startup::Intact(r) | Startup::Blocked(r) => Some(r.root.clone()),
                Startup::NotPortable => None,
            };
            match root {
                Some(root) => {
                    let rec = portable::recovery_package(&root);
                    let key = portable::embedded_release_key();
                    match (rec, key) {
                        (Some(rec), Some(_)) => {
                            ui.label(tr("Reinstalar el software del medio desde su copia firmada:"));
                            theme::path_label(ui, &rec);
                            if ui.button(tr("Reparar el software…")).clicked() {
                                self.confirm_repair = true;
                            }
                        }
                        (None, _) => theme::hint(
                            ui,
                            tr("El medio no tiene copia de recuperación para su versión: repara desde un paquete firmado con la CLI (crypton medium repair)."),
                        ),
                        (Some(_), None) => theme::hint(
                            ui,
                            tr("Esta compilación no incluye la clave de publicación: repara con la CLI indicando --pubkey."),
                        ),
                    }
                }
                None => theme::hint(
                    ui,
                    tr("Instalación local: la reparación del software se hace reinstalando CRYPTON."),
                ),
            }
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

    /// Recomendaciones deterministas a partir del estado observado.
    fn recommendations(&self) -> Vec<(Level, String)> {
        let mut out = vec![];
        if let Startup::Intact(r) = &self.startup {
            if !matches!(r.signature, SignatureCheck::Verified { .. }) {
                out.push((
                    Level::Warn,
                    tr("Usa una compilación con la clave de publicación incluida para comprobar la autenticidad del software.").into(),
                ));
            }
            for w in &r.warnings {
                out.push((Level::Warn, tr_dyn(w)));
            }
        }
        if !self.platform.declared {
            out.push((
                Level::Warn,
                tr("Esta plataforma no está declarada: no hay garantías de funcionamiento.").into(),
            ));
        }
        if let Some(w) = self.revocation_warning() {
            out.push((
                Level::Warn,
                trf("{} Aplica una lista de revocación reciente.", &[&w]),
            ));
        }
        if self.has_keys() && self.own_active().is_empty() {
            out.push((
                Level::Warn,
                tr("No tienes ninguna identidad propia activa: pide al administrador que te aprovisione una.").into(),
            ));
        }
        if self.me.as_ref().is_some_and(|m| !m.key_file)
            && !matches!(self.startup, Startup::NotPortable)
        {
            out.push((
                Level::Info,
                tr("En un medio portable conviene exigir un archivo de clave guardado fuera del medio (Configuración).").into(),
            ));
        }
        if self.diagnostic.is_none() {
            out.push((
                Level::Info,
                tr("Ejecuta el diagnóstico del almacén al menos una vez por sesión.").into(),
            ));
        }
        if self.is_admin()
            && self
                .accounts
                .iter()
                .filter(|a| a.role == crypton_api::Role::Admin)
                .count()
                < 2
        {
            out.push((
                Level::Info,
                tr("Solo hay una cuenta de administrador: guarda una copia de seguridad del almacén por si pierdes su credencial.").into(),
            ));
        }
        out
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
