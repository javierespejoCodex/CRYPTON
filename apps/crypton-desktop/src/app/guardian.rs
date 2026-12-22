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
use crate::theme::{self, Level};
use crate::worker::Job;

impl CryptonApp {
    pub(super) fn guardian_screen(&mut self, ui: &mut egui::Ui) {
        theme::screen_title(
            ui,
            "Guardian",
            "Comprobaciones deterministas del software, del almacén y de la revocación.",
        );
        let idle = self.idle();

        // --- Componentes
        theme::card(ui, "Estado de los componentes", |ui| {
            theme::kv_grid(ui, "guardian-components", |ui| {
                let (lvl, text) = self.integrity_status();
                theme::kv_with(ui, "Software", |ui, _| {
                    ui.horizontal_wrapped(|ui| {
                        theme::badge(ui, lvl, text);
                        ui.label(
                            RichText::new(self.software_detail())
                                .small()
                                .color(theme::MUTED),
                        );
                    });
                });

                theme::kv_with(ui, "Sesión", |ui, _| {
                    ui.horizontal_wrapped(|ui| {
                        let (lvl, text) = self.session_status();
                        theme::badge(ui, lvl, &text);
                        ui.label(
                            RichText::new("Se bloquea sola tras 5 minutos sin actividad.")
                                .small()
                                .color(theme::MUTED),
                        );
                    });
                });

                theme::kv_with(ui, "Almacén de claves", |ui, _| {
                    ui.horizontal_wrapped(|ui| {
                        match &self.diagnostic {
                            Some(d) if d.findings.is_empty() => {
                                theme::badge(ui, Level::Ok, "Sin hallazgos")
                            }
                            Some(d) => theme::badge(
                                ui,
                                Level::Warn,
                                &format!("{} hallazgos", d.findings.len()),
                            ),
                            None => theme::badge(ui, Level::Info, "Sin diagnosticar"),
                        }
                        ui.label(
                            RichText::new("Claves selladas con tu credencial")
                                .small()
                                .color(theme::MUTED),
                        )
                        .on_hover_text(self.home.display().to_string());
                    });
                });

                theme::kv_with(ui, "Revocación", |ui, _| {
                    ui.horizontal_wrapped(|ui| match &self.revocation {
                        Some(st) => {
                            let (lvl, text) = freshness_text(st);
                            theme::badge(
                                ui,
                                lvl,
                                match st.freshness {
                                    RevocationFreshness::NotConfigured => "Sin autoridades",
                                    RevocationFreshness::Fresh { .. } => "Al día",
                                    RevocationFreshness::Stale { .. } => "Obsoleta",
                                },
                            );
                            ui.label(RichText::new(text).small().color(theme::MUTED));
                        }
                        None => {
                            theme::badge(ui, Level::Info, "Desconocida");
                            ui.label("");
                        }
                    });
                });

                theme::kv_with(ui, "Plataforma", |ui, _| {
                    ui.horizontal_wrapped(|ui| {
                        if self.platform.declared {
                            theme::badge(ui, Level::Ok, "Declarada");
                        } else {
                            theme::badge(ui, Level::Warn, "No declarada");
                        }
                        ui.label(
                            RichText::new(format!("{} / {}", self.platform.os, self.platform.arch))
                                .small()
                                .color(theme::MUTED),
                        );
                    });
                });
            });
        });
        ui.add_space(4.0);

        // --- Diagnóstico
        theme::card(ui, "Diagnóstico del almacén", |ui| {
            theme::hint(
                ui,
                "Revisa el almacén sin desellar ninguna clave: cuentas bloqueadas, revocación, temporales y eventos recientes.",
            );
            if ui
                .add_enabled(idle, theme::primary("Ejecutar diagnóstico"))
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
                        "Formato",
                        format!("{} · perfil {}", d.keystore_format, d.profile),
                    );
                    theme::kv(
                        ui,
                        "Identidades propias",
                        format!("{} ({} activas)", d.identities_total, d.identities_active),
                    );
                    theme::kv(
                        ui,
                        "Contactos",
                        format!("{} ({} activos)", d.contacts_total, d.contacts_active),
                    );
                    theme::kv(ui, "Cuentas", d.accounts.len().to_string());
                    theme::kv(
                        ui,
                        "Registro",
                        format!(
                            "{} eventos · temporales sin borrar: {}",
                            d.event_log_entries, d.leftover_temp_files
                        ),
                    );
                });
                if d.findings.is_empty() {
                    theme::notice(ui, Level::Ok, "Sin problemas detectados.");
                }
                for f in &d.findings {
                    theme::notice(ui, Level::Warn, f.clone());
                }
                if !d.recent_events.is_empty() {
                    egui::CollapsingHeader::new("Últimos eventos")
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
        theme::card(ui, "Recomendaciones", |ui| {
            theme::hint(
                ui,
                "Generadas por reglas fijas a partir de las comprobaciones anteriores. No son análisis de IA.",
            );
            if recs.is_empty() {
                theme::notice(ui, Level::Ok, "No hay recomendaciones pendientes.");
            }
            for (lvl, text) in &recs {
                theme::notice(ui, *lvl, text.clone());
            }
        });
        ui.add_space(4.0);

        // --- Alertas
        theme::card(ui, "Alertas de esta sesión", |ui| {
            if self.messages.is_empty() {
                theme::hint(ui, "Ninguna.");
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
        theme::card(ui, "Recuperación controlada", |ui| {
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
                            ui.label("Reinstalar el software del medio desde su copia firmada:");
                            theme::path_label(ui, &rec);
                            if ui.button("Reparar el software…").clicked() {
                                self.confirm_repair = true;
                            }
                        }
                        (None, _) => theme::hint(
                            ui,
                            "El medio no tiene copia de recuperación para su versión: repara desde un paquete firmado con la CLI (crypton medium repair).",
                        ),
                        (Some(_), None) => theme::hint(
                            ui,
                            "Esta compilación no incluye la clave de publicación: repara con la CLI indicando --pubkey.",
                        ),
                    }
                }
                None => theme::hint(
                    ui,
                    "Instalación local: la reparación del software se hace reinstalando CRYPTON.",
                ),
            }
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(idle, egui::Button::new("Aplicar lista de revocación…"))
                    .on_hover_text("Lista firmada por una autoridad; no exige autenticación")
                    .clicked()
                {
                    self.open_dialog(Target::ImportList, false);
                }
                if self.is_admin() && ui.button("Copias de seguridad…").clicked() {
                    self.section = Section::Settings;
                }
            });
            theme::hint(
                ui,
                "Para restaurar una copia del almacén, abre CRYPTON en un equipo o carpeta sin almacén y elige «Restaurar una copia» (con la credencial de la copia).",
            );
        });
        ui.add_space(4.0);

        // --- Rastros en este equipo (R13)
        theme::card(ui, "Rastros en este equipo", |ui| {
            ui.label(
                "CRYPTON no guarda en el equipo ni tus archivos, ni sus nombres, ni tu credencial. El sistema sí registra que se ejecutó un programa.",
            );
            if crypton_api::host::gpu_cache_dir().is_some() {
                ui.add_space(3.0);
                theme::hint(
                    ui,
                    "Windows guarda en la caché de la tarjeta gráfica (D3DSCache) la ruta de esta aplicación. Puedes borrar esas entradas; la de la sesión actual está en uso y se vuelve a crear: para borrarla del todo, cierra la aplicación y ejecuta «crypton host clean-gpu-cache».",
                );
                if ui
                    .button("Limpiar la caché de la GPU")
                    .on_hover_text(
                        "Borra solo las entradas de CRYPTON; las de otros programas no se tocan.",
                    )
                    .clicked()
                {
                    let r = crypton_api::host::clean_gpu_cache();
                    let msg = match (r.found, r.in_use) {
                        (0, _) => "No hay entradas de CRYPTON en la caché de la GPU.".to_owned(),
                        (_, 0) => format!("Caché de la GPU: {} entradas de CRYPTON borradas.", r.removed),
                        (_, n) => format!(
                            "Caché de la GPU: {} borradas; {n} en uso por esta sesión (se borra con la aplicación cerrada: crypton host clean-gpu-cache).",
                            r.removed
                        ),
                    };
                    self.push(Level::Info, msg);
                }
            }
            ui.add_space(3.0);
            theme::hint(
                ui,
                "Prefetch y otros registros de Windows no se pueden borrar desde CRYPTON. En un equipo ajeno, la CLI deja menos rastro que la aplicación de escritorio.",
            );
        });
    }

    fn software_detail(&self) -> String {
        match &self.startup {
            Startup::NotPortable => "Sin manifiesto: fuera de un medio CRYPTON.".into(),
            Startup::Intact(r) => format!(
                "Versión {} · {} archivos · {}",
                r.version
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "?".into()),
                r.files_checked,
                match &r.signature {
                    SignatureCheck::Verified { .. } => "firma verificada",
                    _ => "firma sin comprobar",
                }
            ),
            Startup::Blocked(r) => r.problems.join(" "),
        }
    }

    /// Recomendaciones deterministas a partir del estado observado.
    fn recommendations(&self) -> Vec<(Level, String)> {
        let mut out = vec![];
        if let Startup::Intact(r) = &self.startup {
            if !matches!(r.signature, SignatureCheck::Verified { .. }) {
                out.push((
                    Level::Warn,
                    "Usa una compilación con la clave de publicación incluida para comprobar la autenticidad del software.".into(),
                ));
            }
            for w in &r.warnings {
                out.push((Level::Warn, w.clone()));
            }
        }
        if !self.platform.declared {
            out.push((
                Level::Warn,
                "Esta plataforma no está declarada: no hay garantías de funcionamiento.".into(),
            ));
        }
        if let Some(w) = self.revocation_warning() {
            out.push((
                Level::Warn,
                format!("{w} Aplica una lista de revocación reciente."),
            ));
        }
        if self.has_keys() && self.own_active().is_empty() {
            out.push((
                Level::Warn,
                "No tienes ninguna identidad propia activa: pide al administrador que te aprovisione una.".into(),
            ));
        }
        if self.me.as_ref().is_some_and(|m| !m.key_file)
            && !matches!(self.startup, Startup::NotPortable)
        {
            out.push((
                Level::Info,
                "En un medio portable conviene exigir un archivo de clave guardado fuera del medio (Configuración).".into(),
            ));
        }
        if self.diagnostic.is_none() {
            out.push((
                Level::Info,
                "Ejecuta el diagnóstico del almacén al menos una vez por sesión.".into(),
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
                "Solo hay una cuenta de administrador: guarda una copia de seguridad del almacén por si pierdes su credencial.".into(),
            ));
        }
        out
    }
}

pub(super) fn freshness_text(st: &RevocationStatus) -> (Level, String) {
    match st.freshness {
        RevocationFreshness::NotConfigured => (
            Level::Info,
            "Solo cuentan los registros firmados por cada titular.".into(),
        ),
        RevocationFreshness::Fresh { age_secs, .. } => (
            Level::Ok,
            format!(
                "Última lista de hace {} días (máximo {}).",
                age_secs / DAY_SECS,
                st.max_age_secs / DAY_SECS
            ),
        ),
        RevocationFreshness::Stale { .. } => (
            Level::Warn,
            st.warning(now_unix()).unwrap_or_else(|| "Obsoleta.".into()),
        ),
    }
}
