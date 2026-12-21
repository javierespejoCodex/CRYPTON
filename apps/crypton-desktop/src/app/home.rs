//! Inicio (especificación § 5) y Comunicaciones (§ 4.6, fase futura).
//!
//! Inicio separa sistema, sesión, identidad activa, integridad y servicios:
//! no hay un indicador único de «sistema seguro».

use crypton_api::portable::Startup;
use crypton_api::{now_unix, RevocationFreshness};
use eframe::egui::{self, RichText};

use super::{CryptonApp, Section};
use crate::logic::Availability;
use crate::theme::{self, Level};

impl CryptonApp {
    pub(super) fn home_screen(&mut self, ui: &mut egui::Ui) {
        theme::screen_title(
            ui,
            "Inicio",
            "Estado de cada componente por separado. Ninguno garantiza que el equipo anfitrión sea seguro.",
        );

        // Accesos rápidos.
        if self.has_keys() {
            ui.horizontal(|ui| {
                if ui
                    .add(theme::primary("Cifrar un archivo"))
                    .on_hover_text("Ctrl+2")
                    .clicked()
                {
                    self.section = Section::Encrypt;
                }
                if ui
                    .add(theme::primary("Descifrar un contenedor"))
                    .on_hover_text("Ctrl+3")
                    .clicked()
                {
                    self.section = Section::Decrypt;
                }
            });
            ui.add_space(4.0);
        }

        let now = now_unix();
        // Un único panel, pero cada componente con su propio estado: no hay
        // un indicador global de «sistema seguro».
        theme::card(ui, "Estado", |ui| {
            egui::Grid::new("home-status")
                .num_columns(3)
                .spacing([12.0, 4.0])
                .show(ui, |ui| {
                    let row =
                        |ui: &mut egui::Ui, key: &str, lvl: Level, badge: &str, detail: String| {
                            ui.label(RichText::new(key).color(theme::MUTED));
                            theme::badge(ui, lvl, badge);
                            ui.add(
                                egui::Label::new(RichText::new(detail).small().color(theme::INK))
                                    .truncate(),
                            );
                            ui.end_row();
                        };

                    // Sesión
                    let (lvl, state) = self.session_status();
                    let who = self
                        .me
                        .as_ref()
                        .map(|me| {
                            format!(
                                "cuenta {} · {}{}",
                                me.name,
                                me.role,
                                if me.key_file {
                                    " · con archivo de clave"
                                } else {
                                    ""
                                }
                            )
                        })
                        .unwrap_or_default();
                    row(ui, "Sesión", lvl, &state, who);

                    // Identidad activa
                    match self.current_identity().cloned() {
                        Some(i) => {
                            let active = matches!(i.trust, crypton_api::TrustState::Active);
                            row(
                                ui,
                                "Identidad activa",
                                if active { Level::Ok } else { Level::Error },
                                &i.name,
                                format!(
                                    "{} · {}",
                                    i.fingerprint.display_short(),
                                    if active {
                                        "activa".to_owned()
                                    } else {
                                        i.trust.to_string()
                                    }
                                ),
                            )
                        }
                        None if self.has_keys() => row(
                            ui,
                            "Identidad activa",
                            Level::Warn,
                            "Ninguna",
                            "No puedes firmar ni recibir contenedores: créala en Identidades."
                                .into(),
                        ),
                        None => row(
                            ui,
                            "Identidad activa",
                            Level::Info,
                            "No aplica",
                            "Tu rol no usa identidades.".into(),
                        ),
                    }

                    // Software
                    let (lvl, text) = self.integrity_status();
                    let detail = match &self.startup {
                        Startup::NotPortable => {
                            "instalación local: sin manifiesto que comprobar".to_owned()
                        }
                        Startup::Intact(r) => format!(
                            "medio portable · versión {} · {} archivos comprobados",
                            r.version.map(|v| v.to_string()).unwrap_or_default(),
                            r.files_checked
                        ),
                        Startup::Blocked(_) => String::new(),
                    };
                    row(ui, "Software", lvl, text, detail);

                    // Revocación (condiciona cifrar a contactos, ST-14).
                    if let Some(st) = &self.revocation {
                        let (lvl, text) = match st.freshness {
                            RevocationFreshness::NotConfigured => (Level::Info, "Sin autoridades"),
                            RevocationFreshness::Fresh { .. } => (Level::Ok, "Al día"),
                            RevocationFreshness::Stale { .. } => (Level::Warn, "Obsoleta"),
                        };
                        let detail = self
                            .revocation_warning()
                            .unwrap_or_else(|| "listas de las autoridades configuradas".into());
                        row(ui, "Revocación", lvl, text, detail);
                    }

                    // Sistema
                    let (lvl, text) = if self.platform.declared {
                        (Level::Ok, "Declarada")
                    } else {
                        (Level::Warn, "No declarada")
                    };
                    row(
                        ui,
                        "Sistema",
                        lvl,
                        text,
                        format!(
                            "{} / {} · perfil {} · última comprobación: {}",
                            self.platform.os,
                            self.platform.arch,
                            self.profile.map(|p| p.name()).unwrap_or("—"),
                            match self.last_check {
                                Some((t, what)) =>
                                    format!("{what}, hace {}", ago(now.saturating_sub(t))),
                                None => "ninguna (Guardian)".into(),
                            }
                        ),
                    );
                });
        });

        ui.add_space(4.0);
        theme::card(ui, "Servicios", |ui| {
            ui.horizontal_wrapped(|ui| {
                for s in [
                    Section::Encrypt,
                    Section::Decrypt,
                    Section::Containers,
                    Section::Identities,
                    Section::Communications,
                    Section::Guardian,
                ] {
                    let (lvl, text) = match self.availability(s) {
                        Availability::Available => (Level::Ok, s.label().to_owned()),
                        Availability::ReadOnly => {
                            (Level::Info, format!("{} (solo consulta)", s.label()))
                        }
                        Availability::NotForRole => {
                            (Level::Info, format!("{} (no para tu rol)", s.label()))
                        }
                        Availability::Future(p) => (Level::Info, format!("{} ({p})", s.label())),
                    };
                    theme::badge(ui, lvl, &text);
                    ui.add_space(2.0);
                }
            });
        });
    }

    pub(super) fn communications_screen(&mut self, ui: &mut egui::Ui) {
        theme::screen_title(
            ui,
            "Comunicaciones",
            "Intercambio de mensajes entre identidades autorizadas (CRYPTON Communications).",
        );
        theme::notice(
            ui,
            Level::Info,
            "Esta sección pertenece a la fase 3 del plan y todavía no está disponible. No hay ninguna función de mensajería activa en esta versión.",
        );
        ui.add_space(4.0);
        theme::card(ui, "Qué incluirá", |ui| {
            for line in [
                "Identificación y autenticación de destinatarios.",
                "Sesiones y mensajería con confirmación de entrega.",
                "Revocación y funcionamiento sin conexión.",
                "Estudio de HPKE y MLS antes de fijar el protocolo (decisión D-05).",
            ] {
                ui.label(format!("•  {line}"));
            }
            ui.add_space(4.0);
            theme::hint(
                ui,
                "Hoy, para enviar información a otra identidad: cifra el archivo en «Cifrar» y entrega el contenedor .crp por el medio que prefieras.",
            );
        });
    }
}

/// «3 min», «2 h»…
fn ago(secs: u64) -> String {
    match secs {
        0..=59 => format!("{secs} s"),
        60..=3599 => format!("{} min", secs / 60),
        _ => format!("{} h", secs / 3600),
    }
}
