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
                    .add(theme::primary("Cifrar un archivo").min_size(egui::vec2(180.0, 34.0)))
                    .on_hover_text("Ctrl+2")
                    .clicked()
                {
                    self.section = Section::Encrypt;
                }
                if ui
                    .add(
                        theme::primary("Descifrar un contenedor").min_size(egui::vec2(180.0, 34.0)),
                    )
                    .on_hover_text("Ctrl+3")
                    .clicked()
                {
                    self.section = Section::Decrypt;
                }
            });
            ui.add_space(10.0);
        }

        let now = now_unix();
        ui.columns(2, |cols| {
            // --- Sistema
            theme::card(&mut cols[0], "Sistema", |ui| {
                theme::kv_grid(ui, "home-system", |ui| {
                    theme::kv(
                        ui,
                        "Sistema operativo",
                        format!(
                            "{} / {}{}",
                            self.platform.os,
                            self.platform.arch,
                            if self.platform.declared {
                                ""
                            } else {
                                " (no declarada)"
                            }
                        ),
                    );
                    theme::kv(
                        ui,
                        "Perfil de ejecución",
                        self.profile.map(|p| p.name()).unwrap_or("—").to_owned(),
                    );
                    theme::kv(
                        ui,
                        "Ejecución",
                        if matches!(self.startup, Startup::NotPortable) {
                            "instalación local"
                        } else {
                            "medio portable"
                        },
                    );
                    theme::kv(
                        ui,
                        "Última comprobación",
                        match self.last_check {
                            Some((t, what)) => format!(
                                "{what}, hace {}",
                                ago(now.saturating_sub(t))
                            ),
                            None => "ninguna en esta sesión (Guardian)".into(),
                        },
                    );
                });
            });
            cols[0].add_space(8.0);

            // --- Integridad del software
            let (lvl, text) = self.integrity_status();
            theme::card(&mut cols[0], "Integridad del software", |ui| {
                theme::badge(ui, lvl, text);
                ui.add_space(4.0);
                match &self.startup {
                    Startup::NotPortable => theme::hint(
                        ui,
                        "Fuera de un medio CRYPTON no hay manifiesto que comprobar: la integridad depende de cómo se instaló.",
                    ),
                    Startup::Intact(r) => theme::hint(
                        ui,
                        &format!(
                            "Versión {} · {} archivos comprobados al arrancar.",
                            r.version.map(|v| v.to_string()).unwrap_or_default(),
                            r.files_checked
                        ),
                    ),
                    Startup::Blocked(_) => {}
                }
            });

            // --- Sesión
            let (lvl, state) = self.session_status();
            theme::card(&mut cols[1], "Sesión autenticada", |ui| {
                theme::kv_grid(ui, "home-session", |ui| {
                    ui.label(RichText::new("Estado").color(theme::MUTED));
                    theme::badge(ui, lvl, &state);
                    ui.end_row();
                    if let Some(me) = &self.me {
                        theme::kv(ui, "Cuenta", me.name.clone());
                        theme::kv(ui, "Rol", me.role.to_string());
                        theme::kv(
                            ui,
                            "Segundo factor",
                            if me.key_file {
                                "archivo de clave"
                            } else {
                                "no"
                            },
                        );
                    }
                });
            });
            cols[1].add_space(8.0);

            // --- Identidad activa
            let current = self.current_identity().cloned();
            theme::card(&mut cols[1], "Identidad activa", |ui| match &current {
                Some(i) => {
                    theme::kv_grid(ui, "home-identity", |ui| {
                        theme::kv(ui, "Nombre", i.name.clone());
                        theme::kv(
                            ui,
                            "Huella",
                            RichText::new(i.fingerprint.display_short()).monospace(),
                        );
                        theme::kv(ui, "Estado", super::trust_text(&i.trust));
                    });
                    theme::hint(ui, "Firma por defecto los contenedores que cifras. Se cambia en Identidades.");
                }
                None if self.has_keys() => {
                    theme::notice(
                        ui,
                        Level::Warn,
                        "No hay ninguna identidad propia activa: no puedes firmar ni recibir contenedores.",
                    );
                }
                None => theme::hint(ui, "Tu rol no usa identidades."),
            });
        });

        ui.add_space(8.0);
        theme::card(ui, "Servicios", |ui| {
            egui::Grid::new("home-services")
                .num_columns(3)
                .spacing([16.0, 6.0])
                .show(ui, |ui| {
                    for s in [
                        Section::Encrypt,
                        Section::Decrypt,
                        Section::Containers,
                        Section::Identities,
                        Section::Communications,
                        Section::Guardian,
                    ] {
                        let (lvl, text) = match self.availability(s) {
                            Availability::Available => (Level::Ok, "Disponible".to_owned()),
                            Availability::ReadOnly => (Level::Info, "Solo consulta".to_owned()),
                            Availability::NotForRole => (Level::Info, "No para tu rol".to_owned()),
                            Availability::Future(p) => (Level::Info, format!("{p}: no disponible")),
                        };
                        ui.label(s.label());
                        theme::badge(ui, lvl, &text);
                        ui.label(RichText::new(service_note(s)).small().color(theme::MUTED));
                        ui.end_row();
                    }
                    // Revocación: condiciona cifrar a contactos (ST-14).
                    if let Some(st) = &self.revocation {
                        ui.label("Información de revocación");
                        let (lvl, text) = match st.freshness {
                            RevocationFreshness::NotConfigured => (Level::Info, "Sin autoridades"),
                            RevocationFreshness::Fresh { .. } => (Level::Ok, "Al día"),
                            RevocationFreshness::Stale { .. } => (Level::Warn, "Obsoleta"),
                        };
                        theme::badge(ui, lvl, text);
                        ui.label(
                            RichText::new(self.revocation_warning().unwrap_or_else(|| {
                                "Listas de revocación de las autoridades configuradas.".into()
                            }))
                            .small()
                            .color(theme::MUTED),
                        );
                        ui.end_row();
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
        ui.add_space(8.0);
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

fn service_note(s: Section) -> &'static str {
    match s {
        Section::Encrypt => "Contenedores CRP para una o varias identidades",
        Section::Decrypt => "Solo entrega el contenido si todo verifica",
        Section::Containers => "Metadatos públicos, versión e integridad",
        Section::Identities => "Identidades propias, contactos y confianza",
        Section::Communications => "Mensajería entre identidades (fase 3)",
        Section::Guardian => "Integridad, diagnóstico y recuperación",
        _ => "",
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
