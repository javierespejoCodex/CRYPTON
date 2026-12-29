//! Inicio (especificación § 5).
//!
//! Inicio separa sistema, sesión, identidad activa, integridad y servicios:
//! no hay un indicador único de «sistema seguro».

use crypton_api::portable::Startup;
use crypton_api::{now_unix, RevocationFreshness};
use eframe::egui::{self, RichText};

use super::{CryptonApp, Section};
use crate::i18n::{self, tr, trf};
use crate::logic::Availability;
use crate::theme::{self, Level};

impl CryptonApp {
    pub(super) fn home_screen(&mut self, ui: &mut egui::Ui) {
        theme::screen_title(
            ui,
            tr("Inicio"),
            tr("Estado de cada componente por separado. Ninguno garantiza que el equipo anfitrión sea seguro."),
        );

        self.home_pending(ui);
        self.plain_card(ui);

        // Accesos directos: solo a las secciones que el rol puede usar.
        let tiles: Vec<(Section, &str)> = [
            (
                Section::Encrypt,
                tr("Crea un contenedor para una o varias identidades"),
            ),
            (
                Section::Decrypt,
                tr("Verifica y abre un contenedor dirigido a ti"),
            ),
            (
                Section::Containers,
                tr("Consulta los datos públicos de un .crp"),
            ),
            (
                Section::Identities,
                tr("Tus identidades y los contactos de confianza"),
            ),
        ]
        .into_iter()
        .filter(|(s, _)| self.availability(*s) != Availability::NotForRole)
        .collect();
        let gap = 8.0;
        let width = theme::tile_width(ui.available_width(), tiles.len(), 190.0, gap);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = egui::vec2(gap, gap);
            for (s, desc) in tiles {
                let title = match self.availability(s) {
                    Availability::ReadOnly => trf("{} (consulta)", &[&s.label()]),
                    _ => s.label().to_owned(),
                };
                if theme::tile(ui, width, s.icon(), &title, desc)
                    .on_hover_text(format!("Ctrl+{}", s.number()))
                    .clicked()
                {
                    self.section = s;
                }
            }
        });
        ui.add_space(8.0);

        let now = now_unix();
        // Un único panel, pero cada componente con su propio estado: no hay
        // un indicador global de «sistema seguro».
        theme::card(ui, tr("Estado"), |ui| {
            theme::kv_grid(ui, "home-status", |ui| {
                let row =
                    |ui: &mut egui::Ui, key: &str, lvl: Level, badge: &str, detail: String| {
                        theme::kv_with(ui, key, |ui, _| {
                            ui.horizontal_wrapped(|ui| {
                                theme::badge(ui, lvl, badge);
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(detail).small().color(theme::ink()),
                                    )
                                    .wrap(),
                                );
                            });
                        });
                    };

                // Sesión
                let (lvl, state) = self.session_status();
                let who = self
                    .me
                    .as_ref()
                    .map(|me| {
                        trf(
                            "cuenta {} · {}{}",
                            &[
                                &me.name,
                                &i18n::role(me.role),
                                &if me.key_file {
                                    tr(" · con archivo de clave")
                                } else {
                                    ""
                                },
                            ],
                        )
                    })
                    .unwrap_or_default();
                row(ui, tr("Sesión"), lvl, &state, who);

                // Identidad activa
                match self.current_identity().cloned() {
                    Some(i) => {
                        let active = matches!(i.trust, crypton_api::TrustState::Active);
                        row(
                            ui,
                            tr("Identidad activa"),
                            if active { Level::Ok } else { Level::Error },
                            &i.name,
                            format!(
                                "{} · {}",
                                i.fingerprint.display_short(),
                                if active {
                                    tr("activa").to_owned()
                                } else {
                                    i18n::trust(&i.trust)
                                }
                            ),
                        )
                    }
                    None if self.has_keys() => row(
                        ui,
                        tr("Identidad activa"),
                        Level::Warn,
                        tr("Ninguna"),
                        tr("No puedes firmar ni recibir contenedores: créala en Identidades.")
                            .into(),
                    ),
                    None => row(
                        ui,
                        tr("Identidad activa"),
                        Level::Info,
                        tr("No aplica"),
                        tr("Tu rol no usa identidades.").into(),
                    ),
                }

                // Software
                let (lvl, text) = self.integrity_status();
                let detail = match &self.startup {
                    Startup::NotPortable => {
                        tr("instalación local: sin manifiesto que comprobar").to_owned()
                    }
                    Startup::Intact(r) => trf(
                        "medio portable · versión {} · {} archivos comprobados",
                        &[
                            &r.version.map(|v| v.to_string()).unwrap_or_default(),
                            &r.files_checked,
                        ],
                    ),
                    Startup::Blocked(_) => String::new(),
                };
                row(ui, tr("Software"), lvl, text, detail);

                // Revocación (condiciona cifrar a contactos, ST-14).
                if let Some(st) = &self.revocation {
                    let (lvl, text) = match st.freshness {
                        RevocationFreshness::NotConfigured => (Level::Info, tr("Sin autoridades")),
                        RevocationFreshness::Fresh { .. } => (Level::Ok, tr("Al día")),
                        RevocationFreshness::Stale { .. } => (Level::Warn, tr("Obsoleta")),
                    };
                    let detail = self
                        .revocation_warning()
                        .unwrap_or_else(|| tr("listas de las autoridades configuradas").into());
                    row(ui, tr("Revocación"), lvl, text, detail);
                }

                // Sistema
                let (lvl, text) = if self.platform.declared {
                    (Level::Ok, tr("Declarada"))
                } else {
                    (Level::Warn, tr("No declarada"))
                };
                row(
                    ui,
                    tr("Sistema"),
                    lvl,
                    text,
                    trf(
                        "{} / {} · perfil {} · última comprobación: {}",
                        &[
                            &self.platform.os,
                            &self.platform.arch,
                            &self.profile.map(|p| p.name()).unwrap_or("—"),
                            &match self.last_check {
                                Some((t, what)) => {
                                    trf("{}, hace {}", &[&tr(what), &ago(now.saturating_sub(t))])
                                }
                                None => tr("ninguna (Guardian)").to_owned(),
                            },
                        ],
                    ),
                );
            });
        });
    }
}

/// «3 min», «2 h»…
pub(super) fn ago(secs: u64) -> String {
    match secs {
        0..=59 => format!("{secs} s"),
        60..=3599 => format!("{} min", secs / 60),
        _ => format!("{} h", secs / 3600),
    }
}
