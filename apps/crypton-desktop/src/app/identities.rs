//! Identidades (especificación § 4.5): identidad activa, propias y
//! contactos, estado de confianza, aprovisionamiento, rotación y revocación.
//!
//! Se separan los conceptos: la credencial abre la cuenta; la identidad es
//! un par de claves con nombre; la clave privada nunca se muestra ni se
//! exporta desde aquí; el documento público sí se puede compartir.

use crypton_api::{Fingerprint, IdentitySummary, RevocationReason};
use eframe::egui::{self, RichText};

use super::{trust_text, CryptonApp, RevokeDialog, RotateDialog, Target};
use crate::logic::{self, Availability};
use crate::theme::{self, Level};
use crate::worker::Job;

impl CryptonApp {
    pub(super) fn identities_screen(&mut self, ui: &mut egui::Ui) {
        theme::screen_title(
            ui,
            "Identidades",
            "Una identidad es un par de claves con nombre: la pública se comparte, la privada nunca sale del almacén.",
        );
        let admin = self.is_admin();
        let idle = self.idle();
        if self.availability(crate::logic::Section::Identities) == Availability::ReadOnly {
            theme::notice(
                ui,
                Level::Info,
                "Solo consulta: aprovisionar, rotar o revocar identidades e importar contactos corresponde al administrador.",
            );
            ui.add_space(3.0);
        }

        // --- Identidad activa
        let own: Vec<(Fingerprint, String)> = self
            .own_active()
            .iter()
            .map(|i| {
                (
                    i.fingerprint,
                    format!("{} ({})", i.name, i.fingerprint.display_short()),
                )
            })
            .collect();
        theme::card(ui, "Identidad activa", |ui| {
            if own.is_empty() {
                theme::notice(
                    ui,
                    Level::Warn,
                    "No hay identidades propias activas. Sin una no puedes firmar ni recibir contenedores.",
                );
            } else {
                ui.horizontal(|ui| {
                    ui.label("Firma por defecto como:");
                    let mut sel = self.current_identity().map(|i| i.fingerprint);
                    super::pick_identity(ui, "active-identity", &mut sel, &own);
                    if sel != self.active_identity && sel.is_some() {
                        self.active_identity = sel;
                        self.enc.sign_defaulted = false;
                    }
                });
                theme::hint(
                    ui,
                    "Para descifrar se usa automáticamente la identidad a la que va dirigido cada contenedor.",
                );
            }
            if admin {
                ui.add_space(3.0);
                ui.horizontal(|ui| {
                    ui.label("Aprovisionar identidad propia:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.new_identity_name)
                            .hint_text("Nombre visible")
                            .desired_width(200.0),
                    );
                    let name = self.new_identity_name.trim().to_owned();
                    if ui
                        .add_enabled(!name.is_empty() && idle, egui::Button::new("Crear"))
                        .clicked()
                    {
                        if let Some(credential) = self.session_credential() {
                            self.submit(ui.ctx(), Job::CreateIdentity { credential, name });
                        }
                    }
                });
            }
        });
        ui.add_space(4.0);

        // --- Importaciones
        ui.horizontal(|ui| {
            if admin
                && ui
                    .add_enabled(idle, egui::Button::new("Importar contacto…"))
                    .on_hover_text("Documento público (.cid.json) de otra persona")
                    .clicked()
            {
                self.open_dialog(Target::ImportContact, false);
            }
            if ui
                .add_enabled(idle, egui::Button::new("Importar revocación…"))
                .on_hover_text("Registro firmado por la identidad revocada; no exige autenticación")
                .clicked()
            {
                self.open_dialog(Target::ImportRevocation, false);
            }
        });
        ui.add_space(4.0);

        let mut action: Option<(Target, bool)> = None;
        let mut remove: Option<Fingerprint> = None;
        let mut revoke: Option<RevokeDialog> = None;
        let mut rotate: Option<RotateDialog> = None;
        for (title, local) in [("Identidades propias", true), ("Contactos", false)] {
            let list: Vec<IdentitySummary> = self
                .identities
                .iter()
                .filter(|i| i.local == local)
                .cloned()
                .collect();
            theme::card(ui, title, |ui| {
                if list.is_empty() {
                    theme::hint(
                        ui,
                        if local {
                            "Ninguna."
                        } else {
                            "Ningún contacto importado."
                        },
                    );
                    return;
                }
                egui::Grid::new(title)
                    .striped(true)
                    .num_columns(4)
                    .spacing([14.0, 6.0])
                    .show(ui, |ui| {
                        for h in ["Nombre", "Huella", "Confianza", "Acciones"] {
                            ui.label(RichText::new(h).small().strong().color(theme::MUTED));
                        }
                        ui.end_row();
                        for id in &list {
                            ui.vertical(|ui| {
                                ui.label(RichText::new(&id.name).strong());
                                if logic::has_namesake(&self.identities, id) {
                                    ui.label(
                                        RichText::new("⚠ nombre repetido").small().color(theme::WARN),
                                    );
                                }
                            });
                            ui.add(
                                egui::Label::new(
                                    RichText::new(id.fingerprint.to_hex()).monospace().small(),
                                )
                                .selectable(true),
                            )
                            .on_hover_text("Compara la huella completa por un canal de confianza antes de fiarte de un contacto");
                            ui.vertical(|ui| {
                                ui.label(trust_text(&id.trust));
                                if let Some(by) = &id.revoked_by {
                                    ui.label(RichText::new(revoked_by_text(by)).small().color(theme::MUTED));
                                }
                                if let Some(next) = id.successor {
                                    ui.label(
                                        RichText::new(format!("→ sustituida por {}", next.display_short()))
                                            .small()
                                            .color(theme::MUTED),
                                    );
                                }
                                if let Some(prev) = id.predecessor {
                                    ui.label(
                                        RichText::new(format!("✔ sucesora avalada de {}", prev.display_short()))
                                            .small()
                                            .color(theme::OK),
                                    );
                                }
                            });
                            ui.horizontal_wrapped(|ui| {
                                if ui
                                    .small_button("Exportar pública…")
                                    .on_hover_text("Documento público para compartir. No incluye la clave privada")
                                    .clicked()
                                {
                                    action = Some((Target::Export(id.fingerprint), true));
                                }
                                if !admin || !id.trust.is_active() {
                                    if admin && !id.local && ui.small_button("Eliminar").clicked() {
                                        remove = Some(id.fingerprint);
                                    }
                                    return;
                                }
                                if id.local {
                                    if ui
                                        .small_button("Renovar…")
                                        .on_hover_text("Rotación: la sustituye por una identidad nueva avalada por esta (CU-15)")
                                        .clicked()
                                    {
                                        rotate = Some(RotateDialog {
                                            fingerprint: id.fingerprint,
                                            old_name: id.name.clone(),
                                            new_name: id.name.clone(),
                                        });
                                    }
                                    if ui
                                        .small_button("Certificado…")
                                        .on_hover_text("Certificado de revocación anticipado para guardar fuera del equipo")
                                        .clicked()
                                    {
                                        action = Some((Target::RevocationCert(id.fingerprint), true));
                                    }
                                }
                                if ui
                                    .add(egui::Button::new(RichText::new("Revocar…").color(theme::ERR)).small())
                                    .on_hover_text(if id.local {
                                        "Revoca tu identidad con un registro firmado"
                                    } else {
                                        "Revoca el contacto por decisión del administrador"
                                    })
                                    .clicked()
                                {
                                    revoke = Some(RevokeDialog {
                                        fingerprint: id.fingerprint,
                                        name: id.name.clone(),
                                        local: id.local,
                                        reason: RevocationReason::Compromised,
                                        confirm_text: String::new(),
                                    });
                                }
                                if !id.local && ui.small_button("Eliminar").clicked() {
                                    remove = Some(id.fingerprint);
                                }
                            });
                            ui.end_row();
                        }
                    });
            });
            ui.add_space(4.0);
        }
        if let Some((t, save)) = action {
            self.open_dialog(t, save);
        }
        if let Some(fingerprint) = remove {
            if let Some(credential) = self.session_credential() {
                self.submit(
                    ui.ctx(),
                    Job::RemoveContact {
                        credential,
                        fingerprint,
                    },
                );
            }
        }
        if revoke.is_some() {
            self.revoke = revoke;
        }
        if rotate.is_some() {
            self.rotate = rotate;
        }
    }
}

pub(super) fn revoked_by_text(by: &crypton_api::RevokedBy) -> String {
    match by {
        crypton_api::RevokedBy::Authority { fingerprint } => {
            format!(
                "por la autoridad {}…",
                &fingerprint[..16.min(fingerprint.len())]
            )
        }
        crypton_api::RevokedBy::Admin { account } => {
            format!("por el administrador «{account}»")
        }
    }
}
