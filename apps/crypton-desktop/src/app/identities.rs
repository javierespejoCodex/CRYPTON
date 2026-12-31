//! Identidades (especificación § 4.5): identidad activa, propias y
//! contactos, estado de confianza, aprovisionamiento, rotación y revocación.
//!
//! Se separan los conceptos: la credencial abre la cuenta; la identidad es
//! un par de claves con nombre; la clave privada nunca se muestra ni se
//! exporta desde aquí; el documento público sí se puede compartir.

use crypton_api::{Fingerprint, IdentitySummary, RevocationReason};
use eframe::egui::{self, RichText};

use super::fingerprint::{unverified_label, FingerprintDialog};
use super::{trust_text, CryptonApp, RevokeDialog, RotateDialog, Target};
use crate::i18n::{tr, trf};
use crate::logic::{self, Availability};
use crate::theme::{self, Level};
use crate::worker::Job;

impl CryptonApp {
    pub(super) fn identities_screen(&mut self, ui: &mut egui::Ui) {
        theme::screen_title(
            ui,
            tr("Identidades"),
            tr("Una identidad es un par de claves con nombre: la pública se comparte, la privada nunca sale del almacén."),
        );
        let admin = self.is_admin();
        let idle = self.idle();
        if self.availability(crate::logic::Section::Identities) == Availability::ReadOnly {
            theme::notice(
                ui,
                Level::Info,
                tr("Solo consulta: aprovisionar, rotar o revocar identidades e importar contactos corresponde al administrador."),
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
        theme::card(ui, tr("Identidad activa"), |ui| {
            if own.is_empty() {
                theme::notice(
                    ui,
                    Level::Warn,
                    tr("No hay identidades propias activas. Sin una no puedes firmar ni recibir contenedores."),
                );
            } else {
                ui.horizontal_wrapped(|ui| {
                    let label = ui.label(tr("Firma por defecto como:")).id;
                    let mut sel = self.current_identity().map(|i| i.fingerprint);
                    super::pick_identity(ui, "active-identity", label, &mut sel, &own);
                    if sel != self.active_identity && sel.is_some() {
                        self.active_identity = sel;
                        self.enc.sign_defaulted = false;
                    }
                });
                theme::hint(
                    ui,
                    tr("Para descifrar se usa automáticamente la identidad a la que va dirigido cada contenedor."),
                );
            }
            if admin {
                ui.add_space(3.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(tr("Aprovisionar identidad propia:"));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.new_identity_name)
                            .hint_text(tr("Nombre visible"))
                            .desired_width(200.0),
                    );
                    let name = self.new_identity_name.trim().to_owned();
                    if ui
                        .add_enabled(!name.is_empty() && idle, egui::Button::new(tr("Crear")))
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
        ui.horizontal_wrapped(|ui| {
            if admin
                && ui
                    .add_enabled(idle, egui::Button::new(tr("Importar contacto…")))
                    .on_hover_text(tr("Documento público (.cid.json) de otra persona o su cambio de identidad (.cambio.json)"))
                    .clicked()
            {
                self.open_dialog(Target::ImportContact, false);
            }
            if ui
                .add_enabled(idle, egui::Button::new(tr("Importar revocación…")))
                .on_hover_text(tr(
                    "Registro firmado por la identidad revocada; no exige autenticación",
                ))
                .clicked()
            {
                self.open_dialog(Target::ImportRevocation, false);
            }
        });
        ui.add_space(4.0);

        let old: Vec<&str> = self
            .own_active()
            .iter()
            .filter(|i| !i.hybrid)
            .map(|i| i.name.as_str())
            .collect();
        if admin && !old.is_empty() {
            theme::notice(
                ui,
                Level::Info,
                trf("Sin clave post-cuántica: {}. Con «Renovar…» la obtiene y se crea un solo archivo que enviar a tus contactos.", &[&old.join(", ")]),
            );
            ui.add_space(4.0);
        }

        let mut action: Option<(Target, bool)> = None;
        let mut show: Option<Fingerprint> = None;
        let mut remove: Option<Fingerprint> = None;
        let mut revoke: Option<RevokeDialog> = None;
        let mut rotate: Option<RotateDialog> = None;
        for (title, local) in [(tr("Identidades propias"), true), (tr("Contactos"), false)] {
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
                            tr("Ninguna.")
                        } else {
                            tr("Ningún contacto importado.")
                        },
                    );
                    return;
                }
                for (n, id) in list.iter().enumerate() {
                    if n > 0 {
                        ui.separator();
                    }
                    // Fila adaptable: nombre y estado, huella completa (que
                    // se parte en varias líneas si no cabe) y acciones.
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(&id.name).strong().color(theme::heading()));
                        ui.label(trust_text(&id.trust));
                        if !id.hybrid && id.trust.is_active() {
                            ui.label(
                                RichText::new(tr("sin clave post-cuántica"))
                                    .small()
                                    .color(theme::muted()),
                            )
                            .on_hover_text(tr("Identidad anterior a la protección post-cuántica. Funciona igual; al rotarla obtiene la clave nueva."));
                        }
                        if !id.verified && id.trust.is_active() {
                            unverified_label(ui);
                        } else if !id.local && id.trust.is_active() {
                            ui.label(
                                RichText::new(tr("✔ huella comprobada"))
                                    .small()
                                    .color(theme::ok()),
                            );
                        }
                        if logic::has_namesake(&self.identities, id) {
                            ui.label(
                                RichText::new(tr("⚠ nombre repetido"))
                                    .small()
                                    .color(theme::warn()),
                            );
                        }
                    });
                    // Entera, bastaría copiarla para «comprobar» al contacto.
                    let to_check = !id.local && !id.verified && id.trust.is_active();
                    let mut hex = id.fingerprint.to_hex();
                    if to_check {
                        hex.truncate(16);
                        hex.push('…');
                    }
                    ui.add(
                        egui::Label::new(
                            RichText::new(hex)
                                .monospace()
                                .small()
                                .color(theme::muted()),
                        )
                        .wrap()
                        .selectable(true),
                    )
                    .on_hover_text(tr("Huella completa: compárala por un canal de confianza antes de fiarte de un contacto"));
                    if let Some(by) = &id.revoked_by {
                        ui.label(
                            RichText::new(revoked_by_text(by))
                                .small()
                                .color(theme::muted()),
                        );
                    }
                    if let Some(next) = id.successor {
                        ui.label(
                            RichText::new(trf("› sustituida por {}", &[&next.display_short()]))
                                .small()
                                .color(theme::muted()),
                        );
                    }
                    if let Some(prev) = id.predecessor {
                        ui.label(
                            RichText::new(trf(
                                "✔ sucesora avalada de {}",
                                &[&prev.display_short()],
                            ))
                            .small()
                            .color(theme::ok()),
                        );
                    }
                    ui.horizontal_wrapped(|ui| {
                            if ui
                                .small_button(tr("Huella…"))
                                .on_hover_text(tr("En palabras y en QR, para compararla con su titular"))
                                .clicked()
                            {
                                show = Some(id.fingerprint);
                            }
                            if ui
                                .small_button(tr("Exportar pública…"))
                                .on_hover_text(tr("Documento público para compartir. No incluye la clave privada"))
                                .clicked()
                            {
                                action = Some((Target::Export(id.fingerprint), true));
                            }
                            if id.local && id.successor.is_some() && ui
                                .small_button(tr("Exportar cambio…"))
                                .on_hover_text(tr("El archivo para tus contactos: la identidad nueva y la firma que la avala"))
                                .clicked()
                            {
                                action = Some((Target::ExportChange(id.fingerprint), true));
                            }
                            if admin && id.local && !id.trust.is_active() && id.trust.can_decrypt() && ui
                                .small_button(tr("Me robaron la clave…"))
                                .on_hover_text(tr("Si después de renovarla descubres que alguien tenía la clave antigua: crea un aviso firmado para tus contactos"))
                                .clicked()
                            {
                                action = Some((Target::RevocationCert(id.fingerprint), true));
                            }
                            if !admin || !id.trust.is_active() {
                                if admin && !id.local && ui.small_button(tr("Eliminar")).clicked() {
                                    remove = Some(id.fingerprint);
                                }
                                return;
                            }
                            if id.local {
                                if ui
                                    .small_button(tr("Renovar…"))
                                    .on_hover_text(tr("Rotación: la sustituye por una identidad nueva avalada por esta"))
                                    .clicked()
                                {
                                    rotate = Some(RotateDialog {
                                        fingerprint: id.fingerprint,
                                        old_name: id.name.clone(),
                                        new_name: id.name.clone(),
                                    });
                                }
                                if ui
                                    .small_button(tr("Certificado…"))
                                    .on_hover_text(tr("Certificado de revocación anticipado para guardar fuera del equipo"))
                                    .clicked()
                                {
                                    action = Some((Target::RevocationCert(id.fingerprint), true));
                                }
                            }
                            if ui
                                .add(egui::Button::new(RichText::new(tr("Revocar…")).color(theme::err())).small())
                                .on_hover_text(if id.local {
                                    tr("Revoca tu identidad con un registro firmado")
                                } else {
                                    tr("Revoca el contacto por decisión del administrador")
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
                            if !id.local && ui.small_button(tr("Eliminar")).clicked() {
                                remove = Some(id.fingerprint);
                            }
                        });
                }
            });
            ui.add_space(4.0);
        }
        if let Some(fp) = show {
            self.fingerprint = Some(FingerprintDialog::new(fp));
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
        crypton_api::RevokedBy::Authority { fingerprint } => trf(
            "por la autoridad {}…",
            &[&&fingerprint[..16.min(fingerprint.len())]],
        ),
        crypton_api::RevokedBy::Admin { account } => trf("por el administrador «{}»", &[&account]),
    }
}
