//! Grupos de la sección Mensajes (ADR-0022): una copia cifrada para cada
//! miembro. No son los grupos de destinatarios de Cifrar.
//!
//! La lista que trae un mensaje se compara con la de aquí y se enseña; solo se
//! adopta si se pide.

use std::collections::BTreeSet;
use std::path::PathBuf;

use crypton_api::{
    Fingerprint, GroupEdit, GroupInfo, GroupPerson, GroupReport, GroupStatus, GroupSummary, Secret,
};
use eframe::egui::{self, RichText};

use super::messages::{deleted_contact, editor, with_fingerprint};
use super::{clear, CryptonApp, Target};
use crate::i18n::{tr, tr_dyn, trf};
use crate::mail::Action;
use crate::theme::{self, Level};

/// Grupo que se está creando (`id` vacío) o cambiando.
#[derive(Debug, Default)]
pub(super) struct GroupForm {
    id: Option<String>,
    pub name: String,
    pub members: BTreeSet<Fingerprint>,
}

impl GroupForm {
    pub fn edit(g: &GroupSummary) -> Self {
        Self {
            id: Some(g.id.clone()),
            name: g.name.clone(),
            members: g.members.iter().map(|m| m.person.fingerprint).collect(),
        }
    }
}

fn who(p: &GroupPerson) -> String {
    p.identity.as_ref().map_or_else(
        || {
            trf(
                "alguien que no conoces ({})",
                &[&p.fingerprint.display_short()],
            )
        },
        with_fingerprint,
    )
}

fn list(people: &[GroupPerson]) -> String {
    people.iter().map(who).collect::<Vec<_>>().join(", ")
}

/// En bloques de 8, para compararlo sin perderse.
fn spaced(code: &str) -> String {
    let blocks: Vec<_> = code
        .as_bytes()
        .chunks(8)
        .map(String::from_utf8_lossy)
        .collect();
    blocks.join(" ")
}

/// Qué archivo es para quién y, si es un mensaje, su código.
pub(super) fn report_text(r: &GroupReport) -> (Level, String) {
    let mut lines = vec![trf(
        "Archivos para el grupo «{}». Entrega a cada uno el suyo: los demás no pueden abrirlo.",
        &[&r.group],
    )];
    for s in &r.sent {
        lines.push(format!("• {}: {}", s.peer.name, s.output.display()));
    }
    if let Some(code) = &r.code {
        lines.push(trf("Código del mensaje: {}", &[&spaced(code)]));
    }
    for (name, why) in &r.failed {
        lines.push(trf("Sin archivo para {}: {}", &[name, &tr_dyn(why)]));
    }
    let level = if r.failed.is_empty() {
        super::warn_if(Level::Ok, &r.warnings)
    } else {
        Level::Warn
    };
    let warnings = super::warnings_text(&r.warnings);
    (level, format!("{}{warnings}", lines.join("\n")))
}

/// El grupo de un mensaje recibido. `true` si se pide adoptar su lista.
pub(super) fn info(ui: &mut egui::Ui, g: &GroupInfo, idle: bool) -> bool {
    theme::kv_grid(ui, "mail-group", |ui| {
        theme::kv(ui, tr("Grupo"), RichText::new(&g.name).strong());
        theme::kv(ui, tr("Lo reciben"), list(&g.members));
        theme::kv(ui, tr("Código"), RichText::new(spaced(&g.code)).monospace());
    });
    theme::hint(
        ui,
        tr("Si a otro miembro le sale otro código, no habéis recibido lo mismo."),
    );
    match &g.status {
        GroupStatus::Same => return false,
        GroupStatus::New => theme::notice(ui, Level::Info, tr("Todavía no tienes este grupo.")),
        GroupStatus::Differs {
            name_here,
            extra,
            missing,
            outsider,
        } => {
            let mut lines = vec![tr("Este mensaje no coincide con tu grupo:").to_owned()];
            if *outsider {
                lines.push(tr("Quien escribe no está en tu lista.").to_owned());
            }
            if let Some(n) = name_here {
                lines.push(trf("Aquí se llama «{}».", &[n]));
            }
            if !extra.is_empty() {
                lines.push(trf(
                    "Lo reciben y no están en tu lista: {}.",
                    &[&list(extra)],
                ));
            }
            if !missing.is_empty() {
                lines.push(trf(
                    "Están en tu lista y no lo reciben: {}.",
                    &[&list(missing)],
                ));
            }
            theme::notice(ui, Level::Warn, lines.join("\n"));
        }
    }
    let new = g.status == GroupStatus::New;
    let label = if new {
        tr("Añadir este grupo")
    } else {
        tr("Adoptar esta lista")
    };
    ui.add_enabled(idle, egui::Button::new(label))
        .on_hover_text(tr(
            "Tus próximos mensajes al grupo irán a estas personas, y a nadie más.",
        ))
        .clicked()
}

impl CryptonApp {
    /// El grupo elegido para escribir, si sigue existiendo.
    pub(super) fn chosen_group(&self) -> Option<&GroupSummary> {
        let id = self.mail.group.as_ref()?;
        self.mail.groups().iter().find(|g| g.id == *id)
    }

    /// Escribir al grupo elegido.
    pub(super) fn write_to_group_card(&mut self, ui: &mut egui::Ui, g: &GroupSummary) {
        let idle = self.idle();
        let (mut send, mut attach, mut back, mut cards) = (false, false, false, false);
        theme::card(ui, tr("Escribir"), |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(tr("Al grupo:"));
                ui.label(RichText::new(&g.name).strong().color(theme::heading()));
                back = ui.small_button(tr("Escribir a un contacto")).clicked();
            });
            let people: Vec<_> = g.members.iter().map(|m| who(&m.person)).collect();
            theme::hint(ui, &trf("Lo recibirán: {}.", &[&people.join(", ")]));
            let blocked: Vec<_> = g
                .members
                .iter()
                .filter(|m| m.messages_left == 0)
                .map(|m| who(&m.person))
                .collect();
            let unverified: Vec<_> = g
                .members
                .iter()
                .filter_map(|m| m.person.identity.as_ref())
                .filter(|i| !i.verified)
                .map(|i| format!("«{}»", i.name))
                .collect();
            if !unverified.is_empty() {
                theme::notice(
                    ui,
                    Level::Warn,
                    trf("No consta que hayas comprobado con su titular la huella de {}. Hazlo desde Identidades, con «Huella…».", &[&unverified.join(", ")]),
                );
            }
            if blocked.is_empty() {
                let left = g.members.iter().map(|m| m.messages_left).min();
                (send, attach) = editor(
                    ui,
                    idle,
                    &mut self.mail.text,
                    &mut self.mail.attachments,
                    tr("Cifrar y elegir carpeta…"),
                    &trf(
                        "Puedes enviar {} hasta que respondan.",
                        &[&left.unwrap_or(0)],
                    ),
                );
            } else {
                theme::notice(
                    ui,
                    Level::Warn,
                    trf("Se envía a todos o a nadie, y ahora no puedes escribir a: {}. Pídeles una tarjeta o su nueva identidad, o quítalos del grupo.", &[&blocked.join(", ")]),
                );
            }
            ui.add_space(4.0);
            ui.separator();
            cards = ui
                .add_enabled(idle, egui::Button::new(tr("Crear tarjetas…")))
                .on_hover_text(tr("Una para cada miembro, para que puedan escribirte."))
                .clicked();
        });
        ui.add_space(4.0);
        if back {
            self.mail.group = None;
        }
        if attach {
            self.target = Some(Target::MailAttach);
            self.dialog.pick_multiple();
        } else if send || cards {
            self.target = Some(Target::MailGroupDir { cards });
            self.dialog.pick_directory();
        }
    }

    /// El usuario ya ha elegido la carpeta de los archivos.
    pub(super) fn send_to_group(&mut self, ctx: &egui::Context, cards: bool, dir: PathBuf) {
        let Some(id) = self.chosen_group().map(|g| g.id.clone()) else {
            return;
        };
        self.mail.result = None;
        let action = if cards {
            Action::GroupCards { id, dir }
        } else {
            Action::GroupSend {
                id,
                text: Secret::new(self.mail.text.clone()),
                attachments: self.mail.attachments.clone(),
                dir,
            }
        };
        self.mail(ctx, action);
    }

    pub(super) fn groups_card(&mut self, ui: &mut egui::Ui) {
        if !self.mail.listed() {
            return;
        }
        let idle = self.idle();
        let mut action = None;
        theme::card(ui, tr("Grupos de conversación"), |ui| {
            if self.mail.groups_damaged() {
                theme::notice(
                    ui,
                    Level::Error,
                    tr("Tus grupos guardados están dañados y no se pueden abrir."),
                );
                return;
            }
            let groups = self.mail.groups().to_vec();
            if groups.is_empty() {
                theme::hint(ui, tr("Ninguno todavía. Un mensaje a un grupo son varios archivos: uno cifrado para cada miembro."));
            }
            for (n, g) in groups.iter().enumerate() {
                if n > 0 {
                    ui.separator();
                }
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::Label::new(RichText::new(&g.name).strong().color(theme::heading()))
                            .wrap(),
                    );
                    if ui.small_button(tr("Escribir al grupo")).clicked() {
                        self.mail.group = Some(g.id.clone());
                    }
                    if ui.small_button(tr("Cambiar…")).clicked() {
                        self.mail.forget_group = None;
                        self.mail.group_form = Some(GroupForm::edit(g));
                    }
                    if ui.small_button(tr("Olvidar…")).clicked() {
                        self.mail.forget_group = Some(g.id.clone());
                    }
                });
                if let Some(me) =
                    g.me.identity
                        .as_ref()
                        .filter(|_| self.own_active().len() > 1)
                {
                    theme::hint(ui, &trf("Con tu identidad {}", &[&with_fingerprint(me)]));
                }
                for m in &g.members {
                    let note = match (&m.person.identity, m.messages_left) {
                        (None, _) => tr("importa su documento en Identidades").to_owned(),
                        (_, 0) => tr("no puedes escribirle: falta una tarjeta suya").to_owned(),
                        (_, n) => trf("puedes enviarle {}", &[&n]),
                    };
                    ui.add(egui::Label::new(format!("• {} · {note}", who(&m.person))).wrap());
                }
                if self.mail.forget_group.as_ref() == Some(&g.id) {
                    theme::notice(
                        ui,
                        Level::Warn,
                        tr("Se olvida solo aquí: no se avisa a nadie y pueden seguir enviándote mensajes. Las conversaciones no se borran."),
                    );
                    ui.horizontal_wrapped(|ui| {
                        if ui
                            .add_enabled(idle, theme::danger(tr("Olvidar grupo")))
                            .clicked()
                        {
                            action = Some(Action::GroupForget { id: g.id.clone() });
                        }
                        if ui.button(tr("Cancelar")).clicked() {
                            self.mail.forget_group = None;
                        }
                    });
                }
            }
            ui.add_space(4.0);
            if self.mail.group_form.is_some() {
                ui.separator();
                action = self.group_form(ui, idle).or(action.take());
            } else if ui.button(tr("Nuevo grupo…")).clicked() {
                self.mail.group_form = Some(GroupForm::default());
            }
        });
        ui.add_space(4.0);
        if let Some(a) = action {
            self.mail.result = None;
            self.mail(ui.ctx(), a);
        }
    }

    fn group_form(&mut self, ui: &mut egui::Ui, idle: bool) -> Option<Action> {
        let form = self.mail.group_form.as_mut()?;
        let title = if form.id.is_some() {
            tr("Cambiar grupo")
        } else {
            tr("Nuevo grupo")
        };
        ui.label(RichText::new(title).strong());
        ui.horizontal_wrapped(|ui| {
            let label = ui.label(tr("Nombre del grupo:")).id;
            ui.text_edit_singleline(&mut form.name).labelled_by(label);
        });
        // Los contactos y, además, los miembros que no se conocen.
        let mut people: Vec<(Fingerprint, String)> = self
            .identities
            .iter()
            .filter(|i| !i.local && i.trust.is_active() && i.hybrid)
            .map(|i| (i.fingerprint, with_fingerprint(i)))
            .collect();
        for m in &form.members {
            if !people.iter().any(|(f, _)| f == m) {
                let known = self.identities.iter().find(|i| i.fingerprint == *m);
                people.push((
                    *m,
                    known.map_or_else(|| deleted_contact(m), with_fingerprint),
                ));
            }
        }
        if people.is_empty() {
            theme::hint(
                ui,
                tr("Todavía no tienes contactos: importa uno en Identidades."),
            );
        }
        for (fp, name) in &people {
            let mut on = form.members.contains(fp);
            if ui.checkbox(&mut on, name).changed() {
                if on {
                    form.members.insert(*fp);
                } else {
                    form.members.remove(fp);
                }
            }
        }
        theme::hint(
            ui,
            tr("El cambio es solo tuyo: los demás lo verán en tu siguiente mensaje y decidirán si hacen lo mismo."),
        );
        let (mut save, mut cancel) = (false, false);
        ui.horizontal_wrapped(|ui| {
            let ready = !form.name.trim().is_empty() && !form.members.is_empty();
            save = ui
                .add_enabled(ready && idle, theme::primary(tr("Guardar grupo")))
                .clicked();
            cancel = ui.button(tr("Cancelar")).clicked();
        });
        let action = save.then(|| self.group_action()).flatten();
        if cancel {
            self.mail.group_form = None;
        }
        action
    }

    /// Crear, o cambiar solo lo que difiere de lo guardado.
    pub(super) fn group_action(&self) -> Option<Action> {
        let form = self.mail.group_form.as_ref()?;
        let Some(id) = &form.id else {
            return Some(Action::GroupCreate {
                me: self.mail.me?,
                name: form.name.clone(),
                members: form.members.iter().map(Fingerprint::to_hex).collect(),
            });
        };
        let g = self.mail.groups().iter().find(|g| g.id == *id)?;
        let before: BTreeSet<_> = g.members.iter().map(|m| m.person.fingerprint).collect();
        let hex = |f: &Fingerprint| f.to_hex();
        Some(Action::GroupEdit {
            id: id.clone(),
            edit: GroupEdit {
                name: (form.name.trim() != g.name).then(|| form.name.clone()),
                add: form.members.difference(&before).map(hex).collect(),
                remove: before.difference(&form.members).map(hex).collect(),
            },
        })
    }

    pub(super) fn group_saved(&mut self, g: &GroupSummary) -> (Level, String) {
        self.mail.group_form = None;
        (Level::Ok, trf("Grupo «{}» guardado.", &[&g.name]))
    }

    pub(super) fn clear_draft(&mut self) {
        clear(&mut self.mail.text);
        self.mail.attachments.clear();
        self.mail.wipe_editor = true;
    }
}
