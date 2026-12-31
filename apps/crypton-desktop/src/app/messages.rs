//! Mensajes (etapa 3, ADR-0020 y 0021): conversar con un contacto
//! intercambiando archivos.
//!
//! El texto que se escribe no se guarda en ningún sitio y el recibido está
//! oculto hasta pedirlo; ninguno se puede copiar desde aquí. Al bloquear la
//! sesión desaparecen los dos.

use std::path::PathBuf;

use crypton_api::{
    now_unix, ConversationState, Conversations, Fingerprint, GroupStatus, GroupSummary,
    IdentitySummary, MessageReceived, MessageView, Secret, DAY_SECS,
};
use eframe::egui::{self, RichText};

use super::dialogs::modal;
use super::mail_groups::{self, GroupForm};
use super::{clear, pick_identity, CryptonApp, Section, Target};
use crate::i18n::{tr, tr_dyn, trf};
use crate::logic;
use crate::mail::{Action, Envelope, MailDone};
use crate::theme::{self, Level};
use crate::worker::Job;

/// Lo que se va a guardar con el diálogo de archivos abierto.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Pending {
    Card,
    Text,
    Ack,
    Notice,
    Close,
}

/// Mensaje abierto.
#[derive(Debug)]
struct Open {
    view: MessageView,
    /// El texto, con los caracteres engañosos a la vista.
    shown: Secret<String>,
    /// Lo que lo acompaña: confirmaciones, mensajes que faltan, avisos.
    notes: Vec<(Level, String)>,
    revealed: bool,
}

#[derive(Default)]
pub(super) struct MailForm {
    list: Option<Conversations>,
    /// La lista no refleja lo último: hay que volver a pedirla.
    pub stale: bool,
    loading: bool,
    /// Ha cambiado algún grupo: hay que volver a comparar el mensaje abierto.
    reread: bool,
    /// Elegir la identidad propia a la que iba lo que se acaba de recibir.
    follow: bool,
    pub me: Option<Fingerprint>,
    pub peer: Option<Fingerprint>,
    pub text: String,
    pub attachments: Vec<PathBuf>,
    /// Grupo al que se escribe, en lugar de a `peer`.
    pub group: Option<String>,
    pub group_form: Option<GroupForm>,
    /// Confirmación abierta para olvidar este grupo.
    pub forget_group: Option<String>,
    /// Documento que enviar como aviso.
    notice: Option<PathBuf>,
    open: Option<Open>,
    /// Mensaje (y adjunto) que se va a guardar con el diálogo abierto.
    saving: Option<(String, usize)>,
    /// Resultado de lo último que se hizo aquí.
    pub result: Option<(Level, String)>,
    /// Confirmación abierta para borrar las conversaciones dañadas.
    discard: bool,
    /// Confirmación abierta: cerrar (`true`) o borrar la conversación.
    confirm: Option<bool>,
    /// Hay que borrar el historial de deshacer del editor.
    pub wipe_editor: bool,
}

/// Cuántos mensajes faltan. Los huecos más antiguos dejan de contarse.
fn missing_count(n: u64) -> String {
    if n >= crypton_api::MISSING_AT_LEAST {
        trf("al menos {}", &[&n])
    } else {
        n.to_string()
    }
}

impl std::fmt::Debug for MailForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MailForm([REDACTED])")
    }
}

impl MailForm {
    pub fn new() -> Self {
        Self {
            stale: true,
            ..Self::default()
        }
    }

    /// Al bloquear: fuera el texto, los mensajes y con quién se habla.
    pub fn lock(&mut self) {
        clear(&mut self.text);
        *self = Self {
            wipe_editor: true,
            ..Self::new()
        };
    }

    pub fn fail(&mut self, why: String) {
        self.result = Some((Level::Error, why));
        // Puede haber cambiado algo antes del fallo (claves caducadas…). Si lo
        // que falla es la propia lista, no se insiste: hay un botón.
        self.stale = !std::mem::take(&mut self.loading);
    }

    pub fn note(&mut self, note: String) {
        self.result = Some((Level::Ok, note));
        self.stale = true;
    }

    pub fn attach(&mut self, paths: Vec<PathBuf>) {
        for p in paths {
            if p.is_file() && !self.attachments.contains(&p) {
                self.attachments.push(p);
            }
        }
    }

    pub fn listed(&self) -> bool {
        self.list.is_some()
    }

    pub fn groups(&self) -> &[GroupSummary] {
        self.list.as_ref().map_or(&[], |l| &l.groups)
    }

    pub fn conversations_damaged(&self) -> usize {
        self.list.as_ref().map_or(0, |l| l.damaged)
    }

    pub fn groups_damaged(&self) -> bool {
        self.list.as_ref().is_some_and(|l| l.groups_damaged)
    }

    pub fn close_dialog(&mut self) {
        self.confirm = None;
    }
}

pub(super) fn editor_id() -> egui::Id {
    egui::Id::unique("crypton-message-editor")
}

impl CryptonApp {
    /// Borra lo que los editores guardan para poder deshacer. No necesita que la
    /// ventana se dibuje: puede estar minimizada.
    pub(super) fn wipe_editors(&mut self, ctx: &egui::Context) {
        if std::mem::take(&mut self.mail.wipe_editor) {
            ctx.data_mut(|d| d.remove::<egui::text_edit::TextEditState>(editor_id()));
        }
        if std::mem::take(&mut self.wipe_note) {
            let id = super::encrypt::note_id();
            ctx.data_mut(|d| d.remove::<egui::text_edit::TextEditState>(id));
        }
    }

    /// En cada fotograma, también fuera de esta sección: el editor guarda en la
    /// memoria de la interfaz lo escrito, para poder deshacer.
    pub(super) fn mail_housekeeping(&mut self, ctx: &egui::Context) {
        self.wipe_editors(ctx);
        if self.section != Section::Decrypt {
            self.close_text();
        }
        let messages = self.active() && self.section == Section::Messages;
        if !messages {
            // Al volver se pide otra vez: la CLI puede haber recibido mensajes.
            self.mail.stale = true;
            self.mail.reread = true;
        }
        // Windows no incluye la ventana en capturas, grabaciones ni pantallas
        // compartidas. En Linux no hay equivalente. Se puede permitir, salvo donde
        // hay textos privados.
        let private = !self.prefs.allow_captures || self.private_text();
        if private != self.capture_blocked {
            self.capture_blocked = private;
            ctx.send_viewport_cmd(egui::ViewportCommand::ContentProtected(private));
        }
    }

    pub(super) fn mail(&mut self, ctx: &egui::Context, action: Action) {
        if !self.idle() {
            return;
        }
        self.mail.reread |= matches!(
            action,
            Action::GroupCreate { .. }
                | Action::GroupEdit { .. }
                | Action::GroupAdopt { .. }
                | Action::GroupForget { .. }
        );
        if let Some(credential) = self.session_credential() {
            self.submit_from(ctx, Section::Messages, Job::Mail { credential, action });
        }
    }

    pub(super) fn receive_file(&mut self, ctx: &egui::Context, input: PathBuf) {
        self.section = Section::Messages;
        self.mail.result = None;
        self.mail(ctx, Action::Receive { input });
    }

    /// El usuario ya ha elegido dónde guardar el archivo.
    pub(super) fn send_pending(&mut self, ctx: &egui::Context, what: Pending, output: PathBuf) {
        let (Some(me), Some(peer)) = (self.mail.me, self.mail.peer) else {
            return;
        };
        let to = Envelope { me, peer, output };
        self.mail.result = None;
        let action = match what {
            Pending::Card => Action::Card(to),
            Pending::Text => Action::Send {
                to,
                text: Secret::new(self.mail.text.clone()),
                attachments: self.mail.attachments.clone(),
            },
            Pending::Ack => Action::Ack(to),
            Pending::Close => Action::Close(to),
            Pending::Notice => match self.mail.notice.take() {
                Some(file) => Action::Notice { to, file },
                None => return,
            },
        };
        self.mail(ctx, action);
    }

    pub(super) fn save_attachment(&mut self, ctx: &egui::Context, output: PathBuf) {
        if let Some((id, index)) = self.mail.saving.take() {
            self.mail(ctx, Action::SaveAttachment { id, index, output });
        }
    }

    pub(super) fn save_again(&mut self, ctx: &egui::Context, output: PathBuf) {
        if let Some((id, _)) = self.mail.saving.take() {
            self.mail(ctx, Action::Resend { id, output });
        }
    }

    pub(super) fn notice_picked(&mut self, file: PathBuf) {
        self.mail.notice = Some(file);
        self.save_mail_as(Target::MailOut(Pending::Notice), tr("aviso.crp"));
    }

    fn save_mail_as(&mut self, target: Target, name: &str) {
        self.target = Some(target);
        let usual = std::mem::replace(
            &mut self.dialog.config_mut().default_file_name,
            name.to_owned(),
        );
        self.dialog.save_file();
        self.dialog.config_mut().default_file_name = usual;
    }

    pub(super) fn handle_mail(&mut self, done: MailDone) {
        let m = &mut self.mail;
        m.stale = !matches!(done, MailDone::Listed(_) | MailDone::Opened(_));
        let (level, note) = match done {
            MailDone::Listed(list) => {
                if std::mem::take(&mut m.follow) {
                    let mut with = list
                        .list
                        .iter()
                        .filter(|x| Some(x.peer_fingerprint) == m.peer);
                    if let (Some(x), None) = (with.next(), with.next()) {
                        m.me = Some(x.me_fingerprint);
                    }
                }
                m.list = Some(list);
                m.loading = false;
                return;
            }
            MailDone::Opened(view) => {
                let same = m.open.take().filter(|o| o.view.id == view.id);
                let (notes, revealed) = same.map_or((vec![], false), |o| (o.notes, o.revealed));
                m.open = Some(Open {
                    shown: logic::visible(view.text.expose()),
                    view,
                    notes,
                    revealed,
                });
                return;
            }
            MailDone::Created { report, note, text } => {
                if text {
                    self.clear_draft();
                }
                let warnings = super::warnings_text(&report.warnings);
                let level = super::warn_if(Level::Ok, &report.warnings);
                (
                    level,
                    format!(
                        "{note}\n{}{warnings}",
                        tr("Entrégaselo por el medio que prefieras.")
                    ),
                )
            }
            MailDone::Received(r) => match m.received(r) {
                Some(shown) => shown,
                None => return,
            },
            MailDone::Kept { id, keep } => {
                if let Some(o) = m.open.as_mut().filter(|o| o.view.id == id) {
                    o.view.kept = keep;
                }
                let note = if keep {
                    tr("El mensaje se conserva, sellado en tu almacén.")
                } else {
                    tr("El mensaje ya no está marcado para conservarlo.")
                };
                (Level::Ok, note.to_owned())
            }
            MailDone::Deleted { id } => {
                if m.open.as_ref().is_some_and(|o| o.view.id == id) {
                    m.open = None;
                }
                (Level::Ok, tr("Mensaje borrado.").to_owned())
            }
            MailDone::GroupCreated { report, text } => {
                if text {
                    self.clear_draft();
                }
                mail_groups::report_text(&report)
            }
            MailDone::GroupSaved(g) => self.group_saved(&g),
            MailDone::Note(note) => (Level::Ok, note),
            MailDone::AttachmentSaved(p) => (
                Level::Ok,
                trf("Adjunto guardado sin cifrar en {}", &[&p.display()]),
            ),
        };
        self.mail.result = Some((level, note));
    }

    // ------------------------------------------------------------- pantalla

    pub(super) fn messages_screen(&mut self, ui: &mut egui::Ui) {
        theme::screen_title(
            ui,
            tr("Mensajes"),
            tr("Conversaciones en archivos que os intercambiáis. CRYPTON no se conecta a ninguna red."),
        );
        if self.mail.stale && self.idle() {
            self.mail.stale = false;
            self.mail.loading = true;
            self.mail(ui.ctx(), Action::List);
        }
        if self.mail.reread && self.idle() {
            self.mail.reread = false;
            if let Some(id) = self.mail.open.as_ref().map(|o| o.view.id.clone()) {
                self.mail(ui.ctx(), Action::Read { id });
            }
        }
        if let Some((level, text)) = &self.mail.result {
            theme::notice(ui, *level, text.clone());
            ui.add_space(3.0);
        }

        let own: Vec<(Fingerprint, String)> = self
            .own_active()
            .iter()
            .filter(|i| i.hybrid)
            .map(|i| (i.fingerprint, with_fingerprint(i)))
            .collect();
        if own.is_empty() {
            theme::notice(
                ui,
                Level::Warn,
                tr("Para usar mensajes necesitas una identidad activa con clave post-cuántica: créala o renuévala en Identidades."),
            );
            return;
        }
        if !self.mail.me.is_some_and(|m| own.iter().any(|o| o.0 == m)) {
            let current = self.current_identity().map(|i| i.fingerprint);
            self.mail.me = current
                .filter(|c| own.iter().any(|o| o.0 == *c))
                .or(Some(own[0].0));
        }

        theme::card(ui, tr("Archivo recibido"), |ui| {
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(self.idle(), theme::primary(tr("Abrir archivo recibido…")))
                    .clicked()
                {
                    self.open_dialog(Target::MailIn, false);
                }
                theme::hint(
                    ui,
                    tr("Un mensaje o una tarjeta. También puedes arrastrarlo aquí."),
                );
            });
        });
        ui.add_space(4.0);
        self.open_message_card(ui);
        match self.chosen_group().cloned() {
            Some(g) => self.write_to_group_card(ui, &g),
            None => self.conversation_card(ui, &own),
        }
        self.groups_card(ui);
        self.conversations_card(ui);
        theme::hint(
            ui,
            tr("Quien controle este equipo puede ver lo que escribes y lees en él. En Windows, esta sección no aparece en las capturas de pantalla."),
        );
    }

    /// El mensaje abierto, con el texto oculto hasta pedirlo.
    fn open_message_card(&mut self, ui: &mut egui::Ui) {
        let idle = self.idle();
        let Some(open) = &mut self.mail.open else {
            return;
        };
        let mut action = None;
        let mut save = None;
        let mut hide = false;
        let mut reply = None;
        theme::card(ui, tr("Mensaje abierto"), |ui| {
            let v = &open.view;
            let from = v
                .from
                .as_ref()
                .map_or_else(|| deleted_contact(&v.from_fingerprint), with_fingerprint);
            theme::kv_grid(ui, "mail-open", |ui| {
                theme::kv(ui, tr("De"), RichText::new(from).strong());
                theme::kv(
                    ui,
                    tr("Escrito"),
                    trf("{} · mensaje n.º {}", &[&ago(v.created_unix), &v.counter]),
                );
            });
            if let Some(g) = &v.group {
                if mail_groups::info(ui, g, idle) {
                    action = Some(Action::GroupAdopt { id: v.id.clone() });
                }
                if g.status != GroupStatus::New && ui.button(tr("Responder al grupo")).clicked() {
                    reply = Some(g.id.clone());
                }
            }
            for (level, note) in &open.notes {
                theme::notice(ui, *level, note.clone());
            }
            if !v.text.expose().is_empty() {
                if open.revealed {
                    egui::Frame::new()
                        .fill(theme::paper())
                        .stroke(egui::Stroke::new(1.0, theme::line()))
                        .corner_radius(egui::CornerRadius::same(3))
                        .inner_margin(egui::Margin::symmetric(8, 6))
                        .show(ui, |ui| {
                            egui::ScrollArea::vertical()
                                .id_salt("mail-text")
                                .max_height(320.0)
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    // Sin selección: no pasa al portapapeles.
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(open.shown.expose()).color(theme::ink()),
                                        )
                                        .wrap()
                                        .selectable(false),
                                    );
                                });
                        });
                }
                let label = if open.revealed {
                    tr("Ocultar el texto")
                } else {
                    tr("Mostrar el texto")
                };
                if ui.button(label).clicked() {
                    open.revealed = !open.revealed;
                }
            }
            for (i, (name, len)) in v.attachments.iter().enumerate() {
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::Label::new(trf(
                            "Adjunto: {} ({})",
                            &[name, &logic::human_bytes(*len)],
                        ))
                        .wrap(),
                    );
                    if ui
                        .add_enabled(idle, egui::Button::new(tr("Guardar sin cifrar…")).small())
                        .clicked()
                    {
                        save = Some((i, name.clone()));
                    }
                });
            }
            if v.notice.is_some() {
                theme::notice(
                    ui,
                    Level::Info,
                    tr("Trae una revocación o un cambio de identidad, todavía sin aplicar. Al aplicarlo se comprueba su firma, como si llegara en un archivo."),
                );
                if ui
                    .add_enabled(idle, egui::Button::new(tr("Comprobar y aplicar")))
                    .clicked()
                {
                    action = Some(Action::ApplyNotice { id: v.id.clone() });
                }
            }
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                if !v.kept
                    && ui
                        .add_enabled(idle, theme::primary(tr("Cerrar y borrar")))
                        .on_hover_text(tr(
                            "Lo borra del almacén, con sus adjuntos. No se puede recuperar.",
                        ))
                        .clicked()
                {
                    action = Some(Action::Delete { id: v.id.clone() });
                }
                let label = if v.kept {
                    tr("Dejar de conservar")
                } else {
                    tr("Conservar")
                };
                if ui
                    .add_enabled(idle, egui::Button::new(label))
                    .on_hover_text(tr(
                        "Un mensaje conservado puede leerlo quien tenga tu almacén y tu credencial.",
                    ))
                    .clicked()
                {
                    action = Some(Action::Keep {
                        id: v.id.clone(),
                        keep: !v.kept,
                    });
                }
                if ui.button(tr("Cerrar sin borrar")).clicked() {
                    hide = true;
                }
            });
        });
        ui.add_space(4.0);
        let id = open.view.id.clone();
        if reply.is_some() {
            self.mail.group = reply;
        }
        if hide {
            self.mail.open = None;
        }
        if let Some((index, name)) = save {
            self.save_mail_as(Target::MailAttachment, &name);
            self.mail.saving = Some((id, index));
        }
        if let Some(a) = action {
            self.mail(ui.ctx(), a);
        }
    }

    /// Con quién se habla y, si hay claves, el editor.
    fn conversation_card(&mut self, ui: &mut egui::Ui, own: &[(Fingerprint, String)]) {
        let contacts: Vec<(Fingerprint, String)> = self
            .identities
            .iter()
            .filter(|i| !i.local && i.trust.is_active())
            .map(|i| (i.fingerprint, with_fingerprint(i)))
            .collect();
        let idle = self.idle();
        let mut out = None;
        let mut pick_notice = false;
        let mut pick_files = false;
        theme::card(ui, tr("Escribir"), |ui| {
            if contacts.is_empty() {
                ui.label(tr(
                    "Todavía no tienes contactos: importa uno en Identidades.",
                ));
                return;
            }
            ui.horizontal_wrapped(|ui| {
                let label = ui.label(tr("Contacto:")).id;
                pick_identity(ui, "mail-peer", label, &mut self.mail.peer, &contacts);
            });
            if own.len() > 1 {
                ui.horizontal_wrapped(|ui| {
                    let label = ui.label(tr("Escribes como:")).id;
                    pick_identity(ui, "mail-me", label, &mut self.mail.me, own);
                });
            }
            let Some(peer) = self
                .mail
                .peer
                .and_then(|p| self.identities.iter().find(|i| i.fingerprint == p))
            else {
                return;
            };
            if !peer.hybrid {
                theme::notice(
                    ui,
                    Level::Warn,
                    trf("«{}» usa una identidad antigua, sin clave post-cuántica: tiene que renovarla y enviarte el cambio.", &[&peer.name]),
                );
                return;
            }
            if !peer.verified {
                theme::notice(
                    ui,
                    Level::Warn,
                    trf("No consta que hayas comprobado con su titular la huella de {}. Hazlo desde Identidades, con «Huella…».", &[&format!("«{}»", peer.name)]),
                );
            }
            let name = peer.name.clone();
            let Some(list) = &self.mail.list else {
                return;
            };
            let conversation = list.list.iter().find(|x| {
                Some(x.peer_fingerprint) == self.mail.peer && Some(x.me_fingerprint) == self.mail.me
            });
            let closed = conversation.is_some_and(|x| x.state == ConversationState::Closed);
            let left = conversation.map_or(0, |x| x.messages_left);
            let owed = conversation.map_or(0, |x| x.owed_acks);

            if closed || left == 0 {
                theme::notice(
                    ui,
                    Level::Info,
                    if closed {
                        trf("La conversación con «{}» está cerrada. Para empezar otra hace falta que te envíe una tarjeta.", &[&name])
                    } else {
                        trf("Todavía no puedes escribir a «{}»: hace falta que te envíe una tarjeta o que responda.", &[&name])
                    },
                );
            } else {
                let (send, attach) = editor(
                    ui,
                    idle,
                    &mut self.mail.text,
                    &mut self.mail.attachments,
                    tr("Cifrar y guardar archivo…"),
                    &trf("Puedes enviar {} hasta que responda.", &[&left]),
                );
                if send {
                    out = Some((Pending::Text, tr("mensaje.crp")));
                }
                pick_files = attach;
            }

            ui.add_space(4.0);
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(idle, egui::Button::new(tr("Crear tarjeta…")))
                    .on_hover_text(tr("Permite a este contacto, y solo a él, escribirte hasta 8 mensajes en 90 días."))
                    .clicked()
                {
                    out = Some((Pending::Card, tr("tarjeta.crp")));
                }
                if left > 0 && !closed {
                    if ui
                        .add_enabled(
                            idle && owed > 0,
                            egui::Button::new(trf("Confirmar recibidos ({})…", &[&owed])),
                        )
                        .on_hover_text(tr(
                            "Solo hace falta si no vas a responder: cualquier mensaje tuyo ya los confirma.",
                        ))
                        .clicked()
                    {
                        out = Some((Pending::Ack, tr("acuse.crp")));
                    }
                    if ui
                        .add_enabled(idle, egui::Button::new(tr("Enviar aviso…")))
                        .on_hover_text(tr("Un archivo de revocación, una lista de revocación o un cambio de identidad."))
                        .clicked()
                    {
                        pick_notice = true;
                    }
                    if ui
                        .add_enabled(idle, egui::Button::new(tr("Cerrar conversación…")))
                        .clicked()
                    {
                        self.mail.confirm = Some(true);
                    }
                }
                if conversation.is_some()
                    && ui
                        .add_enabled(
                            idle,
                            egui::Button::new(
                                RichText::new(tr("Borrar conversación…")).color(theme::err()),
                            ),
                        )
                        .clicked()
                {
                    self.mail.confirm = Some(false);
                }
            });
            if conversation.is_none() {
                theme::hint(
                    ui,
                    &trf("Para que «{}» pueda escribirte, crea una tarjeta y entrégasela. Con la suya podrás escribirle tú.", &[&name]),
                );
            }
        });
        ui.add_space(4.0);
        if let Some((what, file)) = out {
            self.save_mail_as(Target::MailOut(what), file);
        }
        if pick_notice {
            self.open_dialog(Target::MailNotice, false);
        }
        if pick_files {
            self.target = Some(Target::MailAttach);
            self.dialog.pick_multiple();
        }
    }

    /// Todas las conversaciones, sin el contenido de ningún mensaje.
    fn conversations_card(&mut self, ui: &mut egui::Ui) {
        let idle = self.idle();
        let mut action = None;
        let mut resend = None;
        let mut select = None;
        theme::card(ui, tr("Conversaciones"), |ui| {
            if ui
                .add_enabled(idle, egui::Button::new(tr("Actualizar")).small())
                .clicked()
            {
                self.mail.stale = true;
            }
            let Some(all) = &self.mail.list else {
                if self.mail.loading {
                    theme::hint(ui, tr("Abriendo las conversaciones…"));
                }
                return;
            };
            if all.damaged > 0 {
                theme::notice(
                    ui,
                    Level::Warn,
                    trf(
                        "{} conversaciones guardadas están dañadas y no se pueden abrir.",
                        &[&all.damaged],
                    ),
                );
                if !self.mail.discard {
                    if ui
                        .add_enabled(idle, egui::Button::new(tr("Borrar las dañadas…")).small())
                        .clicked()
                    {
                        self.mail.discard = true;
                    }
                } else {
                    theme::hint(ui, tr("No se sabe con quién eran y no se puede deshacer. Si has restaurado a mano una carpeta antigua, no lo hagas: vuelve a poner la completa. Después, pide a esos contactos una tarjeta nueva; no abras una de antes."));
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(idle, egui::Button::new(tr("Borrar las dañadas")).small())
                            .clicked()
                        {
                            self.mail.discard = false;
                            action = Some(Action::DiscardDamaged);
                        }
                        if ui.small_button(tr("Cancelar")).clicked() {
                            self.mail.discard = false;
                        }
                    });
                }
            }
            if all.list.is_empty() {
                theme::hint(ui, tr("Ninguna todavía."));
            }
            for (n, x) in all.list.iter().enumerate() {
                if n > 0 {
                    ui.separator();
                }
                ui.horizontal_wrapped(|ui| {
                    let who = x
                        .peer
                        .as_ref()
                        .map_or_else(|| deleted_contact(&x.peer_fingerprint), with_fingerprint);
                    ui.add(
                        egui::Label::new(RichText::new(who).strong().color(theme::heading()))
                            .wrap(),
                    );
                    state_badge(ui, x.state);
                    if ui.small_button(tr("Elegir")).clicked() {
                        select = Some((x.me_fingerprint, x.peer_fingerprint));
                    }
                });
                if let Some(me) = x.me.as_ref().filter(|_| self.own_active().len() > 1) {
                    theme::hint(ui, &trf("Con tu identidad {}", &[&with_fingerprint(me)]));
                }
                for m in &x.inbox {
                    ui.horizontal_wrapped(|ui| {
                        let mut text = trf(
                            "Recibido n.º {} · {}",
                            &[&m.counter, &ago(m.received_unix)],
                        );
                        if m.kept {
                            text.push_str(tr(" · conservado"));
                        }
                        ui.label(text);
                        if ui
                            .add_enabled(idle, egui::Button::new(tr("Abrir")).small())
                            .clicked()
                        {
                            action = Some(Action::Read { id: m.id.clone() });
                        }
                        if !m.kept
                            && ui
                                .add_enabled(idle, egui::Button::new(tr("Borrar")).small())
                                .on_hover_text(tr(
                                    "Lo borra del almacén, con sus adjuntos. No se puede recuperar.",
                                ))
                                .clicked()
                        {
                            action = Some(Action::Delete { id: m.id.clone() });
                        }
                    });
                }
                for m in &x.pending {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(trf(
                            "Enviado n.º {} · {} · sin confirmar",
                            &[&m.counter, &ago(m.created_unix)],
                        ));
                        if ui
                            .add_enabled(idle, egui::Button::new(tr("Volver a guardar…")).small())
                            .on_hover_text(tr(
                                "Si el archivo se perdió, lo crea de nuevo, idéntico.",
                            ))
                            .clicked()
                        {
                            resend = Some(m.id.clone());
                        }
                    });
                }
                if x.inbox.is_empty() && x.pending.is_empty() {
                    theme::hint(ui, tr("Sin mensajes guardados."));
                }
            }
        });
        ui.add_space(4.0);
        if let Some((me, peer)) = select {
            self.mail.me = Some(me);
            self.mail.peer = Some(peer);
            self.mail.group = None;
        }
        if let Some(id) = resend {
            self.save_mail_as(Target::MailResend, tr("mensaje.crp"));
            self.mail.saving = Some((id, 0));
        }
        if let Some(a) = action {
            self.mail.result = None;
            self.mail(ui.ctx(), a);
        }
    }

    pub(super) fn mail_window(&mut self, ctx: &egui::Context) {
        let Some(closing) = self.mail.confirm else {
            return;
        };
        let (Some(me), Some(peer)) = (self.mail.me, self.mail.peer) else {
            self.mail.confirm = None;
            return;
        };
        let name = self
            .identities
            .iter()
            .find(|i| i.fingerprint == peer)
            .map_or_else(|| deleted_contact(&peer), with_fingerprint);
        let (title, what, button) = if closing {
            (
                tr("Cerrar conversación"),
                tr("Se borran sus claves aquí y, cuando reciba el archivo que vas a guardar, también en su equipo. No se puede reabrir: para seguir hará falta una tarjeta nueva."),
                tr("Cerrar y guardar archivo…"),
            )
        } else {
            (
                tr("Borrar conversación"),
                tr("Se borran de este equipo sus claves y todos sus mensajes, también los conservados. No se avisa al contacto y no se puede deshacer."),
                tr("Borrar conversación"),
            )
        };
        let (mut go, mut cancel) = (false, false);
        modal(title).show(ctx, |ui| {
            ui.label(name);
            theme::notice(ui, Level::Warn, what);
            ui.horizontal_wrapped(|ui| {
                if ui.add(theme::danger(button)).clicked() {
                    go = true;
                }
                if ui.button(tr("Cancelar (Esc)")).clicked() {
                    cancel = true;
                }
            });
        });
        if go || cancel {
            self.mail.confirm = None;
        }
        if go && closing {
            self.save_mail_as(Target::MailOut(Pending::Close), tr("cierre.crp"));
        } else if go {
            self.mail(ctx, Action::Forget { me, peer });
        }
    }
}

impl MailForm {
    /// Anota lo recibido. Devuelve el aviso que mostrar, si no es un mensaje.
    fn received(&mut self, r: MessageReceived) -> Option<(Level, String)> {
        // Con algo a medio escribir no se cambia a quién va.
        let drafting = !self.text.is_empty() || !self.attachments.is_empty();
        let mut select = |p: &IdentitySummary| {
            if !drafting {
                self.peer = Some(p.fingerprint);
                self.group = None;
                self.follow = true;
            }
        };
        Some(match r {
            MessageReceived::Card {
                peer,
                messages_left,
            } => {
                select(&peer);
                (
                    Level::Ok,
                    trf(
                        "Tarjeta de «{}»: ya puedes escribirle ({} mensajes).",
                        &[&peer.name, &messages_left],
                    ),
                )
            }
            MessageReceived::Ack {
                peer,
                acknowledged,
                missing,
            } => {
                let mut text = trf(
                    "«{}» confirma mensajes tuyos: {}.",
                    &[&peer.name, &acknowledged],
                );
                if missing > 0 {
                    text.push(' ');
                    text.push_str(&trf("Faltan mensajes anteriores suyos: {}.", &[&missing_count(missing)]));
                }
                (if missing > 0 { Level::Warn } else { Level::Ok }, text)
            }
            MessageReceived::Closed {
                peer,
                missing,
                unconfirmed,
            } => {
                let mut text = trf(
                    "«{}» ha cerrado la conversación: sus claves se han borrado.",
                    &[&peer.name],
                );
                if missing > 0 {
                    text.push(' ');
                    text.push_str(&trf(
                        "Faltan mensajes suyos que ya no se podrán abrir: {}.",
                        &[&missing_count(missing)],
                    ));
                }
                if unconfirmed > 0 {
                    text.push(' ');
                    text.push_str(&trf(
                        "Mensajes tuyos que no llegó a confirmar: {}.",
                        &[&unconfirmed],
                    ));
                }
                let lost = missing > 0 || unconfirmed > 0;
                (if lost { Level::Warn } else { Level::Info }, text)
            }
            MessageReceived::KeyReused { .. } => (
                Level::Warn,
                tr("Es un mensaje distinto, cifrado con una clave que ya se había usado: no se puede abrir. Pide que lo escriban otra vez y envía una tarjeta nueva.").to_owned(),
            ),
            MessageReceived::AlreadyOpened { ack_again, .. } => {
                let mut text =
                    tr("Ese mensaje ya se había abierto: no se puede volver a abrir.").to_owned();
                if ack_again {
                    text.push(' ');
                    text.push_str(tr("Parece que no le llegó tu confirmación: irá otra vez con lo próximo que le envíes."));
                }
                (Level::Info, text)
            }
            MessageReceived::Message {
                message,
                acknowledged,
                missing,
                warnings,
            } => {
                if let Some(p) = &message.from {
                    select(p);
                }
                let mut notes = vec![];
                if acknowledged > 0 {
                    notes.push((
                        Level::Ok,
                        trf("Confirma mensajes tuyos: {}.", &[&acknowledged]),
                    ));
                }
                if missing > 0 {
                    notes.push((
                        Level::Warn,
                        trf("Faltan mensajes anteriores suyos: {}.", &[&missing_count(missing)]),
                    ));
                }
                notes.extend(warnings.iter().map(|w| (Level::Warn, tr_dyn(w))));
                self.open = Some(Open {
                    shown: logic::visible(message.text.expose()),
                    view: message,
                    notes,
                    revealed: false,
                });
                self.result = None;
                return None;
            }
        })
    }

    #[cfg(test)]
    pub fn reveal(&mut self) {
        if let Some(o) = &mut self.open {
            o.revealed = true;
        }
    }

    #[cfg(test)]
    pub fn opened_text(&self) -> Option<&str> {
        self.open.as_ref().map(|o| o.view.text.expose().as_str())
    }

    #[cfg(test)]
    pub fn opened_id(&self) -> Option<String> {
        self.open.as_ref().map(|o| o.view.id.clone())
    }

    #[cfg(test)]
    pub fn conversations(&self) -> &[crypton_api::ConversationSummary] {
        self.list.as_ref().map_or(&[], |l| &l.list)
    }

    #[cfg(test)]
    pub fn ask(&mut self, closing: bool) {
        self.confirm = Some(closing);
    }
}

/// Editor de un mensaje, con sus adjuntos. Dice si se pide enviarlo o adjuntar.
pub(super) fn editor(
    ui: &mut egui::Ui,
    idle: bool,
    text: &mut String,
    attachments: &mut Vec<PathBuf>,
    send_label: &str,
    left: &str,
) -> (bool, bool) {
    let (mut send, mut attach) = (false, false);
    let label = ui.label(tr("Mensaje:")).id;
    ui.add(
        egui::TextEdit::multiline(text)
            .id(editor_id())
            .desired_rows(6)
            .desired_width(f32::INFINITY),
    )
    .labelled_by(label);
    let mut remove = None;
    for (i, p) in attachments.iter().enumerate() {
        ui.horizontal(|ui| {
            if ui.small_button(tr("Quitar")).clicked() {
                remove = Some(i);
            }
            theme::path_label(ui, p);
        });
    }
    if let Some(i) = remove {
        attachments.remove(i);
    }
    ui.horizontal_wrapped(|ui| {
        let something = !text.is_empty() || !attachments.is_empty();
        send = ui
            .add_enabled(something && idle, theme::primary(send_label))
            .clicked();
        attach = ui
            .add_enabled(idle, egui::Button::new(tr("Adjuntar…")))
            .clicked();
        ui.label(RichText::new(left).small().color(theme::muted()));
    });
    theme::hint(
        ui,
        tr("El texto no se guarda: no podrás volver a leerlo, y un borrador se pierde al bloquearse la sesión."),
    );
    (send, attach)
}

pub(super) fn with_fingerprint(i: &IdentitySummary) -> String {
    format!("{} ({})", i.name, i.fingerprint.display_short())
}

pub(super) fn deleted_contact(fp: &Fingerprint) -> String {
    trf("un contacto eliminado ({})", &[&fp.display_short()])
}

fn state_badge(ui: &mut egui::Ui, state: ConversationState) {
    match state {
        ConversationState::Started => theme::badge(ui, Level::Info, tr("Iniciada")),
        ConversationState::Established => theme::badge(ui, Level::Ok, tr("Establecida")),
        ConversationState::Closed => theme::badge(ui, Level::Warn, tr("Cerrada")),
    }
}

fn ago(unix: u64) -> String {
    let secs = now_unix().saturating_sub(unix);
    match secs {
        0..=59 => tr("hace un momento").to_owned(),
        60..=3599 => trf("hace {} min", &[&(secs / 60)]),
        3600..=86_399 => trf("hace {} h", &[&(secs / 3600)]),
        _ => trf("hace {} días", &[&(secs / DAY_SECS)]),
    }
}
