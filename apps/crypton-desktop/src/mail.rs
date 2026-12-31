//! Operaciones con mensajes, en el hilo del trabajador (etapa 3, ADR-0020 y
//! 0021). La sección que las usa es `app/messages.rs`.

use std::path::PathBuf;

use crypton_api::{
    Conversations, Credential, Crypton, Error, Fingerprint, GroupEdit, GroupReport, GroupSummary,
    IdentitySummary, MessageDraft, MessageReceived, MessageReport, MessageView, NoticeApplied,
    RevocationApplied, RevocationListReport, Secret,
};

use crate::i18n::{self, tr, trf};
use crate::worker::Outcome;

/// Quién escribe, a quién y en qué archivo.
#[derive(Debug, Clone)]
pub struct Envelope {
    pub me: Fingerprint,
    pub peer: Fingerprint,
    pub output: PathBuf,
}

#[derive(Debug)]
pub enum Action {
    List,
    Card(Envelope),
    Send {
        to: Envelope,
        text: Secret<String>,
        attachments: Vec<PathBuf>,
    },
    Ack(Envelope),
    /// Envía el documento (revocación o cambio de identidad) de `file`.
    Notice {
        to: Envelope,
        file: PathBuf,
    },
    Close(Envelope),
    Resend {
        id: String,
        output: PathBuf,
    },
    Receive {
        input: PathBuf,
    },
    Read {
        id: String,
    },
    SaveAttachment {
        id: String,
        index: usize,
        output: PathBuf,
    },
    ApplyNotice {
        id: String,
    },
    Keep {
        id: String,
        keep: bool,
    },
    Delete {
        id: String,
    },
    Forget {
        me: Fingerprint,
        peer: Fingerprint,
    },
    /// Borrar las conversaciones que no se pueden abrir.
    DiscardDamaged,
    GroupCreate {
        me: Fingerprint,
        name: String,
        members: Vec<String>,
    },
    GroupEdit {
        id: String,
        edit: GroupEdit,
    },
    /// Adoptar la lista del mensaje `id`.
    GroupAdopt {
        id: String,
    },
    GroupForget {
        id: String,
    },
    /// Un archivo por miembro, en `dir`.
    GroupSend {
        id: String,
        text: Secret<String>,
        attachments: Vec<PathBuf>,
        dir: PathBuf,
    },
    GroupCards {
        id: String,
        dir: PathBuf,
    },
}

impl Action {
    pub fn label(&self) -> &'static str {
        match self {
            Action::List => tr("Abriendo las conversaciones…"),
            Action::Card(_) => tr("Creando la tarjeta…"),
            Action::Send { .. } | Action::Ack(_) | Action::Notice { .. } => {
                tr("Cifrando el mensaje…")
            }
            Action::Close(_) => tr("Cerrando la conversación…"),
            Action::Resend { .. } => tr("Creando de nuevo el archivo…"),
            Action::Receive { .. } | Action::Read { .. } => tr("Abriendo el mensaje…"),
            Action::SaveAttachment { .. } => tr("Guardando el adjunto…"),
            Action::ApplyNotice { .. } => tr("Comprobando el aviso…"),
            Action::Keep { .. }
            | Action::Delete { .. }
            | Action::Forget { .. }
            | Action::DiscardDamaged => tr("Actualizando las conversaciones…"),
            Action::GroupSend { .. } => tr("Cifrando el mensaje para cada miembro…"),
            Action::GroupCards { .. } => tr("Creando una tarjeta para cada miembro…"),
            Action::GroupCreate { .. }
            | Action::GroupEdit { .. }
            | Action::GroupAdopt { .. }
            | Action::GroupForget { .. } => tr("Guardando el grupo…"),
        }
    }
}

/// Qué se ha hecho con los mensajes.
#[derive(Debug)]
pub enum MailDone {
    Listed(Conversations),
    /// Archivo listo para entregar. `text`: era lo escrito en el editor.
    Created {
        report: MessageReport,
        note: String,
        text: bool,
    },
    Received(MessageReceived),
    Opened(MessageView),
    Kept {
        id: String,
        keep: bool,
    },
    Deleted {
        id: String,
    },
    /// Archivos para un grupo. `text`: era lo escrito en el editor.
    GroupCreated {
        report: GroupReport,
        text: bool,
    },
    GroupSaved(GroupSummary),
    Note(String),
    AttachmentSaved(PathBuf),
}

pub fn run(c: &mut Crypton, cred: &Credential, action: Action) -> Result<Outcome, Error> {
    let created = |report: MessageReport, text: bool| {
        let note = trf(
            "Archivo para «{}» creado: {}",
            &[&report.peer.name, &report.output.display()],
        );
        MailDone::Created { report, note, text }
    };
    // El diálogo de guardar ya pidió confirmación si el archivo existía.
    let hex = |e: &Envelope| (e.me.to_hex(), e.peer.to_hex(), e.output.exists());
    let done = match action {
        Action::List => MailDone::Listed(c.conversations(cred)?),
        Action::Card(e) => {
            let (me, peer, over) = hex(&e);
            created(
                c.create_card(cred, Some(&me), &peer, &e.output, over)?,
                false,
            )
        }
        Action::Send {
            to,
            text,
            attachments,
        } => {
            let (me, peer, over) = hex(&to);
            let draft = MessageDraft { text, attachments };
            created(
                c.send_message(cred, Some(&me), &peer, draft, &to.output, over)?,
                true,
            )
        }
        Action::Ack(e) => {
            let (me, peer, over) = hex(&e);
            created(c.send_ack(cred, Some(&me), &peer, &e.output, over)?, false)
        }
        Action::Notice { to, file } => {
            let (me, peer, over) = hex(&to);
            let json = crypton_api::read_document(&file)?;
            created(
                c.send_notice(cred, Some(&me), &peer, &json, &to.output, over)?,
                false,
            )
        }
        Action::Close(e) => {
            let (me, peer, over) = hex(&e);
            created(
                c.close_conversation(cred, Some(&me), &peer, &e.output, over)?,
                false,
            )
        }
        Action::Resend { id, output } => {
            let over = output.exists();
            let p = c.resend_message(cred, &id, &output, over)?;
            MailDone::Note(trf("El mismo mensaje, de nuevo en {}", &[&p.display()]))
        }
        Action::Receive { input } => MailDone::Received(c.receive_message(cred, &input)?),
        Action::Read { id } => MailDone::Opened(c.read_message(cred, &id)?),
        Action::SaveAttachment { id, index, output } => {
            let over = output.exists();
            let p = c.save_attachment(cred, &id, index, &output, over)?;
            MailDone::AttachmentSaved(p)
        }
        Action::ApplyNotice { id } => return Ok(applied(c.apply_notice(cred, &id)?)),
        Action::Keep { id, keep } => {
            c.keep_message(cred, &id, keep)?;
            MailDone::Kept { id, keep }
        }
        Action::Delete { id } => {
            if !c.close_message(cred, &id)? {
                return Err(Error::Policy(
                    "ese mensaje está marcado para conservarlo".into(),
                ));
            }
            MailDone::Deleted { id }
        }
        Action::Forget { me, peer } => {
            c.delete_conversation(cred, &me, &peer)?;
            MailDone::Note(tr("Conversación borrada de este equipo.").into())
        }
        Action::DiscardDamaged => {
            let n = c.discard_damaged_conversations(cred)?;
            MailDone::Note(trf("Conversaciones dañadas borradas: {}.", &[&n]))
        }
        Action::GroupCreate { me, name, members } => {
            MailDone::GroupSaved(c.create_group(cred, Some(&me.to_hex()), &name, &members)?)
        }
        Action::GroupEdit { id, edit } => MailDone::GroupSaved(c.edit_group(cred, &id, &edit)?),
        Action::GroupAdopt { id } => MailDone::GroupSaved(c.adopt_group(cred, &id)?),
        Action::GroupForget { id } => {
            c.delete_group(cred, &id)?;
            MailDone::Note(tr("Grupo olvidado en este equipo.").into())
        }
        Action::GroupSend {
            id,
            text,
            attachments,
            dir,
        } => MailDone::GroupCreated {
            report: c.send_group_message(cred, &id, MessageDraft { text, attachments }, &dir)?,
            text: true,
        },
        Action::GroupCards { id, dir } => MailDone::GroupCreated {
            report: c.create_group_cards(cred, &id, &dir)?,
            text: false,
        },
    };
    Ok(Outcome::Mail(Box::new(done)))
}

fn applied(done: NoticeApplied) -> Outcome {
    match done {
        NoticeApplied::Revoked(r) => revocation_applied(&r),
        NoticeApplied::RevocationList(r) => list_applied(&r),
        NoticeApplied::IdentityChange(r) => Outcome::ContactImported(r),
    }
}

pub fn revocation_applied(r: &RevocationApplied) -> Outcome {
    let id = &r.identity;
    let done = trf(
        "Revocación aplicada: «{}» ({}) › {}",
        &[
            &id.name,
            &id.fingerprint.display_short(),
            &i18n::trust(&id.trust),
        ],
    );
    with_distrusted(done, &r.distrusted)
}

/// Añade el aviso sobre las identidades que avaló una clave que ya no vale.
pub fn with_distrusted(done: String, distrusted: &[IdentitySummary]) -> Outcome {
    if distrusted.is_empty() {
        return Outcome::Message(done);
    }
    let warnings: Vec<String> = distrusted
        .iter()
        .map(|new| {
            trf(
                "La identidad nueva de «{}» ({}) la avaló una clave que ya no es de fiar. Compara su huella con esa persona antes de cifrarle nada.",
                &[&new.name, &new.fingerprint.display_short()],
            )
        })
        .collect();
    Outcome::MessageAndWarning(done, warnings.join(" "))
}

/// Resumen de una lista de revocación aplicada.
pub fn list_applied(r: &RevocationListReport) -> Outcome {
    let revoked: Vec<&str> = r.newly_revoked.iter().map(|i| i.name.as_str()).collect();
    let done = trf(
        "Lista n.º {} de «{}» aplicada. {}",
        &[
            &r.sequence,
            &r.issuer.name,
            &if revoked.is_empty() {
                tr("Ninguna identidad conocida cambia de estado.").to_owned()
            } else {
                trf("Revocadas: {}.", &[&revoked.join(", ")])
            },
        ],
    );
    with_distrusted(done, &r.distrusted)
}
