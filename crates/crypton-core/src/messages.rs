//! Mensajes entre identidades (etapa 3, ADR-0020 y 0021): une el protocolo con
//! los contenedores CRP y con el almacén.
//!
//! Todo entra y sale en archivos `.crp` cifrados para la identidad de quien los
//! recibe; no hay red. El texto enviado no se guarda, y el recibido se borra al
//! cerrarlo salvo que se pida conservarlo.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crypton_auth::Operation;
use crypton_format::{
    DecryptSummary, DecryptionKey, EncryptOptions, RecipientKey, Signer, WriteFormat,
};
use crypton_identity::{fingerprint_of, PrivateIdentity};
use crypton_keystore::messages::{MessageStore, Piece, Revision};
use crypton_keystore::Unlocked;
use crypton_protocol::{
    Attachment, Body, Card, Channel, Content, Envelope, KeyId, Lookup, State, MAX_BODY_LEN,
    MAX_GAPS, MAX_VALIDITY_SECS,
};

/// A partir de tantos mensajes sin llegar, puede que falten más de los que dice.
pub const MISSING_AT_LEAST: u64 = MAX_GAPS as u64;

use crypton_storage::{AtomicOutput, Outcome};
use crypton_types::{Credential, Error, Fingerprint, Result, Secret};
use serde::{Deserialize, Serialize};

use crate::{
    now_unix, ActiveKeys, ContactImport, Crypton, IdentitySummary, RevocationApplied,
    RevocationListReport,
};

mod groups;

use groups::Groups;
pub use groups::{
    GroupEdit, GroupInfo, GroupMember, GroupPerson, GroupReport, GroupStatus, GroupSummary,
};

const FORMAT: &str = "crypton-conversation/v1";
/// Lo que ocupan de más, como mucho, las dos capas de un mensaje.
const MAX_FILE_LEN: u64 = MAX_BODY_LEN as u64 + 64 * 1024;
/// Suite híbrida: la única que se admite en los mensajes.
const HYBRID_SUITE: u16 = 0x0002;

/// Mensaje recibido y sin borrar. Su contenido está en una pieza aparte.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InboxItem {
    id: String,
    counter: u64,
    created: u64,
    received: u64,
    /// Se conserva al cerrarlo.
    kept: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Meta {
    format: String,
    inbox: Vec<InboxItem>,
}

/// Una conversación abierta en memoria.
#[derive(Debug)]
struct Conversation {
    name: String,
    /// `None` si aún no se ha guardado.
    revision: Option<Revision>,
    channel: Channel,
    inbox: Vec<InboxItem>,
}

fn received_piece(id: &str) -> String {
    format!("r{}", &id[..32])
}

fn sent_piece(id: &str) -> String {
    format!("s{}", &id[..32])
}

/// Claves de otros ya gastadas en conversaciones que se borraron, hasta un plazo
/// después de que caduquen, como en una conversación viva: el reloj pudo saltar.
/// Solo sus resúmenes: no dicen de quién eran.
#[derive(Default)]
struct Spent {
    revision: Option<Revision>,
    keys: Vec<(KeyId, u64)>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredSpent {
    format: String,
    keys: Vec<(String, u64)>,
}

impl Spent {
    fn keep(expires: u64, now: u64) -> bool {
        expires.saturating_add(MAX_VALIDITY_SECS) > now
    }

    const FORMAT: &'static str = "crypton-spent/v1";
    /// Las etiquetas de las conversaciones miden 64 bytes: no pueden coincidir.
    const LABEL: &'static [u8] = b"gastadas";

    fn record_name(store: &MessageStore) -> String {
        store.name_for(Self::LABEL)
    }

    fn parse(data: &[u8]) -> Option<Vec<(KeyId, u64)>> {
        let text = core::str::from_utf8(data).ok()?;
        let s: StoredSpent = crypton_storage::read_json_str(text, "").ok()?;
        let key = |(k, e): &(String, u64)| {
            let mut id = [0; 32];
            hex::decode_to_slice(k, &mut id).ok()?;
            Some((KeyId::from_bytes(id), *e))
        };
        (s.format == Self::FORMAT)
            .then(|| s.keys.iter().map(key).collect())
            .flatten()
    }

    fn load(store: &MessageStore, now: u64) -> Result<Self> {
        let name = Self::record_name(store);
        let r = match store.load(&name) {
            Ok(Some(r)) => r,
            Ok(None) => return Ok(Self::default()),
            // No se puede recuperar, y no debe impedir usar los mensajes.
            Err(Error::Corrupt(_)) => {
                store.discard_damaged(&name)?;
                return Ok(Self::default());
            }
            Err(e) => return Err(e),
        };
        let mut keys = Self::parse(r.data.expose())
            .ok_or_else(|| Error::Corrupt("claves gastadas guardadas".into()))?;
        keys.retain(|(_, e)| Self::keep(*e, now));
        Ok(Self {
            revision: Some(r.revision),
            keys,
        })
    }

    fn save(&self, store: &MessageStore) -> Result<()> {
        let name = Self::record_name(store);
        match &self.revision {
            Some(r) if self.keys.is_empty() => return store.remove(&name, r),
            None if self.keys.is_empty() => return Ok(()),
            _ => {}
        }
        let json = crypton_storage::to_json_pretty(&StoredSpent {
            format: Self::FORMAT.into(),
            keys: self
                .keys
                .iter()
                .map(|(k, e)| (hex::encode(k.as_bytes()), *e))
                .collect(),
        })?;
        store.commit(
            &name,
            self.revision.as_ref(),
            json.as_bytes(),
            &[],
            &BTreeSet::new(),
        )?;
        Ok(())
    }

    fn remember(
        store: &MessageStore,
        keys: impl Iterator<Item = (KeyId, u64)>,
        now: u64,
    ) -> Result<()> {
        let mut all = Self::load(store, now)?;
        for (k, e) in keys.filter(|(_, e)| Self::keep(*e, now)) {
            if !all.keys.iter().any(|(o, _)| *o == k) {
                all.keys.push((k, e));
            }
        }
        all.save(store)
    }

    /// Borra las que ya no hace falta recordar.
    fn tidy(store: &MessageStore, now: u64) -> Result<()> {
        let all = Self::load(store, 0)?;
        if all.keys.iter().any(|(_, e)| !Self::keep(*e, now)) {
            Self::load(store, now)?.save(store)?;
        }
        Ok(())
    }
}

/// Etiqueta con la que se guardó un registro, por su contenido.
pub(crate) fn label_of(data: &[u8]) -> Option<Vec<u8>> {
    if Spent::parse(data).is_some() {
        return Some(Spent::LABEL.to_vec());
    }
    if groups::is_record(data) {
        return Some(groups::LABEL.to_vec());
    }
    let (len, rest) = data.split_first_chunk::<4>()?;
    let channel = rest.get(..u32::from_be_bytes(*len) as usize)?;
    let c = Channel::from_secret_bytes(channel).ok()?;
    Some([c.me().as_bytes().as_slice(), c.peer().as_bytes()].concat())
}

impl Conversation {
    fn encode(&self) -> Result<Secret<Vec<u8>>> {
        let channel = self.channel.to_secret_bytes()?;
        let meta = crypton_storage::to_json_pretty(&Meta {
            format: FORMAT.into(),
            inbox: self.inbox.clone(),
        })?;
        let c = channel.expose();
        let mut out = Secret::new(Vec::with_capacity(4 + c.len() + meta.len()));
        let b = out.expose_mut();
        b.extend_from_slice(&(c.len() as u32).to_be_bytes());
        b.extend_from_slice(c);
        b.extend_from_slice(meta.as_bytes());
        Ok(out)
    }

    fn decode(name: String, revision: Revision, data: &[u8]) -> Result<Self> {
        let bad = || Error::Corrupt("conversación guardada".into());
        let (len, rest) = data.split_first_chunk::<4>().ok_or_else(bad)?;
        let len = u32::from_be_bytes(*len) as usize;
        if len > rest.len() {
            return Err(bad());
        }
        let (channel, meta) = rest.split_at(len);
        let meta: Meta =
            crypton_storage::read_json_str(core::str::from_utf8(meta).map_err(|_| bad())?, "")
                .map_err(|_| bad())?;
        let ids_ok = meta
            .inbox
            .iter()
            .all(|i| i.id.len() == 64 && i.id.bytes().all(|b| b.is_ascii_hexdigit()));
        if meta.format != FORMAT || !ids_ok {
            return Err(bad());
        }
        Ok(Self {
            name,
            revision: Some(revision),
            channel: Channel::from_secret_bytes(channel)?,
            inbox: meta.inbox,
        })
    }

    fn piece(&self, store: &MessageStore, id: &str) -> Result<Secret<Vec<u8>>> {
        let revision = self
            .revision
            .as_ref()
            .ok_or(Error::Crypto("conversación sin guardar"))?;
        store.piece(&self.name, id, revision)
    }

    /// Guarda el estado y las piezas nuevas en una sola transición.
    fn save(&mut self, store: &MessageStore, new: &[Piece<'_>]) -> Result<()> {
        let keep: BTreeSet<String> = self
            .inbox
            .iter()
            .map(|i| received_piece(&i.id))
            .chain(
                self.channel
                    .pending()
                    .iter()
                    .map(|p| sent_piece(&hex::encode(p.id))),
            )
            .collect();
        let state = self.encode()?;
        self.revision = Some(store.commit(
            &self.name,
            self.revision.as_ref(),
            state.expose(),
            new,
            &keep,
        )?);
        Ok(())
    }
}

/// Lo que se envía. Los adjuntos se leen del disco y no se borran.
#[derive(Debug)]
pub struct MessageDraft {
    pub text: Secret<String>,
    pub attachments: Vec<PathBuf>,
}

/// Mensaje enviado que el otro no ha confirmado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingMessage {
    pub id: String,
    pub counter: u64,
    pub created_unix: u64,
    pub expires_unix: u64,
}

/// Mensaje recibido que sigue guardado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredMessage {
    pub id: String,
    pub counter: u64,
    pub created_unix: u64,
    pub received_unix: u64,
    pub kept: bool,
}

/// Conversación con un contacto, sin el contenido de los mensajes.
#[derive(Debug, Clone)]
pub struct ConversationSummary {
    /// Identidad propia que participa; `None` si ya no existe.
    pub me: Option<IdentitySummary>,
    pub me_fingerprint: Fingerprint,
    pub peer_fingerprint: Fingerprint,
    /// `None` si se eliminó el contacto.
    pub peer: Option<IdentitySummary>,
    pub state: ConversationState,
    /// Mensajes que se pueden enviar antes de que el otro responda.
    pub messages_left: usize,
    /// Mensajes recibidos que aún no se han confirmado.
    pub owed_acks: usize,
    pub pending: Vec<PendingMessage>,
    pub inbox: Vec<StoredMessage>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConversationState {
    /// El otro aún no ha demostrado que lee lo que se le envía.
    Started,
    Established,
    Closed,
}

/// Todas las conversaciones y cuántos archivos están dañados.
#[derive(Debug, Clone)]
pub struct Conversations {
    pub list: Vec<ConversationSummary>,
    pub damaged: usize,
    pub groups: Vec<GroupSummary>,
    pub groups_damaged: bool,
}

/// Archivo creado para entregar al otro.
#[derive(Debug, Clone)]
pub struct MessageReport {
    pub output: PathBuf,
    pub peer: IdentitySummary,
    pub messages_left: usize,
    pub warnings: Vec<String>,
}

/// Contenido de un mensaje recibido.
#[derive(Debug)]
pub struct MessageView {
    pub id: String,
    pub from: Option<IdentitySummary>,
    pub from_fingerprint: Fingerprint,
    pub counter: u64,
    pub created_unix: u64,
    pub received_unix: u64,
    pub kept: bool,
    pub text: Secret<String>,
    /// Nombre y tamaño de cada adjunto.
    pub attachments: Vec<(String, u64)>,
    /// Aviso de revocación o de cambio de identidad (JSON). Se aplica como si
    /// hubiera llegado en un archivo: no vale más por venir en un mensaje.
    pub notice: Option<Secret<String>>,
    /// Si se envió a un grupo.
    pub group: Option<Box<GroupInfo>>,
}

/// Qué cambió al aplicar un aviso.
#[derive(Debug)]
pub enum NoticeApplied {
    Revoked(RevocationApplied),
    RevocationList(RevocationListReport),
    IdentityChange(ContactImport),
}

/// Los únicos documentos que viajan como aviso.
enum NoticeKind {
    Revocation,
    RevocationList,
    IdentityChange,
}

impl NoticeKind {
    fn of(json: &str) -> Result<Self> {
        #[derive(Deserialize)]
        struct Kind {
            format: String,
        }
        let kind: Kind = crypton_storage::read_json_str(json, "aviso")?;
        match kind.format.as_str() {
            crypton_identity::REVOCATION_FORMAT => Ok(Self::Revocation),
            crypton_identity::REVOCATION_LIST_FORMAT => Ok(Self::RevocationList),
            crypton_identity::CHANGE_FORMAT => Ok(Self::IdentityChange),
            _ => Err(Error::Policy(
                "solo se admiten como aviso revocaciones y cambios de identidad".into(),
            )),
        }
    }
}

/// Qué contenía el archivo recibido.
#[derive(Debug)]
pub enum MessageReceived {
    /// Tarjeta: ya se puede escribir a ese contacto.
    Card {
        peer: IdentitySummary,
        messages_left: usize,
    },
    Message {
        message: MessageView,
        /// Mensajes propios que confirma.
        acknowledged: usize,
        /// Mensajes anteriores que no han llegado.
        missing: u64,
        warnings: Vec<String>,
    },
    /// Solo confirmaba mensajes.
    Ack {
        peer: IdentitySummary,
        acknowledged: usize,
        /// Mensajes anteriores que no han llegado.
        missing: u64,
    },
    Closed {
        peer: IdentitySummary,
        /// Mensajes anteriores que no han llegado: ya no se podrán abrir.
        missing: u64,
        /// Mensajes propios que no confirmó antes de cerrar.
        unconfirmed: usize,
    },
    /// Ya se había abierto. `ack_again`: el otro no recibió la confirmación y
    /// se le enviará de nuevo con la próxima.
    AlreadyOpened {
        peer: Option<IdentitySummary>,
        ack_again: bool,
    },
    /// Es otro mensaje, cifrado para una clave que ya se usó: quien lo envió
    /// restauró datos antiguos. No se puede abrir. `peer` es de quién era la
    /// clave: no consta que lo enviara él.
    KeyReused { peer: Option<IdentitySummary> },
}

/// Conversación con las dos partes comprobadas y las claves propias abiertas.
struct Ready {
    store: MessageStore,
    keys: Box<dyn PrivateIdentity>,
    peer: IdentitySummary,
    conversation: Conversation,
    warnings: Vec<String>,
}

impl Crypton {
    fn load_conversations(&self, store: &MessageStore) -> Result<(Vec<Conversation>, usize)> {
        let (list, damaged) = self.load_all_conversations(store)?;
        Ok((list, damaged.len()))
    }

    /// También los nombres de las que no se pueden abrir.
    fn load_all_conversations(
        &self,
        store: &MessageStore,
    ) -> Result<(Vec<Conversation>, Vec<String>)> {
        let (records, mut damaged) = store.load_all()?;
        let mut list = vec![];
        let others = [Groups::record_name(store), Spent::record_name(store)];
        for r in records.into_iter().filter(|r| !others.contains(&r.name)) {
            let name = r.name.clone();
            match Conversation::decode(r.name, r.revision, r.data.expose()) {
                Ok(c) => list.push(c),
                Err(_) => damaged.push(name),
            }
        }
        Ok((list, damaged))
    }

    /// Borra las claves caducadas y las de conversaciones con alguien que ya no
    /// es de fiar, sin esperar a que se usen.
    fn tidy_conversations(
        &self,
        store: &MessageStore,
        list: &mut [Conversation],
        now: u64,
    ) -> Result<()> {
        let ids = self.identities();
        let find = |fp| ids.iter().find(|i| i.fingerprint == fp);
        Spent::tidy(store, now)?;
        for c in list {
            let before = c.channel.to_secret_bytes()?;
            c.channel.purge(now);
            let peer_ok = find(c.channel.peer()).is_some_and(|i| i.trust.is_active());
            let me_ok = find(c.channel.me()).is_some_and(|i| i.local && i.trust.can_decrypt());
            if (!peer_ok || !me_ok) && c.channel.state() != State::Closed {
                c.channel.close();
            }
            if c.channel.to_secret_bytes()?.expose() != before.expose() {
                c.save(store, &[])?;
            }
        }
        Ok(())
    }

    /// Limpieza al iniciar sesión. Un fallo no impide entrar.
    pub(crate) fn tidy_messages(&self, unlocked: &Unlocked) {
        let Ok(store) = self.keystore.messages(unlocked) else {
            return;
        };
        if let Ok((mut list, _)) = self.load_conversations(&store) {
            let _ = self.tidy_conversations(&store, &mut list, now_unix());
        }
    }

    /// Identidad propia activa con la que se conversa: la indicada o la única.
    fn messaging_identity(&self, selector: Option<&str>) -> Result<IdentitySummary> {
        let me = match selector {
            Some(s) => self.resolve(s)?,
            None => {
                let mut own: Vec<_> = self
                    .identities()
                    .into_iter()
                    .filter(|i| i.local && i.trust.is_active())
                    .collect();
                if own.len() != 1 {
                    return Err(Error::Policy(
                        "indica con cuál de tus identidades quieres escribir".into(),
                    ));
                }
                own.remove(0)
            }
        };
        if !me.local {
            return Err(Error::Policy(
                "hay que escribir con una identidad propia".into(),
            ));
        }
        check_usable(&me)?;
        Ok(me)
    }

    fn messaging_peer(&self, selector: &str) -> Result<IdentitySummary> {
        let peer = self.resolve(selector)?;
        if peer.local {
            return Err(Error::Policy(
                "los mensajes son para otra persona, no para una identidad propia".into(),
            ));
        }
        check_usable(&peer)?;
        Ok(peer)
    }

    /// Comprueba a las dos partes y abre (o empieza) su conversación.
    fn ready(&self, credential: &Credential, me: Option<&str>, peer: &str) -> Result<Ready> {
        let me = self.messaging_identity(me)?;
        let peer = self.messaging_peer(peer)?;
        let unlocked = self.unlock_for(credential, Operation::Messages)?;
        self.ready_for(&unlocked, &me, peer)
    }

    fn ready_for(
        &self,
        unlocked: &Unlocked,
        me: &IdentitySummary,
        peer: IdentitySummary,
    ) -> Result<Ready> {
        let mut warnings = self.revocation_check(true)?;
        warnings.extend(unverified_warning(&peer));
        let store = self.keystore.messages(unlocked)?;
        let conversation = self.conversation(&store, &me.fingerprint, &peer.fingerprint)?;
        let keys = self.keystore.identity_keys(unlocked, &me.fingerprint)?;
        Ok(Ready {
            store,
            keys,
            peer,
            conversation,
            warnings,
        })
    }

    fn conversation(
        &self,
        store: &MessageStore,
        me: &Fingerprint,
        peer: &Fingerprint,
    ) -> Result<Conversation> {
        let label = [me.as_bytes().as_slice(), peer.as_bytes()].concat();
        let name = store.name_for(&label);
        match store.load(&name)? {
            Some(r) => Conversation::decode(r.name, r.revision, r.data.expose()),
            None => Ok(Conversation {
                name,
                revision: None,
                channel: Channel::new(*me, *peer)?,
                inbox: vec![],
            }),
        }
    }

    /// Cifra para la identidad de `peer`, sin firmar: desde fuera no se ve de
    /// quién es ni para quién.
    fn seal_outer(&self, peer: &IdentitySummary, data: &[u8]) -> Result<Vec<u8>> {
        seal_for(&self.recipient_key(peer)?, None, data)
    }

    fn logged<T>(&self, op: &'static str, r: Result<T>) -> Result<T> {
        // Sin huellas: el registro no debe decir con quién se habla.
        let outcome = match &r {
            Ok(_) => Outcome::Ok,
            Err(Error::Message(_)) => Outcome::Denied,
            Err(e) if e.is_integrity() => Outcome::Denied,
            Err(_) => Outcome::Failed,
        };
        self.event(op, outcome, None);
        r
    }

    /// Crea una tarjeta: permite a `peer`, y solo a él, escribir a esta
    /// identidad. Sale cifrada para él.
    pub fn create_card(
        &self,
        credential: &Credential,
        me: Option<&str>,
        peer: &str,
        output: &Path,
        overwrite: bool,
    ) -> Result<MessageReport> {
        let r = self
            .ready(credential, me, peer)
            .and_then(|r| self.card_ready(r, output, overwrite));
        self.logged("message.card", r)
    }

    fn card_ready(&self, mut r: Ready, output: &Path, overwrite: bool) -> Result<MessageReport> {
        let now = now_unix();
        let card = r.conversation.channel.issue_card(r.keys.as_ref(), now)?;
        let file = self.seal_outer(&r.peer, &card)?;
        self.deliver(r, &file, &[], output, overwrite)
    }

    /// Guarda la conversación y, solo entonces, publica el archivo. El archivo
    /// ya está escrito y sincronizado antes de guardar: solo falta renombrarlo.
    fn deliver(
        &self,
        mut r: Ready,
        file: &[u8],
        new: &[Piece<'_>],
        output: &Path,
        overwrite: bool,
    ) -> Result<MessageReport> {
        let mut out = AtomicOutput::create(output, overwrite)?;
        out.file().write_all(file)?;
        out.file().sync_all()?;
        r.conversation.save(&r.store, new)?;
        let closed = r.conversation.channel.state() == State::Closed;
        let output = out.commit().map_err(|e| {
            if closed {
                Error::Message(format!(
                    "la conversación ya está cerrada, pero no se ha podido escribir el aviso ({e}): díselo a ese contacto por otro medio"
                ))
            } else {
                e
            }
        })?;
        Ok(MessageReport {
            output,
            messages_left: r.conversation.channel.messages_left(now_unix()),
            peer: r.peer,
            warnings: r.warnings,
        })
    }

    fn send_content(
        &self,
        credential: &Credential,
        me: Option<&str>,
        peer: &str,
        content: impl FnOnce() -> Result<Content>,
        output: &Path,
        overwrite: bool,
    ) -> Result<MessageReport> {
        let r = self.ready(credential, me, peer)?;
        self.send_ready(r, content()?, output, overwrite)
    }

    fn send_ready(
        &self,
        mut r: Ready,
        content: Content,
        output: &Path,
        overwrite: bool,
    ) -> Result<MessageReport> {
        let closes = matches!(content, Content::Close);
        let outgoing = r.conversation.channel.prepare(content, now_unix())?;
        let pending = r.conversation.channel.pending().len();
        if closes && pending > 0 {
            r.warnings.push(format!(
                "se cierra con {pending} mensajes tuyos sin confirmar: si no le han llegado, ya no podrá abrirlos"
            ));
        }
        let key = RecipientKey {
            fingerprint: Fingerprint::from_bytes(*outgoing.key.id().as_bytes()),
            // La suite híbrida no la usa.
            x25519_public: self.recipient_key(&r.peer)?.x25519_public,
            xwing_public: Some(Box::new(*outgoing.key.public())),
        };
        let inner = seal_for(&key, Some(r.keys.as_ref()), outgoing.body.expose())?;
        let envelope = r.conversation.channel.record_sent(outgoing, &inner);
        let id = Envelope::parse(&envelope)?.message_id();
        let file = self.seal_outer(&r.peer, &envelope)?;
        // Solo se guarda, ya cifrado, lo que se puede tener que reenviar.
        let new: Vec<Piece<'_>> = r
            .conversation
            .channel
            .pending()
            .iter()
            .filter(|p| p.id == id)
            .map(|p| Piece {
                id: sent_piece(&hex::encode(p.id)),
                data: &file,
            })
            .collect();
        self.deliver(r, &file, &new, output, overwrite)
    }

    /// Escribe un mensaje cifrado para `peer` en `output`. El texto no se
    /// guarda: tampoco esta instalación podrá volver a leerlo.
    pub fn send_message(
        &self,
        credential: &Credential,
        me: Option<&str>,
        peer: &str,
        draft: MessageDraft,
        output: &Path,
        overwrite: bool,
    ) -> Result<MessageReport> {
        let content = || {
            let attachments = read_attachments(&draft.attachments)?;
            Ok(Content::Text {
                text: draft.text,
                attachments,
                group: None,
            })
        };
        let r = self.send_content(credential, me, peer, content, output, overwrite);
        self.logged("message.send", r)
    }

    /// Envía un registro o una lista de revocación, o un cambio de identidad.
    pub fn send_notice(
        &self,
        credential: &Credential,
        me: Option<&str>,
        peer: &str,
        json: &str,
        output: &Path,
        overwrite: bool,
    ) -> Result<MessageReport> {
        let content = || {
            NoticeKind::of(json)?;
            Ok(Content::Notice(Attachment::new(
                "aviso.json",
                json.as_bytes().to_vec(),
            )?))
        };
        let r = self.send_content(credential, me, peer, content, output, overwrite);
        self.logged("message.notice", r)
    }

    /// Confirma los mensajes recibidos. También los confirma, sin pedirlo,
    /// cualquier mensaje que se envíe.
    pub fn send_ack(
        &self,
        credential: &Credential,
        me: Option<&str>,
        peer: &str,
        output: &Path,
        overwrite: bool,
    ) -> Result<MessageReport> {
        let r = self.send_content(credential, me, peer, || Ok(Content::Ack), output, overwrite);
        self.logged("message.ack", r)
    }

    /// Cierra la conversación: borra sus claves aquí y, cuando reciba el
    /// archivo, también en la otra instalación.
    pub fn close_conversation(
        &self,
        credential: &Credential,
        me: Option<&str>,
        peer: &str,
        output: &Path,
        overwrite: bool,
    ) -> Result<MessageReport> {
        let r = self.send_content(
            credential,
            me,
            peer,
            || Ok(Content::Close),
            output,
            overwrite,
        );
        self.logged("message.close", r)
    }

    /// Vuelve a escribir, tal cual, un mensaje que el otro no ha confirmado.
    pub fn resend_message(
        &self,
        credential: &Credential,
        id: &str,
        output: &Path,
        overwrite: bool,
    ) -> Result<PathBuf> {
        let unlocked = self.unlock_for(credential, Operation::Messages)?;
        let store = self.keystore.messages(&unlocked)?;
        let (mut list, _) = self.load_conversations(&store)?;
        self.tidy_conversations(&store, &mut list, now_unix())?;
        let all: Vec<_> = list
            .iter()
            .flat_map(|c| {
                c.channel
                    .pending()
                    .iter()
                    .map(move |p| (c, hex::encode(p.id)))
            })
            .collect();
        let (c, id) = pick(&all, id, |(_, i)| i)?;
        let file = c.piece(&store, &sent_piece(id))?;
        let mut out = AtomicOutput::create(output, overwrite)?;
        out.file().write_all(file.expose())?;
        let path = out.commit()?;
        self.event("message.resend", Outcome::Ok, None);
        Ok(path)
    }

    /// Abre un archivo recibido: tarjeta o mensaje. Al volver, la clave con la
    /// que se abrió ya no existe y el mensaje está guardado, sellado, hasta que
    /// se cierre.
    pub fn receive_message(
        &self,
        credential: &Credential,
        input: &Path,
    ) -> Result<MessageReceived> {
        let r = self.receive_inner(credential, input);
        self.logged("message.receive", r)
    }

    fn receive_inner(&self, credential: &Credential, input: &Path) -> Result<MessageReceived> {
        let raw = read_limited(input)?;
        let unlocked = self.unlock_for(credential, Operation::Messages)?;
        let store = self.keystore.messages(&unlocked)?;
        let (mut list, damaged) = self.load_conversations(&store)?;
        let now = now_unix();
        self.tidy_conversations(&store, &mut list, now)?;

        let ActiveKeys { keys, unavailable } = self.active_keys(&unlocked)?;
        let own: Vec<_> = keys
            .iter()
            .filter(|k| k.xwing().is_some())
            .map(|k| DecryptionKey {
                fingerprint: k.fingerprint(),
                secret: k.x25519(),
                xwing: k.xwing(),
            })
            .collect();
        let (outer, summary) = open_layer(&raw, &own).map_err(|e| match (e, unavailable) {
            (Error::NotRecipient, Some(missing)) => missing,
            (e, _) => e,
        })?;
        let me = summary.recipient;
        let outer = outer.expose();
        let is_card = outer.starts_with(b"CRPC");
        if summary.signer.is_some() || !(is_card || outer.starts_with(b"CRPE")) {
            return Err(Error::Policy(
                "no es un mensaje ni una tarjeta: es un archivo cifrado, ábrelo con «descifrar»"
                    .into(),
            ));
        }
        // Todo lo que sigue confía en que el contacto no esté revocado.
        let warnings = self.revocation_check(true)?;
        if is_card {
            return self.receive_card(&store, &me, outer, now);
        }

        let envelope = Envelope::parse(outer)?;
        let Some(c) = list
            .iter_mut()
            .find(|c| c.channel.me() == me && c.channel.knows_key(&envelope.key))
        else {
            if damaged > 0 {
                return Err(Error::Corrupt(format!(
                    "{damaged} conversaciones guardadas: el mensaje puede ser de una de ellas"
                )));
            }
            return Err(crypton_protocol::ProtocolError::UnknownKey.into());
        };
        let peer = self
            .identities()
            .into_iter()
            .find(|i| i.fingerprint == c.channel.peer());
        let key = match c.channel.lookup(&envelope, now)? {
            Lookup::Open(key) => key,
            Lookup::AlreadyOpened { ack_again } => {
                if ack_again {
                    c.save(&store, &[])?;
                }
                return Ok(MessageReceived::AlreadyOpened { peer, ack_again });
            }
            Lookup::KeyReused => return Ok(MessageReceived::KeyReused { peer }),
        };
        // `tidy_conversations` ya cerró las de contactos que no están activos.
        let peer = peer
            .filter(|p| p.trust.is_active())
            .ok_or_else(|| Error::IdentityRevoked(c.channel.peer().display_short()))?;
        let recipient = keys
            .iter()
            .find(|k| k.fingerprint() == me)
            .ok_or(Error::NotRecipient)?;
        let (body, summary) = open_layer(
            envelope.inner,
            &[DecryptionKey {
                fingerprint: me,
                // `open_layer` solo admite la suite híbrida, que no la usa.
                secret: recipient.x25519(),
                xwing: Some(key.as_ref()),
            }],
        )?;
        let signer = summary
            .signer
            .map(|s| fingerprint_of(&s.x25519_public, &s.ed25519_public, s.xwing_digest.as_ref()));
        let received = c.channel.accept(&envelope, signer, body.expose(), now)?;
        let acknowledged = received.acknowledged.len();
        let ids = self.identities();
        let groups = Groups::load(&store, &ids);
        match received.content {
            Content::Ack => {
                c.save(&store, &[])?;
                Ok(MessageReceived::Ack {
                    peer,
                    acknowledged,
                    missing: received.missing,
                })
            }
            Content::Close => {
                c.save(&store, &[])?;
                Ok(MessageReceived::Closed {
                    peer,
                    missing: received.missing,
                    unconfirmed: received.unconfirmed,
                })
            }
            Content::Text { .. } | Content::Notice(_) => {
                let item = InboxItem {
                    id: hex::encode(envelope.message_id()),
                    counter: received.counter,
                    created: received.created,
                    received: now,
                    kept: false,
                };
                c.inbox.push(item.clone());
                let piece = Piece {
                    id: received_piece(&item.id),
                    data: body.expose(),
                };
                c.save(&store, &[piece])?;
                let mut warnings = warnings;
                warnings.extend(unverified_warning(&peer));
                if received.from_the_future {
                    warnings.push(
                        "está fechado más tarde que el reloj de este equipo: uno de los dos va mal"
                            .into(),
                    );
                }
                if received.keys_ignored {
                    warnings.push(
                        "sus claves nuevas llevan una fecha muy adelantada y no se han guardado: cuando corrija su reloj, pídele una tarjeta"
                            .into(),
                    );
                }
                if groups.is_err() {
                    warnings.push("no se pueden abrir tus grupos guardados: están dañados".into());
                }
                Ok(MessageReceived::Message {
                    message: view(
                        &item,
                        Some(peer),
                        c.channel.peer(),
                        received.content,
                        &groups.unwrap_or_default(),
                        &ids,
                    )?,
                    acknowledged,
                    missing: received.missing,
                    warnings,
                })
            }
        }
    }

    fn receive_card(
        &self,
        store: &MessageStore,
        me: &Fingerprint,
        card: &[u8],
        now: u64,
    ) -> Result<MessageReceived> {
        let issuer = Card::claimed_issuer(card)?;
        let peer = self
            .identities()
            .into_iter()
            .find(|i| i.fingerprint == issuer && !i.local)
            .ok_or_else(|| {
                Error::IdentityNotFound(format!(
                    "{}: importa antes el documento de quien te envía la tarjeta",
                    issuer.display_short()
                ))
            })?;
        check_usable(&peer)?;
        if !self.resolve(&me.to_hex())?.trust.is_active() {
            return Err(Error::Message(
                "la tarjeta es para tu identidad anterior: envía a ese contacto tu cambio de identidad"
                    .into(),
            ));
        }
        let public = self.document_of(&issuer)?.verify()?;
        let mut c = self.conversation(store, me, &issuer)?;
        // Puede ser una tarjeta de una conversación que se borró, aunque ya haya
        // otra empezada.
        c.channel.forbid_keys(Spent::load(store, now)?.keys);
        c.channel.import_card(card, &public, now)?;
        let messages_left = c.channel.messages_left(now);
        if messages_left == 0 {
            return Err(Error::Message(
                "esta tarjeta ya se gastó o es de una conversación cerrada: pide una nueva".into(),
            ));
        }
        c.save(store, &[])?;
        Ok(MessageReceived::Card {
            messages_left,
            peer,
        })
    }

    /// Conversaciones, sin abrir el contenido de ningún mensaje.
    pub fn conversations(&self, credential: &Credential) -> Result<Conversations> {
        let unlocked = self.unlock_for(credential, Operation::Messages)?;
        let store = self.keystore.messages(&unlocked)?;
        let (mut list, damaged) = self.load_conversations(&store)?;
        let now = now_unix();
        self.tidy_conversations(&store, &mut list, now)?;
        let groups = self.group_summaries(&store);
        let groups_damaged = groups.is_err();
        let groups = groups.unwrap_or_default();
        let ids = self.identities();
        let find = |fp| ids.iter().find(|i| i.fingerprint == fp).cloned();
        let list = list
            .iter()
            .map(|c| ConversationSummary {
                me: find(c.channel.me()),
                me_fingerprint: c.channel.me(),
                peer_fingerprint: c.channel.peer(),
                peer: find(c.channel.peer()),
                state: match c.channel.state() {
                    State::Started => ConversationState::Started,
                    State::Established => ConversationState::Established,
                    State::Closed => ConversationState::Closed,
                },
                messages_left: c.channel.messages_left(now),
                owed_acks: c.channel.owed_acks(),
                pending: c
                    .channel
                    .pending()
                    .iter()
                    .map(|p| PendingMessage {
                        id: hex::encode(p.id),
                        counter: p.counter,
                        created_unix: p.created,
                        expires_unix: p.expires,
                    })
                    .collect(),
                inbox: c
                    .inbox
                    .iter()
                    .map(|i| StoredMessage {
                        id: i.id.clone(),
                        counter: i.counter,
                        created_unix: i.created,
                        received_unix: i.received,
                        kept: i.kept,
                    })
                    .collect(),
            })
            .collect();
        Ok(Conversations {
            list,
            damaged,
            groups,
            groups_damaged,
        })
    }

    /// Ejecuta `f` con la conversación y la posición de un mensaje guardado.
    fn with_message<T>(
        &self,
        credential: &Credential,
        id: &str,
        f: impl FnOnce(&MessageStore, &mut Conversation, usize) -> Result<T>,
    ) -> Result<T> {
        let unlocked = self.unlock_for(credential, Operation::Messages)?;
        let store = self.keystore.messages(&unlocked)?;
        let (mut list, _) = self.load_conversations(&store)?;
        let all: Vec<_> = list
            .iter()
            .enumerate()
            .flat_map(|(c, x)| {
                x.inbox
                    .iter()
                    .enumerate()
                    .map(move |(i, m)| (c, i, m.id.clone()))
            })
            .collect();
        let &(c, i, _) = pick(&all, id, |(_, _, m)| m)?;
        f(&store, &mut list[c], i)
    }

    /// Vuelve a mostrar un mensaje recibido que no se ha borrado.
    pub fn read_message(&self, credential: &Credential, id: &str) -> Result<MessageView> {
        self.with_message(credential, id, |store, c, i| {
            let item = &c.inbox[i];
            let body = c.piece(store, &received_piece(&item.id))?;
            let body = Body::parse(body.expose())?;
            let peer = c.channel.peer();
            let from = self.resolve(&peer.to_hex()).ok();
            let ids = self.identities();
            let groups = Groups::load(store, &ids).unwrap_or_default();
            view(item, from, peer, body.content, &groups, &ids)
        })
    }

    /// Aplica el aviso de un mensaje recibido. Se valida igual que si hubiera
    /// llegado en un archivo: quién lo envió no le da ni le quita valor.
    pub fn apply_notice(&mut self, credential: &Credential, id: &str) -> Result<NoticeApplied> {
        let notice = self
            .read_message(credential, id)?
            .notice
            .ok_or_else(|| Error::Policy("ese mensaje no lleva ningún aviso".into()))?;
        let json = notice.expose();
        // Quien envía elige el contenido: un documento de identidad suelto no
        // puede colarse por aquí como contacto nuevo.
        Ok(match NoticeKind::of(json)? {
            NoticeKind::Revocation => NoticeApplied::Revoked(self.import_revocation(json)?),
            NoticeKind::RevocationList => {
                NoticeApplied::RevocationList(self.import_revocation_list(json)?)
            }
            NoticeKind::IdentityChange => {
                NoticeApplied::IdentityChange(self.import_received(credential, json)?)
            }
        })
    }

    /// Guarda un adjunto **sin cifrar** en `output`.
    pub fn save_attachment(
        &self,
        credential: &Credential,
        id: &str,
        index: usize,
        output: &Path,
        overwrite: bool,
    ) -> Result<PathBuf> {
        let r = self.with_message(credential, id, |store, c, i| {
            let body = c.piece(store, &received_piece(&c.inbox[i].id))?;
            let Content::Text { attachments, .. } = Body::parse(body.expose())?.content else {
                return Err(Error::Policy("ese mensaje no lleva adjuntos".into()));
            };
            let a = attachments
                .get(index)
                .ok_or_else(|| Error::Policy("ese mensaje no lleva ese adjunto".into()))?;
            let mut out = AtomicOutput::create(output, overwrite)?;
            out.file().write_all(a.data.expose())?;
            // Lo ha elegido otra persona.
            out.mark_from_internet();
            out.commit()
        });
        self.logged("message.save-attachment", r)
    }

    /// Indica si el mensaje se conserva al cerrarlo.
    pub fn keep_message(&self, credential: &Credential, id: &str, keep: bool) -> Result<()> {
        self.with_message(credential, id, |store, c, i| {
            c.inbox[i].kept = keep;
            c.save(store, &[])
        })
    }

    /// Cierra un mensaje: lo borra, salvo que se haya pedido conservarlo.
    /// Devuelve si se borró.
    pub fn close_message(&self, credential: &Credential, id: &str) -> Result<bool> {
        self.with_message(credential, id, |store, c, i| {
            if c.inbox[i].kept {
                return Ok(false);
            }
            c.inbox.remove(i);
            c.save(store, &[])?;
            Ok(true)
        })
    }

    /// Borra las conversaciones que no se pueden abrir y devuelve cuántas eran. No
    /// se sabe con quién eran, y se olvidan sus claves gastadas: después hace falta
    /// una tarjeta nueva, no una de antes.
    pub fn discard_damaged_conversations(&self, credential: &Credential) -> Result<usize> {
        let unlocked = self.unlock_for(credential, Operation::Messages)?;
        let store = self.keystore.messages(&unlocked)?;
        let groups = Groups::record_name(&store);
        let (_, mut damaged) = self.load_all_conversations(&store)?;
        damaged.retain(|n| *n != groups);
        for name in &damaged {
            store.discard_damaged(name)?;
        }
        if !damaged.is_empty() {
            self.event(
                "message.discard-damaged",
                Outcome::Ok,
                Some(&format!("count={}", damaged.len())),
            );
        }
        Ok(damaged.len())
    }

    /// Borra una conversación entera, con sus claves y mensajes, sin avisar.
    pub fn delete_conversation(
        &self,
        credential: &Credential,
        me: &Fingerprint,
        peer: &Fingerprint,
    ) -> Result<()> {
        let unlocked = self.unlock_for(credential, Operation::Messages)?;
        let store = self.keystore.messages(&unlocked)?;
        let label = [me.as_bytes().as_slice(), peer.as_bytes()].concat();
        let name = store.name_for(&label);
        let record = store
            .load(&name)?
            .ok_or_else(|| Error::Policy("no hay ninguna conversación con ese contacto".into()))?;
        let c = Conversation::decode(record.name, record.revision, record.data.expose())?;
        Spent::remember(&store, c.channel.spent_keys(), now_unix())?;
        let revision = c
            .revision
            .ok_or(Error::Crypto("conversación sin guardar"))?;
        store.remove(&name, &revision)?;
        self.event("message.delete-conversation", Outcome::Ok, None);
        Ok(())
    }
}

fn check_usable(id: &IdentitySummary) -> Result<()> {
    if !id.trust.is_active() {
        return Err(Error::IdentityRevoked(format!(
            "{} ({})",
            id.name,
            id.fingerprint.display_short()
        )));
    }
    if !id.hybrid {
        return Err(Error::Policy(format!(
            "«{}» es una identidad antigua, sin clave post-cuántica: hay que rotarla para usar mensajes",
            id.name
        )));
    }
    Ok(())
}

fn unverified_warning(peer: &IdentitySummary) -> Option<String> {
    (!peer.verified).then(|| {
        format!(
            "no consta que hayas comprobado con su titular la huella de «{}»",
            peer.name
        )
    })
}

/// El único elemento cuyo identificador empieza por `selector` (≥ 8 cifras).
fn pick<'a, T>(all: &'a [T], selector: &str, id: impl Fn(&T) -> &str) -> Result<&'a T> {
    let s = selector.trim().to_ascii_lowercase();
    let mut found = all
        .iter()
        .filter(|x| s.len() >= Fingerprint::MIN_PREFIX_HEX && id(x).starts_with(&s));
    match (found.next(), found.next()) {
        (Some(x), None) => Ok(x),
        (None, _) => Err(Error::Policy(format!("no hay ningún mensaje «{selector}»"))),
        _ => Err(Error::Policy(format!(
            "«{selector}» coincide con varios mensajes: escribe más caracteres"
        ))),
    }
}

fn seal_for(
    to: &RecipientKey,
    signer: Option<&dyn PrivateIdentity>,
    data: &[u8],
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len() + 8192);
    crypton_format::encrypt(
        data,
        &mut out,
        std::slice::from_ref(to),
        &EncryptOptions {
            signer: signer.map(|k| Signer {
                x25519_public: k.x25519().public_key(),
                xwing_digest: k.xwing_digest(),
                ed25519: k.ed25519(),
            }),
            format: WriteFormat::V1Hybrid,
            ..Default::default()
        },
    )?;
    Ok(out)
}

/// Abre una capa. Solo la suite híbrida: aceptar la clásica permitiría rebajar
/// la protección o saltarse la clave de un solo uso.
fn open_layer(
    data: &[u8],
    keys: &[DecryptionKey<'_>],
) -> Result<(Secret<Vec<u8>>, DecryptSummary)> {
    if crypton_format::inspect(data)?.suite != HYBRID_SUITE {
        return Err(Error::Policy(
            "no es un mensaje: los mensajes usan siempre la protección post-cuántica".into(),
        ));
    }
    let mut out = Secret::new(Vec::with_capacity(data.len()));
    let summary = crypton_format::decrypt(data, out.expose_mut(), keys)?;
    Ok((out, summary))
}

fn read_limited(path: &Path) -> Result<Vec<u8>> {
    let too_big = || Error::Policy("el archivo es demasiado grande para ser un mensaje".into());
    let f = File::open(path)?;
    if f.metadata()?.len() > MAX_FILE_LEN {
        return Err(too_big());
    }
    let mut data = vec![];
    f.take(MAX_FILE_LEN + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_FILE_LEN {
        return Err(too_big());
    }
    Ok(data)
}

fn read_attachments(paths: &[PathBuf]) -> Result<Vec<Attachment>> {
    let (mut out, mut total) = (vec![], 0u64);
    for p in paths {
        let name = p
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| Error::Policy(format!("nombre no válido: {}", p.display())))?;
        let f = File::open(p)?;
        let len = f.metadata()?.len();
        total = total.saturating_add(len);
        if total > MAX_BODY_LEN as u64 {
            return Err(Error::Policy(format!(
                "los adjuntos no pueden pasar de {} MiB: cifra el archivo grande aparte",
                MAX_BODY_LEN / (1024 * 1024)
            )));
        }
        // Con sitio de sobra para no dejar copias al crecer.
        let mut data = Vec::with_capacity(len as usize + 64);
        f.take(MAX_BODY_LEN as u64).read_to_end(&mut data)?;
        out.push(Attachment::new(name, data)?);
    }
    Ok(out)
}

fn view(
    item: &InboxItem,
    from: Option<IdentitySummary>,
    from_fingerprint: Fingerprint,
    content: Content,
    groups: &Groups,
    ids: &[IdentitySummary],
) -> Result<MessageView> {
    let group = match &content {
        Content::Text {
            text,
            attachments,
            group: Some(g),
        } => Some(Box::new(groups.describe(
            g,
            from_fingerprint,
            text.expose(),
            attachments,
            ids,
        ))),
        _ => None,
    };
    let (text, attachments, notice) = match content {
        Content::Text {
            text, attachments, ..
        } => (
            text,
            attachments
                .iter()
                .map(|a| (a.name().to_owned(), a.data.expose().len() as u64))
                .collect(),
            None,
        ),
        Content::Notice(a) => {
            let json = core::str::from_utf8(a.data.expose())
                .map_err(|_| Error::Message("el aviso no es legible".into()))?;
            (
                Secret::new(String::new()),
                vec![],
                Some(Secret::new(json.to_owned())),
            )
        }
        Content::Ack | Content::Close => return Err(Error::Corrupt("mensaje guardado".into())),
    };
    Ok(MessageView {
        id: item.id.clone(),
        from,
        from_fingerprint,
        counter: item.counter,
        created_unix: item.created,
        received_unix: item.received,
        kept: item.kept,
        text,
        attachments,
        notice,
        group,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypton_testkit::{credential, tempdir};

    /// Como en una conversación viva: si el reloj salta y se corrige, las claves
    /// gastadas de una borrada siguen constando.
    #[test]
    fn a_clock_jump_does_not_forget_spent_keys() {
        let dir = tempdir().unwrap();
        let c = credential("una-credencial-larga");
        let ks =
            crypton_keystore::Keystore::create(dir.path(), crate::Profile::Minimal, &c).unwrap();
        let store = ks.messages(&ks.unlock(&c).unwrap()).unwrap();
        let (now, day) = (1_800_000_000, crate::DAY_SECS);
        let key = (KeyId::from_bytes([7; 32]), now + 90 * day);
        let count = |at| Spent::load(&store, at).unwrap().keys.len();
        Spent::remember(&store, [key].into_iter(), now).unwrap();
        Spent::tidy(&store, now + 120 * day).unwrap();
        assert_eq!(count(now), 1);
        Spent::tidy(&store, now + 181 * day).unwrap();
        assert_eq!(count(now), 0, "tampoco para siempre");
    }
}
