//! Grupos (ADR-0022): un mensaje a un grupo es una copia para cada miembro, cada
//! una por su conversación entre dos.
//!
//! La lista de miembros es de cada instalación. Lo que digan los mensajes se
//! compara con ella y se enseña, pero solo cambia si se pide.

use std::path::{Path, PathBuf};

use crypton_auth::Operation;
use crypton_keystore::messages::{MessageStore, Revision};
use crypton_keystore::Unlocked;
use crypton_protocol::{check_group_name, new_group_id, Attachment, Body, Content, GroupHeader};
use crypton_protocol::{State, MAX_GROUP_MEMBERS};
use crypton_storage::Outcome;
use crypton_types::{Credential, Error, Fingerprint, Result, Secret};
use serde::{Deserialize, Serialize};

use super::{check_usable, read_attachments, received_piece, MessageDraft, MessageReport, Ready};
use crate::{now_unix, Crypton, IdentitySummary};

const FORMAT: &str = "crypton-groups/v1";
/// Las etiquetas de las conversaciones miden 64 bytes: no pueden coincidir.
pub(super) const LABEL: &[u8] = b"grupos";
const MAX_GROUPS: usize = 100;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredGroup {
    id: String,
    name: String,
    me: String,
    /// Los demás, sin contar a `me`.
    members: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    format: String,
    groups: Vec<StoredGroup>,
}

pub(super) fn is_record(data: &[u8]) -> bool {
    core::str::from_utf8(data).is_ok_and(|t| {
        crypton_storage::read_json_str::<Stored>(t, "").is_ok_and(|s| s.format == FORMAT)
    })
}

#[derive(Debug, Clone)]
struct Group {
    id: [u8; 16],
    name: String,
    me: Fingerprint,
    /// Los que son ahora, con las renovaciones que constan.
    members: Vec<Fingerprint>,
    /// Los que se eligieron, que es lo que se guarda. Si se guardara a la sucesora
    /// de alguien, seguiría dentro después de saberse que era de un ladrón.
    chosen: Vec<Fingerprint>,
}

#[derive(Debug, Default)]
pub(super) struct Groups {
    revision: Option<Revision>,
    list: Vec<Group>,
}

/// Alguien de un grupo; `identity` es `None` si no se le conoce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupPerson {
    pub fingerprint: Fingerprint,
    pub identity: Option<IdentitySummary>,
}

#[derive(Debug, Clone)]
pub struct GroupMember {
    pub person: GroupPerson,
    /// Mensajes que se le pueden enviar antes de que responda.
    pub messages_left: usize,
}

/// Un grupo, tal como lo tiene esta instalación.
#[derive(Debug, Clone)]
pub struct GroupSummary {
    pub id: String,
    pub name: String,
    pub me: GroupPerson,
    /// Los demás miembros.
    pub members: Vec<GroupMember>,
}

/// Lo que cambia al editar un grupo.
#[derive(Debug, Clone, Default)]
pub struct GroupEdit {
    pub name: Option<String>,
    pub add: Vec<String>,
    /// Nombre, o huella si no se conoce a esa persona.
    pub remove: Vec<String>,
}

/// Una copia para cada miembro.
#[derive(Debug)]
pub struct GroupReport {
    pub group: String,
    /// Código común a todas las copias. No lo hay si son tarjetas.
    pub code: Option<String>,
    pub sent: Vec<MessageReport>,
    /// Miembros sin archivo, y por qué.
    pub failed: Vec<(String, String)>,
    pub warnings: Vec<String>,
}

/// Cómo se relaciona la lista de un mensaje con la que hay guardada.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupStatus {
    /// No está entre los grupos de esta instalación.
    New,
    Same,
    Differs {
        /// Nombre que tiene aquí, si es otro.
        name_here: Option<String>,
        /// Lo recibieron, pero no están en la lista de aquí.
        extra: Vec<GroupPerson>,
        /// Están en la lista de aquí, pero no se les envió.
        missing: Vec<GroupPerson>,
        /// Quien escribe no está en la lista de aquí.
        outsider: bool,
    },
}

/// El grupo al que se envió un mensaje recibido.
#[derive(Debug, Clone)]
pub struct GroupInfo {
    pub id: String,
    pub name: String,
    /// Todos los que figuran en la lista firmada.
    pub members: Vec<GroupPerson>,
    /// Si a otro miembro le sale otro, no recibió lo mismo.
    pub code: String,
    pub status: GroupStatus,
}

/// La identidad actual de alguien: si la renovó y consta aquí, la nueva.
fn current(ids: &[IdentitySummary], fp: Fingerprint) -> Fingerprint {
    let mut now = fp;
    // Con un tope, por si unos registros se apuntaran entre sí.
    for _ in 0..16 {
        let next = ids
            .iter()
            .find(|i| i.fingerprint == now && !i.trust.is_active())
            .and_then(|i| i.successor)
            .filter(|s| ids.iter().any(|i| i.fingerprint == *s));
        match next {
            Some(s) => now = s,
            None => break,
        }
    }
    now
}

fn person(ids: &[IdentitySummary], fp: Fingerprint) -> GroupPerson {
    GroupPerson {
        fingerprint: fp,
        identity: ids.iter().find(|i| i.fingerprint == fp).cloned(),
    }
}

impl GroupPerson {
    fn label(&self) -> String {
        self.identity.as_ref().map_or_else(
            || self.fingerprint.display_short(),
            |i| format!("«{}»", i.name),
        )
    }
}

impl Group {
    fn everyone(&self) -> Vec<Fingerprint> {
        [&[self.me], self.members.as_slice()].concat()
    }

    /// Sigue las renovaciones de identidad y quita repetidos.
    fn follow(&mut self, ids: &[IdentitySummary]) {
        self.me = current(ids, self.me);
        self.chosen.sort();
        self.chosen.dedup();
        self.members = self.chosen.iter().map(|m| current(ids, *m)).collect();
        self.members.sort();
        self.members.dedup();
        let me = self.me;
        self.members.retain(|m| *m != me);
    }

    fn check_size(&self) -> Result<()> {
        if self.members.is_empty() || self.members.len() >= MAX_GROUP_MEMBERS {
            return Err(Error::Policy(format!(
                "un grupo tiene entre 2 y {MAX_GROUP_MEMBERS} personas, contándote a ti"
            )));
        }
        Ok(())
    }
}

impl Groups {
    pub(super) fn record_name(store: &MessageStore) -> String {
        store.name_for(LABEL)
    }

    pub(super) fn load(store: &MessageStore, ids: &[IdentitySummary]) -> Result<Self> {
        let Some(r) = store.load(&Self::record_name(store))? else {
            return Ok(Self::default());
        };
        let bad = || Error::Corrupt("grupos guardados".into());
        let text = core::str::from_utf8(r.data.expose()).map_err(|_| bad())?;
        let stored: Stored = crypton_storage::read_json_str(text, "").map_err(|_| bad())?;
        if stored.format != FORMAT {
            return Err(bad());
        }
        let mut list = vec![];
        for g in stored.groups {
            let fp = |s: &String| Fingerprint::from_hex(s).map_err(|_| bad());
            let mut id = [0; 16];
            hex::decode_to_slice(&g.id, &mut id).map_err(|_| bad())?;
            let mut group = Group {
                id,
                name: g.name,
                me: fp(&g.me)?,
                members: vec![],
                chosen: g.members.iter().map(fp).collect::<Result<_>>()?,
            };
            group.follow(ids);
            list.push(group);
        }
        Ok(Self {
            revision: Some(r.revision),
            list,
        })
    }

    fn save(&mut self, store: &MessageStore) -> Result<()> {
        self.list.sort_by_key(|g| g.name.to_lowercase());
        let json = Secret::new(crypton_storage::to_json_pretty(&Stored {
            format: FORMAT.into(),
            groups: self
                .list
                .iter()
                .map(|g| StoredGroup {
                    id: hex::encode(g.id),
                    name: g.name.clone(),
                    me: g.me.to_hex(),
                    members: g.chosen.iter().map(Fingerprint::to_hex).collect(),
                })
                .collect(),
        })?);
        self.revision = Some(store.commit(
            &Self::record_name(store),
            self.revision.as_ref(),
            json.expose().as_bytes(),
            &[],
            &Default::default(),
        )?);
        Ok(())
    }

    /// Por identificador, por nombre o por el principio de su identificador. El
    /// identificador entero va antes: otro podría proponer un nombre igual a él.
    fn find(&self, selector: &str) -> Result<usize> {
        let s = selector.trim();
        let hex = s.to_ascii_lowercase();
        let is = |f: &dyn Fn(&Group) -> bool| self.list.iter().position(f);
        if let Some(i) = is(&|g| hex::encode(g.id) == hex)
            .or_else(|| is(&|g| g.name.to_lowercase() == s.to_lowercase()))
        {
            return Ok(i);
        }
        let mut by_prefix = (0..self.list.len()).filter(|i| {
            s.len() >= Fingerprint::MIN_PREFIX_HEX
                && hex::encode(self.list[*i].id).starts_with(&hex)
        });
        match (by_prefix.next(), by_prefix.next()) {
            (Some(i), None) => Ok(i),
            (Some(_), Some(_)) => Err(Error::Policy(format!("hay varios grupos «{s}»"))),
            _ => Err(Error::Policy(format!("no hay ningún grupo «{s}»"))),
        }
    }

    /// Dos grupos con el mismo nombre se confundirían al escribir.
    fn check_name(&self, name: &str, id: &[u8; 16]) -> Result<()> {
        check_group_name(name)?;
        let same = |g: &&Group| g.id != *id && g.name.to_lowercase() == name.to_lowercase();
        if self.list.iter().find(same).is_some() {
            return Err(Error::Policy(format!(
                "ya tienes otro grupo llamado «{name}»: cambia antes su nombre"
            )));
        }
        Ok(())
    }

    /// Compara lo que dice un mensaje con lo que hay aquí.
    pub(super) fn describe(
        &self,
        header: &GroupHeader,
        from: Fingerprint,
        text: &str,
        attachments: &[Attachment],
        ids: &[IdentitySummary],
    ) -> GroupInfo {
        let theirs: Vec<_> = header.members().iter().map(|m| current(ids, *m)).collect();
        let status = match self.list.iter().find(|g| g.id == *header.id()) {
            None => GroupStatus::New,
            Some(g) => {
                let ours = g.everyone();
                let only = |a: &[Fingerprint], b: &[Fingerprint]| -> Vec<_> {
                    a.iter()
                        .filter(|m| !b.contains(m))
                        .map(|m| person(ids, *m))
                        .collect()
                };
                let (extra, missing) = (only(&theirs, &ours), only(&ours, &theirs));
                let name_here = (g.name != header.name()).then(|| g.name.clone());
                let outsider = !ours.contains(&current(ids, from));
                if extra.is_empty() && missing.is_empty() && name_here.is_none() && !outsider {
                    GroupStatus::Same
                } else {
                    GroupStatus::Differs {
                        name_here,
                        extra,
                        missing,
                        outsider,
                    }
                }
            }
        };
        GroupInfo {
            id: hex::encode(header.id()),
            name: header.name().to_owned(),
            members: theirs.iter().map(|m| person(ids, *m)).collect(),
            code: hex::encode(header.code(text, attachments)),
            status,
        }
    }
}

/// Nombres libres en `dir`: neutros, para que no digan a quién va cada uno.
fn free_names(dir: &Path, stem: &str, count: usize) -> Result<Vec<PathBuf>> {
    if !dir.is_dir() {
        return Err(Error::Policy(format!(
            "la carpeta no existe: {}",
            dir.display()
        )));
    }
    (1..10_000)
        .map(|k| -> Vec<_> {
            (1..=count)
                .map(|n| dir.join(format!("{stem}-{k}-{n}.crp")))
                .collect()
        })
        .find(|names| names.iter().all(|n| !n.exists()))
        .ok_or_else(|| Error::Policy("hay demasiados archivos en esa carpeta".into()))
}

impl Crypton {
    fn open_groups(&self, credential: &Credential) -> Result<(Unlocked, MessageStore, Groups)> {
        let unlocked = self.unlock_for(credential, Operation::Messages)?;
        let store = self.keystore.messages(&unlocked)?;
        let groups = Groups::load(&store, &self.identities())?;
        Ok((unlocked, store, groups))
    }

    fn summary(&self, store: &MessageStore, g: &Group) -> Result<GroupSummary> {
        let ids = self.identities();
        let now = now_unix();
        let members = g
            .members
            .iter()
            .map(|m| {
                let person = person(&ids, *m);
                let ready = person
                    .identity
                    .as_ref()
                    .is_some_and(|i| check_usable(i).is_ok());
                let messages_left = if ready {
                    let c = self.conversation(store, &g.me, m)?;
                    if c.channel.state() == State::Closed {
                        0
                    } else {
                        c.channel.messages_left(now)
                    }
                } else {
                    0
                };
                Ok(GroupMember {
                    person,
                    messages_left,
                })
            })
            .collect::<Result<_>>()?;
        Ok(GroupSummary {
            id: hex::encode(g.id),
            name: g.name.clone(),
            me: person(&ids, g.me),
            members,
        })
    }

    pub(super) fn group_summaries(&self, store: &MessageStore) -> Result<Vec<GroupSummary>> {
        Groups::load(store, &self.identities())?
            .list
            .iter()
            .map(|g| self.summary(store, g))
            .collect()
    }

    /// Grupos de esta instalación.
    pub fn groups(&self, credential: &Credential) -> Result<Vec<GroupSummary>> {
        let unlocked = self.unlock_for(credential, Operation::Messages)?;
        self.group_summaries(&self.keystore.messages(&unlocked)?)
    }

    /// Crea un grupo aquí. Los demás lo conocen al recibir el primer mensaje.
    pub fn create_group(
        &self,
        credential: &Credential,
        me: Option<&str>,
        name: &str,
        members: &[String],
    ) -> Result<GroupSummary> {
        let me = self.messaging_identity(me)?.fingerprint;
        let members = members
            .iter()
            .map(|m| Ok(self.messaging_peer(m)?.fingerprint))
            .collect::<Result<_>>()?;
        let (_unlocked, store, mut groups) = self.open_groups(credential)?;
        if groups.list.len() >= MAX_GROUPS {
            return Err(Error::Policy("hay demasiados grupos".into()));
        }
        let mut group = Group {
            id: new_group_id()?,
            name: name.trim().to_owned(),
            me,
            members: vec![],
            chosen: members,
        };
        group.follow(&self.identities());
        group.check_size()?;
        groups.check_name(&group.name, &group.id)?;
        let summary = self.summary(&store, &group)?;
        groups.list.push(group);
        groups.save(&store)?;
        self.event("message.group", Outcome::Ok, None);
        Ok(summary)
    }

    /// Cambia el nombre o los miembros, solo en esta instalación. Los demás lo
    /// ven en el siguiente mensaje y deciden si hacen lo mismo.
    pub fn edit_group(
        &self,
        credential: &Credential,
        group: &str,
        edit: &GroupEdit,
    ) -> Result<GroupSummary> {
        let ids = self.identities();
        let (_unlocked, store, mut groups) = self.open_groups(credential)?;
        let i = groups.find(group)?;
        let mut g = groups.list[i].clone();
        for r in &edit.remove {
            let is = |m: &Fingerprint| {
                m.matches_prefix(r)
                    || ids
                        .iter()
                        .any(|i| i.fingerprint == *m && i.name.eq_ignore_ascii_case(r.trim()))
            };
            let found: Vec<_> = g.members.iter().filter(|m| is(m)).copied().collect();
            match found[..] {
                [one] => g.chosen.retain(|m| current(&ids, *m) != one),
                [] => {
                    return Err(Error::Policy(format!("«{r}» no está en el grupo")));
                }
                _ => {
                    return Err(Error::Policy(format!(
                        "hay varios miembros «{r}»: indica su huella"
                    )));
                }
            }
        }
        g.follow(&ids);
        for a in &edit.add {
            g.chosen.push(self.messaging_peer(a)?.fingerprint);
        }
        if let Some(n) = &edit.name {
            g.name = n.trim().to_owned();
        }
        g.follow(&ids);
        g.check_size()?;
        groups.check_name(&g.name, &g.id)?;
        let summary = self.summary(&store, &g)?;
        groups.list[i] = g;
        groups.save(&store)?;
        self.event("message.group", Outcome::Ok, None);
        Ok(summary)
    }

    /// Adopta el nombre y los miembros que dice un mensaje recibido.
    pub fn adopt_group(&self, credential: &Credential, message: &str) -> Result<GroupSummary> {
        let (header, me) = self.with_message(credential, message, |store, c, i| {
            let body = c.piece(store, &received_piece(&c.inbox[i].id))?;
            match Body::parse(body.expose())?.content {
                Content::Text { group: Some(g), .. } => Ok((g, c.channel.me())),
                _ => Err(Error::Policy("ese mensaje no es de un grupo".into())),
            }
        })?;
        let ids = self.identities();
        let (_unlocked, store, mut groups) = self.open_groups(credential)?;
        let mut g = Group {
            id: *header.id(),
            name: header.name().to_owned(),
            me,
            members: vec![],
            chosen: header
                .members()
                .iter()
                .filter(|m| **m != me)
                .copied()
                .collect(),
        };
        g.follow(&ids);
        g.check_size()?;
        groups.check_name(&g.name, &g.id)?;
        let summary = self.summary(&store, &g)?;
        match groups.list.iter().position(|o| o.id == g.id) {
            Some(i) => groups.list[i] = g,
            None if groups.list.len() >= MAX_GROUPS => {
                return Err(Error::Policy("hay demasiados grupos".into()));
            }
            None => groups.list.push(g),
        }
        groups.save(&store)?;
        self.event("message.group", Outcome::Ok, None);
        Ok(summary)
    }

    /// Olvida un grupo aquí. No borra conversaciones ni avisa a nadie.
    pub fn delete_group(&self, credential: &Credential, group: &str) -> Result<()> {
        let (_unlocked, store, mut groups) = self.open_groups(credential)?;
        let i = groups.find(group)?;
        groups.list.remove(i);
        groups.save(&store)?;
        self.event("message.group", Outcome::Ok, None);
        Ok(())
    }

    /// Escribe en `dir` una copia para cada miembro. O se puede cifrar para
    /// todos, o no se envía a nadie: la lista firmada dice quién lo recibe.
    pub fn send_group_message(
        &self,
        credential: &Credential,
        group: &str,
        draft: MessageDraft,
        dir: &Path,
    ) -> Result<GroupReport> {
        let r = self.send_group_inner(credential, group, draft, dir);
        self.logged("message.group-send", r)
    }

    fn send_group_inner(
        &self,
        credential: &Credential,
        group: &str,
        draft: MessageDraft,
        dir: &Path,
    ) -> Result<GroupReport> {
        let (unlocked, store, groups) = self.open_groups(credential)?;
        let g = &groups.list[groups.find(group)?];
        g.check_size()?;
        let me = self.messaging_identity(Some(&g.me.to_hex()))?;
        let names = free_names(dir, "mensaje", g.members.len())?;
        let blocked: Vec<_> = self
            .summary(&store, g)?
            .members
            .iter()
            .filter(|m| m.messages_left == 0)
            .map(|m| m.person.label())
            .collect();
        if !blocked.is_empty() {
            return Err(Error::Message(format!(
                "no se ha enviado a nadie, porque ahora no puedes escribir a {}: pídele una tarjeta o su nueva identidad, o quítalo del grupo",
                blocked.join(", ")
            )));
        }
        let attachments = read_attachments(&draft.attachments)?;
        let header = GroupHeader::new(g.id, &g.name, g.everyone())?;
        let code = hex::encode(header.code(draft.text.expose(), &attachments));
        let content = Content::Text {
            text: draft.text,
            attachments,
            group: Some(header),
        };
        let now = now_unix();
        let mut ready = vec![];
        for m in &g.members {
            let peer = self.messaging_peer(&m.to_hex())?;
            let r = self.ready_for(&unlocked, &me, peer)?;
            // Un ensayo sobre una copia: lo que fuera a fallar, antes de enviar.
            let _ = r
                .conversation
                .channel
                .clone()
                .prepare(content.clone(), now)?;
            ready.push(r);
        }
        self.deliver_all(&g.name, Some(code), ready, names, |c, r, out| {
            c.send_ready(r, content.clone(), out, false)
        })
    }

    /// Crea en `dir` una tarjeta para cada miembro al que se le puede dar.
    pub fn create_group_cards(
        &self,
        credential: &Credential,
        group: &str,
        dir: &Path,
    ) -> Result<GroupReport> {
        let r = (|| {
            let (unlocked, _store, groups) = self.open_groups(credential)?;
            let g = &groups.list[groups.find(group)?];
            let me = self.messaging_identity(Some(&g.me.to_hex()))?;
            let ids = self.identities();
            let (mut ready, mut failed) = (vec![], vec![]);
            for m in &g.members {
                match self
                    .messaging_peer(&m.to_hex())
                    .and_then(|p| self.ready_for(&unlocked, &me, p))
                {
                    Ok(r) => ready.push(r),
                    Err(e) => failed.push((person(&ids, *m).label(), e.to_string())),
                }
            }
            if ready.is_empty() {
                return Err(Error::Policy(
                    "no conoces a nadie del grupo: importa sus documentos de identidad".into(),
                ));
            }
            let names = free_names(dir, "tarjeta", ready.len())?;
            let mut report = self.deliver_all(&g.name, None, ready, names, |c, r, out| {
                c.card_ready(r, out, false)
            })?;
            report.failed.extend(failed);
            Ok(report)
        })();
        self.logged("message.group-cards", r)
    }

    /// Cada copia es independiente: si una falla, las demás siguen valiendo.
    fn deliver_all(
        &self,
        group: &str,
        code: Option<String>,
        ready: Vec<Ready>,
        names: Vec<PathBuf>,
        send: impl Fn(&Self, Ready, &Path) -> Result<MessageReport>,
    ) -> Result<GroupReport> {
        let (mut sent, mut failed, mut first) = (vec![], vec![], None);
        for (r, out) in ready.into_iter().zip(names) {
            let name = format!("«{}»", r.peer.name);
            match send(self, r, &out) {
                Ok(done) => sent.push(done),
                Err(e) => {
                    failed.push((name, e.to_string()));
                    first.get_or_insert(e);
                }
            }
        }
        if let (true, Some(e)) = (sent.is_empty(), first) {
            return Err(e);
        }
        let mut warnings: Vec<String> = vec![];
        for w in sent.iter().flat_map(|r| &r.warnings) {
            if !warnings.contains(w) {
                warnings.push(w.clone());
            }
        }
        Ok(GroupReport {
            group: group.to_owned(),
            code,
            sent,
            failed,
            warnings,
        })
    }
}
