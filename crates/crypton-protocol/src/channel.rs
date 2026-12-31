//! Estado de la conversación con un contacto y sus reglas (especificación,
//! § 5 a 7).

use std::collections::BTreeMap;

use crypton_crypto::rng;
use crypton_crypto::xwing::XWingSecret;
use crypton_identity::{PrivateIdentity, PublicIdentity};
use crypton_types::{Fingerprint, Secret};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    Body, Card, Content, Envelope, KeyId, OfferedKey, ProtocolError, ReceptionKey, Result,
    MAX_ACKS, MAX_CLOCK_SKEW_SECS, MAX_LIVE_KEYS, MAX_VALIDITY_SECS, TARGET_KEYS,
};

const FORMAT: &str = "crypton-channel/v1";
/// Claves de más que se ofrecen mientras no se sabe si llegaron las anteriores.
const EXTRA_KEYS: usize = 2;
/// Series del otro que se recuerdan (cambia de serie al empezar de nuevo).
const MAX_STREAMS: usize = 4;
/// Tramos (primero, último) de mensajes que faltan.
type Gaps = Vec<(u64, u64)>;
/// Tramos de mensajes sin recibir que se recuerdan por serie.
pub const MAX_GAPS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// Aún no se ha demostrado que el otro lee lo que se le envía.
    Started,
    /// El otro ha demostrado tener sus claves en esta conversación.
    Established,
    Closed,
}

#[derive(Debug, Clone)]
struct OwnKey {
    key: ReceptionKey,
    /// En qué entrega se ofreció; 0 es una tarjeta.
    batch: u64,
    /// Se sabe que el otro la tiene.
    delivered: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Stream {
    id: [u8; 16],
    highest: u64,
    /// Lo que falta por debajo de `highest`.
    gaps: Gaps,
}

/// Una clave ajena sirve si no ha caducado ni la creó un reloj muy adelantado: el
/// otro pudo corregirlo y ya no tenerla.
fn usable(k: &OfferedKey, now: u64) -> bool {
    let latest = now
        .saturating_add(MAX_VALIDITY_SECS)
        .saturating_add(MAX_CLOCK_SKEW_SECS);
    k.expires > now && k.expires <= latest
}

impl Stream {
    fn has(&self, n: u64) -> bool {
        n <= self.highest && !self.gaps.iter().any(|(a, b)| (*a..=*b).contains(&n))
    }

    fn mark(&mut self, n: u64) {
        if n > self.highest {
            if n - self.highest > 1 {
                self.gaps.push((self.highest + 1, n - 1));
            }
            self.highest = n;
        } else if let Some(i) = self.gaps.iter().position(|(a, b)| (*a..=*b).contains(&n)) {
            let (a, b) = self.gaps.remove(i);
            if n < b {
                self.gaps.insert(i, (n + 1, b));
            }
            if a < n {
                self.gaps.insert(i, (a, n - 1));
            }
        }
        // Lo más antiguo se da por perdido: si llegara, se rechazaría.
        let excess = self.gaps.len().saturating_sub(MAX_GAPS);
        self.gaps.drain(..excess);
    }
}

/// Mensaje enviado que el otro aún no ha confirmado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pending {
    pub id: [u8; 32],
    pub counter: u64,
    pub created: u64,
    pub expires: u64,
    batch: u64,
}

#[derive(Debug, Clone, Copy)]
struct Opened {
    message: [u8; 32],
    expires: u64,
}

/// Mensaje listo para cifrar. Consume una clave del otro: no se puede repetir.
#[derive(Debug)]
#[must_use = "hay que cifrarlo y pasarlo a `record_sent`"]
pub struct Outgoing {
    /// Clave de un solo uso para la que se cifra el contenedor interior.
    pub key: OfferedKey,
    /// Contenido del contenedor interior, que hay que firmar.
    pub body: Secret<Vec<u8>>,
    counter: u64,
    created: u64,
    expires: u64,
    batch: u64,
    wants_ack: bool,
    closes: bool,
}

/// Qué hacer con un sobre recibido.
#[derive(Debug)]
pub enum Lookup {
    /// Clave con la que se abre el contenedor interior.
    Open(Box<XWingSecret>),
    /// Ya se abrió. Si es exactamente el mismo mensaje, el otro no recibió el
    /// acuse: queda pendiente otra vez y hay que guardar el canal.
    AlreadyOpened { ack_again: bool },
    /// Es otro mensaje, cifrado para una clave que ya se usó: no se puede abrir.
    KeyReused,
}

/// Mensaje aceptado.
#[derive(Debug)]
pub struct Received {
    pub counter: u64,
    pub created: u64,
    pub content: Content,
    /// Mensajes propios que confirma: ya no están pendientes.
    pub acknowledged: Vec<[u8; 32]>,
    /// Mensajes anteriores de esta serie que no han llegado. A partir de
    /// [`MAX_GAPS`] puede que sean más.
    pub missing: u64,
    /// Con un cierre: mensajes propios que se quedan sin confirmar.
    pub unconfirmed: usize,
    /// La fecha es posterior al reloj de este equipo.
    pub from_the_future: bool,
    /// Traía claves fechadas tan adelante que no se han guardado.
    pub keys_ignored: bool,
}

/// Conversación con un contacto: claves, contadores y acuses. Contiene claves
/// privadas; se guarda con [`Channel::to_secret_bytes`], siempre sellado.
///
/// No debe entrar en las copias de seguridad: restauraría claves ya gastadas.
#[derive(Debug, Clone)]
pub struct Channel {
    me: Fingerprint,
    peer: Fingerprint,
    state: State,
    stream: [u8; 16],
    sent: u64,
    batch: u64,
    own_keys: Vec<OwnKey>,
    peer_keys: Vec<OfferedKey>,
    /// Claves del otro ya gastadas o descartadas: nunca se repiten. Se recuerdan
    /// un plazo más después de caducar, por si el reloj saltó y se corrige.
    spent: BTreeMap<KeyId, u64>,
    /// Claves propias ya usadas, para distinguir un duplicado.
    opened: BTreeMap<KeyId, Opened>,
    streams: Vec<Stream>,
    pending: Vec<Pending>,
    owed: Vec<[u8; 32]>,
}

impl Channel {
    pub fn new(me: Fingerprint, peer: Fingerprint) -> Result<Self> {
        if me == peer {
            return Err(ProtocolError::WrongRecipient);
        }
        Ok(Self {
            me,
            peer,
            state: State::Started,
            stream: rng::random_array()?,
            sent: 0,
            batch: 0,
            own_keys: vec![],
            peer_keys: vec![],
            spent: BTreeMap::new(),
            opened: BTreeMap::new(),
            streams: vec![],
            pending: vec![],
            owed: vec![],
        })
    }

    pub fn me(&self) -> Fingerprint {
        self.me
    }

    pub fn peer(&self) -> Fingerprint {
        self.peer
    }

    pub fn state(&self) -> State {
        self.state
    }

    pub fn pending(&self) -> &[Pending] {
        &self.pending
    }

    /// Mensajes recibidos sin confirmar.
    pub fn owed_acks(&self) -> usize {
        self.owed.len()
    }

    /// Mensajes que se pueden enviar antes de recibir claves nuevas.
    pub fn messages_left(&self, now: u64) -> usize {
        self.peer_keys.iter().filter(|k| usable(k, now)).count()
    }

    /// ¿Es para esta conversación un sobre con esta clave?
    pub fn knows_key(&self, key: &KeyId) -> bool {
        self.own_keys.iter().any(|k| k.key.id() == *key) || self.opened.contains_key(key)
    }

    /// Borra todo lo caducado. Se llama sola en cada operación; conviene
    /// llamarla también al abrir el almacén.
    pub fn purge(&mut self, now: u64) {
        self.own_keys.retain(|k| k.key.expires > now);
        self.peer_keys.retain(|k| k.expires > now);
        self.spent
            .retain(|_, e| e.saturating_add(MAX_VALIDITY_SECS) > now);
        self.opened.retain(|_, o| o.expires > now);
        self.pending.retain(|p| p.expires > now);
    }

    /// Cierra sin avisar al otro (contacto revocado, identidad retirada).
    pub fn close(&mut self) {
        self.state = State::Closed;
        self.own_keys.clear();
        // El otro borra las suyas al recibir el cierre: ya no sirven.
        for k in self.peer_keys.drain(..) {
            self.spent.insert(k.id(), k.expires);
        }
        self.pending.clear();
        self.owed.clear();
    }

    /// Claves del otro que no se pueden volver a usar, y cuándo caducan. Hay que
    /// conservarlas aunque se borre la conversación.
    pub fn spent_keys(&self) -> impl Iterator<Item = (KeyId, u64)> + '_ {
        self.spent.iter().map(|(k, e)| (*k, *e))
    }

    /// Recupera lo que dio [`Channel::spent_keys`] en una conversación borrada.
    pub fn forbid_keys(&mut self, keys: impl IntoIterator<Item = (KeyId, u64)>) {
        self.spent.extend(keys);
        let spent = &self.spent;
        self.peer_keys.retain(|k| !spent.contains_key(&k.id()));
    }

    /// Una tarjeta nueva, propia o del otro, empieza otra conversación.
    fn reopen(&mut self) -> Result<()> {
        if self.state == State::Closed {
            self.stream = rng::random_array()?;
            self.sent = 0;
            self.state = State::Started;
        }
        Ok(())
    }

    fn new_keys(&mut self, count: usize, batch: u64, expires: u64) -> Vec<OfferedKey> {
        (0..count)
            .map(|_| {
                let key = ReceptionKey::generate(expires);
                let offer = key.offer();
                self.own_keys.push(OwnKey {
                    key,
                    batch,
                    delivered: false,
                });
                offer
            })
            .collect()
    }

    /// Crea una tarjeta para que el contacto pueda escribir. Si no caben más
    /// claves, retira las más antiguas que no consta que recibiera. Si falla, el
    /// canal no cambia.
    pub fn issue_card(&mut self, me: &dyn PrivateIdentity, now: u64) -> Result<Vec<u8>> {
        let mut next = self.clone();
        let card = next.issue_card_unchecked(me, now)?;
        *self = next;
        Ok(card)
    }

    fn issue_card_unchecked(&mut self, me: &dyn PrivateIdentity, now: u64) -> Result<Vec<u8>> {
        if me.fingerprint() != self.me {
            return Err(ProtocolError::WrongSender);
        }
        self.purge(now);
        self.reopen()?;
        while self.own_keys.len() + TARGET_KEYS > MAX_LIVE_KEYS {
            let i = self.own_keys.iter().position(|k| !k.delivered).unwrap_or(0);
            self.own_keys.remove(i);
        }
        let expires = now.saturating_add(MAX_VALIDITY_SECS);
        let keys = self.new_keys(TARGET_KEYS, 0, expires);
        Card::issue(me, &self.peer, now, expires, &keys)
    }

    /// Acepta la tarjeta del contacto. Devuelve cuántas claves aporta.
    pub fn import_card(&mut self, data: &[u8], peer: &PublicIdentity, now: u64) -> Result<usize> {
        if peer.fingerprint() != self.peer {
            return Err(ProtocolError::WrongSender);
        }
        let card = Card::verify(data, peer, &self.me, now)?;
        self.purge(now);
        let added = self.add_peer_keys(card.keys, now);
        if added > 0 {
            self.reopen()?;
        }
        Ok(added)
    }

    /// Ignora las repetidas, las gastadas, las caducadas y las muy adelantadas.
    fn add_peer_keys(&mut self, keys: Vec<OfferedKey>, now: u64) -> usize {
        let mut added = 0;
        for k in keys {
            let id = k.id();
            if usable(&k, now)
                && !self.spent.contains_key(&id)
                && self.peer_keys.iter().all(|o| o.id() != id)
            {
                self.peer_keys.push(k);
                added += 1;
            }
        }
        let excess = self.peer_keys.len().saturating_sub(MAX_LIVE_KEYS);
        self.peer_keys.drain(..excess);
        added
    }

    /// Prepara un mensaje: gasta una clave del otro, sube el contador y añade
    /// los acuses pendientes y claves nuevas. Si falla, el canal no cambia.
    pub fn prepare(&mut self, content: Content, now: u64) -> Result<Outgoing> {
        let mut next = self.clone();
        let outgoing = next.prepare_unchecked(content, now)?;
        *self = next;
        Ok(outgoing)
    }

    fn prepare_unchecked(&mut self, content: Content, now: u64) -> Result<Outgoing> {
        if self.state == State::Closed {
            return Err(ProtocolError::Closed);
        }
        self.purge(now);
        if matches!(content, Content::Ack) && self.owed.is_empty() {
            return Err(ProtocolError::NothingToAcknowledge);
        }
        // La que más tarde caduca: es la más nueva, y la que con más seguridad
        // conserva el otro.
        let i = (0..self.peer_keys.len())
            .filter(|i| usable(&self.peer_keys[*i], now))
            .max_by_key(|i| self.peer_keys[*i].expires)
            .ok_or(if self.peer_keys.is_empty() {
                ProtocolError::NoKeys
            } else {
                ProtocolError::FromTheFuture
            })?;
        let key = self.peer_keys.remove(i);
        self.spent.insert(key.id(), key.expires);

        let created = now;
        let limit = now.saturating_add(MAX_VALIDITY_SECS);
        let expires = limit.min(key.expires);
        self.batch += 1;
        let closes = matches!(content, Content::Close);
        let count = if closes { 0 } else { self.keys_to_offer() };
        let new_keys = self.new_keys(count, self.batch, limit);
        let acks = self.owed.drain(..self.owed.len().min(MAX_ACKS)).collect();
        self.sent = self
            .sent
            .checked_add(1)
            .ok_or(ProtocolError::CorruptState("contador agotado"))?;
        let wants_ack = content.wants_ack();
        let body = Body {
            stream: self.stream,
            counter: self.sent,
            from: self.me,
            to: self.peer,
            key: key.id(),
            created,
            expires,
            acks,
            new_keys,
            content,
        }
        .encode()?;
        Ok(Outgoing {
            key,
            body,
            counter: self.sent,
            created,
            expires,
            batch: self.batch,
            wants_ack,
            closes,
        })
    }

    /// Completa las que se sabe que el otro tiene; si ya hay otras en camino,
    /// ofrece solo unas pocas para no acumular.
    fn keys_to_offer(&self) -> usize {
        let delivered = self.own_keys.iter().filter(|k| k.delivered).count();
        let in_flight = self.own_keys.len() - delivered;
        let wanted = TARGET_KEYS.saturating_sub(delivered);
        let wanted = if in_flight >= TARGET_KEYS {
            wanted.min(EXTRA_KEYS)
        } else {
            wanted
        };
        wanted.min(MAX_LIVE_KEYS.saturating_sub(self.own_keys.len()))
    }

    /// Anota el mensaje ya cifrado y devuelve el contenido del contenedor
    /// exterior. Después hay que guardar el canal, y solo entonces entregar el
    /// archivo.
    pub fn record_sent(&mut self, outgoing: Outgoing, inner: &[u8]) -> Vec<u8> {
        let envelope = Envelope {
            key: outgoing.key.id(),
            inner,
        };
        if outgoing.closes {
            self.close();
        } else if outgoing.wants_ack {
            self.pending.push(Pending {
                id: envelope.message_id(),
                counter: outgoing.counter,
                created: outgoing.created,
                expires: outgoing.expires,
                batch: outgoing.batch,
            });
        }
        envelope.encode()
    }

    /// Busca la clave que abre un sobre recibido.
    pub fn lookup(&mut self, envelope: &Envelope, now: u64) -> Result<Lookup> {
        self.purge(now);
        if let Some(k) = self.own_keys.iter().find(|k| k.key.id() == envelope.key) {
            return Ok(Lookup::Open(Box::new(k.key.secret())));
        }
        let Some(done) = self.opened.get(&envelope.key) else {
            return Err(ProtocolError::UnknownKey);
        };
        if done.message != envelope.message_id() {
            return Ok(Lookup::KeyReused);
        }
        let ack_again = self.state != State::Closed && done.expires > now;
        if ack_again {
            let id = done.message;
            self.owe(id);
        }
        Ok(Lookup::AlreadyOpened { ack_again })
    }

    fn owe(&mut self, message: [u8; 32]) {
        if !self.owed.contains(&message) {
            self.owed.push(message);
        }
    }

    /// Valida un mensaje abierto y actualiza la conversación. `signer` es quien
    /// firmó el contenedor interior, con la firma ya comprobada; quien llama
    /// comprueba además que ese contacto no está revocado.
    ///
    /// Si devuelve un error, el canal no cambia y el contenido no debe
    /// mostrarse. Si acepta, la clave privada ya no está en el canal: hay que
    /// guardarlo **antes** de mostrar el mensaje.
    pub fn accept(
        &mut self,
        envelope: &Envelope,
        signer: Option<Fingerprint>,
        body: &[u8],
        now: u64,
    ) -> Result<Received> {
        let used = self
            .own_keys
            .iter()
            .position(|k| k.key.id() == envelope.key && k.key.expires > now)
            .ok_or(ProtocolError::UnknownKey)?;
        if signer != Some(self.peer) {
            return Err(ProtocolError::WrongSender);
        }
        let body = Body::parse(body)?;
        if body.from != self.peer {
            return Err(ProtocolError::WrongSender);
        }
        if body.to != self.me {
            return Err(ProtocolError::WrongRecipient);
        }
        if body.key != envelope.key {
            return Err(ProtocolError::LayerMismatch);
        }
        body.check_validity(now)?;
        let stream = self.streams.iter().position(|s| s.id == body.stream);
        if stream.is_some_and(|i| self.streams[i].has(body.counter)) {
            return Err(ProtocolError::Repeated);
        }

        // A partir de aquí no puede fallar nada.
        let used = self.own_keys.remove(used);
        let message = envelope.message_id();
        self.opened.insert(
            envelope.key,
            Opened {
                message,
                expires: used.key.expires,
            },
        );
        // Usar una clave demuestra que recibió toda su entrega.
        if used.batch != 0 {
            self.state = State::Established;
            self.deliver(used.batch);
        }
        let i = stream.unwrap_or_else(|| {
            if self.streams.len() == MAX_STREAMS {
                self.streams.remove(0);
            }
            self.streams.push(Stream {
                id: body.stream,
                highest: 0,
                gaps: vec![],
            });
            self.streams.len() - 1
        });
        self.streams[i].mark(body.counter);
        let missing = self.streams[i]
            .gaps
            .iter()
            .fold(0u64, |n, (a, b)| n.saturating_add(b - a + 1));

        let mut acknowledged = vec![];
        for id in &body.acks {
            // Solo cuenta lo que se envió a este contacto y sigue pendiente.
            if let Some(i) = self.pending.iter().position(|p| p.id == *id) {
                let p = self.pending.remove(i);
                self.state = State::Established;
                self.deliver(p.batch);
                acknowledged.push(*id);
            }
        }
        self.purge(now);
        let keys_ignored = body
            .new_keys
            .iter()
            .any(|k| k.expires > now && !usable(k, now));
        self.add_peer_keys(body.new_keys, now);
        if body.content.wants_ack() {
            self.owe(message);
        }
        let mut unconfirmed = 0;
        if matches!(body.content, Content::Close) {
            unconfirmed = self.pending.len();
            self.close();
        }
        Ok(Received {
            counter: body.counter,
            created: body.created,
            content: body.content,
            acknowledged,
            missing,
            unconfirmed,
            from_the_future: body.created > now,
            keys_ignored,
        })
    }

    fn deliver(&mut self, batch: u64) {
        for k in self.own_keys.iter_mut().filter(|k| k.batch == batch) {
            k.delivered = true;
        }
    }

    /// Estado completo, con las claves privadas. Solo para guardarlo sellado.
    pub fn to_secret_bytes(&self) -> Result<Secret<Vec<u8>>> {
        let stored = Stored::from(self);
        // Reservado de más: al crecer quedarían copias de las claves en memoria.
        let size = 8192
            + 512 * (self.own_keys.len() + self.spent.len() + self.opened.len())
            + 3072 * self.peer_keys.len()
            + 512 * (self.pending.len() + self.owed.len())
            + 64 * MAX_GAPS * MAX_STREAMS;
        let mut out = Secret::new(Vec::with_capacity(size));
        serde_json::to_writer(out.expose_mut(), &stored)
            .map_err(|_| ProtocolError::CorruptState("no se puede guardar"))?;
        Ok(out)
    }

    pub fn from_secret_bytes(data: &[u8]) -> Result<Self> {
        let stored: Stored = serde_json::from_slice(data)
            .map_err(|_| ProtocolError::CorruptState("no se puede leer"))?;
        stored.try_into()
    }
}

// Forma guardada. Es privada para que nadie serialice claves por accidente.

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    format: String,
    me: String,
    peer: String,
    state: State,
    stream: String,
    sent: u64,
    batch: u64,
    own_keys: Vec<StoredOwnKey>,
    peer_keys: Vec<(String, u64)>,
    spent: Vec<(String, u64)>,
    opened: Vec<(String, String, u64)>,
    streams: Vec<(String, u64, Gaps)>,
    pending: Vec<StoredPending>,
    owed: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredOwnKey {
    seed: Zeroizing<String>,
    expires: u64,
    batch: u64,
    delivered: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredPending {
    id: String,
    counter: u64,
    created: u64,
    expires: u64,
    batch: u64,
}

impl From<&Channel> for Stored {
    fn from(c: &Channel) -> Self {
        Self {
            format: FORMAT.into(),
            me: c.me.to_hex(),
            peer: c.peer.to_hex(),
            state: c.state,
            stream: hex::encode(c.stream),
            sent: c.sent,
            batch: c.batch,
            own_keys: c
                .own_keys
                .iter()
                .map(|k| StoredOwnKey {
                    seed: Zeroizing::new(hex::encode(k.key.seed())),
                    expires: k.key.expires,
                    batch: k.batch,
                    delivered: k.delivered,
                })
                .collect(),
            peer_keys: c
                .peer_keys
                .iter()
                .map(|k| (hex::encode(k.public()), k.expires))
                .collect(),
            spent: c
                .spent
                .iter()
                .map(|(k, e)| (hex::encode(k.0), *e))
                .collect(),
            opened: c
                .opened
                .iter()
                .map(|(k, o)| (hex::encode(k.0), hex::encode(o.message), o.expires))
                .collect(),
            streams: c
                .streams
                .iter()
                .map(|s| (hex::encode(s.id), s.highest, s.gaps.clone()))
                .collect(),
            pending: c
                .pending
                .iter()
                .map(|p| StoredPending {
                    id: hex::encode(p.id),
                    counter: p.counter,
                    created: p.created,
                    expires: p.expires,
                    batch: p.batch,
                })
                .collect(),
            owed: c.owed.iter().map(hex::encode).collect(),
        }
    }
}

fn unhex<const N: usize>(s: &str) -> Result<[u8; N]> {
    let mut out = [0u8; N];
    hex::decode_to_slice(s, &mut out)
        .map_err(|_| ProtocolError::CorruptState("valor hexadecimal no válido"))?;
    Ok(out)
}

impl TryFrom<Stored> for Channel {
    type Error = ProtocolError;

    fn try_from(s: Stored) -> Result<Self> {
        if s.format != FORMAT {
            return Err(ProtocolError::CorruptState("formato desconocido"));
        }
        let valid_gaps = |highest: u64, gaps: &[(u64, u64)]| {
            gaps.len() <= MAX_GAPS
                && gaps.iter().all(|(a, b)| 0 < *a && a <= b && *b < highest)
                && gaps.windows(2).all(|w| w[0].1 < w[1].0)
        };
        if s.own_keys.len() > MAX_LIVE_KEYS
            || s.peer_keys.len() > MAX_LIVE_KEYS
            || s.streams.len() > MAX_STREAMS
            || !s.streams.iter().all(|(_, h, g)| valid_gaps(*h, g))
        {
            return Err(ProtocolError::CorruptState("fuera de límites"));
        }
        Ok(Self {
            me: Fingerprint::from_bytes(unhex(&s.me)?),
            peer: Fingerprint::from_bytes(unhex(&s.peer)?),
            state: s.state,
            stream: unhex(&s.stream)?,
            sent: s.sent,
            batch: s.batch,
            own_keys: s
                .own_keys
                .iter()
                .map(|k| {
                    Ok(OwnKey {
                        key: ReceptionKey::from_seed(unhex(&k.seed)?, k.expires),
                        batch: k.batch,
                        delivered: k.delivered,
                    })
                })
                .collect::<Result<_>>()?,
            peer_keys: s
                .peer_keys
                .iter()
                .map(|(k, e)| OfferedKey::new(&unhex(k)?, *e))
                .collect::<Result<_>>()?,
            spent: s
                .spent
                .iter()
                .map(|(k, e)| Ok((KeyId(unhex(k)?), *e)))
                .collect::<Result<_>>()?,
            opened: s
                .opened
                .iter()
                .map(|(k, m, expires)| {
                    let message = unhex(m)?;
                    let expires = *expires;
                    Ok((KeyId(unhex(k)?), Opened { message, expires }))
                })
                .collect::<Result<_>>()?,
            streams: s
                .streams
                .into_iter()
                .map(|(id, highest, gaps)| {
                    Ok(Stream {
                        id: unhex(&id)?,
                        highest,
                        gaps,
                    })
                })
                .collect::<Result<_>>()?,
            pending: s
                .pending
                .iter()
                .map(|p| {
                    Ok(Pending {
                        id: unhex(&p.id)?,
                        counter: p.counter,
                        created: p.created,
                        expires: p.expires,
                        batch: p.batch,
                    })
                })
                .collect::<Result<_>>()?,
            owed: s.owed.iter().map(|o| unhex(o)).collect::<Result<_>>()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stream() -> Stream {
        Stream {
            id: [0; 16],
            highest: 0,
            gaps: vec![],
        }
    }

    #[test]
    fn gaps_are_tracked_in_any_order() {
        let mut s = stream();
        for n in [3, 7, 5, 1, 4] {
            assert!(!s.has(n), "{n}");
            s.mark(n);
            assert!(s.has(n), "{n}");
        }
        assert_eq!(s.gaps, [(2, 2), (6, 6)]);
        s.mark(u64::MAX);
        assert!(s.has(u64::MAX) && !s.has(1000));
        s.mark(1000);
        assert_eq!(s.gaps, [(2, 2), (6, 6), (8, 999), (1001, u64::MAX - 1)]);
    }

    #[test]
    fn old_gaps_are_forgotten_and_then_refused() {
        let mut s = stream();
        for n in (2..=400).step_by(2) {
            s.mark(n);
        }
        assert_eq!(s.gaps.len(), MAX_GAPS);
        assert!(s.has(1), "se da por recibido: no se aceptará");
        assert!(!s.has(399));
    }

    fn fp(n: u8) -> Fingerprint {
        Fingerprint::from_bytes([n; 32])
    }

    /// Dos canales que se conocen, sin contenedores: aquí se prueban las reglas.
    fn channels() -> (Channel, Channel) {
        let mut a = Channel::new(fp(1), fp(2)).unwrap();
        let mut b = Channel::new(fp(2), fp(1)).unwrap();
        let offered = a.new_keys(TARGET_KEYS, 0, 1000);
        assert_eq!(b.add_peer_keys(offered, 0), TARGET_KEYS);
        let offered = b.new_keys(TARGET_KEYS, 0, 1000);
        assert_eq!(a.add_peer_keys(offered, 0), TARGET_KEYS);
        (a, b)
    }

    fn write(c: &mut Channel, content: Content, now: u64) -> (KeyId, Secret<Vec<u8>>) {
        let out = c.prepare(content, now).unwrap();
        let (key, body) = (out.key.id(), out.body.clone());
        c.record_sent(out, b"cifrado");
        (key, body)
    }

    fn read(c: &mut Channel, sent: &(KeyId, Secret<Vec<u8>>), now: u64) -> Result<Received> {
        let envelope = Envelope {
            key: sent.0,
            inner: b"cifrado",
        };
        let peer = c.peer();
        c.accept(&envelope, Some(peer), sent.1.expose(), now)
    }

    /// Todo deja de valer en el segundo en que caduca, ni antes ni después.
    #[test]
    fn everything_is_deleted_the_second_it_expires() {
        let (mut a, _) = channels();
        let id = a.own_keys[0].key.id();
        a.spent.insert(id, 1000);
        a.opened.insert(
            id,
            Opened {
                message: [0; 32],
                expires: 1000,
            },
        );
        a.pending.push(Pending {
            id: [0; 32],
            counter: 1,
            created: 0,
            expires: 1000,
            batch: 0,
        });
        let count = |c: &Channel| {
            [
                c.own_keys.len(),
                c.peer_keys.len(),
                c.spent.len(),
                c.opened.len(),
                c.pending.len(),
            ]
        };
        a.purge(999);
        assert_eq!(count(&a), [TARGET_KEYS, TARGET_KEYS, 1, 1, 1]);
        a.purge(1000);
        assert_eq!(count(&a), [0, 0, 1, 0, 0]);
        // Las gastadas no abren nada: solo evitan repetirlas.
        a.purge(1000 + MAX_VALIDITY_SECS);
        assert_eq!(count(&a), [0; 5]);
    }

    #[test]
    fn expired_keys_are_neither_kept_nor_used() {
        let (mut a, mut b) = channels();
        let key = |expires| ReceptionKey::generate(expires).offer();
        assert_eq!(a.add_peer_keys(vec![key(50), key(51)], 50), 1);

        let sent = write(&mut a, Content::text("hola"), 0);
        assert_eq!(
            read(&mut b.clone(), &sent, 1000).unwrap_err(),
            ProtocolError::UnknownKey
        );
        read(&mut b, &sent, 999).unwrap();
    }

    #[test]
    fn few_keys_are_offered_only_when_many_are_on_their_way() {
        let (mut a, _) = channels();
        for k in &mut a.own_keys[..4] {
            k.delivered = true;
        }
        assert_eq!(a.keys_to_offer(), 4, "cuatro en camino: se completan");
        a.new_keys(4, 1, 1000);
        assert_eq!(a.keys_to_offer(), EXTRA_KEYS, "ocho en camino");
    }

    /// Solo se vuelve a confirmar el mismo mensaje, y solo si sigue abierta.
    #[test]
    fn only_the_same_message_is_acknowledged_again() {
        let (mut a, mut b) = channels();
        let sent = write(&mut a, Content::text("hola"), 0);
        read(&mut b, &sent, 0).unwrap();
        b.owed.clear();
        let again = |c: &mut Channel, inner: &[u8]| {
            let envelope = Envelope { key: sent.0, inner };
            match c.lookup(&envelope, 0).unwrap() {
                Lookup::AlreadyOpened { ack_again } => (Some(ack_again), c.owed_acks()),
                Lookup::KeyReused => (None, c.owed_acks()),
                Lookup::Open(_) => panic!("la clave ya se borró"),
            }
        };
        assert_eq!(again(&mut b, b"otro"), (None, 0));
        assert_eq!(again(&mut b, b"cifrado"), (Some(true), 1));
        b.close();
        assert_eq!(again(&mut b, b"cifrado"), (Some(false), 0));
    }

    /// Usar una clave de una tarjeta no demuestra nada: pudo cogerla otro. Usar
    /// una que viajó en un mensaje demuestra que llegó toda su entrega.
    #[test]
    fn using_an_offered_key_proves_its_delivery() {
        let (mut a, mut b) = channels();
        let first = write(&mut a, Content::text("uno"), 0);
        let r = read(&mut b, &first, 0).unwrap();
        assert!(!r.from_the_future, "escrito en este mismo segundo");
        assert_eq!(b.state(), State::Started);
        assert!(b.own_keys.iter().all(|k| !k.delivered));

        // Blas contesta con claves nuevas, que caducan más tarde, y Ana usa una.
        let reply = write(&mut b, Content::Ack, 0);
        read(&mut a, &reply, 0).unwrap();
        let offered = b.own_keys.iter().filter(|k| k.batch == 1).count();
        assert!(offered > 1);
        let second = write(&mut a, Content::text("dos"), 0);
        read(&mut b, &second, 0).unwrap();
        assert_eq!(b.state(), State::Established);
        assert_eq!(
            b.own_keys.iter().filter(|k| k.batch == 1).count(),
            offered - 1
        );
        for k in &b.own_keys {
            assert_eq!(k.delivered, k.batch == 1);
        }
    }

    #[test]
    fn missing_messages_are_counted() {
        let (mut a, mut b) = channels();
        let sent: Vec<_> = (1..=6)
            .map(|n| write(&mut a, Content::text(format!("{n}")), 0))
            .collect();
        for (n, missing) in [(1, 0), (6, 4), (3, 3), (2, 2)] {
            let r = read(&mut b, &sent[n - 1], 0).unwrap();
            assert_eq!((r.counter, r.missing), (n as u64, missing));
        }
    }

    /// Si la reserva se queda corta, al crecer deja en memoria una copia de las
    /// claves que nadie borra.
    #[test]
    fn saving_reserves_enough_memory() {
        const N: usize = 40;
        let max = u64::MAX;
        let measure = |c: &Channel| {
            let bytes = c.to_secret_bytes().unwrap();
            (bytes.expose().len(), bytes.expose().capacity())
        };
        let empty = Channel::new(fp(1), fp(2)).unwrap();
        let (base_len, base) = measure(&empty);
        assert_eq!(base, 8192 + 64 * 256);

        // Los tramos más largos que se pueden escribir.
        let mut c = empty.clone();
        for id in 0..MAX_STREAMS {
            c.streams.push(Stream {
                id: [id as u8; 16],
                highest: max,
                gaps: vec![(max - 1, max - 1); MAX_GAPS],
            });
        }
        let (len, capacity) = measure(&c);
        assert!(len <= capacity && capacity == base);

        type Fill = fn(&mut Channel, u8);
        let kinds: [(&str, usize, Fill); 6] = [
            ("propias", 512, |c, _| {
                c.new_keys(1, u64::MAX, u64::MAX);
            }),
            ("del otro", 3072, |c, _| {
                c.peer_keys.push(ReceptionKey::generate(u64::MAX).offer());
            }),
            ("gastadas", 512, |c, n| {
                c.spent.insert(KeyId([n; 32]), u64::MAX);
            }),
            ("usadas", 512, |c, n| {
                c.opened.insert(
                    KeyId([n; 32]),
                    Opened {
                        message: [n; 32],
                        expires: u64::MAX,
                    },
                );
            }),
            ("pendientes", 512, |c, n| {
                c.pending.push(Pending {
                    id: [n; 32],
                    counter: u64::MAX,
                    created: u64::MAX,
                    expires: u64::MAX,
                    batch: u64::MAX,
                });
            }),
            ("acuses", 512, |c, n| c.owed.push([n; 32])),
        ];
        for (what, each, fill) in kinds {
            let mut c = empty.clone();
            for n in 0..N {
                fill(&mut c, n as u8);
            }
            let (len, capacity) = measure(&c);
            assert_eq!(capacity, base + N * each, "{what}");
            assert!(len - base_len <= N * each, "{what}: {len}");
        }
    }

    #[test]
    fn saved_limits_are_exact() {
        let load = |c: &Channel| Channel::from_secret_bytes(c.to_secret_bytes().unwrap().expose());
        let mut full = Channel::new(fp(1), fp(2)).unwrap();
        full.new_keys(MAX_LIVE_KEYS, 1, 1000);
        full.peer_keys = full.own_keys.iter().map(|k| k.key.offer()).collect();
        full.streams = vec![stream(); MAX_STREAMS];
        load(&full).unwrap();

        let mut c = full.clone();
        c.new_keys(1, 1, 1000);
        assert!(load(&c).is_err());
        let mut c = full.clone();
        c.peer_keys.push(full.peer_keys[0].clone());
        assert!(load(&c).is_err());
        let mut c = full.clone();
        c.streams.push(stream());
        assert!(load(&c).is_err());
    }
}
