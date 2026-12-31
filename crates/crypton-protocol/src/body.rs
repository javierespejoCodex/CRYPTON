//! Cuerpo de un mensaje y sobre exterior (especificación, § 4).

use core::fmt;

use crypton_crypto::hash::sha256;
use crypton_crypto::xwing;
use crypton_types::{Fingerprint, Secret};

use crate::card::check_validity;
use crate::group::GroupHeader;
use crate::wire::Reader;
use crate::{KeyId, OfferedKey, ProtocolError, Result, MAX_ACKS, TARGET_KEYS, VERSION};

const MAGIC_BODY: &[u8; 4] = b"CRPM";
const MAGIC_ENVELOPE: &[u8; 4] = b"CRPE";
/// Longitud del texto, en bytes UTF-8.
pub const MAX_TEXT_LEN: usize = 1024 * 1024;
pub const MAX_ATTACHMENTS: usize = 16;
/// Cuerpo completo, con el relleno: se procesa entero en memoria.
pub const MAX_BODY_LEN: usize = 32 * 1024 * 1024;
/// Todo mensaje corto mide esto, lleve o no claves o acuses.
const MIN_BODY_LEN: usize = 16 * 1024;
const MAX_NAME_LEN: usize = 255;

/// Archivo adjunto. El nombre no puede contener una ruta.
#[derive(Clone)]
pub struct Attachment {
    name: String,
    pub data: Secret<Vec<u8>>,
}

impl Attachment {
    pub fn new(name: &str, data: Vec<u8>) -> Result<Self> {
        let data = Secret::new(data);
        check_name(name)?;
        Ok(Self {
            name: name.to_owned(),
            data,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }
}

impl fmt::Debug for Attachment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Attachment({} B)", self.data.expose().len())
    }
}

/// Un nombre que el otro elige acaba en este disco: sin rutas, sin nombres de
/// dispositivo de Windows y sin caracteres que lo disfracen.
fn check_name(name: &str) -> Result<()> {
    let bad = |c: char| crypton_types::deceives(c) || r#"/\:*?"<>|"#.contains(c);
    let stem = name.split('.').next().unwrap_or("").trim_end();
    let digit = |c: char| matches!(c, '1'..='9' | '¹' | '²' | '³');
    let upper = stem.to_uppercase();
    let reserved = matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || upper
        .strip_prefix("COM")
        .or_else(|| upper.strip_prefix("LPT"))
        .is_some_and(|n| n.chars().count() == 1 && n.chars().all(digit));
    if name.is_empty()
        || name.len() > MAX_NAME_LEN
        || name.chars().any(bad)
        || name.starts_with(' ')
        || name.ends_with(['.', ' '])
        || reserved
    {
        return Err(ProtocolError::Content("nombre de adjunto no válido"));
    }
    Ok(())
}

/// Lo que se dice en un mensaje.
#[derive(Debug, Clone)]
pub enum Content {
    Text {
        text: Secret<String>,
        attachments: Vec<Attachment>,
        /// Si es una de las copias de un mensaje a un grupo.
        group: Option<GroupHeader>,
    },
    /// Solo confirma mensajes recibidos.
    Ack,
    /// Registro o lista de revocación, o cambio de identidad. No merece más
    /// confianza que si llegara en un archivo: hay que validarlo igual.
    Notice(Attachment),
    /// Cierra la conversación: los dos borran sus claves.
    Close,
}

impl Content {
    pub fn text(text: impl Into<String>) -> Self {
        Self::Text {
            text: Secret::new(text.into()),
            attachments: vec![],
            group: None,
        }
    }

    fn code(&self) -> u8 {
        match self {
            Self::Text { group: None, .. } => 1,
            Self::Text { group: Some(_), .. } => 5,
            Self::Ack => 2,
            Self::Notice(_) => 3,
            Self::Close => 4,
        }
    }

    /// ¿Se espera un acuse suyo?
    pub(crate) fn wants_ack(&self) -> bool {
        matches!(self, Self::Text { .. } | Self::Notice(_))
    }
}

/// Cuerpo del contenedor interior.
#[derive(Debug, Clone)]
pub struct Body {
    /// Al azar: distingue una serie de mensajes de otra del mismo remitente.
    pub stream: [u8; 16],
    pub counter: u64,
    pub from: Fingerprint,
    pub to: Fingerprint,
    pub key: KeyId,
    pub created: u64,
    pub expires: u64,
    /// SHA-256 de los contenedores interiores que se confirman.
    pub acks: Vec<[u8; 32]>,
    pub new_keys: Vec<OfferedKey>,
    pub content: Content,
}

impl Body {
    /// Comprueba lo que no depende de la conversación.
    pub(crate) fn check(&self) -> Result<()> {
        if self.counter == 0 {
            return Err(ProtocolError::Malformed("contador a cero"));
        }
        if self.acks.len() > MAX_ACKS || self.new_keys.len() > TARGET_KEYS {
            return Err(ProtocolError::Malformed("demasiados acuses o claves"));
        }
        check_distinct(&self.new_keys)?;
        match &self.content {
            Content::Text {
                text,
                attachments,
                group,
            } => {
                if let Some(g) = group {
                    g.check_parties(&self.from, &self.to)?;
                }
                if text.expose().is_empty() && attachments.is_empty() {
                    return Err(ProtocolError::Content("el mensaje está vacío"));
                }
                if text.expose().len() > MAX_TEXT_LEN {
                    return Err(ProtocolError::Content("el texto es demasiado largo"));
                }
                if attachments.len() > MAX_ATTACHMENTS {
                    return Err(ProtocolError::Content("hay demasiados adjuntos"));
                }
            }
            Content::Ack if self.acks.is_empty() => {
                return Err(ProtocolError::Malformed("acuse vacío"));
            }
            Content::Close if !self.new_keys.is_empty() => {
                return Err(ProtocolError::Malformed("cierre con claves nuevas"));
            }
            Content::Ack | Content::Notice(_) | Content::Close => {}
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Secret<Vec<u8>>> {
        self.check()?;
        let (text, attachments): (&str, &[Attachment]) = match &self.content {
            Content::Text {
                text, attachments, ..
            } => (text.expose(), attachments),
            Content::Notice(a) => ("", std::slice::from_ref(a)),
            Content::Ack | Content::Close => ("", &[]),
        };
        let group = match &self.content {
            Content::Text { group, .. } => group.as_ref(),
            _ => None,
        };
        let files: usize = attachments
            .iter()
            .map(|a| 10 + a.name.len() + a.data.expose().len())
            .sum();
        let len = 4
            + 2
            + 1
            + 16
            + 8
            + 32 * 3
            + 16
            + 2
            + 32 * self.acks.len()
            + 1
            + (8 + xwing::PUBLIC_LEN) * self.new_keys.len()
            + 4
            + text.len()
            + 1
            + files
            + group.map_or(0, GroupHeader::encoded_len);
        let padded = padded_len(len);
        if padded > MAX_BODY_LEN {
            return Err(ProtocolError::Content("los adjuntos ocupan demasiado"));
        }
        // Con el tamaño reservado no se deja una copia del texto al crecer.
        let mut secret = Secret::new(Vec::with_capacity(padded));
        let b = secret.expose_mut();
        b.extend_from_slice(MAGIC_BODY);
        b.extend_from_slice(&VERSION);
        b.push(self.content.code());
        b.extend_from_slice(&self.stream);
        b.extend_from_slice(&self.counter.to_be_bytes());
        b.extend_from_slice(self.from.as_bytes());
        b.extend_from_slice(self.to.as_bytes());
        b.extend_from_slice(self.key.as_bytes());
        b.extend_from_slice(&self.created.to_be_bytes());
        b.extend_from_slice(&self.expires.to_be_bytes());
        b.extend_from_slice(&(self.acks.len() as u16).to_be_bytes());
        for a in &self.acks {
            b.extend_from_slice(a);
        }
        b.push(self.new_keys.len() as u8);
        for k in &self.new_keys {
            b.extend_from_slice(&k.expires.to_be_bytes());
            b.extend_from_slice(&k.public()[..]);
        }
        b.extend_from_slice(&(text.len() as u32).to_be_bytes());
        b.extend_from_slice(text.as_bytes());
        b.push(attachments.len() as u8);
        for a in attachments {
            b.extend_from_slice(&(a.name.len() as u16).to_be_bytes());
            b.extend_from_slice(a.name.as_bytes());
            b.extend_from_slice(&(a.data.expose().len() as u64).to_be_bytes());
            b.extend_from_slice(a.data.expose());
        }
        if let Some(g) = group {
            g.encode(b);
        }
        debug_assert_eq!(b.len(), len);
        b.resize(padded, 0);
        Ok(secret)
    }

    /// Lee un cuerpo. Solo admite la forma exacta que produce [`Body::encode`].
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() > MAX_BODY_LEN {
            return Err(ProtocolError::Malformed("es demasiado grande"));
        }
        let mut r = Reader::new(data);
        r.start(MAGIC_BODY)?;
        let code = r.u8()?;
        let stream = r.array()?;
        let counter = r.u64()?;
        let from = r.fingerprint()?;
        let to = r.fingerprint()?;
        let key = KeyId(r.array()?);
        let created = r.u64()?;
        let expires = r.u64()?;
        let n = usize::from(r.u16()?);
        if n > MAX_ACKS {
            return Err(ProtocolError::Malformed("demasiados acuses o claves"));
        }
        let acks = (0..n).map(|_| r.array()).collect::<Result<_>>()?;
        let n = usize::from(r.u8()?);
        if n > TARGET_KEYS {
            return Err(ProtocolError::Malformed("demasiados acuses o claves"));
        }
        let new_keys = (0..n)
            .map(|_| {
                let expires = r.u64()?;
                OfferedKey::new(&r.array()?, expires)
            })
            .collect::<Result<_>>()?;
        let n = r.u32()? as usize;
        let text = core::str::from_utf8(r.take(n)?)
            .map_err(|_| ProtocolError::Malformed("el texto no es UTF-8"))?;
        let n = usize::from(r.u8()?);
        if n > MAX_ATTACHMENTS {
            return Err(ProtocolError::Malformed("demasiados adjuntos"));
        }
        let mut attachments = Vec::with_capacity(n);
        for _ in 0..n {
            let n = usize::from(r.u16()?);
            let name = core::str::from_utf8(r.take(n)?)
                .map_err(|_| ProtocolError::Malformed("nombre de adjunto no UTF-8"))?;
            let n = usize::try_from(r.u64()?)
                .map_err(|_| ProtocolError::Malformed("está incompleto"))?;
            attachments.push(Attachment::new(name, r.take(n)?.to_vec())?);
        }
        let group = if code == 5 {
            Some(GroupHeader::parse(&mut r)?)
        } else {
            None
        };
        let padding = r.rest();
        if data.len() != padded_len(data.len() - padding.len()) || padding.iter().any(|b| *b != 0) {
            return Err(ProtocolError::Malformed("relleno no válido"));
        }
        let content = match (code, text.is_empty(), attachments.len()) {
            (1 | 5, _, _) => Content::Text {
                text: Secret::new(text.to_owned()),
                attachments,
                group,
            },
            (2, true, 0) => Content::Ack,
            (3, true, 1) => {
                // Antes de gastar la clave: un aviso que no es texto no se podría leer.
                if core::str::from_utf8(attachments[0].data.expose()).is_err() {
                    return Err(ProtocolError::Malformed("el aviso no es legible"));
                }
                Content::Notice(attachments.remove(0))
            }
            (4, true, 0) => Content::Close,
            _ => return Err(ProtocolError::Malformed("tipo o contenido no válido")),
        };
        let body = Self {
            stream,
            counter,
            from,
            to,
            key,
            created,
            expires,
            acks,
            new_keys,
            content,
        };
        body.check()?;
        Ok(body)
    }

    pub(crate) fn check_validity(&self, now: u64) -> Result<()> {
        check_validity(self.created, self.expires, now)?;
        // Las claves nuevas tampoco pueden durar más de lo permitido.
        if self
            .new_keys
            .iter()
            .any(|k| k.expires.saturating_sub(self.created) > crate::MAX_VALIDITY_SECS)
        {
            return Err(ProtocolError::Malformed("validez no permitida"));
        }
        Ok(())
    }
}

pub(crate) fn check_distinct(keys: &[OfferedKey]) -> Result<()> {
    if keys
        .iter()
        .enumerate()
        .any(|(i, k)| keys[..i].iter().any(|o| o.public() == k.public()))
    {
        return Err(ProtocolError::Malformed("claves repetidas"));
    }
    Ok(())
}

/// Tamaño con relleno: Padmé, que revela como mucho O(log log n) bits y añade
/// menos del 12 %, con un mínimo común para los mensajes cortos.
fn padded_len(len: usize) -> usize {
    if len <= MIN_BODY_LEN {
        return MIN_BODY_LEN;
    }
    let e = len.ilog2();
    let mask = (1usize << (e - e.ilog2() - 1)) - 1;
    (len + mask) & !mask
}

/// Contenido del contenedor exterior: con qué clave se abre el interior.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Envelope<'a> {
    pub key: KeyId,
    pub inner: &'a [u8],
}

impl<'a> Envelope<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        let mut r = Reader::new(data);
        r.start(MAGIC_ENVELOPE)?;
        let key = KeyId(r.array()?);
        Ok(Self {
            key,
            inner: r.rest(),
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(38 + self.inner.len());
        b.extend_from_slice(MAGIC_ENVELOPE);
        b.extend_from_slice(&VERSION);
        b.extend_from_slice(self.key.as_bytes());
        b.extend_from_slice(self.inner);
        b
    }

    /// Identificador del mensaje: es lo que confirma un acuse.
    pub fn message_id(&self) -> [u8; 32] {
        sha256(self.inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_grows_in_steps() {
        assert_eq!(padded_len(1), 16 * 1024);
        assert_eq!(padded_len(16 * 1024), 16 * 1024);
        let mut previous = 0;
        for len in (1..3_000_000).step_by(997) {
            let p = padded_len(len);
            assert!(p >= len && p >= previous, "{len}");
            assert_eq!(padded_len(p), p, "estable");
            assert!(len <= MIN_BODY_LEN || p - len < len / 8, "{len} → {p}");
            previous = p;
        }
    }

    #[test]
    fn attachment_names_cannot_escape_or_deceive() {
        for ok in [
            "foto.jpg",
            "Año 2026 – notas.txt",
            ".oculto",
            "COM10.txt",
            "console.log",
        ] {
            assert!(check_name(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "..",
            ".",
            "a/b",
            "a\\b",
            "C:x",
            "nul",
            "NUL.txt",
            "com1",
            "lpt9.log",
            "COM¹.txt",
            "con .txt",
            "a.",
            "a ",
            " a",
            "a\0b",
            "foto\u{202e}gpj.exe",
            "a\nb",
            "a?b",
        ] {
            assert!(check_name(bad).is_err(), "{bad:?}");
        }
        assert!(check_name(&"a".repeat(256)).is_err());
    }

    #[test]
    fn limits_are_exact() {
        assert_eq!(MAX_BODY_LEN, 33_554_432);
        for ok in ["COM12", "COMA", "LPT0", "LPT"] {
            assert!(check_name(ok).is_ok(), "{ok}");
        }
        assert!(check_name(&"a".repeat(255)).is_ok());
    }

    #[test]
    fn printing_an_attachment_shows_only_its_size() {
        let a = Attachment::new("secreto.txt", b"contenido".to_vec()).unwrap();
        assert_eq!(format!("{a:?}"), "Attachment(9 B)");
    }

    fn body(content: Content) -> Body {
        Body {
            stream: [1; 16],
            counter: 1,
            from: Fingerprint::from_bytes([2; 32]),
            to: Fingerprint::from_bytes([3; 32]),
            key: KeyId([4; 32]),
            created: 1000,
            expires: 2000,
            acks: vec![],
            new_keys: vec![],
            content,
        }
    }

    fn with_files(text: &str, files: Vec<Attachment>) -> Body {
        body(Content::Text {
            text: Secret::new(text.to_owned()),
            attachments: files,
            group: None,
        })
    }

    fn file(len: usize) -> Attachment {
        Attachment::new("x", vec![7; len]).unwrap()
    }

    /// Valores calculados a mano: si el relleno fuera más fino, el tamaño del
    /// archivo diría más del mensaje.
    #[test]
    fn padding_has_the_documented_steps() {
        for (len, padded) in [
            (16_385, 17_408),
            (17_409, 18_432),
            (100_000, 100_352),
            (1_000_000, 1_015_808),
            (MAX_BODY_LEN - 1, MAX_BODY_LEN),
        ] {
            assert_eq!(padded_len(len), padded, "{len}");
        }
    }

    /// Lo que está justo en el límite se escribe y se vuelve a leer; una unidad
    /// más, no.
    #[test]
    fn full_messages_are_written_and_read() {
        let mut acks = with_files("a", vec![]);
        acks.acks = vec![[5; 32]; MAX_ACKS];
        let text = with_files(&"a".repeat(MAX_TEXT_LEN), vec![]);
        let files = with_files("", (0..MAX_ATTACHMENTS).map(|_| file(1)).collect());
        let largest = with_files("", vec![file(MAX_BODY_LEN - 1000)]);
        for b in [&acks, &text, &files, &largest] {
            let raw = b.encode().unwrap();
            let back = Body::parse(raw.expose()).unwrap();
            assert!(back.encode().unwrap().expose() == raw.expose());
        }
        assert_eq!(largest.encode().unwrap().expose().len(), MAX_BODY_LEN);

        acks.acks.push([5; 32]);
        assert!(acks.encode().is_err());
        for b in [
            with_files(&"a".repeat(MAX_TEXT_LEN + 1), vec![]),
            with_files("", (0..=MAX_ATTACHMENTS).map(|_| file(1)).collect()),
            with_files("", vec![file(MAX_BODY_LEN)]),
        ] {
            assert!(matches!(b.encode(), Err(ProtocolError::Content(_))));
        }
    }

    #[test]
    fn notices_are_written_and_read() {
        let raw = body(Content::Notice(file(5))).encode().unwrap();
        match Body::parse(raw.expose()).unwrap().content {
            Content::Notice(a) => assert_eq!((a.name(), a.data.expose().len()), ("x", 5)),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn validity_has_exact_limits() {
        const MAX: u64 = crate::MAX_VALIDITY_SECS;
        check_validity(1000, 1000 + MAX, 1000).unwrap();
        assert!(check_validity(1000, 1001 + MAX, 1000).is_err());
        assert!(check_validity(1000, 999, 0).is_err());
        assert_eq!(
            check_validity(1000, 2000, 2000),
            Err(ProtocolError::Expired)
        );
        check_validity(1000, 2000, 1999).unwrap();

        // El cuerpo, y también las claves nuevas que lleva.
        let public = crypton_crypto::xwing::XWingSecret::generate().public_key();
        let mut b = body(Content::Ack);
        b.check_validity(1500).unwrap();
        assert_eq!(b.check_validity(2000), Err(ProtocolError::Expired));
        for (expires, ok) in [(1000 + MAX, true), (1001 + MAX, false)] {
            b.new_keys = vec![OfferedKey::new(&public, expires).unwrap()];
            assert_eq!(b.check_validity(1500).is_ok(), ok, "{expires}");
        }
    }
}
