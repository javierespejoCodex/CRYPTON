//! Cabecera CRP: serialización y validación estricta.
//!
//! CRP 1.0 (`docs/specs/crp-v1.0.md`) es el formato que se escribe. CRP 0.1 y
//! 0.2 se siguen leyendo.

use std::io::Read;

use crypton_crypto::xwing;
use crypton_crypto::{
    SUITE_X25519_HKDF_SHA256_CHACHA20POLY1305 as SUITE_1,
    SUITE_XWING_HKDF_SHA256_CHACHA20POLY1305 as SUITE_2,
};
use crypton_types::{Error, Fingerprint, Result};

pub const MAGIC: [u8; 4] = *b"CRPT";
/// Versión que se escribe.
pub const VERSION: (u8, u8) = (1, 0);
/// Formato experimental sin firma (solo lectura).
pub const VERSION_V0: (u8, u8) = (0, 1);
/// Formato experimental con firma (solo lectura).
pub const VERSION_V0_SIGNED: (u8, u8) = (0, 2);
/// CRP 0.2: el contenedor lleva la firma cifrada del remitente. CRP 1.0 no
/// define ningún flag: todos los bits deben ser cero.
pub const FLAG_SIGNED: u16 = 0x0001;

pub const MAX_RECIPIENTS: usize = 64;
/// Tamaño mínimo de bloque en CRP 1.0 (D-10).
pub const MIN_BLOCK_SIZE: u32 = 4096;
/// Tamaño mínimo de bloque en CRP 0.x.
pub const MIN_BLOCK_SIZE_V0: u32 = 1024;
pub const MAX_BLOCK_SIZE: u32 = 1024 * 1024;

/// magic(4) versión(2) suite(2) flags(2) long_cabecera(4) n_destinatarios(2)
pub(crate) const PREFIX_LEN: usize = 16;
/// Tipo (2 B) y longitud (2 B) de cada entrada o extensión de CRP 1.0.
const TLV_LEN: usize = 4;
/// Datos de una entrada X25519: efímera(32) ‖ CEK envuelta(32 + etiqueta 16).
const X25519_DATA_LEN: usize = 32 + 48;
/// Entrada X25519 de CRP 1.0, con su tipo y longitud.
pub const ENTRY_LEN: usize = TLV_LEN + X25519_DATA_LEN;
/// Datos de una entrada X-Wing: cifrado(1120) ‖ CEK envuelta(32 + etiqueta 16).
const XWING_DATA_LEN: usize = xwing::CIPHERTEXT_LEN + 48;
/// Entrada X-Wing, con su tipo y longitud.
pub const ENTRY_XWING_LEN: usize = TLV_LEN + XWING_DATA_LEN;
/// Entrada de CRP 0.x: referencia(16) ‖ efímera(32) ‖ CEK envuelta(48).
pub const ENTRY_LEN_V0: usize = Fingerprint::SHORT_LEN + X25519_DATA_LEN;
/// Máximo de datos de una entrada (cabe una entrada con ML-KEM-768).
pub const MAX_ENTRY_DATA: usize = 2048;
/// Máximo de extensiones y de bytes que ocupan en total.
pub const MAX_EXTENSIONS: usize = 16;
pub const MAX_EXTENSIONS_LEN: usize = 4096;
pub(crate) const SALT_LEN: usize = 16;
pub(crate) const MAC_LEN: usize = 32;
/// Claves públicas del remitente (X25519 ‖ Ed25519) cifradas: 64 B + etiqueta.
pub const SIGNER_BOX_LEN: usize = 64 + 16;
/// Remitente con identidad v1: añade el SHA-256 de su clave X-Wing (32 B).
pub const SIGNER_BOX_V1_LEN: usize = 96 + 16;
/// Firma Ed25519 cifrada al final del contenedor: 64 B + etiqueta.
pub const TRAILER_LEN: usize = 64 + 16;

/// Tipo de entrada: X25519 efímero-estático, sin referencia al destinatario.
pub const ENTRY_X25519: u16 = 0x0001;
/// Tipo de entrada de la suite híbrida `0x0002` (X-Wing, ADR-0017). Cada suite
/// admite solo su tipo: mezclar destinatarios clásicos e híbridos dejaría la
/// protección en la del más débil.
pub const ENTRY_XWING: u16 = 0x0002;
/// Bit que marca una extensión como crítica: quien no la conozca debe
/// rechazar el contenedor.
pub const EXTENSION_CRITICAL: u16 = 0x8000;
/// Extensión crítica: remitente cifrado; implica la firma al final.
pub const EXTENSION_SIGNER: u16 = 0x8001;

const fn header_len_v0(recipients: usize, signed: bool) -> usize {
    PREFIX_LEN
        + recipients * ENTRY_LEN_V0
        + SALT_LEN
        + 4
        + if signed { SIGNER_BOX_LEN } else { 0 }
        + MAC_LEN
}

const MAX_HEADER_LEN_V0: usize = header_len_v0(MAX_RECIPIENTS, true);
pub const MAX_HEADER_LEN: usize = PREFIX_LEN
    + MAX_RECIPIENTS * (TLV_LEN + MAX_ENTRY_DATA)
    + SALT_LEN
    + 4
    + 2
    + MAX_EXTENSIONS_LEN
    + MAC_LEN;

/// Entrada de destinatario.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecipientEntry {
    /// CRP 1.0: no dice para quién es; solo se sabe intentando abrirla.
    Anonymous {
        ephemeral_public: [u8; 32],
        wrapped_cek: [u8; 48],
    },
    /// CRP 1.0, suite híbrida: igual de anónima.
    Hybrid {
        ciphertext: Box<[u8; xwing::CIPHERTEXT_LEN]>,
        wrapped_cek: [u8; 48],
    },
    /// CRP 0.x: lleva los primeros bytes de la huella del destinatario.
    Referenced {
        key_ref: [u8; Fingerprint::SHORT_LEN],
        ephemeral_public: [u8; 32],
        wrapped_cek: [u8; 48],
    },
    /// CRP 1.0: tipo de entrada que esta versión no conoce. Se conserva (la
    /// cubre el HMAC) y no se intenta abrir.
    Unknown { kind: u16, data: Vec<u8> },
}

/// Extensión opcional que esta versión no conoce: se conserva y se ignora.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extension {
    pub kind: u16,
    pub value: Vec<u8>,
}

/// Cabecera de un contenedor CRP. Todos sus campos son metadatos no secretos.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub version: (u8, u8),
    pub suite: u16,
    pub flags: u16,
    pub recipients: Vec<RecipientEntry>,
    pub salt: [u8; SALT_LEN],
    pub block_size: u32,
    /// Remitente cifrado, si el contenedor está firmado.
    pub signer_box: Option<Vec<u8>>,
    /// Extensiones opcionales desconocidas, en orden creciente de tipo.
    pub extensions: Vec<Extension>,
    pub mac: [u8; MAC_LEN],
}

impl Header {
    pub(crate) fn new(
        version: (u8, u8),
        suite: u16,
        recipients: Vec<RecipientEntry>,
        salt: [u8; 16],
        block_size: u32,
    ) -> Self {
        Self {
            version,
            suite,
            flags: 0,
            recipients,
            salt,
            block_size,
            signer_box: None,
            extensions: vec![],
            mac: [0; MAC_LEN],
        }
    }

    /// Marca la cabecera como firmada.
    pub(crate) fn set_signer_box(&mut self, signer_box: Vec<u8>) {
        if self.is_v0() {
            self.version = VERSION_V0_SIGNED;
            self.flags |= FLAG_SIGNED;
        }
        self.signer_box = Some(signer_box);
    }

    /// Formato experimental 0.x.
    pub(crate) fn is_v0(&self) -> bool {
        self.version.0 == 0
    }

    pub fn is_signed(&self) -> bool {
        self.signer_box.is_some()
    }

    pub fn len(&self) -> usize {
        if self.is_v0() {
            return header_len_v0(self.recipients.len(), self.is_signed());
        }
        let entries: usize = self
            .recipients
            .iter()
            .map(|r| match r {
                RecipientEntry::Unknown { data, .. } => TLV_LEN + data.len(),
                RecipientEntry::Hybrid { .. } => ENTRY_XWING_LEN,
                _ => ENTRY_LEN,
            })
            .sum();
        let extensions: usize = self
            .extensions
            .iter()
            .map(|e| TLV_LEN + e.value.len())
            .sum();
        let signer = self.signer_box.as_ref().map_or(0, |b| TLV_LEN + b.len());
        PREFIX_LEN + entries + SALT_LEN + 4 + 2 + extensions + signer + MAC_LEN
    }

    pub fn is_empty(&self) -> bool {
        false
    }

    /// Bytes cubiertos por el HMAC: toda la cabecera salvo el propio HMAC.
    pub(crate) fn authenticated_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(self.len());
        b.extend_from_slice(&MAGIC);
        b.push(self.version.0);
        b.push(self.version.1);
        b.extend_from_slice(&self.suite.to_be_bytes());
        b.extend_from_slice(&self.flags.to_be_bytes());
        b.extend_from_slice(&(self.len() as u32).to_be_bytes());
        b.extend_from_slice(&(self.recipients.len() as u16).to_be_bytes());
        for r in &self.recipients {
            match r {
                RecipientEntry::Anonymous {
                    ephemeral_public,
                    wrapped_cek,
                } => {
                    put_tlv_head(&mut b, ENTRY_X25519, X25519_DATA_LEN);
                    b.extend_from_slice(ephemeral_public);
                    b.extend_from_slice(wrapped_cek);
                }
                RecipientEntry::Hybrid {
                    ciphertext,
                    wrapped_cek,
                } => {
                    put_tlv_head(&mut b, ENTRY_XWING, XWING_DATA_LEN);
                    b.extend_from_slice(&ciphertext[..]);
                    b.extend_from_slice(wrapped_cek);
                }
                RecipientEntry::Referenced {
                    key_ref,
                    ephemeral_public,
                    wrapped_cek,
                } => {
                    b.extend_from_slice(key_ref);
                    b.extend_from_slice(ephemeral_public);
                    b.extend_from_slice(wrapped_cek);
                }
                RecipientEntry::Unknown { kind, data } => {
                    put_tlv_head(&mut b, *kind, data.len());
                    b.extend_from_slice(data);
                }
            }
        }
        b.extend_from_slice(&self.salt);
        b.extend_from_slice(&self.block_size.to_be_bytes());
        if self.is_v0() {
            if let Some(sb) = &self.signer_box {
                b.extend_from_slice(sb);
            }
            return b;
        }
        let count = self.extensions.len() + usize::from(self.is_signed());
        b.extend_from_slice(&(count as u16).to_be_bytes());
        for e in &self.extensions {
            put_tlv_head(&mut b, e.kind, e.value.len());
            b.extend_from_slice(&e.value);
        }
        // Las opcionales tienen el bit alto a cero, así que la firma (crítica)
        // siempre va detrás: el orden es creciente.
        if let Some(sb) = &self.signer_box {
            put_tlv_head(&mut b, EXTENSION_SIGNER, sb.len());
            b.extend_from_slice(sb);
        }
        b
    }

    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut b = self.authenticated_bytes();
        b.extend_from_slice(&self.mac);
        debug_assert_eq!(b.len(), self.len());
        b
    }

    /// Lee y valida la estructura de la cabecera (no su autenticidad, que
    /// requiere la clave de contenido).
    pub fn read_from<R: Read>(r: &mut R) -> Result<Self> {
        let mut prefix = [0u8; PREFIX_LEN];
        read_exact_or_malformed(r, &mut prefix, "cabecera truncada")?;

        if prefix[0..4] != MAGIC {
            return Err(Error::Malformed(
                "identificador mágico desconocido: no es un contenedor CRP",
            ));
        }
        let version = (prefix[4], prefix[5]);
        if ![VERSION, VERSION_V0, VERSION_V0_SIGNED].contains(&version) {
            return Err(Error::UnsupportedVersion {
                major: version.0,
                minor: version.1,
            });
        }
        let suite = u16::from_be_bytes([prefix[6], prefix[7]]);
        if suite != SUITE_1 && !(suite == SUITE_2 && version == VERSION) {
            return Err(Error::UnsupportedSuite(suite));
        }
        let flags = u16::from_be_bytes([prefix[8], prefix[9]]);
        let known_flags = if version.0 == 0 { FLAG_SIGNED } else { 0 };
        if flags & !known_flags != 0 {
            return Err(Error::Malformed("flags reservados distintos de cero"));
        }
        // Forma canónica: 0.1 sin flags; 0.2 siempre firmado.
        if version.0 == 0 && (flags & FLAG_SIGNED != 0) != (version == VERSION_V0_SIGNED) {
            return Err(Error::Malformed("la versión no corresponde a los flags"));
        }
        let declared_len =
            u32::from_be_bytes([prefix[10], prefix[11], prefix[12], prefix[13]]) as usize;
        let max_len = if version.0 == 0 {
            MAX_HEADER_LEN_V0
        } else {
            MAX_HEADER_LEN
        };
        if !(PREFIX_LEN + MAC_LEN..=max_len).contains(&declared_len) {
            return Err(Error::Malformed("longitud de cabecera fuera de política"));
        }
        let count = u16::from_be_bytes([prefix[14], prefix[15]]) as usize;
        if count == 0 || count > MAX_RECIPIENTS {
            return Err(Error::Malformed(
                "número de destinatarios fuera de política",
            ));
        }
        if version.0 == 0 && declared_len != header_len_v0(count, version == VERSION_V0_SIGNED) {
            return Err(Error::Malformed("longitud de cabecera inconsistente"));
        }

        let mut rest = vec![0u8; declared_len - PREFIX_LEN];
        read_exact_or_malformed(r, &mut rest, "cabecera truncada")?;
        let mut c = Cursor(&rest);

        let mut recipients = Vec::with_capacity(count);
        for _ in 0..count {
            recipients.push(if version.0 == 0 {
                RecipientEntry::Referenced {
                    key_ref: c.array()?,
                    ephemeral_public: c.array()?,
                    wrapped_cek: c.array()?,
                }
            } else {
                read_entry(&mut c, suite)?
            });
        }
        let salt: [u8; SALT_LEN] = c.array()?;
        let block_size = u32::from_be_bytes(c.array()?);
        let (extensions, signer_box) = if version == VERSION {
            read_extensions(&mut c)?
        } else if version == VERSION_V0_SIGNED {
            (vec![], Some(c.take(SIGNER_BOX_LEN)?.to_vec()))
        } else {
            (vec![], None)
        };
        let mac: [u8; MAC_LEN] = c.array()?;
        if !c.0.is_empty() {
            return Err(Error::Malformed(INCONSISTENT));
        }

        let min_block = if version.0 == 0 {
            MIN_BLOCK_SIZE_V0
        } else {
            MIN_BLOCK_SIZE
        };
        if !(min_block..=MAX_BLOCK_SIZE).contains(&block_size) {
            return Err(Error::Malformed("tamaño de bloque fuera de política"));
        }

        Ok(Self {
            version,
            suite,
            flags,
            recipients,
            salt,
            block_size,
            signer_box,
            extensions,
            mac,
        })
    }
}

const INCONSISTENT: &str = "longitud de cabecera inconsistente";

fn put_tlv_head(b: &mut Vec<u8>, kind: u16, len: usize) {
    b.extend_from_slice(&kind.to_be_bytes());
    b.extend_from_slice(&(len as u16).to_be_bytes());
}

/// Lectura con límites sobre los bytes de la cabecera ya cargados.
struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.0.len() {
            return Err(Error::Malformed(INCONSISTENT));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?
            .try_into()
            .map_err(|_| Error::Malformed(INCONSISTENT))
    }

    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }
}

fn read_entry(c: &mut Cursor<'_>, suite: u16) -> Result<RecipientEntry> {
    let kind = c.u16()?;
    let len = c.u16()? as usize;
    if len > MAX_ENTRY_DATA {
        return Err(Error::Malformed(
            "entrada de destinatario fuera de política",
        ));
    }
    let (own, own_len) = if suite == SUITE_2 {
        (ENTRY_XWING, XWING_DATA_LEN)
    } else {
        (ENTRY_X25519, X25519_DATA_LEN)
    };
    if kind != own && [ENTRY_X25519, ENTRY_XWING].contains(&kind) {
        return Err(Error::Malformed(
            "entrada de destinatario de otra suite criptográfica",
        ));
    }
    if kind != own {
        return Ok(RecipientEntry::Unknown {
            kind,
            data: c.take(len)?.to_vec(),
        });
    }
    if len != own_len {
        return Err(Error::Malformed(
            "entrada de destinatario con longitud incorrecta",
        ));
    }
    if kind == ENTRY_XWING {
        return Ok(RecipientEntry::Hybrid {
            ciphertext: Box::new(c.array()?),
            wrapped_cek: c.array()?,
        });
    }
    Ok(RecipientEntry::Anonymous {
        ephemeral_public: c.array()?,
        wrapped_cek: c.array()?,
    })
}

type Extensions = (Vec<Extension>, Option<Vec<u8>>);

fn read_extensions(c: &mut Cursor<'_>) -> Result<Extensions> {
    let count = c.u16()? as usize;
    // Lo que queda hasta el HMAC es, exactamente, el área de extensiones.
    let area = c.0.len().saturating_sub(MAC_LEN);
    if count > MAX_EXTENSIONS || area > MAX_EXTENSIONS_LEN {
        return Err(Error::Malformed("extensiones fuera de política"));
    }
    let mut extensions = vec![];
    let mut signer_box = None;
    let mut previous: Option<u16> = None;
    for _ in 0..count {
        let kind = c.u16()?;
        let len = c.u16()? as usize;
        // Orden estrictamente creciente: una sola forma de escribirlas y sin
        // repetidas.
        if previous.is_some_and(|p| kind <= p) {
            return Err(Error::Malformed("extensiones desordenadas o repetidas"));
        }
        previous = Some(kind);
        if kind == EXTENSION_SIGNER {
            if ![SIGNER_BOX_LEN, SIGNER_BOX_V1_LEN].contains(&len) {
                return Err(Error::Malformed("extensión de firma no válida"));
            }
            signer_box = Some(c.take(len)?.to_vec());
        } else if kind & EXTENSION_CRITICAL != 0 {
            return Err(Error::UnsupportedExtension(kind));
        } else {
            extensions.push(Extension {
                kind,
                value: c.take(len)?.to_vec(),
            });
        }
    }
    Ok((extensions, signer_box))
}

fn read_exact_or_malformed<R: Read>(r: &mut R, buf: &mut [u8], what: &'static str) -> Result<()> {
    r.read_exact(buf).map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            Error::Malformed(what)
        } else {
            Error::Io(e)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(b: &[u8]) -> Result<Header> {
        Header::read_from(&mut &b[..])
    }

    fn sample() -> Header {
        let entry = |t: u8| RecipientEntry::Anonymous {
            ephemeral_public: [t; 32],
            wrapped_cek: [t + 1; 48],
        };
        let mut h = Header::new(VERSION, SUITE_1, vec![entry(2), entry(5)], [7; 16], 4096);
        h.mac = [8; 32];
        h
    }

    fn sample_hybrid() -> Header {
        let entry = |t: u8| RecipientEntry::Hybrid {
            ciphertext: Box::new([t; xwing::CIPHERTEXT_LEN]),
            wrapped_cek: [t + 1; 48],
        };
        let mut h = Header::new(VERSION, SUITE_2, vec![entry(2), entry(5)], [7; 16], 4096);
        h.mac = [8; 32];
        h
    }

    fn sample_v0() -> Header {
        let entry = |t: u8| RecipientEntry::Referenced {
            key_ref: [t; 16],
            ephemeral_public: [t + 1; 32],
            wrapped_cek: [t + 2; 48],
        };
        let mut h = Header::new(VERSION_V0, SUITE_1, vec![entry(1), entry(4)], [7; 16], 1024);
        h.mac = [8; 32];
        h
    }

    #[test]
    fn serialization_roundtrip() {
        for signed in [false, true] {
            for (mut h, len) in [
                (sample(), 16 + 2 * 84 + 16 + 4 + 2 + 32),
                (sample_hybrid(), 16 + 2 * 1172 + 16 + 4 + 2 + 32),
                (sample_v0(), 68 + 2 * 96),
            ] {
                let mut len = len;
                if signed {
                    len += 80 + if h.is_v0() { 0 } else { 4 };
                    h.set_signer_box(vec![9; SIGNER_BOX_LEN]);
                }
                let bytes = h.to_bytes();
                assert_eq!(bytes.len(), len);
                assert_eq!(read(&bytes).unwrap(), h);
            }
        }
    }

    #[test]
    fn rejects_unknown_version_suite_flags() {
        for good in [sample().to_bytes(), sample_v0().to_bytes()] {
            for v in [(1, 1), (0, 0), (0, 3), (2, 0), (9, 1)] {
                let mut b = good.clone();
                (b[4], b[5]) = v;
                assert!(matches!(read(&b), Err(Error::UnsupportedVersion { .. })));
            }
            let mut b = good.clone();
            b[7] = 0x42;
            assert!(matches!(read(&b), Err(Error::UnsupportedSuite(_))));
            for (i, v) in [(8, 1), (9, 1), (9, 2), (0, b'X')] {
                let mut b = good.clone();
                b[i] = v;
                assert!(matches!(read(&b), Err(Error::Malformed(_))));
            }
        }
    }

    #[test]
    fn v0_canonical_form() {
        // 0.2 sin flag, o 0.1 con flag: rechazados.
        let mut h = sample_v0();
        h.set_signer_box(vec![9; SIGNER_BOX_LEN]);
        let mut b = h.to_bytes();
        b[9] = 0;
        assert!(read(&b).is_err());
        let mut b = sample_v0().to_bytes();
        b[9] = 1;
        assert!(read(&b).is_err());
    }

    #[test]
    fn unknown_entries_and_optional_extensions_are_kept() {
        let mut h = sample();
        h.recipients.insert(
            0,
            RecipientEntry::Unknown {
                kind: 3,
                data: vec![3; 1168],
            },
        );
        h.extensions = vec![
            Extension {
                kind: 1,
                value: vec![],
            },
            Extension {
                kind: 0x7fff,
                value: vec![1, 2, 3],
            },
        ];
        h.set_signer_box(vec![9; SIGNER_BOX_LEN]);
        assert_eq!(read(&h.to_bytes()).unwrap(), h);
    }

    #[test]
    fn hybrid_entries_cannot_be_mixed_with_classic_ones() {
        for (mut h, other) in [(sample(), sample_hybrid()), (sample_hybrid(), sample())] {
            h.recipients.push(other.recipients[0].clone());
            assert!(matches!(read(&h.to_bytes()), Err(Error::Malformed(_))));
            // Cambiar la suite tampoco vale: las entradas dejan de encajar.
            let mut h = other.clone();
            h.suite = if h.suite == SUITE_1 { SUITE_2 } else { SUITE_1 };
            assert!(matches!(read(&h.to_bytes()), Err(Error::Malformed(_))));
        }
        // La suite híbrida no existe en CRP 0.x.
        let mut h = sample_v0();
        h.suite = SUITE_2;
        assert!(matches!(
            read(&h.to_bytes()),
            Err(Error::UnsupportedSuite(2))
        ));
    }

    #[test]
    fn signer_box_has_two_valid_lengths() {
        for (len, ok) in [
            (80, true),
            (112, true),
            (79, false),
            (96, false),
            (113, false),
        ] {
            let mut h = sample();
            h.set_signer_box(vec![9; len]);
            assert_eq!(read(&h.to_bytes()).is_ok(), ok, "{len}");
        }
    }

    #[test]
    fn critical_unknown_extension_is_rejected() {
        let mut h = sample();
        h.extensions = vec![Extension {
            kind: 0x8002,
            value: vec![1],
        }];
        assert!(matches!(
            read(&h.to_bytes()),
            Err(Error::UnsupportedExtension(0x8002))
        ));
    }

    #[test]
    fn extensions_must_be_ordered_unique_and_limited() {
        let ext = |kind: u16, len: usize| Extension {
            kind,
            value: vec![0; len],
        };
        let with = |e: Vec<Extension>| {
            let mut h = sample();
            h.extensions = e;
            read(&h.to_bytes())
        };
        assert!(with(vec![ext(2, 1), ext(1, 1)]).is_err());
        assert!(with(vec![ext(1, 1), ext(1, 1)]).is_err());
        assert!(with((1..=16).map(|k| ext(k, 1)).collect()).is_ok());
        assert!(with((1..=17).map(|k| ext(k, 1)).collect()).is_err());
        assert!(with(vec![ext(1, 4092)]).is_ok());
        assert!(with(vec![ext(1, 4093)]).is_err());
    }

    #[test]
    fn rejects_abusive_lengths() {
        for good in [sample().to_bytes(), sample_v0().to_bytes()] {
            for len in [0u32, 16, 47, good.len() as u32 - 1, u32::MAX] {
                let mut b = good.clone();
                b[10..14].copy_from_slice(&len.to_be_bytes());
                assert!(read(&b).is_err(), "{len}");
            }
            // Bytes de más entre la cabecera y el HMAC.
            let mut b = good.clone();
            b[10..14].copy_from_slice(&(good.len() as u32 + 1).to_be_bytes());
            b.push(0);
            assert!(read(&b).is_err());
            for n in [0u16, 1, 3, 65, u16::MAX] {
                let mut b = good.clone();
                b[14..16].copy_from_slice(&n.to_be_bytes());
                assert!(read(&b).is_err(), "{n}");
            }
        }
        // Entrada X25519 con otra longitud y entrada por encima del máximo.
        let mut b = sample().to_bytes();
        b[19] = 79;
        assert!(read(&b).is_err());
        let mut h = sample();
        h.recipients.push(RecipientEntry::Unknown {
            kind: 9,
            data: vec![0; MAX_ENTRY_DATA + 1],
        });
        assert!(read(&h.to_bytes()).is_err());
    }

    #[test]
    fn minimum_block_size_depends_on_the_version() {
        let mut h = sample();
        h.block_size = 2048;
        assert!(read(&h.to_bytes()).is_err());
        let mut h = sample_v0();
        h.block_size = 1024;
        assert!(read(&h.to_bytes()).is_ok());
        h.block_size = 1023;
        assert!(read(&h.to_bytes()).is_err());
    }

    /// Los máximos del formato son parte de la especificación: una cabecera que
    /// los alcanza se lee, y una que los pasa por un byte, no.
    #[test]
    fn the_largest_header_is_accepted() {
        assert_eq!((MAX_HEADER_LEN_V0, MAX_HEADER_LEN), (6292, 135_494));
        let mut h = sample();
        h.recipients = vec![
            RecipientEntry::Unknown {
                kind: 9,
                data: vec![0; MAX_ENTRY_DATA],
            };
            MAX_RECIPIENTS
        ];
        h.extensions.push(Extension {
            kind: 1,
            value: vec![0; MAX_EXTENSIONS_LEN - TLV_LEN],
        });
        let bytes = h.to_bytes();
        assert_eq!(bytes.len(), MAX_HEADER_LEN);
        assert_eq!(read(&bytes).unwrap(), h);
        assert!(!h.is_empty());
        h.extensions[0].value.push(0);
        assert!(read(&h.to_bytes()).is_err());
    }

    #[test]
    fn the_number_of_recipients_is_checked_first() {
        for n in [0u16, 65] {
            let mut b = sample().to_bytes();
            b[14..16].copy_from_slice(&n.to_be_bytes());
            let e = read(&b).unwrap_err().to_string();
            assert!(e.contains("número de destinatarios"), "{n}: {e}");
        }
    }

    /// Un disco que falla no es un archivo mal formado.
    #[test]
    fn a_read_error_is_not_a_truncated_file() {
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("disco"))
            }
        }
        let r = Header::read_from(&mut Broken);
        assert!(matches!(r, Err(Error::Io(_))), "{r:?}");
        let r = read(&sample().to_bytes()[..40]);
        assert!(matches!(r, Err(Error::Malformed(_))), "{r:?}");
    }
}
