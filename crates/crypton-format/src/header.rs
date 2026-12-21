//! Cabecera CRP: serialización y validación estricta.

use std::io::Read;

use crypton_crypto::SUITE_X25519_HKDF_SHA256_CHACHA20POLY1305 as SUITE_V0;
use crypton_types::{Error, Fingerprint, Result};

pub const MAGIC: [u8; 4] = *b"CRPT";
pub const VERSION_MAJOR: u8 = 0;
/// Versión base (sin extensiones). Los contenedores sin firma se escriben como 0.1.
pub const VERSION_MINOR: u8 = 1;
/// Versión que introduce la firma del remitente (flag `FLAG_SIGNED`).
pub const VERSION_MINOR_SIGNED: u8 = 2;
/// El contenedor lleva la firma cifrada del remitente (solo en 0.2).
pub const FLAG_SIGNED: u16 = 0x0001;
/// Flags definidos. Cualquier otro bit debe ser cero.
pub const FLAGS_KNOWN: u16 = FLAG_SIGNED;

pub const MAX_RECIPIENTS: usize = 64;
pub const MIN_BLOCK_SIZE: u32 = 1024;
pub const MAX_BLOCK_SIZE: u32 = 1024 * 1024;

/// magic(4) versión(2) suite(2) flags(2) long_cabecera(4) n_destinatarios(2)
pub(crate) const PREFIX_LEN: usize = 16;
/// ref(16) efímera(32) CEK envuelta(32 + etiqueta 16)
pub const ENTRY_LEN: usize = Fingerprint::SHORT_LEN + 32 + 48;
pub(crate) const SALT_LEN: usize = 16;
pub(crate) const MAC_LEN: usize = 32;
/// Claves públicas del remitente (X25519 ‖ Ed25519) cifradas: 64 B + etiqueta.
pub const SIGNER_BOX_LEN: usize = 64 + 16;
/// Firma Ed25519 cifrada al final del contenedor: 64 B + etiqueta.
pub const TRAILER_LEN: usize = 64 + 16;

pub(crate) const fn header_len(recipients: usize, signed: bool) -> usize {
    PREFIX_LEN
        + recipients * ENTRY_LEN
        + SALT_LEN
        + 4
        + if signed { SIGNER_BOX_LEN } else { 0 }
        + MAC_LEN
}

pub const MAX_HEADER_LEN: usize = header_len(MAX_RECIPIENTS, true);

/// Entrada de destinatario: referencia truncada a su huella, clave pública
/// efímera del remitente y clave de contenido envuelta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientEntry {
    pub key_ref: [u8; Fingerprint::SHORT_LEN],
    pub ephemeral_public: [u8; 32],
    pub wrapped_cek: [u8; 48],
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
    /// Remitente cifrado, presente si y solo si `flags` tiene `FLAG_SIGNED`.
    pub signer_box: Option<[u8; SIGNER_BOX_LEN]>,
    pub mac: [u8; MAC_LEN],
}

impl Header {
    pub(crate) fn new(recipients: Vec<RecipientEntry>, salt: [u8; 16], block_size: u32) -> Self {
        Self {
            version: (VERSION_MAJOR, VERSION_MINOR),
            suite: SUITE_V0,
            flags: 0,
            recipients,
            salt,
            block_size,
            signer_box: None,
            mac: [0; MAC_LEN],
        }
    }

    /// Marca la cabecera como firmada (CRP 0.2).
    pub(crate) fn set_signer_box(&mut self, signer_box: [u8; SIGNER_BOX_LEN]) {
        self.version = (VERSION_MAJOR, VERSION_MINOR_SIGNED);
        self.flags |= FLAG_SIGNED;
        self.signer_box = Some(signer_box);
    }

    pub fn is_signed(&self) -> bool {
        self.flags & FLAG_SIGNED != 0
    }

    pub fn len(&self) -> usize {
        header_len(self.recipients.len(), self.is_signed())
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
            b.extend_from_slice(&r.key_ref);
            b.extend_from_slice(&r.ephemeral_public);
            b.extend_from_slice(&r.wrapped_cek);
        }
        b.extend_from_slice(&self.salt);
        b.extend_from_slice(&self.block_size.to_be_bytes());
        if let Some(sb) = &self.signer_box {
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
        if version.0 != VERSION_MAJOR
            || !(VERSION_MINOR..=VERSION_MINOR_SIGNED).contains(&version.1)
        {
            return Err(Error::UnsupportedVersion {
                major: version.0,
                minor: version.1,
            });
        }
        let suite = u16::from_be_bytes([prefix[6], prefix[7]]);
        if suite != SUITE_V0 {
            return Err(Error::UnsupportedSuite(suite));
        }
        let flags = u16::from_be_bytes([prefix[8], prefix[9]]);
        if flags & !FLAGS_KNOWN != 0 {
            return Err(Error::Malformed("flags reservados distintos de cero"));
        }
        // Forma canónica: 0.1 sin flags; 0.2 siempre firmado.
        let signed = flags & FLAG_SIGNED != 0;
        if signed != (version.1 == VERSION_MINOR_SIGNED) {
            return Err(Error::Malformed("la versión no corresponde a los flags"));
        }
        let declared_len =
            u32::from_be_bytes([prefix[10], prefix[11], prefix[12], prefix[13]]) as usize;
        if declared_len > MAX_HEADER_LEN {
            return Err(Error::Malformed("longitud de cabecera fuera de política"));
        }
        let count = u16::from_be_bytes([prefix[14], prefix[15]]) as usize;
        if count == 0 || count > MAX_RECIPIENTS {
            return Err(Error::Malformed(
                "número de destinatarios fuera de política",
            ));
        }
        if declared_len != header_len(count, signed) {
            return Err(Error::Malformed("longitud de cabecera inconsistente"));
        }

        let mut rest = vec![0u8; declared_len - PREFIX_LEN];
        read_exact_or_malformed(r, &mut rest, "cabecera truncada")?;

        let mut recipients = Vec::with_capacity(count);
        let mut off = 0;
        for _ in 0..count {
            let e = &rest[off..off + ENTRY_LEN];
            recipients.push(RecipientEntry {
                key_ref: e[0..16].try_into().expect("longitud fija"),
                ephemeral_public: e[16..48].try_into().expect("longitud fija"),
                wrapped_cek: e[48..96].try_into().expect("longitud fija"),
            });
            off += ENTRY_LEN;
        }
        let salt: [u8; SALT_LEN] = rest[off..off + SALT_LEN].try_into().expect("longitud fija");
        off += SALT_LEN;
        let block_size = u32::from_be_bytes(rest[off..off + 4].try_into().expect("longitud fija"));
        off += 4;
        let signer_box = if signed {
            let sb: [u8; SIGNER_BOX_LEN] = rest[off..off + SIGNER_BOX_LEN]
                .try_into()
                .expect("longitud fija");
            off += SIGNER_BOX_LEN;
            Some(sb)
        } else {
            None
        };
        let mac: [u8; MAC_LEN] = rest[off..off + MAC_LEN].try_into().expect("longitud fija");

        if !(MIN_BLOCK_SIZE..=MAX_BLOCK_SIZE).contains(&block_size) {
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
            mac,
        })
    }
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

    fn sample() -> Header {
        let entries = vec![
            RecipientEntry {
                key_ref: [1; 16],
                ephemeral_public: [2; 32],
                wrapped_cek: [3; 48],
            },
            RecipientEntry {
                key_ref: [4; 16],
                ephemeral_public: [5; 32],
                wrapped_cek: [6; 48],
            },
        ];
        let mut h = Header::new(entries, [7; 16], 4096);
        h.mac = [8; 32];
        h
    }

    #[test]
    fn serialization_roundtrip() {
        let h = sample();
        let bytes = h.to_bytes();
        assert_eq!(bytes.len(), header_len(2, false));
        let parsed = Header::read_from(&mut bytes.as_slice()).unwrap();
        assert_eq!(parsed, h);
    }

    #[test]
    fn rejects_unknown_version_suite_flags() {
        let good = sample().to_bytes();

        let mut b = good.clone();
        b[4] = 9;
        assert!(matches!(
            Header::read_from(&mut b.as_slice()),
            Err(Error::UnsupportedVersion { .. })
        ));

        let mut b = good.clone();
        b[7] = 0x42;
        assert!(matches!(
            Header::read_from(&mut b.as_slice()),
            Err(Error::UnsupportedSuite(_))
        ));

        let mut b = good.clone();
        b[9] = 1;
        assert!(matches!(
            Header::read_from(&mut b.as_slice()),
            Err(Error::Malformed(_))
        ));

        let mut b = good;
        b[0] = b'X';
        assert!(matches!(
            Header::read_from(&mut b.as_slice()),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn signed_header_roundtrip_and_canonical_form() {
        let mut h = sample();
        h.set_signer_box([9; SIGNER_BOX_LEN]);
        let bytes = h.to_bytes();
        assert_eq!(bytes.len(), header_len(2, true));
        assert_eq!(Header::read_from(&mut bytes.as_slice()).unwrap(), h);

        // 0.2 sin flag, o 0.1 con flag: rechazados.
        let mut b = bytes.clone();
        b[9] = 0;
        assert!(Header::read_from(&mut b.as_slice()).is_err());
        let mut b = sample().to_bytes();
        b[9] = 1;
        assert!(Header::read_from(&mut b.as_slice()).is_err());
    }

    #[test]
    fn rejects_abusive_lengths() {
        let mut b = sample().to_bytes();
        b[10..14].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(Header::read_from(&mut b.as_slice()).is_err());

        let mut b = sample().to_bytes();
        b[14..16].copy_from_slice(&0u16.to_be_bytes());
        assert!(Header::read_from(&mut b.as_slice()).is_err());
    }
}
