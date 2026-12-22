//! Firma del remitente (CU-02) en CRP 1.0 y 0.2: ida y vuelta, manipulación,
//! eliminación o sustitución de la firma y confidencialidad del remitente.

use crypton_crypto::ed25519::Ed25519Secret;
use crypton_crypto::x25519::X25519Secret;
use crypton_format::*;
use crypton_types::{Error, Fingerprint};

/// Las dos familias de formato que se leen: las reglas de rechazo son las
/// mismas para la que se escribe (1.0) y para la experimental (0.x).
const FORMATS: [WriteFormat; 2] = [WriteFormat::V1, WriteFormat::LegacyV0];

/// Tamaño mínimo de bloque de cada formato: muchos bloques con pocos datos.
fn bs(f: WriteFormat) -> u32 {
    match f {
        WriteFormat::V1 => MIN_BLOCK_SIZE,
        WriteFormat::LegacyV0 => MIN_BLOCK_SIZE_V0,
    }
}

struct Party {
    fp: Fingerprint,
    x: X25519Secret,
    ed: Ed25519Secret,
}

impl Party {
    fn new(tag: u8) -> Self {
        Self {
            fp: Fingerprint::from_bytes([tag; 32]),
            x: X25519Secret::generate(),
            ed: Ed25519Secret::generate(),
        }
    }
    fn public(&self) -> RecipientKey {
        RecipientKey {
            fingerprint: self.fp,
            x25519_public: self.x.public_key(),
        }
    }
    fn signer(&self) -> Signer<'_> {
        Signer {
            x25519_public: self.x.public_key(),
            ed25519: &self.ed,
        }
    }
    fn key(&self) -> DecryptionKey<'_> {
        DecryptionKey {
            fingerprint: self.fp,
            secret: &self.x,
        }
    }
}

fn data(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 13 + 5) as u8).collect()
}

fn seal(f: WriteFormat, pt: &[u8], to: &[&Party], signer: Option<&Party>) -> Vec<u8> {
    let mut out = vec![];
    let rs: Vec<_> = to.iter().map(|p| p.public()).collect();
    let opts = EncryptOptions {
        block_size: bs(f),
        signer: signer.map(Party::signer),
        format: f,
        ..EncryptOptions::default()
    };
    encrypt(pt, &mut out, &rs, &opts).unwrap();
    out
}

fn open(ct: &[u8], p: &Party) -> Result<(Vec<u8>, DecryptSummary), Error> {
    let mut out = vec![];
    decrypt(ct, &mut out, &[p.key()]).map(|s| (out, s))
}

fn signed_header_len(f: WriteFormat, n: usize) -> usize {
    match f {
        WriteFormat::V1 => 16 + n * ENTRY_LEN + 16 + 4 + 2 + 4 + SIGNER_BOX_LEN + 32,
        WriteFormat::LegacyV0 => 16 + n * ENTRY_LEN_V0 + 16 + 4 + SIGNER_BOX_LEN + 32,
    }
}

#[test]
fn signed_roundtrip_reports_signer() {
    for f in FORMATS {
        let (alice, bob) = (Party::new(1), Party::new(2));
        for len in [0, 1, bs(f) as usize, 3 * bs(f) as usize + 7] {
            let pt = data(len);
            let ct = seal(f, &pt, &[&bob], Some(&alice));
            let (out, s) = open(&ct, &bob).unwrap();
            assert_eq!(out, pt, "len={len}");
            let sp = s.signer.expect("firmado");
            assert_eq!(sp.ed25519_public, alice.ed.public_key());
            assert_eq!(sp.x25519_public, alice.x.public_key());

            let info = inspect(ct.as_slice()).unwrap();
            assert!(info.signed);
            let version = match f {
                WriteFormat::V1 => VERSION,
                WriteFormat::LegacyV0 => VERSION_V0_SIGNED,
            };
            assert_eq!(info.version, version);
            assert_eq!(info.header_len, signed_header_len(f, 1));
        }
    }
}

#[test]
fn unsigned_containers_report_no_signer() {
    for f in FORMATS {
        let bob = Party::new(2);
        let ct = seal(f, &data(10), &[&bob], None);
        let info = inspect(ct.as_slice()).unwrap();
        assert!(!info.signed);
        assert!(open(&ct, &bob).unwrap().1.signer.is_none());
    }
}

#[test]
fn every_bit_of_a_signed_container_is_protected() {
    for f in FORMATS {
        let (alice, bob) = (Party::new(1), Party::new(2));
        let ct = seal(f, &data(1500), &[&bob], Some(&alice));
        for i in 0..ct.len() {
            let mut m = ct.clone();
            m[i] ^= 0x10;
            assert!(open(&m, &bob).is_err(), "byte {i} aceptado");
        }
    }
}

#[test]
fn signature_cannot_be_removed_truncated_or_extended() {
    for f in FORMATS {
        let (alice, bob) = (Party::new(1), Party::new(2));
        let ct = seal(f, &data(2 * bs(f) as usize), &[&bob], Some(&alice));
        let n = ct.len();
        for cut in [n - 1, n - 40, n - TRAILER_LEN, n - TRAILER_LEN - 1] {
            assert!(open(&ct[..cut], &bob).is_err(), "cortado en {cut}");
        }
        let mut longer = ct.clone();
        longer.push(0);
        assert!(open(&longer, &bob).is_err());

        // Quitar la firma y ajustar la cabecera como si nunca hubiera estado: el
        // HMAC lo detecta.
        let hl = signed_header_len(f, 1);
        let mac = hl - 32;
        let ext = SIGNER_BOX_LEN + if f == WriteFormat::V1 { 4 } else { 0 };
        let mut stripped = ct[..mac - ext].to_vec();
        stripped.extend_from_slice(&ct[mac..n - TRAILER_LEN]);
        stripped[10..14].copy_from_slice(&((hl - ext) as u32).to_be_bytes());
        if f == WriteFormat::V1 {
            // Número de extensiones: de 1 a 0.
            stripped[mac - ext - 1] = 0;
        } else {
            stripped[5] = 1;
            stripped[9] = 0;
        }
        assert!(!inspect(stripped.as_slice()).unwrap().signed);
        assert!(matches!(
            open(&stripped, &bob),
            Err(Error::IntegrityFailure)
        ));
    }
}

#[test]
fn signature_from_another_container_is_rejected() {
    for f in FORMATS {
        let (alice, bob) = (Party::new(1), Party::new(2));
        let a = seal(f, &data(100), &[&bob], Some(&alice));
        let b = seal(f, &data(100), &[&bob], Some(&alice));
        let mut m = a.clone();
        let n = m.len();
        m[n - TRAILER_LEN..].copy_from_slice(&b[b.len() - TRAILER_LEN..]);
        assert!(matches!(open(&m, &bob), Err(Error::IntegrityFailure)));
    }
}

#[test]
fn every_recipient_sees_the_same_signer() {
    for f in FORMATS {
        let (alice, bob, carol) = (Party::new(1), Party::new(2), Party::new(3));
        let ct = seal(f, &data(500), &[&bob, &carol], Some(&alice));
        let sb = open(&ct, &bob).unwrap().1.signer;
        let sc = open(&ct, &carol).unwrap().1.signer;
        assert_eq!(sb, sc);
        assert!(sb.is_some());
    }
}

#[test]
fn signer_is_not_visible_to_outsiders() {
    for f in FORMATS {
        let (alice, bob) = (Party::new(1), Party::new(2));
        let ct = seal(f, &data(300), &[&bob], Some(&alice));
        // Las claves públicas del remitente no aparecen en claro en el contenedor.
        for pk in [alice.ed.public_key(), alice.x.public_key()] {
            assert!(!ct.windows(32).any(|w| w == pk));
        }
    }
}
