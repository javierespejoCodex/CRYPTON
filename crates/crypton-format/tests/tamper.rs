//! Pruebas negativas del contenedor CRP (ST-06 a ST-09, RF-04, RNF-10).

use crypton_crypto::x25519::X25519Secret;
use crypton_crypto::xwing::XWingSecret;
use crypton_format::*;
use crypton_types::{Error, Fingerprint};

/// Lo que se lee: las reglas de rechazo son las mismas para las dos suites de
/// CRP 1.0 y para la familia experimental (0.x).
const FORMATS: [WriteFormat; 3] = [
    WriteFormat::V1,
    WriteFormat::V1Hybrid,
    WriteFormat::LegacyV0,
];

/// Tamaño mínimo de bloque de cada formato: muchos bloques con pocos datos.
fn bs(f: WriteFormat) -> u32 {
    match f {
        WriteFormat::V1 | WriteFormat::V1Hybrid => MIN_BLOCK_SIZE,
        WriteFormat::LegacyV0 => MIN_BLOCK_SIZE_V0,
    }
}

struct Party {
    fp: Fingerprint,
    sk: X25519Secret,
    xw: XWingSecret,
}

impl Party {
    fn new(tag: u8) -> Self {
        let sk = X25519Secret::generate();
        let mut fp = [tag; 32];
        fp[16..].copy_from_slice(&sk.public_key()[..16]);
        Self {
            fp: Fingerprint::from_bytes(fp),
            sk,
            xw: XWingSecret::generate(),
        }
    }
    fn public(&self) -> RecipientKey {
        RecipientKey {
            fingerprint: self.fp,
            x25519_public: self.sk.public_key(),
            xwing_public: Some(Box::new(self.xw.public_key())),
        }
    }
    fn key(&self) -> DecryptionKey<'_> {
        DecryptionKey {
            fingerprint: self.fp,
            secret: &self.sk,
            xwing: Some(&self.xw),
        }
    }
}

fn data(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 + 7) as u8).collect()
}

fn seal(f: WriteFormat, pt: &[u8], to: &[&Party]) -> Vec<u8> {
    let mut out = vec![];
    let rs: Vec<_> = to.iter().map(|p| p.public()).collect();
    encrypt(
        pt,
        &mut out,
        &rs,
        &EncryptOptions {
            block_size: bs(f),
            format: f,
            ..EncryptOptions::default()
        },
    )
    .unwrap();
    out
}

fn open(ct: &[u8], p: &Party) -> Result<Vec<u8>, Error> {
    let mut out = vec![];
    decrypt(ct, &mut out, &[p.key()]).map(|_| out)
}

fn header_len(f: WriteFormat, n: usize) -> usize {
    match f {
        WriteFormat::V1 => 16 + n * ENTRY_LEN + 16 + 4 + 2 + 32,
        WriteFormat::V1Hybrid => 16 + n * ENTRY_XWING_LEN + 16 + 4 + 2 + 32,
        WriteFormat::LegacyV0 => 16 + n * ENTRY_LEN_V0 + 16 + 4 + 32,
    }
}

#[test]
fn roundtrip_sizes() {
    for f in FORMATS {
        let bob = Party::new(1);
        let b = bs(f) as usize;
        for len in [0, 1, b - 1, b, b + 1, 3 * b, 3 * b + 17] {
            let pt = data(len);
            let ct = seal(f, &pt, &[&bob]);
            let blocks = if len == 0 { 1 } else { len.div_ceil(b) };
            assert_eq!(ct.len(), header_len(f, 1) + len + blocks * 16, "len={len}");
            assert_eq!(open(&ct, &bob).unwrap(), pt, "len={len}");
        }
    }
}

#[test]
fn several_recipients_each_can_open_and_others_cannot() {
    for f in FORMATS {
        let (a, b, c) = (Party::new(1), Party::new(2), Party::new(3));
        let pt = data(5000);
        let ct = seal(f, &pt, &[&a, &b]);
        assert_eq!(open(&ct, &a).unwrap(), pt);
        assert_eq!(open(&ct, &b).unwrap(), pt);
        assert!(matches!(open(&ct, &c), Err(Error::NotRecipient)));
    }
}

#[test]
fn two_encryptions_of_same_data_differ() {
    for f in FORMATS {
        let a = Party::new(1);
        let pt = data(100);
        assert_ne!(seal(f, &pt, &[&a]), seal(f, &pt, &[&a]));
    }
}

#[test]
fn st06_every_header_bit_flip_is_rejected() {
    for f in FORMATS {
        let bob = Party::new(1);
        let ct = seal(f, &data(3000), &[&bob]);
        for i in 0..header_len(f, 1) {
            for bit in 0..8 {
                let mut m = ct.clone();
                m[i] ^= 1 << bit;
                assert!(open(&m, &bob).is_err(), "byte {i} bit {bit} aceptado");
            }
        }
    }
}

#[test]
fn every_ciphertext_byte_flip_is_rejected() {
    for f in FORMATS {
        let bob = Party::new(1);
        let ct = seal(f, &data(2500), &[&bob]);
        for i in header_len(f, 1)..ct.len() {
            let mut m = ct.clone();
            m[i] ^= 0x80;
            assert!(
                matches!(open(&m, &bob), Err(Error::IntegrityFailure)),
                "byte {i}"
            );
        }
    }
}

#[test]
fn st07_truncation_is_rejected() {
    for f in FORMATS {
        let bob = Party::new(1);
        let ct = seal(f, &data(4 * bs(f) as usize), &[&bob]); // 4 bloques completos
        let hl = header_len(f, 1);
        let chunk = bs(f) as usize + 16;
        // En cada límite de bloque, a mitad de bloque y en la cabecera.
        let mut cuts: Vec<usize> = (0..4).map(|k| hl + k * chunk).collect();
        cuts.extend((0..4).map(|k| hl + k * chunk + chunk / 2));
        cuts.extend([0, 3, 15, hl - 1, ct.len() - 1]);
        for cut in cuts {
            assert!(
                open(&ct[..cut], &bob).is_err(),
                "truncado en {cut} aceptado"
            );
        }
    }
}

#[test]
fn st08_reorder_duplicate_delete_blocks_rejected() {
    for f in FORMATS {
        let bob = Party::new(1);
        let ct = seal(f, &data(3 * bs(f) as usize + 100), &[&bob]);
        let hl = header_len(f, 1);
        let chunk = bs(f) as usize + 16;
        let head = &ct[..hl];
        let blocks: Vec<&[u8]> = ct[hl..].chunks(chunk).collect();
        assert_eq!(blocks.len(), 4);

        let build = |order: &[usize]| {
            let mut v = head.to_vec();
            for &i in order {
                v.extend_from_slice(blocks[i]);
            }
            v
        };
        assert_eq!(
            open(&build(&[0, 1, 2, 3]), &bob).unwrap(),
            data(3 * bs(f) as usize + 100)
        );
        for order in [
            &[1, 0, 2, 3][..],
            &[0, 2, 1, 3],
            &[0, 0, 1, 2, 3],
            &[0, 1, 3],
            &[0, 1, 2],
            &[0, 1, 2, 3, 3],
        ] {
            assert!(
                open(&build(order), &bob).is_err(),
                "orden {order:?} aceptado"
            );
        }
    }
}

#[test]
fn st09_block_from_another_container_rejected() {
    for f in FORMATS {
        let bob = Party::new(1);
        let a = seal(f, &data(2 * bs(f) as usize), &[&bob]);
        let b = seal(f, &data(2 * bs(f) as usize), &[&bob]);
        let hl = header_len(f, 1);
        let mut m = a.clone();
        m[hl..hl + bs(f) as usize + 16].copy_from_slice(&b[hl..hl + bs(f) as usize + 16]);
        assert!(matches!(open(&m, &bob), Err(Error::IntegrityFailure)));

        // Cabecera de un contenedor con los bloques de otro.
        let mut m = b[..hl].to_vec();
        m.extend_from_slice(&a[hl..]);
        assert!(open(&m, &bob).is_err());
    }
}

#[test]
fn trailing_data_rejected() {
    for f in FORMATS {
        let bob = Party::new(1);
        let mut ct = seal(f, &data(100), &[&bob]);
        ct.extend_from_slice(b"basura");
        assert!(open(&ct, &bob).is_err());
    }
}

#[test]
fn inspect_reveals_only_public_metadata() {
    for f in FORMATS {
        let (a, b) = (Party::new(1), Party::new(2));
        let ct = seal(f, &data(10), &[&a, &b]);
        let info = inspect(ct.as_slice()).unwrap();
        assert_eq!(info.recipient_entries, 2);
        assert_eq!(info.block_size, bs(f));
        if f != WriteFormat::LegacyV0 {
            assert_eq!(info.version, VERSION);
            assert_eq!(info.suite, if f == WriteFormat::V1 { 1 } else { 2 });
            assert!(info.anonymous && info.recipient_refs.is_empty());
        } else {
            assert_eq!(info.version, VERSION_V0);
            assert_eq!(info.recipient_refs, vec![a.fp.short(), b.fp.short()]);
        }
        assert!(info.suite_name.is_some());
    }
}

#[test]
fn policy_checks_on_encrypt() {
    for f in FORMATS {
        let a = Party::new(1);
        let mut out = vec![];
        assert!(encrypt(
            &b"x"[..],
            &mut out,
            &[],
            &EncryptOptions {
                block_size: bs(f),
                format: f,
                ..EncryptOptions::default()
            }
        )
        .is_err());
        assert!(encrypt(
            &b"x"[..],
            &mut out,
            &[a.public(), a.public()],
            &EncryptOptions {
                block_size: bs(f),
                format: f,
                ..EncryptOptions::default()
            }
        )
        .is_err());
        assert!(encrypt(
            &b"x"[..],
            &mut out,
            &[a.public()],
            &EncryptOptions {
                block_size: bs(f) - 1,
                format: f,
                ..EncryptOptions::default()
            }
        )
        .is_err());
    }
}
