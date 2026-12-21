//! Pruebas negativas del contenedor CRP (ST-06 a ST-09, RF-04, RNF-10).

use crypton_crypto::x25519::X25519Secret;
use crypton_format::*;
use crypton_types::{Error, Fingerprint};

const BS: u32 = MIN_BLOCK_SIZE; // 1 KiB: muchos bloques con pocos datos

struct Party {
    fp: Fingerprint,
    sk: X25519Secret,
}

impl Party {
    fn new(tag: u8) -> Self {
        let sk = X25519Secret::generate();
        let mut fp = [tag; 32];
        fp[16..].copy_from_slice(&sk.public_key()[..16]);
        Self {
            fp: Fingerprint::from_bytes(fp),
            sk,
        }
    }
    fn public(&self) -> RecipientKey {
        RecipientKey {
            fingerprint: self.fp,
            x25519_public: self.sk.public_key(),
        }
    }
    fn key(&self) -> DecryptionKey<'_> {
        DecryptionKey {
            fingerprint: self.fp,
            secret: &self.sk,
        }
    }
}

fn data(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 + 7) as u8).collect()
}

fn seal(pt: &[u8], to: &[&Party]) -> Vec<u8> {
    let mut out = vec![];
    let rs: Vec<_> = to.iter().map(|p| p.public()).collect();
    encrypt(
        pt,
        &mut out,
        &rs,
        &EncryptOptions {
            block_size: BS,
            signer: None,
        },
    )
    .unwrap();
    out
}

fn open(ct: &[u8], p: &Party) -> Result<Vec<u8>, Error> {
    let mut out = vec![];
    decrypt(ct, &mut out, &[p.key()]).map(|_| out)
}

fn header_len(n: usize) -> usize {
    16 + n * ENTRY_LEN + 16 + 4 + 32
}

#[test]
fn roundtrip_sizes() {
    let bob = Party::new(1);
    let b = BS as usize;
    for len in [0, 1, b - 1, b, b + 1, 3 * b, 3 * b + 17] {
        let pt = data(len);
        let ct = seal(&pt, &[&bob]);
        let blocks = if len == 0 { 1 } else { len.div_ceil(b) };
        assert_eq!(ct.len(), header_len(1) + len + blocks * 16, "len={len}");
        assert_eq!(open(&ct, &bob).unwrap(), pt, "len={len}");
    }
}

#[test]
fn several_recipients_each_can_open_and_others_cannot() {
    let (a, b, c) = (Party::new(1), Party::new(2), Party::new(3));
    let pt = data(5000);
    let ct = seal(&pt, &[&a, &b]);
    assert_eq!(open(&ct, &a).unwrap(), pt);
    assert_eq!(open(&ct, &b).unwrap(), pt);
    assert!(matches!(open(&ct, &c), Err(Error::NotRecipient)));
}

#[test]
fn two_encryptions_of_same_data_differ() {
    let a = Party::new(1);
    let pt = data(100);
    assert_ne!(seal(&pt, &[&a]), seal(&pt, &[&a]));
}

#[test]
fn st06_every_header_bit_flip_is_rejected() {
    let bob = Party::new(1);
    let ct = seal(&data(3000), &[&bob]);
    for i in 0..header_len(1) {
        for bit in 0..8 {
            let mut m = ct.clone();
            m[i] ^= 1 << bit;
            assert!(open(&m, &bob).is_err(), "byte {i} bit {bit} aceptado");
        }
    }
}

#[test]
fn every_ciphertext_byte_flip_is_rejected() {
    let bob = Party::new(1);
    let ct = seal(&data(2500), &[&bob]);
    for i in header_len(1)..ct.len() {
        let mut m = ct.clone();
        m[i] ^= 0x80;
        assert!(
            matches!(open(&m, &bob), Err(Error::IntegrityFailure)),
            "byte {i}"
        );
    }
}

#[test]
fn st07_truncation_is_rejected() {
    let bob = Party::new(1);
    let ct = seal(&data(4 * BS as usize), &[&bob]); // 4 bloques completos
    let hl = header_len(1);
    let chunk = BS as usize + 16;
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

#[test]
fn st08_reorder_duplicate_delete_blocks_rejected() {
    let bob = Party::new(1);
    let ct = seal(&data(3 * BS as usize + 100), &[&bob]);
    let hl = header_len(1);
    let chunk = BS as usize + 16;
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
        data(3 * BS as usize + 100)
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

#[test]
fn st09_block_from_another_container_rejected() {
    let bob = Party::new(1);
    let a = seal(&data(2 * BS as usize), &[&bob]);
    let b = seal(&data(2 * BS as usize), &[&bob]);
    let hl = header_len(1);
    let mut m = a.clone();
    m[hl..hl + BS as usize + 16].copy_from_slice(&b[hl..hl + BS as usize + 16]);
    assert!(matches!(open(&m, &bob), Err(Error::IntegrityFailure)));

    // Cabecera de un contenedor con los bloques de otro.
    let mut m = b[..hl].to_vec();
    m.extend_from_slice(&a[hl..]);
    assert!(open(&m, &bob).is_err());
}

#[test]
fn trailing_data_rejected() {
    let bob = Party::new(1);
    let mut ct = seal(&data(100), &[&bob]);
    ct.extend_from_slice(b"basura");
    assert!(open(&ct, &bob).is_err());
}

#[test]
fn inspect_reveals_only_public_metadata() {
    let (a, b) = (Party::new(1), Party::new(2));
    let ct = seal(&data(10), &[&a, &b]);
    let info = inspect(ct.as_slice()).unwrap();
    assert_eq!(info.version, (VERSION_MAJOR, VERSION_MINOR));
    assert_eq!(info.block_size, BS);
    assert_eq!(info.recipient_refs, vec![a.fp.short(), b.fp.short()]);
    assert!(info.suite_name.is_some());
}

#[test]
fn policy_checks_on_encrypt() {
    let a = Party::new(1);
    let mut out = vec![];
    assert!(encrypt(
        &b"x"[..],
        &mut out,
        &[],
        &EncryptOptions {
            block_size: BS,
            signer: None
        }
    )
    .is_err());
    assert!(encrypt(
        &b"x"[..],
        &mut out,
        &[a.public(), a.public()],
        &EncryptOptions {
            block_size: BS,
            signer: None
        }
    )
    .is_err());
    assert!(encrypt(
        &b"x"[..],
        &mut out,
        &[a.public()],
        &EncryptOptions {
            block_size: 10,
            signer: None
        }
    )
    .is_err());
}
