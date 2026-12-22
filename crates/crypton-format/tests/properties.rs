//! Pruebas de propiedades (RNF-04): el lector CRP nunca entra en pánico y
//! cualquier contenedor válido sobrevive a la ida y vuelta, mientras que
//! cualquier alteración, corte o entrada arbitraria se rechaza con error.

use crypton_crypto::ed25519::Ed25519Secret;
use crypton_crypto::x25519::X25519Secret;
use crypton_crypto::xwing::{self, XWingSecret};
use crypton_format::*;
use crypton_types::Fingerprint;
use proptest::prelude::*;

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

struct Keys {
    recipients: Vec<(Fingerprint, X25519Secret, XWingSecret)>,
    signer_x: X25519Secret,
    signer_ed: Ed25519Secret,
}

fn keys(n: usize) -> Keys {
    Keys {
        recipients: (0..n)
            .map(|i| {
                (
                    Fingerprint::from_bytes([i as u8 + 1; 32]),
                    X25519Secret::from_bytes([i as u8 + 0x40; 32]),
                    XWingSecret::from_seed([i as u8 + 0x60; 32]),
                )
            })
            .collect(),
        signer_x: X25519Secret::from_bytes([0x77; 32]),
        signer_ed: Ed25519Secret::from_bytes(&[0x78; 32]),
    }
}

fn seal(f: WriteFormat, k: &Keys, data: &[u8], block_size: u32, signed: bool) -> Vec<u8> {
    let rs: Vec<_> = k
        .recipients
        .iter()
        .map(|(fp, sk, xw)| RecipientKey {
            fingerprint: *fp,
            x25519_public: sk.public_key(),
            xwing_public: Some(Box::new(xw.public_key())),
        })
        .collect();
    let mut out = vec![];
    encrypt(
        data,
        &mut out,
        &rs,
        &EncryptOptions {
            block_size,
            signer: signed.then(|| Signer {
                x25519_public: k.signer_x.public_key(),
                xwing_digest: (f == WriteFormat::V1Hybrid)
                    .then(|| xwing::public_digest(&k.recipients[0].2.public_key())),
                ed25519: &k.signer_ed,
            }),
            format: f,
            ..EncryptOptions::default()
        },
    )
    .unwrap();
    out
}

fn open(k: &Keys, ct: &[u8]) -> Result<(Vec<u8>, DecryptSummary), crypton_types::Error> {
    let dks: Vec<_> = k
        .recipients
        .iter()
        .map(|(fp, sk, xw)| DecryptionKey {
            fingerprint: *fp,
            secret: sk,
            xwing: Some(xw),
        })
        .collect();
    let mut out = vec![];
    decrypt(ct, &mut out, &dks).map(|s| (out, s))
}

fn expected_len(f: WriteFormat, n: usize, data: usize, block: usize, signed: bool) -> usize {
    let blocks = if data == 0 { 1 } else { data.div_ceil(block) };
    let signer = if signed { SIGNER_BOX_LEN } else { 0 };
    let header = match f {
        WriteFormat::V1 => {
            16 + n * ENTRY_LEN + 16 + 4 + 2 + if signed { 4 } else { 0 } + signer + 32
        }
        WriteFormat::V1Hybrid => {
            let signer = if signed { 4 + SIGNER_BOX_V1_LEN } else { 0 };
            16 + n * ENTRY_XWING_LEN + 16 + 4 + 2 + signer + 32
        }
        WriteFormat::LegacyV0 => 16 + n * ENTRY_LEN_V0 + 16 + 4 + signer + 32,
    };
    header + data + blocks * 16 + if signed { TRAILER_LEN } else { 0 }
}

fn format() -> impl Strategy<Value = WriteFormat> {
    prop::sample::select(FORMATS.to_vec())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    #[test]
    fn roundtrip_any_data(
        f in format(),
        data in proptest::collection::vec(any::<u8>(), 0..12000),
        extra in 0..=3072u32,
        n in 1usize..4,
        signed in any::<bool>(),
    ) {
        let k = keys(n);
        let block = bs(f) + extra;
        let ct = seal(f, &k, &data, block, signed);
        prop_assert_eq!(ct.len(), expected_len(f, n, data.len(), block as usize, signed));
        let info = inspect(ct.as_slice()).unwrap();
        prop_assert_eq!(info.signed, signed);
        prop_assert_eq!(info.recipient_entries, n);
        let (out, s) = open(&k, &ct).unwrap();
        prop_assert_eq!(out, data);
        prop_assert_eq!(s.signer.is_some(), signed);
    }

    #[test]
    fn any_single_byte_change_is_rejected(
        f in format(),
        data in proptest::collection::vec(any::<u8>(), 0..3000),
        signed in any::<bool>(),
        pos in any::<prop::sample::Index>(),
        xor in 1u8..=255,
    ) {
        let k = keys(1);
        let mut ct = seal(f, &k, &data, bs(f), signed);
        let i = pos.index(ct.len());
        ct[i] ^= xor;
        prop_assert!(open(&k, &ct).is_err(), "byte {} aceptado", i);
    }

    #[test]
    fn any_truncation_or_extension_is_rejected(
        f in format(),
        data in proptest::collection::vec(any::<u8>(), 0..3000),
        signed in any::<bool>(),
        cut in any::<prop::sample::Index>(),
        extra in proptest::collection::vec(any::<u8>(), 1..64),
    ) {
        let k = keys(1);
        let ct = seal(f, &k, &data, bs(f), signed);
        let c = cut.index(ct.len());
        prop_assert!(open(&k, &ct[..c]).is_err());
        let mut longer = ct.clone();
        longer.extend_from_slice(&extra);
        prop_assert!(open(&k, &longer).is_err());
    }

    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let k = keys(1);
        let _ = Header::read_from(&mut bytes.as_slice());
        let _ = inspect(bytes.as_slice());
        prop_assert!(open(&k, &bytes).is_err());
    }

    #[test]
    fn valid_prefix_with_random_body_is_rejected(
        f in format(),
        prefix_len in 0usize..400,
        body in proptest::collection::vec(any::<u8>(), 0..3000),
        signed in any::<bool>(),
    ) {
        let k = keys(1);
        let ct = seal(f, &k, b"datos de prueba", bs(f), signed);
        let mut m = ct[..prefix_len.min(ct.len())].to_vec();
        m.extend_from_slice(&body);
        prop_assume!(m != ct);
        prop_assert!(open(&k, &m).is_err());
    }
}
