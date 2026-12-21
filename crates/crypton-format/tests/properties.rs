//! Pruebas de propiedades (RNF-04): el lector CRP nunca entra en pánico y
//! cualquier contenedor válido sobrevive a la ida y vuelta, mientras que
//! cualquier alteración, corte o entrada arbitraria se rechaza con error.

use crypton_crypto::ed25519::Ed25519Secret;
use crypton_crypto::x25519::X25519Secret;
use crypton_format::*;
use crypton_types::Fingerprint;
use proptest::prelude::*;

struct Keys {
    recipients: Vec<(Fingerprint, X25519Secret)>,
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
                )
            })
            .collect(),
        signer_x: X25519Secret::from_bytes([0x77; 32]),
        signer_ed: Ed25519Secret::from_bytes(&[0x78; 32]),
    }
}

fn seal(k: &Keys, data: &[u8], block_size: u32, signed: bool) -> Vec<u8> {
    let rs: Vec<_> = k
        .recipients
        .iter()
        .map(|(fp, sk)| RecipientKey {
            fingerprint: *fp,
            x25519_public: sk.public_key(),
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
                ed25519: &k.signer_ed,
            }),
        },
    )
    .unwrap();
    out
}

fn open(k: &Keys, ct: &[u8]) -> Result<(Vec<u8>, DecryptSummary), crypton_types::Error> {
    let dks: Vec<_> = k
        .recipients
        .iter()
        .map(|(fp, sk)| DecryptionKey {
            fingerprint: *fp,
            secret: sk,
        })
        .collect();
    let mut out = vec![];
    decrypt(ct, &mut out, &dks).map(|s| (out, s))
}

fn expected_len(n: usize, data: usize, block: usize, signed: bool) -> usize {
    let blocks = if data == 0 { 1 } else { data.div_ceil(block) };
    let header = 16 + n * ENTRY_LEN + 16 + 4 + if signed { SIGNER_BOX_LEN } else { 0 } + 32;
    header + data + blocks * 16 + if signed { TRAILER_LEN } else { 0 }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    #[test]
    fn roundtrip_any_data(
        data in proptest::collection::vec(any::<u8>(), 0..6000),
        block in MIN_BLOCK_SIZE..=4096u32,
        n in 1usize..4,
        signed in any::<bool>(),
    ) {
        let k = keys(n);
        let ct = seal(&k, &data, block, signed);
        prop_assert_eq!(ct.len(), expected_len(n, data.len(), block as usize, signed));
        let info = inspect(ct.as_slice()).unwrap();
        prop_assert_eq!(info.signed, signed);
        prop_assert_eq!(info.recipient_refs.len(), n);
        let (out, s) = open(&k, &ct).unwrap();
        prop_assert_eq!(out, data);
        prop_assert_eq!(s.signer.is_some(), signed);
    }

    #[test]
    fn any_single_byte_change_is_rejected(
        data in proptest::collection::vec(any::<u8>(), 0..3000),
        signed in any::<bool>(),
        pos in any::<prop::sample::Index>(),
        xor in 1u8..=255,
    ) {
        let k = keys(1);
        let mut ct = seal(&k, &data, MIN_BLOCK_SIZE, signed);
        let i = pos.index(ct.len());
        ct[i] ^= xor;
        prop_assert!(open(&k, &ct).is_err(), "byte {} aceptado", i);
    }

    #[test]
    fn any_truncation_or_extension_is_rejected(
        data in proptest::collection::vec(any::<u8>(), 0..3000),
        signed in any::<bool>(),
        cut in any::<prop::sample::Index>(),
        extra in proptest::collection::vec(any::<u8>(), 1..64),
    ) {
        let k = keys(1);
        let ct = seal(&k, &data, MIN_BLOCK_SIZE, signed);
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
        prefix_len in 0usize..400,
        body in proptest::collection::vec(any::<u8>(), 0..3000),
        signed in any::<bool>(),
    ) {
        let k = keys(1);
        let ct = seal(&k, b"datos de prueba", MIN_BLOCK_SIZE, signed);
        let mut m = ct[..prefix_len.min(ct.len())].to_vec();
        m.extend_from_slice(&body);
        prop_assume!(m != ct);
        prop_assert!(open(&k, &m).is_err());
    }
}
