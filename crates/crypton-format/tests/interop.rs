//! Vector de interoperabilidad (RF-17, IO): un contenedor CRP 0.1 generado una
//! sola vez y guardado en el repositorio. Toda plataforma (Windows/Linux,
//! x86-64/ARM64) y toda versión futura que declare leer CRP 0.1 debe abrirlo.
//! Si esta prueba falla, se ha roto la compatibilidad del formato.

use crypton_crypto::x25519::X25519Secret;
use crypton_format::*;
use crypton_types::Fingerprint;

const VECTOR: &[u8] = include_bytes!("vectors/crp-v0.1-basic.crp");

#[test]
fn crp_0_1_basic_vector_still_decrypts() {
    // Claves de prueba públicas: solo válidas para este vector.
    let sk = X25519Secret::from_bytes([0x42; 32]);
    let fp = Fingerprint::from_bytes([0x11; 32]);
    let expected: Vec<u8> = b"CRYPTON CRP v0.1 interop vector. "
        .iter()
        .cycle()
        .take(2500)
        .copied()
        .collect();

    let info = inspect(VECTOR).unwrap();
    assert_eq!(info.version, (0, 1));
    assert_eq!(info.block_size, 1024);
    assert_eq!(info.recipient_refs, vec![fp.short()]);

    let mut out = vec![];
    let s = decrypt(
        VECTOR,
        &mut out,
        &[DecryptionKey {
            fingerprint: fp,
            secret: &sk,
        }],
    )
    .unwrap();
    assert_eq!(out, expected);
    assert_eq!(s.blocks, 3);
}

const VECTOR_SIGNED: &[u8] = include_bytes!("vectors/crp-v0.2-signed.crp");

/// Claves de prueba públicas del vector firmado (solo válidas aquí).
fn signed_vector_keys() -> (
    X25519Secret,
    Fingerprint,
    crypton_crypto::ed25519::Ed25519Secret,
    X25519Secret,
) {
    (
        X25519Secret::from_bytes([0x42; 32]),
        Fingerprint::from_bytes([0x11; 32]),
        crypton_crypto::ed25519::Ed25519Secret::from_bytes(&[0x24; 32]),
        X25519Secret::from_bytes([0x33; 32]),
    )
}

fn signed_vector_plaintext() -> Vec<u8> {
    b"CRYPTON CRP v0.2 signed interop vector. "
        .iter()
        .cycle()
        .take(2500)
        .copied()
        .collect()
}

#[test]
fn crp_0_2_signed_vector_decrypts_and_verifies() {
    let (sk, fp, signer_ed, signer_x) = signed_vector_keys();
    let info = inspect(VECTOR_SIGNED).unwrap();
    assert_eq!(info.version, (0, 2));
    assert!(info.signed);

    let mut out = vec![];
    let s = decrypt(
        VECTOR_SIGNED,
        &mut out,
        &[DecryptionKey {
            fingerprint: fp,
            secret: &sk,
        }],
    )
    .unwrap();
    assert_eq!(out, signed_vector_plaintext());
    let signer = s.signer.unwrap();
    assert_eq!(signer.ed25519_public, signer_ed.public_key());
    assert_eq!(signer.x25519_public, signer_x.public_key());
}

/// Regenera el vector firmado. Solo se ejecuta a mano:
/// `cargo test -p crypton-format --test interop -- --ignored generate`.
#[test]
#[ignore]
fn generate_signed_vector() {
    let (sk, fp, signer_ed, signer_x) = signed_vector_keys();
    let mut out = vec![];
    encrypt(
        signed_vector_plaintext().as_slice(),
        &mut out,
        &[RecipientKey {
            fingerprint: fp,
            x25519_public: sk.public_key(),
        }],
        &EncryptOptions {
            block_size: 1024,
            signer: Some(Signer {
                x25519_public: signer_x.public_key(),
                ed25519: &signer_ed,
            }),
        },
    )
    .unwrap();
    std::fs::write(
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/vectors/crp-v0.2-signed.crp"
        ),
        out,
    )
    .unwrap();
}
