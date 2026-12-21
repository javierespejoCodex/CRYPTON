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
