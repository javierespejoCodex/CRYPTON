//! Descifrado completo de bytes arbitrarios con las claves de los vectores de
//! interoperabilidad, de modo que el corpus inicial (los vectores) son
//! contenedores válidos y el fuzzer explora sus mutaciones. Propiedad: nunca
//! hay pánico, y solo se aceptan los vectores originales intactos.
#![no_main]
use crypton_crypto::hash;
use crypton_crypto::x25519::X25519Secret;
use crypton_format::{decrypt, DecryptionKey};
use crypton_types::Fingerprint;
use libfuzzer_sys::fuzz_target;

const V1: &[u8] = include_bytes!("../../crates/crypton-format/tests/vectors/crp-v0.1-basic.crp");
const V2: &[u8] = include_bytes!("../../crates/crypton-format/tests/vectors/crp-v0.2-signed.crp");
const V3: &[u8] = include_bytes!("../../crates/crypton-format/tests/vectors/crp-v1.0-signed.crp");

fuzz_target!(|data: &[u8]| {
    let sk = X25519Secret::from_bytes([0x42; 32]);
    let key = DecryptionKey {
        fingerprint: Fingerprint::from_bytes([0x11; 32]),
        secret: &sk,
    };
    let mut out = Vec::new();
    if decrypt(data, &mut out, &[key]).is_ok() {
        // Con estas claves solo existen tres contenedores válidos conocidos:
        // aceptar otro supondría haber forjado un contenedor.
        let d = hash::sha256(data);
        assert!(
            d == hash::sha256(V1) || d == hash::sha256(V2) || d == hash::sha256(V3),
            "contenedor no conocido aceptado"
        );
    }
});
