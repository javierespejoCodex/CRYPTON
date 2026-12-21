//! Manifiesto y firma arbitrarios de un medio portable (ADR-0014): nunca hay
//! pánico y, sin la clave privada de publicación, ninguna firma se acepta.
//! La entrada se divide en el primer byte 0: manifiesto | firma.
#![no_main]
use crypton_update::{verify_signature, Manifest, ReleaseKey, Version};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

fn trusted() -> &'static [u8; 32] {
    static KEY: OnceLock<[u8; 32]> = OnceLock::new();
    KEY.get_or_init(|| ReleaseKey::generate().public_key())
}

fuzz_target!(|data: &[u8]| {
    let (manifest, signature) = match data.iter().position(|b| *b == 0) {
        Some(i) => (&data[..i], &data[i + 1..]),
        None => (data, &[][..]),
    };
    if let Ok(m) = serde_json::from_slice::<Manifest>(manifest) {
        if m.validate().is_ok() {
            assert!(m.min_version().unwrap() <= m.version().unwrap());
        }
    }
    let _ = String::from_utf8_lossy(manifest).parse::<Version>();
    assert!(
        !verify_signature(manifest, signature, trusted()),
        "manifiesto forjado aceptado"
    );
});
