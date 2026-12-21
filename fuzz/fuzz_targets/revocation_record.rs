//! Registro de revocación arbitrario contra una identidad fija: nunca hay
//! pánico. Sin la clave privada no se puede forjar uno válido, así que
//! cualquier aceptación indicaría un fallo de verificación.
#![no_main]
use crypton_identity::{IdentityDocument, IdentityKeys, RevocationRecord};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

fn identity() -> &'static crypton_identity::PublicIdentity {
    static ID: OnceLock<crypton_identity::PublicIdentity> = OnceLock::new();
    ID.get_or_init(|| {
        let keys = IdentityKeys::generate();
        IdentityDocument::issue(&keys, "Fuzz", 1)
            .unwrap()
            .verify()
            .unwrap()
    })
}

fuzz_target!(|data: &[u8]| {
    let Ok(rec) = serde_json::from_slice::<RevocationRecord>(data) else {
        return;
    };
    let _ = rec.successor();
    assert!(
        rec.verify(identity()).is_err(),
        "revocación forjada aceptada"
    );
});
