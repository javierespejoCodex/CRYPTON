//! Lista de revocación arbitraria contra un emisor fijo: nunca hay pánico.
//! Sin su clave privada no se puede forjar una lista válida, así que
//! cualquier aceptación indicaría un fallo de verificación. Se prueba tal
//! cual y con el emisor sustituido por el fijo, para llegar a la
//! comprobación de entradas y de firma.
#![no_main]
use crypton_identity::{IdentityDocument, IdentityKeys, RevocationList};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

fn issuer() -> &'static crypton_identity::PublicIdentity {
    static ID: OnceLock<crypton_identity::PublicIdentity> = OnceLock::new();
    ID.get_or_init(|| {
        let keys = IdentityKeys::generate();
        IdentityDocument::issue(&keys, "Autoridad", 1)
            .unwrap()
            .verify()
            .unwrap()
    })
}

fuzz_target!(|data: &[u8]| {
    let Ok(mut list) = serde_json::from_slice::<RevocationList>(data) else {
        return;
    };
    let _ = list.issuer();
    assert!(list.verify(issuer()).is_err(), "lista forjada aceptada");
    list.issuer = issuer().fingerprint().to_hex();
    assert!(list.verify(issuer()).is_err(), "lista forjada aceptada");
});
