//! Documento de identidad arbitrario: el análisis y la verificación nunca
//! entran en pánico, y un documento aceptado conserva su huella al
//! reserializarlo.
#![no_main]
use crypton_identity::IdentityDocument;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(doc) = serde_json::from_slice::<IdentityDocument>(data) else {
        return;
    };
    if let Ok(p) = doc.verify() {
        let json = serde_json::to_vec(&doc).expect("serializable");
        let again: IdentityDocument = serde_json::from_slice(&json).expect("reanalizable");
        assert_eq!(
            again.verify().expect("sigue siendo válido").fingerprint(),
            p.fingerprint()
        );
    }
});
