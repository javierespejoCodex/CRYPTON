//! Tarjetas, sobres y cuerpos de mensaje arbitrarios: nunca hay pánico, un
//! cuerpo aceptado se vuelve a escribir igual y ninguna tarjeta sin la clave
//! del emisor se acepta, ni sustituyendo el emisor y el destinatario.
#![no_main]
use crypton_identity::{IdentityDocument, IdentityKeys, PublicIdentity};
use crypton_protocol::{Body, Card, Envelope};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

fn issuer() -> &'static PublicIdentity {
    static ID: OnceLock<PublicIdentity> = OnceLock::new();
    ID.get_or_init(|| {
        let keys = IdentityKeys::generate();
        IdentityDocument::issue(&keys, "Emisor", 1)
            .unwrap()
            .verify()
            .unwrap()
    })
}

fuzz_target!(|data: &[u8]| {
    if let Ok(e) = Envelope::parse(data) {
        assert_eq!(e.encode(), data);
    }
    if let Ok(b) = Body::parse(data) {
        assert_eq!(b.encode().unwrap().expose().as_slice(), data);
    }
    let me = issuer().fingerprint();
    assert!(
        Card::verify(data, issuer(), &me, 1).is_err(),
        "tarjeta falsa"
    );
    let mut forged = data.to_vec();
    if forged.len() > 70 {
        forged[6..38].copy_from_slice(me.as_bytes());
        forged[38..70].copy_from_slice(me.as_bytes());
        assert!(
            Card::verify(&forged, issuer(), &me, 1).is_err(),
            "tarjeta falsa"
        );
    }
});
