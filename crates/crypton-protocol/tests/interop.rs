//! Vectores fijos (ST-16, prueba de salida de la etapa 3): una tarjeta y dos
//! mensajes generados una sola vez. Toda plataforma y toda versión futura debe
//! leerlos igual. No se regeneran: si fallan, se ha roto el formato.

mod common;

use common::*;
use crypton_crypto::hash::sha256;
use crypton_identity::{IdentityKeys, PrivateIdentity};
use crypton_protocol::*;

/// Claves de prueba públicas: solo valen para estos vectores.
fn person(name: &str, b: u8) -> Person {
    let bytes = [[b; 32], [b + 1; 32], [b + 2; 32]].concat();
    Person::from_keys(IdentityKeys::from_secret_bytes(&bytes).unwrap(), name)
}

fn people() -> (Person, Person) {
    (person("Ana", 0x10), person("Blas", 0x20))
}

fn reception_key(b: u8) -> ReceptionKey {
    ReceptionKey::from_seed([b; 32], NOW + MAX_VALIDITY_SECS)
}

fn body() -> Body {
    let (a, b) = people();
    Body {
        stream: [0x33; 16],
        counter: 7,
        from: a.fp(),
        to: b.fp(),
        key: reception_key(0x40).id(),
        created: NOW,
        expires: NOW + MAX_VALIDITY_SECS,
        acks: vec![[0x44; 32], [0x55; 32]],
        new_keys: vec![reception_key(0x50).offer()],
        content: Content::Text {
            text: crypton_types::Secret::new("Vector de CRYPTON: ñ, 日本, 🔑".into()),
            attachments: vec![Attachment::new("dato.bin", (0..=255).collect()).unwrap()],
        },
    }
}

const BODY: &[u8] = include_bytes!("vectors/mensaje-v0.1.body");
const CARD: &[u8] = include_bytes!("vectors/tarjeta-v0.1.crpc");
const MESSAGE: &[u8] = include_bytes!("vectors/mensaje-v0.1.crp");

#[test]
fn the_body_is_written_byte_by_byte() {
    assert_eq!(body().encode().unwrap().expose(), BODY);
    assert_eq!(BODY.len(), 16 * 1024);
    let parsed = Body::parse(BODY).unwrap();
    assert_eq!(parsed.encode().unwrap().expose(), BODY);
    let Content::Text { text, attachments } = parsed.content else {
        panic!()
    };
    assert_eq!(text.expose(), "Vector de CRYPTON: ñ, 日本, 🔑");
    assert_eq!(attachments[0].name(), "dato.bin");
}

#[test]
fn the_card_is_accepted() {
    let (a, b) = people();
    let card = Card::verify(CARD, &b.public, &a.fp(), NOW).unwrap();
    assert_eq!(card.keys.len(), TARGET_KEYS);
    assert_eq!((card.from, card.created), (b.fp(), NOW));
    let mut channel = a.channel(&b);
    assert_eq!(channel.import_card(CARD, &b.public, NOW), Ok(TARGET_KEYS));
}

#[test]
fn both_layers_of_the_message_open() {
    let (a, b) = people();
    let (outer, signer) = open(MESSAGE, b.keys.xwing().unwrap()).unwrap();
    assert!(signer.is_none());
    let envelope = Envelope::parse(&outer).unwrap();
    let key = reception_key(0x40);
    assert_eq!(envelope.key, key.id());
    let (inner, signer) = open(envelope.inner, &key.secret()).unwrap();
    assert_eq!(signer, Some(a.fp()));
    assert_eq!(inner, BODY);
}

/// Todo cambio de un byte o de longitud se rechaza o produce otro cuerpo que
/// se escribe exactamente así: no hay dos formas de decir lo mismo.
#[test]
fn the_encoding_is_canonical() {
    let used = 600;
    for i in (0..used).chain((used..BODY.len()).step_by(97)) {
        for bit in [1, 0x80] {
            let mut bad = BODY.to_vec();
            bad[i] ^= bit;
            if let Ok(b) = Body::parse(&bad) {
                assert_eq!(b.encode().unwrap().expose(), &bad, "byte {i}");
            }
        }
    }
    assert!(Body::parse(&BODY[..BODY.len() - 1]).is_err());
    assert!(Body::parse(&[BODY, &[0]].concat()).is_err());
    assert!(Body::parse(&[]).is_err());
}

#[test]
fn vector_files_have_not_changed() {
    let sums: Vec<String> = [BODY, CARD, MESSAGE]
        .iter()
        .map(|v| hex::encode(sha256(v)))
        .collect();
    assert_eq!(
        sums,
        [
            "e1f5a21ae9652514a59420ab2dfc83a1e14f172d414a2bec84cefdc9759d03d9",
            "8306d67d0e67ab10fda4491e2145459e8179ebaaec7992aa15f9eccd3cbb3063",
            "1981a2269cf0a9d4e2d5a3bdeb5db6e9b9cad3314815557e27d81a17551d7aa1",
        ]
    );
}

#[test]
#[ignore = "generó los vectores una sola vez"]
fn generate_vectors() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors");
    let (a, b) = people();
    let put = |name: &str, data: &[u8]| {
        let path = std::path::Path::new(dir).join(name);
        assert!(!path.exists() || std::fs::read(&path).unwrap().is_empty());
        std::fs::write(path, data).unwrap();
    };
    let text = body().encode().unwrap();
    put("mensaje-v0.1.body", text.expose());
    put(
        "tarjeta-v0.1.crpc",
        &b.channel(&a).issue_card(&b.keys, NOW).unwrap(),
    );
    let key = reception_key(0x40);
    let inner = seal(key.offer().public(), Some(&a), text.expose());
    let envelope = Envelope {
        key: key.id(),
        inner: &inner,
    };
    let public = b.public.xwing_public.as_deref().unwrap();
    put("mensaje-v0.1.crp", &seal(public, None, &envelope.encode()));
}
