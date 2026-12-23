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
            group: None,
        },
    }
}

/// El mismo mensaje, enviado a un grupo de tres.
fn group_body() -> Body {
    let mut body = body();
    let eva = person("Eva", 0x60).fp();
    let members = vec![eva, body.from, body.to];
    if let Content::Text { group, .. } = &mut body.content {
        *group = Some(GroupHeader::with_send([0x66; 16], [0x77; 16], "Peña ñ", members).unwrap());
    }
    body
}

const GROUP: &[u8] = include_bytes!("vectors/grupo-v0.1.body");
const BODY: &[u8] = include_bytes!("vectors/mensaje-v0.1.body");
const CARD: &[u8] = include_bytes!("vectors/tarjeta-v0.1.crpc");
const MESSAGE: &[u8] = include_bytes!("vectors/mensaje-v0.1.crp");

#[test]
fn the_body_is_written_byte_by_byte() {
    assert_eq!(body().encode().unwrap().expose(), BODY);
    assert_eq!(BODY.len(), 16 * 1024);
    let parsed = Body::parse(BODY).unwrap();
    assert_eq!(parsed.encode().unwrap().expose(), BODY);
    let Content::Text {
        text, attachments, ..
    } = parsed.content
    else {
        panic!()
    };
    assert_eq!(text.expose(), "Vector de CRYPTON: ñ, 日本, 🔑");
    assert_eq!(attachments[0].name(), "dato.bin");
}

#[test]
fn the_group_is_written_byte_by_byte() {
    assert_eq!(group_body().encode().unwrap().expose(), GROUP);
    let parsed = Body::parse(GROUP).unwrap();
    assert_eq!(parsed.encode().unwrap().expose(), GROUP);
    let Content::Text {
        text,
        attachments,
        group: Some(g),
    } = parsed.content
    else {
        panic!()
    };
    assert_eq!((g.name(), g.members().len()), ("Peña ñ", 3));
    assert_eq!(hex::encode(g.code(text.expose(), &attachments)), GROUP_CODE);
    assert_ne!(
        g.code("otro texto", &attachments),
        g.code(text.expose(), &attachments)
    );
    assert_ne!(
        g.code(text.expose(), &[]),
        g.code(text.expose(), &attachments)
    );
}

#[test]
fn group_lists_must_include_both_parties() {
    let (a, b) = people();
    let eva = person("Eva", 0x60).fp();
    let list = |m: Vec<_>| GroupHeader::new([1; 16], "x", m);
    assert!(list(vec![a.fp()]).is_err());
    assert!(list(vec![a.fp(), a.fp()]).is_err());
    let many = (0..17).map(|i| crypton_types::Fingerprint::from_bytes([i; 32]));
    assert!(list(many.clone().take(16).collect()).is_ok());
    assert!(list(many.collect()).is_err());
    for name in ["", " a", "a\nb", "a\u{202e}b", &"a".repeat(65)] {
        assert!(check_group_name(name).is_err(), "{name:?}");
    }
    for members in [vec![a.fp(), eva], vec![b.fp(), eva]] {
        let mut body = body();
        if let Content::Text { group, .. } = &mut body.content {
            *group = Some(list(members).unwrap());
        }
        assert!(body.encode().is_err());
    }
}

/// Lo que un contacto malicioso podría escribir en un cuerpo bien firmado.
#[test]
fn impossible_bodies_are_refused() {
    type Change = fn(&mut Body);
    let key = |b| reception_key(b).offer();
    let changes: [(&str, Change); 8] = [
        ("contador a cero", |b| b.counter = 0),
        ("demasiados acuses", |b| {
            b.acks = vec![[1; 32]; MAX_ACKS + 1]
        }),
        ("demasiadas claves", |b| {
            b.new_keys = (0..=TARGET_KEYS as u8)
                .map(|i| reception_key(i + 1).offer())
                .collect();
        }),
        ("claves repetidas", |b| {
            b.new_keys.push(b.new_keys[0].clone())
        }),
        ("acuse vacío", |b| {
            b.acks.clear();
            b.content = Content::Ack;
        }),
        ("cierre con claves", |b| b.content = Content::Close),
        ("mensaje vacío", |b| b.content = Content::text("")),
        ("demasiados adjuntos", |b| {
            if let Content::Text { attachments, .. } = &mut b.content {
                *attachments = (0..=MAX_ATTACHMENTS)
                    .map(|i| Attachment::new(&format!("{i}"), vec![1]).unwrap())
                    .collect();
            }
        }),
    ];
    for (what, change) in changes {
        let mut b = body();
        change(&mut b);
        assert!(b.encode().is_err(), "{what}");
    }
    // En el límite, sí.
    let mut b = body();
    b.acks = vec![[1; 32]; MAX_ACKS];
    b.new_keys = (0..TARGET_KEYS as u8).map(|i| key(i + 1)).collect();
    assert!(b.encode().is_ok());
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
fn malformed_cards_are_refused() {
    let (a, b) = people();
    let verify = |d: &[u8]| Card::verify(d, &b.public, &a.fp(), NOW).unwrap_err();
    // Número de claves: detrás de marca, versión, dos huellas y dos fechas.
    const COUNT: usize = 4 + 2 + 32 * 2 + 8 * 2;
    assert_eq!(usize::from(CARD[COUNT]), TARGET_KEYS);
    for n in [0, TARGET_KEYS as u8 + 1] {
        let mut d = CARD.to_vec();
        d[COUNT] = n;
        assert_eq!(
            verify(&d),
            ProtocolError::Malformed("número de claves no válido")
        );
    }
    let long = [CARD, &[0]].concat();
    assert_eq!(verify(&long), ProtocolError::Malformed("sobran datos"));
    assert_eq!(
        verify(&CARD[..CARD.len() - 1]),
        ProtocolError::Malformed("está incompleto")
    );
    let mut version = CARD.to_vec();
    version[4] ^= 0xff;
    assert!(matches!(
        verify(&version),
        ProtocolError::UnsupportedVersion(..)
    ));
    assert_eq!(
        Card::verify(CARD, &a.public, &a.fp(), NOW).unwrap_err(),
        ProtocolError::WrongSender
    );
    assert_eq!(
        Card::verify(CARD, &b.public, &b.fp(), NOW).unwrap_err(),
        ProtocolError::WrongRecipient
    );
}

/// Un cuerpo que ningún CRYPTON escribiría, byte a byte.
#[test]
fn malformed_bodies_are_refused() {
    const ACKS: usize = 4 + 2 + 1 + 16 + 8 + 32 * 3 + 8 * 2;
    const KEYS: usize = ACKS + 2 + 32 * 2;
    const TEXT: usize = KEYS + 1 + 8 + 1216 + 4;
    let attachments = TEXT + "Vector de CRYPTON: ñ, 日本, 🔑".len();
    Body::parse(BODY).unwrap();
    for (at, value, why) in [
        (ACKS, 0xff, "demasiados acuses o claves"),
        (KEYS, 0xff, "demasiados acuses o claves"),
        (TEXT, 0xff, "el texto no es UTF-8"),
        (attachments, 0xff, "demasiados adjuntos"),
        (attachments + 3, 0xff, "nombre de adjunto no UTF-8"),
        (6, 2, "tipo o contenido no válido"),
        (6, 9, "tipo o contenido no válido"),
        (BODY.len() - 1, 1, "relleno no válido"),
    ] {
        let mut d = BODY.to_vec();
        assert_ne!(d[at], value);
        d[at] = value;
        assert_eq!(
            Body::parse(&d).unwrap_err(),
            ProtocolError::Malformed(why),
            "byte {at}"
        );
    }
    assert_eq!(
        Body::parse(&vec![0; MAX_BODY_LEN + 1]).unwrap_err(),
        ProtocolError::Malformed("es demasiado grande")
    );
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
    // Hasta aquí hay contenido; el resto es relleno.
    let used = 2300;
    for good in [BODY, GROUP] {
        for i in (0..used).chain((used..good.len()).step_by(97)) {
            for bit in [1, 0x80] {
                let mut bad = good.to_vec();
                bad[i] ^= bit;
                if let Ok(b) = Body::parse(&bad) {
                    assert_eq!(b.encode().unwrap().expose(), &bad, "byte {i}");
                }
            }
        }
    }
    assert!(Body::parse(&BODY[..BODY.len() - 1]).is_err());
    assert!(Body::parse(&[BODY, &[0]].concat()).is_err());
    assert!(Body::parse(&[]).is_err());
}

#[test]
fn vector_files_have_not_changed() {
    let sums: Vec<String> = [BODY, CARD, MESSAGE, GROUP]
        .iter()
        .map(|v| hex::encode(sha256(v)))
        .collect();
    assert_eq!(
        sums,
        [
            "e1f5a21ae9652514a59420ab2dfc83a1e14f172d414a2bec84cefdc9759d03d9",
            "8306d67d0e67ab10fda4491e2145459e8179ebaaec7992aa15f9eccd3cbb3063",
            "1981a2269cf0a9d4e2d5a3bdeb5db6e9b9cad3314815557e27d81a17551d7aa1",
            "e19e0306f876754cfd8c58e4cdcdfb7906ad0db18e01f2f668d95bb44a3883be",
        ]
    );
}

const GROUP_CODE: &str = "4c03894ef73ffd2ffb5937fc2f31802a03a94b9aa852b12c3e9e4195ba22ea68";

#[test]
#[ignore = "generó el vector una sola vez"]
fn generate_group_vector() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/grupo-v0.1.body");
    assert!(std::fs::read(path).unwrap().is_empty());
    std::fs::write(path, group_body().encode().unwrap().expose()).unwrap();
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
