//! Mensajes fabricados por un programa malicioso que conoce el protocolo: tiene
//! las claves de Ana o las de Eva y escribe a Blas, que usa CRYPTON.

#[path = "../../crypton-protocol/tests/common/mod.rs"]
mod common;

use std::fs;

use common::{open, seal, Person};
use crypton_core::{now_unix, Crypton, Error, MessageReceived, Profile, Secret};
use crypton_format::{EncryptOptions, RecipientKey, Signer, WriteFormat};
use crypton_identity::{IdentityDocument, PrivateIdentity, PublicIdentity};
use crypton_protocol::{Attachment, Content, Envelope};
use crypton_testkit::{credential, tempdir};

/// Contenedor con la suite clásica, para la clave de identidad de `to`.
fn classic(to: &PublicIdentity, signer: Option<&Person>, data: &[u8]) -> Vec<u8> {
    let mut out = vec![];
    let options = EncryptOptions {
        signer: signer.map(|p| Signer {
            x25519_public: p.public.x25519_public,
            xwing_digest: p.keys.xwing_digest(),
            ed25519: p.keys.ed25519(),
        }),
        format: WriteFormat::V1,
        ..Default::default()
    };
    let key = RecipientKey {
        fingerprint: to.fingerprint(),
        x25519_public: to.x25519_public,
        xwing_public: None,
    };
    crypton_format::encrypt(data, &mut out, &[key], &options).unwrap();
    out
}

#[test]
fn forged_layers_are_rejected_without_spending_the_key() {
    let dir = tempdir().unwrap();
    let cred = credential("una-credencial-larga");
    let mut blas = Crypton::init(&dir.path().join("blas"), Profile::Minimal, &cred).unwrap();
    blas.create_identity(&cred, "Blas").unwrap();
    let (ana, eva) = (Person::new("Ana"), Person::new("Eva"));
    for p in [&ana, &eva] {
        let doc = IdentityDocument::issue(&p.keys, "x", 1).unwrap();
        blas.import_contact(&cred, &serde_json::to_string(&doc).unwrap())
            .unwrap();
    }
    let doc: IdentityDocument =
        serde_json::from_str(&blas.export_identity("Blas").unwrap()).unwrap();
    let to = doc.verify().unwrap();
    let to_xwing = to.xwing_public.as_deref().unwrap();

    let card_file = dir.path().join("tarjeta");
    blas.create_card(&cred, None, &ana.fp().to_hex(), &card_file, false)
        .unwrap();
    let (card, _) = open(&fs::read(card_file).unwrap(), ana.keys.xwing().unwrap()).unwrap();
    let now = now_unix();
    let mut channel = crypton_protocol::Channel::new(ana.fp(), to.fingerprint()).unwrap();
    channel.import_card(&card, &to, now).unwrap();
    let content = Content::Text {
        group: None,
        text: Secret::new("soy Ana".into()),
        attachments: vec![],
    };
    let outgoing = channel.prepare(content, now).unwrap();
    let (key, body) = (*outgoing.key.public(), outgoing.body.expose().clone());

    let good = seal(&key, Some(&ana), &body);
    let envelope = channel.record_sent(outgoing, &good);
    // El mismo sobre con otro interior: la clave va delante, sin cambios.
    let head = envelope.len() - Envelope::parse(&envelope).unwrap().inner.len();
    let with = |inner: &[u8]| [&envelope[..head], inner].concat();

    let receive = |data: &[u8]| {
        let f = dir.path().join("m");
        fs::write(&f, data).unwrap();
        blas.receive_message(&cred, &f)
    };
    let policy = |r: Result<MessageReceived, Error>, what: &str| match r {
        Err(Error::Policy(why)) => assert!(why.contains("no es un mensaje"), "{what}: {why}"),
        other => panic!("{what}: {other:?}"),
    };
    // Interior para la clave permanente de Blas: saltaría la de un solo uso.
    let inner = classic(&to, Some(&ana), &body);
    policy(
        receive(&seal(to_xwing, None, &with(&inner))),
        "interior clásico",
    );
    policy(receive(&classic(&to, None, &envelope)), "exterior clásico");
    policy(
        receive(&seal(to_xwing, Some(&ana), &envelope)),
        "exterior firmado",
    );
    // Eva también es contacto de Blas, pero la clave es de Ana.
    for signer in [Some(&eva), None] {
        let inner = seal(&key, signer, &body);
        assert!(matches!(
            receive(&seal(to_xwing, None, &with(&inner))),
            Err(Error::Message(_))
        ));
    }
    assert!(blas.conversations(&cred).unwrap().list[0].inbox.is_empty());

    match receive(&seal(to_xwing, None, &envelope)).unwrap() {
        MessageReceived::Message { message, .. } => {
            assert_eq!(message.text.expose(), "soy Ana");
        }
        other => panic!("{other:?}"),
    }

    // Un aviso con un documento de identidad no añade un contacto.
    let intruder = Person::new("Intruso");
    let doc = IdentityDocument::issue(&intruder.keys, "Intruso", 1).unwrap();
    let json = serde_json::to_vec(&doc).unwrap();
    let notice = Content::Notice(Attachment::new("aviso.json", json).unwrap());
    let outgoing = channel.prepare(notice, now).unwrap();
    let inner = seal(outgoing.key.public(), Some(&ana), outgoing.body.expose());
    let envelope = channel.record_sent(outgoing, &inner);
    let id = match receive(&seal(to_xwing, None, &envelope)).unwrap() {
        MessageReceived::Message { message, .. } => message.id,
        other => panic!("{other:?}"),
    };
    assert!(matches!(
        blas.apply_notice(&cred, &id),
        Err(Error::Policy(_))
    ));
    assert!(blas.resolve(&intruder.fp().to_hex()).is_err());
}
