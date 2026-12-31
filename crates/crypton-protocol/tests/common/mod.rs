//! Dos personas que se escriben con contenedores CRP reales. Es lo que hará el
//! núcleo, sin disco ni almacén.
#![allow(dead_code)]

use crypton_crypto::x25519::X25519Secret;
use crypton_crypto::xwing::{XWingKey, PUBLIC_LEN};
use crypton_format::*;
use crypton_identity::{IdentityDocument, IdentityKeys, PrivateIdentity, PublicIdentity};
use crypton_protocol::*;
use crypton_types::Fingerprint;

pub const NOW: u64 = 1_800_000_000;

pub struct Person {
    pub keys: IdentityKeys,
    pub public: PublicIdentity,
}

impl Person {
    pub fn new(name: &str) -> Self {
        Self::from_keys(IdentityKeys::generate(), name)
    }

    pub fn from_keys(keys: IdentityKeys, name: &str) -> Self {
        let public = IdentityDocument::issue(&keys, name, 1)
            .unwrap()
            .verify()
            .unwrap();
        Self { keys, public }
    }

    pub fn fp(&self) -> Fingerprint {
        self.public.fingerprint()
    }

    pub fn channel(&self, peer: &Person) -> Channel {
        Channel::new(self.fp(), peer.fp()).unwrap()
    }
}

pub fn seal(public: &[u8; PUBLIC_LEN], signer: Option<&Person>, data: &[u8]) -> Vec<u8> {
    let mut out = vec![];
    encrypt(
        data,
        &mut out,
        &[RecipientKey {
            fingerprint: Fingerprint::from_bytes([0; 32]),
            x25519_public: [0; 32],
            xwing_public: Some(Box::new(*public)),
        }],
        &EncryptOptions {
            signer: signer.map(|p| Signer {
                x25519_public: p.public.x25519_public,
                xwing_digest: p.keys.xwing_digest(),
                ed25519: p.keys.ed25519(),
            }),
            format: WriteFormat::V1Hybrid,
            ..Default::default()
        },
    )
    .unwrap();
    out
}

pub fn open(
    data: &[u8],
    key: &dyn XWingKey,
) -> crypton_types::Result<(Vec<u8>, Option<Fingerprint>)> {
    let unused = X25519Secret::generate();
    let mut out = vec![];
    let s = decrypt(
        data,
        &mut out,
        &[DecryptionKey {
            fingerprint: Fingerprint::from_bytes([0; 32]),
            secret: &unused,
            xwing: Some(key),
        }],
    )?;
    let signer = s.signer.map(|k| {
        crypton_identity::fingerprint_of(
            &k.x25519_public,
            &k.ed25519_public,
            k.xwing_digest.as_ref(),
        )
    });
    Ok((out, signer))
}

pub fn send(
    channel: &mut Channel,
    from: &Person,
    to: &Person,
    content: Content,
    now: u64,
) -> Result<Vec<u8>> {
    let outgoing = channel.prepare(content, now)?;
    let inner = seal(outgoing.key.public(), Some(from), outgoing.body.expose());
    let envelope = channel.record_sent(outgoing, &inner);
    Ok(seal(
        to.public.xwing_public.as_deref().unwrap(),
        None,
        &envelope,
    ))
}

#[derive(Debug)]
pub enum Outcome {
    New(Received),
    Duplicate { ack_again: bool },
    Reused,
}

pub fn receive(channel: &mut Channel, me: &Person, file: &[u8], now: u64) -> Result<Outcome> {
    let (outer, signer) = open(file, me.keys.xwing().unwrap())?;
    assert!(signer.is_none(), "el exterior no va firmado");
    let envelope = Envelope::parse(&outer)?;
    match channel.lookup(&envelope, now)? {
        Lookup::Open(key) => {
            let (body, signer) = open(envelope.inner, key.as_ref())?;
            Ok(Outcome::New(channel.accept(&envelope, signer, &body, now)?))
        }
        Lookup::AlreadyOpened { ack_again } => Ok(Outcome::Duplicate { ack_again }),
        Lookup::KeyReused => Ok(Outcome::Reused),
    }
}

pub fn text_of(r: &Received) -> &str {
    match &r.content {
        Content::Text { text, .. } => text.expose(),
        other => panic!("no es texto: {other:?}"),
    }
}

/// Dos personas con las tarjetas ya intercambiadas.
pub fn pair() -> (Person, Person, Channel, Channel) {
    let (a, b) = (Person::new("Ana"), Person::new("Blas"));
    let (mut ca, mut cb) = (a.channel(&b), b.channel(&a));
    let card = ca.issue_card(&a.keys, NOW).unwrap();
    assert_eq!(cb.import_card(&card, &a.public, NOW).unwrap(), TARGET_KEYS);
    let card = cb.issue_card(&b.keys, NOW).unwrap();
    assert_eq!(ca.import_card(&card, &b.public, NOW).unwrap(), TARGET_KEYS);
    (a, b, ca, cb)
}
