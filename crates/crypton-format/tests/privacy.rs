//! Privacidad de los destinatarios en CRP 1.0: las entradas no identifican a
//! nadie, su orden no dice nada y su número se puede ocultar.

use std::collections::HashSet;

use crypton_crypto::x25519::X25519Secret;
use crypton_crypto::xwing::XWingSecret;
use crypton_format::*;
use crypton_types::{Error, Fingerprint};

struct Party {
    fp: Fingerprint,
    sk: X25519Secret,
    xw: XWingSecret,
}

impl Party {
    fn new(tag: u8) -> Self {
        Self {
            fp: Fingerprint::from_bytes([tag; 32]),
            sk: X25519Secret::generate(),
            xw: XWingSecret::generate(),
        }
    }
    fn key(&self) -> DecryptionKey<'_> {
        DecryptionKey {
            fingerprint: self.fp,
            secret: &self.sk,
            xwing: Some(&self.xw),
        }
    }
}

const SUITES: [WriteFormat; 2] = [WriteFormat::V1, WriteFormat::V1Hybrid];

fn seal(f: WriteFormat, to: &[Party], hide: bool) -> Vec<u8> {
    let rs: Vec<_> = to
        .iter()
        .map(|p| RecipientKey {
            fingerprint: p.fp,
            x25519_public: p.sk.public_key(),
            xwing_public: Some(Box::new(p.xw.public_key())),
        })
        .collect();
    let mut out = vec![];
    let opts = EncryptOptions {
        hide_recipient_count: hide,
        format: f,
        ..EncryptOptions::default()
    };
    encrypt(&b"datos"[..], &mut out, &rs, &opts).unwrap();
    out
}

/// Parte pública (efímera o cifrado X-Wing) y CEK envuelta de cada entrada.
fn entries(ct: &[u8]) -> Vec<(Vec<u8>, [u8; 48])> {
    Header::read_from(&mut &ct[..])
        .unwrap()
        .recipients
        .into_iter()
        .map(|e| match e {
            RecipientEntry::Anonymous {
                ephemeral_public,
                wrapped_cek,
            } => (ephemeral_public.to_vec(), wrapped_cek),
            RecipientEntry::Hybrid {
                ciphertext,
                wrapped_cek,
            } => (ciphertext.to_vec(), wrapped_cek),
            other => panic!("{other:?}"),
        })
        .collect()
}

#[test]
fn nothing_identifies_the_recipient() {
    for f in SUITES {
        let bob = [Party::new(0xb0)];
        let (a, b) = (seal(f, &bob, false), seal(f, &bob, false));
        for ct in [&a, &b] {
            // Ni la huella (o un trozo) ni la clave pública aparecen.
            assert!(!ct.windows(8).any(|w| w == &bob[0].fp.as_bytes()[..8]));
            assert!(!ct.windows(8).any(|w| w == &bob[0].sk.public_key()[..8]));
            assert!(!ct.windows(8).any(|w| w == &bob[0].xw.public_key()[..8]));
        }
        // Dos contenedores para la misma persona no comparten nada en su entrada.
        let (ea, eb) = (entries(&a).remove(0), entries(&b).remove(0));
        assert_ne!(ea.0, eb.0);
        assert_ne!(ea.1, eb.1);
    }
}

#[test]
fn count_is_padded_and_every_recipient_still_opens() {
    for f in SUITES {
        for (n, expected) in [(1, 4), (3, 4), (4, 4), (5, 8), (9, 16), (33, 64), (64, 64)] {
            let to: Vec<_> = (0..n).map(|i| Party::new(i as u8)).collect();
            let ct = seal(f, &to, true);
            assert_eq!(
                inspect(ct.as_slice()).unwrap().recipient_entries,
                expected,
                "n={n}"
            );
            for p in &to {
                let mut out = vec![];
                let s = decrypt(ct.as_slice(), &mut out, &[p.key()]).unwrap();
                assert_eq!((out.as_slice(), s.recipient), (&b"datos"[..], p.fp));
            }
            let stranger = Party::new(0xff);
            assert!(matches!(
                decrypt(ct.as_slice(), std::io::sink(), &[stranger.key()]),
                Err(Error::NotRecipient)
            ));
            // Entradas todas distintas, y claves efímeras con el bit alto a cero
            // como cualquier clave X25519 (las falsas no se distinguen por eso).
            let e = entries(&ct);
            assert_eq!(
                e.iter().map(|x| &x.0).collect::<HashSet<_>>().len(),
                expected
            );
            assert!(e.iter().all(|x| x.0.last().unwrap() & 0x80 == 0));
        }
        // Sin la opción, el número es exacto.
        let ct = seal(f, &[Party::new(1)], false);
        assert_eq!(inspect(ct.as_slice()).unwrap().recipient_entries, 1);
    }
}

#[test]
fn order_of_entries_is_shuffled() {
    for f in SUITES {
        // El primer destinatario indicado no cae siempre en la misma posición.
        let to: Vec<_> = (0..8).map(Party::new).collect();
        let entry_len = if f == WriteFormat::V1 {
            ENTRY_LEN
        } else {
            ENTRY_XWING_LEN
        };
        let mut positions = HashSet::new();
        for _ in 0..40 {
            let ct = seal(f, &to, false);
            // Posición: se altera cada entrada hasta que deja de poder abrirse.
            let pos = (0..8)
                .find(|i| {
                    let mut m = ct.clone();
                    m[16 + i * entry_len + 4 + 40] ^= 1;
                    matches!(
                        decrypt(m.as_slice(), std::io::sink(), &[to[0].key()]),
                        Err(Error::NotRecipient)
                    )
                })
                .unwrap();
            positions.insert(pos);
        }
        // Con 40 intentos, ver menos de 3 posiciones distintas de 8 es
        // prácticamente imposible si se baraja (< 10^-22).
        assert!(positions.len() >= 3, "{positions:?}");
    }
}

#[test]
fn any_of_several_own_identities_is_found() {
    for f in SUITES {
        let to = [Party::new(1), Party::new(2)];
        let ct = seal(f, &to, true);
        let other = Party::new(3);
        let s = decrypt(ct.as_slice(), std::io::sink(), &[other.key(), to[1].key()]).unwrap();
        assert_eq!(s.recipient, to[1].fp);
    }
}
