//! Tarjeta: claves de un solo uso para un contacto concreto (especificación, § 3).

use crypton_crypto::ed25519::{self, SIGNATURE_LEN};
use crypton_crypto::hash::sha256;
use crypton_crypto::xwing;
use crypton_identity::{PrivateIdentity, PublicIdentity};
use crypton_types::Fingerprint;

use crate::wire::Reader;
use crate::{
    OfferedKey, ProtocolError, Result, MAX_CLOCK_SKEW_SECS, MAX_VALIDITY_SECS, TARGET_KEYS, VERSION,
};

const MAGIC: &[u8; 4] = b"CRPC";
const DOMAIN: &[u8] = b"CRYPTON/MSG/0.1/card";

/// Tarjeta ya verificada.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Card {
    pub from: Fingerprint,
    pub to: Fingerprint,
    pub created: u64,
    pub expires: u64,
    pub keys: Vec<OfferedKey>,
}

fn signing_bytes(body: &[u8]) -> Vec<u8> {
    [DOMAIN, &sha256(body)].concat()
}

impl Card {
    /// Firma una tarjeta para `to`. Las claves caducan con ella.
    pub(crate) fn issue(
        me: &dyn PrivateIdentity,
        to: &Fingerprint,
        created: u64,
        expires: u64,
        keys: &[OfferedKey],
    ) -> Result<Vec<u8>> {
        debug_assert!((1..=TARGET_KEYS).contains(&keys.len()));
        let mut b = Vec::with_capacity(128 + keys.len() * xwing::PUBLIC_LEN + SIGNATURE_LEN);
        b.extend_from_slice(MAGIC);
        b.extend_from_slice(&VERSION);
        b.extend_from_slice(me.fingerprint().as_bytes());
        b.extend_from_slice(to.as_bytes());
        b.extend_from_slice(&created.to_be_bytes());
        b.extend_from_slice(&expires.to_be_bytes());
        b.push(keys.len() as u8);
        for k in keys {
            b.extend_from_slice(&k.public()[..]);
        }
        let signature = ed25519::sign_checked(me.ed25519(), &signing_bytes(&b))?;
        b.extend_from_slice(&signature);
        Ok(b)
    }

    /// Quién dice ser el autor. Solo sirve para buscar el contacto: hay que
    /// comprobarlo después con [`Card::verify`].
    pub fn claimed_issuer(data: &[u8]) -> Result<Fingerprint> {
        let mut r = Reader::new(data);
        r.start(MAGIC)?;
        r.fingerprint()
    }

    /// Comprueba la firma de `issuer`, que va dirigida a `me` y que está en vigor.
    pub fn verify(
        data: &[u8],
        issuer: &PublicIdentity,
        me: &Fingerprint,
        now: u64,
    ) -> Result<Self> {
        let mut r = Reader::new(data);
        r.start(MAGIC)?;
        let from = r.fingerprint()?;
        let to = r.fingerprint()?;
        let created = r.u64()?;
        let expires = r.u64()?;
        let count = usize::from(r.u8()?);
        if !(1..=TARGET_KEYS).contains(&count) {
            return Err(ProtocolError::Malformed("número de claves no válido"));
        }
        let publics = (0..count)
            .map(|_| r.array::<{ xwing::PUBLIC_LEN }>())
            .collect::<Result<Vec<_>>>()?;
        let signature: [u8; SIGNATURE_LEN] = r.array()?;
        if !r.rest().is_empty() {
            return Err(ProtocolError::Malformed("sobran datos"));
        }
        // La firma, antes que ninguna otra conclusión sobre el contenido.
        if from != issuer.fingerprint() {
            return Err(ProtocolError::WrongSender);
        }
        let body = &data[..data.len() - SIGNATURE_LEN];
        if !ed25519::verify(&issuer.ed25519_public, &signing_bytes(body), &signature) {
            return Err(ProtocolError::BadSignature);
        }
        if to != *me {
            return Err(ProtocolError::WrongRecipient);
        }
        check_validity(created, expires, now)?;
        // Sus claves se usarían antes que otras más nuevas, y durante años.
        if created > now.saturating_add(MAX_CLOCK_SKEW_SECS) {
            return Err(ProtocolError::FromTheFuture);
        }
        let keys = publics
            .iter()
            .map(|p| OfferedKey::new(p, expires))
            .collect::<Result<Vec<_>>>()?;
        crate::body::check_distinct(&keys)?;
        Ok(Self {
            from,
            to,
            created,
            expires,
            keys,
        })
    }
}

pub(crate) fn check_validity(created: u64, expires: u64, now: u64) -> Result<()> {
    match expires.checked_sub(created) {
        Some(d) if d <= MAX_VALIDITY_SECS => {}
        _ => return Err(ProtocolError::Malformed("validez no permitida")),
    }
    if now >= expires {
        return Err(ProtocolError::Expired);
    }
    Ok(())
}
