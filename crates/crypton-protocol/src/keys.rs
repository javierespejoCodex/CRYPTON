//! Claves de recepción de un solo uso (especificación, § 2).

use core::fmt;

use crypton_crypto::hash::sha256;
use crypton_crypto::xwing::{self, XWingSecret};
use crypton_types::Secret;

use crate::Result;

/// Identificador de una clave de recepción: SHA-256 de su parte pública.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyId(pub(crate) [u8; 32]);

impl KeyId {
    pub fn from_bytes(id: [u8; 32]) -> Self {
        Self(id)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyId({})", hex::encode(&self.0[..8]))
    }
}

/// Clave pública de un solo uso, tal como la recibe el otro.
#[derive(Clone, PartialEq, Eq)]
pub struct OfferedKey {
    public: Box<[u8; xwing::PUBLIC_LEN]>,
    pub expires: u64,
}

impl OfferedKey {
    /// Comprueba que es una clave X-Wing válida.
    pub fn new(public: &[u8; xwing::PUBLIC_LEN], expires: u64) -> Result<Self> {
        xwing::validate_public(public)?;
        Ok(Self {
            public: Box::new(*public),
            expires,
        })
    }

    pub fn id(&self) -> KeyId {
        KeyId(sha256(&self.public[..]))
    }

    pub fn public(&self) -> &[u8; xwing::PUBLIC_LEN] {
        &self.public
    }
}

impl fmt::Debug for OfferedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OfferedKey({:?}, caduca {})", self.id(), self.expires)
    }
}

/// Parte privada: se borra al abrir su mensaje, y con ella la posibilidad de
/// volver a leerlo.
#[derive(Clone)]
pub struct ReceptionKey {
    seed: Secret<[u8; 32]>,
    id: KeyId,
    pub expires: u64,
}

impl ReceptionKey {
    pub fn generate(expires: u64) -> Self {
        Self::from_seed(*XWingSecret::generate().seed(), expires)
    }

    pub fn from_seed(seed: [u8; 32], expires: u64) -> Self {
        let id = KeyId(sha256(&XWingSecret::from_seed(seed).public_key()));
        Self {
            seed: Secret::new(seed),
            id,
            expires,
        }
    }

    pub fn id(&self) -> KeyId {
        self.id
    }

    pub(crate) fn seed(&self) -> &[u8; 32] {
        self.seed.expose()
    }

    pub fn secret(&self) -> XWingSecret {
        XWingSecret::from_seed(*self.seed.expose())
    }

    pub fn offer(&self) -> OfferedKey {
        OfferedKey {
            public: Box::new(self.secret().public_key()),
            expires: self.expires,
        }
    }
}

impl fmt::Debug for ReceptionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ReceptionKey({:?}, [REDACTED])", self.id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn printing_a_key_shows_its_id_but_not_the_secret() {
        let key = ReceptionKey::from_seed([0xab; 32], 77);
        let id = format!("KeyId({})", hex::encode(&key.id().as_bytes()[..8]));
        assert_eq!(format!("{:?}", key.id()), id);
        assert_eq!(
            format!("{:?}", key.offer()),
            format!("OfferedKey({id}, caduca 77)")
        );
        assert_eq!(
            format!("{key:?}"),
            format!("ReceptionKey({id}, [REDACTED])")
        );
    }
}
