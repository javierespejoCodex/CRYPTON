//! Intercambio de claves X25519 (RFC 7748).

use crypton_types::{Error, Result, Secret};
use rand_core::OsRng;
use x25519_dalek::{PublicKey, StaticSecret};

/// Clave privada X25519 en uso: en memoria ([`X25519Secret`]) o en un token que
/// no la entrega (ADR-0019).
pub trait X25519Key: core::fmt::Debug {
    fn public_key(&self) -> [u8; 32];
    /// Ver [`X25519Secret::agree`].
    fn agree(&self, peer: &[u8; 32]) -> Result<Secret<[u8; 32]>>;
}

impl X25519Key for X25519Secret {
    fn public_key(&self) -> [u8; 32] {
        self.public_key()
    }

    fn agree(&self, peer: &[u8; 32]) -> Result<Secret<[u8; 32]>> {
        self.agree(peer)
    }
}

/// Clave privada X25519. Se borra al destruirse y nunca se imprime.
pub struct X25519Secret(StaticSecret);

impl X25519Secret {
    pub fn generate() -> Self {
        Self(StaticSecret::random_from_rng(OsRng))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(StaticSecret::from(bytes))
    }

    pub fn to_bytes(&self) -> Secret<[u8; 32]> {
        Secret::new(self.0.to_bytes())
    }

    pub fn public_key(&self) -> [u8; 32] {
        PublicKey::from(&self.0).to_bytes()
    }

    /// Secreto compartido con `peer`. Rechaza claves públicas de orden bajo
    /// (el resultado no dependería de nuestra clave privada).
    pub fn agree(&self, peer: &[u8; 32]) -> Result<Secret<[u8; 32]>> {
        let shared = self.0.diffie_hellman(&PublicKey::from(*peer));
        if !shared.was_contributory() {
            return Err(Error::Crypto("clave pública X25519 no válida (orden bajo)"));
        }
        Ok(Secret::new(*shared.as_bytes()))
    }
}

impl core::fmt::Debug for X25519Secret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("X25519Secret([REDACTED])")
    }
}
