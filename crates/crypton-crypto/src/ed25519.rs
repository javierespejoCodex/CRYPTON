//! Firmas Ed25519 (RFC 8032).

use crypton_types::{Error, Result, Secret};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::OsRng;

pub const SIGNATURE_LEN: usize = 64;

/// Clave privada de firma en uso: en memoria o en un token (ADR-0019), que
/// puede fallar (desconectado, sin autorizar).
pub trait Ed25519Key: core::fmt::Debug {
    fn public_key(&self) -> [u8; 32];
    fn sign(&self, message: &[u8]) -> Result<[u8; SIGNATURE_LEN]>;
}

impl Ed25519Key for Ed25519Secret {
    fn public_key(&self) -> [u8; 32] {
        self.public_key()
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; SIGNATURE_LEN]> {
        Ok(self.sign(message))
    }
}

/// Firma y comprueba el resultado antes de entregarlo: una firma errónea de un
/// token averiado o manipulado no debe llegar a un contenedor o a un registro.
pub fn sign_checked(key: &dyn Ed25519Key, message: &[u8]) -> Result<[u8; SIGNATURE_LEN]> {
    let sig = key.sign(message)?;
    if !verify(&key.public_key(), message, &sig) {
        return Err(Error::Crypto("la firma generada no es válida"));
    }
    Ok(sig)
}

/// Clave privada de firma. Se borra al destruirse y nunca se imprime.
pub struct Ed25519Secret(SigningKey);

impl Ed25519Secret {
    pub fn generate() -> Self {
        Self(SigningKey::generate(&mut OsRng))
    }

    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self(SigningKey::from_bytes(bytes))
    }

    pub fn to_bytes(&self) -> Secret<[u8; 32]> {
        Secret::new(self.0.to_bytes())
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    pub fn sign(&self, message: &[u8]) -> [u8; SIGNATURE_LEN] {
        self.0.sign(message).to_bytes()
    }
}

impl core::fmt::Debug for Ed25519Secret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Ed25519Secret([REDACTED])")
    }
}

/// Verificación estricta (rechaza firmas maleables y claves débiles).
pub fn verify(public: &[u8; 32], message: &[u8], signature: &[u8; SIGNATURE_LEN]) -> bool {
    VerifyingKey::from_bytes(public)
        .map(|vk| {
            vk.verify_strict(message, &Signature::from_bytes(signature))
                .is_ok()
        })
        .unwrap_or(false)
}
