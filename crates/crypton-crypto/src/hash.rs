//! Resúmenes y MAC: SHA-256 y HMAC-SHA-256.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// SHA-256 de varias partes concatenadas.
pub fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// SHA-256 incremental (para hashear un contenedor mientras se escribe).
#[derive(Debug, Clone, Default)]
pub struct Sha256Stream(Sha256);

impl Sha256Stream {
    pub fn new() -> Self {
        Self(Sha256::new())
    }

    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    pub fn finalize(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}

type HmacSha256 = Hmac<Sha256>;

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut m =
        <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC admite claves de cualquier longitud");
    m.update(data);
    m.finalize().into_bytes().into()
}

/// Verificación en tiempo constante.
pub fn hmac_sha256_verify(key: &[u8], data: &[u8], tag: &[u8]) -> bool {
    let mut m =
        <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC admite claves de cualquier longitud");
    m.update(data);
    m.verify_slice(tag).is_ok()
}
