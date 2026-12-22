//! Adaptadores de primitivas criptográficas.
//!
//! Ningún otro módulo de CRYPTON usa directamente las bibliotecas
//! criptográficas: todas pasan por aquí, de modo que sustituir una biblioteca
//! (decisión D-01) o añadir la parte post-cuántica (D-02) solo afecta a este
//! módulo. No se implementa ningún algoritmo propio (RNF-03).
//!
//! Suite provisional v0 (ADR-0003): X25519 + HKDF-SHA-256 + ChaCha20-Poly1305,
//! con Ed25519 para firmas y Argon2id para derivar desde la credencial.

pub mod aead;
pub mod ed25519;
pub mod hash;
pub mod kdf;
pub mod rng;
pub mod x25519;
pub mod xwing;

/// Identificador de la suite v0 en la cabecera CRP.
pub const SUITE_X25519_HKDF_SHA256_CHACHA20POLY1305: u16 = 0x0001;

/// Suite híbrida post-cuántica, experimental (D-02, ADR-0017).
pub const SUITE_XWING_HKDF_SHA256_CHACHA20POLY1305: u16 = 0x0002;

/// Nombre legible de una suite conocida.
pub fn suite_name(id: u16) -> Option<&'static str> {
    match id {
        SUITE_X25519_HKDF_SHA256_CHACHA20POLY1305 => {
            Some("X25519 + HKDF-SHA-256 + ChaCha20-Poly1305")
        }
        SUITE_XWING_HKDF_SHA256_CHACHA20POLY1305 => {
            Some("X-Wing (X25519 + ML-KEM-768) + HKDF-SHA-256 + ChaCha20-Poly1305")
        }
        _ => None,
    }
}
