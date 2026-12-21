//! Contenedor CRP v0.1 (diseño provisional, D-04 / ADR-0006).
//!
//! Especificación: `docs/specs/crp-v0.1.md`. Resumen:
//!
//! ```text
//! cabecera: magic "CRPT" | versión 0.1 | suite | flags | long. cabecera |
//!           nº destinatarios | destinatarios (96 B c/u) | sal (16 B) |
//!           tamaño de bloque | HMAC-SHA-256 de todo lo anterior (32 B)
//! bloques:  ChaCha20-Poly1305(clave_bloques, nonce = contador‖marca_último,
//!           aad = HMAC de cabecera)
//! ```
//!
//! Reglas del lector: rechaza versiones, suites y flags desconocidos, tamaños
//! fuera de política, truncamientos, reordenaciones y cualquier modificación,
//! y nunca da por válido un contenido parcial.

mod header;
mod io;
mod stream;

pub use header::{
    Header, RecipientEntry, ENTRY_LEN, FLAGS_KNOWN, MAGIC, MAX_BLOCK_SIZE, MAX_HEADER_LEN,
    MAX_RECIPIENTS, MIN_BLOCK_SIZE, VERSION_MAJOR, VERSION_MINOR,
};
pub use stream::{
    decrypt, encrypt, inspect, ContainerInfo, DecryptSummary, DecryptionKey, EncryptOptions,
    EncryptSummary, RecipientKey,
};

/// Extensión de archivo recomendada.
pub const FILE_EXTENSION: &str = "crp";
