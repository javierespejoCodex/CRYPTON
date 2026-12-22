//! Contenedor CRP 1.0 (ADR-0016).
//!
//! Especificación: `docs/specs/crp-v1.0.md`. Resumen:
//!
//! ```text
//! cabecera: magic "CRPT" | versión 1.0 | suite | flags | long. cabecera |
//!           nº entradas | entradas (tipo, longitud, datos) | sal (16 B) |
//!           tamaño de bloque | nº extensiones | extensiones (tipo, longitud,
//!           valor) | HMAC-SHA-256 de todo lo anterior (32 B)
//! bloques:  ChaCha20-Poly1305(clave_bloques, nonce = contador‖marca_último,
//!           aad = HMAC de cabecera)
//! final:    firma Ed25519 cifrada, solo si está la extensión del remitente
//! ```
//!
//! Las entradas de destinatario son anónimas: quien no tenga la clave privada
//! no puede saber para quién es el contenedor.
//!
//! Hay dos suites: `0x0001`, clásica, y `0x0002`, híbrida post-cuántica y
//! experimental (X-Wing, ADR-0017). No se mezclan en un contenedor.
//!
//! CRP 0.1 y 0.2 (`docs/specs/crp-v0.1.md`, `crp-v0.2.md`) se siguen leyendo.
//!
//! Reglas del lector: rechaza versiones, suites, flags y extensiones críticas
//! desconocidos, tamaños fuera de política, truncamientos, reordenaciones y
//! cualquier modificación, y nunca da por válido un contenido parcial.

mod header;
mod io;
mod stream;

pub use header::{
    Extension, Header, RecipientEntry, ENTRY_LEN, ENTRY_LEN_V0, ENTRY_X25519, ENTRY_XWING,
    ENTRY_XWING_LEN, EXTENSION_CRITICAL, EXTENSION_SIGNER, FLAG_SIGNED, MAGIC, MAX_BLOCK_SIZE,
    MAX_ENTRY_DATA, MAX_EXTENSIONS, MAX_EXTENSIONS_LEN, MAX_HEADER_LEN, MAX_RECIPIENTS,
    MIN_BLOCK_SIZE, MIN_BLOCK_SIZE_V0, SIGNER_BOX_LEN, SIGNER_BOX_V1_LEN, TRAILER_LEN, VERSION,
    VERSION_V0, VERSION_V0_SIGNED,
};
pub use stream::{
    decrypt, encrypt, inspect, ContainerInfo, DecryptSummary, DecryptionKey, EncryptOptions,
    EncryptSummary, RecipientKey, Signer, SignerPublic, WriteFormat,
};

/// Extensión de archivo recomendada.
pub const FILE_EXTENSION: &str = "crp";
