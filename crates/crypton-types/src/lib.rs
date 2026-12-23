//! Tipos comunes de CRYPTON: errores tipados, contenedores de secretos,
//! huellas de identidad, parámetros y perfiles de ejecución.
//!
//! Este módulo es la base del grafo de dependencias (ADR-0002): no depende de
//! ningún otro módulo de CRYPTON y no realiza E/S.

pub mod credential_check;
mod error;
mod fingerprint;
pub mod health;
mod params;
mod role;
mod secret;
pub mod words;

pub use error::{Error, Result};
pub use fingerprint::Fingerprint;
pub use params::{Argon2Params, Profile};
pub use role::Role;
pub use secret::{Credential, Secret};

/// Longitud mínima de la credencial local (política provisional, D-09).
pub const MIN_CREDENTIAL_LEN: usize = 8;

/// Un día en segundos.
pub const DAY_SECS: u64 = 24 * 60 * 60;
