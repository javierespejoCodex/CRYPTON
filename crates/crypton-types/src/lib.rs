//! Tipos comunes de CRYPTON: errores tipados, contenedores de secretos,
//! huellas de identidad, parámetros y perfiles de ejecución.
//!
//! Este módulo es la base del grafo de dependencias (ADR-0002): no depende de
//! ningún otro módulo de CRYPTON y no realiza E/S.

mod error;
mod fingerprint;
mod params;
mod secret;

pub use error::{Error, Result};
pub use fingerprint::Fingerprint;
pub use params::{Argon2Params, Profile};
pub use secret::{Credential, Secret};

/// Longitud mínima de la credencial local (política provisional, D-09).
pub const MIN_CREDENTIAL_LEN: usize = 8;
