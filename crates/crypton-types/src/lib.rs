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

/// Caracteres de control y marcas invisibles o de dirección, que hacen que un
/// nombre parezca otro: «foto\u{202e}gpj.exe».
pub fn deceives(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{061c}')
}

/// Un día en segundos.
pub const DAY_SECS: u64 = 24 * 60 * 60;
