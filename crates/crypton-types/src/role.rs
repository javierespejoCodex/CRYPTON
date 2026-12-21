//! Roles de los actores (memoria técnica, «Actores»; CU-07; ADR-0013).

use core::fmt;
use core::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::{Error, Result};

/// Rol con el que se autentica una cuenta local.
///
/// Una misma persona puede tener cuentas con roles distintos, pero cada
/// operación se autoriza según el rol de la cuenta con la que se autenticó.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Usuario autorizado: cifra, descifra y verifica.
    User,
    /// Administrador de identidades: especialización del usuario. Además
    /// aprovisiona, revoca y rota identidades, decide en qué contactos y
    /// autoridades se confía, hace copias y gestiona las cuentas.
    Admin,
    /// Operador de mantenimiento: diagnóstico. No tiene acceso a ninguna
    /// clave privada (su cuenta no puede desellarlas).
    Operator,
}

impl Role {
    pub const ALL: [Role; 3] = [Role::User, Role::Admin, Role::Operator];

    pub fn name(self) -> &'static str {
        match self {
            Role::User => "user",
            Role::Admin => "admin",
            Role::Operator => "operator",
        }
    }

    /// ¿Puede una cuenta con este rol desellar las claves privadas?
    pub fn has_key_access(self) -> bool {
        matches!(self, Role::User | Role::Admin)
    }

    /// Código estable que se autentica junto a la cuenta.
    pub fn code(self) -> u8 {
        match self {
            Role::User => 1,
            Role::Admin => 2,
            Role::Operator => 3,
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Role::User => "usuario",
            Role::Admin => "administrador",
            Role::Operator => "operador",
        })
    }
}

impl FromStr for Role {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_lowercase().as_str() {
            "user" | "usuario" => Ok(Role::User),
            "admin" | "administrador" => Ok(Role::Admin),
            "operator" | "operador" => Ok(Role::Operator),
            _ => Err(Error::Policy(format!(
                "rol desconocido «{s}» (user, admin, operator)"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_roundtrip_and_key_access() {
        for r in Role::ALL {
            assert_eq!(r.name().parse::<Role>().unwrap(), r);
            assert_eq!(r.to_string().parse::<Role>().unwrap(), r);
        }
        assert!(Role::User.has_key_access() && Role::Admin.has_key_access());
        assert!(!Role::Operator.has_key_access());
        assert!("root".parse::<Role>().is_err());
    }
}
