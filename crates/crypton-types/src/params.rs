//! Parámetros y perfiles de ejecución (RF-14, RNF-07).
//!
//! Las diferencias entre plataformas se declaran aquí, en un único lugar, y no
//! mediante código condicional disperso.

use core::fmt;
use core::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::{Error, Result};

/// Parámetros de Argon2id (decisión pendiente D-09: valores provisionales).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Argon2Params {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Argon2Params {
    pub const MIN_M_COST_KIB: u32 = 8 * 1024;
    pub const MAX_M_COST_KIB: u32 = 256 * 1024;
    pub const MAX_T_COST: u32 = 64;
    pub const MAX_P_COST: u32 = 16;
    /// Memoria por pasadas: es lo que determina cuánto tarda. Más de cinco veces lo
    /// que usa el perfil más costoso; una copia ajena no puede pedir minutos.
    pub const MAX_WORK_KIB: u64 = 1024 * 1024;

    /// Rechaza parámetros débiles o abusivos (por ejemplo, un almacén
    /// manipulado que pida 1 TiB de memoria).
    pub fn validate(&self) -> Result<()> {
        let ok = (Self::MIN_M_COST_KIB..=Self::MAX_M_COST_KIB).contains(&self.m_cost_kib)
            && (1..=Self::MAX_T_COST).contains(&self.t_cost)
            && (1..=Self::MAX_P_COST).contains(&self.p_cost)
            && u64::from(self.m_cost_kib) * u64::from(self.t_cost) <= Self::MAX_WORK_KIB;
        if ok {
            Ok(())
        } else {
            Err(Error::Policy(format!(
                "parámetros de Argon2id fuera de política: m={} KiB, t={}, p={}",
                self.m_cost_kib, self.t_cost, self.p_cost
            )))
        }
    }
}

/// Perfil de ejecución.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    /// Ordenador con instalación local.
    Desktop,
    /// Ejecución desde USB sin instalación (etapa 2: datos junto al ejecutable).
    Portable,
    /// Microcontrolador / dispositivo propio (etapas 6-7; no disponible aún).
    Embedded,
    /// Equipos con pocos recursos: parámetros mínimos aceptables.
    Minimal,
}

impl Profile {
    pub const ALL: [Profile; 4] = [
        Profile::Desktop,
        Profile::Portable,
        Profile::Embedded,
        Profile::Minimal,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Profile::Desktop => "desktop",
            Profile::Portable => "portable",
            Profile::Embedded => "embedded",
            Profile::Minimal => "minimal",
        }
    }

    /// ¿Está disponible este perfil en la versión actual?
    pub fn is_supported(self) -> bool {
        !matches!(self, Profile::Embedded)
    }

    /// Parámetros de derivación desde credencial (provisionales, D-09).
    pub fn argon2(self) -> Argon2Params {
        match self {
            Profile::Desktop | Profile::Portable => Argon2Params {
                m_cost_kib: 64 * 1024,
                t_cost: 3,
                p_cost: 1,
            },
            // Mínimo recomendado por OWASP para Argon2id.
            Profile::Embedded | Profile::Minimal => Argon2Params {
                m_cost_kib: 19 * 1024,
                t_cost: 2,
                p_cost: 1,
            },
        }
    }

    /// Antigüedad de la lista de revocación a partir de la que se avisa
    /// (D-11, ADR-0013). Valor inicial, igual en todos los perfiles.
    pub fn revocation_warn_age_secs(self) -> u64 {
        7 * crate::DAY_SECS
    }

    /// Antigüedad a partir de la que no se cifra a terceros (D-11, ADR-0013).
    /// Valor inicial, igual en todos los perfiles.
    pub fn revocation_block_age_secs(self) -> u64 {
        30 * crate::DAY_SECS
    }

    /// Tamaño de bloque CRP por defecto (provisional, D-10).
    pub fn default_block_size(self) -> u32 {
        match self {
            Profile::Desktop | Profile::Portable => 64 * 1024,
            Profile::Minimal => 16 * 1024,
            Profile::Embedded => 4 * 1024,
        }
    }

    /// Bytes que se juntan antes de escribir en disco. No tiene que ver con el
    /// bloque CRP ni cambia el contenedor.
    pub fn write_size(self) -> usize {
        match self {
            Profile::Desktop | Profile::Portable => 4 * 1024 * 1024,
            Profile::Minimal => 256 * 1024,
            Profile::Embedded => 4 * 1024,
        }
    }
}

impl fmt::Display for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Profile {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Profile::ALL
            .into_iter()
            .find(|p| p.name().eq_ignore_ascii_case(s.trim()))
            .ok_or_else(|| {
                Error::Policy(format!(
                    "perfil desconocido «{s}» (desktop, portable, embedded, minimal)"
                ))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_params_are_within_policy() {
        for p in Profile::ALL {
            p.argon2().validate().unwrap();
            assert_eq!(p.name().parse::<Profile>().unwrap(), p);
        }
    }

    #[test]
    fn abusive_params_rejected() {
        let with = |m_cost_kib| Argon2Params {
            m_cost_kib,
            t_cost: 1,
            p_cost: 1,
        };
        assert!(with(u32::MAX).validate().is_err());
        // Una copia de seguridad preparada no puede agotar la memoria.
        assert!(with(256 * 1024 + 1).validate().is_err());
        assert!(with(256 * 1024).validate().is_ok());
        // Ni tardar minutos.
        let long = |t_cost| Argon2Params {
            t_cost,
            ..with(256 * 1024)
        };
        assert!(long(4).validate().is_ok());
        assert!(long(5).validate().is_err());
        for p in Profile::ALL {
            assert!(p.argon2().validate().is_ok());
        }
    }
}
