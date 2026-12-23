//! Resumen del estado del almacén para Guardian (ADR-0024).
//!
//! Solo lleva números y resultados de listas cerradas: no hay dónde poner un
//! nombre, una ruta, una huella ni un secreto. Lo rellena el núcleo.

/// Estado de la información de revocación (ST-14).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationHealth {
    /// No hay autoridades configuradas.
    NotConfigured,
    Fresh,
    /// Hay autoridades, pero no se ha aplicado ninguna lista suya.
    NeverReceived {
        blocked: bool,
    },
    /// `blocked`: además impide cifrar a contactos.
    Stale {
        age_days: u64,
        limit_days: u64,
        blocked: bool,
    },
}

impl RevocationHealth {
    pub fn is_stale(self) -> bool {
        matches!(
            self,
            RevocationHealth::NeverReceived { .. } | RevocationHealth::Stale { .. }
        )
    }
}

/// Estado de la copia de seguridad.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupHealth {
    /// No hay ninguna identidad propia que perder.
    NotNeeded,
    Current,
    Never,
    /// Identidades propias que la última copia no contiene.
    Incomplete {
        missing: usize,
    },
    /// La copia se abre con la credencial anterior.
    OldCredential,
    Old {
        days: u64,
    },
}

/// Estado del almacén de claves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeystoreHealth {
    pub accounts_locked: usize,
    pub admin_accounts: usize,
    /// Autoridades de revocación que ya no son identidades conocidas.
    pub authorities_unknown: usize,
    pub authorities_revoked: usize,
    pub revocation: RevocationHealth,
    pub own_identities_active: usize,
    /// Restos de operaciones interrumpidas en la carpeta de datos.
    pub leftover_temps: usize,
    pub backup: BackupHealth,
}

impl KeystoreHealth {
    /// Problemas del diagnóstico. No cuenta los recordatorios (copias de
    /// seguridad, una sola cuenta de administrador).
    pub fn problems(&self) -> usize {
        self.accounts_locked
            + self.authorities_unknown
            + self.authorities_revoked
            + usize::from(self.revocation.is_stale())
            + usize::from(self.own_identities_active == 0)
            + usize::from(self.leftover_temps > 0)
    }
}

/// Estado de la carpeta de datos y del registro de eventos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageHealth {
    pub log_bytes: u64,
    /// Líneas del registro que no son un evento.
    pub log_unreadable: usize,
    /// Eventos con fecha posterior a la del equipo.
    pub log_future: usize,
    /// `None` si el sistema no lo dice.
    pub free_bytes: Option<u64>,
    /// Otros usuarios del equipo pueden entrar. `None` si no se comprueba.
    pub open_to_others: Option<bool>,
}
