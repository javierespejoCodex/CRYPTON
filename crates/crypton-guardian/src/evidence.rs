//! Evidencias: hechos comprobados, sin interpretar.

use crypton_types::health::{BackupHealth, KeystoreHealth, RevocationHealth, StorageHealth};
use crypton_types::Role;
use crypton_update::{MediumReport, SignatureCheck, Startup};

use crate::monitor::Trend;

/// Por debajo de este espacio libre, guardar puede fallar.
const LOW_SPACE_BYTES: u64 = 100 * 1024 * 1024;

/// Importancia, de menor a mayor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Warning,
    Error,
}

/// Hecho observado. Los valores son solo números o indicadores; al añadir uno
/// hay que incluirlo en [`Evidence::samples`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Evidence {
    // Software del medio portable
    ManifestUnreadable,
    SignatureInvalid,
    SignatureUnchecked,
    FilesAltered { count: usize },
    FilesMissing { count: usize },
    FilesUnexpected { count: usize },
    InstallLeftovers { count: usize },
    VersionBlocked,
    ProgramMismatch,
    // Equipo
    PlatformUndeclared,
    // Almacén
    AccountsLocked { count: usize },
    SingleAdmin,
    RevocationNeverReceived { blocked: bool },
    RevocationStale { days: u64, limit_days: u64 },
    RevocationBlocked { days: u64, limit_days: u64 },
    AuthoritiesUnknown { count: usize },
    AuthoritiesRevoked { count: usize },
    NoActiveIdentity,
    LeftoverTemps { count: usize },
    BackupNever,
    BackupIncomplete { missing: usize },
    BackupOldCredential,
    BackupOld { days: u64 },
    // Carpeta de datos
    LogUnreadable { count: usize },
    LogShrunk,
    EventsInFuture { count: usize },
    ClockWentBack { minutes: u64 },
    LowSpace { free_mb: u64 },
    FolderOpenToOthers,
    // Mensajes
    ConversationsDamaged { count: usize },
    GroupsDamaged,
    // Sesión
    KeyFileNotRequired,
    NotDiagnosed,
}

impl Evidence {
    /// Código estable, el mismo en todos los idiomas.
    pub fn code(self) -> &'static str {
        match self {
            Evidence::ManifestUnreadable => "software.manifest_unreadable",
            Evidence::SignatureInvalid => "software.signature_invalid",
            Evidence::SignatureUnchecked => "software.signature_unchecked",
            Evidence::FilesAltered { .. } => "software.files_altered",
            Evidence::FilesMissing { .. } => "software.files_missing",
            Evidence::FilesUnexpected { .. } => "software.files_unexpected",
            Evidence::InstallLeftovers { .. } => "software.install_leftovers",
            Evidence::VersionBlocked => "software.version_blocked",
            Evidence::ProgramMismatch => "software.program_mismatch",
            Evidence::PlatformUndeclared => "platform.undeclared",
            Evidence::AccountsLocked { .. } => "accounts.locked",
            Evidence::SingleAdmin => "accounts.single_admin",
            Evidence::RevocationNeverReceived { .. } => "revocation.never_received",
            Evidence::RevocationStale { .. } => "revocation.stale",
            Evidence::RevocationBlocked { .. } => "revocation.blocked",
            Evidence::AuthoritiesUnknown { .. } => "revocation.authorities_unknown",
            Evidence::AuthoritiesRevoked { .. } => "revocation.authorities_revoked",
            Evidence::NoActiveIdentity => "identities.none_active",
            Evidence::LeftoverTemps { .. } => "storage.leftover_temps",
            Evidence::BackupNever => "backup.never",
            Evidence::BackupIncomplete { .. } => "backup.incomplete",
            Evidence::BackupOldCredential => "backup.old_credential",
            Evidence::BackupOld { .. } => "backup.old",
            Evidence::LogUnreadable { .. } => "log.unreadable",
            Evidence::LogShrunk => "log.shrunk",
            Evidence::EventsInFuture { .. } => "clock.events_in_future",
            Evidence::ClockWentBack { .. } => "clock.went_back",
            Evidence::LowSpace { .. } => "storage.low_space",
            Evidence::FolderOpenToOthers => "storage.open_to_others",
            Evidence::ConversationsDamaged { .. } => "messages.conversations_damaged",
            Evidence::GroupsDamaged => "messages.groups_damaged",
            Evidence::KeyFileNotRequired => "session.no_key_file",
            Evidence::NotDiagnosed => "session.not_diagnosed",
        }
    }

    pub fn severity(self) -> Severity {
        match self {
            Evidence::ManifestUnreadable
            | Evidence::SignatureInvalid
            | Evidence::FilesAltered { .. }
            | Evidence::FilesMissing { .. }
            | Evidence::VersionBlocked
            | Evidence::ProgramMismatch
            | Evidence::RevocationNeverReceived { blocked: true }
            | Evidence::RevocationBlocked { .. } => Severity::Error,
            Evidence::SingleAdmin | Evidence::KeyFileNotRequired | Evidence::NotDiagnosed => {
                Severity::Info
            }
            _ => Severity::Warning,
        }
    }

    /// Descripción para la persona. La interfaz la traduce.
    pub fn text(self) -> String {
        match self {
            Evidence::ManifestUnreadable => {
                "No se puede leer la lista firmada de archivos del programa.".into()
            }
            Evidence::SignatureInvalid => {
                "La firma del programa no es válida o no es de la clave de publicación.".into()
            }
            Evidence::SignatureUnchecked => {
                "La firma del programa está sin comprobar.".into()
            }
            Evidence::FilesAltered { count } => {
                format!("Archivos del programa modificados: {count}.")
            }
            Evidence::FilesMissing { count } => format!("Archivos del programa que faltan: {count}."),
            Evidence::FilesUnexpected { count } => {
                format!("Archivos en el medio que no son de CRYPTON: {count}.")
            }
            Evidence::InstallLeftovers { count } => {
                format!("Restos de una instalación anterior o interrumpida: {count}.")
            }
            Evidence::VersionBlocked => {
                "La versión instalada es anterior a la mínima permitida en este medio.".into()
            }
            Evidence::ProgramMismatch => {
                "El programa abierto no es el que figura en la lista firmada del medio.".into()
            }
            Evidence::PlatformUndeclared => {
                "CRYPTON no se ha probado en este sistema o procesador.".into()
            }
            Evidence::AccountsLocked { count } => {
                format!("Cuentas bloqueadas por intentos fallidos: {count}.")
            }
            Evidence::SingleAdmin => "Solo hay una cuenta de administrador.".into(),
            Evidence::RevocationNeverReceived { blocked: false } => {
                "No se ha aplicado ninguna lista de las autoridades configuradas.".into()
            }
            Evidence::RevocationNeverReceived { blocked: true } => {
                "No se ha aplicado ninguna lista de las autoridades configuradas y ha vencido el plazo: no se puede cifrar a contactos.".into()
            }
            Evidence::RevocationStale { days, limit_days } => format!(
                "La última lista tiene {days} días; a los {limit_days} no se podrá cifrar a contactos."
            ),
            Evidence::RevocationBlocked { days, limit_days } => format!(
                "La última lista tiene {days} días y el límite es {limit_days}: no se puede cifrar a contactos."
            ),
            Evidence::AuthoritiesUnknown { count } => {
                format!("Autoridades que ya no son identidades conocidas: {count}.")
            }
            Evidence::AuthoritiesRevoked { count } => {
                format!("Autoridades revocadas, cuyas listas ya no se aceptan: {count}.")
            }
            Evidence::NoActiveIdentity => "No hay ninguna identidad propia activa.".into(),
            Evidence::LeftoverTemps { count } => {
                format!("Archivos temporales en la carpeta de datos: {count}.")
            }
            Evidence::BackupNever => "No consta ninguna copia de seguridad.".into(),
            Evidence::BackupIncomplete { missing } => {
                format!("Identidades tuyas que no están en la última copia: {missing}.")
            }
            Evidence::BackupOldCredential => {
                "La última copia se abre con la credencial anterior.".into()
            }
            Evidence::BackupOld { days } => format!("La última copia tiene {days} días."),
            Evidence::LogUnreadable { count } => {
                format!("Líneas ilegibles en el registro de eventos: {count}.")
            }
            Evidence::LogShrunk => {
                "El registro de eventos se ha acortado con la sesión abierta. CRYPTON solo le añade líneas.".into()
            }
            Evidence::EventsInFuture { count } => {
                format!("Eventos registrados con una fecha futura: {count}.")
            }
            Evidence::ClockWentBack { minutes } => {
                format!("El reloj del equipo se ha atrasado {minutes} minutos con la sesión abierta.")
            }
            Evidence::LowSpace { free_mb } => {
                format!("Espacio libre en el disco de la carpeta de datos: {free_mb} MB.")
            }
            Evidence::FolderOpenToOthers => {
                "Otros usuarios de este equipo pueden entrar en la carpeta de datos.".into()
            }
            Evidence::ConversationsDamaged { count } => {
                format!("Conversaciones que no se pueden abrir: {count}.")
            }
            Evidence::GroupsDamaged => "No se pueden abrir los grupos guardados.".into(),
            Evidence::KeyFileNotRequired => {
                "Tu cuenta no exige un archivo de clave y CRYPTON se ejecuta desde un medio portable.".into()
            }
            Evidence::NotDiagnosed => "No se ha ejecutado el diagnóstico en esta sesión.".into(),
        }
    }

    /// Un ejemplo de cada evidencia, para pruebas y traducciones.
    pub fn samples() -> Vec<Evidence> {
        vec![
            Evidence::ManifestUnreadable,
            Evidence::SignatureInvalid,
            Evidence::SignatureUnchecked,
            Evidence::FilesAltered { count: 2 },
            Evidence::FilesMissing { count: 2 },
            Evidence::FilesUnexpected { count: 2 },
            Evidence::InstallLeftovers { count: 2 },
            Evidence::VersionBlocked,
            Evidence::ProgramMismatch,
            Evidence::PlatformUndeclared,
            Evidence::AccountsLocked { count: 2 },
            Evidence::SingleAdmin,
            Evidence::RevocationNeverReceived { blocked: false },
            Evidence::RevocationNeverReceived { blocked: true },
            Evidence::RevocationStale {
                days: 10,
                limit_days: 30,
            },
            Evidence::RevocationBlocked {
                days: 40,
                limit_days: 30,
            },
            Evidence::AuthoritiesUnknown { count: 2 },
            Evidence::AuthoritiesRevoked { count: 2 },
            Evidence::NoActiveIdentity,
            Evidence::LeftoverTemps { count: 2 },
            Evidence::BackupNever,
            Evidence::BackupIncomplete { missing: 2 },
            Evidence::BackupOldCredential,
            Evidence::BackupOld { days: 100 },
            Evidence::LogUnreadable { count: 2 },
            Evidence::LogShrunk,
            Evidence::EventsInFuture { count: 2 },
            Evidence::ClockWentBack { minutes: 60 },
            Evidence::LowSpace { free_mb: 50 },
            Evidence::FolderOpenToOthers,
            Evidence::ConversationsDamaged { count: 2 },
            Evidence::GroupsDamaged,
            Evidence::KeyFileNotRequired,
            Evidence::NotDiagnosed,
        ]
    }
}

/// Lo que interesa de la sesión abierta.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionInfo {
    pub role: Role,
    /// La cuenta exige archivo de clave.
    pub key_file: bool,
    /// Ya se ha ejecutado el diagnóstico.
    pub diagnosed: bool,
    /// Conocidos al abrir *Mensajes*; antes, 0 y `false`.
    pub conversations_damaged: usize,
    pub groups_damaged: bool,
}

/// Estado que se examina. Sin almacén o sin sesión, esas partes se omiten.
#[derive(Debug, Clone, Copy)]
pub struct Snapshot<'a> {
    pub startup: &'a Startup,
    pub platform_declared: bool,
    pub keystore: Option<KeystoreHealth>,
    pub storage: Option<StorageHealth>,
    pub trend: Trend,
    pub session: Option<SessionInfo>,
}

/// Convierte el estado en evidencias.
pub fn observe(s: &Snapshot<'_>) -> Vec<Evidence> {
    let mut out = vec![];
    match s.startup {
        Startup::NotPortable => {}
        Startup::Intact(r) | Startup::Blocked(r) => software(r, &mut out),
    }
    if !s.platform_declared {
        out.push(Evidence::PlatformUndeclared);
    }
    if let Some(k) = &s.keystore {
        keystore(k, &mut out);
    }
    if let Some(d) = &s.storage {
        storage(d, &mut out);
    }
    if s.trend.log_shrunk {
        out.push(Evidence::LogShrunk);
    }
    if s.trend.clock_back_secs > 0 {
        out.push(Evidence::ClockWentBack {
            minutes: s.trend.clock_back_secs / 60,
        });
    }
    if let Some(me) = &s.session {
        if me.conversations_damaged > 0 {
            out.push(Evidence::ConversationsDamaged {
                count: me.conversations_damaged,
            });
        }
        if me.groups_damaged {
            out.push(Evidence::GroupsDamaged);
        }
        if !me.key_file && !matches!(s.startup, Startup::NotPortable) {
            out.push(Evidence::KeyFileNotRequired);
        }
        if !me.diagnosed && matches!(me.role, Role::Admin | Role::Operator) {
            out.push(Evidence::NotDiagnosed);
        }
        // Solo el administrador puede remediarlo.
        if me.role == Role::Admin && s.keystore.is_some_and(|k| k.admin_accounts < 2) {
            out.push(Evidence::SingleAdmin);
        }
    }
    out
}

fn storage(d: &StorageHealth, out: &mut Vec<Evidence>) {
    if d.log_unreadable > 0 {
        out.push(Evidence::LogUnreadable {
            count: d.log_unreadable,
        });
    }
    if d.log_future > 0 {
        out.push(Evidence::EventsInFuture {
            count: d.log_future,
        });
    }
    if let Some(b) = d.free_bytes.filter(|b| *b < LOW_SPACE_BYTES) {
        out.push(Evidence::LowSpace {
            free_mb: b / (1024 * 1024),
        });
    }
    if d.open_to_others == Some(true) {
        out.push(Evidence::FolderOpenToOthers);
    }
}

/// De las listas de archivos solo pasa la cantidad.
fn software(r: &MediumReport, out: &mut Vec<Evidence>) {
    let i = &r.issues;
    if i.manifest_unreadable {
        out.push(Evidence::ManifestUnreadable);
    }
    match r.signature {
        // Sin manifiesto legible no hay firma que juzgar.
        SignatureCheck::Invalid if !i.manifest_unreadable => out.push(Evidence::SignatureInvalid),
        SignatureCheck::NoTrustedKey => out.push(Evidence::SignatureUnchecked),
        _ => {}
    }
    let mut some = |list: &[String], e: fn(usize) -> Evidence| {
        if !list.is_empty() {
            out.push(e(list.len()));
        }
    };
    some(&i.altered, |count| Evidence::FilesAltered { count });
    some(&i.missing, |count| Evidence::FilesMissing { count });
    some(&i.unexpected, |count| Evidence::FilesUnexpected { count });
    some(&i.leftovers, |count| Evidence::InstallLeftovers { count });
    if i.version_blocked {
        out.push(Evidence::VersionBlocked);
    }
    if i.program_mismatch {
        out.push(Evidence::ProgramMismatch);
    }
}

fn keystore(k: &KeystoreHealth, out: &mut Vec<Evidence>) {
    let mut some = |count: usize, e: fn(usize) -> Evidence| {
        if count > 0 {
            out.push(e(count));
        }
    };
    some(k.accounts_locked, |count| Evidence::AccountsLocked {
        count,
    });
    some(k.authorities_unknown, |count| {
        Evidence::AuthoritiesUnknown { count }
    });
    some(k.authorities_revoked, |count| {
        Evidence::AuthoritiesRevoked { count }
    });
    some(k.leftover_temps, |count| Evidence::LeftoverTemps { count });
    match k.revocation {
        RevocationHealth::NotConfigured | RevocationHealth::Fresh => {}
        RevocationHealth::NeverReceived { blocked } => {
            out.push(Evidence::RevocationNeverReceived { blocked })
        }
        RevocationHealth::Stale {
            age_days,
            limit_days,
            blocked,
        } => out.push(if blocked {
            Evidence::RevocationBlocked {
                days: age_days,
                limit_days,
            }
        } else {
            Evidence::RevocationStale {
                days: age_days,
                limit_days,
            }
        }),
    }
    if k.own_identities_active == 0 {
        out.push(Evidence::NoActiveIdentity);
    }
    match k.backup {
        BackupHealth::NotNeeded | BackupHealth::Current => {}
        BackupHealth::Never => out.push(Evidence::BackupNever),
        BackupHealth::Incomplete { missing } => out.push(Evidence::BackupIncomplete { missing }),
        BackupHealth::OldCredential => out.push(Evidence::BackupOldCredential),
        BackupHealth::Old { days } => out.push(Evidence::BackupOld { days }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_and_trend_become_evidence() {
        let healthy = StorageHealth {
            log_bytes: 10,
            log_unreadable: 0,
            log_future: 0,
            free_bytes: Some(LOW_SPACE_BYTES),
            open_to_others: Some(false),
        };
        let observe = |storage, trend| {
            observe(&Snapshot {
                startup: &Startup::NotPortable,
                platform_declared: true,
                keystore: None,
                storage: Some(storage),
                trend,
                session: None,
            })
        };
        assert_eq!(observe(healthy, Trend::default()), []);
        // Lo que no se sabe no se convierte en aviso.
        let unknown = StorageHealth {
            free_bytes: None,
            open_to_others: None,
            ..healthy
        };
        assert_eq!(observe(unknown, Trend::default()), []);
        let bad = StorageHealth {
            log_bytes: 10,
            log_unreadable: 1,
            log_future: 2,
            free_bytes: Some(LOW_SPACE_BYTES - 1),
            open_to_others: Some(true),
        };
        let trend = Trend {
            clock_back_secs: 3600,
            log_shrunk: true,
        };
        assert_eq!(
            observe(bad, trend),
            [
                Evidence::LogUnreadable { count: 1 },
                Evidence::EventsInFuture { count: 2 },
                Evidence::LowSpace { free_mb: 99 },
                Evidence::FolderOpenToOthers,
                Evidence::LogShrunk,
                Evidence::ClockWentBack { minutes: 60 },
            ]
        );
    }
}
