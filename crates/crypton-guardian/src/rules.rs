//! Reglas: de las evidencias a la causa probable y la acción recomendada.

use crate::evidence::{Evidence, Severity};

/// Quién puede llevar a cabo una acción (ADR-0024).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionClass {
    /// No cambia nada, o lo hace la persona fuera de CRYPTON.
    Inform,
    /// La ejecuta CRYPTON tras confirmar, con un `Plan`. No afecta a claves.
    Software,
    /// Afecta a claves o identidades: nunca Guardian, solo la persona en la
    /// pantalla correspondiente.
    Keys,
}

/// Acciones que se pueden recomendar. Lista cerrada.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    RepairSoftware,
    UpdateSoftware,
    ReviewUnexpectedFiles,
    RestartToCleanUp,
    UseSignedBuild,
    UseDeclaredPlatform,
    UnlockAccounts,
    ApplyRevocationList,
    ReviewAuthorities,
    CreateIdentity,
    CleanTemporaries,
    MakeBackup,
    RequireKeyFile,
    ReviewLog,
    CheckClock,
    FreeSpace,
    CloseFolder,
    RestartConversation,
    RunDiagnosis,
}

impl Action {
    pub const ALL: [Action; 19] = [
        Action::RepairSoftware,
        Action::UpdateSoftware,
        Action::ReviewUnexpectedFiles,
        Action::RestartToCleanUp,
        Action::UseSignedBuild,
        Action::UseDeclaredPlatform,
        Action::UnlockAccounts,
        Action::ApplyRevocationList,
        Action::ReviewAuthorities,
        Action::CreateIdentity,
        Action::CleanTemporaries,
        Action::MakeBackup,
        Action::RequireKeyFile,
        Action::ReviewLog,
        Action::CheckClock,
        Action::FreeSpace,
        Action::CloseFolder,
        Action::RestartConversation,
        Action::RunDiagnosis,
    ];

    /// Código estable, el mismo en todos los idiomas.
    pub fn code(self) -> &'static str {
        match self {
            Action::RepairSoftware => "repair_software",
            Action::UpdateSoftware => "update_software",
            Action::ReviewUnexpectedFiles => "review_unexpected_files",
            Action::RestartToCleanUp => "restart_to_clean_up",
            Action::UseSignedBuild => "use_signed_build",
            Action::UseDeclaredPlatform => "use_declared_platform",
            Action::UnlockAccounts => "unlock_accounts",
            Action::ApplyRevocationList => "apply_revocation_list",
            Action::ReviewAuthorities => "review_authorities",
            Action::CreateIdentity => "create_identity",
            Action::CleanTemporaries => "clean_temporaries",
            Action::MakeBackup => "make_backup",
            Action::RequireKeyFile => "require_key_file",
            Action::ReviewLog => "review_log",
            Action::CheckClock => "check_clock",
            Action::FreeSpace => "free_space",
            Action::CloseFolder => "close_folder",
            Action::RestartConversation => "restart_conversation",
            Action::RunDiagnosis => "run_diagnosis",
        }
    }

    pub fn class(self) -> ActionClass {
        match self {
            Action::RepairSoftware | Action::CleanTemporaries => ActionClass::Software,
            Action::UnlockAccounts
            | Action::ApplyRevocationList
            | Action::ReviewAuthorities
            | Action::CreateIdentity
            | Action::MakeBackup
            | Action::RestartConversation
            | Action::RequireKeyFile => ActionClass::Keys,
            Action::UpdateSoftware
            | Action::ReviewUnexpectedFiles
            | Action::RestartToCleanUp
            | Action::UseSignedBuild
            | Action::UseDeclaredPlatform
            | Action::ReviewLog
            | Action::CheckClock
            | Action::FreeSpace
            | Action::CloseFolder
            | Action::RunDiagnosis => ActionClass::Inform,
        }
    }

    pub fn text(self) -> &'static str {
        match self {
            Action::RepairSoftware => {
                "Reinstala el programa desde su copia firmada, mejor con otra copia de CRYPTON que sea de confianza. Tus claves y archivos no se tocan."
            }
            Action::UpdateSoftware => "Instala en el medio una versión más reciente.",
            Action::ReviewUnexpectedFiles => {
                "Comprueba si los has puesto tú. Si no los reconoces, no los abras."
            }
            Action::RestartToCleanUp => "Cierra y vuelve a abrir CRYPTON: se borran solos.",
            Action::UseSignedBuild => {
                "Usa una compilación con la clave de publicación incluida."
            }
            Action::UseDeclaredPlatform => {
                "Usa CRYPTON en Windows o Linux de 64 bits (x86 o ARM)."
            }
            Action::UnlockAccounts => {
                "Espera a que termine el bloqueo, o pide a un administrador que la desbloquee."
            }
            Action::ApplyRevocationList => "Pide a la autoridad una lista reciente y aplícala.",
            Action::ReviewAuthorities => {
                "Pide a un administrador que revise las autoridades configuradas."
            }
            Action::CreateIdentity => {
                "Crea una en Identidades o, si no eres administrador, pide que te la creen."
            }
            Action::CleanTemporaries => {
                "Un administrador o el operador pueden borrarlos: no contienen nada que haga falta."
            }
            Action::MakeBackup => {
                "Un administrador puede guardar una copia nueva en Configuración."
            }
            Action::RequireKeyFile => {
                "Exige en Configuración un archivo de clave y guárdalo fuera del medio."
            }
            Action::ReviewLog => {
                "No des por completo el registro. Si no lo has tocado tú, revisa quién usa este equipo."
            }
            Action::CheckClock => {
                "Comprueba la fecha y la hora del equipo: de ellas dependen los plazos de los mensajes y de las listas de revocación."
            }
            Action::FreeSpace => "Libera espacio en ese disco antes de guardar nada importante.",
            Action::CloseFolder => {
                "Quita el acceso a los demás usuarios, por ejemplo con «chmod 700» sobre la carpeta de datos."
            }
            Action::RestartConversation => {
                "Lo guardado ahí no se puede recuperar. Para seguir hablando, intercambia tarjetas nuevas en Mensajes."
            }
            Action::RunDiagnosis => "Ejecuta el diagnóstico del almacén.",
        }
    }
}

/// Causas probables. Lista cerrada.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    SoftwareNotAuthentic,
    InterruptedInstall,
    SoftwareDamaged,
    ForeignProgram,
    OutdatedSoftware,
    UnverifiedBuild,
    ForeignFiles,
    InstallResidue,
    UnsupportedPlatform,
    FailedLogins,
    MissingRevocationNews,
    AuthorityUnusable,
    NoIdentity,
    InterruptedOperation,
    DataAtRisk,
    WeakPortableAccess,
    LogUnreliable,
    ClockUnreliable,
    DiskFull,
    ExposedFolder,
    DamagedMessages,
    PendingDiagnosis,
}

impl Cause {
    pub const ALL: [Cause; 22] = [
        Cause::SoftwareNotAuthentic,
        Cause::InterruptedInstall,
        Cause::SoftwareDamaged,
        Cause::ForeignProgram,
        Cause::OutdatedSoftware,
        Cause::UnverifiedBuild,
        Cause::ForeignFiles,
        Cause::InstallResidue,
        Cause::UnsupportedPlatform,
        Cause::FailedLogins,
        Cause::MissingRevocationNews,
        Cause::AuthorityUnusable,
        Cause::NoIdentity,
        Cause::InterruptedOperation,
        Cause::DataAtRisk,
        Cause::WeakPortableAccess,
        Cause::LogUnreliable,
        Cause::ClockUnreliable,
        Cause::DiskFull,
        Cause::ExposedFolder,
        Cause::DamagedMessages,
        Cause::PendingDiagnosis,
    ];

    /// Código estable, el mismo en todos los idiomas.
    pub fn code(self) -> &'static str {
        match self {
            Cause::SoftwareNotAuthentic => "software_not_authentic",
            Cause::InterruptedInstall => "interrupted_install",
            Cause::SoftwareDamaged => "software_damaged",
            Cause::ForeignProgram => "foreign_program",
            Cause::OutdatedSoftware => "outdated_software",
            Cause::UnverifiedBuild => "unverified_build",
            Cause::ForeignFiles => "foreign_files",
            Cause::InstallResidue => "install_residue",
            Cause::UnsupportedPlatform => "unsupported_platform",
            Cause::FailedLogins => "failed_logins",
            Cause::MissingRevocationNews => "missing_revocation_news",
            Cause::AuthorityUnusable => "authority_unusable",
            Cause::NoIdentity => "no_identity",
            Cause::InterruptedOperation => "interrupted_operation",
            Cause::DataAtRisk => "data_at_risk",
            Cause::WeakPortableAccess => "weak_portable_access",
            Cause::LogUnreliable => "log_unreliable",
            Cause::ClockUnreliable => "clock_unreliable",
            Cause::DiskFull => "disk_full",
            Cause::ExposedFolder => "exposed_folder",
            Cause::DamagedMessages => "damaged_messages",
            Cause::PendingDiagnosis => "pending_diagnosis",
        }
    }

    pub fn action(self) -> Action {
        match self {
            Cause::SoftwareNotAuthentic
            | Cause::InterruptedInstall
            | Cause::SoftwareDamaged
            | Cause::ForeignProgram => Action::RepairSoftware,
            Cause::OutdatedSoftware => Action::UpdateSoftware,
            Cause::UnverifiedBuild => Action::UseSignedBuild,
            Cause::ForeignFiles => Action::ReviewUnexpectedFiles,
            Cause::InstallResidue => Action::RestartToCleanUp,
            Cause::UnsupportedPlatform => Action::UseDeclaredPlatform,
            Cause::FailedLogins => Action::UnlockAccounts,
            Cause::MissingRevocationNews => Action::ApplyRevocationList,
            Cause::AuthorityUnusable => Action::ReviewAuthorities,
            Cause::NoIdentity => Action::CreateIdentity,
            Cause::InterruptedOperation => Action::CleanTemporaries,
            Cause::DataAtRisk => Action::MakeBackup,
            Cause::WeakPortableAccess => Action::RequireKeyFile,
            Cause::LogUnreliable => Action::ReviewLog,
            Cause::ClockUnreliable => Action::CheckClock,
            Cause::DiskFull => Action::FreeSpace,
            Cause::ExposedFolder => Action::CloseFolder,
            Cause::DamagedMessages => Action::RestartConversation,
            Cause::PendingDiagnosis => Action::RunDiagnosis,
        }
    }

    pub fn text(self) -> &'static str {
        match self {
            Cause::SoftwareNotAuthentic => "El programa del medio podría haber sido manipulado",
            Cause::InterruptedInstall => "Una instalación o actualización quedó a medias",
            Cause::SoftwareDamaged => "El programa del medio está dañado o ha sido modificado",
            Cause::ForeignProgram => "Este programa no corresponde a este medio",
            Cause::OutdatedSoftware => "El medio tiene una versión que ya no se permite",
            Cause::UnverifiedBuild => "No se puede comprobar quién publicó este programa",
            Cause::ForeignFiles => "Hay archivos ajenos en el medio",
            Cause::InstallResidue => "Quedan restos de una instalación",
            Cause::UnsupportedPlatform => "Este equipo no es de los admitidos",
            Cause::FailedLogins => "Alguien ha fallado la credencial varias veces",
            Cause::MissingRevocationNews => "Un contacto revocado podría no constar como tal",
            Cause::AuthorityUnusable => "Una autoridad de revocación ya no sirve",
            Cause::NoIdentity => "Nadie puede enviarte archivos ni mensajes nuevos",
            Cause::InterruptedOperation => "Una operación se interrumpió",
            Cause::DataAtRisk => "Podrías perder el acceso a tus archivos cifrados",
            Cause::WeakPortableAccess => "Quien se lleve el medio solo necesita tu credencial",
            Cause::LogUnreliable => "El registro de eventos está dañado o alguien lo ha cambiado",
            Cause::ClockUnreliable => "La fecha del equipo no es de fiar",
            Cause::DiskFull => "Queda poco espacio y guardar puede fallar",
            Cause::ExposedFolder => "Otras personas pueden copiar tu carpeta de datos",
            Cause::DamagedMessages => "Se han dañado mensajes guardados",
            Cause::PendingDiagnosis => "El almacén está sin revisar",
        }
    }
}

/// Causa probable, evidencias que la apoyan y acción recomendada (HU-08).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advice {
    pub cause: Cause,
    pub evidence: Vec<Evidence>,
    pub action: Action,
}

impl Advice {
    /// La de su evidencia más grave.
    pub fn severity(&self) -> Severity {
        self.evidence
            .iter()
            .map(|e| e.severity())
            .max()
            .unwrap_or(Severity::Info)
    }
}

/// Aplica las reglas. Cada evidencia apoya exactamente una causa; primero va la
/// que conviene atender antes (ver `priority`).
pub fn advise(evidence: &[Evidence]) -> Vec<Advice> {
    let mut out: Vec<Advice> = vec![];
    for e in evidence {
        let cause = cause_of(*e, evidence);
        match out.iter_mut().find(|a| a.cause == cause) {
            Some(a) => a.evidence.push(*e),
            None => out.push(Advice {
                cause,
                evidence: vec![*e],
                action: cause.action(),
            }),
        }
    }
    out.sort_by_key(|a| priority(a, evidence));
    out
}

/// Orden de atención; el menor va primero:
/// 1. lo que impide fiarse del programa;
/// 2. que alguien pueda haber entrado o manipulado datos;
/// 3. lo que impide trabajar o puede perder datos;
/// 4. el mantenimiento, y al final lo informativo.
///
/// Dentro de cada grupo, y en dos excepciones, va antes lo que explica lo demás.
/// No es la gravedad: un disco lleno (aviso) puede ser el origen de una
/// instalación a medias (error).
fn priority(a: &Advice, all: &[Evidence]) -> u8 {
    let has = |f: fn(&Evidence) -> bool| all.iter().any(f);
    let own = |f: fn(&Evidence) -> bool| a.evidence.iter().any(f);
    let left_halfway = || {
        all.iter()
            .any(|e| cause_of(*e, all) == Cause::InterruptedInstall)
    };
    match a.cause {
        Cause::SoftwareNotAuthentic => 10,
        // Sin espacio, la instalación no pudo terminar ni se podrá repetir.
        Cause::DiskFull if left_halfway() => 11,
        Cause::InterruptedInstall => 12,
        Cause::SoftwareDamaged => 13,
        Cause::ForeignProgram => 14,
        Cause::OutdatedSoftware => 15,
        Cause::UnverifiedBuild => 16,

        // Quien puede entrar en la carpeta puede cambiar el registro y dejar archivos.
        Cause::ExposedFolder => 20,
        Cause::FailedLogins => 21,
        // CRYPTON nunca acorta el registro; una línea ilegible puede ser un corte.
        Cause::LogUnreliable if own(|e| matches!(e, Evidence::LogShrunk)) => 22,
        Cause::ForeignFiles => 23,

        Cause::NoIdentity => 30,
        Cause::DiskFull => 31,
        Cause::ClockUnreliable => 32,
        Cause::AuthorityUnusable => 33,
        // Un corte a mitad de una escritura explica datos ilegibles.
        Cause::InterruptedOperation
            if has(|e| {
                matches!(
                    e,
                    Evidence::LogUnreadable { .. }
                        | Evidence::ConversationsDamaged { .. }
                        | Evidence::GroupsDamaged
                )
            }) =>
        {
            34
        }
        Cause::DamagedMessages => 35,
        Cause::LogUnreliable => 36,
        Cause::MissingRevocationNews if a.severity() == Severity::Error => 37,
        Cause::DataAtRisk
            if own(|e| matches!(e, Evidence::BackupNever | Evidence::BackupIncomplete { .. })) =>
        {
            38
        }
        Cause::UnsupportedPlatform => 39,

        Cause::MissingRevocationNews => 40,
        Cause::InterruptedOperation => 41,
        Cause::InstallResidue => 42,
        Cause::DataAtRisk if a.severity() > Severity::Info => 43,

        Cause::WeakPortableAccess => 50,
        Cause::PendingDiagnosis => 51,
        Cause::DataAtRisk => 52,
    }
}

fn cause_of(e: Evidence, all: &[Evidence]) -> Cause {
    let has = |f: fn(&Evidence) -> bool| all.iter().any(f);
    // Una firma que no vale es lo más grave: explica cualquier otro cambio.
    let forged = has(|e| matches!(e, Evidence::SignatureInvalid));
    let leftovers = has(|e| matches!(e, Evidence::InstallLeftovers { .. }));
    let damaged = has(|e| {
        matches!(
            e,
            Evidence::ManifestUnreadable
                | Evidence::FilesAltered { .. }
                | Evidence::FilesMissing { .. }
        )
    });
    match e {
        Evidence::SignatureInvalid => Cause::SoftwareNotAuthentic,
        Evidence::ManifestUnreadable
        | Evidence::FilesAltered { .. }
        | Evidence::FilesMissing { .. } => {
            if forged {
                Cause::SoftwareNotAuthentic
            } else if leftovers {
                Cause::InterruptedInstall
            } else {
                Cause::SoftwareDamaged
            }
        }
        Evidence::InstallLeftovers { .. } if damaged && !forged => Cause::InterruptedInstall,
        Evidence::InstallLeftovers { .. } => Cause::InstallResidue,
        Evidence::ProgramMismatch => Cause::ForeignProgram,
        Evidence::VersionBlocked => Cause::OutdatedSoftware,
        Evidence::SignatureUnchecked => Cause::UnverifiedBuild,
        Evidence::FilesUnexpected { .. } => Cause::ForeignFiles,
        Evidence::PlatformUndeclared => Cause::UnsupportedPlatform,
        Evidence::AccountsLocked { .. } => Cause::FailedLogins,
        Evidence::RevocationNeverReceived { .. }
        | Evidence::RevocationStale { .. }
        | Evidence::RevocationBlocked { .. } => Cause::MissingRevocationNews,
        Evidence::AuthoritiesUnknown { .. } | Evidence::AuthoritiesRevoked { .. } => {
            Cause::AuthorityUnusable
        }
        Evidence::NoActiveIdentity => Cause::NoIdentity,
        Evidence::LeftoverTemps { .. } => Cause::InterruptedOperation,
        Evidence::SingleAdmin
        | Evidence::BackupNever
        | Evidence::BackupIncomplete { .. }
        | Evidence::BackupOldCredential
        | Evidence::BackupOld { .. } => Cause::DataAtRisk,
        Evidence::KeyFileNotRequired => Cause::WeakPortableAccess,
        Evidence::LogUnreadable { .. } | Evidence::LogShrunk => Cause::LogUnreliable,
        Evidence::EventsInFuture { .. } | Evidence::ClockWentBack { .. } => Cause::ClockUnreliable,
        Evidence::LowSpace { .. } => Cause::DiskFull,
        Evidence::FolderOpenToOthers => Cause::ExposedFolder,
        Evidence::ConversationsDamaged { .. } | Evidence::GroupsDamaged => Cause::DamagedMessages,
        Evidence::NotDiagnosed => Cause::PendingDiagnosis,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn causes(e: &[Evidence]) -> Vec<Cause> {
        advise(e).iter().map(|a| a.cause).collect()
    }

    /// ST-34 (por construcción): ninguna evidencia lleva texto. Un campo de
    /// tipo cadena aparecería entre comillas.
    #[test]
    fn st34_evidence_carries_no_text() {
        fn only_plain_data<T: Copy + 'static>() {}
        only_plain_data::<Evidence>();
        for e in Evidence::samples() {
            assert!(!format!("{e:?}").contains('"'), "{e:?}");
        }
    }

    #[test]
    fn codes_are_unique() {
        let samples = Evidence::samples();
        let codes: BTreeSet<_> = samples.iter().map(|e| e.code()).collect();
        // Solo «sin ninguna lista» aparece dos veces, con y sin bloqueo.
        assert_eq!(codes.len(), samples.len() - 1);
    }

    /// Nada observado se queda sin explicar, y se explica una sola vez.
    #[test]
    fn every_evidence_supports_exactly_one_cause() {
        for e in Evidence::samples() {
            assert_eq!(causes(&[e]).len(), 1, "{e:?}");
        }
        let all = Evidence::samples();
        let n: usize = advise(&all).iter().map(|a| a.evidence.len()).sum();
        assert_eq!(n, all.len());
    }

    #[test]
    fn combined_software_failures_change_the_cause() {
        let altered = Evidence::FilesAltered { count: 1 };
        let left = Evidence::InstallLeftovers { count: 3 };
        assert_eq!(causes(&[altered]), [Cause::SoftwareDamaged]);
        assert_eq!(causes(&[left]), [Cause::InstallResidue]);
        assert_eq!(causes(&[altered, left]), [Cause::InterruptedInstall]);
        assert_eq!(
            causes(&[altered, left, Evidence::SignatureInvalid]),
            [Cause::SoftwareNotAuthentic, Cause::InstallResidue]
        );
    }

    #[test]
    fn errors_warnings_and_notes_keep_their_order() {
        let a = advise(&[
            Evidence::NotDiagnosed,
            Evidence::BackupNever,
            Evidence::FilesAltered { count: 1 },
        ]);
        let s: Vec<_> = a.iter().map(Advice::severity).collect();
        assert_eq!(s, [Severity::Error, Severity::Warning, Severity::Info]);
    }

    /// Lo que explica otros fallos va delante, aunque sea menos grave.
    #[test]
    fn the_origin_goes_first() {
        let first = |e: &[Evidence]| causes(e)[0];
        let missing = Evidence::FilesMissing { count: 1 };
        let left = Evidence::InstallLeftovers { count: 2 };
        let low = Evidence::LowSpace { free_mb: 1 };
        let temps = Evidence::LeftoverTemps { count: 1 };
        let stale = Evidence::RevocationStale {
            days: 9,
            limit_days: 30,
        };
        assert_eq!(first(&[missing, left, low]), Cause::DiskFull);
        assert_eq!(
            first(&[temps, Evidence::GroupsDamaged]),
            Cause::InterruptedOperation
        );
        assert_eq!(
            first(&[temps, low, Evidence::GroupsDamaged]),
            Cause::DiskFull
        );
        let clock = Evidence::ClockWentBack { minutes: 9 };
        assert_eq!(first(&[stale, clock]), Cause::ClockUnreliable);
        let revoked = Evidence::AuthoritiesRevoked { count: 1 };
        assert_eq!(first(&[revoked, stale]), Cause::AuthorityUnusable);
        let open = Evidence::FolderOpenToOthers;
        assert_eq!(first(&[open, Evidence::LogShrunk]), Cause::ExposedFolder);
    }

    /// Con una firma falsa, nada puede ir delante. Con el programa dañado, solo
    /// el disco lleno, y solo si dejó la instalación a medias.
    #[test]
    fn nothing_hides_a_software_problem() {
        let samples = Evidence::samples();
        for a in &samples {
            for b in &samples {
                let all = [Evidence::SignatureInvalid, *a, *b];
                assert_eq!(causes(&all)[0], Cause::SoftwareNotAuthentic, "{all:?}");
                let all = [Evidence::FilesAltered { count: 1 }, *a, *b];
                let halfway = causes(&all).contains(&Cause::InterruptedInstall);
                match causes(&all)[0] {
                    Cause::SoftwareNotAuthentic | Cause::SoftwareDamaged => {}
                    Cause::InterruptedInstall | Cause::DiskFull if halfway => {}
                    other => panic!("{other:?}: {all:?}"),
                }
            }
        }
    }

    /// Lo que toca claves o identidades nunca se clasifica como software.
    #[test]
    fn key_actions_are_never_executable() {
        let software: Vec<_> = Action::ALL
            .into_iter()
            .filter(|a| a.class() == ActionClass::Software)
            .collect();
        assert_eq!(software, [Action::RepairSoftware, Action::CleanTemporaries]);
    }
}
