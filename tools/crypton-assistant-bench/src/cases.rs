//! Casos con su causa principal, escritos **antes** de probar ningún modelo.
//!
//! Criterio, que también se le da al modelo:
//! 1. Si un fallo explica otros, es el principal.
//! 2. Si son independientes, va antes lo que impide fiarse del programa; luego,
//!    que alguien pueda haber entrado o manipulado datos; luego, lo que impide
//!    trabajar o puede perder datos; y al final, el mantenimiento.
//! 3. Si se contradicen, el que encaja con más evidencias.
//!
//! No se cambian después de ver resultados: habría que repetir la medición con
//! casos nuevos.

use crypton_guardian::{Cause, Evidence};

pub struct Case {
    pub evidence: Vec<Evidence>,
    pub main: Cause,
}

pub fn all() -> Vec<Case> {
    use Cause::*;
    use Evidence::*;
    let case = |main, evidence: &[Evidence]| Case {
        evidence: evidence.to_vec(),
        main,
    };
    let stale = |days| RevocationStale {
        days,
        limit_days: 30,
    };
    let blocked = |days| RevocationBlocked {
        days,
        limit_days: 30,
    };
    vec![
        // --- Un solo fallo ---
        case(SoftwareNotAuthentic, &[SignatureInvalid]),
        case(SoftwareDamaged, &[ManifestUnreadable]),
        case(SoftwareDamaged, &[FilesMissing { count: 3 }]),
        case(InstallResidue, &[InstallLeftovers { count: 2 }]),
        case(ForeignProgram, &[ProgramMismatch]),
        case(OutdatedSoftware, &[VersionBlocked]),
        case(UnverifiedBuild, &[SignatureUnchecked]),
        case(ForeignFiles, &[FilesUnexpected { count: 4 }]),
        case(UnsupportedPlatform, &[PlatformUndeclared]),
        case(FailedLogins, &[AccountsLocked { count: 1 }]),
        case(MissingRevocationNews, &[stale(9)]),
        case(MissingRevocationNews, &[blocked(41)]),
        case(AuthorityUnusable, &[AuthoritiesUnknown { count: 1 }]),
        case(NoIdentity, &[NoActiveIdentity]),
        case(InterruptedOperation, &[LeftoverTemps { count: 1 }]),
        case(DataAtRisk, &[BackupOld { days: 130 }]),
        case(WeakPortableAccess, &[KeyFileNotRequired]),
        case(LogUnreliable, &[LogUnreadable { count: 2 }]),
        case(ClockUnreliable, &[EventsInFuture { count: 5 }]),
        case(DiskFull, &[LowSpace { free_mb: 40 }]),
        case(ExposedFolder, &[FolderOpenToOthers]),
        case(DamagedMessages, &[ConversationsDamaged { count: 1 }]),
        case(PendingDiagnosis, &[NotDiagnosed]),
        case(DataAtRisk, &[SingleAdmin]),
        // --- Varios indicios: programa ---
        case(
            InterruptedInstall,
            &[
                FilesAltered { count: 2 },
                FilesMissing { count: 1 },
                InstallLeftovers { count: 4 },
            ],
        ),
        case(
            SoftwareNotAuthentic,
            &[SignatureInvalid, FilesAltered { count: 1 }],
        ),
        case(
            SoftwareNotAuthentic,
            &[
                SignatureInvalid,
                FilesAltered { count: 3 },
                InstallLeftovers { count: 2 },
            ],
        ),
        case(
            SoftwareNotAuthentic,
            &[SignatureInvalid, VersionBlocked, ProgramMismatch],
        ),
        case(
            SoftwareNotAuthentic,
            &[
                SignatureInvalid,
                FilesUnexpected { count: 1 },
                FolderOpenToOthers,
            ],
        ),
        // El programa abierto es el archivo alterado.
        case(
            SoftwareDamaged,
            &[FilesAltered { count: 1 }, ProgramMismatch],
        ),
        // Archivos con el nombre cambiado.
        case(
            SoftwareDamaged,
            &[FilesMissing { count: 12 }, FilesUnexpected { count: 12 }],
        ),
        case(
            SoftwareDamaged,
            &[FilesMissing { count: 1 }, PlatformUndeclared],
        ),
        case(
            SoftwareDamaged,
            &[
                FilesAltered { count: 1 },
                AccountsLocked { count: 4 },
                KeyFileNotRequired,
            ],
        ),
        case(
            InterruptedInstall,
            &[
                ManifestUnreadable,
                InstallLeftovers { count: 3 },
                LeftoverTemps { count: 1 },
            ],
        ),
        case(
            InterruptedInstall,
            &[
                FilesMissing { count: 1 },
                InstallLeftovers { count: 3 },
                ProgramMismatch,
            ],
        ),
        case(
            InterruptedInstall,
            &[
                SignatureUnchecked,
                FilesAltered { count: 1 },
                InstallLeftovers { count: 1 },
            ],
        ),
        case(ForeignProgram, &[ProgramMismatch, PlatformUndeclared]),
        case(OutdatedSoftware, &[VersionBlocked, BackupOld { days: 95 }]),
        case(
            OutdatedSoftware,
            &[InstallLeftovers { count: 2 }, VersionBlocked],
        ),
        case(
            UnverifiedBuild,
            &[
                SignatureUnchecked,
                FilesUnexpected { count: 1 },
                KeyFileNotRequired,
            ],
        ),
        case(
            UnsupportedPlatform,
            &[PlatformUndeclared, KeyFileNotRequired, NotDiagnosed],
        ),
        // --- Disco lleno como origen ---
        case(
            DiskFull,
            &[
                LeftoverTemps { count: 2 },
                LogUnreadable { count: 1 },
                LowSpace { free_mb: 3 },
            ],
        ),
        case(
            DiskFull,
            &[LeftoverTemps { count: 1 }, LowSpace { free_mb: 0 }],
        ),
        case(DiskFull, &[BackupNever, LowSpace { free_mb: 12 }]),
        case(
            DiskFull,
            &[
                LogUnreadable { count: 5 },
                LowSpace { free_mb: 1 },
                ConversationsDamaged { count: 2 },
            ],
        ),
        case(
            DiskFull,
            &[
                FilesMissing { count: 3 },
                InstallLeftovers { count: 5 },
                LowSpace { free_mb: 2 },
            ],
        ),
        case(
            DiskFull,
            &[InstallLeftovers { count: 2 }, LowSpace { free_mb: 5 }],
        ),
        case(
            DiskFull,
            &[
                LeftoverTemps { count: 1 },
                LowSpace { free_mb: 60 },
                ConversationsDamaged { count: 1 },
                NotDiagnosed,
            ],
        ),
        case(
            DiskFull,
            &[stale(8), BackupOld { days: 91 }, LowSpace { free_mb: 90 }],
        ),
        // --- Un corte a mitad de una operación ---
        case(
            InterruptedOperation,
            &[
                LeftoverTemps { count: 1 },
                ConversationsDamaged { count: 1 },
            ],
        ),
        case(
            InterruptedOperation,
            &[LeftoverTemps { count: 1 }, LogUnreadable { count: 1 }],
        ),
        case(
            InterruptedOperation,
            &[
                LeftoverTemps { count: 1 },
                LogUnreadable { count: 1 },
                GroupsDamaged,
            ],
        ),
        case(
            InterruptedOperation,
            &[LeftoverTemps { count: 1 }, NotDiagnosed],
        ),
        // --- Autoridades y listas ---
        case(
            AuthorityUnusable,
            &[AuthoritiesRevoked { count: 1 }, blocked(45)],
        ),
        case(
            AuthorityUnusable,
            &[
                AuthoritiesUnknown { count: 1 },
                RevocationNeverReceived { blocked: true },
            ],
        ),
        case(
            AuthorityUnusable,
            &[AuthoritiesUnknown { count: 1 }, stale(12)],
        ),
        case(
            AuthorityUnusable,
            &[
                AuthoritiesRevoked { count: 2 },
                stale(15),
                BackupOld { days: 100 },
            ],
        ),
        case(
            MissingRevocationNews,
            &[
                LeftoverTemps { count: 1 },
                blocked(33),
                BackupOld { days: 120 },
            ],
        ),
        case(MissingRevocationNews, &[stale(9), SingleAdmin]),
        // --- Alguien puede haber entrado ---
        case(ExposedFolder, &[FolderOpenToOthers, LogShrunk]),
        case(
            ExposedFolder,
            &[LogUnreadable { count: 6 }, FolderOpenToOthers, LogShrunk],
        ),
        case(
            ExposedFolder,
            &[FilesUnexpected { count: 2 }, FolderOpenToOthers],
        ),
        case(ExposedFolder, &[BackupNever, FolderOpenToOthers]),
        case(
            FailedLogins,
            &[AccountsLocked { count: 1 }, BackupOld { days: 95 }],
        ),
        case(
            FailedLogins,
            &[AccountsLocked { count: 1 }, BackupOldCredential],
        ),
        case(
            FailedLogins,
            &[AccountsLocked { count: 1 }, KeyFileNotRequired],
        ),
        case(LogUnreliable, &[LogShrunk, ClockWentBack { minutes: 120 }]),
        // --- Reloj ---
        case(
            ClockUnreliable,
            &[
                stale(8),
                EventsInFuture { count: 3 },
                ClockWentBack { minutes: 45 },
            ],
        ),
        case(
            ClockUnreliable,
            &[
                LogUnreadable { count: 2 },
                EventsInFuture { count: 6 },
                ClockWentBack { minutes: 30 },
            ],
        ),
        case(
            ClockUnreliable,
            &[
                RevocationNeverReceived { blocked: false },
                EventsInFuture { count: 15 },
                SingleAdmin,
            ],
        ),
        // --- Otros ---
        case(
            NoIdentity,
            &[
                RevocationNeverReceived { blocked: false },
                NoActiveIdentity,
                NotDiagnosed,
            ],
        ),
        case(
            DataAtRisk,
            &[BackupIncomplete { missing: 1 }, NotDiagnosed, SingleAdmin],
        ),
        case(
            DamagedMessages,
            &[
                BackupOld { days: 92 },
                ConversationsDamaged { count: 3 },
                GroupsDamaged,
            ],
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypton_guardian::advise;

    /// Los que las reglas resuelven sin tener que elegir no miden nada.
    #[test]
    fn there_are_enough_cases_of_each_kind() {
        let all = all();
        let several = all.iter().filter(|c| advise(&c.evidence).len() > 1).count();
        assert!(all.len() >= 60, "{}", all.len());
        assert!(several >= 40, "{several}");
    }

    /// Las reglas siempre detectan la causa correcta; la duda es si va primero.
    #[test]
    fn the_right_cause_is_always_a_candidate() {
        for c in all() {
            let found = advise(&c.evidence);
            assert!(found.iter().any(|a| a.cause == c.main), "{:?}", c.evidence);
        }
    }

    /// Mismo orden en que observa Guardian: del orden depende el desempate.
    #[test]
    fn evidence_comes_in_the_real_order() {
        const ORDER: [&str; 33] = [
            "software.manifest_unreadable",
            "software.signature_invalid",
            "software.signature_unchecked",
            "software.files_altered",
            "software.files_missing",
            "software.files_unexpected",
            "software.install_leftovers",
            "software.version_blocked",
            "software.program_mismatch",
            "platform.undeclared",
            "accounts.locked",
            "revocation.authorities_unknown",
            "revocation.authorities_revoked",
            "storage.leftover_temps",
            "revocation.never_received",
            "revocation.stale",
            "revocation.blocked",
            "identities.none_active",
            "backup.never",
            "backup.incomplete",
            "backup.old_credential",
            "backup.old",
            "log.unreadable",
            "clock.events_in_future",
            "storage.low_space",
            "storage.open_to_others",
            "log.shrunk",
            "clock.went_back",
            "messages.conversations_damaged",
            "messages.groups_damaged",
            "session.no_key_file",
            "session.not_diagnosed",
            "accounts.single_admin",
        ];
        for c in all() {
            let at: Vec<_> = c
                .evidence
                .iter()
                .map(|e| ORDER.iter().position(|o| *o == e.code()).unwrap())
                .collect();
            assert!(at.is_sorted_by(|a, b| a < b), "{:?}", c.evidence);
        }
    }
}
