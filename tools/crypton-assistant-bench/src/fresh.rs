//! Casos nuevos para comprobar el cambio de prioridad de las reglas.
//!
//! Escritos con el criterio de `cases.rs` **antes** de cambiar las reglas y sin
//! cambios después. Los primeros sirvieron para encontrar los fallos, así que
//! ya no valen para saber si están bien corregidos.
//!
//! Buena parte comprueba lo contrario: que un disco lleno o un reloj erróneo no
//! tapen algo más grave. Se han dejado fuera las combinaciones en las que el
//! criterio no decide.

use crypton_guardian::{Cause, Evidence};

use crate::cases::Case;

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
    let low = |free_mb| LowSpace { free_mb };
    let left = |count| InstallLeftovers { count };
    let temps = |count| LeftoverTemps { count };
    let locked = |count| AccountsLocked { count };
    let future = |count| EventsInFuture { count };
    let back = |minutes| ClockWentBack { minutes };
    vec![
        // --- El disco lleno explica lo demás ---
        case(DiskFull, &[LogUnreadable { count: 1 }, low(20)]),
        case(DiskFull, &[low(6), GroupsDamaged]),
        case(DiskFull, &[BackupOld { days: 99 }, low(30)]),
        case(DiskFull, &[BackupIncomplete { missing: 1 }, low(15)]),
        case(DiskFull, &[FilesAltered { count: 1 }, left(2), low(4)]),
        case(DiskFull, &[ManifestUnreadable, left(1), low(0)]),
        case(DiskFull, &[low(70), KeyFileNotRequired, NotDiagnosed]),
        case(
            DiskFull,
            &[stale(11), low(2), ConversationsDamaged { count: 1 }],
        ),
        case(
            DiskFull,
            &[temps(3), LogUnreadable { count: 2 }, low(1), GroupsDamaged],
        ),
        // --- El disco lleno no explica lo demás ---
        case(SoftwareNotAuthentic, &[SignatureInvalid, low(10)]),
        case(
            SoftwareNotAuthentic,
            &[SignatureInvalid, FilesMissing { count: 2 }, left(2), low(3)],
        ),
        case(SoftwareDamaged, &[FilesAltered { count: 2 }, low(80)]),
        case(OutdatedSoftware, &[VersionBlocked, low(50)]),
        case(FailedLogins, &[locked(2), low(60)]),
        case(ExposedFolder, &[low(25), FolderOpenToOthers]),
        case(LogUnreliable, &[low(45), LogShrunk]),
        // --- Reloj ---
        case(ClockUnreliable, &[stale(25), back(90)]),
        case(ClockUnreliable, &[BackupOld { days: 93 }, future(4)]),
        case(ClockUnreliable, &[temps(1), future(2)]),
        case(
            ClockUnreliable,
            &[RevocationNeverReceived { blocked: false }, back(600)],
        ),
        case(
            ClockUnreliable,
            &[future(1), back(15), KeyFileNotRequired, SingleAdmin],
        ),
        case(MissingRevocationNews, &[blocked(35), future(2)]),
        case(FailedLogins, &[locked(1), back(30)]),
        case(SoftwareNotAuthentic, &[SignatureInvalid, future(7)]),
        case(ExposedFolder, &[FolderOpenToOthers, back(20)]),
        // --- Carpeta abierta ---
        case(
            ExposedFolder,
            &[LogUnreadable { count: 4 }, FolderOpenToOthers],
        ),
        case(ExposedFolder, &[temps(2), FolderOpenToOthers]),
        case(ExposedFolder, &[stale(14), FolderOpenToOthers]),
        case(ExposedFolder, &[blocked(50), FolderOpenToOthers]),
        case(
            ExposedFolder,
            &[FilesUnexpected { count: 3 }, FolderOpenToOthers, LogShrunk],
        ),
        case(
            SoftwareDamaged,
            &[FilesAltered { count: 1 }, FolderOpenToOthers],
        ),
        case(UnverifiedBuild, &[SignatureUnchecked, FolderOpenToOthers]),
        // --- Autoridades y listas ---
        case(
            AuthorityUnusable,
            &[
                AuthoritiesRevoked { count: 1 },
                RevocationNeverReceived { blocked: false },
            ],
        ),
        case(
            AuthorityUnusable,
            &[
                AuthoritiesUnknown { count: 1 },
                AuthoritiesRevoked { count: 1 },
                blocked(61),
            ],
        ),
        case(
            AuthorityUnusable,
            &[
                AuthoritiesUnknown { count: 2 },
                temps(1),
                BackupOld { days: 110 },
            ],
        ),
        case(
            AuthorityUnusable,
            &[AuthoritiesRevoked { count: 1 }, KeyFileNotRequired],
        ),
        case(
            FailedLogins,
            &[locked(1), AuthoritiesRevoked { count: 1 }, stale(9)],
        ),
        case(MissingRevocationNews, &[blocked(44), BackupNever]),
        // --- Otros ---
        case(NoIdentity, &[NoActiveIdentity, BackupOldCredential]),
        case(DataAtRisk, &[left(1), BackupNever]),
        case(DataAtRisk, &[temps(1), BackupNever]),
        case(DataAtRisk, &[BackupNever, NotDiagnosed, SingleAdmin]),
        case(
            ForeignFiles,
            &[FilesUnexpected { count: 1 }, BackupOld { days: 200 }],
        ),
        case(
            DamagedMessages,
            &[left(3), ConversationsDamaged { count: 2 }],
        ),
        case(DamagedMessages, &[stale(10), GroupsDamaged]),
        case(
            InterruptedInstall,
            &[FilesMissing { count: 2 }, left(4), BackupNever],
        ),
        case(SoftwareDamaged, &[FilesAltered { count: 5 }, blocked(38)]),
        case(LogUnreliable, &[LogShrunk, GroupsDamaged]),
        case(FailedLogins, &[locked(2), LogUnreadable { count: 1 }]),
    ]
}
