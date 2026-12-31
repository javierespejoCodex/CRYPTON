//! API estable de CRYPTON (RF-19).
//!
//! Las interfaces (CLI, escritorio y, más adelante, la frontera C ABI) solo
//! dependen de este módulo. Expone operaciones de alto nivel e informes; no
//! expone claves, ni estructuras internas del formato o del keystore.

/// Versión de la API. Sigue versionado semántico.
pub const API_VERSION: &str = env!("CARGO_PKG_VERSION");

pub use crypton_core::{
    check_credential, deceives, default_home, now_unix, storage_health, suggest_passphrase,
    write_whole, AccountSummary, AuthoritySummary, BackupStatus, BackupSummary, ContactImport,
    ContainerInfo, ConversationState, ConversationSummary, Conversations, Credential, Crypton,
    DecryptReport, DiagnosticReport, EncryptChoices, EncryptReport, Error, FailedLogins,
    Fingerprint, GroupEdit, GroupInfo, GroupMember, GroupPerson, GroupReport, GroupStatus,
    GroupSummary, IdentitySummary, InspectReport, KeyFile, KeystoreHealth, MessageDraft,
    MessageReceived, MessageReport, MessageView, NoticeApplied, PendingMessage, PlatformInfo,
    Profile, Progress, Result, RevocationApplied, RevocationFreshness, RevocationListReport,
    RevocationReason, RevocationStatus, RevokedBy, Role, RotationReport, Secret, Session,
    SessionCredential, SessionState, SignatureStatus, StorageHealth, StoredMessage, Strength,
    TextReport, TrustState, VerifyReport, DAY_SECS, DEFAULT_ADMIN_ACCOUNT, MAX_TEXT_LEN,
    MIN_CREDENTIAL_LEN, MISSING_AT_LEAST,
};

/// Guardian (ADR-0024): diagnóstico por reglas, sin acceso a claves.
pub mod guardian {
    pub use crypton_guardian::{
        advise, observe, review, Action, ActionClass, Advice, Cause, Decision, Done, Evidence,
        Monitor, Plan, Proposal, Refusal, SessionInfo, Severity, Snapshot, Sources, Trend,
    };

    use crate::portable::Startup;
    use crate::{AccountSummary, RevocationStatus};

    /// Propuesta de las reglas para `action`, ya comprobada por el motor.
    pub fn plan(action: Action, state: &Snapshot<'_>, from: Sources<'_>) -> Result<Plan, Refusal> {
        let advice = advise(&observe(state));
        let a = advice
            .iter()
            .find(|a| a.action == action)
            .ok_or(Refusal::NotJustified)?;
        match review(&a.into(), state, from, std::time::Instant::now())? {
            Decision::Execute(p) => Ok(*p),
            Decision::Show(_) => Err(Refusal::NotJustified),
        }
    }

    /// Ejecuta un plan que la persona acaba de confirmar. `home` es la carpeta
    /// de datos.
    pub fn execute(
        plan: Plan,
        state: &Snapshot<'_>,
        home: &std::path::Path,
    ) -> crate::Result<Done> {
        crypton_guardian::execute(plan, state, std::time::Instant::now(), || {
            crypton_core::clean_leftovers(home)
        })
    }

    /// A qué se refiere una evidencia: nombres de cuentas, autoridades o
    /// archivos del medio. Guardian no los conoce; se añaden aquí, solo para
    /// enseñárselos a quien está usando CRYPTON.
    pub fn subjects(
        e: Evidence,
        startup: &Startup,
        accounts: &[AccountSummary],
        revocation: Option<&RevocationStatus>,
    ) -> Vec<String> {
        let issues = match startup {
            Startup::NotPortable => None,
            Startup::Intact(r) | Startup::Blocked(r) => Some(&r.issues),
        };
        let authorities = || revocation.iter().flat_map(|r| &r.authorities);
        match e {
            Evidence::FilesAltered { .. } => issues.map(|i| i.altered.clone()),
            Evidence::FilesMissing { .. } => issues.map(|i| i.missing.clone()),
            Evidence::FilesUnexpected { .. } => issues.map(|i| i.unexpected.clone()),
            Evidence::InstallLeftovers { .. } => issues.map(|i| i.leftovers.clone()),
            Evidence::AccountsLocked { .. } => Some(
                accounts
                    .iter()
                    .filter(|a| a.locked_until_unix.is_some())
                    .map(|a| a.name.clone())
                    .collect(),
            ),
            Evidence::AuthoritiesUnknown { .. } => Some(
                authorities()
                    .filter(|a| a.identity.is_none())
                    .map(|a| a.fingerprint.display_short())
                    .collect(),
            ),
            Evidence::AuthoritiesRevoked { .. } => Some(
                authorities()
                    .filter_map(|a| a.identity.as_ref())
                    .filter(|i| !i.trust.is_active())
                    .map(|i| i.name.clone())
                    .collect(),
            ),
            _ => None,
        }
        .unwrap_or_default()
    }
}

/// Rastros que el sistema operativo deja fuera del control de CRYPTON (R13).
/// Lectura de documentos de otras personas, con un tamaño máximo.
pub use crypton_platform::{is_from_internet, mark_from_internet, read_document};

pub mod host {
    pub use crypton_core::{output_folder, remove_unfinished};
    pub use crypton_platform::host_traces::{
        clean_gpu_cache, clean_mui_cache, gpu_cache_dir, mentions_crypton, GpuCacheClean,
        MuiCacheClean,
    };
    pub use crypton_platform::{
        check_program_folder, desktop_locked, harden_process, leads_to_network, on_suspend,
        shield_memory,
    };
}

/// Medio portable (etapa 2): integridad del software, instalación,
/// actualización y reparación con control anti-*rollback* (ADR-0014).
pub mod portable {
    pub use crypton_platform::{portable_root, MEDIUM_DATA_DIR, PORTABLE_MARKER};
    pub use crypton_update::{
        cleanup_leftovers, embedded_release_key, key_id, parse_public_key, recovery_package,
        startup_check, startup_check_with, verify_medium, InstallReport, MediumIssues,
        MediumReport, SignatureCheck, Startup, Version, DATA_DIRS,
    };

    /// Instala o actualiza un medio desde un paquete firmado que elige la
    /// persona. Reparar solo se puede con un plan de Guardian.
    pub fn install(
        src: &std::path::Path,
        dst: &std::path::Path,
        trusted: &[u8; 32],
    ) -> crate::Result<InstallReport> {
        crypton_update::install(src, dst, trusted, crypton_update::InstallMode::Update)
    }

    /// Indica si `path` queda dentro del medio portable `root` (un archivo
    /// de clave ahí no sería un segundo factor).
    pub fn is_inside(root: &std::path::Path, path: &std::path::Path) -> bool {
        let canon = |p: &std::path::Path| {
            p.canonicalize().ok().or_else(|| {
                let parent = p.parent()?.canonicalize().ok()?;
                Some(parent.join(p.file_name()?))
            })
        };
        match (canon(root), canon(path)) {
            (Some(r), Some(p)) => p.starts_with(r),
            _ => false,
        }
    }
}
