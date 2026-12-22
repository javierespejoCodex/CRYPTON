//! API estable de CRYPTON (RF-19).
//!
//! Las interfaces (CLI, escritorio y, más adelante, la frontera C ABI) solo
//! dependen de este módulo. Expone operaciones de alto nivel e informes; no
//! expone claves, ni estructuras internas del formato o del keystore.

/// Versión de la API. Sigue versionado semántico.
pub const API_VERSION: &str = env!("CARGO_PKG_VERSION");

pub use crypton_core::{
    check_credential, default_home, now_unix, suggest_passphrase, AccountSummary, AuthoritySummary,
    BackupStatus, BackupSummary, ContactImport, ContainerInfo, ConversationState,
    ConversationSummary, Conversations, Credential, Crypton, DecryptReport, DiagnosticReport,
    EncryptChoices, EncryptReport, Error, Fingerprint, IdentitySummary, InspectReport, KeyFile,
    MessageDraft, MessageReceived, MessageReport, MessageView, PendingMessage, PlatformInfo,
    Profile, Progress, Result, RevocationFreshness, RevocationListReport, RevocationReason,
    RevocationStatus, RevokedBy, Role, RotationReport, Secret, Session, SessionState,
    SignatureStatus, StoredMessage, Strength, TrustState, VerifyReport, DAY_SECS,
    DEFAULT_ADMIN_ACCOUNT, MIN_CREDENTIAL_LEN,
};

/// Rastros que el sistema operativo deja fuera del control de CRYPTON (R13).
pub mod host {
    pub use crypton_platform::host_traces::{
        clean_gpu_cache, clean_mui_cache, gpu_cache_dir, mentions_crypton, GpuCacheClean,
        MuiCacheClean,
    };
}

/// Medio portable (etapa 2): integridad del software, instalación,
/// actualización y reparación con control anti-*rollback* (ADR-0014).
pub mod portable {
    pub use crypton_platform::{portable_root, MEDIUM_DATA_DIR, PORTABLE_MARKER};
    pub use crypton_update::{
        cleanup_leftovers, embedded_release_key, install, key_id, parse_public_key,
        recovery_package, startup_check, verify_medium, InstallMode, InstallReport, MediumReport,
        SignatureCheck, Startup, Version, DATA_DIRS,
    };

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
