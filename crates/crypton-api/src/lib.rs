//! API estable de CRYPTON (RF-19).
//!
//! Las interfaces (CLI, escritorio y, más adelante, la frontera C ABI) solo
//! dependen de este módulo. Expone operaciones de alto nivel e informes; no
//! expone claves, ni estructuras internas del formato o del keystore.

/// Versión de la API. Sigue versionado semántico.
pub const API_VERSION: &str = env!("CARGO_PKG_VERSION");

pub use crypton_core::{
    default_home, now_unix, AccountSummary, AuthoritySummary, BackupSummary, ContainerInfo,
    Credential, Crypton, DecryptReport, DiagnosticReport, EncryptReport, Error, Fingerprint,
    IdentitySummary, InspectReport, PlatformInfo, Profile, Result, RevocationFreshness,
    RevocationListReport, RevocationReason, RevocationStatus, RevokedBy, Role, RotationReport,
    Session, SessionState, SignatureStatus, StaleAction, TrustState, VerifyReport, DAY_SECS,
    DEFAULT_ADMIN_ACCOUNT, MIN_CREDENTIAL_LEN,
};
