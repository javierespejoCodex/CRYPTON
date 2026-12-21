//! API estable de CRYPTON (RF-19).
//!
//! Las interfaces (CLI, escritorio y, más adelante, la frontera C ABI) solo
//! dependen de este módulo. Expone operaciones de alto nivel e informes; no
//! expone claves, ni estructuras internas del formato o del keystore.

/// Versión de la API. Sigue versionado semántico.
pub const API_VERSION: &str = env!("CARGO_PKG_VERSION");

pub use crypton_core::{
    default_home, now_unix, BackupSummary, ContainerInfo, Credential, Crypton, DecryptReport,
    EncryptReport, Error, Fingerprint, IdentitySummary, InspectReport, PlatformInfo, Profile,
    Result, RevocationReason, RotationReport, Session, SessionState, SignatureStatus, TrustState,
    VerifyReport, MIN_CREDENTIAL_LEN,
};
