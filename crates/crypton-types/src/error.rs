//! Errores tipados (RNF-13): mensajes no ambiguos y sin material secreto.

/// Resultado con el error de CRYPTON por defecto.
pub type Result<T, E = Error> = core::result::Result<T, E>;

/// Errores de CRYPTON.
///
/// Ningún mensaje incluye claves, credenciales ni contenido en claro (RF-09,
/// RNF-05). Los fallos de autenticación no distinguen qué factor falló (CU-07 2a)
/// y el descifrado no revela para quién está cifrado un contenedor (CU-03 4a).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("autenticación fallida: credencial incorrecta")]
    AuthenticationFailed,

    #[error("acceso bloqueado temporalmente por intentos fallidos; vuelve a intentarlo en {retry_after_secs} s")]
    Locked { retry_after_secs: u64 },

    #[error("la sesión está bloqueada; vuelve a autenticarte")]
    SessionLocked,

    #[error("ninguna identidad local activa puede abrir este contenedor")]
    NotRecipient,

    #[error(
        "fallo de integridad o autenticidad: el contenedor está alterado, truncado o corrupto"
    )]
    IntegrityFailure,

    /// Se exigía la firma de una identidad conocida y activa y no la hay.
    #[error("autoría no garantizada: {0}")]
    UntrustedSignature(String),

    /// El rol de la cuenta autenticada no permite la operación (CU-07 3a).
    #[error("la cuenta «{account}» ({role}) no puede {operation}")]
    Forbidden {
        account: String,
        role: String,
        operation: String,
    },

    /// La lista de revocación supera la antigüedad máxima y la política
    /// rechaza las operaciones que dependen de ella (ST-14).
    #[error("lista de revocación obsoleta: {0}")]
    StaleRevocationList(String),

    /// El software del medio portable está alterado, incompleto o bloqueado
    /// (SC-02, ST-04): no se opera con él.
    #[error("software no íntegro: {0}")]
    SoftwareIntegrity(String),

    /// Paquete de instalación o actualización rechazado sin modificar el
    /// medio (SC-05, ST-11, ST-12).
    #[error("paquete rechazado: {0}")]
    PackageRejected(String),

    #[error("versión de formato CRP no soportada: {major}.{minor}")]
    UnsupportedVersion { major: u8, minor: u8 },

    #[error("suite criptográfica no soportada: 0x{0:04x}")]
    UnsupportedSuite(u16),

    /// Extensión crítica que esta versión no conoce: el contenedor no se
    /// puede interpretar con seguridad.
    #[error(
        "el contenedor usa una función que esta versión no conoce (extensión 0x{0:04x}); actualiza CRYPTON"
    )]
    UnsupportedExtension(u16),

    #[error("contenedor malformado: {0}")]
    Malformed(&'static str),

    /// La clave privada está en un token que no está conectado o que falló.
    #[error("token: {0}")]
    Token(String),

    /// Mensaje rechazado o que no se puede enviar. No se muestra su contenido.
    #[error("mensaje: {0}")]
    Message(String),

    #[error("operación fuera de política: {0}")]
    Policy(String),

    #[error("la identidad {0} está revocada")]
    IdentityRevoked(String),

    #[error("identidad no encontrada: {0}")]
    IdentityNotFound(String),

    #[error("la referencia «{0}» coincide con varias identidades; usa una huella más larga")]
    AmbiguousIdentity(String),

    #[error("documento de identidad o de revocación no válido: {0}")]
    InvalidDocument(String),

    #[error("ya existe un almacén de claves en {0}")]
    KeystoreExists(String),

    #[error("no hay almacén de claves en {0}; ejecuta `crypton init`")]
    KeystoreNotFound(String),

    #[error("datos persistentes dañados o no válidos: {0}")]
    Corrupt(String),

    #[error("el archivo de destino ya existe: {0} (usa --force para sobrescribir)")]
    OutputExists(String),

    /// Otro proceso (otra ventana, la CLI) cambió el almacén después de leerlo.
    #[error("otro programa ha cambiado el almacén de claves mientras tanto; el almacén no se ha modificado, repite la operación")]
    ChangedElsewhere,

    /// El usuario canceló la operación; no se ha escrito ningún resultado.
    #[error("operación cancelada; no se ha guardado nada")]
    Cancelled,

    #[error("error criptográfico interno: {0}")]
    Crypto(&'static str),

    #[error("error de entrada/salida: {0}")]
    Io(#[from] std::io::Error),
}

impl Error {
    /// Indica si el error procede de una verificación de integridad o de formato
    /// (el contenido no es fiable).
    pub fn is_integrity(&self) -> bool {
        matches!(
            self,
            Error::IntegrityFailure
                | Error::Malformed(_)
                | Error::UnsupportedVersion { .. }
                | Error::UnsupportedSuite(_)
                | Error::UnsupportedExtension(_)
        )
    }

    /// Indica si el error procede de la autenticación del usuario.
    pub fn is_authentication(&self) -> bool {
        matches!(
            self,
            Error::AuthenticationFailed | Error::Locked { .. } | Error::SessionLocked
        )
    }
}
