//! Motivos por los que un mensaje no se envía o no se acepta. Son para el
//! usuario local: nunca se comunican al remitente.

pub type Result<T, E = ProtocolError> = core::result::Result<T, E>;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ProtocolError {
    #[error("mensaje malformado: {0}")]
    Malformed(&'static str),
    #[error("versión de mensaje no soportada: {0}.{1}")]
    UnsupportedVersion(u8, u8),
    #[error("la clave de este mensaje no existe: ya caducó, se cerró la conversación o es de otra instalación")]
    UnknownKey,
    #[error("ha caducado")]
    Expired,
    #[error("lleva una fecha futura: el reloj de uno de los dos equipos va mal; corrígelo y, si no era el tuyo, pide una tarjeta nueva")]
    FromTheFuture,
    #[error("lo firma alguien distinto de quien debía")]
    WrongSender,
    #[error("va dirigido a otra identidad")]
    WrongRecipient,
    #[error("las dos capas del mensaje no se corresponden")]
    LayerMismatch,
    #[error(
        "ese número de mensaje ya se había recibido o es tan antiguo que ya se daba por perdido"
    )]
    Repeated,
    #[error("la firma de la tarjeta no es válida")]
    BadSignature,
    #[error("no quedan claves de un solo uso para este contacto; pídele una tarjeta nueva o espera a que responda")]
    NoKeys,
    #[error("la conversación está cerrada; para empezar otra hace falta una tarjeta nueva")]
    Closed,
    #[error("no hay ningún mensaje recibido sin confirmar")]
    NothingToAcknowledge,
    #[error("contenido no permitido: {0}")]
    Content(&'static str),
    #[error("estado de la conversación dañado: {0}")]
    CorruptState(&'static str),
    #[error("error criptográfico: {0}")]
    Crypto(String),
    /// El token que guarda la identidad no está o ha fallado.
    #[error("token: {0}")]
    Token(String),
}

impl From<ProtocolError> for crypton_types::Error {
    fn from(e: ProtocolError) -> Self {
        match e {
            ProtocolError::CorruptState(what) => Self::Corrupt(format!("conversación: {what}")),
            ProtocolError::Token(why) => Self::Token(why),
            other => Self::Message(other.to_string()),
        }
    }
}

impl From<crypton_types::Error> for ProtocolError {
    fn from(e: crypton_types::Error) -> Self {
        match e {
            crypton_types::Error::Token(why) => Self::Token(why),
            e => Self::Crypto(e.to_string()),
        }
    }
}
