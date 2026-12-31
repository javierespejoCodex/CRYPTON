//! Mensajes entre dos identidades (RF-13, RF-18; ADR-0020).
//! Especificación: `docs/specs/mensajes-v0.1.md`.
//!
//! Este módulo define qué dice un mensaje y qué reglas cumple una
//! conversación. No lee ni escribe archivos, no conoce la red y no cifra: quien
//! lo usa mete cada pieza en un contenedor CRP y guarda el [`Channel`] sellado.
//!
//! **Enviar:** [`Channel::prepare`] → cifrar y firmar el cuerpo para la clave de
//! un solo uso → [`Channel::record_sent`] → cifrar el sobre para la identidad
//! del destinatario → guardar el canal → escribir el archivo.
//!
//! **Recibir:** abrir el exterior → [`Envelope::parse`] → [`Channel::lookup`] →
//! abrir el interior → [`Channel::accept`] → guardar el canal → mostrar.
//!
//! Hay que trabajar sobre una copia del canal y descartarla si algo falla antes
//! de guardarla: así todo ocurre en una sola escritura.

mod body;
mod card;
mod channel;
mod error;
mod group;
mod keys;
mod wire;

pub use body::{Attachment, Body, Content, Envelope, MAX_ATTACHMENTS, MAX_BODY_LEN, MAX_TEXT_LEN};
pub use card::Card;
pub use channel::{Channel, Lookup, Outgoing, Pending, Received, State, MAX_GAPS};
pub use error::{ProtocolError, Result};
pub use group::{
    check_group_name, new_group_id, GroupHeader, MAX_GROUP_MEMBERS, MAX_GROUP_NAME_LEN,
};
pub use keys::{KeyId, OfferedKey, ReceptionKey};

/// Validez máxima de una clave, una tarjeta o un mensaje.
pub const MAX_VALIDITY_SECS: u64 = 90 * crypton_types::DAY_SECS;
/// Cuánto puede ir adelantado el reloj del otro para fiarse de sus claves.
pub const MAX_CLOCK_SKEW_SECS: u64 = crypton_types::DAY_SECS;
/// Claves que se procura que tenga disponibles el otro.
pub const TARGET_KEYS: usize = 8;
/// Claves vivas por contacto, tanto propias como del otro.
pub const MAX_LIVE_KEYS: usize = 64;
/// Acuses que caben en un mensaje.
pub const MAX_ACKS: usize = 256;

const VERSION: [u8; 2] = [0, 1];
