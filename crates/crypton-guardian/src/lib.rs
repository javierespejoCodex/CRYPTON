//! CRYPTON Guardian (ADR-0024): qué se observa, qué puede causarlo y qué se
//! recomienda hacer.
//!
//! * Una [`Evidence`] es un código de una lista cerrada con números. **No hay
//!   ningún campo de texto**: no caben nombres, rutas, huellas ni secretos.
//! * Las reglas son fijas. No hay IA en este módulo.
//! * No depende de `keystore`, `auth` ni `core` (ST-16).
//! * Solo ejecuta [`Plan`]es: acciones de software que el motor ha comprobado y
//!   la persona ha confirmado.

mod evidence;
mod monitor;
mod policy;
mod rules;

pub use evidence::{observe, Evidence, SessionInfo, Severity, Snapshot};
pub use monitor::{Monitor, Trend};
pub use policy::{execute, review, Decision, Done, Plan, Proposal, Refusal, Sources, PLAN_TTL};
pub use rules::{advise, Action, ActionClass, Advice, Cause};
