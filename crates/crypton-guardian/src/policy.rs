//! Motor de políticas (SC-07, R11): decide qué se puede hacer con una
//! propuesta, venga de las reglas o de una IA.
//!
//! * Quien propone solo aporta códigos. Los datos concretos (qué medio, qué
//!   paquete, qué clave) los pone el motor.
//! * Para cambiar algo hace falta un [`Plan`], que solo crea [`review`], solo
//!   gasta [`execute`], caduca y vuelve a comprobarse antes de ejecutarse.
//! * Lo que afecta a claves o identidades nunca produce un plan.
//!
//! Un plan no se puede fabricar fuera de este módulo:
//!
//! ```compile_fail
//! let plan = crypton_guardian::Plan { };
//! ```
//!
//! ni usar dos veces:
//!
//! ```compile_fail
//! fn twice(p: crypton_guardian::Plan) {
//!     drop(p);
//!     drop(p);
//! }
//! ```

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crypton_types::{Error, Role};
use crypton_update::{
    install, installed, recovery_package, verify_medium, InstallMode, InstallReport, MediumReport,
    Startup, Version,
};
use serde::Deserialize;

use crate::evidence::{observe, Evidence, Snapshot};
use crate::rules::{advise, Action, ActionClass, Advice, Cause};

/// Un plan sin confirmar deja de valer pasado este tiempo.
pub const PLAN_TTL: Duration = Duration::from_secs(5 * 60);
/// Una propuesta en texto nunca necesita más.
const MAX_PROPOSAL_LEN: usize = 4096;

/// Motivo por el que no se hace lo propuesto.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// El texto no es una propuesta o usa códigos que no existen.
    Malformed,
    /// Cita algo que no se ha observado.
    NotObserved,
    /// Lo citado no justifica esa causa o esa acción.
    NotJustified,
    /// El rol de la cuenta no lo permite.
    RoleNotAllowed,
    /// El programa ya está como debe.
    NothingToRepair,
    /// No se conoce la clave de publicación.
    NoTrustedKey,
    /// El medio no guarda una copia de su versión.
    NoRecoveryCopy,
    /// La copia no está íntegra, no está firmada o no es de esta versión.
    BadPackage,
    /// Ha pasado demasiado tiempo desde que se preparó.
    Expired,
    /// Lo examinado ya no está igual.
    StateChanged,
}

impl Refusal {
    pub const ALL: [Refusal; 10] = [
        Refusal::Malformed,
        Refusal::NotObserved,
        Refusal::NotJustified,
        Refusal::RoleNotAllowed,
        Refusal::NothingToRepair,
        Refusal::NoTrustedKey,
        Refusal::NoRecoveryCopy,
        Refusal::BadPackage,
        Refusal::Expired,
        Refusal::StateChanged,
    ];

    pub fn text(self) -> &'static str {
        match self {
            Refusal::Malformed => "la propuesta no se entiende",
            Refusal::NotObserved => "la propuesta se basa en algo que no se ha observado",
            Refusal::NotJustified => "lo observado no justifica esa acción",
            Refusal::RoleNotAllowed => "tu cuenta no puede hacerlo: pídelo a un administrador o al operador",
            Refusal::NothingToRepair => "el programa del medio está íntegro: no hay nada que reparar",
            Refusal::NoTrustedKey => "falta la clave de publicación con la que comprobar la copia",
            Refusal::NoRecoveryCopy => "el medio no tiene copia de recuperación de la versión instalada: elige un paquete firmado de esa misma versión",
            Refusal::BadPackage => "el paquete o la copia de recuperación no vale: está dañado, no lo firma la clave de publicación o no es de la versión instalada",
            Refusal::Expired => "ha pasado demasiado tiempo: vuelve a prepararlo",
            Refusal::StateChanged => "algo ha cambiado desde que se examinó: vuelve a prepararlo",
        }
    }
}

impl From<Refusal> for Error {
    fn from(r: Refusal) -> Self {
        match r {
            Refusal::BadPackage => Error::PackageRejected(r.text().into()),
            _ => Error::Policy(r.text().into()),
        }
    }
}

/// Lo que aporta la persona, nunca quien propone.
#[derive(Debug, Clone, Copy, Default)]
pub struct Sources<'a> {
    /// Clave de publicación de confianza.
    pub key: Option<&'a [u8; 32]>,
    /// Paquete con el que reparar, elegido por la persona. Sin él se usa la
    /// copia de recuperación del medio. Se le exige lo mismo que a ella.
    pub package: Option<&'a Path>,
}

/// Lo que puede aportar quien propone: códigos y nada más.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposal {
    cause: Cause,
    action: Action,
    evidence: Vec<&'static str>,
}

impl Proposal {
    /// Lee una propuesta de un origen que no es de confianza. Formato:
    /// `{"cause":"…","action":"…","evidence":["…"]}`, solo con códigos
    /// existentes y sin nada más.
    pub fn parse(text: &[u8]) -> Result<Self, Refusal> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            cause: String,
            action: String,
            evidence: Vec<String>,
        }
        if text.len() > MAX_PROPOSAL_LEN {
            return Err(Refusal::Malformed);
        }
        let raw: Raw = serde_json::from_slice(text).map_err(|_| Refusal::Malformed)?;
        let known: Vec<&'static str> = Evidence::samples().iter().map(|e| e.code()).collect();
        let mut evidence = Vec::with_capacity(raw.evidence.len());
        for code in &raw.evidence {
            let code = *known
                .iter()
                .find(|k| *k == code)
                .ok_or(Refusal::Malformed)?;
            if evidence.contains(&code) {
                return Err(Refusal::Malformed);
            }
            evidence.push(code);
        }
        Ok(Self {
            cause: Cause::ALL
                .into_iter()
                .find(|c| c.code() == raw.cause)
                .ok_or(Refusal::Malformed)?,
            action: Action::ALL
                .into_iter()
                .find(|a| a.code() == raw.action)
                .ok_or(Refusal::Malformed)?,
            evidence,
        })
    }
}

impl From<&Advice> for Proposal {
    fn from(a: &Advice) -> Self {
        Self {
            cause: a.cause,
            action: a.action,
            evidence: a.evidence.iter().map(|e| e.code()).collect(),
        }
    }
}

/// Lo que decide el motor sobre una propuesta aceptable.
#[derive(Debug)]
pub enum Decision {
    /// Se enseña; lo que haya que hacer lo hace la persona.
    Show(Advice),
    /// Se puede ejecutar si la persona lo confirma.
    Execute(Box<Plan>),
}

/// Acción comprobada y pendiente de confirmar. Ni se copia ni se construye
/// desde fuera.
#[derive(Debug)]
pub struct Plan {
    advice: Advice,
    step: Step,
    created: Instant,
}

#[derive(Debug, PartialEq, Eq)]
enum Step {
    Repair(Box<Repair>),
    CleanTemporaries,
}

/// Todo lo examinado para reparar: si algo cambia, el plan deja de valer.
#[derive(Debug, PartialEq, Eq)]
struct Repair {
    package: PathBuf,
    key: [u8; 32],
    before: MediumReport,
    source: MediumReport,
}

impl Plan {
    /// Causa, evidencias y acción, para enseñarlas antes de confirmar.
    pub fn advice(&self) -> &Advice {
        &self.advice
    }

    /// Copia desde la que se reinstalará el programa y su versión.
    pub fn package(&self) -> Option<(&Path, Option<Version>)> {
        match &self.step {
            Step::Repair(r) => Some((&r.package, r.source.version)),
            Step::CleanTemporaries => None,
        }
    }
}

/// Resultado de ejecutar un plan.
#[derive(Debug)]
pub enum Done {
    Repaired(Box<InstallReport>),
    /// Archivos temporales borrados.
    Cleaned(usize),
}

/// Decide sobre una propuesta con el estado actual.
pub fn review(
    p: &Proposal,
    state: &Snapshot<'_>,
    from: Sources<'_>,
    now: Instant,
) -> Result<Decision, Refusal> {
    let observed = observe(state);
    if !p
        .evidence
        .iter()
        .all(|c| observed.iter().any(|e| e.code() == *c))
    {
        return Err(Refusal::NotObserved);
    }
    // Las reglas dicen qué justifica cada causa. Se enseñan todas las
    // evidencias de esa causa, también las que la propuesta haya callado.
    let advice = advise(&observed)
        .into_iter()
        .find(|a| a.cause == p.cause)
        .ok_or(Refusal::NotJustified)?;
    let cited = |c: &str| advice.evidence.iter().any(|e| e.code() == c);
    if p.evidence.is_empty() || !p.evidence.iter().all(|c| cited(c)) || p.action != advice.action {
        return Err(Refusal::NotJustified);
    }
    if advice.action.class() != ActionClass::Software {
        return Ok(Decision::Show(advice));
    }
    let step = prepare(advice.action, state, from)?;
    Ok(Decision::Execute(Box::new(Plan {
        advice,
        step,
        created: now,
    })))
}

/// Rol permitido y datos concretos de la acción, comprobados ahora mismo.
fn prepare(action: Action, state: &Snapshot<'_>, from: Sources<'_>) -> Result<Step, Refusal> {
    let role = state.session.map(|s| s.role);
    match action {
        Action::RepairSoftware => {
            // Sin sesión también: con el programa alterado no se puede abrir
            // ninguna, y reparar no da acceso a nada.
            if role == Some(Role::User) {
                return Err(Refusal::RoleNotAllowed);
            }
            let (Startup::Intact(seen) | Startup::Blocked(seen)) = state.startup else {
                return Err(Refusal::NothingToRepair);
            };
            let key = *from.key.ok_or(Refusal::NoTrustedKey)?;
            // No se fía del informe recibido: vuelve a leer el medio.
            let before =
                verify_medium(&seen.root, Some(&key)).map_err(|_| Refusal::StateChanged)?;
            if before.is_trusted() && !seen.issues.program_mismatch {
                return Err(Refusal::NothingToRepair);
            }
            let package = match from.package {
                Some(p) => p.to_owned(),
                None => recovery_package(&seen.root).ok_or(Refusal::NoRecoveryCopy)?,
            };
            let source = verify_medium(&package, Some(&key)).map_err(|_| Refusal::BadPackage)?;
            let allowed = match (source.version, before.floor) {
                (Some(v), Some(floor)) => v >= floor,
                (Some(_), None) => true,
                (None, _) => false,
            };
            let same = source.version == installed(&seen.root);
            if !source.is_trusted() || !allowed || !same {
                return Err(Refusal::BadPackage);
            }
            Ok(Step::Repair(Box::new(Repair {
                package,
                key,
                before,
                source,
            })))
        }
        Action::CleanTemporaries => match role {
            Some(Role::Admin | Role::Operator) => Ok(Step::CleanTemporaries),
            _ => Err(Refusal::RoleNotAllowed),
        },
        // Una acción nueva no se ejecuta hasta que alguien decida cómo.
        _ => Err(Refusal::NotJustified),
    }
}

/// Ejecuta un plan que la persona ha confirmado. Antes repite todas las
/// comprobaciones. `clean` borra los temporales de la carpeta de datos, a la
/// que Guardian no tiene acceso.
pub fn execute(
    plan: Plan,
    state: &Snapshot<'_>,
    now: Instant,
    clean: impl FnOnce() -> crypton_types::Result<usize>,
) -> crypton_types::Result<Done> {
    if now.saturating_duration_since(plan.created) > PLAN_TTL {
        return Err(Refusal::Expired.into());
    }
    let from = match &plan.step {
        Step::Repair(r) => Sources {
            key: Some(&r.key),
            package: Some(&r.package),
        },
        Step::CleanTemporaries => Sources::default(),
    };
    let again = match review(&Proposal::from(&plan.advice), state, from, now) {
        Ok(Decision::Execute(p)) => *p,
        Err(Refusal::RoleNotAllowed) => return Err(Refusal::RoleNotAllowed.into()),
        _ => return Err(Refusal::StateChanged.into()),
    };
    if again.step != plan.step || again.advice != plan.advice {
        return Err(Refusal::StateChanged.into());
    }
    match again.step {
        // `install` vuelve a verificar la firma y cada archivo que copia.
        Step::Repair(r) => install(&r.package, &r.before.root, &r.key, InstallMode::Repair)
            .map(|r| Done::Repaired(Box::new(r))),
        Step::CleanTemporaries => clean().map(Done::Cleaned),
    }
}

#[cfg(test)]
mod tests;
