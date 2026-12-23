//! `crypton guardian`: qué pasa, qué puede hacer CRYPTON y hacerlo tras
//! confirmar. Aquí solo se pregunta y se enseña; decide el motor de Guardian.

use std::path::PathBuf;

use clap::Subcommand;
use crypton_api::guardian::{
    self, Action, ActionClass, Advice, Done, Plan, SessionInfo, Severity, Snapshot, Sources, Trend,
};
use crypton_api::portable::{self, Startup};
use crypton_api::{
    storage_health, AccountSummary, Crypton, DiagnosticReport, Error, KeystoreHealth, PlatformInfo,
    RevocationStatus, StorageHealth,
};

use crate::{freshness_text, medium_summary, print_medium, trusted_key, Ctx};

#[derive(Subcommand, Debug)]
pub(crate) enum GuardianCmd {
    /// Estado de los componentes y recomendaciones. No pide credencial ni usa claves.
    Status {
        /// Clave pública de publicación (hex), obtenida por un canal de confianza.
        #[arg(long)]
        pubkey: Option<String>,
    },
    /// Muestra lo que CRYPTON puede arreglar ahora, sin hacerlo.
    Plan {
        #[command(flatten)]
        from: From,
    },
    /// Prepara de nuevo una acción, la explica y la ejecuta si la confirmas.
    Apply {
        /// Código de la acción, tal como lo muestra `crypton guardian plan`.
        action: String,
        #[command(flatten)]
        from: From,
        /// No pide confirmación.
        #[arg(long)]
        yes: bool,
    },
}

/// Lo que elige la persona para reparar el programa.
#[derive(clap::Args, Debug)]
pub(crate) struct From {
    /// Clave pública de publicación (hex), obtenida por un canal de confianza.
    #[arg(long)]
    pub pubkey: Option<String>,
    /// Paquete firmado de la versión instalada (por defecto, la copia de
    /// recuperación del medio).
    #[arg(long, value_name = "PAQUETE")]
    pub from: Option<PathBuf>,
}

/// Lo observado en esta ejecución.
struct State {
    startup: Startup,
    keystore: Option<KeystoreHealth>,
    storage: Option<StorageHealth>,
    session: Option<SessionInfo>,
}

impl State {
    fn new(startup: Startup) -> Self {
        Self {
            startup,
            keystore: None,
            storage: None,
            session: None,
        }
    }

    /// Con el programa alterado no se abre ni se lee el almacén.
    fn observe(ctx: &Ctx, startup: Startup) -> Result<(Self, Option<Crypton>), Error> {
        let mut state = Self::new(startup);
        if matches!(state.startup, Startup::Blocked(_)) || !Crypton::exists(&ctx.home) {
            return Ok((state, None));
        }
        let c = Crypton::open(&ctx.home)?;
        state.keystore = Some(c.health());
        state.storage = storage_health(&ctx.home);
        Ok((state, Some(c)))
    }

    fn snapshot(&self) -> Snapshot<'_> {
        Snapshot {
            startup: &self.startup,
            platform_declared: PlatformInfo::detect().declared,
            keystore: self.keystore,
            storage: self.storage,
            trend: Trend::default(),
            session: self.session,
        }
    }

    fn advice(&self) -> Vec<Advice> {
        guardian::advise(&guardian::observe(&self.snapshot()))
    }

    /// Autentica la cuenta: borrar temporales depende de su rol.
    fn sign_in(&mut self, ctx: &Ctx) -> Result<(), Error> {
        let c = ctx.open()?;
        let me = c.authenticate(&ctx.credential_for(&c)?)?;
        self.session = Some(SessionInfo {
            role: me.role,
            key_file: me.key_file,
            diagnosed: true,
            conversations_damaged: 0,
            groups_damaged: false,
        });
        Ok(())
    }

    fn plan(&self, action: Action, from: Sources<'_>) -> Result<Plan, Error> {
        guardian::plan(action, &self.snapshot(), from).map_err(Error::from)
    }
}

pub(crate) fn run(ctx: &Ctx, cmd: GuardianCmd) -> Result<(), Error> {
    match cmd {
        GuardianCmd::Status { pubkey } => status(ctx, pubkey.as_deref()),
        GuardianCmd::Plan { from } => {
            let key = trusted_key(from.pubkey.as_deref(), false)?;
            let startup = portable::startup_check_with(key.as_ref())?;
            let (mut state, _) = State::observe(ctx, startup)?;
            let actions: Vec<Action> = state
                .advice()
                .iter()
                .map(|a| a.action)
                .filter(|a| a.class() == ActionClass::Software)
                .collect();
            if actions.is_empty() {
                println!("No hay nada que CRYPTON pueda arreglar por sí mismo. Ver `crypton guardian status`.");
                return Ok(());
            }
            if actions.contains(&Action::CleanTemporaries) {
                state.sign_in(ctx)?;
            }
            for action in actions {
                println!("Acción: {}", action.code());
                match state.plan(action, sources(key.as_ref(), &from)) {
                    Ok(p) => {
                        explain(&p);
                        println!("Para hacerlo: crypton guardian apply {}", action.code());
                    }
                    Err(e) => println!("No se puede hacer: {e}"),
                }
            }
            println!("No se ha cambiado nada.");
            Ok(())
        }
        GuardianCmd::Apply { action, from, yes } => {
            let action = executable(&action)?;
            let key = trusted_key(from.pubkey.as_deref(), false)?;
            let startup = portable::startup_check_with(key.as_ref())?;
            let (mut state, _) = State::observe(ctx, startup)?;
            if action == Action::CleanTemporaries && state.keystore.is_some() {
                state.sign_in(ctx)?;
            }
            let plan = state.plan(action, sources(key.as_ref(), &from))?;
            confirm_and_execute(ctx, plan, &state, yes)
        }
    }
}

/// `crypton medium repair`: lo mismo que `apply repair_software`, también para
/// un medio distinto del que se ejecuta.
pub(crate) fn repair(
    ctx: &Ctx,
    root: Option<PathBuf>,
    from: &From,
    yes: bool,
) -> Result<(), Error> {
    let key = trusted_key(from.pubkey.as_deref(), true)?.expect("clave exigida");
    let startup = match root {
        Some(root) => blocked_unless_trusted(portable::verify_medium(&root, Some(&key))?),
        None => portable::startup_check_with(Some(&key))?,
    };
    match &startup {
        Startup::NotPortable => {
            return Err(Error::Policy(
                "no se ejecuta desde un medio CRYPTON: indica la carpeta del medio".into(),
            ))
        }
        Startup::Intact(r) => {
            print_medium(r);
            println!("El programa del medio está íntegro: no hay nada que reparar.");
            return Ok(());
        }
        Startup::Blocked(r) => print_medium(r),
    }
    let state = State::new(startup);
    let plan = state.plan(Action::RepairSoftware, sources(Some(&key), from))?;
    confirm_and_execute(ctx, plan, &state, yes)
}

fn blocked_unless_trusted(r: portable::MediumReport) -> Startup {
    if r.is_trusted() {
        Startup::Intact(r)
    } else {
        Startup::Blocked(r)
    }
}

fn sources<'a>(key: Option<&'a [u8; 32]>, from: &'a From) -> Sources<'a> {
    Sources {
        key,
        package: from.from.as_deref(),
    }
}

/// Acción que CRYPTON sabe ejecutar, por su código.
fn executable(code: &str) -> Result<Action, Error> {
    let software = |a: &Action| a.class() == ActionClass::Software;
    match Action::ALL.into_iter().find(|a| a.code() == code) {
        Some(a) if software(&a) => Ok(a),
        Some(a) => Err(Error::Policy(format!(
            "eso no lo hace CRYPTON por ti. {}",
            a.text()
        ))),
        None => Err(Error::Policy(format!(
            "acción desconocida; las posibles son: {}",
            Action::ALL
                .iter()
                .filter(|a| software(a))
                .map(|a| a.code())
                .collect::<Vec<_>>()
                .join(", ")
        ))),
    }
}

/// Causa, evidencias y qué se va a tocar.
fn explain(plan: &Plan) {
    let a = plan.advice();
    println!("  Causa: {}", a.cause.text());
    for e in &a.evidence {
        println!("  Evidencia: {} [{}]", e.text(), e.code());
    }
    match plan.package() {
        Some((package, version)) => {
            println!(
                "  Se reinstalará la versión {} desde {}.",
                version.map(|v| v.to_string()).unwrap_or_default(),
                package.display()
            );
            println!("  No se tocan: {}/.", portable::DATA_DIRS.join("/, "));
        }
        None => println!(
            "  Se borrarán solo restos de operaciones interrumpidas de CRYPTON. No se pueden recuperar."
        ),
    }
}

fn confirm_and_execute(ctx: &Ctx, plan: Plan, state: &State, yes: bool) -> Result<(), Error> {
    explain(&plan);
    ctx.confirm("¿Hacerlo?", yes)?;
    match guardian::execute(plan, &state.snapshot(), &ctx.home)? {
        Done::Repaired(r) => {
            println!("Reinstalada la versión {}.", r.installed);
            if !r.recovery_saved {
                println!("aviso: no se pudo guardar la copia de recuperación en recovery/");
            }
            print_medium(&r.after);
        }
        Done::Cleaned(n) => println!("Archivos temporales borrados: {n}."),
    }
    Ok(())
}

/// Sin credencial no se nombra a nadie: solo cantidades.
fn status(ctx: &Ctx, pubkey: Option<&str>) -> Result<(), Error> {
    let key = trusted_key(pubkey, false)?;
    let (state, c) = State::observe(ctx, portable::startup_check_with(key.as_ref())?)?;
    println!(
        "Software: {}",
        match &state.startup {
            Startup::NotPortable => "instalación local, sin manifiesto que comprobar".into(),
            Startup::Intact(r) | Startup::Blocked(r) => medium_summary(r),
        }
    );
    match &c {
        Some(c) => {
            println!("Almacén: {}", c.home().display());
            println!("Revocación: {}", freshness_text(&c.revocation_status()));
        }
        None if matches!(state.startup, Startup::Blocked(_)) => {
            println!("Almacén: no se abre con el programa alterado");
        }
        None => println!("Almacén: sin crear"),
    }
    print_advice(&state, &[], None);
    if let Startup::Blocked(_) = state.startup {
        return Err(Error::SoftwareIntegrity(
            "el software de este medio no está íntegro".into(),
        ));
    }
    Ok(())
}

/// Recomendaciones de `crypton diagnose`, que sí ha autenticado a un operador.
pub(crate) fn print_diagnosis(c: &Crypton, d: &DiagnosticReport) -> Result<(), Error> {
    let mut state = State::new(portable::startup_check()?);
    state.keystore = Some(d.health);
    state.storage = d.storage;
    print_advice(&state, &d.accounts, Some(&c.revocation_status()));
    Ok(())
}

/// Causa, evidencia y acción de cada recomendación (HU-08).
fn print_advice(state: &State, accounts: &[AccountSummary], revocation: Option<&RevocationStatus>) {
    let advice = state.advice();
    if advice.is_empty() {
        println!("Sin problemas detectados.");
        return;
    }
    println!("Recomendaciones:");
    for a in &advice {
        let mark = match a.severity() {
            Severity::Info => "ℹ",
            Severity::Warning => "⚠",
            Severity::Error => "✖",
        };
        println!("  {mark} {}", a.cause.text());
        for e in &a.evidence {
            let names = guardian::subjects(*e, &state.startup, accounts, revocation);
            let names = match names.is_empty() {
                true => String::new(),
                false => format!(" {}", names.join(", ")),
            };
            println!("      {}{names} [{}]", e.text(), e.code());
        }
        println!("      → {}", a.action.text());
        if a.action.class() == ActionClass::Software {
            println!("        crypton guardian apply {}", a.action.code());
        }
    }
}
