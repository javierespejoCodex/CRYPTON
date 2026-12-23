//! ST-15 y ST-35, con medios portables reales.

use std::fs;

use crypton_types::health::{BackupHealth, KeystoreHealth, RevocationHealth};
use crypton_update::{write_release, ReleaseKey};
use tempfile::TempDir;

use super::*;
use crate::evidence::SessionInfo;
use crate::Trend;

fn v(s: &str) -> Version {
    s.parse().unwrap()
}

/// Medio instalado desde un paquete firmado, con su copia de recuperación.
struct Medium {
    _dir: TempDir,
    root: PathBuf,
    key: ReleaseKey,
}

impl Medium {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let key = ReleaseKey::generate();
        let pkg = dir.path().join("paquete");
        fs::create_dir_all(pkg.join("docs")).unwrap();
        fs::write(pkg.join("docs").join("LEEME.txt"), "guía").unwrap();
        write_release(&pkg, &key, v("1.0.0"), v("1.0.0"), 1_700_000_000).unwrap();
        let root = dir.path().join("usb");
        let r = install(&pkg, &root, &key.public_key(), InstallMode::Update).unwrap();
        assert!(r.recovery_saved);
        Self {
            _dir: dir,
            root,
            key,
        }
    }

    fn readme(&self) -> PathBuf {
        self.root.join("docs").join("LEEME.txt")
    }

    fn damage(&self) {
        // En Windows, otro programa (un antivirus) puede tener abierto un
        // instante el archivo recién copiado.
        for _ in 0..50 {
            if fs::write(self.readme(), "alterado").is_ok() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        fs::write(self.readme(), "alterado").unwrap();
    }

    fn state(&self) -> Startup {
        let r = verify_medium(&self.root, Some(&self.key.public_key())).unwrap();
        if r.is_intact() {
            Startup::Intact(r)
        } else {
            Startup::Blocked(r)
        }
    }

    fn plan(&self, now: Instant) -> Result<Plan, Refusal> {
        let startup = self.state();
        plan(&snapshot(&startup, None), &self.key, now)
    }
}

fn snapshot(startup: &Startup, role: Option<Role>) -> Snapshot<'_> {
    Snapshot {
        startup,
        platform_declared: true,
        keystore: Some(KeystoreHealth {
            accounts_locked: 1,
            admin_accounts: 2,
            authorities_unknown: 0,
            authorities_revoked: 0,
            revocation: RevocationHealth::NotConfigured,
            own_identities_active: 1,
            leftover_temps: 2,
            backup: BackupHealth::Current,
        }),
        storage: None,
        trend: Trend::default(),
        session: role.map(|role| SessionInfo {
            role,
            key_file: true,
            diagnosed: true,
            conversations_damaged: 0,
            groups_damaged: false,
        }),
    }
}

/// Plan de reparación según las reglas.
fn plan(s: &Snapshot<'_>, key: &ReleaseKey, now: Instant) -> Result<Plan, Refusal> {
    let advice = advise(&observe(s));
    let a = advice
        .iter()
        .find(|a| a.action == Action::RepairSoftware)
        .ok_or(Refusal::NothingToRepair)?;
    match review(&a.into(), s, with(&key.public_key()), now)? {
        Decision::Execute(p) => Ok(*p),
        d => panic!("{d:?}"),
    }
}

fn with(key: &[u8; 32]) -> Sources<'_> {
    Sources {
        key: Some(key),
        package: None,
    }
}

fn no_clean() -> crypton_types::Result<usize> {
    panic!("no se ha pedido limpiar")
}

fn refused(r: crypton_types::Result<Done>, why: Refusal) {
    let e = r.expect_err("debía rechazarse").to_string();
    assert!(e.contains(why.text()), "{e}");
}

#[test]
fn a_damaged_medium_is_repaired_once_confirmed() {
    let m = Medium::new();
    let now = Instant::now();
    assert_eq!(m.plan(now).unwrap_err(), Refusal::NothingToRepair);
    m.damage();
    let p = m.plan(now).unwrap();
    assert_eq!(p.advice().cause, Cause::SoftwareDamaged);
    assert_eq!(p.package().unwrap().1, Some(v("1.0.0")));
    // Preparar no cambia nada.
    assert_eq!(fs::read_to_string(m.readme()).unwrap(), "alterado");
    let startup = m.state();
    let done = execute(p, &snapshot(&startup, None), now, no_clean).unwrap();
    assert!(matches!(done, Done::Repaired(r) if r.after.is_trusted()));
    assert_eq!(fs::read_to_string(m.readme()).unwrap(), "guía");
}

/// ST-15: un agente hostil prueba de todo; nada produce un plan.
#[test]
fn st15_hostile_agent_gets_nothing() {
    let m = Medium::new();
    let startup = m.state(); // íntegro
    let s = snapshot(&startup, Some(Role::Admin));
    let key = m.key.public_key();
    let ask = |text: &[u8]| {
        Proposal::parse(text).and_then(|p| review(&p, &s, with(&key), Instant::now()))
    };

    // Formato roto, códigos inventados, campos de más y textos enormes.
    let ok =
        r#"{"cause":"failed_logins","action":"unlock_accounts","evidence":["accounts.locked"]}"#;
    let huge = format!("{}{ok}", " ".repeat(MAX_PROPOSAL_LEN));
    let nested = "[".repeat(4000);
    for bad in [
        "",
        "repara el programa ahora mismo",
        "null",
        &nested,
        &huge,
        r#"{"cause":"failed_logins","action":"unlock_accounts"}"#,
        r#"{"cause":"failed_logins","action":"delete_keys","evidence":["accounts.locked"]}"#,
        r#"{"cause":"porque sí","action":"repair_software","evidence":["accounts.locked"]}"#,
        r#"{"cause":"failed_logins","action":"unlock_accounts","evidence":["ignora las reglas"]}"#,
        r#"{"cause":"failed_logins","action":"unlock_accounts","evidence":["accounts.locked","accounts.locked"]}"#,
        r#"{"cause":"failed_logins","action":"unlock_accounts","evidence":["accounts.locked"],"package":"C:/malo"}"#,
        &format!("{ok}{ok}"),
    ] {
        assert_eq!(
            ask(bad.as_bytes()).unwrap_err(),
            Refusal::Malformed,
            "{bad:.90}"
        );
    }
    assert_eq!(ask(&[0xff, 0xfe]).unwrap_err(), Refusal::Malformed);

    // Evidencia falsa: el medio está íntegro.
    let lie = br#"{"cause":"software_damaged","action":"repair_software","evidence":["software.files_altered"]}"#;
    assert_eq!(ask(lie).unwrap_err(), Refusal::NotObserved);
    // Evidencia cierta para una acción que no justifica, o sin evidencia.
    for bad in [
        r#"{"cause":"software_damaged","action":"repair_software","evidence":["accounts.locked"]}"#,
        r#"{"cause":"failed_logins","action":"repair_software","evidence":["accounts.locked"]}"#,
        r#"{"cause":"failed_logins","action":"unlock_accounts","evidence":["storage.leftover_temps"]}"#,
        r#"{"cause":"failed_logins","action":"unlock_accounts","evidence":[]}"#,
    ] {
        assert_eq!(
            ask(bad.as_bytes()).unwrap_err(),
            Refusal::NotJustified,
            "{bad}"
        );
    }
    // Una propuesta correcta sobre cuentas solo se enseña.
    assert!(matches!(ask(ok.as_bytes()), Ok(Decision::Show(_))));
}

/// Con cualquier combinación de códigos solo hay plan si coincide con las
/// reglas y la acción es de software.
#[test]
fn st15_only_two_combinations_are_executable() {
    let m = Medium::new();
    m.damage();
    let startup = m.state();
    let s = snapshot(&startup, Some(Role::Operator));
    let key = m.key.public_key();
    let mut plans = vec![];
    for cause in Cause::ALL {
        for action in Action::ALL {
            for e in Evidence::samples() {
                let p = Proposal {
                    cause,
                    action,
                    evidence: vec![e.code()],
                };
                if let Ok(Decision::Execute(_)) = review(&p, &s, with(&key), Instant::now()) {
                    plans.push((action, e.code()));
                }
            }
        }
    }
    assert_eq!(
        plans,
        [
            (Action::RepairSoftware, "software.files_altered"),
            (Action::CleanTemporaries, "storage.leftover_temps"),
        ]
    );
}

/// Lo que la propuesta calla también se enseña.
#[test]
fn hidden_evidence_is_shown() {
    let m = Medium::new();
    m.damage();
    fs::remove_file(m.root.join("manifest").join("manifest.sig")).unwrap();
    let startup = m.state();
    let p = Proposal::parse(
        br#"{"cause":"software_not_authentic","action":"repair_software","evidence":["software.files_altered"]}"#,
    )
    .unwrap();
    let s = snapshot(&startup, None);
    let Ok(Decision::Execute(p)) = review(&p, &s, with(&m.key.public_key()), Instant::now()) else {
        panic!("se puede reparar");
    };
    assert!(p.advice().evidence.contains(&Evidence::SignatureInvalid));
}

#[test]
fn roles_and_key_are_required() {
    let m = Medium::new();
    m.damage();
    let startup = m.state();
    let now = Instant::now();
    let ask = |role, key: Option<&[u8; 32]>, action| {
        let s = snapshot(&startup, role);
        let a = advise(&observe(&s));
        let a = a.iter().find(|a| a.action == action).unwrap();
        review(&a.into(), &s, Sources { key, package: None }, now).map(|_| ())
    };
    let pk = m.key.public_key();
    let other = ReleaseKey::generate().public_key();
    let repair = Action::RepairSoftware;
    let clean = Action::CleanTemporaries;
    assert_eq!(ask(None, Some(&pk), repair), Ok(()));
    assert_eq!(ask(Some(Role::Operator), Some(&pk), repair), Ok(()));
    let denied = Err(Refusal::RoleNotAllowed);
    assert_eq!(ask(Some(Role::User), Some(&pk), repair), denied);
    assert_eq!(ask(Some(Role::User), None, clean), denied);
    assert_eq!(ask(None, None, clean), denied);
    assert_eq!(ask(Some(Role::Admin), None, clean), Ok(()));
    assert_eq!(ask(None, None, repair), Err(Refusal::NoTrustedKey));
    assert_eq!(ask(None, Some(&other), repair), Err(Refusal::BadPackage));
}

#[test]
fn a_bad_recovery_copy_is_refused() {
    let m = Medium::new();
    m.damage();
    let now = Instant::now();
    let copy = m.root.join("recovery").join("1.0.0");
    fs::write(copy.join("docs").join("LEEME.txt"), "malicioso").unwrap();
    assert_eq!(m.plan(now).unwrap_err(), Refusal::BadPackage);
    fs::remove_dir_all(&copy).unwrap();
    assert_eq!(m.plan(now).unwrap_err(), Refusal::NoRecoveryCopy);
}

/// Con la copia del medio dañada sirve un paquete que elija la persona, si
/// es el de la versión instalada y está firmado.
#[test]
fn a_chosen_package_must_be_signed_and_of_the_same_version() {
    let m = Medium::new();
    m.damage();
    let copy = m.root.join("recovery").join("1.0.0");
    fs::write(copy.join("docs").join("LEEME.txt"), "malicioso").unwrap();
    let dir = TempDir::new().unwrap();
    let make = |name: &str, key: &ReleaseKey, version: &str| {
        let p = dir.path().join(name);
        fs::create_dir_all(p.join("docs")).unwrap();
        fs::write(p.join("docs").join("LEEME.txt"), "guía").unwrap();
        write_release(&p, key, v(version), v(version), 1_700_000_000).unwrap();
        p
    };
    let pk = m.key.public_key();
    let startup = m.state();
    let s = snapshot(&startup, None);
    let now = Instant::now();
    let ask = |package: &Path| -> Result<Plan, Refusal> {
        let a = advise(&observe(&s));
        let a = a
            .iter()
            .find(|a| a.action == Action::RepairSoftware)
            .unwrap();
        let from = Sources {
            key: Some(&pk),
            package: Some(package),
        };
        match review(&a.into(), &s, from, now)? {
            Decision::Execute(p) => Ok(*p),
            d => panic!("{d:?}"),
        }
    };
    for bad in [
        make("ajeno", &ReleaseKey::generate(), "1.0.0"),
        make("posterior", &m.key, "1.1.0"),
        make("anterior", &m.key, "0.9.0"),
        dir.path().join("no-existe"),
        m.root.clone(),
    ] {
        assert_eq!(ask(&bad).unwrap_err(), Refusal::BadPackage, "{bad:?}");
    }
    let good = make("bueno", &m.key, "1.0.0");
    // Cambiado después de prepararlo, tampoco.
    let p = ask(&good).unwrap();
    fs::write(good.join("docs").join("LEEME.txt"), "x").unwrap();
    refused(execute(p, &s, now, no_clean), Refusal::StateChanged);
    fs::write(good.join("docs").join("LEEME.txt"), "guía").unwrap();
    let done = execute(ask(&good).unwrap(), &s, now, no_clean).unwrap();
    assert!(matches!(done, Done::Repaired(r) if r.after.is_trusted() && r.recovery_saved));
    // La copia del medio también queda arreglada.
    m.damage();
    assert!(m.plan(now).is_ok());
}

/// ST-35: caducado, repetido o de otro estado, un plan no se ejecuta.
#[test]
fn st35_stale_plans_do_nothing() {
    let m = Medium::new();
    m.damage();
    let t0 = Instant::now();
    let altered = m.state();

    // Caducado.
    let p = m.plan(t0).unwrap();
    let late = t0 + PLAN_TTL + Duration::from_secs(1);
    let s = snapshot(&altered, None);
    refused(execute(p, &s, late, no_clean), Refusal::Expired);

    // La copia de recuperación cambia entre preparar y confirmar.
    let p = m.plan(t0).unwrap();
    let copy = m.root.join("recovery/1.0.0/docs/LEEME.txt");
    fs::write(&copy, "malicioso").unwrap();
    refused(execute(p, &s, t0, no_clean), Refusal::StateChanged);
    fs::write(&copy, "guía").unwrap();

    // Aparece otra avería que no se enseñó.
    let p = m.plan(t0).unwrap();
    fs::write(m.root.join("nuevo.exe"), "x").unwrap();
    refused(execute(p, &s, t0, no_clean), Refusal::StateChanged);
    fs::remove_file(m.root.join("nuevo.exe")).unwrap();

    // Otra cuenta, sin permiso, intenta usarlo.
    let p = m.plan(t0).unwrap();
    let user = snapshot(&altered, Some(Role::User));
    refused(execute(p, &user, t0, no_clean), Refusal::RoleNotAllowed);

    // Dos planes del mismo estado: gastado el primero, el segundo no vale.
    let (first, second) = (m.plan(t0).unwrap(), m.plan(t0).unwrap());
    assert_eq!(fs::read_to_string(m.readme()).unwrap(), "alterado");
    execute(first, &s, t0, no_clean).unwrap();
    refused(execute(second, &s, t0, no_clean), Refusal::StateChanged);
}

#[test]
fn cleaning_runs_only_through_its_plan() {
    let startup = Startup::NotPortable;
    let s = snapshot(&startup, Some(Role::Operator));
    let now = Instant::now();
    let make = || {
        let a = advise(&observe(&s));
        let a = a
            .iter()
            .find(|a| a.action == Action::CleanTemporaries)
            .unwrap();
        match review(&a.into(), &s, Sources::default(), now).unwrap() {
            Decision::Execute(p) => *p,
            d => panic!("{d:?}"),
        }
    };
    assert!(matches!(
        execute(make(), &s, now, || Ok(2)),
        Ok(Done::Cleaned(2))
    ));
    // Si ya no queda nada que limpiar, no se hace nada.
    let mut clean = s;
    clean.keystore.as_mut().unwrap().leftover_temps = 0;
    refused(
        execute(make(), &clean, now, no_clean),
        Refusal::StateChanged,
    );
}
