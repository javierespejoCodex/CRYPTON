//! Guardian sobre un almacén real (ADR-0024).

use std::path::PathBuf;

use crypton_api::guardian::{
    advise, observe, subjects, Cause, Evidence, SessionInfo, Snapshot, Trend,
};
use crypton_api::portable::{MediumIssues, MediumReport, SignatureCheck, Startup};
use crypton_api::{storage_health, Crypton, Profile, RevocationReason, Role};
use crypton_testkit::{credential, tempdir};

const ADMIN: &str = "trampa-credencial-1";
const OTHER: &str = "trampa-credencial-2";

/// ST-34: con nombres trampa en cuentas, identidades, carpetas y archivos,
/// ninguno llega a lo que Guardian observa ni a lo que recomienda.
#[test]
fn st34_no_name_reaches_guardian() {
    let dir = tempdir().unwrap();
    let home = dir.path().join("trampa-carpeta");
    let cred = credential(ADMIN);
    let mut c = Crypton::init(&home, Profile::Minimal, &cred).unwrap();
    let own = c.create_identity(&cred, "trampa-propia").unwrap();
    c.add_account(&cred, "trampa-cuenta", Role::User, &credential(OTHER))
        .unwrap();

    // Una autoridad que acaba revocada.
    let home2 = dir.path().join("trampa-otra");
    let mut other = Crypton::init(&home2, Profile::Minimal, &cred).unwrap();
    let ca = other.create_identity(&cred, "trampa-autoridad").unwrap();
    let doc = other.export_identity("trampa-autoridad").unwrap();
    c.select_account(Some("admin")).unwrap();
    c.import_contact(&cred, &doc).unwrap();
    c.add_revocation_authority(&cred, "trampa-autoridad")
        .unwrap();
    let record = other
        .revoke_identity(&cred, "trampa-autoridad", RevocationReason::Compromised)
        .unwrap();
    c.import_revocation(&record).unwrap();

    // Una cuenta bloqueada, un temporal y la identidad propia revocada.
    c.select_account(Some("trampa-cuenta")).unwrap();
    for _ in 0..3 {
        assert!(c.create_identity(&credential("trampa-falsa"), "x").is_err());
    }
    // El primer bloqueo dura dos segundos, y un equipo lento tarda más en llegar
    // a observarlo: se alarga el que ha quedado guardado.
    let state = home.join("auth-state.json");
    assert!(std::fs::read_to_string(&state)
        .unwrap()
        .contains("trampa-cuenta"));
    std::fs::write(
        &state,
        r#"{"accounts":{"trampa-cuenta":{"failed_attempts":3,"locked_until_unix":4102444800}}}"#,
    )
    .unwrap();
    c.select_account(Some("admin")).unwrap();
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
    std::fs::File::create(home.join(".crypton-trampa.tmp"))
        .unwrap()
        .set_modified(old)
        .unwrap();
    std::fs::write(home.join("events.log"), "trampa\n").unwrap();
    c.revoke_identity(&cred, "trampa-propia", RevocationReason::Retired)
        .unwrap();

    let files = || vec!["trampa/archivo.txt".to_owned()];
    let startup = Startup::Blocked(MediumReport {
        root: PathBuf::from("trampa-medio"),
        version: None,
        floor: None,
        signature: SignatureCheck::Invalid,
        files_checked: 3,
        problems: files(),
        warnings: files(),
        issues: MediumIssues {
            altered: files(),
            missing: files(),
            unexpected: files(),
            leftovers: files(),
            ..Default::default()
        },
    });
    let evidence = observe(&Snapshot {
        startup: &startup,
        platform_declared: false,
        keystore: Some(c.health()),
        storage: storage_health(&home),
        trend: Trend::default(),
        session: Some(SessionInfo {
            role: Role::Admin,
            key_file: false,
            diagnosed: false,
            conversations_damaged: 0,
            groups_damaged: false,
        }),
    });
    for expected in [
        Evidence::FilesAltered { count: 1 },
        Evidence::AccountsLocked { count: 1 },
        Evidence::AuthoritiesRevoked { count: 1 },
        Evidence::LeftoverTemps { count: 1 },
        Evidence::LogUnreadable { count: 1 },
        Evidence::NoActiveIdentity,
        Evidence::SingleAdmin,
    ] {
        assert!(evidence.contains(&expected), "{expected:?}: {evidence:?}");
    }

    let advice = advise(&evidence);
    let mut seen = format!(
        "{:?} {:?} {evidence:?} {advice:?}",
        c.health(),
        storage_health(&home)
    );
    for a in &advice {
        seen += a.cause.text();
        seen += a.action.text();
        for e in &a.evidence {
            seen += &e.text();
            seen += e.code();
        }
    }
    let seen = seen.to_lowercase();
    for secret in [
        "trampa".to_owned(),
        own.fingerprint.to_hex(),
        ca.fingerprint.to_hex(),
        own.fingerprint.display_short().to_lowercase(),
        ca.fingerprint.display_short().to_lowercase(),
    ] {
        assert!(!seen.contains(&secret), "{secret} en {seen}");
    }

    // La interfaz sí puede decir de qué se trata: lo toma del núcleo.
    let accounts = c.accounts();
    let revocation = c.revocation_status();
    let names = |e| subjects(e, &startup, &accounts, Some(&revocation));
    assert_eq!(
        names(Evidence::AccountsLocked { count: 1 }),
        ["trampa-cuenta"]
    );
    assert_eq!(
        names(Evidence::AuthoritiesRevoked { count: 1 }),
        ["trampa-autoridad"]
    );
    assert_eq!(
        names(Evidence::FilesAltered { count: 1 }),
        ["trampa/archivo.txt"]
    );
}

/// Un almacén recién creado y sano solo pide lo que falta de verdad.
#[test]
fn healthy_keystore_only_gets_reminders() {
    let dir = tempdir().unwrap();
    let cred = credential(ADMIN);
    let mut c = Crypton::init(&dir.path().join("h"), Profile::Minimal, &cred).unwrap();
    c.create_identity(&cred, "Ana").unwrap();
    assert_eq!(c.diagnose(&cred).unwrap().health.problems(), 0);
    let evidence = observe(&Snapshot {
        startup: &Startup::NotPortable,
        platform_declared: true,
        keystore: Some(c.health()),
        storage: storage_health(c.home()),
        trend: Trend::default(),
        session: Some(SessionInfo {
            role: Role::Admin,
            key_file: false,
            diagnosed: true,
            conversations_damaged: 0,
            groups_damaged: false,
        }),
    });
    assert_eq!(evidence, [Evidence::BackupNever, Evidence::SingleAdmin]);
    let advice = advise(&evidence);
    assert_eq!(advice.len(), 1);
    assert_eq!(advice[0].cause, Cause::DataAtRisk);
}
