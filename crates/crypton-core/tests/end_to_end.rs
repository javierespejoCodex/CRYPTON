//! Pruebas de integración de extremo a extremo (IT, ST) sobre `crypton-core`.
//! Cubren los criterios de aceptación mínimos del prototipo (memoria técnica §15).

use std::fs;
use std::path::{Path, PathBuf};

use crypton_core::{
    Crypton, EncryptChoices, Error, Profile, Progress, RevocationReason, Role, SignatureStatus,
};
use crypton_testkit::{credential, dir_contains, sample_data, tempdir, TempDir, PLAINTEXT_MARKER};

const ALICE_CRED: &str = "alice-credencial-1";
const BOB_CRED: &str = "bob-credencial-22";

struct User {
    _dir: TempDir,
    home: PathBuf,
    work: PathBuf,
    cred: &'static str,
    c: Crypton,
}

impl User {
    fn new(name: &str, cred: &'static str) -> Self {
        let dir = tempdir().unwrap();
        let home = dir.path().join("home");
        let work = dir.path().join("work");
        fs::create_dir_all(&work).unwrap();
        let mut c = Crypton::init(&home, Profile::Minimal, &credential(cred)).unwrap();
        c.create_identity(&credential(cred), name).unwrap();
        Self {
            _dir: dir,
            home,
            work,
            cred,
            c,
        }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.work.join(name)
    }

    fn encrypt(&self, input: &Path, output: &Path, to: &[&str]) -> Result<(), Error> {
        let to: Vec<String> = to.iter().map(|s| s.to_string()).collect();
        self.c
            .encrypt_file(&credential(self.cred), input, output, &to, None, false)
            .map(|_| ())
    }

    fn decrypt(&self, input: &Path, output: &Path) -> Result<Vec<u8>, Error> {
        self.c
            .decrypt_file(&credential(self.cred), input, output, false)?;
        Ok(fs::read(output).unwrap())
    }

    fn export(&self, selector: &str) -> String {
        self.c.export_identity(selector).unwrap()
    }
}

fn no_temp_leftovers(dir: &Path) {
    let left: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(".crypton-"))
        .collect();
    assert!(left.is_empty(), "temporales sin borrar: {left:?}");
}

/// Alice y Bob intercambian identidades; Alice cifra para ambos.
fn exchange() -> (User, User, PathBuf, Vec<u8>) {
    let mut alice = User::new("Alice", ALICE_CRED);
    let mut bob = User::new("Bob", BOB_CRED);
    alice
        .c
        .import_contact(&credential(alice.cred), &bob.export("Bob"))
        .unwrap();
    bob.c
        .import_contact(&credential(bob.cred), &alice.export("Alice"))
        .unwrap();

    let data = sample_data(200_000, 42); // varios bloques de 16 KiB
    let plain = alice.file("informe.pdf");
    fs::write(&plain, &data).unwrap();
    let ct = alice.file("informe.pdf.crp");
    alice.encrypt(&plain, &ct, &["Bob", "Alice"]).unwrap();
    let shared = bob.file("informe.pdf.crp");
    fs::copy(&ct, &shared).unwrap(); // transporte offline (RF-06)
    (alice, bob, shared, data)
}

#[test]
fn acceptance_1_encrypt_decrypt_without_loss() {
    let (alice, bob, ct, data) = exchange();
    assert_eq!(bob.decrypt(&ct, &bob.file("informe.pdf")).unwrap(), data);
    assert_eq!(
        alice
            .decrypt(&alice.file("informe.pdf.crp"), &alice.file("copia.pdf"))
            .unwrap(),
        data
    );

    let v = bob.c.verify_file(&credential(BOB_CRED), &ct).unwrap();
    assert_eq!(v.plaintext_len, data.len() as u64);
    assert_eq!(v.recipient.name, "Bob");
}

#[test]
fn empty_file_roundtrip() {
    let alice = User::new("Alice", ALICE_CRED);
    let p = alice.file("vacio.txt");
    fs::write(&p, b"").unwrap();
    alice
        .encrypt(&p, &alice.file("vacio.crp"), &["Alice"])
        .unwrap();
    assert_eq!(
        alice
            .decrypt(&alice.file("vacio.crp"), &alice.file("vacio.out"))
            .unwrap(),
        b""
    );
}

#[test]
fn acceptance_2_tampering_rejected_and_nothing_written() {
    let (_alice, bob, ct, _) = exchange();
    let mut bytes = fs::read(&ct).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x01;
    let bad = bob.file("alterado.crp");
    fs::write(&bad, &bytes).unwrap();

    let out = bob.file("alterado.pdf");
    let err = bob.decrypt(&bad, &out).unwrap_err();
    assert!(matches!(err, Error::IntegrityFailure), "{err}");
    assert!(!out.exists(), "no debe quedar contenido parcial");
    no_temp_leftovers(&bob.work);
    assert!(bob.c.verify_file(&credential(BOB_CRED), &bad).is_err());

    // Truncado en un límite de bloque.
    let bytes = fs::read(&ct).unwrap();
    let hdr = 16 + 2 * 96 + 16 + 4 + 32;
    fs::write(&bad, &bytes[..hdr + 16 * 1024 + 16]).unwrap();
    assert!(bob.decrypt(&bad, &out).is_err());
    assert!(!out.exists());
    no_temp_leftovers(&bob.work);
}

#[test]
fn acceptance_3_wrong_credential_and_lockout() {
    let (_alice, bob, ct, _) = exchange();
    let out = bob.file("x.pdf");
    let wrong = credential("no-es-la-buena");
    for _ in 0..3 {
        let e = bob.c.decrypt_file(&wrong, &ct, &out, false).unwrap_err();
        assert!(matches!(e, Error::AuthenticationFailed));
        assert!(!e.to_string().contains("no-es-la-buena"));
    }
    // ST-02: bloqueo aunque ahora la credencial sea correcta.
    let e = bob
        .c
        .decrypt_file(&credential(BOB_CRED), &ct, &out, false)
        .unwrap_err();
    assert!(matches!(e, Error::Locked { .. }), "{e}");
    assert!(!out.exists());
}

#[test]
fn acceptance_4_no_secrets_on_disk_or_logs() {
    let (alice, bob, ct, _) = exchange();
    bob.decrypt(&ct, &bob.file("informe.pdf")).unwrap();
    let _ = bob.c.decrypt_file(
        &credential("credencial-erronea"),
        &ct,
        &bob.file("y"),
        false,
    );
    // ST-03 / ST-10: ni credenciales ni contenido en claro en el directorio de datos.
    for (home, cred) in [(&alice.home, ALICE_CRED), (&bob.home, BOB_CRED)] {
        assert!(
            dir_contains(home, cred.as_bytes()).is_empty(),
            "credencial en disco"
        );
        assert!(dir_contains(home, b"credencial-erronea").is_empty());
        assert!(
            dir_contains(home, PLAINTEXT_MARKER).is_empty(),
            "plaintext en disco"
        );
    }
    // El contenedor tampoco contiene el claro.
    assert!(dir_contains(&alice.work, PLAINTEXT_MARKER)
        .iter()
        .all(|p| !p.to_string_lossy().ends_with(".crp")));
    // Hay registro de eventos y no contiene rutas ni nombres de archivo.
    let log = fs::read_to_string(bob.c.event_log_path()).unwrap();
    assert!(log.contains("\"op\":\"decrypt\""));
    assert!(!log.contains("informe"));
}

#[test]
fn acceptance_5_malformed_and_unsupported_detected() {
    let (_alice, bob, ct, _) = exchange();
    let out = bob.file("z.pdf");
    let bad = bob.file("bad.crp");

    let mut b = fs::read(&ct).unwrap();
    b[4] = 7; // versión mayor desconocida
    fs::write(&bad, &b).unwrap();
    assert!(matches!(
        bob.decrypt(&bad, &out),
        Err(Error::UnsupportedVersion { major: 7, .. })
    ));
    assert!(matches!(
        Crypton::inspect_file(&bad, None),
        Err(Error::UnsupportedVersion { .. })
    ));

    fs::write(&bad, b"esto no es un contenedor").unwrap();
    assert!(matches!(bob.decrypt(&bad, &out), Err(Error::Malformed(_))));
    assert!(!out.exists());
}

#[test]
fn not_a_recipient() {
    let (_alice, _bob, ct, _) = exchange();
    let carol = User::new("Carol", "carol-credencial");
    let local = carol.file("c.crp");
    fs::copy(&ct, &local).unwrap();
    let out = carol.file("c.pdf");
    assert!(matches!(
        carol.decrypt(&local, &out),
        Err(Error::NotRecipient)
    ));
    assert!(!out.exists());
    no_temp_leftovers(&carol.work);
}

#[test]
fn st01_copied_home_without_credential_is_useless() {
    let (_alice, bob, ct, _) = exchange();
    // El atacante copia el directorio de datos completo de Bob.
    let stolen = tempdir().unwrap();
    for e in fs::read_dir(&bob.home).unwrap().flatten() {
        fs::copy(e.path(), stolen.path().join(e.file_name())).unwrap();
    }
    let thief = Crypton::open(stolen.path()).unwrap();
    for guess in ["12345678", "password", "bob"] {
        assert!(thief
            .decrypt_file(&credential(guess), &ct, &stolen.path().join("o"), false)
            .is_err());
    }
}

#[test]
fn inspect_shows_public_metadata_only() {
    let (_alice, bob, ct, _) = exchange();
    let r = Crypton::inspect_file(&ct, Some(&bob.c)).unwrap();
    assert_eq!(r.info.version, (1, 0));
    assert_eq!(r.info.recipient_entries, 2);
    // Ni siquiera uno de los destinatarios ve para quién es sin su clave.
    assert!(r.info.anonymous && r.recipients.is_empty());
    // Sin keystore también funciona.
    assert!(Crypton::inspect_file(&ct, None).is_ok());
}

#[test]
fn recipient_count_can_be_hidden() {
    let (alice, bob, _, _) = exchange();
    let p = alice.file("oculto.txt");
    fs::write(&p, b"hola").unwrap();
    let ct = alice.file("oculto.crp");
    alice
        .c
        .encrypt_file_with(
            &credential(alice.cred),
            &p,
            &ct,
            &["Bob".into()],
            EncryptChoices {
                hide_recipient_count: true,
                ..EncryptChoices::default()
            },
        )
        .unwrap();
    let r = Crypton::inspect_file(&ct, None).unwrap();
    assert_eq!(r.info.recipient_entries, 4);
    bob.decrypt(&ct, &bob.file("oculto.txt")).unwrap();
    assert_eq!(fs::read(bob.file("oculto.txt")).unwrap(), b"hola");
}

#[test]
fn post_quantum_containers_end_to_end() {
    let (mut alice, bob, _, _) = exchange();
    let p = alice.file("futuro.txt");
    fs::write(&p, b"secreto a largo plazo").unwrap();
    let hybrid = |sign_as| EncryptChoices {
        sign_as,
        hybrid: true,
        ..EncryptChoices::default()
    };
    let ct = alice.file("futuro.crp");
    let r = alice
        .c
        .encrypt_file_with(
            &credential(alice.cred),
            &p,
            &ct,
            &["Bob".into()],
            hybrid(Some("Alice")),
        )
        .unwrap();
    assert!(r.hybrid);
    assert_eq!(Crypton::inspect_file(&ct, None).unwrap().info.suite, 2);
    let v = bob.c.verify_file(&credential(BOB_CRED), &ct).unwrap();
    assert!(v.signature.is_trusted(), "{:?}", v.signature);
    assert_eq!(
        bob.decrypt(&ct, &bob.file("futuro.txt")).unwrap(),
        b"secreto a largo plazo"
    );

    // Un contacto anterior (v0) recibe contenedores clásicos, pero no se
    // degrada en silencio la protección pedida.
    let old = crypton_identity::IdentityKeys::generate_v0();
    let doc = crypton_identity::IdentityDocument::issue(&old, "Carol", 1).unwrap();
    let id = alice
        .c
        .import_contact(
            &credential(alice.cred),
            &serde_json::to_string(&doc).unwrap(),
        )
        .unwrap();
    assert!(!id.hybrid);
    let ct = alice.file("mezcla.crp");
    let to = ["Bob".to_owned(), "Carol".to_owned()];
    match alice
        .c
        .encrypt_file_with(&credential(alice.cred), &p, &ct, &to, hybrid(None))
    {
        Err(Error::Policy(m)) => assert!(m.contains("Carol") && !m.contains("Bob"), "{m}"),
        other => panic!("{other:?}"),
    }
    assert!(!ct.exists());
    alice.encrypt(&p, &ct, &["Bob", "Carol"]).unwrap();
}

#[test]
fn st13_revoked_identity_cannot_operate() {
    let (alice, mut bob, ct, _) = exchange();
    let mut alice = alice;
    let record = bob
        .c
        .revoke_identity(&credential(BOB_CRED), "Bob", RevocationReason::Compromised)
        .unwrap();

    // Bob ya no puede descifrar con su identidad revocada.
    assert!(matches!(
        bob.decrypt(&ct, &bob.file("r.pdf")),
        Err(Error::NotRecipient)
    ));
    // Revocar dos veces: estado absorbente.
    assert!(bob
        .c
        .revoke_identity(&credential(BOB_CRED), "Bob", RevocationReason::Retired)
        .is_err());

    // Alice recibe el registro (offline) y deja de poder cifrar para Bob.
    let id = alice.c.import_revocation(&record).unwrap().identity;
    assert!(!id.trust.is_active());
    let p = alice.file("nuevo.txt");
    fs::write(&p, b"hola").unwrap();
    assert!(matches!(
        alice.encrypt(&p, &alice.file("nuevo.crp"), &["Bob"]),
        Err(Error::IdentityRevoked(_))
    ));
    assert!(!alice.file("nuevo.crp").exists());

    // Reimportar el documento de Bob no lo reactiva.
    let doc = bob.export("Bob");
    assert!(matches!(
        alice.c.import_contact(&credential(alice.cred), &doc),
        Err(Error::IdentityRevoked(_))
    ));

    // Bob se reaprovisiona con una identidad nueva y distinta.
    let nueva = bob.c.create_identity(&credential(BOB_CRED), "Bob").unwrap();
    assert!(nueva.trust.is_active());
    alice
        .c
        .import_contact(
            &credential(alice.cred),
            &bob.export(&nueva.fingerprint.to_hex()),
        )
        .unwrap();
    assert!(matches!(
        alice.c.resolve("Bob"),
        Err(Error::AmbiguousIdentity(_))
    ));
    alice
        .encrypt(
            &p,
            &alice.file("nuevo.crp"),
            &[&nueva.fingerprint.to_hex()[..16]],
        )
        .unwrap();
}

#[test]
fn forged_revocation_rejected() {
    let (mut alice, bob, _, _) = exchange();
    // Mallory firma una revocación con su propia clave y la hace pasar por la de Bob.
    let mut mallory = User::new("Mallory", "mallory-credencial");
    let own = mallory
        .c
        .revoke_identity(
            &credential("mallory-credencial"),
            "Mallory",
            RevocationReason::Compromised,
        )
        .unwrap();
    let mut rec: serde_json::Value = serde_json::from_str(&own).unwrap();
    let bob_fp = bob.c.resolve("Bob").unwrap().fingerprint.to_hex();
    rec["fingerprint"] = bob_fp.into();
    assert!(alice.c.import_revocation(&rec.to_string()).is_err());
    assert!(alice.c.resolve("Bob").unwrap().trust.is_active());
}

#[test]
fn tampered_identity_document_rejected() {
    let alice = User::new("Alice", ALICE_CRED);
    let mut bob = User::new("Bob", BOB_CRED);
    let mut doc: serde_json::Value = serde_json::from_str(&alice.export("Alice")).unwrap();
    doc["name"] = "Alicia (verificada)".into();
    assert!(matches!(
        bob.c
            .import_contact(&credential(bob.cred), &doc.to_string()),
        Err(Error::InvalidDocument(_))
    ));
}

#[test]
fn backup_and_restore() {
    let (_alice, bob, ct, data) = exchange();
    let backup = bob.file("bob.backup.json");
    bob.c.backup(&credential(BOB_CRED), &backup, false).unwrap();
    assert!(dir_contains(&bob.work, BOB_CRED.as_bytes()).is_empty());

    let new_home = tempdir().unwrap();
    let home = new_home.path().join("h");
    assert!(Crypton::restore(&home, &backup, None, &credential("otra-credencial"), None).is_err());
    assert!(!Crypton::exists(&home));
    let restored = Crypton::restore(&home, &backup, None, &credential(BOB_CRED), None).unwrap();
    let out = new_home.path().join("out.pdf");
    restored
        .decrypt_file(&credential(BOB_CRED), &ct, &out, false)
        .unwrap();
    assert_eq!(fs::read(&out).unwrap(), data);
}

#[test]
fn output_not_overwritten_without_force() {
    let (_alice, bob, ct, data) = exchange();
    let out = bob.file("existente.pdf");
    fs::write(&out, b"no tocar").unwrap();
    assert!(matches!(
        bob.decrypt(&ct, &out),
        Err(Error::OutputExists(_))
    ));
    assert_eq!(fs::read(&out).unwrap(), b"no tocar");
    bob.c
        .decrypt_file(&credential(BOB_CRED), &ct, &out, true)
        .unwrap();
    assert_eq!(fs::read(&out).unwrap(), data);
}

// ---- ciclo de vida de claves (RF-16, CU-15, HU-11) -------------------------

#[test]
fn credential_change_keeps_identities_and_data() {
    let (_alice, mut bob, ct, data) = exchange();
    let new = "bob-credencial-nueva";
    assert!(bob
        .c
        .change_credential(&credential(BOB_CRED), &credential(BOB_CRED))
        .is_err());
    assert!(matches!(
        bob.c
            .change_credential(&credential("equivocada-1"), &credential(new)),
        Err(Error::AuthenticationFailed)
    ));
    bob.c
        .change_credential(&credential(BOB_CRED), &credential(new))
        .unwrap();

    // La credencial antigua ya no sirve, la nueva sí, y los datos siguen accesibles.
    let out = bob.file("tras-cambio.pdf");
    assert!(matches!(
        bob.c.decrypt_file(&credential(BOB_CRED), &ct, &out, false),
        Err(Error::AuthenticationFailed)
    ));
    bob.c
        .decrypt_file(&credential(new), &ct, &out, false)
        .unwrap();
    assert_eq!(fs::read(&out).unwrap(), data);
    // Reabrir desde disco confirma que el cambio es persistente.
    let reopened = Crypton::open(&bob.home).unwrap();
    reopened.verify_file(&credential(new), &ct).unwrap();
    assert!(dir_contains(&bob.home, new.as_bytes()).is_empty());
}

#[test]
fn rotation_keeps_old_data_and_endorses_new_identity() {
    let (mut alice, mut bob, ct, data) = exchange();
    let old_fp = bob.c.resolve("Bob").unwrap().fingerprint;
    let r = bob
        .c
        .rotate_identity(&credential(BOB_CRED), "Bob", None)
        .unwrap();
    assert_eq!(r.old.successor, Some(r.new.fingerprint));
    assert_eq!(r.new.predecessor, Some(old_fp));
    assert_eq!(r.new.name, "Bob");

    // Bob sigue abriendo lo que se le cifró a la identidad antigua.
    assert_eq!(bob.decrypt(&ct, &bob.file("antiguo.pdf")).unwrap(), data);

    // Nadie puede cifrar ya hacia la antigua, ni el propio Bob.
    let p = bob.file("n.txt");
    fs::write(&p, b"x").unwrap();
    assert!(matches!(
        bob.encrypt(&p, &bob.file("n.crp"), &[&old_fp.to_hex()]),
        Err(Error::IdentityRevoked(_))
    ));

    // Alice aplica la revocación y el documento nuevo: queda avalado por el anterior.
    let rev = alice.file("bob.revocation.json");
    fs::write(&rev, &r.revocation_json).unwrap();
    alice
        .c
        .import_revocation(&fs::read_to_string(&rev).unwrap())
        .unwrap();
    let new = alice
        .c
        .import_contact(&credential(alice.cred), &r.document_json)
        .unwrap();
    assert_eq!(new.predecessor, Some(old_fp));
    let old_at_alice = alice.c.resolve(&old_fp.to_hex()).unwrap();
    assert_eq!(old_at_alice.successor, Some(new.fingerprint));
    assert!(!old_at_alice.trust.is_active());

    // Alice cifra a la nueva identidad y Bob la abre.
    let p = alice.file("nuevo.txt");
    fs::write(&p, b"para el nuevo Bob").unwrap();
    let c2 = alice.file("nuevo.crp");
    alice
        .encrypt(&p, &c2, &[&new.fingerprint.to_hex()])
        .unwrap();
    let local = bob.file("nuevo.crp");
    fs::copy(&c2, &local).unwrap();
    assert_eq!(
        bob.decrypt(&local, &bob.file("nuevo.txt")).unwrap(),
        b"para el nuevo Bob"
    );
}

#[test]
fn compromised_identity_cannot_decrypt_but_superseded_can() {
    let (_alice, mut bob, ct, _) = exchange();
    bob.c
        .rotate_identity(&credential(BOB_CRED), "Bob", Some("Bob 2"))
        .unwrap();
    assert!(bob.decrypt(&ct, &bob.file("a.pdf")).is_ok());

    let (_alice, mut bob, ct, _) = exchange();
    bob.c
        .revoke_identity(&credential(BOB_CRED), "Bob", RevocationReason::Compromised)
        .unwrap();
    assert!(matches!(
        bob.decrypt(&ct, &bob.file("b.pdf")),
        Err(Error::NotRecipient)
    ));
}

#[test]
fn revocation_certificate_recovers_from_lost_keystore() {
    let (mut alice, bob, _, _) = exchange();
    // Bob guarda un certificado anticipado fuera del equipo; su identidad sigue activa.
    let cert = bob
        .c
        .revocation_certificate(&credential(BOB_CRED), "Bob", RevocationReason::Compromised)
        .unwrap();
    assert!(bob.c.resolve("Bob").unwrap().trust.is_active());

    // Bob pierde el equipo y la credencial; distribuye el certificado.
    drop(bob);
    let id = alice.c.import_revocation(&cert).unwrap().identity;
    assert!(!id.trust.is_active());
    assert!(id.successor.is_none());
}

#[test]
fn backup_can_be_verified_without_restoring() {
    let (_alice, bob, _, _) = exchange();
    let b = bob.file("copia.json");
    bob.c.backup(&credential(BOB_CRED), &b, false).unwrap();
    let s = Crypton::verify_backup(&b, None, &credential(BOB_CRED), None).unwrap();
    assert_eq!((s.identities, s.active_identities, s.contacts), (1, 1, 1));
    assert!(Crypton::verify_backup(&b, None, &credential("no-es-esta"), None).is_err());

    let mut bytes = fs::read(&b).unwrap();
    let n = bytes.len() / 3;
    bytes[n] ^= 0x01;
    fs::write(&b, bytes).unwrap();
    assert!(Crypton::verify_backup(&b, None, &credential(BOB_CRED), None).is_err());
}

// ---- firma del remitente (CU-02) -------------------------------------------

fn signed_exchange() -> (User, User, PathBuf) {
    let (alice, bob, _, _) = exchange();
    let p = alice.file("firmado.txt");
    fs::write(&p, b"de parte de Alice").unwrap();
    let ct = alice.file("firmado.crp");
    let r = alice
        .c
        .encrypt_file(
            &credential(ALICE_CRED),
            &p,
            &ct,
            &["Bob".into()],
            Some("Alice"),
            false,
        )
        .unwrap();
    assert_eq!(r.signed_by.unwrap().name, "Alice");
    let shared = bob.file("firmado.crp");
    fs::copy(&ct, &shared).unwrap();
    (alice, bob, shared)
}

#[test]
fn cu02_signed_container_identifies_sender() {
    let (_alice, bob, ct) = signed_exchange();
    let r = bob
        .c
        .decrypt_file(&credential(BOB_CRED), &ct, &bob.file("f.txt"), false)
        .unwrap();
    match &r.signature {
        SignatureStatus::Known(i) => assert_eq!(i.name, "Alice"),
        other => panic!("{other:?}"),
    }
    assert!(r.signature.is_trusted());
    let v = bob.c.verify_file(&credential(BOB_CRED), &ct).unwrap();
    assert_eq!(v.signature, r.signature);
    assert!(Crypton::inspect_file(&ct, None).unwrap().info.signed);
}

#[test]
fn cu02_unsigned_and_unknown_signers_are_reported() {
    let (_alice, bob, ct, _) = exchange();
    let r = bob.c.verify_file(&credential(BOB_CRED), &ct).unwrap();
    assert_eq!(r.signature, SignatureStatus::Unsigned);
    assert!(!r.signature.is_trusted());

    // Carol firma sin que Bob la tenga como contacto.
    let mut carol = User::new("Carol", "carol-credencial-3");
    let bob_doc = bob.export("Bob");
    carol
        .c
        .import_contact(&credential(carol.cred), &bob_doc)
        .unwrap();
    let p = carol.file("c.txt");
    fs::write(&p, b"hola").unwrap();
    let ct = carol.file("c.crp");
    carol
        .c
        .encrypt_file(
            &credential("carol-credencial-3"),
            &p,
            &ct,
            &["Bob".into()],
            Some("Carol"),
            false,
        )
        .unwrap();
    let carol_fp = carol.c.resolve("Carol").unwrap().fingerprint;
    let r = bob.c.verify_file(&credential(BOB_CRED), &ct).unwrap();
    assert_eq!(r.signature, SignatureStatus::Unknown(carol_fp));
    assert!(!r.signature.is_trusted());
}

#[test]
fn cu02_signature_by_revoked_identity_is_not_trusted() {
    let (alice, mut bob, ct) = signed_exchange();
    let rec = alice
        .c
        .revocation_certificate(
            &credential(ALICE_CRED),
            "Alice",
            RevocationReason::Compromised,
        )
        .unwrap();
    bob.c.import_revocation(&rec).unwrap();
    let r = bob.c.verify_file(&credential(BOB_CRED), &ct).unwrap();
    assert!(matches!(&r.signature, SignatureStatus::Known(i) if !i.trust.is_active()));
    assert!(!r.signature.is_trusted());
    assert!(r.signature.describe().contains("no garantiza"));
}

#[test]
fn cu02_cannot_sign_with_contact_or_revoked_identity() {
    let (mut alice, _bob, _, _) = exchange();
    let p = alice.file("x.txt");
    fs::write(&p, b"x").unwrap();
    let to = ["Bob".to_string()];
    let err = alice
        .c
        .encrypt_file(
            &credential(ALICE_CRED),
            &p,
            &alice.file("a.crp"),
            &to,
            Some("Bob"),
            false,
        )
        .unwrap_err();
    assert!(matches!(err, Error::Policy(_)));
    alice
        .c
        .revoke_identity(&credential(ALICE_CRED), "Alice", RevocationReason::Retired)
        .unwrap();
    let err = alice
        .c
        .encrypt_file(
            &credential(ALICE_CRED),
            &p,
            &alice.file("b.crp"),
            &to,
            Some("Alice"),
            false,
        )
        .unwrap_err();
    assert!(matches!(err, Error::IdentityRevoked(_)));
    assert!(!alice.file("a.crp").exists() && !alice.file("b.crp").exists());
}

#[test]
fn cu02_signed_only_refuses_untrusted_containers_without_writing() {
    let (_alice, bob, unsigned, _) = exchange();
    let out = bob.file("u.pdf");
    let e = bob
        .c
        .decrypt_file_signed_only(&credential(BOB_CRED), &unsigned, &out, false)
        .unwrap_err();
    assert!(matches!(e, Error::UntrustedSignature(_)), "{e}");
    assert!(!out.exists());
    no_temp_leftovers(&bob.work);

    let (_alice, bob, signed) = signed_exchange();
    let out = bob.file("s.txt");
    let r = bob
        .c
        .decrypt_file_signed_only(&credential(BOB_CRED), &signed, &out, false)
        .unwrap();
    assert!(r.signature.is_trusted());
    assert_eq!(fs::read(out).unwrap(), b"de parte de Alice");
}

#[test]
fn cu02_tampered_signed_container_writes_nothing() {
    let (_alice, bob, ct) = signed_exchange();
    let mut bytes = fs::read(&ct).unwrap();
    let n = bytes.len();
    bytes[n - 5] ^= 1; // dentro de la firma cifrada
    fs::write(&ct, bytes).unwrap();
    let out = bob.file("no.txt");
    assert!(matches!(
        bob.c.decrypt_file(&credential(BOB_CRED), &ct, &out, false),
        Err(Error::IntegrityFailure)
    ));
    assert!(!out.exists());
    no_temp_leftovers(&bob.work);
}

// ---- roles (CU-07 3a, ADR-0013) --------------------------------------------

const USER_CRED: &str = "usuario-credencial-1";
const OPS_CRED: &str = "operador-credencial-1";

/// Bob (administrador) crea una cuenta de usuario y otra de operador.
fn bob_with_accounts() -> (User, User, PathBuf, Vec<u8>) {
    let (alice, mut bob, ct, data) = exchange();
    let admin = credential(BOB_CRED);
    bob.c
        .add_account(&admin, "bob-user", Role::User, &credential(USER_CRED))
        .unwrap();
    bob.c
        .add_account(&admin, "ops", Role::Operator, &credential(OPS_CRED))
        .unwrap();
    assert_eq!(bob.c.current_account().unwrap(), "admin");
    // En una instancia nueva, con varias cuentas hay que indicar con cuál se entra.
    let fresh = Crypton::open(&bob.home).unwrap();
    assert!(matches!(
        fresh.decrypt_file(&admin, &ct, &bob.file("x"), false),
        Err(Error::Policy(_))
    ));
    (alice, bob, ct, data)
}

#[test]
fn roles_separate_duties() {
    let (alice, mut bob, ct, data) = bob_with_accounts();
    let user = credential(USER_CRED);
    let ops = credential(OPS_CRED);

    // Usuario: cifra, descifra y verifica; no gestiona identidades ni copias.
    bob.c.select_account(Some("bob-user")).unwrap();
    assert_eq!(bob.c.authenticate(&user).unwrap().role, Role::User);
    let out = bob.file("como-usuario.pdf");
    bob.c.decrypt_file(&user, &ct, &out, false).unwrap();
    assert_eq!(fs::read(&out).unwrap(), data);
    for denied in [
        bob.c.create_identity(&user, "Otra").map(|_| ()),
        bob.c
            .import_contact(&user, &alice.export("Alice"))
            .map(|_| ()),
        bob.c
            .backup(&user, &bob.file("copia.json"), false)
            .map(|_| ()),
        bob.c.diagnose(&user).map(|_| ()),
        bob.c
            .add_account(&user, "yo-admin", Role::Admin, &user)
            .map(|_| ()),
    ] {
        assert!(matches!(denied, Err(Error::Forbidden { .. })), "{denied:?}");
    }
    assert!(!bob.file("copia.json").exists());

    // Operador: diagnostica, pero no puede usar ninguna clave.
    bob.c.select_account(Some("ops")).unwrap();
    assert!(matches!(
        bob.c.decrypt_file(&ops, &ct, &bob.file("op.pdf"), false),
        Err(Error::Forbidden { .. })
    ));
    assert!(!bob.file("op.pdf").exists());
    assert!(matches!(
        bob.c.verify_file(&ops, &ct),
        Err(Error::Forbidden { .. })
    ));
    let d = bob.c.diagnose(&ops).unwrap();
    assert_eq!(d.accounts.len(), 3);
    assert_eq!((d.identities_active, d.contacts_active), (1, 1));
    assert_eq!(d.health.problems(), 0, "{:?}", d.health);
    assert!(d.recent_events.iter().any(|e| e.contains("forbidden")));
    // El diagnóstico no contiene credenciales ni contenido.
    let text = format!("{d:?}");
    for secret in [BOB_CRED, USER_CRED, OPS_CRED] {
        assert!(!text.contains(secret));
    }

    // La denegación queda registrada (CU-07 3a), sin credenciales.
    let log = fs::read_to_string(bob.c.event_log_path()).unwrap();
    assert!(log.contains("account=bob-user op=identity.create forbidden"));
    assert!(dir_contains(&bob.home, USER_CRED.as_bytes()).is_empty());
    assert!(dir_contains(&bob.home, OPS_CRED.as_bytes()).is_empty());
}

#[test]
fn admin_unblocks_and_manages_accounts() {
    let (_alice, mut bob, ct, _) = bob_with_accounts();
    let admin = credential(BOB_CRED);
    bob.c.select_account(Some("bob-user")).unwrap();
    for _ in 0..3 {
        let _ = bob.c.verify_file(&credential("equivocada-1"), &ct);
    }
    assert!(matches!(
        bob.c.verify_file(&credential(USER_CRED), &ct),
        Err(Error::Locked { .. })
    ));
    // Se mira enseguida: el primer bloqueo dura solo dos segundos.
    assert_eq!(bob.c.health().accounts_locked, 1);
    // El bloqueo de una cuenta no afecta a las demás.
    bob.c.select_account(Some("admin")).unwrap();
    bob.c.verify_file(&admin, &ct).unwrap();

    let a = bob.c.unblock_account(&admin, "bob-user").unwrap();
    assert_eq!((a.failed_attempts, a.locked_until_unix), (0, None));
    bob.c.select_account(Some("bob-user")).unwrap();
    bob.c.verify_file(&credential(USER_CRED), &ct).unwrap();

    // Cada cuenta cambia su propia credencial; las demás no se ven afectadas.
    bob.c
        .change_credential(&credential(USER_CRED), &credential("usuario-nueva-2"))
        .unwrap();
    bob.c
        .verify_file(&credential("usuario-nueva-2"), &ct)
        .unwrap();
    bob.c.select_account(Some("admin")).unwrap();
    bob.c.verify_file(&admin, &ct).unwrap();

    // No se puede eliminar el último administrador.
    assert!(bob.c.remove_account(&admin, "admin").is_err());
    bob.c.remove_account(&admin, "ops").unwrap();
    assert_eq!(bob.c.accounts().len(), 2);

    // Una copia con varias cuentas se restaura con la de administrador.
    let backup = bob.file("copia.json");
    bob.c.backup(&admin, &backup, false).unwrap();
    let dir = tempdir().unwrap();
    let home = dir.path().join("h");
    assert!(matches!(
        Crypton::restore(
            &home,
            &backup,
            Some("bob-user"),
            &credential("usuario-nueva-2"),
            None
        ),
        Err(Error::Forbidden { .. })
    ));
    let s = Crypton::verify_backup(
        &backup,
        Some("bob-user"),
        &credential("usuario-nueva-2"),
        None,
    )
    .unwrap();
    assert_eq!(s.accounts, 2);
    let restored = Crypton::restore(&home, &backup, Some("admin"), &admin, None).unwrap();
    assert_eq!(restored.current_account().unwrap(), "admin");
}

// ---- listas de revocación y antigüedad (ST-14, ADR-0013) ------------------

/// Alice es la autoridad de revocación de Bob. Los dos conocen a Carol.
fn with_authority() -> (User, User, User, PathBuf) {
    let (mut alice, mut bob, ct, _) = exchange();
    let carol = User::new("Carol", "carol-credencial-3");
    alice
        .c
        .import_contact(&credential(alice.cred), &carol.export("Carol"))
        .unwrap();
    bob.c
        .import_contact(&credential(bob.cred), &carol.export("Carol"))
        .unwrap();
    bob.c
        .add_revocation_authority(&credential(BOB_CRED), "Alice")
        .unwrap();
    (alice, bob, carol, ct)
}

/// Hace que la autoridad de `u` se añadiera hace `days` días.
fn age_authority(u: &mut User, days: u64) {
    let path = u.c.home().join("keystore.json");
    let mut v: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let then = crypton_core::now_unix() - days * crypton_core::DAY_SECS;
    v["revocation"]["authorities"][0]["added_unix"] = then.into();
    fs::write(&path, v.to_string()).unwrap();
    u.c = Crypton::open(u.c.home()).unwrap();
}

#[test]
fn st14_stale_revocation_information_warns_or_rejects() {
    let (mut alice, mut bob, _carol, _) = with_authority();
    let p = bob.file("nota.txt");
    fs::write(&p, b"nota").unwrap();
    let admin = credential(BOB_CRED);
    bob.c
        .set_contact_verified(&admin, "Carol", true, None)
        .unwrap();

    // Autoridad configurada pero ninguna lista aplicada: obsoleta.
    let st = bob.c.revocation_status();
    assert!(st.freshness.is_stale() && !st.freshness.is_blocked());
    assert!(st.from_profile);
    let r = bob
        .c
        .encrypt_file(
            &admin,
            &p,
            &bob.file("1.crp"),
            &["Carol".into()],
            None,
            false,
        )
        .unwrap();
    assert_eq!(r.warnings.len(), 1, "solo aviso");

    // D-11: pasados 30 días, cifrar a un contacto se rechaza; a uno mismo, no.
    age_authority(&mut bob, 31);
    assert!(matches!(
        bob.c.encrypt_file(
            &admin,
            &p,
            &bob.file("2.crp"),
            &["Carol".into()],
            None,
            false
        ),
        Err(Error::StaleRevocationList(_))
    ));
    assert!(!bob.file("2.crp").exists());
    let r = bob
        .c
        .encrypt_file(&admin, &p, &bob.file("3.crp"), &["Bob".into()], None, false)
        .unwrap();
    assert!(r.warnings.is_empty());

    // Exigir la firma de un contacto con información obsoleta: no escribe nada.
    let signed = alice.file("firmado.crp");
    fs::write(alice.file("f.txt"), b"firmado").unwrap();
    alice
        .c
        .encrypt_file(
            &credential(ALICE_CRED),
            &alice.file("f.txt"),
            &signed,
            &["Bob".into()],
            Some("Alice"),
            false,
        )
        .unwrap();
    let out = bob.file("firmado.txt");
    assert!(matches!(
        bob.c.decrypt_file_signed_only(&admin, &signed, &out, false),
        Err(Error::StaleRevocationList(_))
    ));
    assert!(!out.exists());
    // Lo propio se sigue descifrando, con aviso.
    let own = bob.file("propio.txt");
    let r = bob
        .c
        .decrypt_file(&admin, &bob.file("3.crp"), &own, false)
        .unwrap();
    assert_eq!(r.warnings.len(), 1);
    // Sin exigir firma, descifra con sus propias claves y avisa.
    let r = bob.c.decrypt_file(&admin, &signed, &out, false).unwrap();
    assert_eq!(r.warnings.len(), 1);
    fs::remove_file(&out).unwrap();

    // Al aplicar una lista reciente de la autoridad, deja de estar obsoleta.
    let list = alice
        .c
        .issue_revocation_list(&credential(ALICE_CRED), "Alice")
        .unwrap();
    let report = bob.c.import_revocation_list(&list).unwrap();
    assert_eq!(report.issuer.name, "Alice");
    assert!(!bob.c.revocation_status().freshness.is_stale());
    bob.c
        .encrypt_file(
            &admin,
            &p,
            &bob.file("4.crp"),
            &["Carol".into()],
            None,
            false,
        )
        .unwrap();
    let r = bob
        .c
        .decrypt_file_signed_only(&admin, &signed, &out, false)
        .unwrap();
    assert!(r.warnings.is_empty() && r.signature.is_trusted());
}

#[test]
fn authority_list_revokes_without_holder_key() {
    let (mut alice, mut bob, _carol, _) = with_authority();
    // El administrador de Alice revoca a Carol sin su clave y emite la lista.
    let carol_at_alice = alice
        .c
        .revoke_contact(
            &credential(ALICE_CRED),
            "Carol",
            RevocationReason::Compromised,
        )
        .unwrap();
    assert!(carol_at_alice.identity.revoked_by.is_some());
    let l1 = alice
        .c
        .issue_revocation_list(&credential(ALICE_CRED), "Alice")
        .unwrap();
    let report = bob.c.import_revocation_list(&l1).unwrap();
    assert_eq!(report.newly_revoked.len(), 1);
    assert_eq!(report.newly_revoked[0].name, "Carol");

    let p = bob.file("n.txt");
    fs::write(&p, b"n").unwrap();
    assert!(matches!(
        bob.c.encrypt_file(
            &credential(BOB_CRED),
            &p,
            &bob.file("n.crp"),
            &["Carol".into()],
            None,
            false
        ),
        Err(Error::IdentityRevoked(_))
    ));

    // Una lista alterada o de alguien que no es autoridad se rechaza.
    let mut forged: serde_json::Value = serde_json::from_str(&l1).unwrap();
    forged["entries"] = serde_json::json!([]);
    forged["sequence"] = 99.into();
    assert!(bob.c.import_revocation_list(&forged.to_string()).is_err());
    let mut mallory = User::new("Mallory", "mallory-credencial");
    let fake = mallory
        .c
        .issue_revocation_list(&credential("mallory-credencial"), "Mallory")
        .unwrap();
    assert!(matches!(
        bob.c.import_revocation_list(&fake),
        Err(Error::Policy(_))
    ));
    // Repetir una lista ya aplicada no cambia nada.
    assert!(bob
        .c
        .import_revocation_list(&l1)
        .unwrap()
        .newly_revoked
        .is_empty());

    // Solo el administrador decide las autoridades.
    bob.c
        .add_account(
            &credential(BOB_CRED),
            "bob-user",
            Role::User,
            &credential(USER_CRED),
        )
        .unwrap();
    bob.c.select_account(Some("bob-user")).unwrap();
    assert!(matches!(
        bob.c
            .remove_revocation_authority(&credential(USER_CRED), "Alice"),
        Err(Error::Forbidden { .. })
    ));
    assert!(matches!(
        bob.c
            .revoke_contact(&credential(USER_CRED), "Alice", RevocationReason::Retired),
        Err(Error::Forbidden { .. })
    ));

    // El administrador sí la retira, y una sola vez.
    bob.c.select_account(Some("admin")).unwrap();
    let admin = credential(BOB_CRED);
    bob.c.remove_revocation_authority(&admin, "Alice").unwrap();
    assert!(bob.c.revocation_status().authorities.is_empty());
    assert!(bob.c.remove_revocation_authority(&admin, "Alice").is_err());
    assert!(matches!(
        bob.c.remove_revocation_authority(&admin, "nadie"),
        Err(Error::IdentityNotFound(_))
    ));
}

/// Progreso y cancelación: el progreso llega al total y una operación
/// cancelada no deja resultado ni temporales.
#[test]
fn progress_and_cancel() {
    let alice = User::new("Alice", ALICE_CRED);
    let data = sample_data(300 * 1024, 7);
    let input = alice.file("grande.bin");
    fs::write(&input, &data).unwrap();

    let p = Progress::new();
    alice.c.set_progress(Some(p.clone()));
    let crp = alice.file("grande.bin.crp");
    alice.encrypt(&input, &crp, &["Alice"]).unwrap();
    assert_eq!(p.total(), data.len() as u64);
    assert_eq!(p.done(), data.len() as u64);
    assert_eq!(p.fraction(), Some(1.0));

    let out = alice.file("grande.dec");
    assert_eq!(alice.decrypt(&crp, &out).unwrap(), data);
    assert_eq!(p.total(), fs::metadata(&crp).unwrap().len());

    // Cancelada antes de empezar: nada en disco.
    p.cancel();
    let crp2 = alice.file("cancelado.crp");
    assert!(matches!(
        alice.encrypt(&input, &crp2, &["Alice"]),
        Err(Error::Cancelled)
    ));
    assert!(!crp2.exists());
    let out2 = alice.file("cancelado.dec");
    assert!(matches!(alice.decrypt(&crp, &out2), Err(Error::Cancelled)));
    assert!(!out2.exists());
    no_temp_leftovers(&alice.work);

    // Sin seguimiento, todo vuelve a funcionar.
    alice.c.set_progress(None);
    alice.encrypt(&input, &crp2, &["Alice"]).unwrap();
}

/// Huella comprobada: se recuerda, exige coincidencia completa, avisa al
/// cifrar y pasa a la sucesora que conserva el nombre.
#[test]
fn verified_fingerprint_is_remembered_and_inherited() {
    let (mut alice, mut bob, _, _) = exchange();
    let cred = credential(ALICE_CRED);
    let warn = |u: &User, out: &str| {
        u.c.encrypt_file(
            &credential(u.cred),
            &u.file("informe.pdf"),
            &u.file(out),
            &["Bob".into()],
            None,
            false,
        )
        .unwrap()
        .warnings
    };
    assert!(warn(&alice, "1.crp")[0].contains("comprobado con su titular la huella de «Bob»"));

    let bob_fp = bob.c.resolve("Bob").unwrap().fingerprint;
    let own = alice.c.resolve("Alice").unwrap().fingerprint;
    // Lo que dicta otra persona (o media huella) no vale.
    for claim in [own.words_text(), bob_fp.to_hex()[..32].to_owned()] {
        let r = alice
            .c
            .set_contact_verified(&cred, "Bob", true, Some(&claim));
        assert!(matches!(r, Err(Error::Policy(m)) if m.contains("NO coincide")));
        assert!(!alice.c.resolve("Bob").unwrap().verified);
    }
    let id = alice
        .c
        .set_contact_verified(&cred, "Bob", true, Some(&bob_fp.words_text()))
        .unwrap();
    assert!(id.verified);
    assert!(warn(&alice, "2.crp").is_empty());
    assert!(
        Crypton::open(&alice.home)
            .unwrap()
            .resolve("Bob")
            .unwrap()
            .verified
    );
    assert!(alice
        .c
        .set_contact_verified(&cred, "Alice", true, None)
        .is_err());

    // Bob rota: un solo archivo, y la comprobación se conserva.
    let rot = bob
        .c
        .rotate_identity(&credential(BOB_CRED), "Bob", None)
        .unwrap();
    assert_eq!(
        bob.c.export_identity_change(&bob_fp.to_hex()).unwrap(),
        rot.change_json
    );
    let got = alice.c.import_received(&cred, &rot.change_json).unwrap();
    assert_eq!(got.contact.fingerprint, rot.new.fingerprint);
    assert!(got.contact.verified);
    let old = got.replaced.unwrap();
    assert_eq!(old.fingerprint, bob_fp);
    assert!(!old.trust.is_active());
    // Quitar la marca vale para toda la cadena, no solo para la última.
    let undone = alice
        .c
        .set_contact_verified(&cred, &rot.new.fingerprint.to_hex(), false, None)
        .unwrap();
    assert!(!undone.verified);
    alice
        .c
        .set_contact_verified(&cred, &rot.new.fingerprint.to_hex(), true, None)
        .unwrap();
    assert!(matches!(
        alice.c.import_revocation(&rot.change_json),
        Err(Error::Policy(_))
    ));
    // Repetirlo no cambia nada.
    alice.c.import_received(&cred, &rot.change_json).unwrap();
    assert_eq!(alice.c.identities().len(), 3);

    // Con otro nombre, hay que volver a comprobar.
    let rot = bob
        .c
        .rotate_identity(
            &credential(BOB_CRED),
            &rot.new.fingerprint.to_hex(),
            Some("Alicia"),
        )
        .unwrap();
    let got = alice.c.import_received(&cred, &rot.change_json).unwrap();
    assert!(!got.contact.verified && got.contact.predecessor.is_some());
}

#[test]
fn identity_change_must_be_signed_by_a_known_identity() {
    let (mut alice, mut bob, _, _) = exchange();
    let cred = credential(ALICE_CRED);
    let mut eve = User::new("Bob", "eva-credencial-333");
    let evil = eve
        .c
        .rotate_identity(&credential("eva-credencial-333"), "Bob", None)
        .unwrap();
    let rot = bob
        .c
        .rotate_identity(&credential(BOB_CRED), "Bob", None)
        .unwrap();
    // Desconocida: no hay nadie que avale.
    assert!(matches!(
        alice.c.import_received(&cred, &evil.change_json),
        Err(Error::Policy(_))
    ));
    // El documento de Eva con el registro de Bob, y al revés.
    let part = |json: &str| serde_json::from_str::<serde_json::Value>(json).unwrap();
    for (doc, rev) in [
        (&evil.change_json, &rot.change_json),
        (&rot.change_json, &evil.change_json),
    ] {
        let mut mixed = part(doc);
        mixed["revocation"] = part(rev)["revocation"].clone();
        assert!(alice.c.import_received(&cred, &mixed.to_string()).is_err());
    }
    let id = alice.c.resolve("Bob").unwrap();
    assert!(id.trust.is_active(), "un archivo malo no revoca a nadie");

    // Si Bob ya consta como comprometida, su firma no avala a nadie.
    alice
        .c
        .revoke_contact(&cred, "Bob", RevocationReason::Compromised)
        .unwrap();
    assert!(matches!(
        alice.c.import_received(&cred, &rot.change_json),
        Err(Error::IdentityRevoked(_))
    ));
}

#[test]
fn backup_reminder_follows_what_would_be_lost() {
    let mut u = User::new("Ana", ALICE_CRED);
    let cred = credential(ALICE_CRED);
    let now = crypton_core::now_unix();
    let why = |u: &User, at| u.c.backup_status().reminder(at).unwrap_or_default();
    assert!(why(&u, now).contains("no consta ninguna copia"));
    u.c.backup(&cred, &u.file("a.json"), false).unwrap();
    assert_eq!(why(&u, now), "");
    assert!(why(&u, now + 91 * 86_400).contains("días"));
    u.c.create_identity(&cred, "Trabajo").unwrap();
    assert!(why(&u, now).contains("no incluye 1"));
    u.c.backup(&cred, &u.file("b.json"), false).unwrap();
    assert_eq!(why(&u, now), "");
    u.c.change_credential(&cred, &credential("otra-credencial-44"))
        .unwrap();
    assert!(why(&u, now).contains("credencial anterior"));
}

#[test]
fn common_credentials_are_refused_only_when_new() {
    let dir = tempdir().unwrap();
    let home = dir.path().join("h");
    for bad in ["12345678", "Contraseña2024!", "qwertyuiop"] {
        assert!(matches!(
            Crypton::init(&home, Profile::Minimal, &credential(bad)),
            Err(Error::Policy(_))
        ));
        assert!(!Crypton::exists(&home));
    }
    let phrase = crypton_core::suggest_passphrase().unwrap();
    assert_eq!(
        crypton_core::check_credential(phrase.expose()),
        Ok(crypton_core::Strength::Good)
    );
    Crypton::init(&home, Profile::Minimal, &credential(phrase.expose())).unwrap();
}

/// Un texto se cifra y se lee sin que pase por el disco sin cifrar.
#[test]
fn a_text_is_encrypted_and_read_without_touching_the_disk() {
    use crypton_core::{Secret, MAX_TEXT_LEN};
    let u = User::new("Ana", ALICE_CRED);
    let cred = credential(u.cred);
    let marker = String::from_utf8(PLAINTEXT_MARKER.to_vec()).unwrap();
    let text = Secret::new(format!("{marker}\nreunión a las 9 ✔"));
    let to = ["Ana".to_string()];
    let choices = EncryptChoices {
        sign_as: Some("Ana"),
        ..Default::default()
    };
    let ct = u.file("nota.txt.crp");
    let r = u.c.encrypt_text(&cred, &text, &ct, &to, choices).unwrap();
    assert_eq!(r.plaintext_len as usize, text.expose().len());

    let read = u.c.read_text(&cred, &ct).unwrap();
    assert_eq!(read.text.expose(), text.expose());
    assert!(matches!(read.report.signature, SignatureStatus::Known(_)));
    assert!(!format!("{read:?}").contains(&marker), "Debug lo enseña");
    assert!(dir_contains(u._dir.path(), PLAINTEXT_MARKER).is_empty());

    // Es un contenedor normal: también se descifra a un archivo.
    let out = u.file("nota.txt");
    assert_eq!(u.decrypt(&ct, &out).unwrap(), text.expose().as_bytes());
    fs::remove_file(&out).unwrap();

    // Alterado al final, cuando ya se ha descifrado casi todo: nada se entrega.
    let mut bytes = fs::read(&ct).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    let bad = u.file("mala.crp");
    fs::write(&bad, bytes).unwrap();
    assert!(u.c.read_text(&cred, &bad).unwrap_err().is_integrity());
    assert!(u.c.read_text(&credential("otra-credencial"), &ct).is_err());

    // Los límites: justo lo que cabe, uno más y algo que no es texto.
    let encrypt = |name: &str, data: Vec<u8>| {
        let (input, output) = (u.file(name), u.file(&format!("{name}.crp")));
        fs::write(&input, data).unwrap();
        u.encrypt(&input, &output, &["Ana"]).unwrap();
        output
    };
    let fits = encrypt("cabe", vec![b'a'; MAX_TEXT_LEN]);
    let r = u.c.read_text(&cred, &fits).unwrap();
    assert_eq!(r.text.expose().len(), MAX_TEXT_LEN);
    let long = encrypt("larga", vec![b'a'; MAX_TEXT_LEN + 1]);
    let e = u.c.read_text(&cred, &long).unwrap_err();
    assert!(
        matches!(&e, Error::Policy(m) if m.contains("pasa de")),
        "{e}"
    );
    let binary = encrypt("imagen", vec![0xff, 0xd8, 0xff]);
    let e = u.c.read_text(&cred, &binary).unwrap_err();
    assert!(
        matches!(&e, Error::Policy(m) if m.contains("no es un texto")),
        "{e}"
    );
    let long = Secret::new("a".repeat(MAX_TEXT_LEN + 1));
    let none = u.file("no.crp");
    assert!(u.c.encrypt_text(&cred, &long, &none, &to, choices).is_err());
    assert!(!none.exists());
    no_temp_leftovers(&u.work);
}

/// Quien entra sabe cuántas veces lo ha intentado otro, y solo en su cuenta.
#[test]
fn failed_logins_are_known_until_the_next_one() {
    let u = User::new("Ana", ALICE_CRED);
    let none = crypton_core::FailedLogins::default();
    assert_eq!(u.c.failed_logins().unwrap(), none);
    let start = crypton_core::now_unix();
    for _ in 0..2 {
        assert!(u
            .c
            .authenticate(&credential("no es esta credencial"))
            .is_err());
    }
    let f = u.c.failed_logins().unwrap();
    assert_eq!(f.count, 2);
    assert!(f.last_unix.is_some_and(|t| t >= start));
    // Aunque falte el registro, la cuenta se mantiene.
    fs::remove_file(u.c.event_log_path()).unwrap();
    let f = u.c.failed_logins().unwrap();
    assert_eq!((f.count, f.last_unix), (2, None));
    u.c.authenticate(&credential(u.cred)).unwrap();
    assert_eq!(u.c.failed_logins().unwrap(), none);
}

/// El original solo se borra si el contenedor lo guarda entero y se puede abrir.
#[test]
fn the_original_is_only_removed_if_the_container_holds_it() {
    let mut u = User::new("Ana", ALICE_CRED);
    let other = User::new("Luis", BOB_CRED);
    let doc = other.c.export_identity("Luis").unwrap();
    u.c.import_contact(&credential(u.cred), &doc).unwrap();
    let cred = credential(u.cred);
    let content = vec![7u8; 200_000];
    let (original, ct) = (u.file("nomina.pdf"), u.file("nomina.pdf.crp"));
    let encrypt = |to: &str| {
        fs::write(&original, &content).unwrap();
        let choices = EncryptChoices {
            overwrite: true,
            ..Default::default()
        };
        u.c.encrypt_file_with(&cred, &original, &ct, &[to.to_string()], choices)
            .unwrap();
    };
    let refused = |why: &str| {
        let r = u.c.remove_original(&cred, &original, &ct);
        assert!(r.is_err(), "{why}");
        assert!(original.exists(), "{why}");
    };

    encrypt("Luis");
    refused("cifrado solo para otra persona");
    encrypt("Ana");
    let mut longer = content.clone();
    longer.push(7);
    fs::write(&original, &longer).unwrap();
    refused("más largo que lo cifrado");
    fs::write(&original, &content[1..]).unwrap();
    refused("más corto que lo cifrado");
    let mut changed = content.clone();
    *changed.last_mut().unwrap() = 8;
    fs::write(&original, &changed).unwrap();
    refused("cambiado en el último byte");

    encrypt("Ana");
    let good = fs::read(&ct).unwrap();
    let mut bad = good.clone();
    *bad.last_mut().unwrap() ^= 1;
    fs::write(&ct, &bad).unwrap();
    refused("contenedor alterado");
    fs::write(&ct, &good[..good.len() - 40]).unwrap();
    refused("contenedor cortado");
    fs::remove_file(&ct).unwrap();
    refused("sin contenedor");

    encrypt("Ana");
    u.c.remove_original(&cred, &original, &ct).unwrap();
    assert!(!original.exists());
    let back = u.file("recuperado.pdf");
    assert_eq!(u.decrypt(&ct, &back).unwrap(), content);
}
