//! Identidades con las claves en un token (D-03, ADR-0019), con uno simulado.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use crypton_core::{
    Crypton, EncryptChoices, Error, Profile, RevocationReason, SignatureStatus, TrustState,
};
use crypton_testkit::{credential, sample_data, tempdir, SimToken, TempDir};

const CRED: &str = "ana-credencial-larga";
const SERIAL: &str = "SIM-0001";

struct Env {
    dir: TempDir,
    c: Crypton,
    token: SimToken,
}

impl Env {
    /// Almacén con la identidad «Ana» en un token conectado.
    fn new() -> Self {
        let dir = tempdir().unwrap();
        let mut c = Crypton::init(
            &dir.path().join("home"),
            Profile::Minimal,
            &credential(CRED),
        )
        .unwrap();
        let token = SimToken::new(SERIAL);
        c.connect_token(Arc::new(token.clone())).unwrap();
        c.create_token_identity(&credential(CRED), "Ana", SERIAL)
            .unwrap();
        fs::write(dir.path().join("claro"), sample_data(50_000, 7)).unwrap();
        Self { dir, c, token }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn encrypt(
        &self,
        out: &str,
        to: &[&str],
        sign: Option<&str>,
        hybrid: bool,
    ) -> Result<(), Error> {
        let to: Vec<String> = to.iter().map(|s| s.to_string()).collect();
        let choices = EncryptChoices {
            sign_as: sign,
            hybrid,
            ..Default::default()
        };
        self.c
            .encrypt_file_with(
                &credential(CRED),
                &self.path("claro"),
                &self.path(out),
                &to,
                choices,
            )
            .map(|_| ())
    }

    fn decrypt(&self, input: &str, out: &str) -> Result<SignatureStatus, Error> {
        self.c
            .decrypt_file(&credential(CRED), &self.path(input), &self.path(out), false)
            .map(|r| r.signature)
    }

    /// Nada a medias: ni la salida ni temporales.
    fn assert_no_trace_of(&self, out: &str) {
        assert!(!self.path(out).exists());
        let left = fs::read_dir(self.dir.path())
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with(".crypton-"));
        assert!(!left, "quedó un temporal");
    }
}

#[test]
fn encrypts_signs_and_decrypts_inside_the_token() {
    let e = Env::new();
    for hybrid in [false, true] {
        let (crp, out) = (format!("a{hybrid}.crp"), format!("b{hybrid}"));
        let before = e.token.operations();
        e.encrypt(&crp, &["Ana"], Some("Ana"), hybrid).unwrap();
        assert_eq!(e.token.operations(), before + 1, "una firma");
        let status = e.decrypt(&crp, &out).unwrap();
        assert!(status.is_trusted());
        assert_eq!(e.token.operations(), before + 2, "una apertura");
        assert_eq!(
            fs::read(e.path(&out)).unwrap(),
            fs::read(e.path("claro")).unwrap()
        );
    }
}

#[test]
fn private_keys_never_reach_the_disk() {
    let mut e = Env::new();
    e.encrypt("a.crp", &["Ana"], Some("Ana"), true).unwrap();
    e.c.rotate_identity(&credential(CRED), "Ana", None).unwrap();
    e.c.backup(&credential(CRED), &e.path("copia.json"), false)
        .unwrap();
    let mut files = 0;
    let mut stack = vec![e.dir.path().to_path_buf()];
    while let Some(d) = stack.pop() {
        for f in fs::read_dir(d).unwrap().flatten() {
            if f.path().is_dir() {
                stack.push(f.path());
            } else {
                files += 1;
                let bytes = fs::read(f.path()).unwrap();
                assert!(!e.token.leaked_into(&bytes), "{}", f.path().display());
            }
        }
    }
    assert!(files >= 5);
    let ks = fs::read_to_string(e.path("home").join("keystore.json")).unwrap();
    assert!(!ks.contains("sealed_keys") && ks.contains(SERIAL));
}

#[test]
fn a_missing_token_is_not_reported_as_not_recipient() {
    let mut e = Env::new();
    e.encrypt("a.crp", &["Ana"], None, true).unwrap();

    // Retirado: ni descifra, ni firma, ni crea.
    e.c.disconnect_token(SERIAL);
    let missing = |r: Error| matches!(&r, Error::Token(m) if m.contains(SERIAL));
    assert!(missing(e.decrypt("a.crp", "b").unwrap_err()));
    assert!(missing(
        e.encrypt("f.crp", &["Ana"], Some("Ana"), false)
            .unwrap_err()
    ));
    assert!(missing(
        e.c.create_token_identity(&credential(CRED), "Otra", SERIAL)
            .unwrap_err()
    ));
    e.assert_no_trace_of("b");
    e.assert_no_trace_of("f.crp");
    // Cifrar sin firmar solo usa la parte pública.
    e.encrypt("c.crp", &["Ana"], None, true).unwrap();

    // Conectado de nuevo, y arrancado justo antes de operar.
    e.c.connect_token(Arc::new(e.token.clone())).unwrap();
    e.decrypt("c.crp", "c").unwrap();
    e.token.set_unplugged(true);
    assert!(matches!(e.decrypt("a.crp", "b"), Err(Error::Token(_))));
}

#[test]
fn a_token_failing_midway_is_told_apart_from_not_recipient() {
    let mut e = Env::new();
    let other = SimToken::new("SIM-0002");
    e.c.connect_token(Arc::new(other.clone())).unwrap();
    e.c.create_token_identity(&credential(CRED), "Eva", "SIM-0002")
        .unwrap();
    for hybrid in [false, true] {
        let name = |s: &str| format!("{s}-{hybrid}");
        e.encrypt(&name("ana"), &["Ana"], None, hybrid).unwrap();
        e.encrypt(&name("dos"), &["Ana", "Eva"], None, hybrid)
            .unwrap();
        e.token.set_refuses(true);
        let out = name("b");
        assert!(matches!(
            e.decrypt(&name("ana"), &out),
            Err(Error::Token(_))
        ));
        assert!(matches!(
            e.encrypt(&name("f"), &["Ana"], Some("Ana"), hybrid),
            Err(Error::Token(_))
        ));
        e.assert_no_trace_of(&out);
        e.assert_no_trace_of(&name("f"));
        // Si otra clave lo abre, el fallo de esta no lo impide.
        e.decrypt(&name("dos"), &name("c")).unwrap();
        e.token.set_refuses(false);
    }
}

#[test]
fn keys_in_the_store_work_without_the_token() {
    let mut e = Env::new();
    e.c.create_identity(&credential(CRED), "Luis").unwrap();
    e.encrypt("dos.crp", &["Ana", "Luis"], None, true).unwrap();
    // Se prueba antes la del almacén: el token no se usa sin necesidad.
    let before = e.token.operations();
    e.decrypt("dos.crp", "x").unwrap();
    assert_eq!(e.token.operations(), before);
    e.c.disconnect_token(SERIAL);
    e.decrypt("dos.crp", "y").unwrap();
    // Dañado sigue siendo dañado aunque falte el token.
    let mut b = fs::read(e.path("dos.crp")).unwrap();
    let n = b.len() - 1;
    b[n] ^= 1;
    fs::write(e.path("mal.crp"), b).unwrap();
    assert!(matches!(
        e.decrypt("mal.crp", "z"),
        Err(Error::IntegrityFailure)
    ));
}

#[test]
fn faulty_or_wrong_tokens_are_rejected() {
    let mut e = Env::new();
    e.token.set_bad_signatures(true);
    assert!(e.encrypt("f.crp", &["Ana"], Some("Ana"), false).is_err());
    e.assert_no_trace_of("f.crp");
    assert!(e.c.rotate_identity(&credential(CRED), "Ana", None).is_err());
    assert!(e.c.resolve("Ana").unwrap().trust.is_active());
    e.token.set_bad_signatures(false);

    // Mismo número de serie, otras claves.
    e.encrypt("a.crp", &["Ana"], None, false).unwrap();
    e.token.set_wrong_keys(true);
    assert!(matches!(e.decrypt("a.crp", "b"), Err(Error::Token(_))));
    e.token.set_wrong_keys(false);

    let classic = SimToken::new("SIM-0002");
    classic.set_no_post_quantum(true);
    e.c.connect_token(Arc::new(classic)).unwrap();
    assert!(matches!(
        e.c.create_token_identity(&credential(CRED), "Eva", "SIM-0002"),
        Err(Error::Token(_))
    ));
    assert!(matches!(
        e.c.connect_token(Arc::new(SimToken::new("malo\n"))),
        Err(Error::Token(_))
    ));
}

#[test]
fn rotation_keeps_the_new_keys_in_the_token() {
    let mut e = Env::new();
    e.encrypt("a.crp", &["Ana"], None, false).unwrap();
    let r =
        e.c.rotate_identity(&credential(CRED), "Ana", Some("Ana 2"))
            .unwrap();
    assert_eq!(r.new.token.as_deref(), Some(SERIAL));
    // La antigua sigue abriendo lo suyo, también desde el token.
    e.decrypt("a.crp", "b").unwrap();
}

#[test]
fn losing_the_token_leaves_the_backup_without_that_key() {
    let mut e = Env::new();
    e.c.create_identity(&credential(CRED), "Luis").unwrap();
    e.encrypt("a.crp", &["Ana"], None, false).unwrap();
    let cert =
        e.c.revocation_certificate(&credential(CRED), "Ana", RevocationReason::Compromised)
            .unwrap();
    let copy = e.path("copia.json");
    e.c.backup(&credential(CRED), &copy, false).unwrap();
    let s = Crypton::verify_backup(&copy, None, &credential(CRED), None).unwrap();
    assert_eq!((s.identities, s.on_token), (2, 1));

    let mut c = Crypton::restore(&e.path("otro"), &copy, None, &credential(CRED), None).unwrap();
    let ana = c.resolve("Ana").unwrap();
    assert!(ana.local && ana.token.as_deref() == Some(SERIAL));
    assert!(matches!(
        c.decrypt_file(&credential(CRED), &e.path("a.crp"), &e.path("b"), false),
        Err(Error::Token(_))
    ));
    // Con el certificado anticipado aún se puede revocar.
    c.import_revocation(&cert).unwrap();
    assert!(matches!(
        c.resolve("Ana").unwrap().trust,
        TrustState::Revoked { .. }
    ));
    // Con el mismo token, la copia restaurada opera... salvo lo revocado.
    c.connect_token(Arc::new(e.token.clone())).unwrap();
    assert!(matches!(
        c.decrypt_file(&credential(CRED), &e.path("a.crp"), &e.path("b"), false),
        Err(Error::NotRecipient)
    ));
}

#[test]
fn an_identity_must_say_where_its_keys_are() {
    let e = Env::new();
    let path = e.path("home").join("keystore.json");
    let good = fs::read_to_string(&path).unwrap();
    for bad in [
        good.replace("\"token\"", "\"nada\""),
        good.replace(SERIAL, "con espacio"),
    ] {
        assert_ne!(bad, good);
        fs::write(&path, bad).unwrap();
        assert!(Crypton::open(&e.path("home")).is_err());
    }
}
