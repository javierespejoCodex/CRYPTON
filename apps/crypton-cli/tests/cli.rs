//! Prueba de la CLI como caja negra: ciclo completo entre dos usuarios.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn crypton(home: &Path, args: &[&str], cred: Option<&str>) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_crypton"))
        .arg("--home")
        .arg(home)
        .arg("--profile")
        .arg("minimal")
        .args(if cred.is_some() {
            &["--credential-stdin"][..]
        } else {
            &[][..]
        })
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(c) = cred {
        writeln!(child.stdin.as_mut().unwrap(), "{c}").unwrap();
    }
    drop(child.stdin.take());
    child.wait_with_output().unwrap()
}

fn ok(o: Output) -> String {
    assert!(
        o.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8(o.stdout).unwrap()
}

#[test]
fn full_cycle_between_two_users() {
    let d = tempfile::tempdir().unwrap();
    let (a, b) = (d.path().join("alice"), d.path().join("bob"));
    let p = |n: &str| d.path().join(n).to_string_lossy().into_owned();

    ok(crypton(&a, &["init"], Some("alice-credencial")));
    ok(crypton(&b, &["init"], Some("bob-credencial")));
    ok(crypton(
        &a,
        &["identity", "create", "--name", "Alice"],
        Some("alice-credencial"),
    ));
    ok(crypton(
        &b,
        &["identity", "create", "--name", "Bob"],
        Some("bob-credencial"),
    ));
    ok(crypton(
        &b,
        &["identity", "export", "Bob", "-o", &p("bob.cid.json")],
        None,
    ));
    let out = ok(crypton(
        &a,
        &["contact", "import", &p("bob.cid.json")],
        Some("alice-credencial"),
    ));
    assert!(out.contains("Bob"));

    std::fs::write(p("secreto.txt"), "contenido confidencial").unwrap();
    ok(crypton(
        &a,
        &[
            "encrypt",
            &p("secreto.txt"),
            "--to",
            "Bob",
            "-o",
            &p("secreto.crp"),
        ],
        Some("alice-credencial"),
    ));

    let info = ok(crypton(&b, &["inspect", &p("secreto.crp")], None));
    assert!(
        info.contains("CRP 1.0") && info.contains("como mucho 1") && !info.contains("Bob"),
        "{info}"
    );
    ok(crypton(
        &a,
        &[
            "encrypt",
            &p("secreto.txt"),
            "--to",
            "Bob",
            "--hide-recipient-count",
            "-o",
            &p("oculto.crp"),
        ],
        Some("alice-credencial"),
    ));
    let out = ok(crypton(
        &a,
        &[
            "encrypt",
            &p("secreto.txt"),
            "--to",
            "Bob",
            "--post-quantum",
            "-o",
            &p("hibrido.crp"),
        ],
        Some("alice-credencial"),
    ));
    assert!(out.contains("post-cuántica: sí"), "{out}");
    let info = ok(crypton(&b, &["inspect", &p("hibrido.crp")], None));
    assert!(info.contains("0x0002 X-Wing"), "{info}");
    ok(crypton(
        &b,
        &["verify", &p("hibrido.crp")],
        Some("bob-credencial"),
    ));
    let info = ok(crypton(&b, &["inspect", &p("oculto.crp")], None));
    assert!(info.contains("como mucho 4"), "{info}");

    ok(crypton(
        &b,
        &["verify", &p("secreto.crp")],
        Some("bob-credencial"),
    ));
    ok(crypton(
        &b,
        &["decrypt", &p("secreto.crp"), "-o", &p("recuperado.txt")],
        Some("bob-credencial"),
    ));
    assert_eq!(
        std::fs::read_to_string(p("recuperado.txt")).unwrap(),
        "contenido confidencial"
    );

    // Credencial incorrecta → código 3; contenedor alterado → código 2.
    let o = crypton(
        &b,
        &["decrypt", &p("secreto.crp"), "-o", &p("x.txt")],
        Some("mala-credencial"),
    );
    assert_eq!(o.status.code(), Some(3));
    let mut bytes = std::fs::read(p("secreto.crp")).unwrap();
    let n = bytes.len();
    bytes[n - 1] ^= 1;
    std::fs::write(p("alterado.crp"), bytes).unwrap();
    let o = crypton(
        &b,
        &["decrypt", &p("alterado.crp"), "-o", &p("y.txt")],
        Some("bob-credencial"),
    );
    assert_eq!(o.status.code(), Some(2));
    assert!(!d.path().join("y.txt").exists(), "sin salida parcial");
    // Alice no es destinataria → 4.
    let o = crypton(
        &a,
        &["decrypt", &p("secreto.crp"), "-o", &p("z.txt")],
        Some("alice-credencial"),
    );
    assert_eq!(o.status.code(), Some(4));

    let list = ok(crypton(&a, &["list"], None));
    assert!(list.contains("Alice") && list.contains("Bob"));
}

#[test]
fn key_lifecycle_commands() {
    let d = tempfile::tempdir().unwrap();
    let h = d.path().join("home");
    let p = |n: &str| d.path().join(n).to_string_lossy().into_owned();

    ok(crypton(&h, &["init"], Some("credencial-uno")));
    ok(crypton(
        &h,
        &["identity", "create", "--name", "Ana"],
        Some("credencial-uno"),
    ));
    std::fs::write(p("doc.txt"), "datos").unwrap();
    ok(crypton(
        &h,
        &["encrypt", &p("doc.txt"), "--to", "Ana", "-o", &p("doc.crp")],
        Some("credencial-uno"),
    ));

    // Cambio de credencial: dos líneas por la entrada estándar (actual y nueva).
    ok(crypton(
        &h,
        &["credential", "change"],
        Some("credencial-uno\ncredencial-dos"),
    ));
    let o = crypton(&h, &["verify", &p("doc.crp")], Some("credencial-uno"));
    assert_eq!(o.status.code(), Some(3));
    ok(crypton(
        &h,
        &["verify", &p("doc.crp")],
        Some("credencial-dos"),
    ));

    // Certificado anticipado y copia comprobada.
    ok(crypton(
        &h,
        &[
            "identity",
            "revocation-cert",
            "Ana",
            "-o",
            &p("ana.cert.json"),
        ],
        Some("credencial-dos"),
    ));
    ok(crypton(
        &h,
        &["backup", "-o", &p("copia.json")],
        Some("credencial-dos"),
    ));
    let out = ok(crypton(
        &h,
        &["backup-check", &p("copia.json")],
        Some("credencial-dos"),
    ));
    assert!(out.contains("Copia válida"));

    // Rotación: la antigua sigue descifrando y la lista muestra el vínculo.
    let out = ok(crypton(
        &h,
        &["identity", "rotate", "Ana", "--out-dir", &p("rot")],
        Some("credencial-dos"),
    ));
    assert!(out.contains("Identidad sustituida"));
    assert_eq!(std::fs::read_dir(p("rot")).unwrap().count(), 3);
    ok(crypton(
        &h,
        &["decrypt", &p("doc.crp"), "-o", &p("doc.out")],
        Some("credencial-dos"),
    ));
    let list = ok(crypton(&h, &["list"], None));
    assert!(
        list.contains("sustituida por") && list.contains("sucesora de"),
        "{list}"
    );
}

#[test]
fn signed_containers() {
    let d = tempfile::tempdir().unwrap();
    let (a, b) = (d.path().join("a"), d.path().join("b"));
    let p = |n: &str| d.path().join(n).to_string_lossy().into_owned();
    for (h, n, c) in [(&a, "Ana", "cred-ana-123"), (&b, "Beto", "cred-beto-123")] {
        ok(crypton(h, &["init"], Some(c)));
        ok(crypton(h, &["identity", "create", "--name", n], Some(c)));
        ok(crypton(
            h,
            &["identity", "export", n, "-o", &p(&format!("{n}.cid.json"))],
            None,
        ));
    }
    ok(crypton(
        &a,
        &["contact", "import", &p("Beto.cid.json")],
        Some("cred-ana-123"),
    ));
    ok(crypton(
        &b,
        &["contact", "import", &p("Ana.cid.json")],
        Some("cred-beto-123"),
    ));
    std::fs::write(p("m.txt"), "mensaje").unwrap();

    let out = ok(crypton(
        &a,
        &[
            "encrypt",
            &p("m.txt"),
            "--to",
            "Beto",
            "--sign-as",
            "Ana",
            "-o",
            &p("s.crp"),
        ],
        Some("cred-ana-123"),
    ));
    assert!(out.contains("Firmado por: Ana"));
    ok(crypton(
        &a,
        &["encrypt", &p("m.txt"), "--to", "Beto", "-o", &p("u.crp")],
        Some("cred-ana-123"),
    ));

    let out = ok(crypton(
        &b,
        &["verify", &p("s.crp"), "--require-signature"],
        Some("cred-beto-123"),
    ));
    assert!(out.contains("firmado por Ana"), "{out}");
    let o = crypton(
        &b,
        &["verify", &p("u.crp"), "--require-signature"],
        Some("cred-beto-123"),
    );
    assert_eq!(o.status.code(), Some(5));
    let o = crypton(
        &b,
        &[
            "decrypt",
            &p("u.crp"),
            "-o",
            &p("u.out"),
            "--require-signature",
        ],
        Some("cred-beto-123"),
    );
    assert_eq!(o.status.code(), Some(5));
    assert!(!d.path().join("u.out").exists());
    ok(crypton(
        &b,
        &[
            "decrypt",
            &p("s.crp"),
            "-o",
            &p("s.out"),
            "--require-signature",
        ],
        Some("cred-beto-123"),
    ));
    let info = ok(crypton(&b, &["inspect", &p("s.crp")], None));
    assert!(
        info.contains("CRP 1.0") && info.contains("firmado"),
        "{info}"
    );
}

#[test]
fn roles_and_revocation_lists() {
    let d = tempfile::tempdir().unwrap();
    let (a, b) = (d.path().join("a"), d.path().join("b"));
    let p = |n: &str| d.path().join(n).to_string_lossy().into_owned();
    for (h, n, c) in [(&a, "Ana", "cred-ana-123"), (&b, "Beto", "cred-beto-123")] {
        ok(crypton(h, &["init"], Some(c)));
        ok(crypton(h, &["identity", "create", "--name", n], Some(c)));
        ok(crypton(
            h,
            &["identity", "export", n, "-o", &p(&format!("{n}.cid.json"))],
            None,
        ));
    }

    // Cuentas: administrador crea un usuario y un operador.
    ok(crypton(
        &a,
        &["account", "add", "lector", "--role", "user"],
        Some("cred-ana-123\nlector-cred-1"),
    ));
    ok(crypton(
        &a,
        &[
            "--account",
            "admin",
            "account",
            "add",
            "ops",
            "--role",
            "operator",
        ],
        Some("cred-ana-123\nops-cred-123"),
    ));
    let list = ok(crypton(&a, &["account", "list"], None));
    assert!(list.contains("lector") && list.contains("usuario") && list.contains("operador"));

    // Sin indicar cuenta, con varias: error de política.
    let o = crypton(
        &a,
        &["identity", "create", "--name", "X"],
        Some("cred-ana-123"),
    );
    assert_eq!(o.status.code(), Some(1));
    // El usuario no puede aprovisionar identidades (código 6).
    let o = crypton(
        &a,
        &["--account", "lector", "identity", "create", "--name", "X"],
        Some("lector-cred-1"),
    );
    assert_eq!(
        o.status.code(),
        Some(6),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    // El operador diagnostica.
    let diag = ok(crypton(
        &a,
        &["--account", "ops", "diagnose"],
        Some("ops-cred-123"),
    ));
    assert!(diag.contains("Cuentas:") && diag.contains("ops (operador)"));
    assert!(!diag.contains("ops-cred-123"));
    // Causa, evidencia con su código y acción.
    assert!(diag.contains("[backup.never]") && diag.contains("→ "));

    guardian_orders(&a);

    // ST-14: Beto confía en Ana como autoridad y rechaza si está obsoleta.
    ok(crypton(
        &b,
        &["contact", "import", &p("Ana.cid.json")],
        Some("cred-beto-123"),
    ));
    ok(crypton(
        &b,
        &["revocation", "authority-add", "Ana"],
        Some("cred-beto-123"),
    ));
    let st = ok(crypton(&b, &["revocation", "status"], None));
    assert!(st.contains("ninguna lista"), "{st}");
    let st = ok(crypton(
        &b,
        &[
            "revocation",
            "policy",
            "--warn-days",
            "3",
            "--block-days",
            "10",
        ],
        Some("cred-beto-123"),
    ));
    assert!(st.contains("a partir de 3 días"), "{st}");
    // La autoridad se añadió hace 11 días y no ha llegado ninguna lista.
    let ks = b.join("keystore.json");
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&ks).unwrap()).unwrap();
    let added = v["revocation"]["authorities"][0]["added_unix"]
        .as_u64()
        .unwrap();
    v["revocation"]["authorities"][0]["added_unix"] = (added - 11 * 24 * 3600).into();
    std::fs::write(&ks, v.to_string()).unwrap();
    std::fs::write(p("m.txt"), "mensaje").unwrap();
    let enc = |out: &str| {
        crypton(
            &b,
            &["encrypt", &p("m.txt"), "--to", "Ana", "-o", &p(out)],
            Some("cred-beto-123"),
        )
    };
    assert_eq!(enc("m1.crp").status.code(), Some(7));
    assert!(!d.path().join("m1.crp").exists());

    ok(crypton(
        &a,
        &[
            "--account",
            "admin",
            "revocation",
            "issue",
            "--as",
            "Ana",
            "-o",
            &p("lista.json"),
        ],
        Some("cred-ana-123"),
    ));
    let imp = ok(crypton(
        &b,
        &["revocation", "import", &p("lista.json")],
        None,
    ));
    assert!(imp.contains("secuencia 1"), "{imp}");
    let st = ok(crypton(&b, &["revocation", "status"], None));
    assert!(st.contains("al día"), "{st}");
    ok(enc("m2.crp"));
}

#[test]
fn fingerprints_and_identity_change() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (dir.path().join("a"), dir.path().join("b"));
    let p = |n: &str| dir.path().join(n).to_string_lossy().into_owned();
    let (ca, cb) = (Some("credencial-de-ana"), Some("credencial-de-luis"));
    let weak = crypton(&a, &["init", "--profile", "minimal"], Some("12345678"));
    assert!(!weak.status.success());
    ok(crypton(&a, &["init", "--profile", "minimal"], ca));
    ok(crypton(&b, &["init", "--profile", "minimal"], cb));
    let made = ok(crypton(&a, &["identity", "create", "--name", "Ana"], ca));
    assert!(made.contains("ninguna copia de seguridad"), "{made}");
    ok(crypton(
        &a,
        &["identity", "export", "Ana", "-o", &p("ana.json")],
        None,
    ));
    ok(crypton(&b, &["contact", "import", &p("ana.json")], cb));
    assert!(ok(crypton(&b, &["list"], None)).contains("huella sin comprobar"));

    let shown = ok(crypton(&a, &["identity", "fingerprint", "Ana"], None));
    let words = shown.split("Palabras:").nth(1).unwrap().trim().to_owned();
    assert_eq!(words.split_whitespace().count(), 16);
    let verify = |claim: &str| {
        crypton(
            &b,
            &["contact", "verify", "Ana", "--fingerprint", claim],
            cb,
        )
    };
    assert!(!verify("abeja actor").status.success());
    assert!(ok(verify(&words)).contains("comprobada"));
    assert!(!ok(crypton(&b, &["list"], None)).contains("sin comprobar"));

    let out = ok(crypton(
        &a,
        &["identity", "rotate", "Ana", "--out-dir", &p("rot")],
        ca,
    ));
    let change = std::fs::read_dir(dir.path().join("rot"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|f| f.to_string_lossy().ends_with(".cambio.json"))
        .unwrap_or_else(|| panic!("{out}"));
    let got = ok(crypton(
        &b,
        &["contact", "import", &change.to_string_lossy()],
        cb,
    ));
    assert!(
        got.contains("Avalada por") && got.contains("ya consta"),
        "{got}"
    );
}

/// `crypton guardian`: mirar no pide credencial ni nombra a nadie; arreglar
/// exige un rol y vuelve a comprobarlo todo.
fn guardian_orders(home: &Path) {
    let st = ok(crypton(home, &["guardian", "status"], None));
    assert!(st.contains("[backup.never]"), "{st}");
    for name in ["Ana", "ops", "lector"] {
        assert!(!st.contains(name), "{name}: {st}");
    }
    let plan = ok(crypton(home, &["guardian", "plan"], None));
    assert!(plan.contains("No hay nada"), "{plan}");

    let temp = home.join(".crypton-resto.tmp");
    std::fs::File::create(&temp)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(3600))
        .unwrap();
    let st = ok(crypton(home, &["guardian", "status"], None));
    assert!(st.contains("guardian apply clean_temporaries"), "{st}");
    let run = |account: &str, cred: &str, args: &[&str]| {
        let args = [&["--account", account, "guardian"][..], args].concat();
        crypton(home, &args, Some(cred))
    };
    let apply = ["apply", "clean_temporaries", "--yes"];
    let plan = ok(run("ops", "ops-cred-123", &["plan"]));
    assert!(plan.contains("[storage.leftover_temps]"), "{plan}");
    for (o, code) in [
        (run("ops", "credencial-falsa", &apply), 3),
        (run("lector", "lector-cred-1", &apply), 1),
        // Sin confirmar no se hace.
        (
            run("ops", "ops-cred-123", &["apply", "clean_temporaries"]),
            1,
        ),
        // Lo que afecta a claves no se ejecuta, ni lo que no existe.
        (
            run("ops", "ops-cred-123", &["apply", "make_backup", "--yes"]),
            1,
        ),
        (
            run("ops", "ops-cred-123", &["apply", "delete_keys", "--yes"]),
            1,
        ),
        (
            run(
                "ops",
                "ops-cred-123",
                &["apply", "repair_software", "--yes"],
            ),
            1,
        ),
    ] {
        let err = String::from_utf8_lossy(&o.stderr).into_owned();
        assert_eq!(o.status.code(), Some(code), "{err}");
        assert!(temp.exists());
    }
    let out = ok(run("ops", "ops-cred-123", &apply));
    assert!(out.contains("borrados: 1") && !temp.exists(), "{out}");
}

/// Windows cargaría las DLL que alguien dejara junto al programa.
#[test]
#[cfg(windows)]
fn foreign_libraries_next_to_the_program_stop_it() {
    let d = tempfile::tempdir().unwrap();
    let exe = d.path().join("crypton.exe");
    std::fs::copy(env!("CARGO_BIN_EXE_crypton"), &exe).unwrap();
    let run = || Command::new(&exe).arg("info").output().unwrap();
    assert!(run().status.success());
    std::fs::write(d.path().join("cualquiera.dll"), "x").unwrap();
    let o = run();
    assert_eq!(o.status.code(), Some(8));
    assert!(String::from_utf8_lossy(&o.stderr).contains("cualquiera.dll"));
    // Las que otras bibliotecas del sistema arrastran tampoco se cargan antes de
    // comprobarlo: si lo hicieran, con un archivo que no es una DLL ni arrancaría.
    for name in ["cryptbase.dll", "bcrypt.dll", "version.dll"] {
        let stray = d.path().join(name);
        std::fs::write(&stray, "x").unwrap();
        assert_eq!(run().status.code(), Some(8), "{name}");
        std::fs::remove_file(stray).unwrap();
    }
}

/// Un manifiesto o una carpeta `.local` ajenos harían que Windows cargara otras
/// bibliotecas antes de que el programa pudiera comprobar nada.
#[test]
#[cfg(windows)]
fn foreign_manifests_and_redirections_are_ignored() {
    // Por separado: con un manifiesto, Windows ya no mira la carpeta `.local`.
    for name in ["crypton.exe.manifest", "crypton.exe.local/bcrypt.dll"] {
        let d = tempfile::tempdir().unwrap();
        let exe = d.path().join("crypton.exe");
        std::fs::create_dir(d.path().join("crypton.exe.local")).unwrap();
        std::fs::write(d.path().join(name), "esto no vale\r\n").unwrap();
        std::fs::copy(env!("CARGO_BIN_EXE_crypton"), &exe).unwrap();
        let o = Command::new(&exe).arg("info").output();
        let code = o.map(|o| o.status.code()).map_err(|e| e.to_string());
        assert_eq!(code, Ok(Some(0)), "{name}");
    }
}

/// Lo que llega de internet sigue marcado al descifrarlo: si no, Windows no
/// avisaría al abrir un programa o un documento con macros. Solo pasa la zona,
/// nunca la dirección de la que se descargó.
#[test]
#[cfg(windows)]
fn decrypted_files_keep_the_internet_mark() {
    let d = tempfile::tempdir().unwrap();
    let home = d.path().join("ana");
    let p = |n: &str| d.path().join(n).to_string_lossy().into_owned();
    let cred = Some("una-credencial-larga");
    ok(crypton(&home, &["init"], cred));
    ok(crypton(
        &home,
        &["identity", "create", "--name", "Ana"],
        cred,
    ));
    std::fs::write(p("nota.txt"), "hola").unwrap();
    ok(crypton(
        &home,
        &["encrypt", &p("nota.txt"), "--to", "Ana"],
        cred,
    ));
    let mark = |n: &str| std::fs::read_to_string(p(&format!("{n}:Zone.Identifier")));
    ok(crypton(
        &home,
        &["decrypt", &p("nota.txt.crp"), "-o", &p("a.txt")],
        cred,
    ));
    assert!(mark("a.txt").is_err(), "lo local no se marca");

    let zone = "[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://ejemplo.test/x\r\n";
    std::fs::write(p("nota.txt.crp:Zone.Identifier"), zone).unwrap();
    ok(crypton(
        &home,
        &["decrypt", &p("nota.txt.crp"), "-o", &p("b.txt")],
        cred,
    ));
    let m = mark("b.txt").unwrap();
    assert!(m.contains("ZoneId=3") && !m.contains("ejemplo"), "{m}");
    assert_eq!(std::fs::read_to_string(p("b.txt")).unwrap(), "hola");
}

/// Si el programa se cierra de golpe al descifrar, queda un temporal sin cifrar
/// junto a la salida: se avisa la vez siguiente y se puede borrar.
#[test]
fn unfinished_decryptions_are_reported_and_cleaned() {
    let d = tempfile::tempdir().unwrap();
    let home = d.path().join("ana");
    let dir = d.path().join("salida");
    std::fs::create_dir(&dir).unwrap();
    let p = |n: &str| d.path().join(n).to_string_lossy().into_owned();
    let cred = Some("una-credencial-larga");
    ok(crypton(&home, &["init"], cred));
    ok(crypton(
        &home,
        &["identity", "create", "--name", "Ana"],
        cred,
    ));
    std::fs::write(p("nota.txt"), "hola").unwrap();
    ok(crypton(
        &home,
        &["encrypt", &p("nota.txt"), "--to", "Ana"],
        cred,
    ));
    let decrypt = |to: &str| {
        let to = dir.join(to).to_string_lossy().into_owned();
        ok(crypton(
            &home,
            &["decrypt", &p("nota.txt.crp"), "-o", &to],
            cred,
        ))
    };
    assert!(!decrypt("a.txt").contains("clean-leftovers"));

    let left = dir.join(".crypton-Ab12Cd.tmp");
    std::fs::write(&left, "a medio descifrar").unwrap();
    // Otra operación en marcha: tiene su temporal bloqueado.
    let busy = dir.join(".crypton-Ef34Gh.tmp");
    let running = std::fs::File::create(&busy).unwrap();
    running.lock().unwrap();
    let other = dir.join("mio.tmp");
    std::fs::write(&other, "x").unwrap();

    let out = decrypt("b.txt");
    assert!(out.contains("sin cifrar: 1"), "{out}");
    assert!(out.contains("clean-leftovers"), "{out}");
    assert!(left.exists(), "avisa, pero no borra por su cuenta");

    let folder = dir.to_string_lossy().into_owned();
    let out = ok(crypton(&home, &["host", "clean-leftovers", &folder], None));
    assert!(out.contains("borrados: 1"), "{out}");
    assert!(!left.exists() && busy.exists() && other.exists());
    assert!(dir.join("a.txt").exists() && dir.join("b.txt").exists());
    assert!(!decrypt("c.txt").contains("clean-leftovers"));
}

/// Un documento desmesurado se rechaza sin leerlo entero.
#[test]
fn oversized_documents_are_refused() {
    let d = tempfile::tempdir().unwrap();
    ok(crypton(d.path(), &["init"], Some("una-credencial-larga")));
    let big = d.path().join("enorme.json");
    let f = std::fs::File::create(&big).unwrap();
    f.set_len(65 * 1024 * 1024).unwrap();
    let args = ["contact", "import-revocation", big.to_str().unwrap()];
    let o = crypton(d.path(), &args, Some("una-credencial-larga"));
    assert!(!o.status.success());
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("demasiado grande"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let d = to.join(e.file_name());
        if e.path().is_dir() {
            copy_dir(&e.path(), &d);
        } else {
            std::fs::copy(e.path(), d).unwrap();
        }
    }
}

/// Un corte en cualquier momento del cambio de credencial deja o todo lo
/// anterior o todo lo nuevo, con sus identidades y conversaciones.
#[test]
fn an_interrupted_credential_change_leaves_all_or_nothing() {
    const OLD: &str = "credencial-uno";
    const NEW: &str = "credencial-dos";
    let d = tempfile::tempdir().unwrap();
    let p = |n: &str| d.path().join(n).to_string_lossy().into_owned();
    let (ana, blas) = (d.path().join("ana"), d.path().join("blas"));
    for (home, name, doc) in [(&ana, "Ana", "a.json"), (&blas, "Blas", "b.json")] {
        ok(crypton(home, &["init"], Some(OLD)));
        ok(crypton(
            home,
            &["identity", "create", "--name", name],
            Some(OLD),
        ));
        ok(crypton(
            home,
            &["identity", "export", name, "-o", &p(doc)],
            None,
        ));
    }
    ok(crypton(
        &ana,
        &["contact", "import", &p("b.json")],
        Some(OLD),
    ));
    ok(crypton(
        &ana,
        &["message", "card", "Blas", "-o", &p("t.crp")],
        Some(OLD),
    ));
    std::fs::write(p("doc.txt"), "datos").unwrap();
    ok(crypton(
        &ana,
        &["encrypt", &p("doc.txt"), "--to", "Ana", "-o", &p("doc.crp")],
        Some(OLD),
    ));

    let change = |home: &Path| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_crypton"))
            .arg("--home")
            .arg(home)
            .args(["--profile", "minimal", "--credential-stdin"])
            .args(["credential", "change"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        writeln!(child.stdin.as_mut().unwrap(), "{OLD}\n{NEW}").unwrap();
        drop(child.stdin.take());
        child
    };
    let whole = d.path().join("entero");
    copy_dir(&ana, &whole);
    let start = std::time::Instant::now();
    assert!(change(&whole).wait().unwrap().success());
    let took = start.elapsed();

    const CUTS: u32 = 12;
    let mut done = 0;
    for i in 0..CUTS {
        let home = d.path().join(format!("corte{i}"));
        copy_dir(&ana, &home);
        let mut child = change(&home);
        std::thread::sleep(took * (i + 1) / CUTS);
        let _ = child.kill();
        child.wait().unwrap();

        let works = |c| {
            crypton(&home, &["verify", &p("doc.crp")], Some(c))
                .status
                .success()
        };
        let (old, new) = (works(OLD), works(NEW));
        assert!(old != new, "corte {i}: antigua {old}, nueva {new}");
        done += u32::from(new);
        let o = crypton(
            &home,
            &["message", "list"],
            Some(if new { NEW } else { OLD }),
        );
        let err = String::from_utf8_lossy(&o.stderr).into_owned();
        let out = ok(o);
        assert!(out.contains("Blas"), "corte {i}: {out}");
        assert!(!format!("{out}{err}").contains("dañadas"), "corte {i}");
    }
    eprintln!("{done} de {CUTS} cortes, ya con la credencial nueva");
}
