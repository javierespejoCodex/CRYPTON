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
        None,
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
    assert!(info.contains("CRP 0.1") && info.contains("Bob"));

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
