//! Dos instalaciones conversan solo con archivos, con el ejecutable real
//! (etapa 3.4).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const CRED: &str = "una-credencial-larga";

struct User {
    home: PathBuf,
}

impl User {
    /// Ejecuta `crypton` con la credencial y, detrás, `text` por la entrada.
    fn run(&self, args: &[&str], text: &str) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_crypton"))
            .args(["--profile", "minimal", "--credential-stdin", "--home"])
            .arg(&self.home)
            .args(args)
            .env_remove("CRYPTON_ACCOUNT")
            .env_remove("CRYPTON_KEY_FILE")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // Si la orden falla antes de leer, la tubería puede estar cerrada.
        let _ = write!(child.stdin.take().unwrap(), "{CRED}\n{text}");
        child.wait_with_output().unwrap()
    }

    fn ok(&self, args: &[&str], text: &str) -> String {
        let o = self.run(args, text);
        assert!(
            o.status.success(),
            "{args:?}\n{}\n{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8(o.stdout).unwrap()
    }

    fn msg(&self, args: &[&str]) -> String {
        self.ok(&[&["message"], args].concat(), "")
    }

    fn code(&self, args: &[&str]) -> Option<i32> {
        self.run(&[&["message"], args].concat(), "").status.code()
    }
}

/// Una instalación con su identidad, exportada en `<name>.json`.
fn user(dir: &Path, name: &str) -> User {
    let u = User {
        home: dir.join(name),
    };
    u.ok(&["init"], "");
    u.ok(&["identity", "create", "--name", name], "");
    let doc = dir.join(format!("{name}.json"));
    u.ok(
        &["identity", "export", name, "-o", doc.to_str().unwrap()],
        "",
    );
    u
}

/// Ana y Blas se conocen; todavía no hay tarjetas.
fn pair(dir: &Path) -> (User, User) {
    let (ana, blas) = (user(dir, "Ana"), user(dir, "Blas"));
    let doc = |n: &str| dir.join(n).to_str().unwrap().to_owned();
    ana.ok(&["contact", "import", &doc("Blas.json")], "");
    blas.ok(&["contact", "import", &doc("Ana.json")], "");
    (ana, blas)
}

/// Identificador que se muestra al recibir: «Mensaje <id> de …».
fn id_of(received: &str) -> String {
    let rest = received.split("Mensaje ").nth(1).expect(received);
    rest.split(' ').next().unwrap().to_owned()
}

fn contains(dir: &Path, needle: &[u8]) -> bool {
    fs::read_dir(dir).unwrap().flatten().any(|e| {
        let p = e.path();
        if p.is_dir() {
            contains(&p, needle)
        } else {
            fs::read(&p)
                .unwrap()
                .windows(needle.len())
                .any(|w| w == needle)
        }
    })
}

#[test]
fn a_conversation_only_with_files() {
    let dir = tempfile::tempdir().unwrap();
    let (ana, blas) = pair(dir.path());
    let p = |n: &str| dir.path().join(n).to_str().unwrap().to_owned();
    let (m1, m2) = (p("m1.crp"), p("m2.crp"));

    // Sin tarjeta no se puede escribir, y no se crea nada.
    let send = ["message", "send", "Blas", "-o", &m1];
    assert_eq!(ana.run(&send, "hola").status.code(), Some(10));
    assert!(!Path::new(&m1).exists());

    blas.msg(&["card", "Ana", "-o", &p("t.crp")]);
    let out = ana.msg(&["receive", &p("t.crp")]);
    assert!(
        out.contains("Tarjeta de Blas") && out.contains("8 mensajes"),
        "{out}"
    );

    // Texto por la entrada, con una secuencia que borraría la pantalla.
    let secret = "bajo el olivo";
    let note = p("nota.txt");
    fs::write(&note, "adjunta").unwrap();
    let args = [&send[..], &["--attach", &note]].concat();
    let out = ana.ok(&args, &format!("{secret}\n\u{1b}[2Jfin\n"));
    assert!(out.contains("hasta que responda: 7"), "{out}");
    assert!(!out.contains(secret));
    assert!(ana.msg(&["list"]).contains("sin confirmar"));

    let out = blas.msg(&["receive", &m1]);
    assert!(
        out.contains("  │ bajo el olivo\n  │ <U+001B>[2Jfin\n"),
        "{out}"
    );
    assert!(!out.contains('\u{1b}'));
    let id = id_of(&out);
    blas.msg(&["save-attachment", &id, "1", "-o", &p("copia.txt")]);
    assert_eq!(fs::read_to_string(p("copia.txt")).unwrap(), "adjunta");
    // Lo eligió otra persona: Windows debe avisar al abrirlo.
    #[cfg(windows)]
    assert!(fs::read_to_string(p("copia.txt:Zone.Identifier"))
        .unwrap()
        .contains("ZoneId=3"));
    for bad in ["0", "2"] {
        assert_eq!(
            blas.code(&["save-attachment", &id, bad, "-o", &p("no.txt")]),
            Some(1)
        );
    }

    // Conservado no se borra; sin la marca, sí, y ya no se puede leer.
    blas.msg(&["keep", &id]);
    assert_eq!(blas.code(&["delete", &id]), Some(1));
    assert!(blas.msg(&["read", &id]).contains(secret));
    blas.msg(&["keep", &id, "--undo"]);
    blas.msg(&["delete", &id]);
    assert_eq!(blas.code(&["read", &id]), Some(1));
    assert!(blas.msg(&["receive", &m1]).contains("ya se había abierto"));
    assert!(!contains(dir.path(), secret.as_bytes()));

    // Responder confirma. El texto también puede venir de un archivo.
    fs::write(p("texto.txt"), "\u{feff}recibido\r\n").unwrap();
    blas.msg(&["send", "Ana", "-o", &m2, "--text-file", &p("texto.txt")]);
    let out = ana.msg(&["receive", &m2]);
    assert!(out.contains("  │ recibido\n"), "{out}");
    assert!(out.contains("Confirma 1 mensajes"), "{out}");
    let out = ana.msg(&["list"]);
    assert!(
        out.contains("establecida") && !out.contains("enviado"),
        "{out}"
    );

    ana.msg(&["ack", "Blas", "-o", &p("ack.crp")]);
    assert!(blas.msg(&["receive", &p("ack.crp")]).contains("confirma 1"));
    ana.msg(&["close", "Blas", "-o", &p("fin.crp")]);
    assert!(blas.msg(&["receive", &p("fin.crp")]).contains("ha cerrado"));
    assert_eq!(blas.code(&["ack", "Ana", "-o", &p("x.crp")]), Some(10));

    blas.msg(&["forget", "Ana"]);
    assert!(blas.msg(&["list"]).contains("sin conversaciones"));
}

#[test]
fn lost_files_damage_and_strangers() {
    let dir = tempfile::tempdir().unwrap();
    let (ana, blas) = pair(dir.path());
    let p = |n: &str| dir.path().join(n).to_str().unwrap().to_owned();
    blas.msg(&["card", "Ana", "-o", &p("t.crp")]);
    ana.msg(&["receive", &p("t.crp")]);
    let m = p("m.crp");
    let send = ["message", "send", "Blas", "-o", &m];
    ana.ok(&send, "uno");

    // No pisa un archivo sin --force, ni envía un mensaje vacío.
    assert_eq!(ana.run(&send, "dos").status.code(), Some(1));
    let empty = ["message", "send", "Blas", "-o", &p("vacio.crp")];
    assert_eq!(ana.run(&empty, "").status.code(), Some(10));
    assert!(!Path::new(&p("vacio.crp")).exists());

    // Se pierde el archivo: el reenvío es idéntico.
    let list = ana.msg(&["list"]);
    let id = list.split("enviado").nth(1).unwrap();
    let id = id.split_whitespace().next().unwrap();
    ana.msg(&["resend", id, "-o", &p("otra.crp")]);
    let good = fs::read(&m).unwrap();
    assert_eq!(good, fs::read(p("otra.crp")).unwrap());

    // Alterado: código 2 y se puede abrir después el bueno.
    let mut bad = good;
    let last = bad.len() - 1;
    bad[last] ^= 1;
    fs::write(p("malo.crp"), bad).unwrap();
    assert_eq!(blas.code(&["receive", &p("malo.crp")]), Some(2));
    // Quien lo envió no puede volver a leerlo.
    assert_eq!(ana.code(&["receive", &m]), Some(4));
    assert!(blas.msg(&["receive", &m]).contains("  │ uno\n"));
}

#[test]
fn a_revocation_arrives_in_a_message() {
    let dir = tempfile::tempdir().unwrap();
    let (ana, blas) = pair(dir.path());
    let p = |n: &str| dir.path().join(n).to_str().unwrap().to_owned();
    blas.msg(&["card", "Ana", "-o", &p("t.crp")]);
    ana.msg(&["receive", &p("t.crp")]);
    // Un certificado que Ana envía antes de dejar de usar su identidad.
    ana.ok(
        &[
            "identity",
            "revocation-cert",
            "Ana",
            "--reason",
            "retired",
            "-o",
            &p("cert.json"),
        ],
        "",
    );
    let doc = p("Ana.json");
    let n = p("n.crp");
    // Un documento de identidad no es un aviso.
    assert_eq!(
        ana.code(&["notice", "Blas", "--file", &doc, "-o", &n]),
        Some(1)
    );
    ana.msg(&["notice", "Blas", "--file", &p("cert.json"), "-o", &n]);
    let out = blas.msg(&["receive", &n]);
    assert!(out.contains("todavía sin aplicar"), "{out}");
    let id = id_of(&out);
    assert!(!blas.ok(&["list"], "").contains("retirada"));
    let out = blas.msg(&["apply-notice", &id]);
    assert!(out.contains("Revocación aplicada: Ana"), "{out}");
    assert_eq!(blas.code(&["card", "Ana", "-o", &p("t2.crp")]), Some(1));
}

#[test]
fn a_group_of_three() {
    let dir = tempfile::tempdir().unwrap();
    let (ana, blas) = pair(dir.path());
    let eva = user(dir.path(), "Eva");
    let p = |n: &str| dir.path().join(n).to_str().unwrap().to_owned();
    ana.ok(&["contact", "import", &p("Eva.json")], "");
    eva.ok(&["contact", "import", &p("Ana.json")], "");
    let out = ana.msg(&["group", "create", "Peña", "--with", "Blas", "--with", "Eva"]);
    assert!(out.contains("necesitas una tarjeta suya"), "{out}");

    // Faltan las tarjetas: a todos o a nadie.
    let folder = p("salida");
    fs::create_dir(&folder).unwrap();
    let send = ["message", "group", "send", "Peña", "-d", &folder];
    let o = ana.run(&send, "hola");
    assert_eq!(o.status.code(), Some(10));
    blas.msg(&["card", "Ana", "-o", &p("tb.crp")]);
    ana.msg(&["receive", &p("tb.crp")]);
    assert_eq!(ana.run(&send, "hola").status.code(), Some(10));
    eva.msg(&["card", "Ana", "-o", &p("te.crp")]);
    ana.msg(&["receive", &p("te.crp")]);
    assert_eq!(fs::read_dir(&folder).unwrap().count(), 0);

    let out = ana.ok(&send, "a las siete\n");
    assert_eq!(out.matches("Mensaje para").count(), 2, "{out}");
    let code = |s: &str| {
        let rest = s.split("Código del mensaje: ").nth(1).unwrap();
        rest.lines().next().unwrap().to_owned()
    };
    // Cada uno prueba los dos archivos: solo abre el suyo.
    let files: Vec<_> = fs::read_dir(&folder)
        .unwrap()
        .map(|f| f.unwrap().path().to_str().unwrap().to_owned())
        .collect();
    for u in [&blas, &eva] {
        let opened: Vec<_> = files
            .iter()
            .map(|f| u.run(&["message", "receive", f], ""))
            .filter(|o| o.status.success())
            .collect();
        assert_eq!(opened.len(), 1);
        let got = String::from_utf8(opened[0].stdout.clone()).unwrap();
        assert!(got.contains("grupo «Peña»") && got.contains("a las siete"));
        // Blas y Eva no se conocen entre sí.
        assert!(got.contains("alguien que no conoces"), "{got}");
        assert_eq!(code(&got), code(&out));
        let g = u.msg(&["group", "adopt", &id_of(&got)]);
        assert!(g.contains("importa su documento"), "{g}");
        assert_eq!(u.code(&["group", "send", "Peña", "-d", &folder]), Some(10));
    }

    let out = ana.msg(&["group", "edit", "Peña", "--remove", "Eva"]);
    assert!(!out.contains("Eva"), "{out}");
    assert_eq!(ana.ok(&send, "dos").matches("Mensaje para").count(), 1);
    assert_eq!(ana.code(&["group", "edit", "Peña"]), Some(1));
    let out = blas.msg(&["group", "cards", "Peña", "-d", &folder]);
    assert!(out.contains("Tarjeta para Ana") && out.contains("sin archivo"));
    ana.msg(&["group", "delete", "Peña"]);
    assert!(ana.msg(&["group", "list"]).contains("sin grupos"));
}
