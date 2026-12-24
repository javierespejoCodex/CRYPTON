//! CRYPTON Portable de extremo a extremo (etapa 2): el ejecutable real se
//! instala en un «USB» (carpeta) y se usa desde allí, con el equipo
//! anfitrión simulado por variables de entorno.
//!
//! Cubre RNF-15 (sin instalación ni datos en el anfitrión), operación
//! offline, ST-01 (robo simulado, también con segundo factor), ST-04 y
//! ST-05 (software alterado y archivos inesperados), ST-11 y ST-12
//! (paquete con firma no válida y *rollback*) y CU-12 (reparación).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use crypton_update::{write_release, ReleaseKey, Version};

struct Host {
    dirs: Vec<PathBuf>,
}

impl Host {
    fn new(base: &Path) -> Self {
        let dirs: Vec<PathBuf> = [
            "appdata",
            "localappdata",
            "home",
            "xdg-data",
            "xdg-config",
            "temp",
        ]
        .iter()
        .map(|n| base.join("anfitrion").join(n))
        .collect();
        for d in &dirs {
            fs::create_dir_all(d).unwrap();
        }
        Self { dirs }
    }

    fn command(&self, exe: &Path) -> Command {
        let mut c = Command::new(exe);
        for v in ["CRYPTON_HOME", "CRYPTON_ACCOUNT", "CRYPTON_KEY_FILE"] {
            c.env_remove(v);
        }
        let d = &self.dirs;
        c.env("APPDATA", &d[0])
            .env("LOCALAPPDATA", &d[1])
            .env("HOME", &d[2])
            .env("USERPROFILE", &d[2])
            .env("XDG_DATA_HOME", &d[3])
            .env("XDG_CONFIG_HOME", &d[4])
            .env("TEMP", &d[5])
            .env("TMP", &d[5])
            .env("TMPDIR", &d[5]);
        c
    }

    /// Archivos que CRYPTON haya dejado en el anfitrión.
    fn traces(&self) -> Vec<PathBuf> {
        fn walk(d: &Path, out: &mut Vec<PathBuf>) {
            for e in fs::read_dir(d).unwrap().flatten() {
                if e.path().is_dir() {
                    walk(&e.path(), out);
                }
                out.push(e.path());
            }
        }
        let mut out = vec![];
        for d in &self.dirs {
            walk(d, &mut out);
        }
        out
    }

    fn run(&self, exe: &Path, args: &[&str], stdin: Option<&str>) -> Output {
        let mut child = self
            .command(exe)
            .args(if stdin.is_some() {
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
        if let Some(s) = stdin {
            writeln!(child.stdin.as_mut().unwrap(), "{s}").unwrap();
        }
        drop(child.stdin.take());
        child.wait_with_output().unwrap()
    }
}

fn text(o: &Output) -> String {
    format!(
        "código {:?}\nstdout: {}\nstderr: {}",
        o.status.code(),
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn ok(o: Output) -> String {
    assert!(o.status.success(), "{}", text(&o));
    String::from_utf8(o.stdout).unwrap()
}

fn fails(o: Output, code: i32) -> String {
    assert_eq!(o.status.code(), Some(code), "{}", text(&o));
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn platform() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

fn exe_name() -> String {
    format!("crypton{}", std::env::consts::EXE_SUFFIX)
}

/// Paquete firmado con el ejecutable real de la CLI.
fn package(dir: &Path, key: &ReleaseKey, version: Version) {
    let bin = dir.join("bin").join(platform());
    fs::create_dir_all(&bin).unwrap();
    fs::copy(env!("CARGO_BIN_EXE_crypton"), bin.join(exe_name())).unwrap();
    fs::create_dir_all(dir.join("docs")).unwrap();
    fs::write(dir.join("docs").join("LEEME.txt"), "CRYPTON Portable").unwrap();
    write_release(dir, key, version, version, 1_700_000_000).unwrap();
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn copy_tree(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for e in fs::read_dir(src).unwrap().flatten() {
        let to = dst.join(e.file_name());
        if e.path().is_dir() {
            copy_tree(&e.path(), &to);
        } else {
            fs::copy(e.path(), to).unwrap();
        }
    }
}

const CRED: &str = "credencial-portable";

#[test]
fn portable_medium_end_to_end() {
    let d = tempfile::tempdir().unwrap();
    let host = Host::new(d.path());
    let local = Path::new(env!("CARGO_BIN_EXE_crypton"));
    let key = ReleaseKey::generate();
    let pk = hex(&key.public_key());
    let p = |n: &str| d.path().join(n);
    let s = |p: &Path| p.to_string_lossy().into_owned();

    // ---- instalación desde un paquete firmado (CU-13) ----
    package(&p("paquete"), &key, Version::current());
    let usb = p("usb").join("CRYPTON");
    let out = ok(host.run(
        local,
        &[
            "medium",
            "install",
            "--from",
            &s(&p("paquete")),
            "--to",
            &s(&usb),
            "--pubkey",
            &pk,
            "--yes",
        ],
        None,
    ));
    assert!(out.contains("medio nuevo"), "{out}");
    let exe = usb.join("bin").join(platform()).join(exe_name());
    assert!(exe.is_file() && usb.join("recovery").is_dir());

    let out = ok(host.run(&exe, &["medium", "verify", "--pubkey", &pk], None));
    assert!(out.contains("íntegro y auténtico"), "{out}");

    // ---- uso desde el medio, sin --home ni --profile (RNF-15) ----
    ok(host.run(&exe, &["init"], Some(CRED)));
    assert!(usb.join("keystore").join("keystore.json").is_file());
    ok(host.run(&exe, &["identity", "create", "--name", "Ana"], Some(CRED)));
    let info = ok(host.run(&exe, &["info"], None));
    assert!(
        info.contains("Medio portable") && info.contains("portable"),
        "{info}"
    );

    let datos = usb.join("containers");
    fs::write(p("nota.txt"), "contenido confidencial").unwrap();
    let crp = datos.join("nota.crp");
    ok(host.run(
        &exe,
        &["encrypt", &s(&p("nota.txt")), "--to", "Ana", "-o", &s(&crp)],
        Some(CRED),
    ));
    ok(host.run(
        &exe,
        &["decrypt", &s(&crp), "-o", &s(&p("nota.out"))],
        Some(CRED),
    ));
    assert_eq!(
        fs::read_to_string(p("nota.out")).unwrap(),
        "contenido confidencial"
    );

    // Nada en el anfitrión: ni datos ni temporales.
    assert!(host.traces().is_empty(), "rastros: {:?}", host.traces());

    // ---- ST-01: robo simulado ----
    let thief = p("ladron").join("CRYPTON");
    copy_tree(&usb, &thief);
    let thief_exe = thief.join("bin").join(platform()).join(exe_name());
    fails(
        host.run(
            &thief_exe,
            &[
                "decrypt",
                &s(&thief.join("containers").join("nota.crp")),
                "-o",
                &s(&p("robado.txt")),
            ],
            Some("adivina-1234"),
        ),
        3,
    );
    assert!(!p("robado.txt").exists());
    let ks = fs::read_to_string(thief.join("keystore").join("keystore.json")).unwrap();
    assert!(!ks.contains(CRED));

    // ---- segundo factor: archivo de clave fuera del medio (D-03 A) ----
    let err = fails(
        host.run(
            &exe,
            &[
                "credential",
                "key-file",
                "create",
                &s(&usb.join("llave.key")),
            ],
            Some(CRED),
        ),
        1,
    );
    assert!(err.contains("dentro del medio"), "{err}");
    let llave = p("otro-dispositivo").join("llave.key");
    fs::create_dir_all(llave.parent().unwrap()).unwrap();
    ok(host.run(
        &exe,
        &["credential", "key-file", "create", &s(&llave)],
        Some(CRED),
    ));
    let list = ok(host.run(&exe, &["account", "list"], None));
    assert!(list.contains("archivo de clave"), "{list}");

    // Robo del medio con la credencial observada, pero sin el archivo.
    let thief2 = p("ladron2").join("CRYPTON");
    copy_tree(&usb, &thief2);
    let thief2_exe = thief2.join("bin").join(platform()).join(exe_name());
    let err = fails(
        host.run(
            &thief2_exe,
            &[
                "decrypt",
                &s(&thief2.join("containers").join("nota.crp")),
                "-o",
                &s(&p("robado2.txt")),
            ],
            Some(CRED),
        ),
        1,
    );
    assert!(err.contains("archivo de clave"), "{err}");
    // Con otro archivo: el mismo fallo que una credencial errónea.
    let falsa = p("falsa.key");
    fs::write(&falsa, format!("crypton-keyfile/v1\n{}\n", "ab".repeat(32))).unwrap();
    fails(
        host.run(
            &thief2_exe,
            &[
                "--key-file",
                &s(&falsa),
                "decrypt",
                &s(&thief2.join("containers").join("nota.crp")),
                "-o",
                &s(&p("robado2.txt")),
            ],
            Some(CRED),
        ),
        3,
    );
    // Su titular, con el archivo, sí.
    ok(host.run(
        &exe,
        &[
            "--key-file",
            &s(&llave),
            "decrypt",
            &s(&crp),
            "-o",
            &s(&p("nota2.out")),
            "--force",
        ],
        Some(CRED),
    ));

    // ---- ST-05: archivo inesperado → aviso; junto a los programas, bloqueo ----
    fs::write(usb.join("autorun.inf"), "x").unwrap();
    let o = host.run(&exe, &["list"], None);
    assert!(o.status.success(), "{}", text(&o));
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("inesperado"),
        "{}",
        text(&o)
    );
    fs::remove_file(usb.join("autorun.inf")).unwrap();
    fs::write(exe.with_file_name("ayuda.dll"), "x").unwrap();
    let err = fails(host.run(&exe, &["list"], None), 8);
    assert!(err.contains("ayuda.dll"), "{err}");
    // El diagnóstico sigue disponible y también lo dice.
    let args = ["medium", "verify", "--pubkey", &pk];
    assert!(fails(host.run(&exe, &args, None), 8).contains("ayuda.dll"));
    fs::remove_file(exe.with_file_name("ayuda.dll")).unwrap();

    // ---- ST-04: software alterado → no ejecuta; CU-12: reparación ----
    fs::write(usb.join("docs").join("LEEME.txt"), "alterado").unwrap();
    let err = fails(host.run(&exe, &["list"], None), 8);
    assert!(err.contains("modificado"), "{err}");
    fails(
        host.run(&exe, &["medium", "verify", "--pubkey", &pk], None),
        8,
    );
    let out = ok(host.run(&exe, &["medium", "repair", "--pubkey", &pk, "--yes"], None));
    assert!(out.contains("Reinstalada"), "{out}");
    let out = ok(host.run(&exe, &["medium", "repair", "--pubkey", &pk, "--yes"], None));
    assert!(out.contains("nada que reparar"), "{out}");
    // Con la copia de recuperación alterada, no se repara.
    let copia = p("copia-mala").join("CRYPTON");
    copy_tree(&usb, &copia);
    fs::write(copia.join("docs").join("LEEME.txt"), "alterado").unwrap();
    let rec = copia.join("recovery").join(Version::current().to_string());
    fs::write(rec.join("docs").join("LEEME.txt"), "malicioso").unwrap();
    let args = [
        "medium",
        "repair",
        "--root",
        &s(&copia),
        "--pubkey",
        &pk,
        "--yes",
    ];
    let err = fails(host.run(local, &args, None), 9);
    assert!(err.contains("copia de recuperación"), "{err}");
    assert_eq!(
        fs::read_to_string(copia.join("docs").join("LEEME.txt")).unwrap(),
        "alterado"
    );
    // Con un paquete firmado de la misma versión, sí; con otro firmante, no.
    let ajeno = p("paquete-ajeno");
    package(&ajeno, &ReleaseKey::generate(), Version::current());
    let con = |paquete: &Path| {
        let paquete = s(paquete);
        let args = [&args[..], &["--from", &paquete]].concat();
        host.run(local, &args, None)
    };
    fails(con(&ajeno), 9);
    let bueno = p("paquete-igual");
    package(&bueno, &key, Version::current());
    let out = ok(con(&bueno));
    assert!(out.contains("Reinstalada"), "{out}");
    assert_eq!(
        fs::read_to_string(rec.join("docs").join("LEEME.txt")).unwrap(),
        "CRYPTON Portable",
        "la copia de recuperación también se renueva"
    );

    // Lo mismo desde el propio medio con las órdenes de Guardian.
    ok(host.run(&exe, &["guardian", "status", "--pubkey", &pk], None));
    fs::write(usb.join("docs").join("LEEME.txt"), "alterado").unwrap();
    let o = host.run(&exe, &["guardian", "status", "--pubkey", &pk], None);
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    fails(o, 8);
    assert!(out.contains("guardian apply repair_software"), "{out}");
    let out = ok(host.run(&exe, &["guardian", "plan", "--pubkey", &pk], None));
    assert!(out.contains("No se ha cambiado nada"), "{out}");
    let apply = ["guardian", "apply", "repair_software", "--pubkey", &pk];
    fails(host.run(&exe, &apply, None), 1);
    assert_eq!(
        fs::read_to_string(usb.join("docs").join("LEEME.txt")).unwrap(),
        "alterado"
    );
    let out = ok(host.run(&exe, &[&apply[..], &["--yes"]].concat(), None));
    assert!(out.contains("Reinstalada"), "{out}");

    ok(host.run(&exe, &["list"], None));
    assert!(
        usb.join("keystore").join("keystore.json").is_file(),
        "datos intactos"
    );

    // ---- ST-11 y ST-12: paquetes rechazados sin tocar el medio ----
    let otra = ReleaseKey::generate();
    package(
        &p("paquete-falso"),
        &otra,
        Version {
            major: 9,
            minor: 0,
            patch: 0,
        },
    );
    fails(
        host.run(
            local,
            &[
                "medium",
                "install",
                "--from",
                &s(&p("paquete-falso")),
                "--to",
                &s(&usb),
                "--pubkey",
                &pk,
                "--yes",
            ],
            None,
        ),
        9,
    );
    package(
        &p("paquete-viejo"),
        &key,
        Version {
            major: 0,
            minor: 0,
            patch: 1,
        },
    );
    let err = fails(
        host.run(
            local,
            &[
                "medium",
                "install",
                "--from",
                &s(&p("paquete-viejo")),
                "--to",
                &s(&usb),
                "--pubkey",
                &pk,
                "--yes",
            ],
            None,
        ),
        9,
    );
    assert!(err.contains("anterior"), "{err}");
    ok(host.run(&exe, &["medium", "verify", "--pubkey", &pk], None));

    assert!(host.traces().is_empty(), "rastros: {:?}", host.traces());
}
