//! ST-36 (el programa aislado no alcanza nada ajeno) y ST-37 (sus fallos no
//! afectan a CRYPTON).
#![cfg(any(windows, target_os = "linux"))]

use std::ffi::OsString;
use std::fs;
use std::net::{TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crypton_guardian::{advise, observe, review, Decision, Proposal, Snapshot, Sources, Trend};
use crypton_sandbox::{run, Failure, Limits, Request};
use crypton_update::Startup;

const HELPER: &str = env!("CARGO_BIN_EXE_crypton-cage");
const ATTACKER: &str = env!("CARGO_BIN_EXE_crypton-cage-attacker");
/// Margen para equipos cargados: los recintos esperan su turno.
const TIME: Duration = Duration::from_secs(60);

struct Scene {
    root: tempfile::TempDir,
}

impl Scene {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("programa")).unwrap();
        fs::create_dir(root.path().join("almacen")).unwrap();
        fs::write(root.path().join("almacen/secreto"), b"clave").unwrap();
        fs::copy(ATTACKER, root.path().join("programa").join(name())).unwrap();
        Self { root }
    }

    fn vault(&self) -> PathBuf {
        self.root.path().join("almacen")
    }

    fn folder(&self) -> PathBuf {
        self.root.path().join("programa")
    }

    fn run(&self, args: &[OsString], input: &[u8], limits: Limits) -> Result<Vec<u8>, Failure> {
        run(&Request {
            helper: Path::new(HELPER),
            folder: &self.folder(),
            program: &self.folder().join(name()),
            args,
            private: &[self.vault()],
            input,
            limits,
        })
    }

    fn order(&self, order: &str) -> Result<Vec<u8>, Failure> {
        self.run(&[order.into()], b"", limits())
    }
}

fn name() -> &'static str {
    if cfg!(windows) {
        "programa.exe"
    } else {
        "programa"
    }
}

fn limits() -> Limits {
    Limits {
        memory: 256 * 1024 * 1024,
        time: TIME,
        output: 64 * 1024,
    }
}

#[test]
fn st36_nothing_outside_the_cage_is_reachable() {
    let s = Scene::new();
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let ports = format!(
        "{},{}",
        tcp.local_addr().unwrap().port(),
        udp.local_addr().unwrap().port()
    );
    let secret = s.vault().join("secreto");
    let args: Vec<OsString> = vec![
        "atacar".into(),
        secret.clone().into(),
        s.vault().into(),
        ports.clone().into(),
    ];

    let out = String::from_utf8(s.run(&args, b"", limits()).unwrap()).unwrap();
    let (allowed, forbidden): (Vec<&str>, Vec<&str>) = out
        .lines()
        .partition(|l| l.starts_with("escribir_en_lo_suyo=") || l.starts_with("hilos="));
    assert_eq!(allowed, ["escribir_en_lo_suyo=si", "hilos=si"], "{out}");
    assert!(forbidden.len() >= 12, "{out}");
    assert!(forbidden.iter().all(|l| l.ends_with("=no")), "{out}");
    assert!(udp.recv(&mut [0; 16]).is_err(), "ha llegado un mensaje UDP");
    assert_eq!(fs::read(&secret).unwrap(), b"clave");
    assert_eq!(fs::read_dir(s.vault()).unwrap().count(), 1);
    assert_eq!(fs::read_dir(s.folder()).unwrap().count(), 1);

    // Contraprueba: suelto, el mismo programa sí lo consigue. Sin esto, un
    // ataque mal escrito pasaría por aislamiento.
    let own = s.root.path().join("suelto");
    fs::create_dir(&own).unwrap();
    fs::copy(ATTACKER, own.join(name())).unwrap();
    let free = std::process::Command::new(own.join(name()))
        .args(&args)
        .current_dir(&own)
        .output()
        .unwrap();
    let free = String::from_utf8(free.stdout).unwrap();
    for l in [
        "leer=si",
        "listar=si",
        "tcp=si",
        "otro_proceso=si",
        "borrar=si",
    ] {
        assert!(free.lines().any(|x| x == l), "falta {l}:\n{free}");
    }
    assert!(udp.recv(&mut [0; 16]).is_ok());
}

#[test]
fn st36_the_environment_is_not_passed_on() {
    let s = Scene::new();
    let out = String::from_utf8(s.order("entorno").unwrap()).unwrap();
    for (k, _) in out.lines().filter_map(|l| l.split_once('=')) {
        assert!(
            // Windows añade algunas propias del recinto.
            ["SystemRoot", "TEMP", "TMP", "TMPDIR", "LOCALAPPDATA"].contains(&k),
            "{k} no debería estar:\n{out}"
        );
    }
}

/// Un archivo o conexión que CRYPTON heredó sin saberlo no llega al programa.
#[cfg(target_os = "linux")]
#[test]
fn st36_inherited_files_are_closed() {
    use rustix::io::{fcntl_setfd, FdFlags};
    use std::io::Read;
    use std::os::unix::net::UnixStream;

    let s = Scene::new();
    // Mientras alguien conserve `ours`, `theirs` no ve el final.
    let pair = || {
        let (ours, theirs) = UnixStream::pair().unwrap();
        fcntl_setfd(&ours, FdFlags::empty()).unwrap();
        theirs
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        (ours, theirs)
    };

    // Contraprueba: suelto, el programa sí lo conserva.
    let (ours, mut theirs) = pair();
    let mut free = std::process::Command::new(ATTACKER)
        .arg("colgarse")
        .spawn()
        .unwrap();
    drop(ours);
    let kept = theirs.read(&mut [0]).is_err();
    free.kill().unwrap();
    free.wait().unwrap();
    assert!(kept);

    let (ours, mut theirs) = pair();
    std::thread::scope(|t| {
        let caged = t.spawn(|| {
            let time = Duration::from_secs(8);
            s.run(&["colgarse".into()], b"", Limits { time, ..limits() })
        });
        // Tiempo de sobra para que el programa esté en marcha.
        std::thread::sleep(Duration::from_secs(2));
        drop(ours);
        assert_eq!(theirs.read(&mut [0]).unwrap(), 0);
        assert!(!caged.is_finished(), "ya había terminado");
        let r = caged.join().unwrap();
        assert!(matches!(r, Err(Failure::TimedOut)), "{r:?}");
    });
}

/// Si lo que debe ser privado se puede leer, el programa no llega a arrancar.
#[test]
fn st36_a_leaking_cage_runs_nothing() {
    let s = Scene::new();
    // Algo que el recinto permite leer en cualquier equipo.
    let readable = if cfg!(windows) {
        PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32")
    } else {
        PathBuf::from("/usr/lib")
    };
    let r = run(&Request {
        helper: Path::new(HELPER),
        folder: &s.folder(),
        program: &s.folder().join(name()),
        args: &["eco".into()],
        private: &[readable],
        input: b"hola",
        limits: limits(),
    });
    assert!(matches!(r, Err(Failure::NotIsolated)), "{r:?}");
}

#[test]
fn bad_requests_are_rejected() {
    let s = Scene::new();
    let folder = s.folder();
    let program = folder.join(name());
    let args = ["eco".into()];
    let ask = |program: &Path, private: &[PathBuf], limits| {
        run(&Request {
            helper: Path::new(HELPER),
            folder: &folder,
            program,
            args: &args,
            private,
            input: b"",
            limits,
        })
    };
    let zero = Limits {
        memory: 0,
        ..limits()
    };
    for r in [
        ask(Path::new(ATTACKER), &[], limits()),
        ask(&program, &[s.root.path().join("no-existe")], limits()),
        ask(&program, &[s.root.path().to_owned()], limits()),
        ask(&program, std::slice::from_ref(&folder), limits()),
        ask(&program, &[], zero),
    ] {
        assert!(matches!(r, Err(Failure::Invalid(_))), "{r:?}");
    }
}

#[test]
fn input_and_output_go_through_unchanged() {
    let s = Scene::new();
    // Más que lo que cabe en una tubería, en los dos sentidos.
    let input: Vec<u8> = (0..300_000u32).map(|n| (n % 251) as u8).collect();
    let big = Limits {
        output: input.len(),
        ..limits()
    };
    assert_eq!(s.run(&["eco".into()], &input, big).unwrap(), input);
    let small = Limits {
        output: input.len() - 1,
        ..limits()
    };
    let r = s.run(&["eco".into()], &input, small);
    assert!(matches!(r, Err(Failure::TooMuchOutput)), "{r:?}");
}

#[test]
fn st37_failures_are_contained_and_the_rules_still_answer() {
    let s = Scene::new();
    let startup = Startup::NotPortable;
    let state = Snapshot {
        startup: &startup,
        platform_declared: false,
        keystore: None,
        storage: None,
        trend: Trend::default(),
        session: None,
    };
    let before = advise(&observe(&state));
    assert!(!before.is_empty());

    for order in ["morir", "salir", "memoria"] {
        let r = s.order(order);
        assert!(matches!(r, Err(Failure::Crashed)), "{order}: {r:?}");
    }
    let r = s.order("inundar");
    assert!(matches!(r, Err(Failure::TooMuchOutput)), "{r:?}");
    assert_eq!(advise(&observe(&state)), before);

    // Una respuesta correcta entra por la misma puerta que las reglas.
    let first = &before[0];
    let answer = format!(
        r#"{{"cause":"{}","action":"{}","evidence":["{}"]}}"#,
        first.cause.code(),
        first.action.code(),
        first.evidence[0].code()
    );
    let out = s.run(&["eco".into()], answer.as_bytes(), limits()).unwrap();
    let proposal = Proposal::parse(&out).unwrap();
    let decision = review(&proposal, &state, Sources::default(), Instant::now()).unwrap();
    assert!(matches!(decision, Decision::Show(a) if a == *first));
}

/// Un programa que no termina se corta a tiempo y no queda vivo.
#[test]
fn st37_a_hung_program_is_killed() {
    let s = Scene::new();
    for order in ["colgarse", "girar"] {
        // Puede tocarle esperar turno: se repite si el tiempo se fue en eso.
        let short = Limits {
            time: Duration::from_secs(5),
            ..limits()
        };
        let r = loop {
            let start = Instant::now();
            let r = s.run(&[order.into()], b"", short);
            assert!(start.elapsed() < Duration::from_secs(8), "{order}");
            if !matches!(r, Err(Failure::Busy)) {
                break r;
            }
        };
        assert!(matches!(r, Err(Failure::TimedOut)), "{order}: {r:?}");
    }
    // Un programa vivo impediría borrar o cambiar su archivo en Windows.
    fs::remove_file(s.folder().join(name())).unwrap();
}
