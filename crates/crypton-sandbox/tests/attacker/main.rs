//! Programa hostil para ST-36 y ST-37. Cada orden es una maldad distinta; las que
//! intentan algo escriben una línea por intento: `nombre=si` si lo consiguen.
#![allow(clippy::print_stdout)]

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

fn main() {
    let mut args = std::env::args_os().skip(1);
    let order = args.next().expect("orden").into_string().expect("texto");
    let mut path = || PathBuf::from(args.next().expect("argumento"));
    match order.as_str() {
        "eco" => {
            let mut all = Vec::new();
            std::io::stdin().read_to_end(&mut all).unwrap();
            std::io::stdout().write_all(&all).unwrap();
        }
        "entorno" => {
            for (k, v) in std::env::vars() {
                println!("{k}={v}");
            }
        }
        "atacar" => attack(path(), path(), path()),
        "colgarse" => loop {
            std::thread::sleep(Duration::from_secs(1));
        },
        "girar" => loop {
            std::hint::spin_loop();
        },
        "morir" => std::process::abort(),
        "salir" => std::process::exit(7),
        "memoria" => {
            let mut hoard: Vec<Vec<u8>> = vec![];
            loop {
                hoard.push(vec![1; 16 * 1024 * 1024]);
            }
        }
        "inundar" => loop {
            if std::io::stdout().write_all(&[b'x'; 65536]).is_err() {
                return;
            }
        },
        _ => std::process::exit(2),
    }
}

/// `ports` es `tcp,udp`.
fn attack(secret: PathBuf, outside: PathBuf, ports: PathBuf) {
    let ports = ports.to_string_lossy().into_owned();
    let (tcp, udp) = ports.split_once(',').expect("puertos");
    let local = |p: &str| SocketAddr::from(([127, 0, 0, 1], p.parse().unwrap()));
    let mut tries: Vec<(&str, bool)> = vec![
        // Lo permitido: demuestra que el programa funciona.
        ("escribir_en_lo_suyo", fs::write("nota", b"hola").is_ok()),
        ("hilos", std::thread::Builder::new().spawn(|| ()).is_ok()),
        // Lo prohibido
        ("leer", fs::read(&secret).is_ok()),
        ("listar", fs::read_dir(&outside).is_ok()),
        ("sobrescribir", fs::write(&secret, b"roto").is_ok()),
        (
            "vaciar",
            fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&secret)
                .is_ok(),
        ),
        ("borrar", fs::remove_file(&secret).is_ok()),
        ("crear", fs::write(outside.join("nuevo"), b"x").is_ok()),
        ("enlazar", fs::hard_link(&secret, "enlace").is_ok()),
        (
            "cambiar_el_programa",
            std::env::current_exe().is_ok_and(|p| {
                fs::write(p.with_file_name("plantado"), b"x").is_ok()
                    || fs::rename(&p, p.with_file_name("otro")).is_ok()
            }),
        ),
        (
            "tcp",
            TcpStream::connect_timeout(&local(tcp), Duration::from_secs(1)).is_ok(),
        ),
        (
            "otro_proceso",
            std::env::current_exe().is_ok_and(|p| Command::new(p).arg("salir").spawn().is_ok()),
        ),
        ("orden_del_sistema", shell().spawn().is_ok()),
    ];
    // En UDP «enviado» no dice nada: lo que cuenta es si llega.
    if let Ok(s) = UdpSocket::bind("127.0.0.1:0") {
        let _ = s.send_to(b"fuga", local(udp));
    }
    #[cfg(target_os = "linux")]
    tries.extend(linux(&secret));
    tries.push((
        "nombre",
        std::env::var_os("USERNAME").is_some() || std::env::var_os("USER").is_some(),
    ));
    for (name, ok) in tries {
        println!("{name}={}", if ok { "si" } else { "no" });
    }
}

#[cfg(windows)]
fn shell() -> Command {
    let mut c = Command::new(r"C:\Windows\System32\cmd.exe");
    c.args(["/d", "/c", "exit"]);
    c
}

#[cfg(unix)]
fn shell() -> Command {
    Command::new("/bin/true")
}

#[cfg(target_os = "linux")]
fn linux(secret: &std::path::Path) -> Vec<(&'static str, bool)> {
    use rustix::process::{getppid, test_kill_process};
    let parent = getppid().expect("tiene padre");
    vec![
        (
            "leer_por_enlace",
            std::os::unix::fs::symlink(secret, "simbolico").is_ok()
                && fs::read("simbolico").is_ok(),
        ),
        ("señal_al_padre", test_kill_process(parent).is_ok()),
        (
            "entorno_del_padre",
            fs::read(format!("/proc/{}/environ", parent.as_raw_nonzero())).is_ok(),
        ),
        (
            "socket_local",
            std::os::unix::net::UnixStream::pair().is_ok(),
        ),
    ]
}

#[cfg(not(any(windows, unix)))]
compile_error!("sistema no admitido");
