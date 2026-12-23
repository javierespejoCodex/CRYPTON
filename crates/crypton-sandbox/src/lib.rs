//! Recinto para ejecutar un programa que se considera hostil (ADR-0025, R11).
//!
//! * Sin red, sin leer ni escribir fuera de lo suyo, sin crear otros procesos y
//!   con memoria, tiempo y respuesta limitados.
//! * Solo recibe unos bytes por la entrada estándar y devuelve otros por la
//!   salida. Lo que devuelve **no es de confianza**: quien llama lo valida.
//! * El recinto se comprueba desde dentro **en cada ejecución**. Si no se puede
//!   crear, o la comprobación consigue salir, el programa no llega a arrancar.
//!
//! Windows: `AppContainer` sin capacidades y un *job*. Linux: Landlock, `seccomp`
//! y límites de recursos. En otros sistemas no hay recinto.

use std::ffi::OsString;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::time::{Duration, Instant};

pub mod guard;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
use linux as system;
#[cfg(windows)]
use windows as system;

/// Lo que puede gastar el programa.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Memoria, en bytes. En Linux cuenta también los archivos proyectados.
    pub memory: u64,
    /// Tiempo total, incluida la comprobación del recinto.
    pub time: Duration,
    /// Bytes de respuesta.
    pub output: usize,
}

/// Una ejecución dentro del recinto.
#[derive(Debug)]
pub struct Request<'a> {
    /// Ejecutable `crypton-cage`.
    pub helper: &'a Path,
    /// Carpeta del programa: es lo único que podrá leer, además de las
    /// bibliotecas del sistema. Debe contener solo lo que necesita. En Windows
    /// se añade a sus permisos la lectura desde el recinto.
    pub folder: &'a Path,
    /// Programa, dentro de `folder`.
    pub program: &'a Path,
    pub args: &'a [OsString],
    /// Rutas existentes que nunca debe poder leer, como la carpeta de datos.
    /// Se comprueba de verdad, desde dentro, antes de lanzarlo.
    pub private: &'a [PathBuf],
    pub input: &'a [u8],
    pub limits: Limits,
}

/// Por qué no hay respuesta.
#[derive(Debug)]
pub enum Failure {
    /// La petición no es válida.
    Invalid(&'static str),
    /// El equipo no permite crear el recinto.
    Unavailable(String),
    /// El recinto se creó, pero deja salir: no se ha lanzado el programa.
    NotIsolated,
    /// Ya hay otro programa en el recinto.
    Busy,
    TimedOut,
    TooMuchOutput,
    /// El programa terminó mal, por sí solo o al agotar la memoria.
    Crashed,
    Io(io::Error),
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Failure::Invalid(why) => write!(f, "petición no válida: {why}"),
            Failure::Unavailable(why) => {
                write!(f, "este equipo no permite aislar programas: {why}")
            }
            Failure::NotIsolated => f.write_str("el aislamiento no funciona en este equipo"),
            Failure::Busy => f.write_str("ya hay otro programa aislado en marcha"),
            Failure::TimedOut => f.write_str("el programa aislado no ha respondido a tiempo"),
            Failure::TooMuchOutput => f.write_str("la respuesta del programa aislado es excesiva"),
            Failure::Crashed => f.write_str("el programa aislado ha fallado"),
            Failure::Io(e) => write!(f, "error al usar el programa aislado: {e}"),
        }
    }
}

impl std::error::Error for Failure {}

impl From<io::Error> for Failure {
    fn from(e: io::Error) -> Self {
        Failure::Io(e)
    }
}

/// Ejecuta el programa en el recinto y devuelve lo que escribe, si termina bien.
pub fn run(request: &Request<'_>) -> Result<Vec<u8>, Failure> {
    check(request)?;
    #[cfg(any(windows, target_os = "linux"))]
    {
        let deadline = Instant::now() + request.limits.time;
        let bait = Bait::new()?;
        system::run(request, &bait, deadline)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    Err(Failure::Unavailable("sistema no admitido".into()))
}

fn check(r: &Request<'_>) -> Result<(), Failure> {
    if r.limits.memory == 0 || r.limits.time.is_zero() {
        return Err(Failure::Invalid("los límites no pueden ser cero"));
    }
    let real = |p: &Path| {
        p.canonicalize()
            .map_err(|_| Failure::Invalid("falta una ruta"))
    };
    let folder = real(r.folder)?;
    if !folder.is_dir() || !real(r.program)?.starts_with(&folder) {
        return Err(Failure::Invalid("el programa no está en su carpeta"));
    }
    if !real(r.helper)?.is_file() {
        return Err(Failure::Invalid("falta el ayudante"));
    }
    for p in r.private {
        // Una ruta que no existe haría pasar la comprobación sin probar nada.
        let p = real(p)?;
        if p.starts_with(&folder) || folder.starts_with(&p) {
            return Err(Failure::Invalid(
                "la carpeta del programa y los datos privados no pueden solaparse",
            ));
        }
    }
    Ok(())
}

/// Cebos que solo se alcanzan si el recinto falla: un archivo, una carpeta donde
/// escribir y un puerto local a la escucha.
#[derive(Debug)]
struct Bait {
    root: tempfile::TempDir,
    listener: TcpListener,
}

impl Bait {
    fn new() -> io::Result<Self> {
        let root = tempfile::Builder::new().prefix("crypton-cebo-").tempdir()?;
        std::fs::write(root.path().join(guard::BAIT_FILE), b"cebo")?;
        Ok(Self {
            root,
            listener: TcpListener::bind("127.0.0.1:0")?,
        })
    }

    /// Argumentos con los que el ayudante intenta salir.
    fn args(&self, private: &[PathBuf]) -> io::Result<Vec<OsString>> {
        let mut args = vec![
            self.listener.local_addr()?.port().to_string().into(),
            self.root.path().into(),
            private.len().to_string().into(),
        ];
        for p in private {
            args.push(std::path::absolute(p)?.into());
        }
        Ok(args)
    }
}

/// Envía la entrada y recoge la salida hasta su fin. Quien llama mata el proceso
/// después, lo que también libera los dos hilos si seguían esperando.
fn converse(
    mut stdin: impl Write + Send + 'static,
    stdout: impl Read + Send + 'static,
    input: &[u8],
    limit: usize,
    deadline: Instant,
) -> Result<Vec<u8>, Failure> {
    let input = input.to_vec();
    std::thread::spawn(move || {
        // El programa puede no leerla entera: no es un error.
        let _ = stdin.write_all(&input);
    });
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let read = stdout.take(limit as u64 + 1).read_to_end(&mut out);
        let _ = tx.send(read.map(|_| out));
    });
    match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(Ok(out)) if out.len() > limit => Err(Failure::TooMuchOutput),
        Ok(out) => Ok(out?),
        Err(RecvTimeoutError::Timeout) => Err(Failure::TimedOut),
        Err(RecvTimeoutError::Disconnected) => Err(Failure::Crashed),
    }
}
