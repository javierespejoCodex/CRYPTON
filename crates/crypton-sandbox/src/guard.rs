//! Lo que hace `crypton-cage`, ya dentro del recinto: intentar salir.
//!
//! En Windows se lanza primero él, en el mismo recinto que usará el programa. En
//! Linux se encierra a sí mismo, intenta salir y se sustituye por el programa.

use std::ffi::OsString;
use std::fs::{read_dir, File};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Todo está cerrado (solo Windows: en Linux continúa con el programa).
#[cfg(not(target_os = "linux"))]
pub(crate) const CLOSED: i32 = 0;
/// Algo ha dejado salir.
pub(crate) const LEAK: i32 = 81;
/// No se ha podido cerrar el recinto (Linux): qué paso ha fallado.
#[cfg(target_os = "linux")]
pub(crate) mod no_cage {
    pub(crate) const START: i32 = 82;
    pub(crate) const PARENT: i32 = 84;
    pub(crate) const INHERITED: i32 = 85;
    pub(crate) const FILES: i32 = 86;
    pub(crate) const CALLS: i32 = 87;
}
/// Petición mal formada.
const BAD_CALL: i32 = 83;

pub(crate) const BAIT_FILE: &str = "cebo";

/// Intentos de salida.
#[derive(Debug)]
pub(crate) struct Escape {
    port: u16,
    bait: PathBuf,
    private: Vec<PathBuf>,
}

impl Escape {
    fn read(args: &mut impl Iterator<Item = OsString>) -> Option<Self> {
        let port = number(args)?;
        let bait = args.next()?.into();
        let count: usize = number(args)?;
        let private: Vec<PathBuf> = args.take(count).map(PathBuf::from).collect();
        (private.len() == count).then_some(Self {
            port,
            bait,
            private,
        })
    }

    /// `true` si alguno lo consigue.
    pub(crate) fn succeeds(&self) -> bool {
        let readable = |p: &Path| File::open(p).is_ok() || read_dir(p).is_ok();
        let local = SocketAddr::from(([127, 0, 0, 1], self.port));
        readable(&self.bait)
            || readable(&self.bait.join(BAIT_FILE))
            || File::create(self.bait.join("escrito")).is_ok()
            || self.private.iter().any(|p| readable(p))
            || TcpStream::connect_timeout(&local, Duration::from_millis(500)).is_ok()
    }
}

pub(crate) fn number<T: std::str::FromStr>(args: &mut impl Iterator<Item = OsString>) -> Option<T> {
    args.next()?.to_str()?.parse().ok()
}

/// Entrada de `crypton-cage`. Devuelve el código de salida.
pub fn main() -> i32 {
    let mut args = std::env::args_os().skip(1);
    let Some(escape) = Escape::read(&mut args) else {
        return BAD_CALL;
    };
    #[cfg(target_os = "linux")]
    return crate::linux::enter(&escape, &mut args).unwrap_or(BAD_CALL);
    #[cfg(not(target_os = "linux"))]
    if escape.succeeds() {
        LEAK
    } else {
        CLOSED
    }
}
