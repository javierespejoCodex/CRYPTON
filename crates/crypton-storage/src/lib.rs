//! Acceso a archivos de CRYPTON.
//!
//! * Las salidas se escriben primero en un temporal del mismo directorio, con
//!   permisos restrictivos, y solo se publican (renombrado atómico) si toda la
//!   operación terminó bien. Si no, el temporal se borra al destruirse: nunca
//!   queda un contenedor parcial ni un descifrado parcial (CU-01, CU-03).
//! * El registro de eventos solo admite campos estructurados sin secretos (RF-09).

use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Write};
use std::path::{Path, PathBuf};

use crypton_types::{Error, Result};
use serde::de::DeserializeOwned;
use serde::Serialize;
use tempfile::NamedTempFile;

pub const TEMP_PREFIX: &str = ".crypton-";
pub const TEMP_SUFFIX: &str = ".tmp";

/// Crea un directorio (y sus padres); en Unix con permisos 0700.
pub fn ensure_private_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Archivo de salida que solo aparece en su ruta final al confirmarse.
#[derive(Debug)]
pub struct AtomicOutput {
    tmp: NamedTempFile,
    dest: PathBuf,
    overwrite: bool,
}

impl AtomicOutput {
    pub fn create(dest: &Path, overwrite: bool) -> Result<Self> {
        if !overwrite && dest.exists() {
            return Err(Error::OutputExists(dest.display().to_string()));
        }
        let dir = match dest.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        };
        // tempfile crea el archivo con permisos 0600 en Unix.
        let tmp = tempfile::Builder::new()
            .prefix(TEMP_PREFIX)
            .suffix(TEMP_SUFFIX)
            .tempfile_in(&dir)?;
        Ok(Self {
            tmp,
            dest: dest.to_path_buf(),
            overwrite,
        })
    }

    pub fn file(&mut self) -> &mut File {
        self.tmp.as_file_mut()
    }

    pub fn dest(&self) -> &Path {
        &self.dest
    }

    /// Sincroniza y publica el archivo de forma atómica.
    pub fn commit(self) -> Result<PathBuf> {
        self.tmp.as_file().sync_all()?;
        let dest = self.dest;
        let res = if self.overwrite {
            self.tmp.persist(&dest)
        } else {
            self.tmp.persist_noclobber(&dest)
        };
        match res {
            Ok(_) => Ok(dest),
            Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => {
                Err(Error::OutputExists(dest.display().to_string()))
            }
            Err(e) => Err(Error::Io(e.error)),
        }
    }
}

/// Escribe un valor como JSON de forma atómica (sobrescribe el anterior).
pub fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let mut out = AtomicOutput::create(path, true)?;
    serde_json::to_writer_pretty(out.file(), value)
        .map_err(|e| Error::Corrupt(format!("{}: {e}", path.display())))?;
    out.file().write_all(b"\n")?;
    out.commit()?;
    Ok(())
}

pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let f = File::open(path)?;
    serde_json::from_reader(BufReader::new(f))
        .map_err(|e| Error::Corrupt(format!("{}: {e}", path.display())))
}

pub fn read_json_str<T: DeserializeOwned>(text: &str, what: &str) -> Result<T> {
    serde_json::from_str(text).map_err(|e| Error::InvalidDocument(format!("{what}: {e}")))
}

pub fn to_json_pretty<T: Serialize>(value: &T) -> Result<String> {
    serde_json::to_string_pretty(value).map_err(|e| Error::Corrupt(e.to_string()))
}

/// Resultado de un evento registrado.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Ok,
    Denied,
    Failed,
}

/// Evento operativo. Solo admite un nombre de operación fijo, un resultado y
/// un detalle corto pensado para huellas públicas o contadores: nunca rutas,
/// contenido, claves ni credenciales.
#[derive(Debug, Clone, Serialize)]
pub struct Event<'a> {
    pub ts: u64,
    pub op: &'static str,
    pub outcome: Outcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<&'a str>,
}

/// Registro de eventos en formato JSON Lines, solo de anexado.
#[derive(Debug, Clone)]
pub struct EventLog {
    path: PathBuf,
}

impl EventLog {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn append(&self, op: &'static str, outcome: Outcome, detail: Option<&str>) -> Result<()> {
        let event = Event {
            ts: crypton_platform::now_unix(),
            op,
            outcome,
            detail,
        };
        let mut line = serde_json::to_vec(&event).map_err(|e| Error::Corrupt(e.to_string()))?;
        line.push(b'\n');
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        f.write_all(&line)?;
        Ok(())
    }
}

/// Lista archivos temporales de CRYPTON que hayan quedado en un directorio.
pub fn leftover_temps(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut v = vec![];
    for e in fs::read_dir(dir)? {
        let p = e?.path();
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name.starts_with(TEMP_PREFIX) && name.ends_with(TEMP_SUFFIX) {
            v.push(p);
        }
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uncommitted_output_leaves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("salida.bin");
        {
            let mut o = AtomicOutput::create(&dest, false).unwrap();
            o.file().write_all(b"parcial").unwrap();
            // se descarta sin commit
        }
        assert!(!dest.exists());
        assert!(leftover_temps(dir.path()).unwrap().is_empty());
    }

    #[test]
    fn commit_publishes_and_respects_noclobber() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("salida.bin");
        let mut o = AtomicOutput::create(&dest, false).unwrap();
        o.file().write_all(b"hola").unwrap();
        o.commit().unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"hola");
        assert!(matches!(
            AtomicOutput::create(&dest, false),
            Err(Error::OutputExists(_))
        ));
        let mut o = AtomicOutput::create(&dest, true).unwrap();
        o.file().write_all(b"adios").unwrap();
        o.commit().unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"adios");
    }

    #[test]
    fn event_log_appends_json_lines() {
        let dir = tempfile::tempdir().unwrap();
        let log = EventLog::new(dir.path().join("events.log"));
        log.append("encrypt", Outcome::Ok, Some("blocks=3"))
            .unwrap();
        log.append("auth", Outcome::Denied, None).unwrap();
        let text = fs::read_to_string(log.path()).unwrap();
        assert_eq!(text.lines().count(), 2);
        assert!(text.contains("\"op\":\"encrypt\""));
    }
}
