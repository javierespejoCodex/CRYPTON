//! Acceso a archivos de CRYPTON.
//!
//! * Las salidas se escriben primero en un temporal del mismo directorio, con
//!   permisos restrictivos, y solo se publican (renombrado atómico) si toda la
//!   operación terminó bien. Si no, el temporal se borra al destruirse: nunca
//!   queda un contenedor parcial ni un descifrado parcial (CU-01, CU-03). Si el
//!   proceso se corta de golpe no hay quien lo borre: [`abandoned_temps`].
//! * El registro de eventos solo admite campos estructurados sin secretos (RF-09).

pub use crypton_platform::{new_private_file, read_document};

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crypton_types::health::StorageHealth;
use crypton_types::{Error, Result};
use serde::de::DeserializeOwned;
use serde::Serialize;
use tempfile::NamedTempFile;
use zeroize::Zeroize;

pub const TEMP_PREFIX: &str = ".crypton-";
pub const TEMP_SUFFIX: &str = ".tmp";

/// Crea un directorio (y sus padres) restringido a su propietario
/// (`crypton_platform::restrict_dir_to_owner`).
pub fn ensure_private_dir(path: &Path) -> Result<()> {
    let existed = path.is_dir();
    fs::create_dir_all(path)?;
    // En Windows, los permisos de una carpeta que ya existía son cosa de quien la
    // hizo: puede tener más cosas dentro.
    if cfg!(windows) && existed {
        return Ok(());
    }
    crypton_platform::restrict_dir_to_owner(path)
}

/// Intentos con un archivo ocupado. Entre todos se espera medio segundo.
const BUSY_TRIES: u32 = 10;

/// En Windows, un archivo que otro proceso tiene abierto (otra ventana de
/// CRYPTON, el antivirus) no se puede sustituir ni, a veces, leer en ese
/// instante. No se distingue de un acceso denegado de verdad: ese también se
/// reintenta, y se devuelve igual.
fn is_busy(e: &std::io::Error) -> bool {
    const ACCESS_DENIED: i32 = 5;
    const SHARING_VIOLATION: i32 = 32;
    cfg!(windows) && matches!(e.raw_os_error(), Some(ACCESS_DENIED | SHARING_VIOLATION))
}

/// Espera antes de repetir el intento `n` (desde 0), o `false` si ya no quedan.
fn wait_if_busy(e: &std::io::Error, n: u32) -> bool {
    let again = is_busy(e) && n + 1 < BUSY_TRIES;
    if again {
        std::thread::sleep(Duration::from_millis(1 << n));
    }
    again
}

/// Lee un archivo entero, con paciencia si está ocupado.
pub fn read_file(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut n = 0;
    loop {
        match fs::read(path) {
            Err(e) if wait_if_busy(&e, n) => n += 1,
            res => return res,
        }
    }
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
        // Dice que se está usando: sin bloqueo, es un resto. Hay sistemas de
        // archivos que no lo admiten, y no impide trabajar.
        let _ = tmp.as_file().try_lock();
        Ok(Self {
            tmp,
            dest: dest.to_path_buf(),
            overwrite,
        })
    }

    pub fn file(&mut self) -> &mut File {
        self.tmp.as_file_mut()
    }

    /// Marca el contenido como llegado de fuera del equipo.
    pub fn mark_from_internet(&self) {
        crypton_platform::mark_from_internet(self.tmp.path());
    }

    pub fn dest(&self) -> &Path {
        &self.dest
    }

    /// Sincroniza y publica el archivo de forma atómica.
    pub fn commit(self) -> Result<PathBuf> {
        self.tmp.as_file().sync_all()?;
        // Antes de publicarlo: en Windows, quien lo abriera en ese instante
        // chocaría con el bloqueo.
        let _ = self.tmp.as_file().unlock();
        let dest = self.dest;
        let (mut tmp, mut n) = (self.tmp, 0);
        let res = loop {
            let res = if self.overwrite {
                tmp.persist(&dest)
            } else {
                tmp.persist_noclobber(&dest)
            };
            match res {
                Err(e) if wait_if_busy(&e.error, n) => (tmp, n) = (e.file, n + 1),
                res => break res,
            }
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

/// Escribe un archivo entero de una vez: si algo falla, el que hubiera sigue
/// como estaba y no queda ninguno a medias.
pub fn write_whole(path: &Path, data: impl AsRef<[u8]>, overwrite: bool) -> Result<()> {
    let mut out = AtomicOutput::create(path, overwrite)?;
    out.file().write_all(data.as_ref())?;
    out.commit().map(drop)
}

/// Agrupa la salida en escrituras grandes. Una memoria USB lenta rinde varias
/// veces más con trozos de megabytes que con los de un bloque CRP
/// (`docs/measurements/2026-12-22-usb.md`).
///
/// No es un `BufWriter`: al descifrar contiene datos en claro, así que se borra
/// tras cada escritura y al destruirse, y si la operación falla no escribe lo
/// pendiente. Hay que terminar con `flush`.
#[derive(Debug)]
pub struct BulkWriter<W: Write> {
    inner: W,
    buf: Vec<u8>,
}

impl<W: Write> BulkWriter<W> {
    pub fn new(inner: W, size: usize) -> Self {
        Self {
            inner,
            buf: Vec::with_capacity(size.max(1)),
        }
    }

    fn write_pending(&mut self) -> std::io::Result<()> {
        let res = self.inner.write_all(&self.buf);
        self.buf.as_mut_slice().zeroize();
        self.buf.clear();
        res
    }
}

impl<W: Write> Write for BulkWriter<W> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        // Nunca pasa de la capacidad: no se reasigna, y no quedan copias.
        if self.buf.len() == self.buf.capacity() {
            self.write_pending()?;
        }
        let n = data.len().min(self.buf.capacity() - self.buf.len());
        self.buf.extend_from_slice(&data[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.write_pending()?;
        self.inner.flush()
    }
}

impl<W: Write> Drop for BulkWriter<W> {
    fn drop(&mut self) {
        self.buf.as_mut_slice().zeroize();
    }
}

/// Turno exclusivo entre procesos para escribir en una carpeta de datos. Se
/// libera al destruirlo; el archivo queda vacío. No es reentrante.
#[derive(Debug)]
pub struct WriteLock(#[allow(dead_code)] File);

pub const LOCK_FILE: &str = "almacen.lock";

impl WriteLock {
    /// Espera su turno. Cada escritura dura milisegundos.
    pub fn acquire(dir: &Path) -> Result<Self> {
        Self::acquire_named(dir, LOCK_FILE)
    }

    /// Otro turno, independiente del de escribir.
    pub fn acquire_named(dir: &Path, name: &str) -> Result<Self> {
        let f = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join(name))?;
        match f.lock() {
            Ok(()) => Ok(Self(f)),
            // Sistema de archivos sin bloqueos: queda la comprobación de que
            // el contenido no ha cambiado.
            Err(e) if e.kind() == std::io::ErrorKind::Unsupported => Ok(Self(f)),
            Err(e) => Err(Error::Io(e)),
        }
    }

    /// Como `acquire_named`, pero `None` si en `wait` no le llega el turno.
    pub fn acquire_within(dir: &Path, name: &str, wait: Duration) -> Result<Option<Self>> {
        let f = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join(name))?;
        let start = std::time::Instant::now();
        loop {
            match f.try_lock() {
                Ok(()) => return Ok(Some(Self(f))),
                Err(TryLockError::WouldBlock) if start.elapsed() >= wait => return Ok(None),
                Err(TryLockError::WouldBlock) => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(TryLockError::Error(e)) if e.kind() == std::io::ErrorKind::Unsupported => {
                    return Ok(Some(Self(f)));
                }
                Err(TryLockError::Error(e)) => return Err(Error::Io(e)),
            }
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
    serde_json::from_slice(&read_file(path)?)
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

    /// Lo último del registro, hasta `max` bytes. La primera línea puede venir
    /// cortada.
    pub fn tail(&self, max: u64) -> Result<String> {
        let mut f = File::open(&self.path)?;
        let len = f.metadata()?.len();
        f.seek(SeekFrom::Start(len.saturating_sub(max)))?;
        let mut buf = Vec::new();
        f.take(max).read_to_end(&mut buf)?;
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }
}

/// Margen con el que un evento se considera «del futuro».
const CLOCK_MARGIN_SECS: u64 = 5 * 60;

/// Examina la carpeta de datos y su registro de eventos. `None` si no se
/// puede leer (por ejemplo, porque se ha retirado el medio).
pub fn storage_health(home: &Path, log: &Path, now: u64) -> Option<StorageHealth> {
    #[derive(serde::Deserialize)]
    struct Line {
        ts: u64,
        #[serde(rename = "op")]
        _op: String,
        #[serde(rename = "outcome")]
        _outcome: String,
    }
    if !home.is_dir() {
        return None;
    }
    let mut out = StorageHealth {
        log_bytes: 0,
        log_unreadable: 0,
        log_future: 0,
        free_bytes: crypton_platform::free_space(home),
        open_to_others: crypton_platform::open_to_others(home),
    };
    let file = match File::open(log) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(out),
        Err(_) => return None,
    };
    let mut reader = BufReader::new(file);
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = reader.read_until(b'\n', &mut line).ok()?;
        out.log_bytes += n as u64;
        // Sin salto final, otro proceso puede estar escribiéndola.
        if line.last() != Some(&b'\n') {
            return Some(out);
        }
        if line.trim_ascii().is_empty() {
            continue;
        }
        match serde_json::from_slice::<Line>(&line) {
            Ok(l) if l.ts > now.saturating_add(CLOCK_MARGIN_SECS) => out.log_future += 1,
            Ok(_) => {}
            Err(_) => out.log_unreadable += 1,
        }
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

/// Antigüedad a partir de la cual un temporal es un resto y no una operación
/// en curso.
const STALE_TEMP_SECS: u64 = 10 * 60;

/// Temporales de `dir` que ninguna operación en curso está escribiendo.
pub fn stale_temps(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut v = leftover_temps(dir)?;
    v.retain(|p| is_stale(p));
    Ok(v)
}

fn is_stale(p: &Path) -> bool {
    fs::symlink_metadata(p).is_ok_and(|m| {
        m.is_file()
            && m.modified()
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|age| age.as_secs() >= STALE_TEMP_SECS)
    })
}

/// Abre y bloquea `p` si es un temporal que ya no usa nadie.
fn claim_abandoned(p: &Path) -> Option<File> {
    // Sin seguir enlaces: solo se toca lo que hay en esta carpeta.
    if !fs::symlink_metadata(p).is_ok_and(|m| m.is_file()) {
        return None;
    }
    let f = File::open(p).ok()?;
    match f.try_lock() {
        Ok(()) => Some(f),
        Err(fs::TryLockError::WouldBlock) => None,
        // Sin bloqueos en este sistema de archivos: se decide por la edad.
        Err(fs::TryLockError::Error(_)) => is_stale(p).then_some(f),
    }
}

/// Temporales que dejó junto a su salida una operación cortada de golpe. Los de
/// un descifrado llevan datos **sin cifrar**.
pub fn abandoned_temps(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut v = leftover_temps(dir)?;
    v.retain(|p| claim_abandoned(p).is_some());
    Ok(v)
}

/// Borra lo que encuentra [`abandoned_temps`] y devuelve cuántos eran. Es un
/// borrado normal: no impide una recuperación forense.
pub fn remove_abandoned_temps(dir: &Path) -> Result<usize> {
    let mut n = 0;
    for p in leftover_temps(dir)? {
        // Bloqueado hasta borrarlo: nadie lo retoma entretanto.
        if let Some(_held) = claim_abandoned(&p) {
            fs::remove_file(&p)?;
            n += 1;
        }
    }
    Ok(n)
}

/// Borra los restos de operaciones interrumpidas en la carpeta de datos.
pub fn clean_stale_temps(home: &Path) -> Result<usize> {
    let _turn = WriteLock::acquire(home)?;
    let mut n = 0;
    for p in stale_temps(home)? {
        fs::remove_file(&p)?;
        n += 1;
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_old_temps_are_cleaned() {
        let dir = tempfile::tempdir().unwrap();
        let put = |name: &str, age: u64| {
            let p = dir.path().join(name);
            let f = File::create(&p).unwrap();
            let t = std::time::SystemTime::now() - std::time::Duration::from_secs(age);
            f.set_modified(t).unwrap();
            p
        };
        let old = put(".crypton-a.tmp", 601);
        let fresh = put(".crypton-b.tmp", 9 * 60);
        let other = put("keystore.json", 3600);
        let lookalike = put("x.crypton-a.tmp", 3600);
        assert_eq!(stale_temps(dir.path()).unwrap(), std::slice::from_ref(&old));
        assert_eq!(clean_stale_temps(dir.path()).unwrap(), 1);
        assert!(!old.exists() && fresh.exists() && other.exists() && lookalike.exists());
    }

    #[test]
    fn a_temp_in_use_is_not_abandoned() {
        let dir = tempfile::tempdir().unwrap();
        let left = dir.path().join(".crypton-a.tmp");
        fs::write(&left, "a medias").unwrap();
        fs::create_dir(dir.path().join(".crypton-carpeta.tmp")).unwrap();
        let dest = dir.path().join("salida");
        let mut out = AtomicOutput::create(&dest, false).unwrap();
        out.file().write_all(b"hola").unwrap();
        assert_eq!(leftover_temps(dir.path()).unwrap().len(), 3);
        assert_eq!(
            abandoned_temps(dir.path()).unwrap(),
            std::slice::from_ref(&left)
        );
        assert_eq!(remove_abandoned_temps(dir.path()).unwrap(), 1);
        assert!(!left.exists());
        // La operación en marcha termina como si nada.
        out.commit().unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"hola");
        assert_eq!(remove_abandoned_temps(dir.path()).unwrap(), 0);
    }

    /// Cada avería del registro, provocada a propósito, se detecta.
    #[test]
    fn storage_health_finds_log_faults() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.log");
        let now = crypton_platform::now_unix();
        let check = || storage_health(dir.path(), &path, now).unwrap();
        assert_eq!(check().log_bytes, 0);

        let log = EventLog::new(path.clone());
        log.append("auth", Outcome::Ok, Some("x")).unwrap();
        log.append("auth", Outcome::Denied, None).unwrap();
        let h = check();
        assert_eq!((h.log_unreadable, h.log_future), (0, 0));
        assert_eq!(h.log_bytes, fs::metadata(&path).unwrap().len());
        assert!(h.free_bytes.is_some_and(|b| b > 0));

        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(b"\xff\xfe basura\n{\"ts\":1}\n\n").unwrap();
        writeln!(
            f,
            "{{\"ts\":{},\"op\":\"auth\",\"outcome\":\"ok\"}}",
            now + 86_400
        )
        .unwrap();
        f.write_all(b"{\"ts\":").unwrap(); // a medio escribir: no cuenta
        let h = check();
        assert_eq!((h.log_unreadable, h.log_future), (2, 1));

        assert!(storage_health(&dir.path().join("no"), &path, now).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn storage_health_finds_open_folder() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("events.log");
        for (mode, open) in [(0o700, false), (0o755, true), (0o770, true)] {
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(mode)).unwrap();
            let h = storage_health(dir.path(), &log, 0).unwrap();
            assert_eq!(h.open_to_others, Some(open));
        }
    }

    /// Apunta el tamaño de cada escritura.
    #[derive(Default)]
    struct Sizes(Vec<usize>, Vec<u8>);

    impl Write for &mut Sizes {
        fn write(&mut self, d: &[u8]) -> std::io::Result<usize> {
            self.0.push(d.len());
            self.1.extend_from_slice(d);
            Ok(d.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn bulk_writer_groups_without_changing_the_data() {
        let data: Vec<u8> = (0..1000u32).map(|i| i as u8).collect();
        let mut out = Sizes::default();
        let mut w = BulkWriter::new(&mut out, 256);
        let cap = w.buf.capacity();
        for part in data.chunks(17) {
            w.write_all(part).unwrap();
        }
        w.flush().unwrap();
        assert_eq!(w.buf.capacity(), cap, "nunca se reasigna");
        drop(w);
        assert_eq!(out.1, data);
        let (last, full) = out.0.split_last().unwrap();
        assert!(full.iter().all(|n| *n == cap) && *last <= cap);

        // Sin `flush` (operación fallida o cancelada) no se escribe lo pendiente.
        let mut out = Sizes::default();
        BulkWriter::new(&mut out, 256)
            .write_all(b"en claro")
            .unwrap();
        assert!(out.0.is_empty());
    }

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

    /// Dos ventanas de CRYPTON: una guarda mientras la otra lee. En Windows,
    /// un archivo abierto no se puede sustituir en ese instante.
    #[test]
    fn saving_and_reading_at_once_never_fails() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("datos.json");
        write_json_atomic(&path, &0u32).unwrap();
        let done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            for _ in 0..2 {
                s.spawn(|| {
                    while !done.load(std::sync::atomic::Ordering::Relaxed) {
                        read_json::<u32>(&path).unwrap();
                        std::thread::sleep(Duration::from_millis(1));
                    }
                });
            }
            let saved: Result<()> = (1..=300u32).try_for_each(|n| write_json_atomic(&path, &n));
            done.store(true, std::sync::atomic::Ordering::Relaxed);
            saved.unwrap();
        });
        assert_eq!(read_json::<u32>(&path).unwrap(), 300);
    }

    #[test]
    fn private_folders_are_closed_to_others() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("uno").join("dos");
        ensure_private_dir(&dir).unwrap();
        assert!(dir.is_dir());
        assert_ne!(crypton_platform::open_to_others(&dir), Some(true));
    }

    #[test]
    fn only_busy_files_are_retried_and_not_forever() {
        let error = std::io::Error::from_raw_os_error;
        for code in [5, 32] {
            assert_eq!(is_busy(&error(code)), cfg!(windows), "{code}");
            assert_eq!(wait_if_busy(&error(code), 0), cfg!(windows));
            assert!(!wait_if_busy(&error(code), BUSY_TRIES - 1));
        }
        assert!(!is_busy(&error(2)) && !wait_if_busy(&error(2), 0));
        let start = std::time::Instant::now();
        if wait_if_busy(&error(32), 6) {
            assert!(start.elapsed() >= Duration::from_millis(64));
        }
        let d = tempfile::tempdir().unwrap();
        let e = read_file(&d.path().join("no-existe")).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::NotFound);
    }

    /// Si lo sueltan a tiempo, se lee y se guarda; si no, se avisa y se
    /// conserva lo anterior.
    #[cfg(windows)]
    #[test]
    fn a_busy_file_is_waited_for() {
        use std::os::windows::fs::OpenOptionsExt;
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("datos.json");
        write_json_atomic(&path, &1u32).unwrap();
        let hold = || {
            let mut o = OpenOptions::new();
            o.read(true).share_mode(0).open(&path).unwrap()
        };
        let held = hold();
        assert!(read_file(&path).is_err());
        assert!(matches!(write_json_atomic(&path, &2u32), Err(Error::Io(_))));
        assert!(leftover_temps(d.path()).unwrap().is_empty());
        drop(held);
        assert_eq!(read_json::<u32>(&path).unwrap(), 1);

        let release_soon = |held: File| {
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(50));
                drop(held);
            })
        };
        let t = release_soon(hold());
        assert_eq!(read_file(&path).unwrap(), b"1\n");
        t.join().unwrap();
        let t = release_soon(hold());
        write_json_atomic(&path, &3u32).unwrap();
        t.join().unwrap();
        assert_eq!(read_json::<u32>(&path).unwrap(), 3);
    }

    #[test]
    fn a_file_that_appears_meanwhile_is_not_overwritten() {
        let d = tempfile::tempdir().unwrap();
        let dest = d.path().join("salida.bin");
        let mut o = AtomicOutput::create(&dest, false).unwrap();
        assert_eq!(o.tmp.path().parent(), dest.parent());
        o.file().write_all(b"nuevo").unwrap();
        fs::write(&dest, b"de otro").unwrap();
        assert!(matches!(o.commit(), Err(Error::OutputExists(_))));
        assert_eq!(fs::read(&dest).unwrap(), b"de otro");
    }

    #[test]
    fn json_text_is_read_back() {
        let text = to_json_pretty(&[1u32, 2]).unwrap();
        assert_eq!(read_json_str::<Vec<u32>>(&text, "x").unwrap(), [1, 2]);
    }

    #[test]
    fn the_clock_margin_is_five_minutes() {
        let d = tempfile::tempdir().unwrap();
        let log = d.path().join("events.log");
        let future = |ts: u64| {
            let line = format!("{{\"ts\":{ts},\"op\":\"auth\",\"outcome\":\"ok\"}}\n");
            fs::write(&log, line).unwrap();
            storage_health(d.path(), &log, 1000).unwrap().log_future
        };
        assert_eq!((future(1300), future(1301)), (0, 1));
        // Un registro que no se puede leer no pasa por un registro vacío.
        assert!(storage_health(d.path(), d.path(), 1000).is_none());
    }
}
