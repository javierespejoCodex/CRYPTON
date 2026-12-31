//! Adaptadores de plataforma (Windows/Linux, x86-64/ARM64).
//!
//! Todo lo que depende del sistema operativo se concentra aquí (RNF-07): rutas
//! de datos por perfil, permisos de directorios privados, reloj e información
//! de la plataforma. La entropía se
//! obtiene del CSPRNG del sistema a través de `crypton-crypto`.

pub mod host_traces;

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crypton_types::{Error, Profile, Result};

/// Variable de entorno que fija explícitamente el directorio de datos.
pub const HOME_ENV: &str = "CRYPTON_HOME";
/// Carpeta de datos del perfil portable, junto al ejecutable, cuando no
/// se ejecuta desde un medio CRYPTON.
pub const PORTABLE_DIR: &str = "crypton-data";
/// Archivo que marca la raíz de un medio portable (etapa 2, ADR-0014).
pub const PORTABLE_MARKER: &str = "CRYPTON.portable";
/// Carpeta de datos dentro del medio portable.
pub const MEDIUM_DATA_DIR: &str = "keystore";
/// Niveles que se suben desde el ejecutable buscando la raíz del medio
/// (`bin/<plataforma>/crypton` → raíz).
const MAX_MARKER_DEPTH: usize = 3;

/// Raíz del medio portable que contiene `dir`, si la hay: la primera carpeta
/// con `CRYPTON.portable`, subiendo como mucho tres niveles.
pub fn portable_root_from(dir: &Path) -> Option<PathBuf> {
    dir.ancestors()
        .take(MAX_MARKER_DEPTH + 1)
        .find(|d| d.join(PORTABLE_MARKER).is_file())
        .map(Path::to_path_buf)
}

/// Raíz del medio portable desde el que se ejecuta este programa.
pub fn portable_root() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    portable_root_from(exe.parent()?)
}

/// Nombre de la carpeta de binarios de esta plataforma en el medio
/// (`windows-x86_64`, `linux-x86_64`, `linux-aarch64`…).
pub fn layout_platform_dir() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

/// Límite para los documentos que se importan (identidades, revocaciones,
/// copias de seguridad). La lista de revocación más larga admitida cabe.
pub const MAX_DOCUMENT_LEN: u64 = 64 * 1024 * 1024;

/// Lee un archivo que puede venir de otra persona: si pasa de `max` bytes se
/// rechaza sin leerlo entero.
pub fn read_limited(path: &Path, max: u64) -> Result<Vec<u8>> {
    use std::io::Read;
    let f = std::fs::File::open(path)?;
    let mut data = Vec::new();
    // Se cuenta lo leído: el tamaño declarado puede cambiar o no existir.
    if f.metadata()?.len() <= max {
        f.take(max + 1).read_to_end(&mut data)?;
        if data.len() as u64 <= max {
            return Ok(data);
        }
    }
    Err(Error::Policy(format!(
        "{} es demasiado grande (máximo {} KiB)",
        path.display(),
        max / 1024
    )))
}

/// Un documento de texto, con el límite [`MAX_DOCUMENT_LEN`].
pub fn read_document(path: &Path) -> Result<String> {
    String::from_utf8(read_limited(path, MAX_DOCUMENT_LEN)?)
        .map_err(|_| Error::InvalidDocument(format!("{} no es texto", path.display())))
}

/// ¿Abrir `path` haría que Windows siguiera un enlace hasta un servidor? Al
/// conectarse le demostraría quién es el usuario, y con eso se puede intentar
/// averiguar su contraseña. Solo mira los enlaces: no abre nada. Una carpeta de
/// red a la que se llega sin enlaces no cuenta.
pub fn leads_to_network(path: &Path) -> bool {
    cfg!(windows) && follow(path, 0)
}

fn follow(path: &Path, links: u8) -> bool {
    use std::path::Component;
    let mut at = PathBuf::new();
    let mut parts = path.components();
    while let Some(c) = parts.next() {
        match c {
            Component::Normal(_) => at.push(c),
            Component::ParentDir => {
                at.pop();
                continue;
            }
            _ => {
                at.push(c);
                continue;
            }
        }
        match std::fs::symlink_metadata(&at) {
            Err(_) => return false,
            Ok(m) if !m.is_symlink() => {}
            Ok(_) => {
                let Ok(to) = std::fs::read_link(&at) else {
                    return true;
                };
                if links >= 32 || !stays_here(&to) {
                    return true;
                }
                at.pop();
                return follow(&at.join(to).join(parts.as_path()), links + 1);
            }
        }
    }
    false
}

/// Destino de un enlace: vale una ruta relativa o una unidad, con su letra o su
/// identificador. Lo demás (un servidor, un dispositivo) puede llevar a la red.
fn stays_here(to: &Path) -> bool {
    use std::path::{Component, Prefix};
    match to.components().next() {
        Some(Component::Prefix(p)) => match p.kind() {
            Prefix::Disk(_) | Prefix::VerbatimDisk(_) => true,
            Prefix::Verbatim(name) => name.to_string_lossy().starts_with("Volume{"),
            _ => false,
        },
        Some(Component::RootDir) => false,
        _ => true,
    }
}

/// Crea un archivo que solo puede leer su dueño; falla si ya existe. En Windows
/// hereda los permisos de la carpeta.
pub fn new_private_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(path)
}

/// Dónde guarda Windows que un archivo viene de fuera del equipo.
#[cfg(windows)]
fn zone_of(path: &Path) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(":Zone.Identifier");
    PathBuf::from(p)
}

/// ¿Marcó Windows `path` como llegado de internet o de un sitio restringido?
pub fn is_from_internet(path: &Path) -> bool {
    #[cfg(windows)]
    if let Ok(b) = read_limited(&zone_of(path), 64 * 1024) {
        return String::from_utf8_lossy(&b)
            .lines()
            .filter_map(|l| l.trim().strip_prefix("ZoneId="))
            .any(|z| z.trim().parse::<u32>().is_ok_and(|z| z >= 3));
    }
    let _ = path;
    false
}

/// Marca `path` como llegado de internet, para que Windows y Office avisen al
/// abrirlo. Solo la zona, sin la dirección de origen. Donde el disco no lo
/// admite (exFAT, Linux) no hace nada.
pub fn mark_from_internet(path: &Path) {
    #[cfg(windows)]
    let _ = std::fs::write(zone_of(path), "[ZoneTransfer]\r\nZoneId=3\r\n");
    let _ = path;
}

pub use crypton_hardening::{desktop_locked, harden_process, on_suspend, shield_memory};

/// Bibliotecas `.dll` que hay en `dir`. CRYPTON no trae ninguna: Windows
/// cargaría las que alguien dejara junto al programa.
pub fn libraries_in(dir: &Path) -> Vec<String> {
    let mut found: Vec<String> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.to_lowercase().ends_with(".dll"))
        .collect();
    found.sort();
    found
}

/// Falla si en Windows hay bibliotecas ajenas junto al programa. Hay que
/// llamarla antes de abrir nada gráfico, que es lo que las cargaría.
pub fn check_program_folder() -> Result<()> {
    let exe = std::env::current_exe()?;
    let found = match exe.parent() {
        Some(dir) if cfg!(windows) => libraries_in(dir),
        _ => vec![],
    };
    if found.is_empty() {
        return Ok(());
    }
    Err(Error::SoftwareIntegrity(format!(
        "hay bibliotecas que no son de CRYPTON junto al programa ({}): podrían ejecutarse dentro \
         de él. No las abras; bórralas o mueve el programa a una carpeta propia",
        found.join(", ")
    )))
}

/// Segundos desde la época Unix (0 si el reloj del sistema es anterior).
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Información de la plataforma en ejecución.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlatformInfo {
    pub os: &'static str,
    pub arch: &'static str,
    /// ¿Plataforma de referencia declarada (RNF-06)?
    pub declared: bool,
}

impl PlatformInfo {
    pub fn detect() -> Self {
        let os = std::env::consts::OS;
        let arch = std::env::consts::ARCH;
        let declared = matches!(os, "windows" | "linux") && matches!(arch, "x86_64" | "aarch64");
        Self { os, arch, declared }
    }
}

/// Directorio de datos por defecto para un perfil.
///
/// 1. `CRYPTON_HOME`, si está definida.
/// 2. Perfil portable: `keystore/` del medio CRYPTON desde el que se
///    ejecuta o, fuera de un medio, `crypton-data/` junto al ejecutable
///    (RNF-15).
/// 3. Windows: `%APPDATA%\CRYPTON`; Linux: `$XDG_DATA_HOME/crypton` o
///    `~/.local/share/crypton`.
pub fn default_home(profile: Profile) -> Result<PathBuf> {
    if let Some(h) = std::env::var_os(HOME_ENV).filter(|h| !h.is_empty()) {
        return Ok(PathBuf::from(h));
    }
    if !profile.is_supported() {
        return Err(Error::Policy(format!(
            "el perfil {profile} no está disponible en esta versión"
        )));
    }
    if profile == Profile::Portable {
        if let Some(root) = portable_root() {
            return Ok(root.join(MEDIUM_DATA_DIR));
        }
        let exe = std::env::current_exe()?;
        let dir = exe.parent().ok_or_else(|| {
            Error::Policy("no se puede determinar la carpeta del ejecutable".into())
        })?;
        return Ok(dir.join(PORTABLE_DIR));
    }
    os_data_dir()
        .map(|d| d.join(if cfg!(windows) { "CRYPTON" } else { "crypton" }))
        .ok_or_else(|| {
            Error::Policy(format!(
                "no se encontró un directorio de datos; define {HOME_ENV}"
            ))
        })
}

#[cfg(windows)]
fn os_data_dir() -> Option<PathBuf> {
    std::env::var_os("APPDATA").map(PathBuf::from)
}

#[cfg(not(windows))]
fn os_data_dir() -> Option<PathBuf> {
    std::env::var_os("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local").join("share")))
}

/// Restringe un directorio existente a su propietario (permisos 0700).
#[cfg(unix)]
pub fn restrict_dir_to_owner(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// Restringe a su propietario un directorio recién creado.
///
/// Las carpetas del usuario en Windows ya lo están; las de otro sitio (`C:\datos`)
/// heredan permisos para todos. De mejor esfuerzo: un disco sin permisos (exFAT)
/// no debe impedir usarlo, y Guardian avisa si queda abierto.
#[cfg(not(unix))]
pub fn restrict_dir_to_owner(path: &Path) -> Result<()> {
    #[cfg(windows)]
    let _ = crypton_hardening::restrict_new_dir(path);
    let _ = path;
    Ok(())
}

/// Espacio que el usuario puede ocupar en el disco de `path`.
pub fn free_space(path: &Path) -> Option<u64> {
    fs4::available_space(path).ok()
}

/// ¿Pueden otros usuarios del equipo entrar en `path`? `None` si no se sabe.
#[cfg(unix)]
pub fn open_to_others(path: &Path) -> Option<bool> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path).ok()?.permissions().mode();
    Some(mode & 0o077 != 0)
}

/// ¿Pueden otros usuarios del equipo entrar en `path`? `None` si no se sabe o si
/// el disco es extraíble.
#[cfg(windows)]
pub fn open_to_others(path: &Path) -> Option<bool> {
    crypton_hardening::open_to_others(path)
}

#[cfg(not(any(unix, windows)))]
pub fn open_to_others(_: &Path) -> Option<bool> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn libraries_are_found_and_big_files_refused() {
        let d = tempfile::tempdir().unwrap();
        assert!(libraries_in(d.path()).is_empty());
        for n in ["VERSION.DLL", "a.dll", "crypton.exe"] {
            std::fs::write(d.path().join(n), "12345").unwrap();
        }
        assert_eq!(libraries_in(d.path()), ["VERSION.DLL", "a.dll"]);
        assert_eq!(read_limited(&d.path().join("a.dll"), 5).unwrap(), b"12345");
        assert!(matches!(
            read_limited(&d.path().join("a.dll"), 4),
            Err(Error::Policy(_))
        ));
    }

    #[test]
    #[cfg(unix)]
    fn private_files_are_only_for_their_owner() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("clave");
        let f = new_private_file(&p).unwrap();
        assert_eq!(f.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        assert!(new_private_file(&p).is_err());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn the_process_leaves_no_memory_dumps() {
        use rustix::process::{dumpable_behavior, getrlimit, DumpableBehavior, Resource};
        harden_process();
        assert_eq!(dumpable_behavior().unwrap(), DumpableBehavior::NotDumpable);
        assert_eq!(getrlimit(Resource::Core).current, Some(0));
    }

    #[test]
    fn detect_and_clock() {
        let p = PlatformInfo::detect();
        assert!(!p.os.is_empty() && !p.arch.is_empty());
        assert!(now_unix() > 1_700_000_000);
        let d = layout_platform_dir();
        assert!(d.contains('-') && !d.contains(['/', '\\']));
    }

    #[test]
    fn finds_marker_up_to_three_levels() {
        let root = std::env::temp_dir().join(format!("crypton-marker-{}", std::process::id()));
        let bin = root.join("bin").join("windows-x86_64");
        std::fs::create_dir_all(&bin).unwrap();
        assert_eq!(portable_root_from(&bin), None);
        std::fs::write(root.join(PORTABLE_MARKER), "{}").unwrap();
        assert_eq!(portable_root_from(&bin), Some(root.clone()));
        assert_eq!(portable_root_from(&root), Some(root.clone()));
        let deep = bin.join("a").join("b");
        std::fs::create_dir_all(&deep).unwrap();
        assert_eq!(portable_root_from(&deep), None, "más de tres niveles");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn only_links_that_stay_here_are_followed() {
        for ok in [
            r"otra\carpeta",
            r"..\x",
            r"D:\x",
            r"\\?\D:\x",
            r"\\?\Volume{1}\x",
        ] {
            assert!(stays_here(Path::new(ok)), "{ok}");
        }
        for bad in [
            r"\\servidor\x",
            "//servidor/x",
            r"\\?\UNC\servidor\x",
            r"\\.\pipe\x",
            r"\\?\GLOBALROOT\Device\Mup\servidor\x",
            r"\Device\Mup\servidor\x",
        ] {
            assert!(!stays_here(Path::new(bad)), "{bad}");
        }

        // Una unión a otra carpeta del disco, y una que da vueltas sin fin.
        let dir = tempfile::tempdir().unwrap();
        let join = |link: &Path, to: &Path| {
            let mut c = std::process::Command::new("cmd");
            c.args(["/c", "mklink", "/J"]).args([link, to]);
            assert!(c.output().unwrap().status.success());
        };
        let (real, link) = (dir.path().join("real"), dir.path().join("enlace"));
        std::fs::create_dir(&real).unwrap();
        std::fs::write(real.join("a.txt"), "a").unwrap();
        join(&link, &real);
        assert!(!leads_to_network(&real.join("a.txt")));
        assert!(!leads_to_network(&link.join("a.txt")));
        assert!(!leads_to_network(&link.join("no-existe")));
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        join(&a, &b);
        join(&b, &a);
        assert!(leads_to_network(&a));

        // Con enlaces simbólicos, que piden privilegios: en la integración continua.
        use std::os::windows::fs::symlink_dir;
        let net = real.join("red");
        match symlink_dir(r"\\localhost\no-existe", &net) {
            Err(_) if std::env::var_os("CI").is_none() => {}
            made => {
                made.unwrap();
                symlink_dir(r"real\red", dir.path().join("dos-saltos")).unwrap();
                symlink_dir("real", dir.path().join("cerca")).unwrap();
                for p in ["real/red", "real/red/x", "enlace/red", "dos-saltos/x"] {
                    assert!(leads_to_network(&dir.path().join(p)), "{p}");
                }
                assert!(!leads_to_network(&dir.path().join("cerca/a.txt")));
            }
        }
    }

    #[test]
    fn restrict_dir() {
        let dir = std::env::temp_dir().join(format!("crypton-platform-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        restrict_dir_to_owner(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
