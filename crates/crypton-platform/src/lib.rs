//! Adaptadores de plataforma (Windows/Linux, x86-64/ARM64).
//!
//! Todo lo que depende del sistema operativo se concentra aquí (RNF-07): rutas
//! de datos por perfil, permisos de directorios privados, reloj e información
//! de la plataforma. La entropía se
//! obtiene del CSPRNG del sistema a través de `crypton-crypto`.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crypton_types::{Error, Profile, Result};

/// Variable de entorno que fija explícitamente el directorio de datos.
pub const HOME_ENV: &str = "CRYPTON_HOME";
/// Carpeta de datos del perfil portable, junto al ejecutable.
pub const PORTABLE_DIR: &str = "crypton-data";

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
/// 2. Perfil portable: `crypton-data/` junto al ejecutable (RNF-15).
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

/// Restringe un directorio existente a su propietario.
///
/// En Unix aplica permisos 0700. En Windows no cambia nada: las carpetas de
/// datos de usuario heredan ya una ACL limitada al propietario.
#[cfg(unix)]
pub fn restrict_dir_to_owner(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// Restringe un directorio existente a su propietario.
///
/// En Unix aplica permisos 0700. En Windows no cambia nada: las carpetas de
/// datos de usuario heredan ya una ACL limitada al propietario.
#[cfg(not(unix))]
pub fn restrict_dir_to_owner(path: &Path) -> Result<()> {
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_and_clock() {
        let p = PlatformInfo::detect();
        assert!(!p.os.is_empty() && !p.arch.is_empty());
        assert!(now_unix() > 1_700_000_000);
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
