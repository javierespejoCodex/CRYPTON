//! Rastros que el sistema operativo deja fuera del control de CRYPTON (R13).
//!
//! En Windows, Direct3D guarda una caché de sombreadores por programa en
//! `%LOCALAPPDATA%\D3DSCache`. La entrada de la aplicación de escritorio
//! contiene la ruta del ejecutable, es decir, revela que se usó CRYPTON y desde
//! dónde (medición del 2026-12-22). No contiene datos del usuario. Este módulo
//! localiza esas entradas y las borra. Las demás entradas (de otros programas)
//! no se tocan.
//!
//! El Explorador guarda además la ruta completa del ejecutable en la clave
//! `MuiCache` del registro del usuario, al abrir la aplicación de escritorio.
//! También se borran esos valores, y solo esos.

use std::fs;
use std::path::{Path, PathBuf};

/// Tamaño máximo que se examina de cada archivo de la caché.
const MAX_SCAN: u64 = 64 * 1024 * 1024;

/// Resultado de limpiar la caché de sombreadores.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GpuCacheClean {
    /// La plataforma tiene una caché conocida que limpiar.
    pub supported: bool,
    /// Entradas que mencionan CRYPTON.
    pub found: usize,
    /// Entradas borradas.
    pub removed: usize,
    /// Entradas que no se pudieron borrar porque están en uso (la aplicación
    /// de escritorio abierta usa la suya).
    pub in_use: usize,
}

/// Carpeta de la caché de sombreadores de Direct3D, si existe.
pub fn gpu_cache_dir() -> Option<PathBuf> {
    if !cfg!(windows) {
        return None;
    }
    let dir = PathBuf::from(std::env::var_os("LOCALAPPDATA")?).join("D3DSCache");
    dir.is_dir().then_some(dir)
}

/// Borra las entradas de la caché de sombreadores que mencionan CRYPTON.
pub fn clean_gpu_cache() -> GpuCacheClean {
    match gpu_cache_dir() {
        Some(dir) => GpuCacheClean {
            supported: true,
            ..clean_gpu_cache_in(&dir)
        },
        None => GpuCacheClean {
            supported: cfg!(windows),
            ..GpuCacheClean::default()
        },
    }
}

/// Como [`clean_gpu_cache`], sobre una carpeta concreta (una subcarpeta por
/// programa).
pub fn clean_gpu_cache_in(dir: &Path) -> GpuCacheClean {
    let mut r = GpuCacheClean {
        supported: true,
        ..GpuCacheClean::default()
    };
    let Ok(entries) = fs::read_dir(dir) else {
        return r;
    };
    for e in entries.flatten() {
        let path = e.path();
        if !path.is_dir() || !dir_mentions_crypton(&path) {
            continue;
        }
        r.found += 1;
        match fs::remove_dir_all(&path) {
            Ok(()) => r.removed += 1,
            Err(_) => r.in_use += 1,
        }
    }
    r
}

fn dir_mentions_crypton(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|e| {
        let p = e.path();
        p.is_file()
            && fs::metadata(&p).is_ok_and(|m| m.len() <= MAX_SCAN)
            && fs::read(&p).is_ok_and(|b| mentions_crypton(&b))
    })
}

/// Clave `MuiCache` del Explorador, dentro de `HKEY_CURRENT_USER`.
#[cfg(windows)]
const MUI_CACHE: &str =
    r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache";

/// Resultado de limpiar `MuiCache`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MuiCacheClean {
    /// Valores de la aplicación de escritorio de CRYPTON.
    pub found: usize,
    /// Valores borrados.
    pub removed: usize,
    /// La clave existe, pero no se pudo leer o modificar.
    pub unreadable: bool,
}

/// Borra de `MuiCache` los valores de la aplicación de escritorio de CRYPTON.
/// Fuera de Windows no hace nada.
pub fn clean_mui_cache() -> MuiCacheClean {
    #[cfg(windows)]
    return clean_mui_cache_in(MUI_CACHE);
    #[cfg(not(windows))]
    MuiCacheClean::default()
}

#[cfg(windows)]
fn clean_mui_cache_in(path: &str) -> MuiCacheClean {
    // HRESULT de ERROR_FILE_NOT_FOUND: la clave no existe, no hay rastro.
    const NOT_FOUND: i32 = 0x8007_0002_u32 as i32;
    let failed = MuiCacheClean {
        unreadable: true,
        ..MuiCacheClean::default()
    };
    let key = match windows_registry::CURRENT_USER
        .options()
        .read()
        .write()
        .open(path)
    {
        Ok(k) => k,
        Err(e) if e.code().0 == NOT_FOUND => return MuiCacheClean::default(),
        Err(_) => return failed,
    };
    // Se reúnen antes de borrar: borrar mientras se enumera salta valores.
    let ours: Vec<String> = match key.values() {
        Ok(v) => v.map(|(n, _)| n).filter(|n| is_desktop_value(n)).collect(),
        Err(_) => return failed,
    };
    MuiCacheClean {
        found: ours.len(),
        removed: ours.iter().filter(|n| key.remove_value(n).is_ok()).count(),
        unreadable: false,
    }
}

/// `true` si el valor de `MuiCache` (`<ruta del programa>.<dato>`) es de la
/// aplicación de escritorio. Solo cuenta el nombre del programa, no las
/// carpetas de la ruta: otro programa guardado en una carpeta con ese nombre
/// no es nuestro.
#[cfg(any(windows, test))]
fn is_desktop_value(name: &str) -> bool {
    let file = name.rsplit('\\').next().unwrap_or(name).to_lowercase();
    ["crypton-desktop", "crypton_desktop"]
        .iter()
        .any(|p| file.starts_with(p))
        && file.contains(".exe")
}

/// Busca el nombre del ejecutable de escritorio (`crypton-desktop` o
/// `crypton_desktop`), sin distinguir mayúsculas, en UTF-8 o UTF-16LE.
pub fn mentions_crypton(bytes: &[u8]) -> bool {
    const NAME: &[u8] = b"crypton?desktop";
    let ascii = |w: &[u8]| {
        w.iter().zip(NAME).all(|(&b, &n)| {
            if n == b'?' {
                b == b'-' || b == b'_'
            } else {
                b.to_ascii_lowercase() == n
            }
        })
    };
    if bytes.windows(NAME.len()).any(ascii) {
        return true;
    }
    // UTF-16LE: cada carácter ASCII seguido de un cero.
    bytes.windows(NAME.len() * 2).any(|w| {
        w.chunks(2).all(|c| c[1] == 0) && {
            let narrow: Vec<u8> = w.chunks(2).map(|c| c[0]).collect();
            ascii(&narrow)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_desktop_executable_name() {
        assert!(mentions_crypton(
            b"E:\\CRYPTON\\bin\\windows-x86_64\\crypton-desktop.exe"
        ));
        assert!(mentions_crypton(b"..\\deps\\CRYPTON_DESKTOP-1a2b.exe"));
        let wide: Vec<u8> = "x\\crypton-desktop.exe"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert!(mentions_crypton(&wide));
        assert!(!mentions_crypton(
            b"C:\\Program Files\\Editor\\editor.exe crypton"
        ));
    }

    #[test]
    fn recognises_only_desktop_values() {
        for ours in [
            r"E:\CRYPTON\bin\windows-x86_64\crypton-desktop.exe.FriendlyAppName",
            r"E:\CRYPTON\bin\windows-x86_64\CRYPTON-Desktop.EXE.ApplicationCompany",
            r"C:\ñandú\deps\crypton_desktop-1a2b.exe.FriendlyAppName",
        ] {
            assert!(is_desktop_value(ours), "{ours}");
        }
        for other in [
            r"C:\crypton-desktop.exe\editor.exe.FriendlyAppName",
            r"C:\apps\otro-crypton-desktop.exe.FriendlyAppName",
            r"C:\apps\crypton-desktop.txt",
            "LangID",
            "",
        ] {
            assert!(!is_desktop_value(other), "{other}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn mui_cache_removes_only_desktop_values() {
        // Clave propia de la prueba; la MuiCache real no se toca.
        let path = format!(r"Software\crypton-prueba-{}", std::process::id());
        let root = windows_registry::CURRENT_USER;
        let key = root.create(&path).unwrap();
        for v in ["FriendlyAppName", "ApplicationCompany"] {
            key.set_string(format!(r"E:\M\crypton-desktop.exe.{v}"), "x")
                .unwrap();
        }
        key.set_string(r"C:\crypton-desktop.exe\editor.exe.FriendlyAppName", "x")
            .unwrap();
        key.set_bytes("LangID", windows_registry::Type::Bytes, &[9, 4])
            .unwrap();

        let first = clean_mui_cache_in(&path);
        let again = clean_mui_cache_in(&path);
        let mut left: Vec<String> = key.values().unwrap().map(|(n, _)| n).collect();
        left.sort();
        root.remove_tree(&path).unwrap();
        let missing = clean_mui_cache_in(&path);

        assert_eq!(
            (first.found, first.removed, first.unreadable),
            (2, 2, false)
        );
        assert_eq!(again, MuiCacheClean::default());
        assert_eq!(
            left,
            [
                r"C:\crypton-desktop.exe\editor.exe.FriendlyAppName",
                "LangID"
            ]
        );
        assert_eq!(missing, MuiCacheClean::default());
    }

    #[test]
    fn removes_only_crypton_entries() {
        let base = std::env::temp_dir().join(format!("crypton-d3d-{}", std::process::id()));
        let ours = base.join("aaaa");
        let other = base.join("bbbb");
        fs::create_dir_all(&ours).unwrap();
        fs::create_dir_all(&other).unwrap();
        fs::write(
            ours.join("x.dxcache-wal"),
            b"..E:\\M\\crypton-desktop.exe..",
        )
        .unwrap();
        fs::write(other.join("y.dxcache"), b"..C:\\otro\\programa.exe..").unwrap();
        let r = clean_gpu_cache_in(&base);
        assert_eq!((r.found, r.removed, r.in_use), (1, 1, 0));
        assert!(!ours.exists());
        assert!(other.exists());
        fs::remove_dir_all(&base).unwrap();
    }
}
