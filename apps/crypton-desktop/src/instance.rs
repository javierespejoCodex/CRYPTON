//! Una sola ventana por carpeta de datos.
//!
//! Cada ventana guarda el almacén entero tal como lo leyó al abrirse: con dos
//! a la vez, una podría borrar lo que acaba de crear la otra. Al abrir un
//! `.crp` con doble clic mientras la aplicación está en marcha, el proceso
//! nuevo deja la ruta en la carpeta de datos y termina, y la ventana abierta
//! la recoge. Lo recibido solo se selecciona: nunca se descifra ni se cifra
//! nada sin que el usuario lo autorice.

use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

const LOCK_FILE: &str = "ventana.lock";
const PREFIX: &str = "abrir-";
const SUFFIX: &str = ".pendiente";
/// Lo que nadie recogió a tiempo (p. ej. tras un corte) se descarta.
const MAX_AGE: Duration = Duration::from_secs(60);
const MAX_LEN: u64 = 1 << 20;

#[derive(Debug)]
pub enum Claim {
    /// Es la única ventana; el bloqueo dura mientras viva el archivo.
    Mine(#[allow(dead_code)] File),
    /// Ya hay una ventana abierta con esta carpeta.
    Taken,
    /// No se puede saber (carpeta sin crear o de solo lectura).
    Unknown,
}

pub fn claim(home: &Path) -> Claim {
    let Ok(f) = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(home.join(LOCK_FILE))
    else {
        return Claim::Unknown;
    };
    match f.try_lock() {
        Ok(()) => Claim::Mine(f),
        Err(TryLockError::WouldBlock) => Claim::Taken,
        Err(TryLockError::Error(_)) => Claim::Unknown,
    }
}

/// Pide a la ventana abierta que pase al frente y abra `paths`.
pub fn hand_over(home: &Path, paths: &[PathBuf]) -> std::io::Result<()> {
    let text: Vec<_> = paths.iter().map(|p| p.to_string_lossy()).collect();
    let name = format!("{PREFIX}{}", std::process::id());
    let tmp = home.join(format!("{name}.tmp"));
    std::fs::write(&tmp, text.join("\0"))?;
    std::fs::rename(&tmp, home.join(format!("{name}{SUFFIX}"))).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

/// Peticiones de otros procesos, ya retiradas de la carpeta. `None`: ninguna.
/// Una lista vacía solo pide pasar al frente.
pub fn collect(home: &Path) -> Option<Vec<PathBuf>> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(home)
        .ok()?
        .flatten()
        .filter(|e| {
            let n = e.file_name();
            let n = n.to_string_lossy();
            n.starts_with(PREFIX) && n.ends_with(SUFFIX)
        })
        .map(|e| e.path())
        .collect();
    found.sort();
    let mut out = None;
    for f in found {
        let fresh = std::fs::metadata(&f).is_ok_and(|m| {
            m.len() <= MAX_LEN
                && m.modified().is_ok_and(|t| {
                    SystemTime::now()
                        .duration_since(t)
                        .map_or(true, |age| age <= MAX_AGE)
                })
        });
        let text = fresh.then(|| std::fs::read_to_string(&f).ok()).flatten();
        // Si no se puede retirar, no se atiende: se repetiría sin fin.
        if std::fs::remove_file(&f).is_err() {
            continue;
        }
        if let Some(text) = text {
            out.get_or_insert_with(Vec::new).extend(
                text.split('\0')
                    .filter(|p| !p.is_empty())
                    .map(PathBuf::from),
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_window_hands_its_files_to_the_first() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        assert!(matches!(claim(&home.join("no-existe")), Claim::Unknown));
        let Claim::Mine(first) = claim(home) else {
            panic!()
        };
        assert!(matches!(claim(home), Claim::Taken));
        assert_eq!(collect(home), None);

        let paths = vec![home.join("año 1.crp"), home.join("b.crp")];
        hand_over(home, &paths).unwrap();
        assert_eq!(collect(home), Some(paths));
        assert_eq!(collect(home), None, "se atiende una sola vez");
        hand_over(home, &[]).unwrap();
        assert_eq!(collect(home), Some(vec![]), "solo pasar al frente");

        // Una petición antigua se descarta.
        hand_over(home, &[home.join("vieja.crp")]).unwrap();
        let name = format!("{PREFIX}{}{SUFFIX}", std::process::id());
        let f = OpenOptions::new()
            .write(true)
            .open(home.join(name))
            .unwrap();
        f.set_modified(SystemTime::now() - Duration::from_secs(3600))
            .unwrap();
        drop(f);
        assert_eq!(collect(home), None);

        drop(first);
        assert!(
            matches!(claim(home), Claim::Mine(_)),
            "al cerrar queda libre"
        );
    }
}
