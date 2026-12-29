//! Preferencias de la interfaz: idioma, tamaño del texto, aspecto, tiempo de
//! bloqueo y primeros pasos.
//!
//! Se guardan en un archivo de texto aparte (`interfaz.conf`) dentro de la
//! carpeta de datos, nunca en el almacén de claves: no son secretas, se leen
//! antes de iniciar sesión y no deben depender de ninguna credencial. Un
//! archivo ausente o con valores desconocidos deja los valores por defecto.

use std::path::{Path, PathBuf};

use crate::i18n::Lang;
use crate::theme::Appearance;

pub const FILE: &str = "interfaz.conf";

/// Tamaños de texto que ofrece Configuración.
pub const ZOOMS: [f32; 3] = [1.0, 1.15, 1.3];

/// Minutos sin actividad que ofrece Configuración. Un valor fuera de la lista
/// se ignora: este archivo no está protegido y no debe servir para desactivar el
/// bloqueo.
pub const LOCK_MINUTES: [u64; 5] = [1, 2, 5, 10, 15];

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct UiPrefs {
    /// `None`: no se ha elegido (se usa el idioma por defecto).
    pub lang: Option<Lang>,
    pub zoom: Option<f32>,
    pub appearance: Option<Appearance>,
    pub lock_minutes: Option<u64>,
    /// La ventana puede salir en las capturas de pantalla (Windows).
    pub allow_captures: bool,
    /// Los textos privados siguen a la vista al pasar a otra ventana.
    pub never_cover: bool,
    /// Ya se ha cifrado algo desde esta carpeta de datos.
    pub tested: bool,
    /// El usuario ha ocultado los primeros pasos.
    pub steps_hidden: bool,
}

fn path(home: &Path) -> PathBuf {
    home.join(FILE)
}

impl UiPrefs {
    pub fn load(home: &Path) -> Self {
        std::fs::read_to_string(path(home))
            .map(|s| Self::parse(&s))
            .unwrap_or_default()
    }

    fn parse(text: &str) -> Self {
        let mut p = Self::default();
        for line in text.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            match key.trim() {
                "idioma" => p.lang = Lang::from_code(value),
                "texto" => {
                    p.zoom = value
                        .trim()
                        .parse::<f32>()
                        .ok()
                        .filter(|z| ZOOMS.iter().any(|k| (k - z).abs() < 0.001))
                }
                "aspecto" => p.appearance = Appearance::from_code(value),
                "bloqueo" => {
                    p.lock_minutes = value
                        .trim()
                        .parse()
                        .ok()
                        .filter(|m| LOCK_MINUTES.contains(m))
                }
                "capturas" => p.allow_captures = value.trim() == "permitidas",
                "ocultar_sin_foco" => p.never_cover = value.trim() == "no",
                "cifrado_probado" => p.tested = value.trim() == "si",
                "primeros_pasos" => p.steps_hidden = value.trim() == "ocultos",
                _ => {}
            }
        }
        p
    }

    fn render(&self) -> String {
        let mut s = String::from("# Preferencias de la interfaz de CRYPTON (no son secretas).\n");
        if let Some(l) = self.lang {
            s.push_str(&format!("idioma = {}\n", l.code()));
        }
        if let Some(z) = self.zoom {
            s.push_str(&format!("texto = {z}\n"));
        }
        if let Some(a) = self.appearance {
            s.push_str(&format!("aspecto = {}\n", a.code()));
        }
        if let Some(m) = self.lock_minutes {
            s.push_str(&format!("bloqueo = {m}\n"));
        }
        if self.allow_captures {
            s.push_str("capturas = permitidas\n");
        }
        if self.never_cover {
            s.push_str("ocultar_sin_foco = no\n");
        }
        if self.tested {
            s.push_str("cifrado_probado = si\n");
        }
        if self.steps_hidden {
            s.push_str("primeros_pasos = ocultos\n");
        }
        s
    }

    /// Guarda las preferencias. La carpeta de datos ya existe cuando hay
    /// sesión; si no, se crea.
    pub fn save(&self, home: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(home)?;
        std::fs::write(path(home), self.render())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_defaults() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(UiPrefs::load(dir.path()), UiPrefs::default());
        let p = UiPrefs {
            lang: Some(Lang::En),
            zoom: Some(1.15),
            appearance: Some(Appearance::Dark),
            lock_minutes: Some(10),
            allow_captures: true,
            never_cover: true,
            tested: true,
            steps_hidden: true,
        };
        p.save(dir.path()).unwrap();
        assert_eq!(UiPrefs::load(dir.path()), p);
        // Valores desconocidos: se ignoran.
        let q = UiPrefs::parse(
            "idioma = fr\ntexto = 9\notra = 1\nbloqueo = 9999999\ncapturas = 1\nocultar_sin_foco = 0\naspecto = x\n",
        );
        assert_eq!(q, UiPrefs::default());
        // Nunca en el almacén de claves.
        assert!(!dir.path().join("keystore.json").exists());
    }
}
