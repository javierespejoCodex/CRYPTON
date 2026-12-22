//! Preferencias de la interfaz: idioma y tamaño del texto.
//!
//! Se guardan en un archivo de texto aparte (`interfaz.conf`) dentro de la
//! carpeta de datos, nunca en el almacén de claves: no son secretas, se leen
//! antes de iniciar sesión y no deben depender de ninguna credencial. Un
//! archivo ausente o con valores desconocidos deja los valores por defecto.

use std::path::{Path, PathBuf};

use crate::i18n::Lang;

pub const FILE: &str = "interfaz.conf";

/// Tamaños de texto que ofrece Configuración.
pub const ZOOMS: [f32; 3] = [1.0, 1.15, 1.3];

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct UiPrefs {
    /// `None`: no se ha elegido (se usa el idioma por defecto).
    pub lang: Option<Lang>,
    pub zoom: Option<f32>,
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
        };
        p.save(dir.path()).unwrap();
        assert_eq!(UiPrefs::load(dir.path()), p);
        // Valores desconocidos: se ignoran.
        let q = UiPrefs::parse("idioma = fr\ntexto = 9\notra = 1\n");
        assert_eq!(q, UiPrefs::default());
        // Nunca en el almacén de claves.
        assert!(!dir.path().join("keystore.json").exists());
    }
}
