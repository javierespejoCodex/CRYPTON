//! Grupos de destinatarios: atajos para no marcar a cada persona cada vez.
//!
//! Se guardan en `grupos.conf`, en la carpeta de datos y fuera del almacén de
//! claves. No son secretos ni conceden confianza: un grupo solo guarda huellas
//! y al usarlo se marcan las identidades **ya conocidas y activas** que
//! coincidan. La revisión del cifrado siempre muestra a cada destinatario, de
//! modo que un archivo de grupos alterado no puede añadir a nadie sin que se
//! vea.

use std::path::{Path, PathBuf};

use crypton_api::{Fingerprint, IdentitySummary};

pub const FILE: &str = "grupos.conf";
pub const MAX_NAME: usize = 40;
const MAX_GROUPS: usize = 100;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    pub name: String,
    pub members: Vec<Fingerprint>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Groups(Vec<Group>);

/// Resultado de aplicar un grupo a las identidades conocidas.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Applied {
    pub usable: Vec<Fingerprint>,
    /// Miembros que ya no sirven: nombre si se conoce; si no, huella corta.
    pub missing: Vec<String>,
}

fn path(home: &Path) -> PathBuf {
    home.join(FILE)
}

pub fn valid_name(name: &str) -> bool {
    let n = name.chars().count();
    (1..=MAX_NAME).contains(&n)
        && name.trim() == name
        && !name.starts_with('#')
        && !name.chars().any(char::is_control)
}

/// Para los nombres nuevos: además, sin caracteres invisibles, con los que un
/// grupo parecería otro. Los ya guardados se siguen leyendo.
pub fn valid_new_name(name: &str) -> bool {
    valid_name(name) && !name.chars().any(crypton_api::deceives)
}

impl Groups {
    pub fn load(home: &Path) -> Self {
        std::fs::read_to_string(path(home))
            .map(|s| Self::parse(&s))
            .unwrap_or_default()
    }

    /// Una línea por grupo: `nombre = huella,huella…`. Lo que no se entiende
    /// se ignora.
    fn parse(text: &str) -> Self {
        let mut out = Self::default();
        for line in text.lines().filter(|l| !l.starts_with('#')) {
            // Las huellas no llevan «=», pero el nombre sí puede llevarlo.
            let Some((name, list)) = line.rsplit_once('=') else {
                continue;
            };
            let members: Vec<_> = list
                .split(',')
                .filter_map(|h| Fingerprint::from_hex(h.trim()).ok())
                .collect();
            out.set(name.trim(), members);
        }
        out
    }

    fn render(&self) -> String {
        let mut s = String::from("# Grupos de destinatarios de CRYPTON (no son secretos).\n");
        for g in &self.0 {
            let list: Vec<_> = g.members.iter().map(|m| m.to_hex()).collect();
            s.push_str(&format!("{} = {}\n", g.name, list.join(",")));
        }
        s
    }

    /// Escribe en un temporal y renombra: un corte no deja el archivo a medias.
    pub fn save(&self, home: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(home)?;
        let tmp = home.join(format!("{FILE}.tmp"));
        std::fs::write(&tmp, self.render())?;
        std::fs::rename(&tmp, path(home)).inspect_err(|_| {
            let _ = std::fs::remove_file(&tmp);
        })
    }

    pub fn iter(&self) -> impl Iterator<Item = &Group> {
        self.0.iter()
    }

    pub fn get(&self, name: &str) -> Option<&Group> {
        self.0.iter().find(|g| g.name == name)
    }

    /// Crea o sustituye un grupo. `false` si el nombre no vale, no tiene
    /// miembros o ya hay demasiados grupos.
    pub fn set(&mut self, name: &str, mut members: Vec<Fingerprint>) -> bool {
        members.sort_by_key(|m| *m.as_bytes());
        members.dedup();
        if !valid_name(name) || members.is_empty() {
            return false;
        }
        let full = self.0.len() >= MAX_GROUPS;
        match self.0.iter_mut().find(|g| g.name == name) {
            Some(g) => g.members = members,
            None if full => return false,
            None => self.0.push(Group {
                name: name.to_owned(),
                members,
            }),
        }
        self.0.sort_by_key(|g| g.name.to_lowercase());
        true
    }

    pub fn remove(&mut self, name: &str) {
        self.0.retain(|g| g.name != name);
    }
}

impl Group {
    pub fn apply(&self, known: &[IdentitySummary]) -> Applied {
        let mut a = Applied::default();
        for m in &self.members {
            let find = |f: Fingerprint| known.iter().find(|i| i.fingerprint == f);
            let mut now = find(*m);
            // Si renovó su identidad, el grupo sigue a la sucesora avalada.
            for _ in 0..known.len() {
                match now
                    .filter(|i| !i.trust.is_active())
                    .and_then(|i| i.successor)
                {
                    Some(next) if find(next).is_some() => now = find(next),
                    _ => break,
                }
            }
            match now {
                Some(i) if i.trust.is_active() => {
                    if !a.usable.contains(&i.fingerprint) {
                        a.usable.push(i.fingerprint);
                    }
                }
                Some(i) => a.missing.push(i.name.clone()),
                None => a.missing.push(m.display_short()),
            }
        }
        a
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_name_cannot_look_like_another() {
        assert!(valid_new_name("Familia ñ 1"));
        for bad in ["Fami\u{200b}lia", "\u{202e}ailimaF", "Fa\u{2066}milia"] {
            assert!(!valid_new_name(bad), "{bad:?}");
            assert!(valid_name(bad), "los ya guardados se siguen leyendo");
        }
    }

    fn fp(b: u8) -> Fingerprint {
        Fingerprint::from_bytes([b; 32])
    }

    #[test]
    fn round_trip_replace_and_remove() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(Groups::load(dir.path()), Groups::default());
        let mut g = Groups::default();
        assert!(g.set("Trabajo = equipo", vec![fp(2), fp(1), fp(2)]));
        assert!(g.set("familia", vec![fp(3)]));
        g.save(dir.path()).unwrap();
        g.save(dir.path()).unwrap(); // sustituye el archivo anterior
        let mut again = Groups::load(dir.path());
        assert_eq!(again, g);
        assert_eq!(
            again.get("Trabajo = equipo").unwrap().members,
            [fp(1), fp(2)]
        );
        assert!(again.set("familia", vec![fp(4)]));
        assert_eq!(again.iter().count(), 2);
        again.remove("familia");
        assert!(again.get("familia").is_none());
        assert!(!dir.path().join("grupos.conf.tmp").exists());
    }

    #[test]
    fn bad_names_and_damaged_files_are_ignored() {
        let mut g = Groups::default();
        for n in ["", " x", "a\nb", "# x", &"x".repeat(41)] {
            assert!(!g.set(n, vec![fp(1)]), "{n:?}");
        }
        assert!(!g.set("vacío", vec![]));
        let text = format!("basura\nx = nohex\nbien = zz,{}\n= \n", fp(1).to_hex());
        let g = Groups::parse(&text);
        assert_eq!(g.iter().count(), 1);
        assert_eq!(g.get("bien").unwrap().members, [fp(1)]);
    }

    #[test]
    fn only_known_active_members_are_used() {
        let known = [
            crate::logic::test_identity(1, "Ana", false, true),
            crate::logic::test_identity(2, "Luis", false, false),
        ];
        let g = Group {
            name: "g".into(),
            members: vec![fp(1), fp(2), fp(3)],
        };
        let a = g.apply(&known);
        assert_eq!(a.usable, [fp(1)]);
        assert_eq!(a.missing, ["Luis".to_owned(), fp(3).display_short()]);

        // Luis renovó su identidad: el grupo pasa a la nueva, una sola vez.
        let mut known = known.to_vec();
        known[1].successor = Some(fp(4));
        known.push(crate::logic::test_identity(4, "Luis", false, true));
        let g = Group {
            name: "g".into(),
            members: vec![fp(2), fp(4)],
        };
        let a = g.apply(&known);
        assert_eq!(a.usable, [fp(4)]);
        assert!(a.missing.is_empty());
    }
}
