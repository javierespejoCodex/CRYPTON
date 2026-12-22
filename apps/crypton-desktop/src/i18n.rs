//! Idioma de la interfaz (español o inglés).
//!
//! El texto español es a la vez el texto por defecto y la clave: el código
//! sigue leyéndose en español y cada idioma más es una tabla «español →
//! traducción» (`en.rs`). Un texto sin traducir se muestra en español.
//!
//! * [`tr`] traduce un texto fijo.
//! * [`trf`] traduce una plantilla y la rellena: `{}` toma el siguiente valor
//!   y `{0}`, `{1}`… uno concreto (la traducción puede cambiar el orden).
//! * [`tr_dyn`] traduce un texto que llega del núcleo (errores, avisos,
//!   hallazgos): busca el texto exacto o una plantilla de la tabla que
//!   encaje con él, y traduce también los valores que lleva dentro.
//!
//! El idioma es propio de cada hilo: el de la interfaz lo fija la aplicación
//! y el trabajador recibe el mismo con cada operación. Así las pruebas de un
//! idioma no interfieren con las de otro.

mod en;

use std::cell::Cell;
use std::collections::HashMap;
use std::fmt::Display;
use std::sync::OnceLock;

use crypton_api::{RevocationReason, Role, SignatureStatus, StaleAction, TrustState};

/// Idioma de la interfaz.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Lang {
    #[default]
    Es,
    En,
}

impl Lang {
    pub const ALL: [Lang; 2] = [Lang::Es, Lang::En];

    /// Código que se guarda en las preferencias.
    pub fn code(self) -> &'static str {
        match self {
            Lang::Es => "es",
            Lang::En => "en",
        }
    }

    pub fn from_code(code: &str) -> Option<Lang> {
        Lang::ALL
            .into_iter()
            .find(|l| l.code().eq_ignore_ascii_case(code.trim()))
    }

    /// Nombre del idioma en ese mismo idioma (para el selector).
    pub fn native_name(self) -> &'static str {
        match self {
            Lang::Es => "Español",
            Lang::En => "English",
        }
    }
}

thread_local! {
    static LANG: Cell<Lang> = const { Cell::new(Lang::Es) };
}

/// Idioma de este hilo.
pub fn lang() -> Lang {
    LANG.with(Cell::get)
}

pub fn set_lang(lang: Lang) {
    LANG.with(|l| l.set(lang));
}

fn english() -> &'static HashMap<&'static str, &'static str> {
    static TABLE: OnceLock<HashMap<&'static str, &'static str>> = OnceLock::new();
    TABLE.get_or_init(|| en::TEXTS.iter().copied().collect())
}

/// Plantillas de la tabla inglesa (claves con `{}`), para [`tr_dyn`].
fn english_templates() -> &'static [(&'static str, &'static str)] {
    static T: OnceLock<Vec<(&'static str, &'static str)>> = OnceLock::new();
    T.get_or_init(|| {
        let mut v: Vec<_> = en::TEXTS
            .iter()
            .copied()
            .filter(|(k, _)| k.contains("{}"))
            .collect();
        // Las plantillas con más texto fijo primero: son más concretas.
        v.sort_by_key(|(k, _)| std::cmp::Reverse(k.replace("{}", "").len()));
        v
    })
}

/// Traducción de un texto fijo.
pub fn tr(es: &'static str) -> &'static str {
    match lang() {
        Lang::Es => es,
        Lang::En => english().get(es).copied().unwrap_or(es),
    }
}

/// Traducción de una plantilla, rellena con `args`.
pub fn trf(es: &'static str, args: &[&dyn Display]) -> String {
    let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
    fill(tr(es), &args)
}

/// Rellena `{}` (siguiente valor) y `{N}` (valor N); `{{` y `}}` escapan.
fn fill(template: &str, args: &[String]) -> String {
    let mut out = String::with_capacity(template.len() + 16);
    let mut next = 0;
    let mut rest = template;
    while let Some(i) = rest.find(['{', '}']) {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        if tail.starts_with("{{") || tail.starts_with("}}") {
            out.push_str(&tail[..1]);
            rest = &tail[2..];
            continue;
        }
        if let (true, Some(end)) = (tail.starts_with('{'), tail.find('}')) {
            let inside = &tail[1..end];
            let index = if inside.is_empty() {
                next += 1;
                Some(next - 1)
            } else {
                inside.parse::<usize>().ok()
            };
            match index.and_then(|k| args.get(k)) {
                Some(a) => out.push_str(a),
                None => out.push_str(&tail[..=end]),
            }
            rest = &tail[end + 1..];
        } else {
            out.push_str(&tail[..1]);
            rest = &tail[1..];
        }
    }
    out.push_str(rest);
    out
}

/// Traducción de un texto que no es fijo (mensajes del núcleo). Si no está
/// en la tabla, se devuelve tal cual.
pub fn tr_dyn(es: &str) -> String {
    if lang() == Lang::Es {
        return es.to_owned();
    }
    translate_dyn(es, 0)
}

fn translate_dyn(es: &str, depth: usize) -> String {
    if let Some(t) = english().get(es) {
        return (*t).to_owned();
    }
    if depth > 3 {
        return es.to_owned();
    }
    for (key, en) in english_templates() {
        if let Some(values) = match_template(key, es) {
            let values: Vec<String> = values
                .into_iter()
                .map(|v| translate_dyn(v, depth + 1))
                .collect();
            return fill(en, &values);
        }
    }
    es.to_owned()
}

/// Valores de `text` en los huecos `{}` de `template`, si encaja.
fn match_template<'a>(template: &str, text: &'a str) -> Option<Vec<&'a str>> {
    let parts: Vec<&str> = template.split("{}").collect();
    let mut rest = text.strip_prefix(parts[0])?;
    let mut values = Vec::with_capacity(parts.len() - 1);
    for (k, part) in parts.iter().enumerate().skip(1) {
        let last = k == parts.len() - 1;
        let at = if last {
            if !rest.ends_with(part) {
                return None;
            }
            rest.len() - part.len()
        } else if part.is_empty() {
            return None; // dos huecos seguidos: ambiguo
        } else {
            rest.find(part)?
        };
        values.push(&rest[..at]);
        rest = &rest[at + part.len()..];
    }
    Some(values)
}

// ------------------------------------------------- valores del núcleo

/// Nombre de un rol.
pub fn role(r: Role) -> &'static str {
    match r {
        Role::User => tr("usuario"),
        Role::Admin => tr("administrador"),
        Role::Operator => tr("operador"),
    }
}

pub fn reason(r: RevocationReason) -> &'static str {
    match r {
        RevocationReason::Compromised => tr("comprometida"),
        RevocationReason::Superseded => tr("sustituida"),
        RevocationReason::Retired => tr("dada de baja"),
    }
}

/// Estado de confianza de una identidad.
pub fn trust(t: &TrustState) -> String {
    match t {
        TrustState::Active => tr("activa").to_owned(),
        TrustState::Revoked {
            reason: RevocationReason::Superseded,
            ..
        } => tr("sustituida (solo descifrado)").to_owned(),
        TrustState::Revoked { reason: r, .. } => trf("revocada ({})", &[&reason(*r)]),
    }
}

/// Qué hacer con una lista de revocación obsoleta.
pub fn stale(a: StaleAction) -> &'static str {
    match a {
        StaleAction::Warn => tr("avisar"),
        StaleAction::Reject => tr("rechazar"),
    }
}

/// Autoría de un contenedor (como `SignatureStatus::describe`).
pub fn signature(s: &SignatureStatus) -> String {
    match s {
        SignatureStatus::Unsigned => tr("sin firma: no se puede saber quién lo creó").to_owned(),
        SignatureStatus::Known(i) if i.trust.is_active() => trf(
            "firmado por {} ({}){}",
            &[
                &i.name,
                &i.fingerprint.display_short(),
                &if i.local {
                    tr(", identidad propia")
                } else {
                    ""
                },
            ],
        ),
        SignatureStatus::Known(i) => trf(
            "firmado por {} ({}), pero esa identidad está {}: la firma no garantiza la autoría",
            &[&i.name, &i.fingerprint.display_short(), &trust(&i.trust)],
        ),
        SignatureStatus::Unknown(fp) => trf(
            "firma válida de una identidad desconocida ({}): importa y verifica su documento para saber quién es",
            &[fp],
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Literales de las llamadas `tr("…")` y `trf("…"` de un archivo.
    fn calls(src: &str) -> Vec<String> {
        let mut out = vec![];
        let code = match src.find("#[cfg(test)]\nmod tests") {
            Some(i) => &src[..i],
            None => src,
        };
        for pat in ["tr(", "trf("] {
            let mut from = 0;
            while let Some(i) = code[from..].find(pat) {
                let start = from + i;
                from = start + pat.len();
                let prev = code[..start].chars().next_back();
                if prev.is_some_and(|c| c.is_alphanumeric() || c == '_') {
                    continue;
                }
                // El literal puede ir en la línea siguiente (rustfmt).
                let after = code[from..].trim_start();
                if !after.starts_with('"') {
                    continue;
                }
                from = code.len() - after.len() + 1;
                let mut s = String::new();
                let mut chars = code[from..].chars();
                while let Some(c) = chars.next() {
                    match c {
                        '"' => break,
                        '\\' => match chars.next() {
                            Some('n') => s.push('\n'),
                            Some('\n') => {
                                // Continuación de línea: se omiten los espacios.
                                let rest: String = chars.clone().collect();
                                let trimmed = rest.trim_start();
                                for _ in 0..rest.len() - trimmed.len() {
                                    chars.next();
                                }
                            }
                            Some(other) => s.push(other),
                            None => {}
                        },
                        c => s.push(c),
                    }
                }
                out.push(s);
            }
        }
        out
    }

    const SOURCES: [(&str, &str); 14] = [
        ("app.rs", include_str!("app.rs")),
        ("app/containers.rs", include_str!("app/containers.rs")),
        ("app/decrypt.rs", include_str!("app/decrypt.rs")),
        ("app/dialogs.rs", include_str!("app/dialogs.rs")),
        ("app/encrypt.rs", include_str!("app/encrypt.rs")),
        ("app/guardian.rs", include_str!("app/guardian.rs")),
        ("app/home.rs", include_str!("app/home.rs")),
        ("app/identities.rs", include_str!("app/identities.rs")),
        ("app/session.rs", include_str!("app/session.rs")),
        ("app/settings.rs", include_str!("app/settings.rs")),
        ("i18n.rs", include_str!("i18n.rs")),
        ("logic.rs", include_str!("logic.rs")),
        ("theme.rs", include_str!("theme.rs")),
        ("worker.rs", include_str!("worker.rs")),
    ];

    fn holes(s: &str) -> usize {
        s.matches('{').count() - 2 * s.matches("{{").count()
    }

    /// Todo texto que la interfaz traduce tiene traducción al inglés, con los
    /// mismos huecos para los valores.
    #[test]
    fn every_text_has_an_english_translation() {
        let table = english();
        let mut missing = vec![];
        for (file, src) in SOURCES {
            for key in calls(src) {
                match table.get(key.as_str()) {
                    None => missing.push(format!("{file}: {key:?}")),
                    Some(en) if holes(en) != holes(&key) => {
                        missing.push(format!("{file}: huecos distintos en {key:?}"))
                    }
                    Some(_) => {}
                }
            }
        }
        assert!(missing.is_empty(), "sin traducir:\n{}", missing.join("\n"));
    }

    #[test]
    fn table_has_no_duplicates() {
        let mut seen = std::collections::HashSet::new();
        for (k, en) in en::TEXTS {
            assert!(seen.insert(k), "clave repetida: {k:?}");
            assert!(!en.is_empty(), "traducción vacía: {k:?}");
        }
    }

    #[test]
    fn templates_fill_and_reorder() {
        let a = ["uno".to_owned(), "dos".to_owned()];
        assert_eq!(fill("{} y {}", &a), "uno y dos");
        assert_eq!(fill("{1} antes que {0}", &a), "dos antes que uno");
        assert_eq!(fill("{{literal}} {}", &a), "{literal} uno");
        assert_eq!(fill("falta {} {} {}", &a), "falta uno dos {}");
    }

    #[test]
    fn spanish_is_the_default_and_english_switches() {
        set_lang(Lang::Es);
        assert_eq!(tr("Cifrar"), "Cifrar");
        set_lang(Lang::En);
        assert_eq!(tr("Cifrar"), "Encrypt");
        assert_eq!(trf("{} archivos cifrados.", &[&3]), "3 files encrypted.");
        assert_eq!(
            tr("texto que no está en la tabla"),
            "texto que no está en la tabla"
        );
        assert_eq!(role(Role::Admin), "administrator");
        set_lang(Lang::Es);
        assert_eq!(role(Role::Admin), "administrador");
        assert_eq!(Lang::from_code("EN"), Some(Lang::En));
        assert_eq!(Lang::from_code("fr"), None);
    }

    #[test]
    fn core_messages_are_matched_by_template() {
        set_lang(Lang::En);
        assert_eq!(
            tr_dyn("contenedor malformado: cabecera truncada"),
            "malformed container: truncated header"
        );
        assert_eq!(tr_dyn("texto libre"), "texto libre");
        set_lang(Lang::Es);
        assert_eq!(
            tr_dyn("contenedor malformado: x"),
            "contenedor malformado: x"
        );
    }
}
