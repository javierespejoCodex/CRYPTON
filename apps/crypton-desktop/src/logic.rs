//! Lógica de la interfaz independiente del dibujo (comprobable sin ventana).
//!
//! Nada de aquí es criptografía: solo reglas de presentación y de prevención
//! de errores del usuario (RNF-14).

use std::hash::{BuildHasher, RandomState};
use std::path::{Path, PathBuf};

use crypton_api::{
    ContainerInfo, Error, Fingerprint, IdentitySummary, InspectReport, Role, Secret,
};

use crate::i18n::{tr, tr_dyn, trf};

/// Bloqueo automático por inactividad (CU-08, evento `after(T_inactividad)`).
pub const DEFAULT_LOCK_MINUTES: u64 = 5;

pub fn default_encrypt_output(input: &Path) -> PathBuf {
    let mut s = input.as_os_str().to_owned();
    s.push(".crp");
    PathBuf::from(s)
}

/// Un nombre que no dice qué hay dentro, junto al original: `documento-3fa91c.pdf.crp`.
/// Se conserva la extensión, para que quien lo descifre pueda abrirlo.
pub fn neutral_encrypt_output(input: &Path, taken: &[PathBuf]) -> PathBuf {
    let ext = input
        .extension()
        .and_then(|e| e.to_str())
        .filter(|e| e.len() <= 8 && e.chars().all(|c| c.is_ascii_alphanumeric()))
        .map(|e| format!(".{}", e.to_lowercase()))
        .unwrap_or_default();
    loop {
        // Solo evita repetidos: no tiene que ser imposible de adivinar.
        let n = RandomState::new().hash_one(input) & 0xff_ffff;
        let p = input.with_file_name(format!("{}-{n:06x}{ext}.crp", tr("documento")));
        if !p.exists() && !taken.contains(&p) {
            return p;
        }
    }
}

/// Dónde se guarda una nota: con `.crp` y, si no se dice otra cosa, como
/// archivo de texto al descifrarla.
pub fn note_output(chosen: &Path) -> PathBuf {
    if is_container(chosen) {
        return chosen.to_path_buf();
    }
    let mut s = chosen.as_os_str().to_owned();
    s.push(if chosen.extension().is_some() {
        ".crp"
    } else {
        ".txt.crp"
    });
    PathBuf::from(s)
}

/// Archivos que cifrar a partir de lo elegido o arrastrado: los archivos tal
/// cual y, de cada carpeta, sus archivos directos (sin subcarpetas). Se omiten
/// los contenedores `.crp` y los repetidos; el orden se conserva.
pub fn expand_inputs(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut add = |p: PathBuf| {
        if !is_container(&p) && !out.contains(&p) {
            out.push(p);
        }
    };
    for p in paths {
        if p.is_file() {
            add(p.clone());
        } else if p.is_dir() {
            let mut files: Vec<PathBuf> = std::fs::read_dir(p)
                .map(|rd| {
                    rd.flatten()
                        .map(|e| e.path())
                        .filter(|f| f.is_file())
                        .collect()
                })
                .unwrap_or_default();
            files.sort();
            files.into_iter().for_each(&mut add);
        }
    }
    out
}

pub fn is_container(p: &Path) -> bool {
    p.extension().is_some_and(|e| e.eq_ignore_ascii_case("crp"))
}

/// Contenedores que descifrar a partir de lo elegido o arrastrado: los
/// archivos tal cual y, de cada carpeta, sus `.crp` directos.
pub fn expand_containers(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for p in paths {
        let mut found = if p.is_dir() {
            std::fs::read_dir(p)
                .map(|rd| {
                    rd.flatten()
                        .map(|e| e.path())
                        .filter(|f| f.is_file() && is_container(f))
                        .collect()
                })
                .unwrap_or_default()
        } else if p.is_file() {
            vec![p.clone()]
        } else {
            vec![]
        };
        found.sort();
        for f in found {
            if !out.contains(&f) {
                out.push(f);
            }
        }
    }
    out
}

/// Destino de cada contenedor de un lote: junto a él o en `dir`.
pub fn batch_decrypt_output(input: &Path, dir: Option<&Path>) -> PathBuf {
    let out = default_decrypt_output(input);
    match (dir, out.file_name()) {
        (Some(d), Some(name)) => d.join(name),
        _ => out,
    }
}

/// Los archivos indicados al arrancar son contenedores (se descifran) o no
/// (se cifran).
pub fn all_containers(paths: &[PathBuf]) -> bool {
    paths.iter().all(|p| is_container(p))
}

pub fn default_decrypt_output(input: &Path) -> PathBuf {
    match input.extension() {
        Some(e) if e.eq_ignore_ascii_case("crp") => input.with_extension(""),
        _ => {
            let mut s = input.as_os_str().to_owned();
            s.push(".dec");
            PathBuf::from(s)
        }
    }
}

/// Resultado de revisar una selección de destinatarios antes de cifrar.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RecipientCheck {
    /// Impiden cifrar.
    pub errors: Vec<String>,
    /// Se muestran y se piden confirmar.
    pub warnings: Vec<String>,
}

impl RecipientCheck {
    pub fn can_encrypt(&self) -> bool {
        self.errors.is_empty()
    }
}

/// Revisa la selección de destinatarios (RNF-14: evitar errores de selección).
pub fn check_recipients(all: &[IdentitySummary], selected: &[Fingerprint]) -> RecipientCheck {
    let mut c = RecipientCheck::default();
    let chosen: Vec<&IdentitySummary> = all
        .iter()
        .filter(|i| selected.contains(&i.fingerprint))
        .collect();
    if chosen.is_empty() {
        c.errors
            .push(tr("Selecciona al menos un destinatario.").into());
        return c;
    }
    for i in chosen.iter().filter(|i| !i.trust.is_active()) {
        c.errors.push(trf(
            "«{}» está revocada y no puede recibir contenedores.",
            &[&i.name],
        ));
    }
    if !chosen.iter().any(|i| i.local) {
        c.warnings.push(
            tr("No te incluyes como destinatario: no podrás abrir este contenedor tú mismo.")
                .into(),
        );
    }
    let unchecked: Vec<String> = chosen
        .iter()
        .filter(|i| !i.verified && i.trust.is_active())
        .map(|i| format!("«{}»", i.name))
        .collect();
    if !unchecked.is_empty() {
        c.warnings.push(trf(
            "No consta que hayas comprobado con su titular la huella de {}. Hazlo desde Identidades, con «Huella…».",
            &[&unchecked.join(", ")],
        ));
    }
    // Nombres repetidos entre los elegidos: fácil confundir identidades.
    for (k, i) in chosen.iter().enumerate() {
        if chosen[..k]
            .iter()
            .any(|o| o.name.eq_ignore_ascii_case(&i.name))
        {
            c.warnings.push(trf(
                "Hay varias identidades llamadas «{}»: comprueba las huellas.",
                &[&i.name],
            ));
        }
    }
    c
}

// ---------------------------------------------------------------- navegación

/// Secciones de la barra lateral (especificación de interfaz, § 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    Home,
    Encrypt,
    Decrypt,
    Containers,
    Identities,
    Messages,
    Guardian,
    Settings,
}

impl Section {
    pub const ALL: [Section; 8] = [
        Section::Home,
        Section::Encrypt,
        Section::Decrypt,
        Section::Containers,
        Section::Identities,
        Section::Messages,
        Section::Guardian,
        Section::Settings,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Section::Home => tr("Inicio"),
            Section::Encrypt => tr("Cifrar"),
            Section::Decrypt => tr("Descifrar"),
            Section::Containers => tr("Contenedores"),
            Section::Identities => tr("Identidades"),
            Section::Messages => tr("Mensajes"),
            Section::Guardian => tr("Guardian"),
            Section::Settings => tr("Configuración"),
        }
    }

    /// Icono de la barra lateral (también visible con la barra plegada).
    pub fn icon(self) -> &'static str {
        match self {
            Section::Home => "🏠",
            Section::Encrypt => "🔒",
            Section::Decrypt => "🔓",
            Section::Containers => "📦",
            Section::Identities => "👤",
            Section::Messages => "✉",
            Section::Guardian => "🛡",
            Section::Settings => "⚙",
        }
    }

    /// Atajo de teclado: Ctrl + número.
    pub fn number(self) -> usize {
        Section::ALL.iter().position(|s| *s == self).unwrap_or(0) + 1
    }
}

/// Disponibilidad de una sección para un rol (ADR-0013). La interfaz solo
/// la usa para no ofrecer lo que el núcleo rechazaría; el núcleo vuelve a
/// comprobar cada operación.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Availability {
    Available,
    /// Se puede consultar, pero no modificar.
    ReadOnly,
    /// El rol no puede usarla.
    NotForRole,
}

pub fn availability(section: Section, role: Role) -> Availability {
    match section {
        Section::Encrypt | Section::Decrypt | Section::Messages if !role.has_key_access() => {
            Availability::NotForRole
        }
        Section::Identities => match role {
            Role::Admin => Availability::Available,
            Role::User => Availability::ReadOnly,
            _ => Availability::NotForRole,
        },
        _ => Availability::Available,
    }
}

// ---------------------------------------------------------------- mensajes

/// Operación en la que se produjo un error (cambia lo que se garantiza).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Encrypt,
    Decrypt,
    Verify,
    Other,
}

/// Mensaje breve y orientado a la acción (especificación § 11). Nunca incluye
/// secretos: parte de los mensajes tipados del núcleo, que ya no los llevan.
///
/// Los mensajes del núcleo están en español; aquí se traducen al idioma de
/// la interfaz, también los detalles que llevan dentro (motivos, roles…).
pub fn friendly_error(op: Op, e: &Error) -> String {
    let base = match e {
        Error::AuthenticationFailed => tr("Credencial incorrecta.").to_owned(),
        Error::Locked { retry_after_secs } => trf("Acceso bloqueado temporalmente por intentos fallidos. Espera {} s.", &[&retry_after_secs]),
        Error::SessionLocked => tr("Sesión bloqueada. Vuelve a autenticarte.").to_owned(),
        Error::NotRecipient => {
            tr("Ninguna identidad propia activa puede abrir este contenedor.").to_owned()
        }
        Error::IntegrityFailure | Error::Malformed(_) => {
            tr("No se ha podido verificar la integridad del contenedor: está alterado, truncado o dañado.")
                .to_owned()
        }
        Error::UnsupportedVersion { major, minor } => {
            trf("La versión del contenedor (CRP {}.{}) no es compatible.", &[&major, &minor])
        }
        Error::UnsupportedSuite(_) => {
            tr("El contenedor usa un algoritmo que esta versión no admite.").to_owned()
        }
        Error::UnsupportedExtension(_) => {
            tr("El contenedor usa una función que esta versión no conoce. Actualiza CRYPTON.")
                .to_owned()
        }
        Error::UntrustedSignature(why) => trf("Autoría no garantizada: {}.", &[&tr_dyn(why)]),
        Error::Forbidden {
            account,
            role,
            operation,
        } => trf("Operación no autorizada: la cuenta «{}» ({}) no puede {}.", &[account, &tr_dyn(role), &tr_dyn(operation)]),
        Error::StaleRevocationList(why) => {
            trf(
                "La información de revocación está obsoleta: {}.",
                &[&tr_dyn(why)],
            )
        }
        Error::IdentityRevoked(who) => trf("La identidad {} está revocada.", &[&who]),
        Error::Cancelled => tr("Operación cancelada: no se ha guardado nada.").to_owned(),
        Error::OutputExists(_) => {
            tr("El archivo de destino ya existe. Marca «Sobrescribir» o elige otro nombre.").to_owned()
        }
        other => {
            let mut s = tr_dyn(&other.to_string());
            if let Some(first) = s.get(..1) {
                let up = first.to_uppercase();
                s.replace_range(..1, &up);
            }
            if !s.ends_with('.') {
                s.push('.');
            }
            s
        }
    };
    match op {
        Op::Encrypt => trf(
            "{} El archivo original no se ha modificado y no se ha escrito ningún contenedor.",
            &[&base],
        ),
        Op::Decrypt => trf("{} No se ha escrito ningún archivo en claro.", &[&base]),
        Op::Verify | Op::Other => base,
    }
}

/// Versión de formato de un contenedor, legible.
pub fn crp_version_text(info: &ContainerInfo) -> String {
    format!(
        "CRP {}.{} ({})",
        info.version.0,
        info.version.1,
        if info.signed {
            tr("con firma")
        } else {
            tr("sin firma")
        }
    )
}

/// Versión de formato que tendrá un contenedor nuevo.
pub fn crp_output_version(signed: bool) -> &'static str {
    if signed {
        tr("CRP 1.0 (con firma del remitente)")
    } else {
        tr("CRP 1.0 (sin firma)")
    }
}

/// ¿Hay otra identidad con el mismo nombre (sin distinguir mayúsculas ni
/// espacios)? Ayuda a no confundir destinatarios (especificación § 6).
pub fn has_namesake(all: &[IdentitySummary], who: &IdentitySummary) -> bool {
    let norm = |s: &str| {
        s.split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase()
    };
    let n = norm(&who.name);
    all.iter()
        .any(|o| o.fingerprint != who.fingerprint && norm(&o.name) == n)
}

/// Lo que se sabe, sin descifrar, sobre si un contenedor es para mí.
#[derive(Debug, Clone, Copy)]
pub enum Access<'a> {
    /// CRP 0.x: figura una identidad propia activa.
    Mine(&'a IdentitySummary),
    /// CRP 1.0: el contenedor no dice para quién es; hay que intentarlo.
    Unknown,
    /// No se puede abrir con las identidades de este equipo.
    No,
}

impl Access<'_> {
    pub fn can_try(self) -> bool {
        !matches!(self, Access::No)
    }
}

/// ¿Puede abrir el contenedor alguna identidad propia activa?
pub fn access<'a>(report: &'a InspectReport, own: &[IdentitySummary]) -> Access<'a> {
    let active = |i: &IdentitySummary| i.local && i.trust.is_active();
    if report.info.anonymous {
        return if own.iter().any(active) {
            Access::Unknown
        } else {
            Access::No
        };
    }
    report
        .recipients
        .iter()
        .filter_map(|(_, id)| id.as_ref())
        .find(|i| active(i))
        .map_or(Access::No, Access::Mine)
}

/// Texto recibido, para enseñarlo: los caracteres de control y los que invierten
/// la lectura se ven como «<U+202E>», para que no finjan otra cosa.
pub fn visible(text: &str) -> Secret<String> {
    let mut out = Secret::new(String::with_capacity(text.len() * 2 + 16));
    let s = out.expose_mut();
    for c in text.replace("\r\n", "\n").chars() {
        if crypton_api::deceives(c) && !matches!(c, '\n' | '\t') {
            s.push_str(&format!("<U+{:04X}>", c as u32));
        } else {
            s.push(c);
        }
    }
    out
}

/// ¿Podría ser un mensaje? Por fuera, un mensaje es un contenedor híbrido, sin
/// firma y con una sola entrada; que lo sea solo se sabe al abrirlo.
pub fn may_be_message(info: &ContainerInfo) -> bool {
    const HYBRID: u16 = 0x0002;
    info.suite == HYBRID && !info.signed && info.anonymous && info.recipient_entries == 1
}

/// Número de destinatarios que se puede afirmar sin descifrar.
pub fn recipients_text(info: &ContainerInfo) -> String {
    if info.anonymous {
        trf("como mucho {} (anónimos)", &[&info.recipient_entries])
    } else {
        info.recipient_entries.to_string()
    }
}

pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

/// Segundos restantes hasta el bloqueo automático.
pub fn seconds_to_autolock(timeout: u64, last_activity: u64, now: u64) -> u64 {
    timeout.saturating_sub(now.saturating_sub(last_activity))
}

#[cfg(test)]
pub fn test_identity(byte: u8, name: &str, local: bool, active: bool) -> IdentitySummary {
    tests::id(byte, name, local, active)
}

#[cfg(test)]
mod tests {
    /// Fuera del contenedor no queda nada del nombre, salvo la extensión.
    #[test]
    fn a_neutral_name_says_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let name = |f: &str| {
            let out = super::neutral_encrypt_output(&dir.path().join(f), &[]);
            assert_eq!(out.parent(), Some(dir.path()));
            out.file_name().unwrap().to_str().unwrap().to_owned()
        };
        let pdf = name("despido Juan.PDF");
        assert!(
            pdf.starts_with("documento-") && pdf.ends_with(".pdf.crp"),
            "{pdf}"
        );
        assert_eq!(pdf.len(), "documento-000000.pdf.crp".len());
        for f in ["sin extension", "carta.para Juan", "carta.confidencial"] {
            assert_eq!(name(f).matches('.').count(), 1, "{f}");
        }
        let input = dir.path().join("a.txt");
        let mut all = vec![];
        for _ in 0..200 {
            let next = super::neutral_encrypt_output(&input, &all);
            assert!(!all.contains(&next));
            all.push(next);
        }
    }

    #[test]
    fn expand_containers_and_batch_outputs() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        for n in ["b.txt.crp", "a.txt.CRP", "nota.txt"] {
            std::fs::write(d.join(n), "x").unwrap();
        }
        let got = super::expand_containers(&[d.to_path_buf(), d.join("b.txt.crp")]);
        assert_eq!(got, [d.join("a.txt.CRP"), d.join("b.txt.crp")]);
        assert!(super::all_containers(&got));
        assert!(!super::all_containers(&[d.join("nota.txt")]));
        assert_eq!(super::batch_decrypt_output(&got[1], None), d.join("b.txt"));
        assert_eq!(
            super::batch_decrypt_output(&got[1], Some(&d.join("otra"))),
            d.join("otra").join("b.txt")
        );
    }

    #[test]
    fn expand_inputs_files_and_folders() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        std::fs::write(d.join("b.txt"), "b").unwrap();
        std::fs::write(d.join("a.txt"), "a").unwrap();
        std::fs::write(d.join("a.txt.crp"), "x").unwrap();
        std::fs::create_dir(d.join("sub")).unwrap();
        std::fs::write(d.join("sub").join("c.txt"), "c").unwrap();
        let got = super::expand_inputs(&[
            d.join("sub").join("c.txt"),
            d.to_path_buf(),
            d.join("a.txt"),
        ]);
        assert_eq!(
            got,
            vec![
                d.join("sub").join("c.txt"),
                d.join("a.txt"),
                d.join("b.txt")
            ]
        );
    }

    use super::*;
    use crypton_api::{RevocationReason, TrustState};

    pub(super) fn id(byte: u8, name: &str, local: bool, active: bool) -> IdentitySummary {
        IdentitySummary {
            token: None,
            fingerprint: Fingerprint::from_bytes([byte; 32]),
            name: name.into(),
            created_unix: 0,
            trust: if active {
                TrustState::Active
            } else {
                TrustState::Revoked {
                    reason: RevocationReason::Compromised,
                    revoked_at_unix: 1,
                }
            },
            local,
            successor: None,
            predecessor: None,
            revoked_by: None,
            hybrid: true,
            verified: true,
        }
    }

    #[test]
    fn output_names() {
        assert_eq!(
            default_encrypt_output(Path::new("a/x.pdf")),
            PathBuf::from("a/x.pdf.crp")
        );
        assert_eq!(
            default_decrypt_output(Path::new("a/x.pdf.CRP")),
            PathBuf::from("a/x.pdf")
        );
        assert_eq!(
            default_decrypt_output(Path::new("a/x.bin")),
            PathBuf::from("a/x.bin.dec")
        );
    }

    #[test]
    fn recipient_checks() {
        let all = vec![
            id(1, "Yo", true, true),
            id(2, "Luis", false, true),
            id(3, "Viejo", false, false),
            id(4, "luis", false, true),
        ];
        let fp = |b| Fingerprint::from_bytes([b; 32]);

        assert!(!check_recipients(&all, &[]).can_encrypt());

        let c = check_recipients(&all, &[fp(1), fp(2)]);
        assert!(c.can_encrypt() && c.warnings.is_empty());

        let c = check_recipients(&all, &[fp(2)]);
        assert!(c.can_encrypt());
        assert_eq!(c.warnings.len(), 1, "aviso: no te incluyes");

        let mut unchecked = all.clone();
        unchecked[1].verified = false;
        let c = check_recipients(&unchecked, &[fp(1), fp(2)]);
        assert!(c.can_encrypt() && c.warnings.len() == 1, "sin comprobar");

        let c = check_recipients(&all, &[fp(1), fp(3)]);
        assert!(!c.can_encrypt(), "revocada");

        let c = check_recipients(&all, &[fp(1), fp(2), fp(4)]);
        assert!(c.warnings.iter().any(|w| w.contains("varias identidades")));
    }

    #[test]
    fn a_note_is_saved_as_a_container() {
        for (chosen, saved) in [
            ("nota", "nota.txt.crp"),
            ("nota.md", "nota.md.crp"),
            ("nota.txt.crp", "nota.txt.crp"),
            ("NOTA.CRP", "NOTA.CRP"),
        ] {
            assert_eq!(note_output(Path::new(chosen)), Path::new(saved));
        }
    }

    #[test]
    fn autolock_countdown() {
        assert_eq!(seconds_to_autolock(300, 100, 100), 300);
        assert_eq!(seconds_to_autolock(300, 100, 405), 0);
    }

    #[test]
    fn sections_by_role() {
        use Availability::*;
        for s in Section::ALL {
            assert_eq!(Section::ALL[s.number() - 1], s);
        }
        assert_eq!(availability(Section::Encrypt, Role::Operator), NotForRole);
        assert_eq!(availability(Section::Encrypt, Role::User), Available);
        assert_eq!(availability(Section::Identities, Role::User), ReadOnly);
        assert_eq!(
            availability(Section::Identities, Role::Operator),
            NotForRole
        );
        assert_eq!(availability(Section::Guardian, Role::Operator), Available);
        assert_eq!(availability(Section::Messages, Role::Operator), NotForRole);
        assert_eq!(availability(Section::Messages, Role::User), Available);
        assert_eq!(availability(Section::Containers, Role::Operator), Available);
    }

    #[test]
    fn error_messages() {
        let m = friendly_error(Op::Decrypt, &Error::IntegrityFailure);
        assert!(
            m.contains("integridad") && m.contains("ningún archivo en claro"),
            "{m}"
        );
        let m = friendly_error(Op::Encrypt, &Error::AuthenticationFailed);
        assert!(
            m.starts_with("Credencial incorrecta.") && m.contains("original no se ha modificado")
        );
        let m = friendly_error(
            Op::Verify,
            &Error::UnsupportedVersion { major: 9, minor: 1 },
        );
        assert_eq!(m, "La versión del contenedor (CRP 9.1) no es compatible.");
        let m = friendly_error(Op::Other, &Error::Policy("algo pasó".into()));
        assert!(m.starts_with('O') && m.ends_with('.'), "{m}");
    }

    /// En inglés también se traducen los detalles del núcleo.
    #[test]
    fn error_messages_in_english() {
        use crate::i18n::{set_lang, Lang};
        set_lang(Lang::En);
        let m = friendly_error(Op::Decrypt, &Error::IntegrityFailure);
        assert_eq!(
            m,
            "The container's integrity could not be verified: it is tampered with, truncated or damaged. No plaintext file has been written."
        );
        let m = friendly_error(
            Op::Other,
            &Error::Forbidden {
                account: "lector".into(),
                role: "usuario".into(),
                operation: "ejecutar el diagnóstico".into(),
            },
        );
        assert_eq!(
            m,
            "Operation not authorized: the account “lector” (user) cannot run diagnostics."
        );
        let m = friendly_error(
            Op::Other,
            &Error::Policy("la cuenta «ana» exige su archivo de clave (segundo factor)".into()),
        );
        assert_eq!(
            m,
            "Operation outside policy: the account “ana” requires its key file (second factor)."
        );
        let m = friendly_error(Op::Other, &Error::Policy("algo pasó".into()));
        assert_eq!(m, "Operation outside policy: algo pasó.");
        set_lang(Lang::Es);
    }

    #[test]
    fn namesakes() {
        let all = vec![
            id(1, "Luis  Pérez", false, true),
            id(2, "luis pérez", false, true),
            id(3, "Ana", true, true),
        ];
        assert!(has_namesake(&all, &all[0]));
        assert!(!has_namesake(&all, &all[2]));
    }

    #[test]
    fn received_text_cannot_deceive() {
        let v = visible("año\r\n\tdos\u{202e}fdp\u{1b}[2J\u{200b}");
        assert_eq!(v.expose(), "año\n\tdos<U+202E>fdp<U+001B>[2J<U+200B>");
    }

    #[test]
    fn bytes() {
        assert_eq!(human_bytes(10), "10 B");
        assert_eq!(human_bytes(2048), "2.0 KiB");
        assert_eq!(human_bytes(5 * 1024 * 1024), "5.0 MiB");
    }
}
