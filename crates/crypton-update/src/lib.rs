//! Medio portable de CRYPTON (etapa 2; RF-10, RF-11, RNF-09, RNF-15, RNF-16;
//! SC-02, SC-05; ADR-0014; especificación `docs/specs/portable-v1.md`).
//!
//! ```text
//! CRYPTON/
//!   CRYPTON.portable            marcador y estado anti-rollback (no firmado)
//!   bin/<plataforma>/…          software ┐
//!   docs/…                      software ┴ cubiertos por el manifiesto
//!   manifest/manifest.json      lista de archivos con SHA-256, versión y versión mínima
//!   manifest/manifest.sig       Ed25519 de la clave de publicación sobre el manifiesto
//!   keystore/ identities/ containers/ recovery/   datos: nunca se tocan al instalar
//! ```
//!
//! Un USB convencional no es una raíz de confianza (memoria, cap. 11): la
//! verificación detecta software alterado o antiguo, pero un programa ya
//! alterado puede saltársela. Por eso el medio también se puede comprobar
//! desde otra copia de confianza (`verify_medium` con la clave de publicación).

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use crypton_crypto::ed25519::{self, Ed25519Secret};
use crypton_crypto::hash::{self, Sha256Stream};
pub use crypton_platform::new_private_file;
use crypton_platform::{read_limited, PORTABLE_MARKER};
use crypton_types::{Error, Result, Secret};
use serde::{Deserialize, Serialize};

pub const MANIFEST_FORMAT: &str = "crypton-manifest/v1";
pub const SIGNATURE_FORMAT: &str = "crypton-manifest-signature/v1";
pub const MARKER_FORMAT: &str = "crypton-portable/v1";
pub const RELEASE_KEY_FORMAT: &str = "crypton-release-key/v1";
pub const PRODUCT: &str = "crypton";
pub const MANIFEST_DIR: &str = "manifest";
pub const MANIFEST_PATH: &str = "manifest/manifest.json";
pub const SIGNATURE_PATH: &str = "manifest/manifest.sig";
/// Carpetas de software: todo su contenido figura en el manifiesto.
pub const SOFTWARE_DIRS: [&str; 2] = ["bin", "docs"];
/// Carpetas de datos: una instalación nunca las modifica.
pub const DATA_DIRS: [&str; 4] = ["keystore", "identities", "containers", "recovery"];
pub const RECOVERY_DIR: &str = "recovery";
pub const MAX_MANIFEST_FILES: usize = 10_000;
/// Marcador, manifiesto y firma: mucho más de lo que ocupan de verdad.
const MAX_META_LEN: u64 = 8 * 1024 * 1024;

const DOMAIN_MANIFEST: &[u8] = b"CRYPTON/v1/release-manifest";
const DOMAIN_KEY_ID: &[u8] = b"CRYPTON/v1/release-key-id";
const NEW_SUFFIX: &str = ".crypton-new";
const OLD_SUFFIX: &str = ".crypton-old";

// ---- versiones -----------------------------------------------------------

/// Versión `mayor.menor.parche` (sin sufijos).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl Version {
    /// Versión de este programa.
    pub fn current() -> Self {
        env!("CARGO_PKG_VERSION")
            .parse()
            .expect("la versión del paquete es mayor.menor.parche")
    }
}

impl FromStr for Version {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        let parts: Vec<u32> = s
            .split('.')
            .map(|p| {
                (!p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
                    .then(|| p.parse().ok())
                    .flatten()
            })
            .collect::<Option<_>>()
            .ok_or_else(|| Error::InvalidDocument(format!("versión «{s}» no válida")))?;
        match parts.as_slice() {
            [major, minor, patch] => Ok(Self {
                major: *major,
                minor: *minor,
                patch: *patch,
            }),
            _ => Err(Error::InvalidDocument(format!(
                "versión «{s}» no válida (mayor.menor.parche)"
            ))),
        }
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

// ---- manifiesto ----------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestFile {
    /// Ruta relativa a la raíz del medio, con `/`.
    pub path: String,
    pub sha256: String,
    pub size: u64,
}

/// Lista firmada del software de un medio.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub format: String,
    pub product: String,
    pub version: String,
    /// Versión mínima permitida a partir de esta: las anteriores quedan
    /// bloqueadas en el medio que la instale (versiones revocadas).
    pub min_version: String,
    pub created_unix: u64,
    pub files: Vec<ManifestFile>,
}

impl Manifest {
    pub fn version(&self) -> Result<Version> {
        self.version.parse()
    }

    pub fn min_version(&self) -> Result<Version> {
        self.min_version.parse()
    }

    /// Forma, versiones y rutas seguras, ordenadas y sin repetir.
    pub fn validate(&self) -> Result<()> {
        let bad = |m: String| Err(Error::InvalidDocument(m));
        if self.format != MANIFEST_FORMAT {
            return bad(format!(
                "formato de manifiesto «{}» no soportado",
                self.format
            ));
        }
        if self.product != PRODUCT {
            return bad(format!(
                "el manifiesto es de otro producto («{}»)",
                self.product
            ));
        }
        if self.min_version()? > self.version()? {
            return bad("la versión mínima es posterior a la versión".into());
        }
        if self.files.is_empty() || self.files.len() > MAX_MANIFEST_FILES {
            return bad("número de archivos del manifiesto fuera de rango".into());
        }
        for f in &self.files {
            check_rel_path(&f.path)?;
            if f.sha256.len() != 64 || hex::decode(&f.sha256).is_err() {
                return bad(format!("resumen no válido para {}", f.path));
            }
        }
        if self.files.windows(2).any(|w| w[0].path >= w[1].path) {
            return bad("archivos del manifiesto desordenados o repetidos".into());
        }
        Ok(())
    }
}

/// Ruta relativa segura dentro de una carpeta de software.
fn check_rel_path(p: &str) -> Result<()> {
    let parts: Vec<&str> = p.split('/').collect();
    let ok = parts.len() >= 2
        && SOFTWARE_DIRS.contains(&parts[0])
        && parts.iter().all(|c| {
            !c.is_empty()
                && *c != "."
                && *c != ".."
                && !c.contains(['\\', ':'])
                && !c.ends_with(NEW_SUFFIX)
                && !c.ends_with(OLD_SUFFIX)
        });
    if ok {
        Ok(())
    } else {
        Err(Error::InvalidDocument(format!(
            "ruta no permitida en el manifiesto: «{p}»"
        )))
    }
}

fn to_path(root: &Path, rel: &str) -> PathBuf {
    rel.split('/').fold(root.to_path_buf(), |p, c| p.join(c))
}

/// Firma del manifiesto.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestSignature {
    pub format: String,
    /// Identificador de la clave de publicación (informativo: la confianza
    /// la da la clave con la que se verifica, no este campo).
    pub key_id: String,
    pub signature: String,
}

fn signing_bytes(manifest_json: &[u8]) -> Vec<u8> {
    [DOMAIN_MANIFEST, &hash::sha256(manifest_json)].concat()
}

/// Identificador corto de una clave pública de publicación.
pub fn key_id(public: &[u8; 32]) -> String {
    hex::encode(&hash::sha256_parts(&[DOMAIN_KEY_ID, public])[..8])
}

// ---- clave de publicación ------------------------------------------------

/// Clave privada de publicación (RNF-16). Se guarda **fuera** del medio y de
/// la máquina de compilación habitual: su compromiso invalida el modelo
/// (SC-05).
#[derive(Debug)]
pub struct ReleaseKey(Ed25519Secret);

impl ReleaseKey {
    pub fn generate() -> Self {
        Self(Ed25519Secret::generate())
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.0.public_key()
    }

    pub fn to_text(&self) -> Secret<String> {
        let hex = Secret::new(hex::encode(self.0.to_bytes().expose()));
        // Con sitio para todo: al crecer dejaría copias sin borrar.
        let mut out = Secret::new(String::with_capacity(RELEASE_KEY_FORMAT.len() + 66));
        for part in [RELEASE_KEY_FORMAT, "\n", hex.expose(), "\n"] {
            out.expose_mut().push_str(part);
        }
        out
    }

    pub fn from_text(text: &str) -> Result<Self> {
        let mut lines = text.lines().map(str::trim);
        if lines.next() != Some(RELEASE_KEY_FORMAT) {
            return Err(Error::InvalidDocument(
                "no es una clave de publicación de CRYPTON".into(),
            ));
        }
        // Todas las copias intermedias se borran al soltarse.
        let mut bytes = Secret::new([0u8; 32]);
        lines
            .next()
            .and_then(|h| hex::decode_to_slice(h, bytes.expose_mut()).ok())
            .ok_or_else(|| Error::InvalidDocument("clave de publicación no válida".into()))?;
        Ok(Self(Ed25519Secret::from_bytes(bytes.expose())))
    }

    /// Firma un manifiesto. Devuelve el JSON exacto que se firma y la firma.
    pub fn sign(&self, manifest: &Manifest) -> Result<(String, ManifestSignature)> {
        manifest.validate()?;
        let json = serde_json::to_string_pretty(manifest)
            .map_err(|e| Error::Corrupt(e.to_string()))?
            + "\n";
        let sig = self.0.sign(&signing_bytes(json.as_bytes()));
        Ok((
            json,
            ManifestSignature {
                format: SIGNATURE_FORMAT.into(),
                key_id: key_id(&self.public_key()),
                signature: hex::encode(sig),
            },
        ))
    }
}

/// Clave pública en hexadecimal.
pub fn parse_public_key(hex_key: &str) -> Result<[u8; 32]> {
    hex::decode(hex_key.trim())
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| Error::Policy("clave pública de publicación no válida".into()))
}

/// Clave pública de publicación incluida al compilar
/// (`CRYPTON_RELEASE_PUBKEY`). Las compilaciones de desarrollo no la tienen.
pub fn embedded_release_key() -> Option<[u8; 32]> {
    option_env!("CRYPTON_RELEASE_PUBKEY").and_then(|k| parse_public_key(k).ok())
}

// ---- marcador ------------------------------------------------------------

/// Marcador de la raíz del medio y estado anti-rollback local.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Marker {
    pub format: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_version: Option<String>,
    /// La mayor `min_version` de todo lo instalado en este medio.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_version: Option<String>,
}

impl Marker {
    fn fresh() -> Self {
        Self {
            format: MARKER_FORMAT.into(),
            ..Self::default()
        }
    }

    fn floor(&self) -> Option<Version> {
        self.min_version.as_deref().and_then(|v| v.parse().ok())
    }
}

fn is_link(rel: &str) -> String {
    format!("{rel} es un enlace a otro sitio")
}

/// Falla si para llegar a `rel` desde `root` hay que pasar por un enlace: lo que
/// se comprobara no estaría en el medio y, en Windows, podría estar en un
/// servidor ante el que se identificaría el usuario.
fn no_links(root: &Path, rel: &str) -> std::result::Result<(), String> {
    let mut p = root.to_path_buf();
    for c in rel.split('/') {
        p.push(c);
        if fs::symlink_metadata(&p).is_ok_and(|m| m.is_symlink()) {
            return Err(is_link(rel));
        }
    }
    Ok(())
}

/// Marcador, manifiesto o firma.
fn read_meta(root: &Path, rel: &str) -> Result<Vec<u8>> {
    no_links(root, rel).map_err(Error::SoftwareIntegrity)?;
    read_limited(&to_path(root, rel), MAX_META_LEN)
}

fn read_marker(root: &Path) -> Result<Marker> {
    let text = read_meta(root, PORTABLE_MARKER).map_err(|e| match e {
        Error::Io(_) => Error::Policy(format!(
            "{} no es un medio CRYPTON (falta {PORTABLE_MARKER})",
            root.display()
        )),
        e => e,
    })?;
    let m: Marker = serde_json::from_slice(&text)
        .map_err(|e| Error::Corrupt(format!("{PORTABLE_MARKER}: {e}")))?;
    if m.format != MARKER_FORMAT {
        return Err(Error::Corrupt(format!(
            "{PORTABLE_MARKER}: formato «{}» no soportado",
            m.format
        )));
    }
    Ok(m)
}

/// Crea un temporal nuevo. Si había algo con ese nombre se quita antes, para no
/// escribir a través de un enlace que otro hubiera preparado.
fn create_temp(tmp: &Path) -> std::io::Result<fs::File> {
    match fs::remove_file(tmp) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(tmp)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = with_suffix(path, NEW_SUFFIX);
    {
        let mut f = create_temp(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

fn write_marker(root: &Path, m: &Marker) -> Result<()> {
    let json = serde_json::to_string_pretty(m).map_err(|e| Error::Corrupt(e.to_string()))?;
    write_atomic(&root.join(PORTABLE_MARKER), format!("{json}\n").as_bytes())
}

fn with_suffix(p: &Path, suffix: &str) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

// ---- resúmenes y recorrido -----------------------------------------------

/// SHA-256 (hex) y tamaño de un archivo, leyéndolo por partes.
pub fn file_sha256(path: &Path) -> Result<(String, u64)> {
    let mut f = fs::File::open(path)?;
    let mut h = Sha256Stream::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        size += n as u64;
    }
    Ok((hex::encode(h.finalize()), size))
}

/// Archivos (rutas relativas con `/`) bajo las carpetas de software. Un enlace
/// cuenta como un archivo: no se entra en él.
fn software_files(root: &Path) -> Result<BTreeSet<String>> {
    fn walk(dir: &Path, prefix: &str, out: &mut BTreeSet<String>) -> Result<()> {
        match fs::symlink_metadata(dir) {
            Ok(m) if m.is_dir() => {}
            Ok(m) if m.is_symlink() => {
                out.insert(prefix.to_owned());
                return Ok(());
            }
            _ => return Ok(()),
        }
        for e in fs::read_dir(dir)? {
            let e = e?;
            let name = e.file_name().to_string_lossy().into_owned();
            let rel = format!("{prefix}/{name}");
            let ft = e.file_type()?;
            if ft.is_dir() {
                walk(&e.path(), &rel, out)?;
            } else {
                out.insert(rel);
            }
        }
        Ok(())
    }
    let mut out = BTreeSet::new();
    for d in SOFTWARE_DIRS {
        walk(&root.join(d), d, &mut out)?;
    }
    Ok(out)
}

/// Construye el manifiesto del software que hay en `root`.
pub fn build_manifest(
    root: &Path,
    version: Version,
    min_version: Version,
    now: u64,
) -> Result<Manifest> {
    let mut files = Vec::new();
    for rel in software_files(root)? {
        if rel.ends_with(NEW_SUFFIX) || rel.ends_with(OLD_SUFFIX) {
            continue;
        }
        no_links(root, &rel).map_err(Error::SoftwareIntegrity)?;
        let (sha256, size) = file_sha256(&to_path(root, &rel))?;
        files.push(ManifestFile {
            path: rel,
            sha256,
            size,
        });
    }
    let m = Manifest {
        format: MANIFEST_FORMAT.into(),
        product: PRODUCT.into(),
        version: version.to_string(),
        min_version: min_version.to_string(),
        created_unix: now,
        files,
    };
    m.validate()?;
    Ok(m)
}

/// Firma y escribe el manifiesto de `root` y, si falta, su marcador: deja
/// `root` listo como paquete de publicación.
pub fn write_release(
    root: &Path,
    key: &ReleaseKey,
    version: Version,
    min_version: Version,
    now: u64,
) -> Result<Manifest> {
    let manifest = build_manifest(root, version, min_version, now)?;
    let (json, sig) = key.sign(&manifest)?;
    write_atomic(
        &root.join(MANIFEST_DIR).join("manifest.json"),
        json.as_bytes(),
    )?;
    let sig_json = serde_json::to_string_pretty(&sig).map_err(|e| Error::Corrupt(e.to_string()))?;
    write_atomic(
        &root.join(MANIFEST_DIR).join("manifest.sig"),
        format!("{sig_json}\n").as_bytes(),
    )?;
    if !root.join(PORTABLE_MARKER).is_file() {
        write_marker(root, &Marker::fresh())?;
    }
    Ok(manifest)
}

// ---- verificación (SC-02, ST-04, ST-05) ----------------------------------

/// Autenticidad del manifiesto.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureCheck {
    /// Firmado por la clave de publicación de confianza.
    Verified { key_id: String },
    /// Sin clave de confianza (compilación de desarrollo): solo se comprueban
    /// los resúmenes, que cualquiera puede recalcular.
    NoTrustedKey,
    /// Firma ausente, mal formada o de otra clave.
    Invalid,
}

/// Lo mismo que `problems` y `warnings`, clasificado para decidir sin leer
/// frases (ADR-0024). Las listas llevan rutas relativas del medio.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MediumIssues {
    pub manifest_unreadable: bool,
    pub altered: Vec<String>,
    pub missing: Vec<String>,
    /// Archivos que no son de CRYPTON.
    pub unexpected: Vec<String>,
    /// Restos de una instalación anterior o interrumpida.
    pub leftovers: Vec<String>,
    /// Versión anterior a la mínima registrada en el medio.
    pub version_blocked: bool,
    /// El programa en ejecución no es el del manifiesto.
    pub program_mismatch: bool,
}

/// Resultado de comprobar un medio.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediumReport {
    pub root: PathBuf,
    pub version: Option<Version>,
    /// Versión mínima registrada en este medio (anti-rollback).
    pub floor: Option<Version>,
    pub signature: SignatureCheck,
    pub files_checked: usize,
    /// Problemas que impiden usar el software (ST-04).
    pub problems: Vec<String>,
    /// Anomalías que se avisan sin bloquear (ST-05).
    pub warnings: Vec<String>,
    pub issues: MediumIssues,
}

impl MediumReport {
    /// Sin problemas (con firma verificada o sin clave de confianza).
    pub fn is_intact(&self) -> bool {
        self.problems.is_empty() && self.signature != SignatureCheck::Invalid
    }

    /// Íntegro y firmado por la clave de confianza.
    pub fn is_trusted(&self) -> bool {
        self.is_intact() && matches!(self.signature, SignatureCheck::Verified { .. })
    }

    fn manifest_read_failed(root: &Path, signature: SignatureCheck, problem: String) -> Self {
        Self {
            root: root.to_path_buf(),
            version: None,
            floor: None,
            signature,
            files_checked: 0,
            problems: vec![problem],
            warnings: vec![],
            issues: MediumIssues {
                manifest_unreadable: true,
                ..Default::default()
            },
        }
    }
}

fn read_manifest(root: &Path) -> std::result::Result<(Vec<u8>, Manifest), String> {
    let bytes = read_meta(root, "manifest/manifest.json").map_err(|e| match e {
        Error::Io(_) => "falta el manifiesto (manifest/manifest.json)".to_owned(),
        e => e.to_string(),
    })?;
    let m: Manifest =
        serde_json::from_slice(&bytes).map_err(|e| format!("manifiesto mal formado: {e}"))?;
    m.validate().map_err(|e| e.to_string())?;
    Ok((bytes, m))
}

/// Comprueba que `signature_json` (`manifest.sig`) es una firma válida de
/// `trusted` sobre los bytes exactos de `manifest_json`.
pub fn verify_signature(manifest_json: &[u8], signature_json: &[u8], trusted: &[u8; 32]) -> bool {
    serde_json::from_slice::<ManifestSignature>(signature_json)
        .ok()
        .filter(|s| s.format == SIGNATURE_FORMAT)
        .and_then(|s| hex::decode(&s.signature).ok())
        .and_then(|v| <[u8; 64]>::try_from(v).ok())
        .is_some_and(|sig| ed25519::verify(trusted, &signing_bytes(manifest_json), &sig))
}

fn check_signature(
    root: &Path,
    manifest_json: &[u8],
    trusted: Option<&[u8; 32]>,
) -> SignatureCheck {
    let Some(trusted) = trusted else {
        return SignatureCheck::NoTrustedKey;
    };
    let sig = read_meta(root, "manifest/manifest.sig").unwrap_or_default();
    if verify_signature(manifest_json, &sig, trusted) {
        SignatureCheck::Verified {
            key_id: key_id(trusted),
        }
    } else {
        SignatureCheck::Invalid
    }
}

/// Junto a los programas, un archivo ajeno puede acabar ejecutándose dentro de
/// ellos: Windows busca ahí las DLL antes que en el sistema. Solo se toleran
/// los que crean solos los exploradores de archivos.
fn can_load(rel: &str) -> bool {
    let name = rel.rsplit('/').next().unwrap_or(rel).to_lowercase();
    let inert = matches!(name.as_str(), "thumbs.db" | "desktop.ini" | ".ds_store")
        || name.starts_with("._");
    rel.starts_with("bin/") && !inert
}

fn foreign_program(rel: &str) -> String {
    format!("archivo ajeno junto a los programas: {rel} (podría ejecutarse con CRYPTON; bórralo)")
}

/// Comprueba un medio: firma del manifiesto con `trusted`, resumen de cada
/// archivo de software, versión frente a la mínima registrada y archivos
/// inesperados.
pub fn verify_medium(root: &Path, trusted: Option<&[u8; 32]>) -> Result<MediumReport> {
    let marker = read_marker(root)?;
    let floor = marker.floor();
    let (json, manifest) = match read_manifest(root) {
        Ok(v) => v,
        Err(p) => {
            let sig = if trusted.is_some() {
                SignatureCheck::Invalid
            } else {
                SignatureCheck::NoTrustedKey
            };
            return Ok(MediumReport::manifest_read_failed(root, sig, p));
        }
    };
    let signature = check_signature(root, &json, trusted);
    let mut problems = Vec::new();
    let mut warnings = Vec::new();
    let mut issues = MediumIssues::default();
    match &signature {
        SignatureCheck::Invalid => problems.push(
            "la firma del manifiesto no es válida o no es de la clave de publicación de confianza"
                .into(),
        ),
        SignatureCheck::NoTrustedKey => warnings.push(
            "esta compilación no incluye la clave de publicación: se comprueban los resúmenes, pero no su autenticidad"
                .into(),
        ),
        SignatureCheck::Verified { .. } => {}
    }
    let version = manifest.version()?;
    if let Some(f) = floor {
        if version < f {
            issues.version_blocked = true;
            problems.push(format!(
                "la versión {version} está bloqueada en este medio (mínima permitida {f})"
            ));
        }
    }
    for f in &manifest.files {
        if let Err(p) = no_links(root, &f.path) {
            problems.push(p);
            issues.altered.push(f.path.clone());
            continue;
        }
        let p = to_path(root, &f.path);
        match file_sha256(&p) {
            Ok((h, size)) if h == f.sha256 && size == f.size => {}
            Ok(_) => {
                problems.push(format!("{} ha sido modificado", f.path));
                issues.altered.push(f.path.clone());
            }
            Err(_) => {
                problems.push(format!("falta {}", f.path));
                issues.missing.push(f.path.clone());
            }
        }
    }

    // ST-05: archivos que no figuran en el manifiesto.
    let listed: BTreeSet<&str> = manifest.files.iter().map(|f| f.path.as_str()).collect();
    for rel in software_files(root)? {
        if rel.ends_with(NEW_SUFFIX) || rel.ends_with(OLD_SUFFIX) {
            warnings.push(format!(
                "restos de una instalación anterior o interrumpida: {rel} (se borran al volver a ejecutar CRYPTON)"
            ));
            issues.leftovers.push(rel);
        } else if !listed.contains(rel.as_str()) {
            if no_links(root, &rel).is_err() {
                problems.push(is_link(&rel));
            } else if can_load(&rel) {
                problems.push(foreign_program(&rel));
            } else {
                warnings.push(format!("archivo inesperado: {rel}"));
            }
            issues.unexpected.push(rel);
        }
    }
    if let Ok(entries) = fs::read_dir(root.join(MANIFEST_DIR)) {
        for e in entries.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n != "manifest.json" && n != "manifest.sig" {
                warnings.push(format!("archivo inesperado: {MANIFEST_DIR}/{n}"));
                issues.unexpected.push(format!("{MANIFEST_DIR}/{n}"));
            }
        }
    }
    let allowed: BTreeSet<&str> = [PORTABLE_MARKER, MANIFEST_DIR]
        .into_iter()
        .chain(SOFTWARE_DIRS)
        .chain(DATA_DIRS)
        .collect();
    for e in fs::read_dir(root)?.flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if !allowed.contains(n.as_str()) && !n.ends_with(NEW_SUFFIX) {
            warnings.push(format!("elemento inesperado en la raíz del medio: {n}"));
            issues.unexpected.push(n);
        }
    }

    Ok(MediumReport {
        root: root.to_path_buf(),
        version: Some(version),
        floor,
        signature,
        files_checked: manifest.files.len(),
        problems,
        warnings,
        issues,
    })
}

// ---- comprobación al arrancar (SC-02) ------------------------------------

/// Resultado de la comprobación al arrancar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Startup {
    /// No se ejecuta desde un medio CRYPTON.
    NotPortable,
    /// Medio íntegro (con o sin clave de confianza: ver `report.signature`).
    Intact(MediumReport),
    /// Software alterado, bloqueado o que no corresponde al programa en
    /// ejecución: no se debe operar (ST-04).
    Blocked(MediumReport),
}

/// Comprueba el medio desde el que se ejecuta `exe` (versión `running`).
pub fn startup_check_at(
    root: &Path,
    exe: &Path,
    running: Version,
    trusted: Option<&[u8; 32]>,
) -> Result<Startup> {
    let mut r = verify_medium(root, trusted)?;
    let rel = exe
        .strip_prefix(root)
        .ok()
        .map(|p| {
            p.components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/")
        })
        .unwrap_or_default();
    let listed = read_manifest(root)
        .map(|(_, m)| m.files.iter().any(|f| f.path == rel))
        .unwrap_or(false);
    if !listed {
        r.issues.program_mismatch = true;
        r.problems
            .push("el programa en ejecución no figura en el manifiesto del medio".into());
    }
    if r.version.is_some_and(|v| v != running) {
        r.issues.program_mismatch = true;
        r.problems.push(format!(
            "el programa en ejecución es la versión {running}, pero el manifiesto declara {}",
            r.version.map(|v| v.to_string()).unwrap_or_default()
        ));
    }
    Ok(if r.is_intact() {
        Startup::Intact(r)
    } else {
        Startup::Blocked(r)
    })
}

/// Comprueba el medio desde el que se ejecuta este programa con la clave
/// de publicación incluida al compilar.
pub fn startup_check() -> Result<Startup> {
    startup_check_with(embedded_release_key().as_ref())
}

/// Igual que [`startup_check`], con una clave obtenida por otro canal.
pub fn startup_check_with(trusted: Option<&[u8; 32]>) -> Result<Startup> {
    let Some(root) = crypton_platform::portable_root() else {
        return Ok(Startup::NotPortable);
    };
    let exe = std::env::current_exe()?;
    let exe = exe.canonicalize().unwrap_or(exe);
    let root = root.canonicalize().unwrap_or(root);
    startup_check_at(&root, &exe, Version::current(), trusted)
}

// ---- instalación, actualización y reparación (RF-10, SC-05) --------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallMode {
    /// Medio nuevo o versión posterior a la instalada.
    Update,
    /// Reinstalar la misma versión (recuperación del software).
    Repair,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallReport {
    pub root: PathBuf,
    pub previous: Option<Version>,
    pub installed: Version,
    pub fresh: bool,
    /// Se guardó una copia firmada en `recovery/<versión>/`.
    pub recovery_saved: bool,
    pub after: MediumReport,
}

fn rejected(msg: impl Into<String>) -> Error {
    Error::PackageRejected(msg.into())
}

/// Versión instalada en un medio, aunque sus archivos estén dañados.
fn installed_version(root: &Path, marker: &Marker) -> Option<Version> {
    read_manifest(root)
        .ok()
        .and_then(|(_, m)| m.version().ok())
        .or_else(|| marker.installed_version.as_deref()?.parse().ok())
}

/// Instala el paquete `src` en el medio `dst` (CU-13, CU-14).
///
/// * El paquete debe estar íntegro y firmado por `trusted` (ST-11).
/// * `Update`: el medio debe estar vacío o tener una versión anterior; nunca
///   se instala una versión anterior a la instalada ni a la mínima
///   registrada (ST-12).
/// * `Repair`: reinstala exactamente la versión instalada.
/// * Los datos (`keystore/`, `identities/`, `containers/`) no se tocan.
/// * Primero se copia todo junto a su destino y se comprueba; después se
///   sustituye archivo a archivo y el manifiesto al final. Si algo falla en
///   la copia, el medio queda como estaba.
pub fn install(
    src: &Path,
    dst: &Path,
    trusted: &[u8; 32],
    mode: InstallMode,
) -> Result<InstallReport> {
    let src_report = verify_medium(src, Some(trusted))?;
    if !src_report.is_trusted() {
        return Err(rejected(format!(
            "el paquete no está íntegro o no lo firma la clave de publicación de confianza: {}",
            src_report.problems.join("; ")
        )));
    }
    let (src_json, manifest) = read_manifest(src).map_err(rejected)?;
    let version = manifest.version()?;
    let min_version = manifest.min_version()?;

    // Estado del destino.
    let dst_marker = if dst.join(PORTABLE_MARKER).is_file() {
        Some(read_marker(dst)?)
    } else {
        let occupied = dst.is_dir() && fs::read_dir(dst)?.next().is_some();
        if occupied {
            return Err(rejected(format!(
                "{} no está vacía y no es un medio CRYPTON",
                dst.display()
            )));
        }
        None
    };
    let previous = dst_marker.as_ref().and_then(|m| installed_version(dst, m));
    let floor = dst_marker.as_ref().and_then(Marker::floor);
    if let Some(f) = floor {
        if version < f {
            return Err(rejected(format!(
                "la versión {version} es anterior a la mínima permitida en este medio ({f})"
            )));
        }
    }
    match (mode, previous) {
        (InstallMode::Update, Some(p)) => match version.cmp(&p) {
            Ordering::Less => {
                return Err(rejected(format!(
                    "la versión {version} es anterior a la instalada ({p})"
                )))
            }
            Ordering::Equal => {
                return Err(rejected(format!(
                    "la versión {version} ya está instalada; para reinstalarla usa la reparación"
                )))
            }
            Ordering::Greater => {}
        },
        (InstallMode::Update, None) => {}
        (InstallMode::Repair, Some(p)) if p == version => {}
        (InstallMode::Repair, Some(p)) => {
            return Err(rejected(format!(
                "la reparación reinstala la versión instalada ({p}), no la {version}"
            )))
        }
        (InstallMode::Repair, None) => {
            return Err(rejected("no hay ninguna versión instalada que reparar"));
        }
    }

    // Lo que no puso CRYPTON no se borra: si puede ejecutarse, no se sigue.
    let known: BTreeSet<String> = read_manifest(dst)
        .map(|(_, m)| m.files)
        .unwrap_or_default()
        .into_iter()
        .chain(manifest.files.iter().cloned())
        .map(|f| f.path)
        .collect();
    let inside = software_files(dst)?;
    if let Some(e) = inside.iter().find_map(|rel| no_links(dst, rel).err()) {
        return Err(rejected(e));
    }
    if let Some(rel) = inside.into_iter().find(|rel| {
        can_load(rel)
            && !known.contains(rel)
            && !rel.ends_with(NEW_SUFFIX)
            && !rel.ends_with(OLD_SUFFIX)
    }) {
        return Err(rejected(foreign_program(&rel)));
    }

    fs::create_dir_all(dst)?;
    cleanup_leftovers(dst)?;

    // 1. Copia junto a su destino y comprobación (el medio no cambia aún).
    let mut staged: Vec<(PathBuf, PathBuf)> = Vec::new();
    let stage = (|| -> Result<()> {
        for f in &manifest.files {
            let target = to_path(dst, &f.path);
            let tmp = with_suffix(&target, NEW_SUFFIX);
            if let Some(dir) = tmp.parent() {
                fs::create_dir_all(dir)?;
            }
            let from = to_path(src, &f.path);
            let mut out = create_temp(&tmp)?;
            std::io::copy(&mut fs::File::open(&from)?, &mut out)?;
            drop(out);
            // El permiso de ejecución, en Linux.
            fs::set_permissions(&tmp, fs::metadata(&from)?.permissions())?;
            staged.push((tmp.clone(), target));
            let (h, size) = file_sha256(&tmp)?;
            if h != f.sha256 || size != f.size {
                return Err(rejected(format!("{} cambió durante la copia", f.path)));
            }
        }
        let sig = read_meta(src, "manifest/manifest.sig")?;
        for (name, bytes) in [
            ("manifest.json", src_json.as_slice()),
            ("manifest.sig", &sig),
        ] {
            let target = dst.join(MANIFEST_DIR).join(name);
            let tmp = with_suffix(&target, NEW_SUFFIX);
            if let Some(dir) = tmp.parent() {
                fs::create_dir_all(dir)?;
            }
            create_temp(&tmp)?.write_all(bytes)?;
            staged.push((tmp, target));
        }
        Ok(())
    })();
    if let Err(e) = stage {
        for (tmp, _) in &staged {
            let _ = fs::remove_file(tmp);
        }
        return Err(e);
    }

    // 2. Sustitución (el manifiesto, lo último).
    let old_files: BTreeSet<String> = read_manifest(dst)
        .map(|(_, m)| m.files.into_iter().map(|f| f.path).collect())
        .unwrap_or_default();
    for (tmp, target) in &staged {
        if target.exists() {
            let old = with_suffix(target, OLD_SUFFIX);
            let _ = fs::remove_file(&old);
            // Renombrar funciona aunque el ejecutable esté en uso (Windows).
            fs::rename(target, &old)?;
        }
        fs::rename(tmp, target)?;
    }
    let new_files: BTreeSet<&str> = manifest.files.iter().map(|f| f.path.as_str()).collect();
    for gone in old_files.iter().filter(|p| !new_files.contains(p.as_str())) {
        let _ = fs::remove_file(to_path(dst, gone));
    }
    cleanup_leftovers(dst)?;

    // 3. Estado anti-rollback y carpetas de datos.
    let mut marker = dst_marker.unwrap_or_else(Marker::fresh);
    marker.installed_version = Some(version.to_string());
    let new_floor = floor.map_or(min_version, |f| f.max(min_version));
    marker.min_version = Some(new_floor.to_string());
    write_marker(dst, &marker)?;
    for d in DATA_DIRS {
        fs::create_dir_all(dst.join(d))?;
    }

    // 4. Copia de recuperación firmada (salvo si se instala desde ella).
    let recovery = dst.join(RECOVERY_DIR).join(version.to_string());
    let from_recovery = same_dir(src, &recovery);
    let recovery_saved =
        from_recovery || save_recovery(src, &manifest, &src_json, &recovery).is_ok();

    let after = verify_medium(dst, Some(trusted))?;
    if !after.is_trusted() {
        return Err(Error::SoftwareIntegrity(format!(
            "el medio no quedó íntegro tras instalar: {}",
            after.problems.join("; ")
        )));
    }
    Ok(InstallReport {
        root: dst.to_path_buf(),
        previous,
        installed: version,
        fresh: previous.is_none(),
        recovery_saved,
        after,
    })
}

fn same_dir(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Renombra una carpeta recién copiada. En Windows falla mientras otro programa
/// (el antivirus, el indexador) tenga abierto uno de sus archivos: se insiste
/// durante unos segundos.
fn rename_dir(from: &Path, to: &Path) -> std::io::Result<()> {
    let mut tries = 0;
    loop {
        match fs::rename(from, to) {
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && tries < 20 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(150));
            }
            r => return r,
        }
    }
}

/// Guarda el paquete firmado en `recovery/<versión>/` y borra los de otras
/// versiones.
fn save_recovery(src: &Path, manifest: &Manifest, json: &[u8], target: &Path) -> Result<()> {
    let base = target
        .parent()
        .ok_or_else(|| Error::Corrupt("carpeta de recuperación".into()))?;
    let tmp = with_suffix(target, NEW_SUFFIX);
    let _ = fs::remove_dir_all(&tmp);
    for f in &manifest.files {
        let to = to_path(&tmp, &f.path);
        if let Some(d) = to.parent() {
            fs::create_dir_all(d)?;
        }
        fs::copy(to_path(src, &f.path), to)?;
    }
    fs::create_dir_all(tmp.join(MANIFEST_DIR))?;
    fs::write(tmp.join(MANIFEST_DIR).join("manifest.json"), json)?;
    fs::copy(
        src.join(MANIFEST_DIR).join("manifest.sig"),
        tmp.join(MANIFEST_DIR).join("manifest.sig"),
    )?;
    write_marker(&tmp, &Marker::fresh())?;
    let _ = fs::remove_dir_all(target);
    rename_dir(&tmp, target)?;
    for e in fs::read_dir(base)?.flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if n.parse::<Version>().is_ok() && e.path() != target {
            let _ = fs::remove_dir_all(e.path());
        }
    }
    Ok(())
}

/// Versión instalada en el medio `root`, aunque esté dañado.
pub fn installed(root: &Path) -> Option<Version> {
    installed_version(root, &read_marker(root).ok()?)
}

/// Paquete de recuperación guardado en el medio, si lo hay.
pub fn recovery_package(root: &Path) -> Option<PathBuf> {
    let v = installed(root)?;
    let p = root.join(RECOVERY_DIR).join(v.to_string());
    p.join(PORTABLE_MARKER).is_file().then_some(p)
}

/// Borra restos (`*.crypton-new`, `*.crypton-old`) de una instalación
/// anterior. El ejecutable antiguo en uso no se puede borrar en Windows:
/// se intentará de nuevo la próxima vez.
pub fn cleanup_leftovers(root: &Path) -> Result<()> {
    for rel in software_files(root)? {
        if rel.ends_with(NEW_SUFFIX) || rel.ends_with(OLD_SUFFIX) {
            let _ = fs::remove_file(to_path(root, &rel));
        }
    }
    if let Ok(entries) = fs::read_dir(root.join(MANIFEST_DIR)) {
        for e in entries.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.ends_with(NEW_SUFFIX) || n.ends_with(OLD_SUFFIX) {
                let _ = fs::remove_file(e.path());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
