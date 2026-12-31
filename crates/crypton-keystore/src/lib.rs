//! Almacén de claves (RF-01, RF-08, RF-16; jerarquía de claves, parte A).
//!
//! ```text
//! credencial de la cuenta ──Argon2id(sal, parámetros)──▶ clave de cuenta (solo en memoria)
//! clave de cuenta ──ChaCha20-Poly1305(aad = cuenta ‖ rol)──▶ KEK del almacén envuelta
//! KEK del almacén ──ChaCha20-Poly1305(nonce aleatorio, aad = huella)──▶ claves privadas selladas
//! ```
//!
//! Es la KEK de la jerarquía de la memoria técnica (cap. 7), pero ya no se
//! deriva directamente de una credencial: es aleatoria y cada cuenta local la
//! envuelve con su propia credencial (ADR-0013). Las cuentas de usuario y de
//! administrador la envuelven; la de operador no, así que con ella no se
//! puede desellar ninguna clave privada. No se comparte entre instalaciones
//! ni descifra nada que no pudiera descifrar ya la credencial de una cuenta.
//!
//! En disco solo hay material sellado y datos públicos: copiar la carpeta no
//! basta para descifrar (HU-04, ST-01, ST-03). Ni la KEK del almacén ni las de
//! cuenta se escriben nunca en claro.
//!
//! Formato v0 (una sola credencial): se lee sin conversión previa. Su
//! credencial pasa a ser la cuenta «admin» y su clave derivada actúa como
//! KEK del almacén; al cambiar esa credencial queda envuelta como las demás.

pub mod messages;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crypton_crypto::{aead, hash, kdf, rng};
use crypton_hardening::LockedBytes;
use crypton_identity::{
    validate_new_name, IdentityChange, IdentityDocument, IdentityKeys, KeyToken, PrivateIdentity,
    PublicIdentity, RevocationList, RevocationListEntry, RevocationReason, RevocationRecord,
    TrustState, CHANGE_FORMAT,
};
use crypton_storage::{
    ensure_private_dir, read_file, read_json, write_json_atomic, EventLog, WriteLock,
};
use crypton_types::words::WORDS;
use crypton_types::{
    credential_check, Argon2Params, Credential, Error, Fingerprint, Profile, Result, Role, Secret,
};
use messages::MessageStore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

pub const KEYSTORE_FORMAT: &str = "crypton-keystore/v1";
pub const KEYSTORE_FORMAT_V0: &str = "crypton-keystore/v0";
pub const CONTACTS_FORMAT: &str = "crypton-contacts/v0";
pub const BACKUP_FORMAT: &str = "crypton-backup/v0";

pub const KEYSTORE_FILE: &str = "keystore.json";
pub const CONTACTS_FILE: &str = "contacts.json";
pub const AUTH_STATE_FILE: &str = "auth-state.json";
pub const EVENTS_FILE: &str = "events.log";

/// Cuenta que crea `Keystore::create` y nombre que recibe la credencial de
/// un almacén v0.
pub const DEFAULT_ADMIN_ACCOUNT: &str = "admin";
pub const MAX_ACCOUNT_NAME_LEN: usize = 32;
/// Tolerancia para listas fechadas en el futuro (relojes desajustados).
pub const MAX_CLOCK_SKEW_SECS: u64 = 24 * 60 * 60;

const CHECK_AAD: &[u8] = b"CRYPTON/v0/keystore/check";
const CHECK_PLAINTEXT: &[u8] = b"CRYPTON keystore v0";
const IDENTITY_AAD: &[u8] = b"CRYPTON/v0/keystore/identity";
const ACCOUNT_MASTER_AAD: &[u8] = b"CRYPTON/v1/keystore/account-master";
const ACCOUNT_CHECK_AAD: &[u8] = b"CRYPTON/v1/keystore/account-check";
const KEY_FILE_INFO: &[u8] = b"CRYPTON/v1/account-key/key-file";

pub const KEY_FILE_FORMAT: &str = "crypton-keyfile/v1";
/// Turno para probar una credencial. No es el de escribir: derivar la clave
/// tarda, y no debe frenar a los demás.
const ATTEMPT_LOCK_FILE: &str = "intentos.lock";
/// Cada intento ocupa el turno lo que tarda Argon2id: de sobra para una cola.
const ATTEMPT_WAIT: std::time::Duration = std::time::Duration::from_secs(10);
/// Valor de `Account::factor` cuando la cuenta exige archivo de clave.
const FACTOR_KEY_FILE: &str = "keyfile";

/// Segundo factor de una cuenta (alternativa A de D-03, ADR-0014): 32 bytes
/// aleatorios en un archivo que se guarda **fuera** del medio portable.
/// Sin él, la credencial sola no abre la cuenta; con el medio y el archivo,
/// pero sin la credencial, tampoco.
///
/// Dura toda la sesión: está en memoria que no se lleva al archivo de paginación.
pub struct KeyFile(LockedBytes);

impl KeyFile {
    pub fn generate() -> Result<Self> {
        Ok(Self::from_bytes(Secret::new(rng::random_array::<32>()?)))
    }

    fn from_bytes(bytes: Secret<[u8; 32]>) -> Self {
        Self(LockedBytes::copy_of(bytes.expose()))
    }

    pub fn from_text(text: &str) -> Result<Self> {
        let mut lines = text.lines().map(str::trim);
        if lines.next() != Some(KEY_FILE_FORMAT) {
            return Err(Error::Policy("no es un archivo de clave de CRYPTON".into()));
        }
        let mut v = lines
            .next()
            .and_then(|h| hex::decode(h).ok())
            .ok_or_else(|| Error::Policy("archivo de clave dañado".into()))?;
        let r = <[u8; 32]>::try_from(v.as_slice())
            .map(|a| Self::from_bytes(Secret::new(a)))
            .map_err(|_| Error::Policy("archivo de clave dañado".into()));
        v.zeroize();
        r
    }

    pub fn to_text(&self) -> Secret<String> {
        let hex = Secret::new(hex::encode(self.0.as_slice()));
        // Con sitio para todo: al crecer dejaría copias sin borrar.
        let mut out = Secret::new(String::with_capacity(KEY_FILE_FORMAT.len() + 66));
        for part in [KEY_FILE_FORMAT, "\n", hex.expose(), "\n"] {
            out.expose_mut().push_str(part);
        }
        out
    }

    pub fn read(path: &Path) -> Result<Self> {
        let text = Secret::new(crypton_storage::read_document(path).map_err(|e| {
            Error::Policy(format!(
                "no se puede leer el archivo de clave {}: {e}",
                path.display()
            ))
        })?);
        Self::from_text(text.expose())
    }

    /// Escribe el archivo; nunca sobrescribe uno existente.
    pub fn write_new(&self, path: &Path) -> Result<()> {
        use std::io::Write;
        let mut f = crypton_storage::new_private_file(path).map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => Error::OutputExists(path.display().to_string()),
            _ => Error::Io(e),
        })?;
        f.write_all(self.to_text().expose().as_bytes())?;
        f.sync_all()?;
        Ok(())
    }
}

impl Clone for KeyFile {
    fn clone(&self) -> Self {
        Self(LockedBytes::copy_of(self.0.as_slice()))
    }
}

impl std::fmt::Debug for KeyFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeyFile([REDACTED])")
    }
}

/// Clave de una cuenta: Argon2id de la credencial y, si la cuenta exige
/// archivo de clave, HKDF con él. Si falta el archivo, error de política
/// (no consume intento); si es otro, el mismo fallo que una credencial
/// incorrecta (CU-07 2a).
fn account_key(
    credential: &Credential,
    salt: &[u8],
    params: &Argon2Params,
    factor: Option<&KeyFile>,
) -> Result<Secret<[u8; 32]>> {
    let key = kdf::argon2id(credential.as_bytes(), salt, params)?;
    Ok(match factor {
        None => key,
        Some(f) => kdf::hkdf_sha256(key.expose(), f.0.as_slice(), KEY_FILE_INFO),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SealedBlob {
    nonce: String,
    ciphertext: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct KdfRecord {
    algorithm: String,
    params: Argon2Params,
    salt: String,
}

/// Cómo obtiene una cuenta la KEK del almacén.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum SlotMaster {
    /// KEK del almacén envuelta con la clave de la cuenta.
    Wrapped { wrapped: SealedBlob },
    /// Almacén v0: la clave derivada de la credencial es la KEK del almacén.
    Direct { check: SealedBlob },
    /// Sin acceso a la KEK del almacén (operador): solo comprueba la credencial.
    Keyless { check: SealedBlob },
}

/// Cuenta local: nombre, rol y credencial (derivación y material envuelto).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Account {
    pub name: String,
    pub role: Role,
    pub created_unix: u64,
    kdf: KdfRecord,
    master: SlotMaster,
    /// Segundo factor exigido (`keyfile`), si lo hay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    factor: Option<String>,
}

impl Account {
    /// La cuenta exige archivo de clave además de la credencial.
    pub fn requires_key_file(&self) -> bool {
        self.factor.as_deref() == Some(FACTOR_KEY_FILE)
    }

    pub fn kdf_params(&self) -> Argon2Params {
        self.kdf.params
    }

    fn aad(&self, domain: &[u8]) -> Vec<u8> {
        account_aad(domain, &self.name, self.role)
    }
}

fn account_aad(domain: &[u8], name: &str, role: Role) -> Vec<u8> {
    let mut b = Vec::with_capacity(domain.len() + 2 + name.len());
    b.extend_from_slice(domain);
    b.push(role.code());
    b.push(name.len() as u8);
    b.extend_from_slice(name.to_lowercase().as_bytes());
    b
}

/// Quién revocó una identidad, cuando no fue la propia identidad con su
/// registro firmado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "by", rename_all = "lowercase")]
pub enum RevokedBy {
    /// Una lista firmada por una autoridad de revocación.
    Authority { fingerprint: String },
    /// Un administrador de esta instalación (contacto revocado localmente).
    Admin { account: String },
}

/// Dónde están las claves privadas de una identidad propia (ADR-0019). En el
/// archivo es un solo campo, `sealed_keys` o `token`.
#[derive(Debug, Clone, Serialize, Deserialize)]
enum Custody {
    /// En este almacén, selladas con su KEK.
    #[serde(rename = "sealed_keys")]
    Sealed(SealedBlob),
    /// En un token, de donde no salen. Aquí no hay ningún secreto.
    #[serde(rename = "token")]
    Token(TokenRef),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TokenRef {
    serial: String,
}

const MAX_TOKEN_SERIAL_LEN: usize = 64;

/// El número de serie se guarda y se muestra: sin caracteres que confundan.
fn validate_token_serial(serial: &str) -> Result<()> {
    let ok = !serial.is_empty()
        && serial.len() <= MAX_TOKEN_SERIAL_LEN
        && serial
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b));
    ok.then_some(())
        .ok_or_else(|| Error::Token("número de serie no válido".into()))
}

/// Identidad propia guardada: documento público, estado y dónde están sus claves.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredIdentity {
    pub document: IdentityDocument,
    pub trust: TrustState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation: Option<RevocationRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_by: Option<RevokedBy>,
    #[serde(flatten)]
    custody: Custody,
}

impl StoredIdentity {
    /// Número de serie del token que guarda sus claves; `None` si están
    /// selladas en este almacén.
    pub fn token(&self) -> Option<&str> {
        match &self.custody {
            Custody::Token(t) => Some(&t.serial),
            Custody::Sealed(_) => None,
        }
    }
}

/// Identidad de un tercero (solo pública).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Contact {
    pub document: IdentityDocument,
    pub trust: TrustState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation: Option<RevocationRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_by: Option<RevokedBy>,
    pub imported_at_unix: u64,
    /// Cuándo comparó un administrador la huella con su titular. No está
    /// autenticado: quien pueda escribir en la carpeta puede falsearlo, igual
    /// que el propio documento.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_unix: Option<u64>,
}

/// Lo que puede contener un archivo de identidad recibido.
#[derive(Debug)]
pub enum ReceivedIdentity {
    Document(Box<IdentityDocument>),
    Change(Box<IdentityChange>),
}

impl ReceivedIdentity {
    pub fn parse(json: &str) -> Result<Self> {
        #[derive(Deserialize)]
        struct Kind {
            format: String,
        }
        const WHAT: &str = "documento de identidad";
        let kind: Kind = crypton_storage::read_json_str(json, WHAT)?;
        Ok(if kind.format == CHANGE_FORMAT {
            Self::Change(Box::new(crypton_storage::read_json_str(json, WHAT)?))
        } else {
            Self::Document(Box::new(crypton_storage::read_json_str(json, WHAT)?))
        })
    }
}

/// Frase aleatoria para proponer como credencial: 8 bits por palabra.
pub fn suggest_passphrase() -> Result<Secret<String>> {
    let mut b = rng::random_array::<SUGGESTED_WORDS>()?;
    let s = b.map(|x| WORDS[usize::from(x)]).join(" ");
    b.zeroize();
    Ok(Secret::new(s))
}

const SUGGESTED_WORDS: usize = 7;

/// Autoridad de revocación en la que confía esta instalación.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Authority {
    pub fingerprint: String,
    pub added_unix: u64,
    /// Fecha de emisión de la última lista aplicada.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_issued_unix: Option<u64>,
    /// Número de secuencia de la última lista aplicada (anti-*rollback*).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sequence: Option<u64>,
}

impl Authority {
    pub fn fingerprint(&self) -> Result<Fingerprint> {
        Fingerprint::from_hex(&self.fingerprint)
    }
}

/// Política de revocación de la instalación (ST-14).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationPolicy {
    #[serde(default)]
    pub authorities: Vec<Authority>,
    /// Antigüedad a partir de la que se avisa, en segundos; `None` usa la del
    /// perfil. En el archivo conserva su nombre anterior.
    #[serde(
        default,
        rename = "max_age_secs",
        skip_serializing_if = "Option::is_none"
    )]
    pub warn_age_secs: Option<u64>,
    /// Antigüedad a partir de la que se bloquea cifrar a terceros; `None` usa
    /// la del perfil.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_age_secs: Option<u64>,
    /// Acción de los almacenes anteriores a D-11. Con `reject` se bloqueaba en
    /// cuanto se superaba la antigüedad máxima: se respeta hasta que se fije
    /// un plazo de bloqueo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    on_stale: Option<String>,
}

/// Antigüedad de la información de revocación (ST-14).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationFreshness {
    /// No hay autoridades de revocación: solo cuentan los registros que
    /// emite cada titular, sin fecha de referencia.
    NotConfigured,
    /// La lista más reciente no ha alcanzado el plazo de aviso.
    Fresh { issued_at_unix: u64, age_secs: u64 },
    /// No hay lista (`issued_at_unix = None`) o supera el plazo de aviso.
    /// `blocked`: también supera el de bloqueo; sin ninguna lista, el plazo
    /// cuenta desde que se añadió la autoridad.
    Stale {
        issued_at_unix: Option<u64>,
        blocked: bool,
    },
}

impl RevocationFreshness {
    pub fn is_stale(&self) -> bool {
        matches!(self, RevocationFreshness::Stale { .. })
    }

    /// Demasiado antigua para cifrar a terceros.
    pub fn is_blocked(&self) -> bool {
        matches!(self, RevocationFreshness::Stale { blocked: true, .. })
    }
}

/// Resultado de aplicar una lista de revocación.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListImport {
    pub issuer: Fingerprint,
    pub issued_at_unix: u64,
    pub sequence: u64,
    /// Identidades conocidas que pasan a revocadas con esta lista.
    pub newly_revoked: Vec<Fingerprint>,
    /// Entradas de identidades que esta instalación no conoce.
    pub unknown_entries: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct KeystoreFile {
    format: String,
    profile: Profile,
    accounts: Vec<Account>,
    identities: Vec<StoredIdentity>,
    #[serde(default)]
    revocation: RevocationPolicy,
}

/// Almacén v0 (una credencial, sin cuentas).
#[derive(Debug, Clone, Deserialize)]
struct KeystoreFileV0 {
    format: String,
    profile: Profile,
    kdf: KdfRecord,
    check: SealedBlob,
    identities: Vec<StoredIdentity>,
}

fn v0_account(kdf: KdfRecord, check: SealedBlob) -> Account {
    Account {
        name: DEFAULT_ADMIN_ACCOUNT.into(),
        role: Role::Admin,
        created_unix: 0,
        kdf,
        master: SlotMaster::Direct { check },
        factor: None,
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum AnyKeystore {
    V1(KeystoreFile),
    V0(KeystoreFileV0),
}

impl AnyKeystore {
    /// Solo las cuentas, sin comprobar el resto.
    fn accounts(self) -> Vec<Account> {
        match self {
            AnyKeystore::V1(f) => f.accounts,
            AnyKeystore::V0(v0) => vec![v0_account(v0.kdf, v0.check)],
        }
    }

    fn into_current(self) -> Result<KeystoreFile> {
        let file = match self {
            AnyKeystore::V1(f) => f,
            AnyKeystore::V0(v0) => {
                if v0.format != KEYSTORE_FORMAT_V0 {
                    return Err(Error::Corrupt(format!(
                        "formato de keystore «{}» no soportado",
                        v0.format
                    )));
                }
                KeystoreFile {
                    format: KEYSTORE_FORMAT.into(),
                    profile: v0.profile,
                    accounts: vec![v0_account(v0.kdf, v0.check)],
                    identities: v0.identities,
                    revocation: RevocationPolicy::default(),
                }
            }
        };
        file.validate()?;
        Ok(file)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ContactsFile {
    format: String,
    contacts: Vec<Contact>,
    /// Revocadas que no están entre los contactos: ni al importarlas (de nuevo)
    /// pueden quedar activas.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    revoked: Vec<KnownRevoked>,
}

/// Identidad revocada de la que no se guarda el documento.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct KnownRevoked {
    fingerprint: String,
    trust: TrustState,
}

impl ContactsFile {
    fn known_revoked(&self, fp: &Fingerprint) -> bool {
        let hex = fp.to_hex();
        self.revoked.iter().any(|r| r.fingerprint == hex)
    }

    fn remember_revoked(&mut self, fp: &Fingerprint, trust: TrustState) {
        let hex = fp.to_hex();
        match self.revoked.iter_mut().find(|r| r.fingerprint == hex) {
            Some(r) => {
                if let TrustState::Revoked { reason, .. } = trust {
                    if r.trust.is_worsened_by(reason) {
                        r.trust = trust;
                    }
                }
            }
            None => self.revoked.push(KnownRevoked {
                fingerprint: hex,
                trust,
            }),
        }
    }
}

impl Default for ContactsFile {
    fn default() -> Self {
        Self {
            format: CONTACTS_FORMAT.into(),
            contacts: vec![],
            revoked: vec![],
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct BackupFile<'a> {
    format: &'static str,
    created_unix: u64,
    keystore: &'a KeystoreFile,
    contacts: &'a ContactsFile,
}

#[derive(Debug, Clone, Deserialize)]
struct BackupFileIn {
    format: String,
    created_unix: u64,
    keystore: AnyKeystore,
    contacts: ContactsFile,
}

/// Contador de intentos fallidos persistente (política en `crypton-auth`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthState {
    pub failed_attempts: u32,
    pub locked_until_unix: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct AuthStates {
    accounts: BTreeMap<String, AuthState>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum AnyAuthStates {
    Current(AuthStates),
    /// v0: un único contador, el de la credencial que ahora es «admin».
    Legacy(AuthState),
}

/// Prueba de acceso a la KEK del almacén: solo la obtiene una cuenta de
/// usuario o de administrador. No se puede construir fuera de este módulo
/// ni clonar.
pub struct Unlocked {
    kek: Secret<[u8; 32]>,
}

impl core::fmt::Debug for Unlocked {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Unlocked([REDACTED])")
    }
}

/// Resultado de autenticar una cuenta (CU-07): quién y con qué rol. Solo
/// lleva la KEK del almacén si el rol tiene acceso a claves.
#[derive(Debug)]
pub struct Access {
    pub account: String,
    pub role: Role,
    keys: Option<Unlocked>,
}

impl Access {
    /// Material para desellar claves. Falla para el operador.
    pub fn keys(&self) -> Result<&Unlocked> {
        self.keys.as_ref().ok_or_else(|| Error::Forbidden {
            account: self.account.clone(),
            role: self.role.to_string(),
            operation: "acceder a claves privadas".into(),
        })
    }

    pub fn into_keys(self) -> Result<Unlocked> {
        let Access {
            account,
            role,
            keys,
        } = self;
        keys.ok_or_else(|| Error::Forbidden {
            account,
            role: role.to_string(),
            operation: "acceder a claves privadas".into(),
        })
    }
}

/// Almacén de claves de un directorio de datos.
#[derive(Debug)]
pub struct Keystore {
    home: PathBuf,
    file: KeystoreFile,
    contacts: ContactsFile,
    /// Archivo de clave aportado para las cuentas que lo exigen.
    key_file: Option<KeyFile>,
    /// Tokens conectados ahora mismo. No se guarda.
    tokens: Vec<Arc<dyn KeyToken>>,
    /// Lo que había en disco la última vez que se leyó o escribió.
    seen: Seen,
}

/// Contenido de los dos archivos del almacén, para detectar cambios de otro
/// proceso: guardar sobre ellos borraría, por ejemplo, una identidad nueva.
#[derive(Debug, Clone, Default)]
struct Seen {
    hashes: [Option<[u8; 32]>; 2],
    /// Fecha y tamaño: solo un indicio barato de que conviene releer.
    stamps: Stamps,
}

type Stamps = [Option<(std::time::SystemTime, u64)>; 2];

fn stamps(home: &Path) -> Stamps {
    [KEYSTORE_FILE, CONTACTS_FILE].map(|n| {
        let m = std::fs::metadata(home.join(n)).ok()?;
        Some((m.modified().ok()?, m.len()))
    })
}

fn read_opt(path: &Path) -> Result<Option<Vec<u8>>> {
    match read_file(path) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::Io(e)),
    }
}

/// Los dos archivos tal cual están en disco, y su resumen.
fn read_disk(home: &Path) -> Result<([Option<Vec<u8>>; 2], Seen)> {
    // Las fechas, antes de leer: si cambia en medio, se volverá a mirar.
    let stamps = stamps(home);
    let raw = [
        read_opt(&home.join(KEYSTORE_FILE))?,
        read_opt(&home.join(CONTACTS_FILE))?,
    ];
    let hashes = [0, 1].map(|i| raw[i].as_deref().map(hash::sha256));
    Ok((raw, Seen { hashes, stamps }))
}

fn parse_disk(home: &Path, raw: [Option<Vec<u8>>; 2]) -> Result<(KeystoreFile, ContactsFile)> {
    let [file, contacts] = raw;
    let file = file.ok_or_else(|| Error::KeystoreNotFound(home.display().to_string()))?;
    let bad = |name: &str, e: serde_json::Error| {
        Error::Corrupt(format!("{}: {e}", home.join(name).display()))
    };
    let any: AnyKeystore = serde_json::from_slice(&file).map_err(|e| bad(KEYSTORE_FILE, e))?;
    let mut contacts: ContactsFile = match contacts {
        Some(c) => serde_json::from_slice(&c).map_err(|e| bad(CONTACTS_FILE, e))?,
        None => ContactsFile::default(),
    };
    if contacts.format != CONTACTS_FORMAT {
        return Err(Error::Corrupt("formato de contactos no soportado".into()));
    }
    let file = any.into_current()?;
    // Hasta la 1.5.0, un cambio de identidad podía colar como contacto una
    // identidad propia y dejarla inservible: se ignora.
    let own: Vec<_> = file
        .identities
        .iter()
        .filter_map(|i| i.document.fingerprint().ok())
        .collect();
    contacts
        .contacts
        .retain(|c| !c.document.fingerprint().is_ok_and(|fp| own.contains(&fp)));
    Ok((file, contacts))
}

fn seal(key: &[u8; 32], aad: &[u8], pt: &[u8]) -> Result<SealedBlob> {
    let nonce = rng::random_array::<{ aead::NONCE_LEN }>()?;
    let ct = aead::seal(key, &nonce, aad, pt)?;
    Ok(SealedBlob {
        nonce: hex::encode(nonce),
        ciphertext: hex::encode(ct),
    })
}

fn unseal(key: &[u8; 32], aad: &[u8], blob: &SealedBlob) -> Result<Secret<Vec<u8>>> {
    let nonce: [u8; aead::NONCE_LEN] = hex::decode(&blob.nonce)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| Error::Corrupt("nonce sellado no válido".into()))?;
    let ct = hex::decode(&blob.ciphertext)
        .map_err(|_| Error::Corrupt("texto sellado no válido".into()))?;
    aead::open(key, &nonce, aad, &ct).map(Secret::new)
}

fn identity_aad(fp: &Fingerprint) -> Vec<u8> {
    [IDENTITY_AAD, fp.as_bytes()].concat()
}

/// Nombre de cuenta: 1–32 caracteres ASCII alfanuméricos, `.`, `_` o `-`.
pub fn validate_account_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= MAX_ACCOUNT_NAME_LEN
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if ok {
        Ok(())
    } else {
        Err(Error::Policy(format!(
            "el nombre de cuenta debe tener entre 1 y {MAX_ACCOUNT_NAME_LEN} caracteres: letras y cifras ASCII, «.», «_» o «-»"
        )))
    }
}

fn new_kdf(params: Argon2Params) -> Result<(KdfRecord, [u8; 16])> {
    params.validate()?;
    let salt = rng::random_array::<16>()?;
    Ok((
        KdfRecord {
            algorithm: "argon2id".into(),
            params,
            salt: hex::encode(salt),
        },
        salt,
    ))
}

/// Construye una cuenta nueva. `master` es obligatoria para los roles con
/// acceso a claves y se ignora para el operador.
fn build_account(
    name: &str,
    role: Role,
    credential: &Credential,
    params: Argon2Params,
    master: Option<&Unlocked>,
    now: u64,
    factor: Option<&KeyFile>,
) -> Result<Account> {
    validate_account_name(name)?;
    check_credential_policy(credential)?;
    wrap_account(name, role, credential, params, master, now, factor)
}

/// Como [`build_account`], para una credencial que ya se usaba: no se le exige la
/// política de las nuevas.
fn wrap_account(
    name: &str,
    role: Role,
    credential: &Credential,
    params: Argon2Params,
    master: Option<&Unlocked>,
    now: u64,
    factor: Option<&KeyFile>,
) -> Result<Account> {
    let (kdf, salt) = new_kdf(params)?;
    let key = account_key(credential, &salt, &params, factor)?;
    let master = if role.has_key_access() {
        let m = master.ok_or_else(|| {
            Error::Policy("hace falta la KEK del almacén para crear esta cuenta".into())
        })?;
        SlotMaster::Wrapped {
            wrapped: seal(
                key.expose(),
                &account_aad(ACCOUNT_MASTER_AAD, name, role),
                m.kek.expose(),
            )?,
        }
    } else {
        SlotMaster::Keyless {
            check: seal(
                key.expose(),
                &account_aad(ACCOUNT_CHECK_AAD, name, role),
                CHECK_PLAINTEXT,
            )?,
        }
    };
    Ok(Account {
        name: name.to_owned(),
        role,
        created_unix: now,
        kdf,
        master,
        factor: factor.map(|_| FACTOR_KEY_FILE.to_owned()),
    })
}

impl KeystoreFile {
    fn validate(&self) -> Result<()> {
        if self.format != KEYSTORE_FORMAT {
            return Err(Error::Corrupt(format!(
                "formato de keystore «{}» no soportado",
                self.format
            )));
        }
        if !self.accounts.iter().any(|a| a.role == Role::Admin) {
            return Err(Error::Corrupt(
                "el almacén no tiene ninguna cuenta de administrador".into(),
            ));
        }
        for (i, a) in self.accounts.iter().enumerate() {
            validate_account_name(&a.name).map_err(|e| Error::Corrupt(e.to_string()))?;
            if self.accounts[..i]
                .iter()
                .any(|b| b.name.eq_ignore_ascii_case(&a.name))
            {
                return Err(Error::Corrupt(format!("cuenta «{}» repetida", a.name)));
            }
            if a.kdf.algorithm != "argon2id" {
                return Err(Error::Corrupt(
                    "algoritmo de derivación no soportado".into(),
                ));
            }
            a.kdf.params.validate()?;
            if a.factor.as_deref().is_some_and(|f| f != FACTOR_KEY_FILE) {
                return Err(Error::Corrupt(format!(
                    "la cuenta «{}» exige un segundo factor desconocido",
                    a.name
                )));
            }
            let coherent = match a.master {
                SlotMaster::Keyless { .. } => !a.role.has_key_access(),
                SlotMaster::Wrapped { .. } | SlotMaster::Direct { .. } => a.role.has_key_access(),
            };
            if !coherent {
                return Err(Error::Corrupt(format!(
                    "la cuenta «{}» no es coherente con su rol",
                    a.name
                )));
            }
        }
        for id in &self.identities {
            let public = id.document.verify()?;
            if let Some(r) = &id.revocation {
                r.verify(&public)?;
            }
            if let Some(serial) = id.token() {
                validate_token_serial(serial).map_err(|e| Error::Corrupt(e.to_string()))?;
            }
        }
        for a in &self.revocation.authorities {
            a.fingerprint()?;
        }
        Ok(())
    }

    fn account_index(&self, name: &str) -> Result<usize> {
        self.accounts
            .iter()
            .position(|a| a.name.eq_ignore_ascii_case(name.trim()))
            .ok_or_else(|| Error::Policy(format!("no existe la cuenta «{name}»")))
    }

    /// Autentica una cuenta y, si su rol lo permite, recupera la KEK del almacén.
    fn open_account(
        &self,
        name: &str,
        credential: &Credential,
        key_file: Option<&KeyFile>,
    ) -> Result<Access> {
        let a = &self.accounts[self.account_index(name)?];
        let factor = if a.requires_key_file() {
            Some(key_file.ok_or_else(|| {
                Error::Policy(format!(
                    "la cuenta «{}» exige su archivo de clave (segundo factor)",
                    a.name
                ))
            })?)
        } else {
            None
        };
        let salt = hex::decode(&a.kdf.salt).map_err(|_| Error::Corrupt("sal no válida".into()))?;
        let key = account_key(credential, &salt, &a.kdf.params, factor)?;
        let auth_err = |e: Error| match e {
            Error::IntegrityFailure => Error::AuthenticationFailed,
            other => other,
        };
        let keys = match &a.master {
            SlotMaster::Wrapped { wrapped } => {
                let mut m =
                    unseal(key.expose(), &a.aad(ACCOUNT_MASTER_AAD), wrapped).map_err(auth_err)?;
                let kek: [u8; 32] = m
                    .expose()
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::Corrupt("KEK del almacén envuelta no válida".into()))?;
                m.expose_mut().zeroize();
                Some(Unlocked {
                    kek: Secret::new(kek),
                })
            }
            SlotMaster::Direct { check } => {
                check_blob(key.expose(), CHECK_AAD, check)?;
                Some(Unlocked { kek: key })
            }
            SlotMaster::Keyless { check } => {
                check_blob(key.expose(), &a.aad(ACCOUNT_CHECK_AAD), check)?;
                None
            }
        };
        Ok(Access {
            account: a.name.clone(),
            role: a.role,
            keys,
        })
    }
}

fn check_blob(key: &[u8; 32], aad: &[u8], blob: &SealedBlob) -> Result<()> {
    match unseal(key, aad, blob) {
        Ok(pt) if pt.expose().as_slice() == CHECK_PLAINTEXT => Ok(()),
        Ok(_) | Err(Error::IntegrityFailure) => Err(Error::AuthenticationFailed),
        Err(e) => Err(e),
    }
}

impl Keystore {
    pub fn exists(home: &Path) -> bool {
        home.join(KEYSTORE_FILE).is_file()
    }

    /// Crea un almacén vacío con una cuenta de administrador
    /// (`DEFAULT_ADMIN_ACCOUNT`) protegida por `credential`.
    pub fn create(home: &Path, profile: Profile, credential: &Credential) -> Result<Self> {
        Self::create_with_admin(home, profile, DEFAULT_ADMIN_ACCOUNT, credential, 0)
    }

    pub fn create_with_admin(
        home: &Path,
        profile: Profile,
        admin: &str,
        credential: &Credential,
        now: u64,
    ) -> Result<Self> {
        if Self::exists(home) {
            return Err(Error::KeystoreExists(home.display().to_string()));
        }
        check_credential_policy(credential)?;
        validate_account_name(admin)?;
        let master = Unlocked {
            kek: Secret::new(rng::random_array::<32>()?),
        };
        let account = build_account(
            admin,
            Role::Admin,
            credential,
            profile.argon2(),
            Some(&master),
            now,
            None,
        )?;
        ensure_private_dir(home)?;
        let mut ks = Self {
            home: home.to_path_buf(),
            seen: Seen::default(),
            file: KeystoreFile {
                format: KEYSTORE_FORMAT.into(),
                profile,
                accounts: vec![account],
                identities: vec![],
                revocation: RevocationPolicy::default(),
            },
            contacts: ContactsFile::default(),
            key_file: None,
            tokens: vec![],
        };
        ks.save_new()?;
        Ok(ks)
    }

    pub fn open(home: &Path) -> Result<Self> {
        if !Self::exists(home) {
            return Err(Error::KeystoreNotFound(home.display().to_string()));
        }
        let (raw, seen) = read_disk(home)?;
        let (file, contacts) = parse_disk(home, raw)?;
        Ok(Self {
            home: home.to_path_buf(),
            seen,
            file,
            contacts,
            key_file: None,
            tokens: vec![],
        })
    }

    /// Aporta (o retira) el archivo de clave para desbloquear las cuentas
    /// que lo exigen.
    pub fn set_key_file(&mut self, key_file: Option<KeyFile>) {
        self.key_file = key_file;
    }

    pub fn has_key_file(&self) -> bool {
        self.key_file.is_some()
    }

    /// Pone un token a disposición de las operaciones. Sustituye al que tenga
    /// el mismo número de serie.
    pub fn connect_token(&mut self, token: Arc<dyn KeyToken>) -> Result<()> {
        let serial = token.serial();
        validate_token_serial(&serial)?;
        self.disconnect_token(&serial);
        self.tokens.push(token);
        Ok(())
    }

    pub fn disconnect_token(&mut self, serial: &str) {
        self.tokens.retain(|t| t.serial() != serial);
    }

    fn connected_token(&self, serial: &str) -> Result<&dyn KeyToken> {
        self.tokens
            .iter()
            .find(|t| t.serial() == serial)
            .map(AsRef::as_ref)
            .ok_or_else(|| Error::Token(format!("conecta el token {serial}")))
    }

    /// Primera escritura de un almacén nuevo: nunca sobre otro.
    fn save_new(&mut self) -> Result<()> {
        let _turn = WriteLock::acquire(&self.home)?;
        if Self::exists(&self.home) {
            return Err(Error::KeystoreExists(self.home.display().to_string()));
        }
        write_json_atomic(&self.home.join(KEYSTORE_FILE), &self.file)?;
        write_json_atomic(&self.home.join(CONTACTS_FILE), &self.contacts)?;
        self.seen = read_disk(&self.home)?.1;
        Ok(())
    }

    /// Guarda lo indicado y, solo si se escribió, lo adopta. Si otro proceso
    /// cambió cualquiera de los dos archivos, no escribe nada. Primero los
    /// contactos: ver `import_revocation_list`.
    fn commit(&mut self, contacts: Option<ContactsFile>, file: Option<KeystoreFile>) -> Result<()> {
        let _turn = WriteLock::acquire(&self.home)?;
        self.commit_in_turn(contacts, file)
    }

    fn check_unchanged(&self) -> Result<()> {
        if read_disk(&self.home)?.1.hashes != self.seen.hashes {
            return Err(Error::ChangedElsewhere);
        }
        Ok(())
    }

    /// `commit` para quien ya tiene el turno.
    fn commit_in_turn(
        &mut self,
        contacts: Option<ContactsFile>,
        file: Option<KeystoreFile>,
    ) -> Result<()> {
        self.check_unchanged()?;
        if let Some(c) = contacts {
            write_json_atomic(&self.home.join(CONTACTS_FILE), &c)?;
            self.contacts = c;
            self.seen = read_disk(&self.home)?.1;
        }
        if let Some(f) = file {
            write_json_atomic(&self.home.join(KEYSTORE_FILE), &f)?;
            self.file = f;
            self.seen = read_disk(&self.home)?.1;
        }
        Ok(())
    }

    fn commit_file(&mut self, file: KeystoreFile) -> Result<()> {
        self.commit(None, Some(file))
    }

    /// Relee el almacén si otro proceso lo ha cambiado. Devuelve si cambió.
    pub fn refresh(&mut self) -> Result<bool> {
        let (raw, seen) = read_disk(&self.home)?;
        let changed = seen.hashes != self.seen.hashes;
        if changed {
            (self.file, self.contacts) = parse_disk(&self.home, raw)?;
        }
        self.seen = seen;
        Ok(changed)
    }

    /// Indicio barato (fecha y tamaño) de que `refresh` puede traer cambios.
    pub fn may_have_changed(&self) -> bool {
        stamps(&self.home) != self.seen.stamps
    }

    pub fn home(&self) -> &Path {
        &self.home
    }

    pub fn profile(&self) -> Profile {
        self.file.profile
    }

    pub fn event_log(&self) -> EventLog {
        EventLog::new(self.home.join(EVENTS_FILE))
    }

    // ---- cuentas (CU-07, ADR-0013) -------------------------------------

    pub fn accounts(&self) -> &[Account] {
        &self.file.accounts
    }

    pub fn account(&self, name: &str) -> Result<&Account> {
        Ok(&self.file.accounts[self.file.account_index(name)?])
    }

    /// Cuenta que se usa cuando no se indica ninguna: solo existe si hay
    /// una única cuenta.
    pub fn default_account(&self) -> Result<&str> {
        match self.file.accounts.as_slice() {
            [one] => Ok(&one.name),
            many => Err(Error::Policy(format!(
                "hay varias cuentas ({}): indica con cuál entras",
                many.iter()
                    .map(|a| a.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ))),
        }
    }

    /// Comprueba la credencial de una cuenta. No aplica la política de
    /// intentos ni la de roles: usar `crypton_auth::authorize`.
    pub fn unlock_account(&self, account: &str, credential: &Credential) -> Result<Access> {
        self.file
            .open_account(account, credential, self.key_file.as_ref())
    }

    /// Atajo para la cuenta por defecto con acceso a claves.
    pub fn unlock(&self, credential: &Credential) -> Result<Unlocked> {
        self.unlock_account(self.default_account()?, credential)?
            .into_keys()
    }

    /// Añade una cuenta. Para los roles con acceso a claves hace falta la
    /// KEK del almacén de quien la crea.
    pub fn add_account(
        &mut self,
        master: Option<&Unlocked>,
        name: &str,
        role: Role,
        credential: &Credential,
        now: u64,
    ) -> Result<()> {
        if self.file.account_index(name).is_ok() {
            return Err(Error::Policy(format!("ya existe la cuenta «{name}»")));
        }
        // Las cuentas nuevas no exigen archivo de clave: su titular lo
        // activa con su propia credencial (`set_account_key_file`).
        let account = build_account(
            name,
            role,
            credential,
            self.profile().argon2(),
            master,
            now,
            None,
        )?;
        let mut file = self.file.clone();
        file.accounts.push(account);
        self.commit_file(file)
    }

    /// Cambia la clave del almacén por otra al azar y vuelve a sellar con ella las
    /// identidades y las conversaciones. Sin esto, quien tuviera una credencial
    /// antigua y una copia antigua de `keystore.json` sacaría de ahí la clave, y
    /// con ella abriría también lo creado después.
    ///
    /// `access` es de la cuenta que lo pide y `change`, lo que cambia con ella: va
    /// en el mismo guardado, para que un corte no deje la credencial nueva con la
    /// clave antigua. Si otra cuenta comparte la clave no se puede, porque haría
    /// falta su credencial, y no se cambia nada. Después, `access` ya no abre nada.
    pub fn renew_master(
        &mut self,
        access: &Access,
        change: AccessChange<'_>,
        label_of: LabelOf<'_>,
    ) -> Result<Renewal> {
        let AccessChange {
            credential,
            params,
            key_file,
            remove,
        } = change;
        let Some(old) = access.keys.as_ref() else {
            return Ok(Renewal::NotNeeded);
        };
        let mut file = self.file.clone();
        if let Some(name) = remove {
            file.accounts.remove(file.account_index(name)?);
        }
        let others = file
            .accounts
            .iter()
            .any(|a| a.role.has_key_access() && !a.name.eq_ignore_ascii_case(&access.account));
        if others {
            return Ok(Renewal::Shared);
        }
        let idx = file.account_index(&access.account)?;
        let new = Unlocked {
            kek: Secret::new(rng::random_array::<32>()?),
        };
        let a = file.accounts[idx].clone();
        if params.is_some() {
            check_credential_policy(credential)?;
        }
        let factor =
            if let Some(f) = key_file {
                f
            } else if a.requires_key_file() {
                Some(self.key_file.as_ref().ok_or_else(|| {
                    Error::Policy("falta el archivo de clave de la cuenta".into())
                })?)
            } else {
                None
            };
        file.accounts[idx] = wrap_account(
            &a.name,
            a.role,
            credential,
            params.unwrap_or(a.kdf.params),
            Some(&new),
            a.created_unix,
            factor,
        )?;
        for id in &mut file.identities {
            let aad = identity_aad(&id.document.fingerprint()?);
            if let Custody::Sealed(blob) = &mut id.custody {
                let keys = unseal(old.kek.expose(), &aad, blob).map_err(corrupt_sealed)?;
                *blob = seal(new.kek.expose(), &aad, keys.expose())?;
            }
        }

        let turn = WriteLock::acquire(&self.home)?;
        self.check_unchanged()?;
        let from = self.message_store(old)?;
        from.finish_renewal()?;
        let to = MessageStore::new(&self.home, &new, accounts_tag(&file.accounts)?);
        // Lo que manda es `keystore.json`: hasta que se escribe vale todo lo
        // anterior; después, lo nuevo, aunque quede por colocar en su sitio. Si
        // algo lo interrumpe, se termina o se descarta la próxima vez que se use.
        from.stage_renewal(&to, label_of)?;
        self.commit_in_turn(None, Some(file))?;
        let _ = to.finish_renewal();
        // El turno no es reentrante, y guardar el contador lo pide.
        drop(turn);
        if params.is_some() || key_file.is_some() {
            // El contador de intentos pertenece a la credencial anterior.
            let _ = self.save_auth_state(&access.account, AuthState::default());
        }
        if let Some(name) = remove {
            let _ = self.forget_attempts(name);
        }
        Ok(Renewal::Renewed)
    }

    fn message_store(&self, unlocked: &Unlocked) -> Result<MessageStore> {
        Ok(MessageStore::new(
            &self.home,
            unlocked,
            accounts_tag(&self.file.accounts)?,
        ))
    }

    /// Espera su turno para probar una credencial. Si otro programa no lo suelta,
    /// devuelve `Policy`.
    pub fn attempt_turn(&self) -> Result<WriteLock> {
        let turn = WriteLock::acquire_within(&self.home, ATTEMPT_LOCK_FILE, ATTEMPT_WAIT)?;
        turn.ok_or_else(|| {
            Error::Policy(
                "otro CRYPTON está usando este almacén y no termina: ciérralo y vuelve a probar"
                    .into(),
            )
        })
    }

    /// Elimina una cuenta. Nunca deja el almacén sin administrador. Quien la usaba
    /// pudo quedarse con la clave del almacén: ver [`Keystore::renew_master`].
    pub fn remove_account(&mut self, name: &str) -> Result<Account> {
        let idx = self.file.account_index(name)?;
        let mut file = self.file.clone();
        let removed = file.accounts.remove(idx);
        if !file.accounts.iter().any(|a| a.role == Role::Admin) {
            return Err(Error::Policy(
                "no se puede eliminar el último administrador".into(),
            ));
        }
        self.commit_file(file)?;
        self.forget_attempts(&removed.name)?;
        Ok(removed)
    }

    fn forget_attempts(&self, account: &str) -> Result<()> {
        let _turn = WriteLock::acquire(&self.home)?;
        let mut states = self.auth_states()?;
        if states.accounts.remove(&account.to_lowercase()).is_some() {
            self.save_auth_states(&states)?;
        }
        Ok(())
    }

    /// Cambia la credencial de la cuenta autenticada en `access` (RF-16):
    /// sal nueva y los parámetros indicados (permite recalibrar Argon2id,
    /// D-09). Vuelve a envolver la KEK del almacén, que no cambia: para eso
    /// está [`Keystore::renew_master`]. La escritura es atómica. Las copias de seguridad hechas antes
    /// siguen abriéndose con la credencial antigua.
    pub fn change_credential(
        &mut self,
        access: &Access,
        new: &Credential,
        params: Argon2Params,
    ) -> Result<()> {
        let idx = self.file.account_index(&access.account)?;
        let a = &self.file.accounts[idx];
        // Se conserva el segundo factor: si la cuenta lo exige, `access` se
        // obtuvo con el archivo aportado.
        let factor =
            if a.requires_key_file() {
                Some(self.key_file.as_ref().ok_or_else(|| {
                    Error::Policy("falta el archivo de clave de la cuenta".into())
                })?)
            } else {
                None
            };
        let account = build_account(
            &a.name,
            a.role,
            new,
            params,
            access.keys.as_ref(),
            a.created_unix,
            factor,
        )?;
        let mut file = self.file.clone();
        file.accounts[idx] = account;
        self.commit_file(file)?;
        // El contador de intentos pertenece a la credencial anterior.
        let _ = self.save_auth_state(&access.account, AuthState::default());
        Ok(())
    }

    /// Activa, sustituye (`Some`) o retira (`None`) el archivo de clave de
    /// una cuenta. Exige su credencial (y el archivo actual, si ya tenía).
    /// Las copias de seguridad anteriores siguen con el factor antiguo.
    pub fn set_account_key_file(
        &mut self,
        account: &str,
        credential: &Credential,
        new: Option<KeyFile>,
    ) -> Result<()> {
        let access = self.unlock_account(account, credential)?;
        let idx = self.file.account_index(&access.account)?;
        let a = &self.file.accounts[idx];
        let rebuilt = build_account(
            &a.name,
            a.role,
            credential,
            a.kdf.params,
            access.keys.as_ref(),
            a.created_unix,
            new.as_ref(),
        )?;
        let mut file = self.file.clone();
        file.accounts[idx] = rebuilt;
        self.commit_file(file)?;
        self.key_file = new;
        let _ = self.save_auth_state(&access.account, AuthState::default());
        Ok(())
    }

    fn auth_states(&self) -> Result<AuthStates> {
        let p = self.home.join(AUTH_STATE_FILE);
        if !p.is_file() {
            return Ok(AuthStates::default());
        }
        Ok(match read_json::<AnyAuthStates>(&p)? {
            AnyAuthStates::Current(s) => s,
            AnyAuthStates::Legacy(st) => AuthStates {
                accounts: BTreeMap::from([(DEFAULT_ADMIN_ACCOUNT.to_owned(), st)]),
            },
        })
    }

    fn save_auth_states(&self, states: &AuthStates) -> Result<()> {
        write_json_atomic(&self.home.join(AUTH_STATE_FILE), states)
    }

    pub fn auth_state(&self, account: &str) -> Result<AuthState> {
        Ok(self
            .auth_states()?
            .accounts
            .get(&account.to_lowercase())
            .copied()
            .unwrap_or_default())
    }

    pub fn save_auth_state(&self, account: &str, st: AuthState) -> Result<()> {
        let _turn = WriteLock::acquire(&self.home)?;
        let mut states = self.auth_states()?;
        let key = account.to_lowercase();
        if st == AuthState::default() {
            if states.accounts.remove(&key).is_none() {
                return Ok(());
            }
        } else {
            states.accounts.insert(key, st);
        }
        self.save_auth_states(&states)
    }

    // ---- identidades propias -------------------------------------------

    pub fn identities(&self) -> &[StoredIdentity] {
        &self.file.identities
    }

    /// Aprovisiona una identidad nueva (CU-09), con las claves selladas en el
    /// almacén.
    pub fn create_identity(
        &mut self,
        unlocked: &Unlocked,
        name: &str,
        now: u64,
    ) -> Result<PublicIdentity> {
        self.add_identity(unlocked, None, name, now)
    }

    /// Como [`Keystore::create_identity`], pero las claves se generan dentro del
    /// token y no salen de él. Si no se pudiera guardar, quedan en el token unas
    /// claves que nadie usa.
    pub fn create_token_identity(
        &mut self,
        unlocked: &Unlocked,
        serial: &str,
        name: &str,
        now: u64,
    ) -> Result<PublicIdentity> {
        self.add_identity(unlocked, Some(serial), name, now)
    }

    /// Genera las claves de una identidad donde se indique y emite su documento.
    fn provision(
        &self,
        unlocked: &Unlocked,
        token: Option<&str>,
        name: &str,
        now: u64,
    ) -> Result<(IdentityDocument, PublicIdentity, Custody)> {
        let (document, custody) = match token {
            None => {
                let keys = IdentityKeys::generate();
                let sealed = seal(
                    unlocked.kek.expose(),
                    &identity_aad(&keys.fingerprint()),
                    keys.to_secret_bytes().expose(),
                )?;
                (
                    IdentityDocument::issue(&keys, name, now)?,
                    Custody::Sealed(sealed),
                )
            }
            Some(serial) => {
                let token = self.connected_token(serial)?;
                validate_new_name(name)?;
                let keys = token.generate()?;
                if keys.xwing().is_none() {
                    // Las identidades v0 ya no se crean (ADR-0017).
                    return Err(Error::Token(format!(
                        "el token {serial} no admite la clave post-cuántica"
                    )));
                }
                (
                    IdentityDocument::issue(keys.as_ref(), name, now)?,
                    Custody::Token(TokenRef {
                        serial: serial.to_owned(),
                    }),
                )
            }
        };
        let public = document.verify()?;
        Ok((document, public, custody))
    }

    fn add_identity(
        &mut self,
        unlocked: &Unlocked,
        token: Option<&str>,
        name: &str,
        now: u64,
    ) -> Result<PublicIdentity> {
        let (document, public, custody) = self.provision(unlocked, token, name, now)?;
        let mut file = self.file.clone();
        file.identities.push(StoredIdentity {
            document,
            trust: TrustState::Active,
            revocation: None,
            revoked_by: None,
            custody,
        });
        self.commit_file(file)?;
        Ok(public)
    }

    fn find_identity(&self, fp: &Fingerprint) -> Result<usize> {
        self.file
            .identities
            .iter()
            .position(|i| i.document.fingerprint().ok().as_ref() == Some(fp))
            .ok_or_else(|| Error::IdentityNotFound(fp.display_short()))
    }

    fn find_contact(&self, fp: &Fingerprint) -> Option<usize> {
        self.contacts
            .contacts
            .iter()
            .position(|c| c.document.fingerprint().ok().as_ref() == Some(fp))
    }

    /// Documento público de una identidad conocida (propia o contacto).
    fn public_of(&self, fp: &Fingerprint) -> Result<PublicIdentity> {
        if let Ok(i) = self.find_identity(fp) {
            return self.file.identities[i].document.verify();
        }
        match self.find_contact(fp) {
            Some(i) => self.contacts.contacts[i].document.verify(),
            None => Err(Error::IdentityNotFound(fp.display_short())),
        }
    }

    fn trust_of(&self, fp: &Fingerprint) -> Option<TrustState> {
        if let Ok(i) = self.find_identity(fp) {
            return Some(self.file.identities[i].trust);
        }
        self.find_contact(fp)
            .map(|i| self.contacts.contacts[i].trust)
    }

    /// Una identidad propia lista para operar: desella sus claves o la abre en
    /// su token, que debe estar conectado (`Error::Token` si no).
    pub fn identity_keys(
        &self,
        unlocked: &Unlocked,
        fp: &Fingerprint,
    ) -> Result<Box<dyn PrivateIdentity>> {
        let id = &self.file.identities[self.find_identity(fp)?];
        match &id.custody {
            Custody::Sealed(blob) => Ok(Box::new(unseal_identity(&unlocked.kek, fp, blob)?)),
            Custody::Token(t) => {
                let keys = self.connected_token(&t.serial)?.open(fp)?;
                if keys.fingerprint() != *fp {
                    return Err(Error::Token(format!(
                        "las claves del token {} no son las de la identidad {}",
                        t.serial,
                        fp.display_short()
                    )));
                }
                Ok(keys)
            }
        }
    }

    /// Rota una identidad propia (CU-15): crea una nueva y revoca la anterior
    /// como *sustituida*, con un registro firmado por la clave antigua que
    /// nombra a la nueva. La antigua conserva la capacidad de descifrar lo ya
    /// cifrado, pero nadie puede volver a cifrar hacia ella. Todo se guarda en
    /// una única escritura atómica.
    ///
    /// La nueva se crea donde estaba la antigua: rotar una identidad de un token
    /// nunca saca sus claves al almacén.
    pub fn rotate_identity(
        &mut self,
        unlocked: &Unlocked,
        old_fp: &Fingerprint,
        new_name: &str,
        now: u64,
    ) -> Result<(PublicIdentity, RevocationRecord)> {
        let idx = self.find_identity(old_fp)?;
        if !self.file.identities[idx].trust.is_active() {
            return Err(Error::IdentityRevoked(old_fp.display_short()));
        }
        let old_keys = self.identity_keys(unlocked, old_fp)?;
        let token = self.file.identities[idx].token();
        let (document, public, custody) = self.provision(unlocked, token, new_name, now)?;
        let record =
            RevocationRecord::issue_superseded_by(old_keys.as_ref(), &public.fingerprint(), now)?;

        let mut file = self.file.clone();
        let old = &mut file.identities[idx];
        old.trust
            .revoke(RevocationReason::Superseded, now, old_fp)?;
        old.revocation = Some(record.clone());
        file.identities.push(StoredIdentity {
            document,
            trust: TrustState::Active,
            revocation: None,
            revoked_by: None,
            custody,
        });
        self.commit_file(file)?;
        Ok((public, record))
    }

    /// Certificado de revocación anticipado (D-08): un registro firmado que
    /// **no** cambia el estado de la identidad. Se guarda fuera del equipo
    /// para poder revocar la identidad aunque se pierdan las claves o la
    /// credencial. Quien lo obtenga puede revocar la identidad, pero no
    /// suplantarla ni descifrar nada.
    ///
    /// También sirve para una ya sustituida, si después se descubre que le robaron
    /// la clave: los contactos dejan de fiarse de ella y aquí sigue descifrando.
    pub fn revocation_certificate(
        &self,
        unlocked: &Unlocked,
        fp: &Fingerprint,
        reason: RevocationReason,
        now: u64,
    ) -> Result<RevocationRecord> {
        let idx = self.find_identity(fp)?;
        if !self.file.identities[idx].trust.can_decrypt() {
            return Err(Error::IdentityRevoked(fp.display_short()));
        }
        if reason == RevocationReason::Superseded {
            return Err(Error::Policy(
                "un certificado anticipado no puede ser de sustitución: usa la rotación".into(),
            ));
        }
        let keys = self.identity_keys(unlocked, fp)?;
        RevocationRecord::issue(keys.as_ref(), reason, now)
    }

    /// Revoca una identidad propia y devuelve el registro firmado (CU-10).
    pub fn revoke_identity(
        &mut self,
        unlocked: &Unlocked,
        fp: &Fingerprint,
        reason: RevocationReason,
        now: u64,
    ) -> Result<RevocationRecord> {
        let idx = self.find_identity(fp)?;
        if !self.file.identities[idx].trust.is_active() {
            return Err(Error::IdentityRevoked(fp.display_short()));
        }
        let keys = self.identity_keys(unlocked, fp)?;
        let record = RevocationRecord::issue(keys.as_ref(), reason, now)?;
        let mut file = self.file.clone();
        let id = &mut file.identities[idx];
        id.trust.revoke(reason, now, fp)?;
        id.revocation = Some(record.clone());
        // 3a: si no se puede guardar, queda en su estado anterior.
        self.commit_file(file)?;
        Ok(record)
    }

    // ---- contactos -----------------------------------------------------

    pub fn contacts(&self) -> &[Contact] {
        &self.contacts.contacts
    }

    fn commit_contacts(&mut self, contacts: ContactsFile) -> Result<()> {
        self.commit(Some(contacts), None)
    }

    /// Importa la identidad pública de un tercero tras verificar su autofirma.
    pub fn add_contact(&mut self, document: IdentityDocument, now: u64) -> Result<PublicIdentity> {
        let public = document.verify()?;
        validate_new_name(&public.name)?;
        let fp = public.fingerprint();
        if self.find_identity(&fp).is_ok() {
            return Err(Error::Policy(
                "esa identidad ya es una identidad local".into(),
            ));
        }
        if let Some(i) = self.find_contact(&fp) {
            return Err(if self.contacts.contacts[i].trust.is_active() {
                Error::Policy(format!(
                    "el contacto {} ya está importado",
                    fp.display_short()
                ))
            } else {
                Error::IdentityRevoked(fp.display_short())
            });
        }
        if self.contacts.known_revoked(&fp) {
            return Err(Error::IdentityRevoked(fp.display_short()));
        }
        let mut contacts = self.contacts.clone();
        contacts.contacts.push(Contact {
            document,
            trust: TrustState::Active,
            revocation: None,
            revoked_by: None,
            imported_at_unix: now,
            verified_unix: None,
        });
        self.commit_contacts(contacts)?;
        Ok(public)
    }

    /// Marca (o desmarca) la huella de un contacto como comprobada.
    pub fn set_contact_verified(&mut self, fp: &Fingerprint, at: Option<u64>) -> Result<()> {
        let i = self
            .find_contact(fp)
            .ok_or_else(|| Error::IdentityNotFound(fp.display_short()))?;
        if at.is_some() && !self.contacts.contacts[i].trust.is_active() {
            return Err(Error::IdentityRevoked(fp.display_short()));
        }
        let mut contacts = self.contacts.clone();
        contacts.contacts[i].verified_unix = at;
        self.commit_contacts(contacts)
    }

    /// Cambio de identidad propio, para (volver a) enviarlo a los contactos.
    pub fn identity_change(&self, old: &Fingerprint) -> Result<IdentityChange> {
        let rec = self.file.identities[self.find_identity(old)?]
            .revocation
            .clone();
        let next = rec.as_ref().and_then(|r| r.successor().ok().flatten());
        let (Some(rec), Some(next)) = (rec, next) else {
            return Err(Error::Policy(
                "esa identidad no se ha sustituido por otra".into(),
            ));
        };
        let new = &self.file.identities[self.find_identity(&next)?];
        Ok(IdentityChange::new(new.document.clone(), rec))
    }

    /// Aplica el cambio de identidad de un contacto: revoca la anterior e
    /// importa la nueva en una sola escritura. Exige conocer la anterior: es su
    /// firma la que avala a la nueva. Repetirlo no cambia nada.
    pub fn apply_identity_change(
        &mut self,
        change: IdentityChange,
        now: u64,
    ) -> Result<(Fingerprint, Fingerprint)> {
        let old = change.revocation.fingerprint()?;
        if self.find_identity(&old).is_ok() {
            return Err(Error::Policy(
                "es el cambio de una identidad propia: envíalo a tus contactos".into(),
            ));
        }
        let i = self.find_contact(&old).ok_or_else(|| {
            Error::Policy(format!(
                "no tienes como contacto la identidad anterior ({}): pide el documento público de la nueva y comprueba su huella",
                old.display_short()
            ))
        })?;
        let new = change
            .verify(&self.contacts.contacts[i].document.verify()?)?
            .fingerprint();
        if self.find_identity(&new).is_ok() {
            return Err(Error::Policy(
                "ese cambio presenta como sucesora una identidad tuya: no se ha aplicado. Pregunta a ese contacto, por otro medio, qué ha enviado"
                    .into(),
            ));
        }
        if self.contacts.known_revoked(&new) {
            return Err(Error::IdentityRevoked(new.display_short()));
        }
        let mut contacts = self.contacts.clone();
        let c = &mut contacts.contacts[i];
        if c.trust.is_active() {
            c.trust.revoke(
                change.revocation.reason,
                change.revocation.revoked_at_unix,
                &old,
            )?;
            c.revocation = Some(change.revocation);
        } else {
            // Ya revocada por otra vía (p. ej. comprometida): su firma no avala.
            let same = c
                .revocation
                .as_ref()
                .and_then(|r| r.successor().ok().flatten());
            if same != Some(new) {
                return Err(Error::IdentityRevoked(old.display_short()));
            }
        }
        if self.find_contact(&new).is_none() {
            contacts.contacts.push(Contact {
                document: change.document,
                trust: TrustState::Active,
                revocation: None,
                revoked_by: None,
                imported_at_unix: now,
                verified_unix: None,
            });
        }
        self.commit_contacts(contacts)?;
        Ok((old, new))
    }

    /// Elimina un contacto. Uno que sea autoridad de revocación no se puede
    /// eliminar sin quitarlo antes de las autoridades.
    pub fn remove_contact(&mut self, fp: &Fingerprint) -> Result<()> {
        let i = self
            .find_contact(fp)
            .ok_or_else(|| Error::IdentityNotFound(fp.display_short()))?;
        if self.authority_index(fp).is_some() {
            return Err(Error::Policy(
                "es una autoridad de revocación: quítala antes de las autoridades".into(),
            ));
        }
        let mut contacts = self.contacts.clone();
        let gone = contacts.contacts.remove(i);
        if !gone.trust.is_active() {
            contacts.remember_revoked(fp, gone.trust);
        }
        self.commit_contacts(contacts)
    }

    /// Revocación de un contacto decidida por un administrador de esta
    /// instalación, sin registro del titular (ADR-0013). Para que otras
    /// instalaciones la apliquen, se emite en una lista de revocación.
    pub fn revoke_contact(
        &mut self,
        fp: &Fingerprint,
        reason: RevocationReason,
        admin_account: &str,
        now: u64,
    ) -> Result<()> {
        if reason == RevocationReason::Superseded {
            return Err(Error::Policy(
                "un administrador solo revoca contactos como compromised o retired".into(),
            ));
        }
        let i = self
            .find_contact(fp)
            .ok_or_else(|| Error::IdentityNotFound(fp.display_short()))?;
        let mut contacts = self.contacts.clone();
        let c = &mut contacts.contacts[i];
        c.trust.revoke(reason, now, fp)?;
        c.revocation = None;
        c.revoked_by = Some(RevokedBy::Admin {
            account: admin_account.to_owned(),
        });
        self.commit_contacts(contacts)
    }

    /// Aplica un registro de revocación recibido. Verifica la firma con la
    /// clave de la identidad revocada. Idempotente si ya estaba revocada, salvo
    /// que constara como sustituida y ahora se sepa que está comprometida o de
    /// baja: deja de valer también la sucesora que firmó.
    pub fn apply_revocation(&mut self, record: RevocationRecord) -> Result<Fingerprint> {
        let fp = record.fingerprint()?;
        if let Some(i) = self.find_contact(&fp) {
            let public = self.contacts.contacts[i].document.verify()?;
            record.verify(&public)?;
            if self.contacts.contacts[i]
                .trust
                .is_worsened_by(record.reason)
            {
                let mut contacts = self.contacts.clone();
                let c = &mut contacts.contacts[i];
                c.trust.revoke(record.reason, record.revoked_at_unix, &fp)?;
                c.revocation = Some(record);
                self.commit_contacts(contacts)?;
            }
            return Ok(fp);
        }
        if let Ok(i) = self.find_identity(&fp) {
            let public = self.file.identities[i].document.verify()?;
            record.verify(&public)?;
            if self.file.identities[i].trust.is_active() {
                let mut file = self.file.clone();
                let id = &mut file.identities[i];
                id.trust
                    .revoke(record.reason, record.revoked_at_unix, &fp)?;
                id.revocation = Some(record);
                self.commit_file(file)?;
            }
            return Ok(fp);
        }
        Err(Error::IdentityNotFound(fp.display_short()))
    }

    // ---- listas de revocación (ST-14, ADR-0013) ------------------------

    pub fn revocation_policy(&self) -> &RevocationPolicy {
        &self.file.revocation
    }

    /// Plazo de aviso efectivo (el configurado o el del perfil).
    pub fn revocation_warn_age_secs(&self) -> u64 {
        self.file
            .revocation
            .warn_age_secs
            .unwrap_or_else(|| self.profile().revocation_warn_age_secs())
    }

    /// Plazo de bloqueo efectivo. Nunca es menor que el de aviso.
    pub fn revocation_block_age_secs(&self) -> u64 {
        let warn = self.revocation_warn_age_secs();
        let policy = &self.file.revocation;
        match policy.block_age_secs {
            Some(b) => b.max(warn),
            None if policy.on_stale.as_deref() == Some("reject") => warn,
            None => self.profile().revocation_block_age_secs().max(warn),
        }
    }

    /// Cambia los plazos (`Some(None)` vuelve al del perfil).
    pub fn set_revocation_policy(
        &mut self,
        warn_age_secs: Option<Option<u64>>,
        block_age_secs: Option<Option<u64>>,
    ) -> Result<()> {
        if warn_age_secs == Some(Some(0)) || block_age_secs == Some(Some(0)) {
            return Err(Error::Policy(
                "los plazos de la lista de revocación deben ser mayores que cero".into(),
            ));
        }
        let mut file = self.file.clone();
        if let Some(w) = warn_age_secs {
            file.revocation.warn_age_secs = w;
        }
        if let Some(b) = block_age_secs {
            file.revocation.block_age_secs = b;
            file.revocation.on_stale = None;
        }
        let profile = self.profile();
        let warn = file
            .revocation
            .warn_age_secs
            .unwrap_or_else(|| profile.revocation_warn_age_secs());
        let legacy_reject = file.revocation.on_stale.as_deref() == Some("reject");
        let block = file
            .revocation
            .block_age_secs
            .unwrap_or_else(|| profile.revocation_block_age_secs());
        if block < warn && !legacy_reject {
            return Err(Error::Policy(
                "el plazo de bloqueo no puede ser menor que el de aviso".into(),
            ));
        }
        self.commit_file(file)
    }

    fn authority_index(&self, fp: &Fingerprint) -> Option<usize> {
        self.file
            .revocation
            .authorities
            .iter()
            .position(|a| a.fingerprint().ok().as_ref() == Some(fp))
    }

    /// Confía en una identidad conocida y activa como autoridad de revocación.
    pub fn add_authority(&mut self, fp: &Fingerprint, now: u64) -> Result<()> {
        match self.trust_of(fp) {
            None => return Err(Error::IdentityNotFound(fp.display_short())),
            Some(t) if !t.is_active() => return Err(Error::IdentityRevoked(fp.display_short())),
            Some(_) => {}
        }
        if self.authority_index(fp).is_some() {
            return Err(Error::Policy(format!(
                "{} ya es autoridad de revocación",
                fp.display_short()
            )));
        }
        let mut file = self.file.clone();
        file.revocation.authorities.push(Authority {
            fingerprint: fp.to_hex(),
            added_unix: now,
            last_issued_unix: None,
            last_sequence: None,
        });
        self.commit_file(file)
    }

    pub fn remove_authority(&mut self, fp: &Fingerprint) -> Result<()> {
        let i = self
            .authority_index(fp)
            .ok_or_else(|| Error::Policy(format!("{} no es autoridad", fp.display_short())))?;
        let mut file = self.file.clone();
        file.revocation.authorities.remove(i);
        self.commit_file(file)
    }

    /// Emite la lista de revocación de esta instalación firmada por una
    /// identidad propia activa: todas las identidades conocidas revocadas
    /// como `compromised` o `retired`. La identidad emisora pasa a ser
    /// autoridad de esta instalación (sus listas cuentan para la antigüedad).
    pub fn issue_revocation_list(
        &mut self,
        unlocked: &Unlocked,
        issuer: &Fingerprint,
        now: u64,
    ) -> Result<RevocationList> {
        let idx = self.find_identity(issuer)?;
        if !self.file.identities[idx].trust.is_active() {
            return Err(Error::IdentityRevoked(issuer.display_short()));
        }
        let keys = self.identity_keys(unlocked, issuer)?;
        let revoked = self
            .file
            .identities
            .iter()
            .map(|i| (i.document.fingerprint(), i.trust))
            .chain(
                self.contacts
                    .contacts
                    .iter()
                    .map(|c| (c.document.fingerprint(), c.trust)),
            )
            .chain(
                self.contacts
                    .revoked
                    .iter()
                    .map(|r| (Fingerprint::from_hex(&r.fingerprint), r.trust)),
            );
        let mut entries = Vec::new();
        for (fp, trust) in revoked {
            if let TrustState::Revoked {
                reason: reason @ (RevocationReason::Compromised | RevocationReason::Retired),
                revoked_at_unix,
            } = trust
            {
                let fp = fp?;
                if &fp != issuer {
                    entries.push(RevocationListEntry::new(&fp, reason, revoked_at_unix));
                }
            }
        }
        let mut file = self.file.clone();
        let a = match self.authority_index(issuer) {
            Some(a) => a,
            None => {
                file.revocation.authorities.push(Authority {
                    fingerprint: issuer.to_hex(),
                    added_unix: now,
                    last_issued_unix: None,
                    last_sequence: None,
                });
                file.revocation.authorities.len() - 1
            }
        };
        let auth = &mut file.revocation.authorities[a];
        let sequence = auth.last_sequence.map_or(1, |s| s + 1);
        let issued_at = now.max(auth.last_issued_unix.unwrap_or(0));
        let list = RevocationList::issue(keys.as_ref(), issued_at, sequence, entries)?;
        auth.last_sequence = Some(sequence);
        auth.last_issued_unix = Some(issued_at);
        self.commit_file(file)?;
        Ok(list)
    }

    /// Aplica una lista de revocación de una autoridad de confianza.
    ///
    /// Rechaza listas de emisores que no son autoridad (o que están
    /// revocados), con firma no válida, fechadas en el futuro o anteriores a
    /// la última aplicada (anti-*rollback*). Reaplicar la misma lista no
    /// cambia nada.
    pub fn import_revocation_list(
        &mut self,
        list: &RevocationList,
        now: u64,
    ) -> Result<ListImport> {
        let issuer = list.issuer()?;
        let a = self.authority_index(&issuer).ok_or_else(|| {
            Error::Policy(format!(
                "{} no es una autoridad de revocación de esta instalación",
                issuer.display_short()
            ))
        })?;
        if !self.trust_of(&issuer).is_some_and(|t| t.is_active()) {
            return Err(Error::IdentityRevoked(issuer.display_short()));
        }
        let entries = list.verify(&self.public_of(&issuer)?)?;
        if list.issued_at_unix > now.saturating_add(MAX_CLOCK_SKEW_SECS) {
            return Err(Error::InvalidDocument(
                "la lista de revocación está fechada en el futuro".into(),
            ));
        }
        let auth = &self.file.revocation.authorities[a];
        if let Some(last) = auth.last_sequence {
            if list.sequence < last
                || (list.sequence == last && Some(list.issued_at_unix) != auth.last_issued_unix)
            {
                return Err(Error::InvalidDocument(format!(
                    "lista de revocación anterior a la ya aplicada (secuencia {} ≤ {last})",
                    list.sequence
                )));
            }
        }
        if auth
            .last_issued_unix
            .is_some_and(|t| list.issued_at_unix < t)
        {
            return Err(Error::InvalidDocument(
                "lista de revocación más antigua que la ya aplicada".into(),
            ));
        }

        let mut file = self.file.clone();
        let mut contacts = self.contacts.clone();
        let by = RevokedBy::Authority {
            fingerprint: issuer.to_hex(),
        };
        let mut newly_revoked = Vec::new();
        let mut unknown_entries = 0;
        for (fp, reason, at) in entries {
            let is = |d: &IdentityDocument| d.fingerprint().ok() == Some(fp);
            let revoked = if let Some(x) = file.identities.iter_mut().find(|x| is(&x.document)) {
                // De una propia sustituida se conserva la capacidad de descifrar.
                let new = x.trust.is_active();
                if new {
                    x.trust.revoke(reason, at, &fp)?;
                    x.revoked_by = Some(by.clone());
                }
                new
            } else if let Some(c) = contacts.contacts.iter_mut().find(|c| is(&c.document)) {
                let new = c.trust.is_worsened_by(reason);
                if new {
                    c.trust.revoke(reason, at, &fp)?;
                    // Si nombraba a una sucesora, ya no la avala.
                    c.revocation = None;
                    c.revoked_by = Some(by.clone());
                }
                new
            } else {
                contacts.remember_revoked(
                    &fp,
                    TrustState::Revoked {
                        reason,
                        revoked_at_unix: at,
                    },
                );
                unknown_entries += 1;
                false
            };
            if revoked {
                newly_revoked.push(fp);
            }
        }
        let auth = &mut file.revocation.authorities[a];
        auth.last_sequence = Some(list.sequence);
        auth.last_issued_unix = Some(list.issued_at_unix);
        // Contactos primero: si falla la segunda escritura, la lista se puede
        // volver a aplicar (la secuencia aún no avanzó).
        self.commit(Some(contacts), Some(file))?;
        Ok(ListImport {
            issuer,
            issued_at_unix: list.issued_at_unix,
            sequence: list.sequence,
            newly_revoked,
            unknown_entries,
        })
    }

    /// Antigüedad de la información de revocación (ST-14): la de la lista
    /// más reciente de cualquier autoridad activa.
    pub fn revocation_freshness(&self, now: u64) -> RevocationFreshness {
        let active: Vec<&Authority> = self
            .file
            .revocation
            .authorities
            .iter()
            .filter(|a| {
                a.fingerprint()
                    .ok()
                    .and_then(|fp| self.trust_of(&fp))
                    .is_some_and(|t| t.is_active())
            })
            .collect();
        if active.is_empty() {
            return RevocationFreshness::NotConfigured;
        }
        let newest = active.iter().filter_map(|a| a.last_issued_unix).max();
        match newest {
            Some(t) => {
                let age = now.saturating_sub(t);
                if age > self.revocation_warn_age_secs() {
                    RevocationFreshness::Stale {
                        issued_at_unix: Some(t),
                        blocked: age > self.revocation_block_age_secs(),
                    }
                } else {
                    RevocationFreshness::Fresh {
                        issued_at_unix: t,
                        age_secs: age,
                    }
                }
            }
            None => {
                let since = active.iter().map(|a| a.added_unix).min().unwrap_or(0);
                RevocationFreshness::Stale {
                    issued_at_unix: None,
                    blocked: now.saturating_sub(since) > self.revocation_block_age_secs(),
                }
            }
        }
    }

    // ---- copia de seguridad (RF-16, CU-15) -----------------------------

    /// Serializa una copia de seguridad. Las claves privadas siguen selladas
    /// y la KEK del almacén, envuelta por las credenciales de las cuentas: la
    /// copia sin una credencial no permite descifrar. Exige haber
    /// autenticado (`Unlocked`). De una identidad en un token solo lleva su
    /// parte pública: sin el token, la copia no la recupera.
    pub fn export_backup(&self, _proof: &Unlocked, now: u64) -> Result<String> {
        crypton_storage::to_json_pretty(&BackupFile {
            format: BACKUP_FORMAT,
            created_unix: now,
            keystore: &self.file,
            contacts: &self.contacts,
        })
    }

    /// Comprueba una copia de seguridad sin restaurarla (HU-11): formato,
    /// documentos y revocaciones firmados, que la cuenta `account` (o la
    /// única, si hay una) la abre y que todas las claves privadas se pueden
    /// desellar. Las que están en un token solo se cuentan
    /// ([`BackupSummary::on_token`]).
    pub fn verify_backup(
        backup_json: &str,
        account: Option<&str>,
        credential: &Credential,
        key_file: Option<&KeyFile>,
    ) -> Result<BackupSummary> {
        let b = parse_backup(backup_json)?;
        let access = open_backup_account(&b.keystore, account, credential, key_file)?;
        let keys = access.keys()?;
        let mut on_token = 0;
        for id in &b.keystore.identities {
            match &id.custody {
                Custody::Sealed(blob) => {
                    unseal_identity(&keys.kek, &id.document.fingerprint()?, blob)?;
                }
                Custody::Token(_) => on_token += 1,
            }
        }
        Ok(BackupSummary {
            created_unix: b.created_unix,
            profile: b.keystore.profile,
            accounts: b.keystore.accounts.len(),
            identities: b.keystore.identities.len(),
            active_identities: b
                .keystore
                .identities
                .iter()
                .filter(|i| i.trust.is_active())
                .count(),
            contacts: b.contacts.contacts.len(),
            on_token,
        })
    }

    /// Restaura una copia en un directorio sin almacén. Exige la credencial
    /// de una cuenta de administrador de la copia.
    pub fn restore_backup(
        home: &Path,
        backup_json: &str,
        account: Option<&str>,
        credential: &Credential,
        key_file: Option<&KeyFile>,
    ) -> Result<Self> {
        if Self::exists(home) {
            return Err(Error::KeystoreExists(home.display().to_string()));
        }
        let b = parse_backup(backup_json)?;
        let access = open_backup_account(&b.keystore, account, credential, key_file)?;
        if access.role != Role::Admin {
            return Err(Error::Forbidden {
                account: access.account,
                role: access.role.to_string(),
                operation: "restaurar una copia de seguridad".into(),
            });
        }
        ensure_private_dir(home)?;
        let mut ks = Self {
            home: home.to_path_buf(),
            seen: Seen::default(),
            file: b.keystore,
            contacts: b.contacts,
            key_file: key_file.cloned(),
            tokens: vec![],
        };
        ks.save_new()?;
        Ok(ks)
    }
}

/// Lo que cambia de una cuenta al renovar la clave del almacén.
#[derive(Debug)]
pub struct AccessChange<'a> {
    /// La que tendrá la cuenta: la misma, si no se cambia.
    pub credential: &'a Credential,
    /// Con una credencial nueva, sus parámetros.
    pub params: Option<Argon2Params>,
    /// `Some(None)` quita el archivo de clave.
    pub key_file: Option<Option<&'a KeyFile>>,
    /// Otra cuenta que se elimina a la vez.
    pub remove: Option<&'a str>,
}

impl<'a> AccessChange<'a> {
    pub fn none(credential: &'a Credential) -> Self {
        Self {
            credential,
            params: None,
            key_file: None,
            remove: None,
        }
    }
}

/// Resultado de [`Keystore::renew_master`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Renewal {
    Renewed,
    /// Otras cuentas usan la misma clave.
    Shared,
    /// La cuenta no tiene acceso a la clave.
    NotNeeded,
}

/// Con qué etiqueta se guardó un registro de `mensajes/`, según su contenido.
pub type LabelOf<'a> = &'a dyn Fn(&[u8]) -> Option<Vec<u8>>;

/// Identifica las cuentas y, con ellas, la clave del almacén que envuelven.
fn accounts_tag(accounts: &[Account]) -> Result<[u8; 32]> {
    let json = serde_json::to_vec(accounts).map_err(|e| Error::Corrupt(e.to_string()))?;
    Ok(hash::sha256(&json))
}

/// Las cuentas que hay ahora en disco.
fn disk_accounts_tag(home: &Path) -> Result<[u8; 32]> {
    let any: AnyKeystore = read_json(&home.join(KEYSTORE_FILE))?;
    accounts_tag(&any.accounts())
}

/// Resumen de una copia de seguridad comprobada.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupSummary {
    pub created_unix: u64,
    pub profile: Profile,
    pub accounts: usize,
    pub identities: usize,
    pub active_identities: usize,
    pub contacts: usize,
    /// Identidades cuya clave está en un token y, por tanto, no en la copia.
    pub on_token: usize,
}

fn check_credential_policy(credential: &Credential) -> Result<()> {
    if credential.expose().chars().count() < crypton_types::MIN_CREDENTIAL_LEN {
        return Err(Error::Policy(format!(
            "la credencial debe tener al menos {} caracteres",
            crypton_types::MIN_CREDENTIAL_LEN
        )));
    }
    credential_check::check(credential.expose())
        .map(|_| ())
        .map_err(|why| Error::Policy(format!("credencial rechazada: {why}")))
}

fn corrupt_sealed(e: Error) -> Error {
    match e {
        Error::IntegrityFailure => Error::Corrupt("claves selladas alteradas".into()),
        other => other,
    }
}

fn unseal_identity(
    kek: &Secret<[u8; 32]>,
    fp: &Fingerprint,
    sealed: &SealedBlob,
) -> Result<IdentityKeys> {
    let mut bytes = unseal(kek.expose(), &identity_aad(fp), sealed).map_err(corrupt_sealed)?;
    let keys = IdentityKeys::from_secret_bytes(bytes.expose())?;
    bytes.expose_mut().zeroize();
    if keys.fingerprint() != *fp {
        return Err(Error::Corrupt(
            "las claves selladas no corresponden a la identidad".into(),
        ));
    }
    Ok(keys)
}

struct ParsedBackup {
    created_unix: u64,
    keystore: KeystoreFile,
    contacts: ContactsFile,
}

fn parse_backup(backup_json: &str) -> Result<ParsedBackup> {
    let b: BackupFileIn = crypton_storage::read_json_str(backup_json, "copia de seguridad")?;
    if b.format != BACKUP_FORMAT {
        return Err(Error::InvalidDocument(format!(
            "formato de copia «{}» no soportado",
            b.format
        )));
    }
    let keystore = b.keystore.into_current()?;
    if b.contacts.format != CONTACTS_FORMAT {
        return Err(Error::InvalidDocument(
            "formato de contactos no soportado".into(),
        ));
    }
    Ok(ParsedBackup {
        created_unix: b.created_unix,
        keystore,
        contacts: b.contacts,
    })
}

fn open_backup_account(
    file: &KeystoreFile,
    account: Option<&str>,
    credential: &Credential,
    key_file: Option<&KeyFile>,
) -> Result<Access> {
    let name = match (account, file.accounts.as_slice()) {
        (Some(a), _) => a.to_owned(),
        (None, [one]) => one.name.clone(),
        (None, _) => {
            return Err(Error::Policy(
                "la copia tiene varias cuentas: indica con cuál abrirla".into(),
            ))
        }
    };
    file.open_account(&name, credential, key_file)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cred(s: &str) -> Credential {
        Credential::new(s.to_owned())
    }

    #[test]
    fn a_stale_copy_never_overwrites_changes_of_another_process() {
        let d = tempfile::tempdir().unwrap();
        let c = cred("una-credencial-larga");
        let mut a = Keystore::create(d.path(), Profile::Minimal, &c).unwrap();
        let mut b = Keystore::open(d.path()).unwrap();
        let keys = a.unlock(&c).unwrap();
        a.create_identity(&keys, "Ana", 1).unwrap();

        // `b` leyó antes: ni identidades ni contactos se escriben encima.
        assert!(b.may_have_changed());
        assert!(matches!(
            b.create_identity(&keys, "Luis", 1),
            Err(Error::ChangedElsewhere)
        ));
        assert!(matches!(
            b.commit_contacts(ContactsFile::default()),
            Err(Error::ChangedElsewhere)
        ));
        assert!(b.identities().is_empty(), "no adopta lo que no guardó");
        assert!(b.refresh().unwrap());
        assert!(!b.refresh().unwrap() && !b.may_have_changed());
        b.create_identity(&keys, "Luis", 1).unwrap();
        assert_eq!(Keystore::open(d.path()).unwrap().identities().len(), 2);

        // Si el almacén desaparece, no se recrea a partir de la memoria.
        std::fs::remove_file(d.path().join(KEYSTORE_FILE)).unwrap();
        assert!(matches!(
            b.create_identity(&keys, "Eva", 1),
            Err(Error::ChangedElsewhere)
        ));
        assert!(matches!(b.refresh(), Err(Error::KeystoreNotFound(_))));
    }

    #[test]
    fn concurrent_writers_lose_nothing() {
        let d = tempfile::tempdir().unwrap();
        let c = cred("una-credencial-larga");
        let ks = Keystore::create(d.path(), Profile::Minimal, &c).unwrap();
        let keys = ks.unlock(&c).unwrap();
        std::thread::scope(|s| {
            for t in 0..4 {
                let (keys, home) = (&keys, d.path());
                s.spawn(move || {
                    let mut ks = Keystore::open(home).unwrap();
                    for n in 0..5 {
                        loop {
                            match ks.create_identity(keys, &format!("id-{t}-{n}"), 1) {
                                Ok(_) => break,
                                Err(Error::ChangedElsewhere) => {
                                    ks.refresh().unwrap();
                                }
                                Err(e) => panic!("{e}"),
                            }
                        }
                    }
                });
            }
        });
        assert_eq!(Keystore::open(d.path()).unwrap().identities().len(), 20);
    }

    #[test]
    fn create_unlock_and_reject_wrong_credential() {
        let d = tempfile::tempdir().unwrap();
        let ks = Keystore::create(d.path(), Profile::Minimal, &cred("correcta-123")).unwrap();
        assert!(ks.unlock(&cred("correcta-123")).is_ok());
        assert!(matches!(
            ks.unlock(&cred("incorrecta")),
            Err(Error::AuthenticationFailed)
        ));
        assert!(matches!(
            Keystore::create(d.path(), Profile::Minimal, &cred("otra-credencial")),
            Err(Error::KeystoreExists(_))
        ));
        let a = ks.unlock_account("ADMIN", &cred("correcta-123")).unwrap();
        assert_eq!((a.account.as_str(), a.role), ("admin", Role::Admin));
    }

    #[test]
    fn accounts_share_master_except_operator() {
        let d = tempfile::tempdir().unwrap();
        let c = cred("admin-credencial");
        let mut ks = Keystore::create(d.path(), Profile::Minimal, &c).unwrap();
        let u = ks.unlock(&c).unwrap();
        let fp = ks.create_identity(&u, "Ana", 1).unwrap().fingerprint();
        ks.add_account(Some(&u), "ana", Role::User, &cred("usuario-cred"), 2)
            .unwrap();
        ks.add_account(None, "ops", Role::Operator, &cred("operador-cred"), 2)
            .unwrap();
        assert!(ks
            .add_account(None, "otro", Role::User, &cred("usuario-cred"), 2)
            .is_err());
        assert!(ks
            .add_account(Some(&u), "Ana", Role::User, &cred("usuario-cred"), 2)
            .is_err());
        assert!(ks.unlock(&c).is_err(), "ya no hay cuenta por defecto");

        let ks = Keystore::open(d.path()).unwrap();
        let user = ks.unlock_account("ana", &cred("usuario-cred")).unwrap();
        assert_eq!(user.role, Role::User);
        assert_eq!(
            ks.identity_keys(user.keys().unwrap(), &fp)
                .unwrap()
                .fingerprint(),
            fp
        );
        let op = ks.unlock_account("ops", &cred("operador-cred")).unwrap();
        assert_eq!(op.role, Role::Operator);
        assert!(matches!(op.keys(), Err(Error::Forbidden { .. })));
        assert!(matches!(
            ks.unlock_account("ana", &cred("operador-cred")),
            Err(Error::AuthenticationFailed)
        ));
    }

    #[test]
    fn role_is_authenticated_with_the_account() {
        let d = tempfile::tempdir().unwrap();
        let c = cred("admin-credencial");
        let mut ks = Keystore::create(d.path(), Profile::Minimal, &c).unwrap();
        let u = ks.unlock(&c).unwrap();
        ks.add_account(Some(&u), "ana", Role::User, &cred("usuario-cred"), 2)
            .unwrap();
        // Editar el rol en disco (usuario → administrador) rompe la cuenta.
        let p = d.path().join(KEYSTORE_FILE);
        let mut v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        v["accounts"][1]["role"] = "admin".into();
        std::fs::write(&p, v.to_string()).unwrap();
        let ks = Keystore::open(d.path()).unwrap();
        assert!(matches!(
            ks.unlock_account("ana", &cred("usuario-cred")),
            Err(Error::AuthenticationFailed)
        ));
    }

    /// Segundo factor (D-03 A): sin el archivo, la credencial no basta; con
    /// otro archivo, el fallo es el mismo que con una credencial errónea.
    #[test]
    fn key_file_is_a_second_factor() {
        let d = tempfile::tempdir().unwrap();
        let c = cred("admin-credencial");
        let mut ks = Keystore::create(d.path(), Profile::Minimal, &c).unwrap();
        let kf = KeyFile::generate().unwrap();
        let kf_path = d.path().join("fuera-del-usb.key");
        kf.write_new(&kf_path).unwrap();
        assert!(kf.write_new(&kf_path).is_err(), "no sobrescribe");
        assert!(!format!("{kf:?}").contains(&kf.to_text().expose()[20..30]));
        ks.set_account_key_file("admin", &c, Some(kf.clone()))
            .unwrap();
        let backup = ks.export_backup(&ks.unlock(&c).unwrap(), 1).unwrap();

        let mut ks = Keystore::open(d.path()).unwrap();
        assert!(ks.account("admin").unwrap().requires_key_file());
        assert!(matches!(
            ks.unlock_account("admin", &c),
            Err(Error::Policy(_))
        ));
        ks.set_key_file(Some(KeyFile::generate().unwrap()));
        assert!(matches!(
            ks.unlock_account("admin", &c),
            Err(Error::AuthenticationFailed)
        ));
        ks.set_key_file(Some(KeyFile::read(&kf_path).unwrap()));
        assert!(matches!(
            ks.unlock_account("admin", &cred("otra-credencial")),
            Err(Error::AuthenticationFailed)
        ));
        let access = ks.unlock_account("admin", &c).unwrap();

        // Cambiar la credencial conserva el factor.
        let c2 = cred("admin-credencial-2");
        ks.change_credential(&access, &c2, Profile::Minimal.argon2())
            .unwrap();
        let mut ks = Keystore::open(d.path()).unwrap();
        assert!(ks.unlock_account("admin", &c2).is_err());
        ks.set_key_file(Some(kf.clone()));
        ks.unlock_account("admin", &c2).unwrap();

        // La copia exige el archivo.
        assert!(Keystore::verify_backup(&backup, None, &c, None).is_err());
        Keystore::verify_backup(&backup, None, &c, Some(&kf)).unwrap();

        // Retirarlo.
        ks.set_account_key_file("admin", &c2, None).unwrap();
        let ks = Keystore::open(d.path()).unwrap();
        ks.unlock_account("admin", &c2).unwrap();

        // Formato.
        assert!(KeyFile::from_text("otra cosa").is_err());
        assert!(KeyFile::from_text(&format!("{KEY_FILE_FORMAT}\nabcd\n")).is_err());
    }

    #[test]
    fn last_admin_cannot_be_removed() {
        let d = tempfile::tempdir().unwrap();
        let c = cred("admin-credencial");
        let mut ks = Keystore::create(d.path(), Profile::Minimal, &c).unwrap();
        let u = ks.unlock(&c).unwrap();
        assert!(ks.remove_account("admin").is_err());
        ks.add_account(Some(&u), "jefa", Role::Admin, &cred("jefa-credencial"), 1)
            .unwrap();
        ks.remove_account("admin").unwrap();
        assert!(ks.remove_account("jefa").is_err());
        assert_eq!(ks.default_account().unwrap(), "jefa");
    }

    #[test]
    fn v0_keystore_opens_as_admin_and_upgrades_on_credential_change() {
        let d = tempfile::tempdir().unwrap();
        let c = cred("credencial-v0");
        // Construye un almacén v0 real: KEK = Argon2id(credencial) sella todo.
        let params = Profile::Minimal.argon2();
        let salt = [7u8; 16];
        let kek = kdf::argon2id(c.as_bytes(), &salt, &params).unwrap();
        let keys = IdentityKeys::generate_v0();
        let fp = keys.fingerprint();
        let doc = IdentityDocument::issue(&keys, "Ana", 1).unwrap();
        let v0 = serde_json::json!({
            "format": KEYSTORE_FORMAT_V0,
            "profile": "minimal",
            "kdf": {"algorithm": "argon2id", "params": params, "salt": hex::encode(salt)},
            "check": seal(kek.expose(), CHECK_AAD, CHECK_PLAINTEXT).unwrap(),
            "identities": [{
                "document": doc,
                "trust": {"state": "active"},
                "sealed_keys": seal(kek.expose(), &identity_aad(&fp), keys.to_secret_bytes().expose()).unwrap(),
            }],
        });
        std::fs::write(d.path().join(KEYSTORE_FILE), v0.to_string()).unwrap();
        std::fs::write(
            d.path().join(AUTH_STATE_FILE),
            r#"{"failed_attempts":2,"locked_until_unix":0}"#,
        )
        .unwrap();

        let mut ks = Keystore::open(d.path()).unwrap();
        assert_eq!(ks.auth_state("admin").unwrap().failed_attempts, 2);
        let access = ks.unlock_account("admin", &c).unwrap();
        assert_eq!(access.role, Role::Admin);
        assert_eq!(
            ks.identity_keys(access.keys().unwrap(), &fp)
                .unwrap()
                .fingerprint(),
            fp
        );
        let new = cred("credencial-nueva");
        ks.change_credential(&access, &new, Profile::Minimal.argon2())
            .unwrap();
        let reopened = Keystore::open(d.path()).unwrap();
        let disk = std::fs::read_to_string(d.path().join(KEYSTORE_FILE)).unwrap();
        assert!(disk.contains(KEYSTORE_FORMAT) && disk.contains("\"wrapped\""));
        let u = reopened.unlock(&new).unwrap();
        assert_eq!(reopened.identity_keys(&u, &fp).unwrap().fingerprint(), fp);
        assert!(reopened.unlock(&c).is_err());
    }

    #[test]
    fn change_credential_rewraps_master() {
        let d = tempfile::tempdir().unwrap();
        let old = cred("credencial-vieja");
        let new = cred("credencial-nueva");
        let mut ks = Keystore::create(d.path(), Profile::Minimal, &old).unwrap();
        let access = ks.unlock_account("admin", &old).unwrap();
        let fp = ks
            .create_identity(access.keys().unwrap(), "Ana", 1)
            .unwrap()
            .fingerprint();
        let backup = ks.export_backup(access.keys().unwrap(), 2).unwrap();
        let before = std::fs::read_to_string(d.path().join(KEYSTORE_FILE)).unwrap();

        assert!(matches!(
            ks.change_credential(&access, &cred("corta"), Profile::Minimal.argon2()),
            Err(Error::Policy(_))
        ));
        ks.change_credential(&access, &new, Profile::Minimal.argon2())
            .unwrap();

        let reopened = Keystore::open(d.path()).unwrap();
        assert!(matches!(
            reopened.unlock(&old),
            Err(Error::AuthenticationFailed)
        ));
        let u3 = reopened.unlock(&new).unwrap();
        assert_eq!(reopened.identity_keys(&u3, &fp).unwrap().fingerprint(), fp);
        assert_ne!(
            before,
            std::fs::read_to_string(d.path().join(KEYSTORE_FILE)).unwrap()
        );

        // La copia anterior sigue abriéndose con la credencial antigua.
        assert!(Keystore::verify_backup(&backup, None, &old, None).is_ok());
        assert!(Keystore::verify_backup(&backup, None, &new, None).is_err());
    }

    #[test]
    fn rotation_links_old_and_new() {
        let d = tempfile::tempdir().unwrap();
        let c = cred("correcta-123");
        let mut ks = Keystore::create(d.path(), Profile::Minimal, &c).unwrap();
        let u = ks.unlock(&c).unwrap();
        let old = ks.create_identity(&u, "Ana", 1).unwrap();
        let (new, rec) = ks
            .rotate_identity(&u, &old.fingerprint(), "Ana", 5)
            .unwrap();
        assert_eq!(rec.successor().unwrap(), Some(new.fingerprint()));
        rec.verify(&old).unwrap();
        let ids = Keystore::open(d.path()).unwrap().identities().to_vec();
        assert_eq!(ids.len(), 2);
        assert!(ids[0].trust.can_decrypt() && !ids[0].trust.is_active());
        assert!(ids[1].trust.is_active());
        assert!(ks
            .rotate_identity(&u, &old.fingerprint(), "Ana", 6)
            .is_err());
    }

    #[test]
    fn revocation_certificate_does_not_change_state() {
        let d = tempfile::tempdir().unwrap();
        let c = cred("correcta-123");
        let mut ks = Keystore::create(d.path(), Profile::Minimal, &c).unwrap();
        let u = ks.unlock(&c).unwrap();
        let p = ks.create_identity(&u, "Ana", 1).unwrap();
        let fp = p.fingerprint();
        let cert = ks
            .revocation_certificate(&u, &fp, RevocationReason::Compromised, 2)
            .unwrap();
        cert.verify(&p).unwrap();
        assert!(ks.identities()[0].trust.is_active());
        assert!(ks
            .revocation_certificate(&u, &fp, RevocationReason::Superseded, 2)
            .is_err());
        ks.apply_revocation(cert).unwrap();
        assert!(!ks.identities()[0].trust.can_decrypt());
    }

    #[test]
    fn verify_backup_detects_problems() {
        let d = tempfile::tempdir().unwrap();
        let c = cred("correcta-123");
        let mut ks = Keystore::create(d.path(), Profile::Minimal, &c).unwrap();
        let u = ks.unlock(&c).unwrap();
        ks.create_identity(&u, "Ana", 1).unwrap();
        let b = ks.export_backup(&u, 7).unwrap();
        let s = Keystore::verify_backup(&b, None, &c, None).unwrap();
        assert_eq!((s.identities, s.contacts, s.created_unix), (1, 0, 7));
        assert!(matches!(
            Keystore::verify_backup(&b, None, &cred("otra-credencial"), None),
            Err(Error::AuthenticationFailed)
        ));
        // Claves selladas alteradas: se detecta sin restaurar.
        let mut v: serde_json::Value = serde_json::from_str(&b).unwrap();
        let ct = v["keystore"]["identities"][0]["sealed_keys"]["ciphertext"]
            .as_str()
            .unwrap()
            .to_owned();
        let flipped = format!("{}{}", if &ct[..1] == "0" { "1" } else { "0" }, &ct[1..]);
        v["keystore"]["identities"][0]["sealed_keys"]["ciphertext"] = flipped.into();
        assert!(matches!(
            Keystore::verify_backup(&v.to_string(), None, &c, None),
            Err(Error::Corrupt(_))
        ));
        assert!(Keystore::verify_backup("{}", None, &c, None).is_err());
    }

    #[test]
    fn restore_requires_admin_account() {
        let d = tempfile::tempdir().unwrap();
        let c = cred("admin-credencial");
        let mut ks = Keystore::create(d.path(), Profile::Minimal, &c).unwrap();
        let u = ks.unlock(&c).unwrap();
        ks.add_account(Some(&u), "ana", Role::User, &cred("usuario-cred"), 1)
            .unwrap();
        let b = ks.export_backup(&u, 1).unwrap();
        let target = tempfile::tempdir().unwrap();
        let home = target.path().join("h");
        assert!(matches!(
            Keystore::restore_backup(&home, &b, None, &c, None),
            Err(Error::Policy(_))
        ));
        assert!(matches!(
            Keystore::restore_backup(&home, &b, Some("ana"), &cred("usuario-cred"), None),
            Err(Error::Forbidden { .. })
        ));
        assert!(!Keystore::exists(&home));
        Keystore::restore_backup(&home, &b, Some("admin"), &c, None).unwrap();
    }

    fn two_installations() -> (
        tempfile::TempDir,
        Keystore,
        Unlocked,
        Fingerprint,
        tempfile::TempDir,
        Keystore,
    ) {
        // A: autoridad con identidad propia. B: confía en A y conoce a Carol.
        let da = tempfile::tempdir().unwrap();
        let c = cred("admin-credencial");
        let mut a = Keystore::create(da.path(), Profile::Minimal, &c).unwrap();
        let ua = a.unlock(&c).unwrap();
        let auth = a
            .create_identity(&ua, "Autoridad", 1)
            .unwrap()
            .fingerprint();
        let db = tempfile::tempdir().unwrap();
        let b = Keystore::create(db.path(), Profile::Minimal, &c).unwrap();
        (da, a, ua, auth, db, b)
    }

    fn doc_of(ks: &Keystore, fp: &Fingerprint) -> IdentityDocument {
        ks.identities()
            .iter()
            .find(|i| i.document.fingerprint().unwrap() == *fp)
            .map(|i| i.document.clone())
            .unwrap()
    }

    #[test]
    fn revocation_list_flow_and_anti_rollback() {
        let (_da, mut a, ua, auth, _db, mut b) = two_installations();
        let carol = IdentityDocument::issue(&IdentityKeys::generate(), "Carol", 1).unwrap();
        let carol_fp = carol.fingerprint().unwrap();
        a.add_contact(carol.clone(), 2).unwrap();
        b.add_contact(carol, 2).unwrap();
        b.add_contact(doc_of(&a, &auth), 2).unwrap();

        // Sin autoridades: no se usan listas.
        assert_eq!(
            b.revocation_freshness(10),
            RevocationFreshness::NotConfigured
        );
        // Lista de un emisor que no es autoridad: rechazada.
        let l1 = a.issue_revocation_list(&ua, &auth, 100).unwrap();
        assert_eq!(l1.sequence, 1);
        assert!(b.import_revocation_list(&l1, 100).is_err());

        b.add_authority(&auth, 50).unwrap();
        assert_eq!(
            b.revocation_freshness(60),
            RevocationFreshness::Stale {
                issued_at_unix: None,
                blocked: false
            }
        );
        // Sin ninguna lista, el plazo de bloqueo cuenta desde que se añadió.
        let block = b.revocation_block_age_secs();
        assert!(!b.revocation_freshness(50 + block).is_blocked());
        assert!(b.revocation_freshness(51 + block).is_blocked());
        let r = b.import_revocation_list(&l1, 100).unwrap();
        assert!(r.newly_revoked.is_empty());
        assert!(!b.revocation_freshness(200).is_stale());
        // Reaplicar la misma lista: sin cambios.
        b.import_revocation_list(&l1, 101).unwrap();

        // El administrador de A revoca a Carol y emite la lista 2.
        a.revoke_contact(&carol_fp, RevocationReason::Compromised, "admin", 150)
            .unwrap();
        let l2 = a.issue_revocation_list(&ua, &auth, 200).unwrap();
        assert_eq!((l2.sequence, l2.entries.len()), (2, 1));
        let r = b.import_revocation_list(&l2, 200).unwrap();
        assert_eq!(r.newly_revoked, vec![carol_fp]);
        let c = b
            .contacts()
            .iter()
            .find(|c| c.document.fingerprint().unwrap() == carol_fp)
            .unwrap();
        assert!(!c.trust.is_active());
        assert_eq!(
            c.revoked_by,
            Some(RevokedBy::Authority {
                fingerprint: auth.to_hex()
            })
        );

        // Volver a una lista anterior: rechazado (anti-rollback).
        assert!(b.import_revocation_list(&l1, 300).is_err());

        // D-11: aviso a partir de 7 días y bloqueo a partir de 30.
        let (warn, block) = (b.revocation_warn_age_secs(), b.revocation_block_age_secs());
        assert_eq!(
            (warn, block),
            (7 * crypton_types::DAY_SECS, 30 * crypton_types::DAY_SECS)
        );
        assert!(!b.revocation_freshness(200 + warn).is_stale());
        let f = b.revocation_freshness(201 + warn);
        assert!(f.is_stale() && !f.is_blocked());
        assert!(!b.revocation_freshness(200 + block).is_blocked());
        assert!(b.revocation_freshness(201 + block).is_blocked());

        b.set_revocation_policy(Some(Some(50)), Some(Some(60)))
            .unwrap();
        // Bloquear antes de avisar, o plazos a cero: rechazado.
        assert!(b.set_revocation_policy(None, Some(Some(49))).is_err());
        assert!(b.set_revocation_policy(Some(Some(61)), None).is_err());
        assert!(b.set_revocation_policy(Some(Some(0)), None).is_err());
        let mut reopened = Keystore::open(b.home()).unwrap();
        assert!(!reopened.revocation_freshness(260).is_blocked());
        assert!(reopened.revocation_freshness(261).is_blocked());

        // Almacén anterior con la acción «reject»: se bloquea al superar el
        // plazo de aviso, hasta que se fije otro.
        reopened.file.revocation.block_age_secs = None;
        reopened.file.revocation.on_stale = Some("reject".into());
        assert!(reopened.revocation_freshness(251).is_blocked());
        reopened.file.revocation.on_stale = Some("warn".into());
        assert!(!reopened.revocation_freshness(251).is_blocked());
        reopened
            .set_revocation_policy(Some(None), Some(None))
            .unwrap();
        assert_eq!(
            reopened.revocation_block_age_secs(),
            30 * crypton_types::DAY_SECS
        );

        // Fechada en el futuro: rechazada.
        let l3 = a
            .issue_revocation_list(&ua, &auth, 200 + 10 * MAX_CLOCK_SKEW_SECS)
            .unwrap();
        assert!(b.import_revocation_list(&l3, 300).is_err());
    }

    /// Una autoridad revocada deja de contar, y una lista con fecha anterior a
    /// la aplicada no entra aunque su secuencia sea mayor.
    #[test]
    fn revoked_issuers_and_backdated_lists_are_rejected() {
        let (_da, mut a, ua, auth, _db, mut b) = two_installations();
        b.add_contact(doc_of(&a, &auth), 2).unwrap();
        b.add_authority(&auth, 2).unwrap();
        let l1 = a.issue_revocation_list(&ua, &auth, 500).unwrap();
        b.import_revocation_list(&l1, 500).unwrap();

        let keys = a.identity_keys(&ua, &auth).unwrap();
        let signed = |at, seq| RevocationList::issue(keys.as_ref(), at, seq, vec![]).unwrap();
        for (at, seq, why) in [
            (499, 2, "fecha anterior"),
            (501, 1, "misma secuencia con otra fecha"),
            (600, 0, "secuencia anterior"),
        ] {
            let r = b.import_revocation_list(&signed(at, seq), 600);
            assert!(matches!(r, Err(Error::InvalidDocument(_))), "{why}: {r:?}");
        }

        // Su propia revocación llega a B: ni una lista nueva y bien firmada vale.
        let l2 = signed(600, 2);
        b.revoke_contact(&auth, RevocationReason::Compromised, "admin", 550)
            .unwrap();
        let r = b.import_revocation_list(&l2, 600);
        assert!(matches!(r, Err(Error::IdentityRevoked(_))), "{r:?}");

        // Y quien la ha revocado en su almacén tampoco puede emitir con ella.
        a.revoke_identity(&ua, &auth, RevocationReason::Compromised, 550)
            .unwrap();
        let r = a.issue_revocation_list(&ua, &auth, 600);
        assert!(matches!(r, Err(Error::IdentityRevoked(_))), "{:?}", r.err());
    }

    /// La lista alcanza también a las identidades propias, y cuenta las que
    /// esta instalación no conoce.
    #[test]
    fn a_list_revokes_own_identities_and_counts_unknown_ones() {
        let (_da, mut a, ua, auth, db, mut b) = two_installations();
        let c = cred("admin-credencial");
        let ub = b.unlock(&c).unwrap();
        let bob = b.create_identity(&ub, "Bob", 1).unwrap().fingerprint();
        let carol = IdentityDocument::issue(&IdentityKeys::generate(), "Carol", 1).unwrap();
        let carol_fp = carol.fingerprint().unwrap();
        a.add_contact(doc_of(&b, &bob), 2).unwrap();
        a.add_contact(carol, 2).unwrap();
        b.add_contact(doc_of(&a, &auth), 2).unwrap();
        b.add_authority(&auth, 2).unwrap();
        for fp in [bob, carol_fp] {
            a.revoke_contact(&fp, RevocationReason::Compromised, "admin", 50)
                .unwrap();
        }
        let list = a.issue_revocation_list(&ua, &auth, 100).unwrap();
        let r = b.import_revocation_list(&list, 100).unwrap();
        assert_eq!((r.newly_revoked, r.unknown_entries), (vec![bob], 1));

        // Sigue revocada al volver a abrir el almacén.
        let b = Keystore::open(db.path()).unwrap();
        let id = &b.identities()[0];
        assert!(!id.trust.is_active() && !id.trust.can_decrypt());
        assert_eq!(
            id.revoked_by,
            Some(RevokedBy::Authority {
                fingerprint: auth.to_hex()
            })
        );
    }

    #[test]
    fn printing_open_material_never_shows_it() {
        let (_da, _a, ua, _auth, _db, _b) = two_installations();
        assert_eq!(format!("{ua:?}"), "Unlocked([REDACTED])");
    }

    /// Un almacén cambiado a mano no se abre: ni sin administrador, ni con
    /// cuentas repetidas, ni con protecciones que no se entienden.
    #[test]
    fn tampered_keystores_are_not_opened() {
        let d = tempfile::tempdir().unwrap();
        let c = cred("admin-credencial");
        let mut ks = Keystore::create(d.path(), Profile::Minimal, &c).unwrap();
        let u = ks.unlock(&c).unwrap();
        ks.add_account(Some(&u), "ana", Role::User, &cred("usuario-cred"), 2)
            .unwrap();
        let p = d.path().join(KEYSTORE_FILE);
        let good: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();

        type Change = fn(&mut serde_json::Value);
        let changes: [(&str, Change); 7] = [
            ("formato", |v| v["format"] = "otro".into()),
            ("sin administrador", |v| {
                v["accounts"][0]["role"] = "user".into();
            }),
            ("cuenta repetida", |v| {
                v["accounts"][1]["name"] = "ADMIN".into()
            }),
            ("nombre no válido", |v| {
                v["accounts"][1]["name"] = "a/b".into()
            }),
            ("derivación", |v| {
                v["accounts"][1]["kdf"]["algorithm"] = "md5".into();
            }),
            ("segundo factor", |v| {
                v["accounts"][1]["factor"] = "huella".into();
            }),
            ("operador con claves", |v| {
                v["accounts"][1]["role"] = "operator".into();
            }),
        ];
        for (what, change) in changes {
            let mut v = good.clone();
            change(&mut v);
            assert_ne!(v, good, "{what}");
            std::fs::write(&p, v.to_string()).unwrap();
            let r = Keystore::open(d.path());
            assert!(matches!(r, Err(Error::Corrupt(_))), "{what}: {:?}", r.err());
        }
        std::fs::write(&p, good.to_string()).unwrap();
        Keystore::open(d.path()).unwrap();
    }

    #[test]
    fn authority_must_be_known_active_and_kept() {
        let (_da, a, _ua, auth, _db, mut b) = two_installations();
        assert!(b.add_authority(&auth, 1).is_err(), "desconocida");
        b.add_contact(doc_of(&a, &auth), 1).unwrap();
        b.add_authority(&auth, 1).unwrap();
        assert!(b.add_authority(&auth, 1).is_err(), "repetida");
        assert!(b.remove_contact(&auth).is_err(), "es autoridad");
        b.remove_authority(&auth).unwrap();
        assert!(b.remove_authority(&auth).is_err(), "ya no lo es");
        b.remove_contact(&auth).unwrap();
    }

    #[test]
    fn short_credential_rejected() {
        let d = tempfile::tempdir().unwrap();
        assert!(matches!(
            Keystore::create(d.path(), Profile::Minimal, &cred("corta")),
            Err(Error::Policy(_))
        ));
    }

    #[test]
    fn account_names_validated() {
        assert!(validate_account_name("ana.lopez-2").is_ok());
        assert!(validate_account_name("").is_err());
        assert!(validate_account_name("ana lópez").is_err());
        assert!(validate_account_name(&"a".repeat(33)).is_err());
    }

    #[test]
    fn rotating_a_v0_identity_gives_a_hybrid_successor() {
        let d = tempfile::tempdir().unwrap();
        let c = cred("almendra-renovada-1");
        let mut ks = Keystore::create(d.path(), Profile::Minimal, &c).unwrap();
        let access = ks.unlock_account("admin", &c).unwrap();
        let u = access.keys().unwrap();
        // Sustituye la identidad recién creada por una v0 sellada igual.
        ks.create_identity(u, "Ana", 1).unwrap();
        let old = IdentityKeys::generate_v0();
        let old_fp = old.fingerprint();
        let mut file = ks.file.clone();
        file.identities[0].document = IdentityDocument::issue(&old, "Ana", 1).unwrap();
        file.identities[0].custody = Custody::Sealed(
            seal(
                u.kek.expose(),
                &identity_aad(&old_fp),
                old.to_secret_bytes().expose(),
            )
            .unwrap(),
        );
        ks.commit_file(file).unwrap();

        let mut ks = Keystore::open(d.path()).unwrap();
        assert!(ks.identity_keys(u, &old_fp).unwrap().xwing().is_none());
        let (new, record) = ks.rotate_identity(u, &old_fp, "Ana", 2).unwrap();
        assert!(new.xwing_public.is_some());
        assert_eq!(record.successor().unwrap(), Some(new.fingerprint()));
        // La antigua sigue descifrando lo suyo.
        assert!(ks.identity_keys(u, &old_fp).is_ok());
    }

    #[test]
    fn identity_persisted_sealed() {
        let d = tempfile::tempdir().unwrap();
        let c = cred("correcta-123");
        let mut ks = Keystore::create(d.path(), Profile::Minimal, &c).unwrap();
        let u = ks.unlock(&c).unwrap();
        let p = ks.create_identity(&u, "Ana", 10).unwrap();
        let fp = p.fingerprint();

        let ks2 = Keystore::open(d.path()).unwrap();
        let u2 = ks2.unlock(&c).unwrap();
        assert_eq!(ks2.identity_keys(&u2, &fp).unwrap().fingerprint(), fp);

        let disk = std::fs::read_to_string(d.path().join(KEYSTORE_FILE)).unwrap();
        let Custody::Sealed(blob) = &ks2.identities()[0].custody else {
            panic!("sin token, las claves van selladas en el almacén");
        };
        let x = unseal_identity(&u2.kek, &fp, blob)
            .unwrap()
            .x25519
            .to_bytes();
        assert!(
            !disk.contains(&hex::encode(x.expose())),
            "clave privada en claro en disco"
        );
        assert!(
            !disk.contains(&hex::encode(u2.kek.expose())),
            "KEK del almacén en claro en disco"
        );
        // La forma en disco no cambia: las versiones anteriores la leen.
        let v: serde_json::Value = serde_json::from_str(&disk).unwrap();
        let id = v["identities"][0].as_object().unwrap();
        assert!(
            id["sealed_keys"]["nonce"].is_string() && id["sealed_keys"]["ciphertext"].is_string()
        );
        assert_eq!(id.len(), 3, "document, trust y sealed_keys");
    }

    /// La cuenta de operador no guarda claves: su credencial se comprueba con
    /// un texto conocido, y tiene que comprobarse de verdad.
    #[test]
    fn operator_credential_is_checked() {
        let d = tempfile::tempdir().unwrap();
        let c = cred("admin-credencial");
        let mut ks = Keystore::create(d.path(), Profile::Minimal, &c).unwrap();
        ks.add_account(None, "ops", Role::Operator, &cred("operador-cred"), 2)
            .unwrap();
        ks.unlock_account("ops", &cred("operador-cred")).unwrap();
        for bad in ["operador-cred2", "admin-credencial"] {
            assert!(matches!(
                ks.unlock_account("ops", &cred(bad)),
                Err(Error::AuthenticationFailed)
            ));
        }
        assert_eq!(
            ks.accounts()
                .iter()
                .map(|a| a.name.as_str())
                .collect::<Vec<_>>(),
            ["admin", "ops"]
        );
        // Bien sellado, pero con otro contenido.
        let blob = seal(&[1; 32], b"a", b"otra cosa").unwrap();
        assert!(matches!(
            check_blob(&[1; 32], b"a", &blob),
            Err(Error::AuthenticationFailed)
        ));
        let blob = seal(&[1; 32], b"a", CHECK_PLAINTEXT).unwrap();
        check_blob(&[1; 32], b"a", &blob).unwrap();
    }

    #[test]
    fn credential_length_has_an_exact_limit() {
        let too_short = |s: &str| {
            check_credential_policy(&cred(s)).is_err_and(|e| e.to_string().contains("al menos"))
        };
        for (s, short) in [("k7#Qz", true), ("k7#Qz2!", true), ("k7#Qz2!w", false)] {
            assert_eq!(too_short(s), short, "{s}");
        }
    }

    #[test]
    fn suggested_passphrases_are_random_words() {
        let a = suggest_passphrase().unwrap();
        let words: Vec<_> = a.expose().split(' ').collect();
        assert_eq!(words.len(), SUGGESTED_WORDS);
        assert!(words.iter().all(|w| WORDS.contains(w)));
        assert_ne!(a.expose(), suggest_passphrase().unwrap().expose());
        check_credential_policy(&cred(a.expose())).unwrap();
    }

    #[test]
    fn key_files_are_never_overwritten_nor_printed() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.key");
        let kf = KeyFile::generate().unwrap();
        kf.write_new(&p).unwrap();
        let before = std::fs::read(&p).unwrap();
        assert!(matches!(
            KeyFile::generate().unwrap().write_new(&p),
            Err(Error::OutputExists(_))
        ));
        assert_eq!(std::fs::read(&p).unwrap(), before);
        assert_eq!(format!("{kf:?}"), "KeyFile([REDACTED])");

        let c = cred("admin-credencial");
        let mut ks = Keystore::create(&d.path().join("h"), Profile::Minimal, &c).unwrap();
        assert!(!ks.has_key_file());
        ks.set_key_file(Some(kf));
        assert!(ks.has_key_file());
    }

    /// Un almacén que no se puede leer no es un almacén que falta.
    #[test]
    fn unreadable_is_not_missing() {
        let d = tempfile::tempdir().unwrap();
        assert!(read_opt(&d.path().join("no")).unwrap().is_none());
        assert!(matches!(read_opt(d.path()), Err(Error::Io(_))));
    }

    /// Lo que ata unas claves selladas a su identidad es parte del formato.
    #[test]
    fn sealed_keys_are_bound_to_their_identity() {
        let fp = Fingerprint::from_bytes([3; 32]);
        let aad = identity_aad(&fp);
        assert_eq!(
            aad,
            [&b"CRYPTON/v0/keystore/identity"[..], &[3; 32]].concat()
        );
        let blob = seal(&[1; 32], &aad, b"claves").unwrap();
        let other = identity_aad(&Fingerprint::from_bytes([4; 32]));
        assert!(unseal(&[1; 32], &other, &blob).is_err());
    }

    /// Los intentos fallidos sobreviven a cerrar el programa, cada cuenta los
    /// suyos.
    #[test]
    fn failed_attempts_are_kept_on_disk() {
        let d = tempfile::tempdir().unwrap();
        let c = cred("admin-credencial");
        let ks = Keystore::create(d.path(), Profile::Minimal, &c).unwrap();
        let st = |n| AuthState {
            failed_attempts: n,
            locked_until_unix: 100 * u64::from(n),
        };
        ks.save_auth_state("Admin", st(3)).unwrap();
        ks.save_auth_state("ana", st(1)).unwrap();
        let ks = Keystore::open(d.path()).unwrap();
        assert_eq!(ks.auth_state("admin").unwrap(), st(3));
        assert_eq!(ks.auth_state("ANA").unwrap(), st(1));
        ks.save_auth_state("admin", AuthState::default()).unwrap();
        assert_eq!(ks.auth_state("admin").unwrap(), AuthState::default());
        assert_eq!(ks.auth_state("ana").unwrap(), st(1));
    }

    #[test]
    fn token_serials_are_checked() {
        let longest = "a".repeat(MAX_TOKEN_SERIAL_LEN);
        for ok in ["1", "YK-5_c.nano:7", longest.as_str()] {
            validate_token_serial(ok).unwrap();
        }
        let long = "a".repeat(MAX_TOKEN_SERIAL_LEN + 1);
        for bad in ["", "a b", "a\n", "ñ", "a/b", "a\u{202e}b", long.as_str()] {
            let r = validate_token_serial(bad);
            assert!(matches!(r, Err(Error::Token(_))), "{bad:?}");
        }
    }

    /// Una identidad en un token: solo opera con ese token conectado, y no se
    /// aceptan otras claves en su lugar.
    #[test]
    fn token_identities_need_their_own_token() {
        use crypton_testkit::SimToken;
        let d = tempfile::tempdir().unwrap();
        let c = cred("admin-credencial");
        let mut ks = Keystore::create(d.path(), Profile::Minimal, &c).unwrap();
        let u = ks.unlock(&c).unwrap();
        let (one, two) = (SimToken::new("SIM-1"), SimToken::new("SIM-2"));
        assert!(ks.connect_token(Arc::new(SimToken::new("a b"))).is_err());
        ks.connect_token(Arc::new(two)).unwrap();
        assert!(matches!(
            ks.create_token_identity(&u, "SIM-1", "Ana", 1),
            Err(Error::Token(_))
        ));
        ks.connect_token(Arc::new(one.clone())).unwrap();
        let fp = ks
            .create_token_identity(&u, "SIM-1", "Ana", 1)
            .unwrap()
            .fingerprint();
        let sealed = ks.create_identity(&u, "Eva", 1).unwrap().fingerprint();
        let tokens: Vec<_> = ks.identities().iter().map(StoredIdentity::token).collect();
        assert_eq!(tokens, [Some("SIM-1"), None]);
        assert_eq!(ks.identity_keys(&u, &fp).unwrap().fingerprint(), fp);

        one.set_wrong_keys(true);
        assert!(matches!(ks.identity_keys(&u, &fp), Err(Error::Token(_))));
        one.set_wrong_keys(false);

        // Al retirarlo, solo deja de estar ese.
        ks.disconnect_token("SIM-1");
        assert!(matches!(ks.identity_keys(&u, &fp), Err(Error::Token(_))));
        assert!(ks.identity_keys(&u, &sealed).is_ok());
        ks.create_token_identity(&u, "SIM-2", "Luz", 1).unwrap();

        let b = ks.export_backup(&u, 7).unwrap();
        let s = Keystore::verify_backup(&b, None, &c, None).unwrap();
        assert_eq!((s.identities, s.on_token), (3, 2));
    }

    #[test]
    fn verified_contacts_stay_verified() {
        let (_da, a, _ua, auth, db, mut b) = two_installations();
        b.add_contact(doc_of(&a, &auth), 2).unwrap();
        let on_disk = || Keystore::open(db.path()).unwrap().contacts()[0].verified_unix;
        b.set_contact_verified(&auth, Some(9)).unwrap();
        assert_eq!(on_disk(), Some(9));
        b.set_contact_verified(&auth, None).unwrap();
        assert_eq!(on_disk(), None);

        // Una revocada no se puede dar por comprobada, pero sí desmarcar.
        b.set_contact_verified(&auth, Some(9)).unwrap();
        b.revoke_contact(&auth, RevocationReason::Compromised, "admin", 10)
            .unwrap();
        assert!(matches!(
            b.set_contact_verified(&auth, Some(11)),
            Err(Error::IdentityRevoked(_))
        ));
        b.set_contact_verified(&auth, None).unwrap();
        assert_eq!(on_disk(), None);
    }

    #[test]
    fn an_identity_change_can_be_repeated_but_not_revive_a_revoked_one() {
        let (_da, mut a, ua, old, _db, mut b) = two_installations();
        let dc = tempfile::tempdir().unwrap();
        let mut c =
            Keystore::create(dc.path(), Profile::Minimal, &cred("otra-credencial")).unwrap();
        for ks in [&mut b, &mut c] {
            ks.add_contact(doc_of(&a, &old), 2).unwrap();
        }
        let new = a.rotate_identity(&ua, &old, "Ana", 5).unwrap().0;
        let json = serde_json::to_string(&a.identity_change(&old).unwrap()).unwrap();
        let received = || match ReceivedIdentity::parse(&json).unwrap() {
            ReceivedIdentity::Change(c) => *c,
            other => panic!("{other:?}"),
        };
        let doc = serde_json::to_string(&doc_of(&a, &old)).unwrap();
        assert!(matches!(
            ReceivedIdentity::parse(&doc).unwrap(),
            ReceivedIdentity::Document(_)
        ));
        for _ in 0..2 {
            let r = b.apply_identity_change(received(), 6).unwrap();
            assert_eq!(r, (old, new.fingerprint()));
            assert_eq!(b.contacts().len(), 2);
        }
        c.revoke_contact(&old, RevocationReason::Compromised, "admin", 5)
            .unwrap();
        assert!(matches!(
            c.apply_identity_change(received(), 6),
            Err(Error::IdentityRevoked(_))
        ));
        assert_eq!(c.contacts().len(), 1);
    }

    /// Límites exactos: reloj adelantado, plazos iguales y autoridad revocada.
    #[test]
    fn revocation_limits_are_exact() {
        assert_eq!(MAX_CLOCK_SKEW_SECS, 86_400);
        let (_da, mut a, ua, auth, _db, mut b) = two_installations();
        b.add_contact(doc_of(&a, &auth), 2).unwrap();
        b.add_authority(&auth, 2).unwrap();
        let l = a
            .issue_revocation_list(&ua, &auth, 500 + MAX_CLOCK_SKEW_SECS)
            .unwrap();
        assert!(b.import_revocation_list(&l, 499).is_err());
        b.import_revocation_list(&l, 500).unwrap();

        b.set_revocation_policy(Some(Some(50)), Some(Some(50)))
            .unwrap();
        let p = b.revocation_policy();
        assert_eq!(
            (p.warn_age_secs, p.block_age_secs, p.authorities.len()),
            (Some(50), Some(50), 1)
        );

        b.remove_authority(&auth).unwrap();
        b.revoke_contact(&auth, RevocationReason::Compromised, "admin", 3)
            .unwrap();
        assert!(matches!(
            b.add_authority(&auth, 4),
            Err(Error::IdentityRevoked(_))
        ));
    }

    /// Una lista no reescribe por qué ni quién revocó lo que ya estaba revocado.
    #[test]
    fn a_list_keeps_earlier_revocations() {
        let (_da, mut a, ua, auth, _db, mut b) = two_installations();
        let carol = IdentityDocument::issue(&IdentityKeys::generate(), "Carol", 1).unwrap();
        let fp = carol.fingerprint().unwrap();
        a.add_contact(carol.clone(), 2).unwrap();
        b.add_contact(carol, 2).unwrap();
        b.add_contact(doc_of(&a, &auth), 2).unwrap();
        b.add_authority(&auth, 2).unwrap();
        b.revoke_contact(&fp, RevocationReason::Compromised, "admin", 30)
            .unwrap();
        a.revoke_contact(&fp, RevocationReason::Compromised, "admin", 50)
            .unwrap();
        let state = |ks: &Keystore| {
            let c = ks.contacts().iter().find(|c| !c.trust.is_active()).unwrap();
            (c.trust, c.revoked_by.clone())
        };
        let before = state(&b);
        let list = a.issue_revocation_list(&ua, &auth, 100).unwrap();
        let r = b.import_revocation_list(&list, 100).unwrap();
        assert_eq!((r.newly_revoked.len(), r.unknown_entries), (0, 0));
        assert_eq!(state(&b), before);
    }

    #[test]
    fn renewal_works_with_a_v0_keystore_and_a_token() {
        use crypton_testkit::SimToken;
        let d = tempfile::tempdir().unwrap();
        let c = cred("credencial-v0");
        let params = Profile::Minimal.argon2();
        let salt = [7u8; 16];
        let kek = kdf::argon2id(c.as_bytes(), &salt, &params).unwrap();
        let keys = IdentityKeys::generate_v0();
        let fp = keys.fingerprint();
        let doc = IdentityDocument::issue(&keys, "Ana", 1).unwrap();
        let v0 = serde_json::json!({
            "format": KEYSTORE_FORMAT_V0, "profile": "minimal",
            "kdf": {"algorithm": "argon2id", "params": params, "salt": hex::encode(salt)},
            "check": seal(kek.expose(), CHECK_AAD, CHECK_PLAINTEXT).unwrap(),
            "identities": [{"document": doc, "trust": {"state": "active"},
                "sealed_keys": seal(kek.expose(), &identity_aad(&fp), keys.to_secret_bytes().expose()).unwrap()}],
        });
        std::fs::write(d.path().join(KEYSTORE_FILE), v0.to_string()).unwrap();
        let mut ks = Keystore::open(d.path()).unwrap();
        let access = ks.unlock_account("admin", &c).unwrap();
        // Una conversación guardada con la clave del v0.
        let old = ks.messages(access.keys().unwrap()).unwrap();
        old.commit(&old.name_for(b"x"), None, b"uno", &[], &Default::default())
            .unwrap();
        // Una identidad en un token, que no debe tocarse ni hacer falta.
        ks.connect_token(Arc::new(SimToken::new("SIM-1"))).unwrap();
        let t = ks
            .create_token_identity(access.keys().unwrap(), "SIM-1", "Tok", 1)
            .unwrap()
            .fingerprint();
        ks.disconnect_token("SIM-1");
        let new = cred("credencial-nueva");
        let label = |_: &[u8]| Some(b"x".to_vec());
        assert_eq!(
            ks.renew_master(
                &access,
                AccessChange {
                    params: Some(params),
                    ..AccessChange::none(&new)
                },
                &label
            )
            .unwrap(),
            Renewal::Renewed
        );
        let ks = Keystore::open(d.path()).unwrap();
        let u = ks.unlock(&new).unwrap();
        assert_ne!(u.kek.expose(), kek.expose(), "clave nueva");
        assert_eq!(ks.identity_keys(&u, &fp).unwrap().fingerprint(), fp);
        assert!(ks
            .identities()
            .iter()
            .any(|i| i.token() == Some("SIM-1") && i.document.fingerprint().unwrap() == t));
        let s = ks.messages(&u).unwrap();
        assert_eq!(
            s.load(&s.name_for(b"x"))
                .unwrap()
                .unwrap()
                .data
                .expose()
                .as_slice(),
            b"uno"
        );
        // Nada en disco se abre ya con la clave antigua.
        for i in ks.identities() {
            if let Custody::Sealed(b) = &i.custody {
                assert!(unseal(
                    kek.expose(),
                    &identity_aad(&i.document.fingerprint().unwrap()),
                    b
                )
                .is_err());
            }
        }
        assert!(ks
            .messages(&Unlocked {
                kek: Secret::new(*kek.expose())
            })
            .unwrap()
            .load_all()
            .unwrap()
            .0
            .is_empty());
    }
}
