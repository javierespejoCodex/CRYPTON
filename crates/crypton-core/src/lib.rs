//! Núcleo de CRYPTON: orquesta los casos de uso sobre los módulos inferiores.
//!
//! No contiene interfaz ni primitivas: combina formato, keystore,
//! autenticación, identidad y almacenamiento. Toda operación que usa claves
//! incluye CU-07 (autenticar y autorizar según el rol de la cuenta) y deja un
//! evento sin secretos (RF-09).

mod messages;

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crypton_auth::{LockoutPolicy, Operation};
use crypton_format::{
    DecryptionKey, EncryptOptions, RecipientKey, Signer, SignerPublic, WriteFormat,
};
use crypton_identity::{
    fingerprint_of, IdentityDocument, KeyToken, PrivateIdentity, RevocationList, RevocationRecord,
};
use crypton_keystore::{Access, AccessChange, Keystore, ReceivedIdentity, Renewal, Unlocked};
use crypton_storage::{AtomicOutput, BulkWriter, EventLog, Outcome};
use serde::{Deserialize, Serialize};

pub use crypton_auth::{Session, SessionCredential, SessionState};
pub use crypton_format::ContainerInfo;
pub use crypton_identity::{RevocationReason, TrustState};
pub use crypton_keystore::{
    suggest_passphrase, BackupSummary, KeyFile, RevocationFreshness, RevokedBy,
    DEFAULT_ADMIN_ACCOUNT,
};
pub use crypton_platform::{default_home, now_unix, PlatformInfo};
pub use crypton_storage::write_whole;
pub use crypton_types::credential_check::{check as check_credential, Strength};
pub use crypton_types::health::{BackupHealth, KeystoreHealth, RevocationHealth, StorageHealth};
pub use crypton_types::{
    deceives, Credential, Error, Fingerprint, Profile, Result, Role, Secret, DAY_SECS,
    MIN_CREDENTIAL_LEN,
};
pub use messages::{
    ConversationState, ConversationSummary, Conversations, GroupEdit, GroupInfo, GroupMember,
    GroupPerson, GroupReport, GroupStatus, GroupSummary, MessageDraft, MessageReceived,
    MessageReport, MessageView, NoticeApplied, PendingMessage, StoredMessage, MISSING_AT_LEAST,
};

/// Resumen de una identidad (propia o contacto).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentitySummary {
    pub fingerprint: Fingerprint,
    pub name: String,
    pub created_unix: u64,
    pub trust: TrustState,
    /// `true` si es una identidad propia (con claves privadas en el keystore o
    /// en un token).
    pub local: bool,
    /// Número de serie del token que guarda sus claves privadas, si es propia y
    /// no están en el keystore (ADR-0019).
    pub token: Option<String>,
    /// Identidad que la sustituyó (revocación por rotación firmada).
    pub successor: Option<Fingerprint>,
    /// Identidad anterior que la nombró como sucesora: quien confiaba en
    /// aquella puede confiar en esta sin otra verificación fuera de banda.
    pub predecessor: Option<Fingerprint>,
    /// Quién la revocó, si no fue su titular con un registro firmado.
    pub revoked_by: Option<RevokedBy>,
    /// Tiene clave X-Wing: puede recibir contenedores con protección
    /// post-cuántica (ADR-0017). Las identidades v0 la obtienen al rotarse.
    pub hybrid: bool,
    /// Se comparó su huella con el titular. Vale también para la sucesora de
    /// una identidad comprobada, avalada por su firma. Las propias, siempre.
    pub verified: bool,
}

/// Contacto importado y, si llegó como cambio de identidad, el que sustituye.
#[derive(Debug, Clone)]
pub struct ContactImport {
    pub contact: IdentitySummary,
    pub replaced: Option<IdentitySummary>,
}

const BACKUP_STATE_FILE: &str = "backup-state.json";
/// Antigüedad a partir de la que se recuerda hacer otra copia.
const BACKUP_REMIND_DAYS: u64 = 90;

/// Qué contenía la última copia hecha desde esta carpeta. Sin secretos.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct BackupState {
    last_unix: u64,
    /// Huellas de las identidades propias que incluía.
    identities: Vec<String>,
    /// La credencial o el archivo de clave cambiaron después.
    #[serde(default)]
    credential_changed: bool,
}

/// Estado de la copia de seguridad, para recordarla.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BackupStatus {
    pub last_unix: Option<u64>,
    /// Identidades propias que la última copia no contiene.
    pub missing: usize,
    pub credential_changed: bool,
    /// Hay algo que perder: al menos una identidad propia.
    pub needed: bool,
}

impl BackupStatus {
    pub fn health(&self, now: u64) -> BackupHealth {
        if !self.needed {
            return BackupHealth::NotNeeded;
        }
        let Some(last) = self.last_unix else {
            return BackupHealth::Never;
        };
        let days = now.saturating_sub(last) / DAY_SECS;
        if self.missing > 0 {
            BackupHealth::Incomplete {
                missing: self.missing,
            }
        } else if self.credential_changed {
            BackupHealth::OldCredential
        } else if days >= BACKUP_REMIND_DAYS {
            BackupHealth::Old { days }
        } else {
            BackupHealth::Current
        }
    }

    /// Motivo para hacer una copia ahora, si lo hay.
    pub fn reminder(&self, now: u64) -> Option<String> {
        Some(match self.health(now) {
            BackupHealth::NotNeeded | BackupHealth::Current => return None,
            BackupHealth::Never => "no consta ninguna copia de seguridad: si pierdes el almacén, pierdes el acceso a tus archivos cifrados".into(),
            BackupHealth::Incomplete { missing } => format!(
                "la última copia de seguridad no incluye {missing} de tus identidades"
            ),
            BackupHealth::OldCredential => {
                "la última copia de seguridad sigue usando la credencial anterior".into()
            }
            BackupHealth::Old { days } => {
                format!("la última copia de seguridad tiene {days} días")
            }
        })
    }
}

/// Cuenta local (sin material secreto).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountSummary {
    pub name: String,
    pub role: Role,
    pub created_unix: u64,
    pub failed_attempts: u32,
    /// Bloqueada por intentos fallidos hasta este instante.
    pub locked_until_unix: Option<u64>,
    /// Exige archivo de clave además de la credencial (D-03 A).
    pub key_file: bool,
}

/// Autoridad de revocación configurada.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthoritySummary {
    pub fingerprint: Fingerprint,
    /// La identidad, si sigue siendo conocida.
    pub identity: Option<IdentitySummary>,
    pub last_issued_unix: Option<u64>,
    pub last_sequence: Option<u64>,
}

/// Estado de la información de revocación (ST-14).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationStatus {
    pub freshness: RevocationFreshness,
    /// Se avisa a partir de esta antigüedad.
    pub warn_age_secs: u64,
    /// No se cifra a terceros a partir de esta antigüedad.
    pub block_age_secs: u64,
    /// `true` si los dos plazos son los del perfil (no se ha fijado otro).
    pub from_profile: bool,
    pub authorities: Vec<AuthoritySummary>,
}

impl RevocationStatus {
    pub fn health(&self, now: u64) -> RevocationHealth {
        match self.freshness {
            RevocationFreshness::NotConfigured => RevocationHealth::NotConfigured,
            RevocationFreshness::Fresh { .. } => RevocationHealth::Fresh,
            RevocationFreshness::Stale {
                issued_at_unix: None,
                blocked,
            } => RevocationHealth::NeverReceived { blocked },
            RevocationFreshness::Stale {
                issued_at_unix: Some(t),
                blocked,
            } => RevocationHealth::Stale {
                age_days: now.saturating_sub(t) / DAY_SECS,
                limit_days: self.block_age_secs / DAY_SECS,
                blocked,
            },
        }
    }

    /// Aviso para la interfaz si la información está obsoleta.
    pub fn warning(&self, now: u64) -> Option<String> {
        match self.freshness {
            RevocationFreshness::Stale {
                issued_at_unix: None,
                ..
            } => Some(
                "no se ha aplicado ninguna lista de revocación de las autoridades configuradas: un contacto revocado podría no constar como tal".into(),
            ),
            RevocationFreshness::Stale {
                issued_at_unix: Some(t),
                ..
            } => Some(format!(
                "la última lista de revocación tiene {} días (límite para cifrar a contactos: {}): un contacto revocado después podría no constar como tal; aplica una lista reciente",
                now.saturating_sub(t) / DAY_SECS,
                self.block_age_secs / DAY_SECS
            )),
            _ => None,
        }
    }
}

/// Resultado de aplicar una lista de revocación.
#[derive(Debug, Clone)]
pub struct RevocationListReport {
    pub issuer: IdentitySummary,
    pub issued_at_unix: u64,
    pub sequence: u64,
    pub newly_revoked: Vec<IdentitySummary>,
    /// Como en [`RevocationApplied`].
    pub distrusted: Vec<IdentitySummary>,
    pub unknown_entries: usize,
}

/// Revocación aplicada.
#[derive(Debug, Clone)]
pub struct RevocationApplied {
    pub identity: IdentitySummary,
    /// Las identidades nuevas que había anunciado, directamente o en cadena: la
    /// firma que las avalaba pudo no ser de su titular. Siguen activas, pero hay
    /// que comprobar su huella.
    pub distrusted: Vec<IdentitySummary>,
}

/// Estado de la carpeta de datos `home` y de su registro. No abre el almacén.
pub fn storage_health(home: &Path) -> Option<StorageHealth> {
    let log = home.join(crypton_keystore::EVENTS_FILE);
    crypton_storage::storage_health(home, &log, now_unix())
}

/// Borra los restos de operaciones interrumpidas y lo anota en el registro.
pub fn clean_leftovers(home: &Path) -> Result<usize> {
    let n = crypton_storage::clean_stale_temps(home)?;
    let log = EventLog::new(home.join(crypton_keystore::EVENTS_FILE));
    let _ = log.append("temps.clean", Outcome::Ok, Some(&format!("count={n}")));
    Ok(n)
}

/// Carpeta en la que se escribe `output`.
pub fn output_folder(output: &Path) -> &Path {
    match output.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// Borra de `folder` lo que dejaron descifrados y cifrados cortados de golpe
/// (`DecryptReport::unfinished`).
pub fn remove_unfinished(folder: &Path) -> Result<usize> {
    crypton_storage::remove_abandoned_temps(folder)
}

/// Diagnóstico del almacén (RF-11, CU-11). No usa ni muestra secretos.
#[derive(Debug, Clone)]
pub struct DiagnosticReport {
    pub home: PathBuf,
    pub profile: Profile,
    pub keystore_format: &'static str,
    pub accounts: Vec<AccountSummary>,
    pub identities_total: usize,
    pub identities_active: usize,
    pub contacts_total: usize,
    pub contacts_active: usize,
    pub revocation: RevocationStatus,
    pub leftover_temp_files: usize,
    pub event_log_entries: usize,
    pub recent_events: Vec<String>,
    /// Resumen sin nombres, el que examina Guardian (ADR-0024).
    pub health: KeystoreHealth,
    pub storage: Option<StorageHealth>,
}

/// Autoría de un contenedor descifrado o verificado (CU-02).
///
/// Si el contenedor está firmado, la firma ya se ha comprobado: una firma
/// inválida hace fallar toda la operación con `IntegrityFailure`. Lo que
/// distingue cada caso es si se conoce y se confía en el firmante.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureStatus {
    /// Sin firma: cualquiera con las claves públicas de los destinatarios pudo crearlo.
    Unsigned,
    /// Firmado por una identidad conocida (propia o contacto). Consultar su
    /// `trust`: si está revocada, la firma no garantiza la autoría.
    Known(IdentitySummary),
    /// Firma válida de una identidad que no está entre tus contactos.
    Unknown(Fingerprint),
}

impl SignatureStatus {
    /// Firmado por una identidad conocida y activa.
    pub fn is_trusted(&self) -> bool {
        matches!(self, SignatureStatus::Known(i) if i.trust.is_active())
    }

    pub fn describe(&self) -> String {
        match self {
            SignatureStatus::Unsigned => "sin firma: no se puede saber quién lo creó".into(),
            SignatureStatus::Known(i) if i.trust.is_active() => format!(
                "firmado por {} ({}){}",
                i.name,
                i.fingerprint.display_short(),
                if i.local { ", identidad propia" } else { "" }
            ),
            SignatureStatus::Known(i) => format!(
                "firmado por {} ({}), pero esa identidad está {}: la firma no garantiza la autoría",
                i.name,
                i.fingerprint.display_short(),
                i.trust
            ),
            SignatureStatus::Unknown(fp) => format!(
                "firma válida de una identidad desconocida ({fp}): importa y verifica su documento para saber quién es"
            ),
        }
    }
}

/// Resultado de rotar una identidad propia.
#[derive(Debug, Clone)]
pub struct RotationReport {
    pub old: IdentitySummary,
    pub new: IdentitySummary,
    /// Registro de revocación de la antigua, que nombra a la nueva (JSON).
    pub revocation_json: String,
    /// Documento público de la nueva identidad (JSON).
    pub document_json: String,
    /// Los dos anteriores en un solo archivo (JSON).
    pub change_json: String,
}

/// Texto más largo que se escribe o se lee sin pasar por un archivo.
pub const MAX_TEXT_LEN: usize = 256 * 1024;

/// Un contenedor leído en memoria: su contenido no se ha guardado en el disco.
#[derive(Debug, Clone)]
pub struct TextReport {
    pub report: VerifyReport,
    pub text: Secret<String>,
}

/// Intentos de entrar en una cuenta con una credencial incorrecta desde que se
/// entró bien por última vez.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FailedLogins {
    pub count: u32,
    /// Cuándo fue el último, si sigue en el registro.
    pub last_unix: Option<u64>,
}

/// Compara lo que se descifra con un archivo, sin guardarlo.
struct SameAs {
    file: BufReader<File>,
    differs: bool,
}

impl Write for SameAs {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let mut rest = data;
        while !rest.is_empty() {
            let have = self.file.fill_buf()?;
            let n = have.len().min(rest.len());
            if n == 0 || have[..n] != rest[..n] {
                self.differs = true;
                return Err(io::ErrorKind::InvalidData.into());
            }
            self.file.consume(n);
            rest = &rest[n..];
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Lo que se cifra.
enum Source<'a> {
    File(&'a Path),
    Text(&'a str),
}

/// Guarda en memoria lo que se descifra, sin pasar de lo reservado: así no se
/// reasigna y no quedan copias sin borrar.
struct TextSink {
    buf: Secret<Vec<u8>>,
    too_long: bool,
}

impl Write for TextSink {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.buf.expose().len() + data.len() > MAX_TEXT_LEN {
            self.too_long = true;
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        self.buf.expose_mut().extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Opciones al cifrar un archivo.
#[derive(Debug, Clone, Copy, Default)]
pub struct EncryptChoices<'a> {
    /// Identidad propia con la que firmar.
    pub sign_as: Option<&'a str>,
    pub overwrite: bool,
    /// Añade destinatarios falsos para no revelar cuántos hay.
    pub hide_recipient_count: bool,
    /// Suite híbrida post-cuántica, experimental (D-02). Si a algún
    /// destinatario le falta la clave, se rechaza: nunca se degrada en silencio.
    pub hybrid: bool,
}

#[derive(Debug, Clone)]
pub struct EncryptReport {
    pub output: PathBuf,
    /// SHA-256 del contenedor (hex).
    pub container_sha256: String,
    pub recipients: Vec<IdentitySummary>,
    /// Identidad propia con la que se firmó, si se firmó (CU-02).
    pub signed_by: Option<IdentitySummary>,
    pub plaintext_len: u64,
    pub container_len: u64,
    pub blocks: u64,
    /// Se cifró con la suite híbrida post-cuántica.
    pub hybrid: bool,
    /// Avisos que no impidieron la operación (p. ej. ST-14).
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct DecryptReport {
    pub output: PathBuf,
    /// Restos de otras operaciones cortadas de golpe en la carpeta de `output`.
    /// Pueden llevar datos sin cifrar.
    pub unfinished: usize,
    pub recipient: IdentitySummary,
    pub signature: SignatureStatus,
    pub plaintext_len: u64,
    pub blocks: u64,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub recipient: IdentitySummary,
    pub signature: SignatureStatus,
    pub plaintext_len: u64,
    pub blocks: u64,
    pub warnings: Vec<String>,
}

/// Metadatos públicos de un contenedor.
#[derive(Debug, Clone)]
pub struct InspectReport {
    pub info: ContainerInfo,
    pub container_len: u64,
    /// Solo en CRP 0.x: referencia de cada destinatario y, si se conoce, a
    /// quién corresponde. Los contenedores CRP 1.0 no dicen para quién son.
    pub recipients: Vec<(String, Option<IdentitySummary>)>,
}

/// Identidades con las que se puede intentar abrir un contenedor.
struct ActiveKeys {
    keys: Vec<Box<dyn PrivateIdentity>>,
    /// Por qué no se pudo abrir alguna de un token.
    unavailable: Option<Error>,
}

/// Instancia de CRYPTON sobre un directorio de datos.
#[derive(Debug)]
pub struct Crypton {
    keystore: Keystore,
    policy: LockoutPolicy,
    log: EventLog,
    /// Cuenta con la que se autentican las operaciones; `None` = la única.
    account: Option<String>,
    /// Progreso y cancelación de la próxima operación larga.
    progress: Mutex<Option<Progress>>,
}

/// Progreso y cancelación de una operación larga (cifrar, descifrar,
/// verificar). Se comparte entre el hilo que opera y la interfaz.
#[derive(Clone, Debug, Default)]
pub struct Progress(Arc<ProgressState>);

#[derive(Debug, Default)]
struct ProgressState {
    done: AtomicU64,
    total: AtomicU64,
    cancelled: AtomicBool,
    /// En un lote: archivo en curso (desde 1) y número de archivos.
    item: AtomicU64,
    items: AtomicU64,
}

impl Progress {
    pub fn new() -> Self {
        Self::default()
    }

    /// Pide cancelar: la operación se detiene en el próximo bloque y no deja
    /// ningún resultado en disco.
    pub fn cancel(&self) {
        self.0.cancelled.store(true, Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.cancelled.load(Ordering::Relaxed)
    }

    /// Bytes de entrada procesados.
    pub fn done(&self) -> u64 {
        self.0.done.load(Ordering::Relaxed)
    }

    /// Tamaño total de la entrada (0 si no se conoce).
    pub fn total(&self) -> u64 {
        self.0.total.load(Ordering::Relaxed)
    }

    /// Fracción completada entre 0 y 1, si se conoce el total.
    pub fn fraction(&self) -> Option<f32> {
        let total = self.total();
        (total > 0).then(|| (self.done() as f64 / total as f64).min(1.0) as f32)
    }

    /// En un lote, indica el archivo en curso (desde 1) de `n`.
    pub fn set_item(&self, i: u64, n: u64) {
        self.0.item.store(i, Ordering::Relaxed);
        self.0.items.store(n, Ordering::Relaxed);
    }

    /// Archivo en curso y número de archivos, si es un lote.
    pub fn item(&self) -> Option<(u64, u64)> {
        let n = self.0.items.load(Ordering::Relaxed);
        (n > 1).then(|| (self.0.item.load(Ordering::Relaxed), n))
    }

    fn start(&self, total: u64) {
        self.0.done.store(0, Ordering::Relaxed);
        self.0.total.store(total, Ordering::Relaxed);
    }
}

/// Lector que cuenta los bytes leídos y se detiene si se cancela.
struct ProgressReader<R> {
    inner: R,
    progress: Option<Progress>,
}

impl<R: Read> Read for ProgressReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(p) = &self.progress {
            if p.is_cancelled() {
                return Err(io::Error::other("operación cancelada"));
            }
        }
        let n = self.inner.read(buf)?;
        if let Some(p) = &self.progress {
            p.0.done.fetch_add(n as u64, Ordering::Relaxed);
        }
        Ok(n)
    }
}

impl Crypton {
    /// Crea el almacén de claves (primer uso).
    pub fn init(home: &Path, profile: Profile, credential: &Credential) -> Result<Self> {
        if !profile.is_supported() {
            return Err(Error::Policy(format!(
                "el perfil {profile} no está disponible en esta versión"
            )));
        }
        let keystore = Keystore::create(home, profile, credential)?;
        let me = Self::from_keystore(keystore);
        me.event("init", Outcome::Ok, Some(profile.name()));
        Ok(me)
    }

    pub fn open(home: &Path) -> Result<Self> {
        Ok(Self::from_keystore(Keystore::open(home)?))
    }

    /// Relee el almacén si otro proceso (la CLI, otra ventana) lo cambió.
    pub fn refresh(&mut self) -> Result<bool> {
        self.keystore.refresh()
    }

    /// Indicio barato de que `refresh` puede traer cambios.
    pub fn may_have_changed(&self) -> bool {
        self.keystore.may_have_changed()
    }

    pub fn exists(home: &Path) -> bool {
        Keystore::exists(home)
    }

    fn from_keystore(keystore: Keystore) -> Self {
        let log = keystore.event_log();
        Self {
            keystore,
            policy: LockoutPolicy::default(),
            log,
            account: None,
            progress: Mutex::new(None),
        }
    }

    pub fn home(&self) -> &Path {
        self.keystore.home()
    }

    /// Indica dónde informar del progreso de las operaciones largas y dónde
    /// mirar si se han cancelado. `None` lo desactiva.
    pub fn set_progress(&self, progress: Option<Progress>) {
        *self.progress.lock().unwrap_or_else(|e| e.into_inner()) = progress;
    }

    /// Seguimiento de progreso activo, si lo hay.
    pub fn progress(&self) -> Option<Progress> {
        self.progress
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Abre `input` para leerlo con seguimiento del progreso.
    fn progress_reader(&self, input: &Path) -> Result<BufReader<ProgressReader<File>>> {
        let file = File::open(input)?;
        let progress = self
            .progress
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(p) = &progress {
            p.start(file.metadata().map(|m| m.len()).unwrap_or(0));
        }
        Ok(BufReader::new(ProgressReader {
            inner: file,
            progress,
        }))
    }

    /// Convierte el error de una operación cancelada en `Error::Cancelled`.
    fn cancelled_or(&self, e: Error) -> Error {
        let cancelled = self
            .progress
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(Progress::is_cancelled);
        if cancelled {
            Error::Cancelled
        } else {
            e
        }
    }

    pub fn profile(&self) -> Profile {
        self.keystore.profile()
    }

    pub fn event_log_path(&self) -> &Path {
        self.log.path()
    }

    /// Registro de eventos de mejor esfuerzo: un fallo al registrar no debe
    /// convertir en error una operación criptográfica correcta.
    fn event(&self, op: &'static str, outcome: Outcome, detail: Option<&str>) {
        let _ = self.log.append(op, outcome, detail);
    }

    // ---- cuentas y autorización (CU-07, ADR-0013) ----------------------

    /// Elige la cuenta con la que se autenticarán las operaciones. `None`
    /// vuelve a la cuenta por defecto (la única, si solo hay una).
    pub fn select_account(&mut self, account: Option<&str>) -> Result<()> {
        self.account = match account {
            Some(a) => Some(self.keystore.account(a)?.name.clone()),
            None => None,
        };
        Ok(())
    }

    /// Nombre de la cuenta en uso.
    pub fn current_account(&self) -> Result<String> {
        match &self.account {
            Some(a) => Ok(a.clone()),
            None => self.keystore.default_account().map(str::to_owned),
        }
    }

    /// Cuentas locales y su estado de bloqueo.
    pub fn accounts(&self) -> Vec<AccountSummary> {
        let now = now_unix();
        self.keystore
            .accounts()
            .iter()
            .map(|a| {
                let st = self.keystore.auth_state(&a.name).unwrap_or_default();
                AccountSummary {
                    name: a.name.clone(),
                    role: a.role,
                    created_unix: a.created_unix,
                    failed_attempts: st.failed_attempts,
                    locked_until_unix: Some(self.policy.wait(&st, now))
                        .filter(|w| *w > 0)
                        .map(|w| now + w),
                    key_file: a.requires_key_file(),
                }
            })
            .collect()
    }

    /// Aporta el archivo de clave (segundo factor) para las cuentas que lo
    /// exigen. Se guarda solo en memoria.
    pub fn set_key_file(&mut self, key_file: Option<KeyFile>) {
        self.keystore.set_key_file(key_file);
    }

    /// Activa o sustituye (`Some`) o retira (`None`) el archivo de clave de
    /// la cuenta en uso. Cualquier rol, con su propia credencial (y el
    /// archivo actual, si ya lo tenía).
    pub fn set_account_key_file(
        &mut self,
        credential: &Credential,
        new: Option<KeyFile>,
    ) -> Result<Option<String>> {
        let access = self.authorize(credential, Operation::ChangeOwnCredential)?;
        let enabling = new.is_some();
        let event = if enabling {
            "keyfile.set"
        } else {
            "keyfile.remove"
        };
        let change = AccessChange {
            key_file: Some(new.as_ref()),
            ..AccessChange::none(credential)
        };
        let renewal = self.renew_master(&access, change);
        let done = match renewal {
            Ok(()) => {
                self.keystore.set_key_file(new);
                Ok(())
            }
            Err(_) => self
                .keystore
                .set_account_key_file(&access.account, credential, new),
        };
        match done {
            Ok(()) => {
                self.event(
                    event,
                    Outcome::Ok,
                    Some(&format!("account={}", access.account)),
                );
                self.note_credential_change();
                Ok(renewal.err().flatten())
            }
            Err(e) => {
                self.event(event, Outcome::Failed, None);
                Err(e)
            }
        }
    }

    /// Hace `change` y renueva la clave del almacén en un solo guardado. Si no se
    /// puede, no cambia nada y `Err` dice por qué (vacío si no hacía falta
    /// renovar): queda hacer el cambio sin renovarla, que protege menos.
    fn renew_master(
        &mut self,
        access: &Access,
        change: AccessChange<'_>,
    ) -> std::result::Result<(), Option<String>> {
        let r = self
            .keystore
            .renew_master(access, change, &messages::label_of);
        Err(match r {
            Ok(Renewal::NotNeeded) => None,
            Ok(Renewal::Renewed) => {
                self.event("master.renew", Outcome::Ok, None);
                return Ok(());
            }
            Ok(Renewal::Shared) => Some(
                "otras cuentas usan la misma clave del almacén y no se ha podido renovar: quien tenga una credencial anterior y una copia antigua podría abrir también lo nuevo. Se renueva sola al eliminar las demás cuentas"
                    .into(),
            ),
            Err(e) => {
                self.event("master.renew", Outcome::Failed, None);
                Some(format!(
                    "no se ha podido renovar la clave del almacén ({e}): vuelve a cambiar la credencial"
                ))
            }
        })
    }

    fn account_summary(&self, name: &str) -> Result<AccountSummary> {
        self.accounts()
            .into_iter()
            .find(|a| a.name.eq_ignore_ascii_case(name))
            .ok_or_else(|| Error::Policy(format!("no existe la cuenta «{name}»")))
    }

    /// CU-07 completo: autentica la cuenta en uso con la política de
    /// intentos y comprueba que su rol permite `op`. Registra el resultado.
    fn authorize(&self, credential: &Credential, op: Operation) -> Result<Access> {
        let account = self.current_account()?;
        let r = crypton_auth::authorize(
            &self.keystore,
            &account,
            credential,
            op,
            now_unix(),
            &self.policy,
        );
        let who = format!("account={account} op={}", op.code());
        match &r {
            Ok(a) => self.event(
                "auth",
                Outcome::Ok,
                Some(&format!("{who} role={}", a.role.name())),
            ),
            Err(Error::Locked { .. }) => {
                self.event("auth", Outcome::Denied, Some(&format!("{who} locked")))
            }
            Err(Error::Forbidden { .. }) => {
                self.event("auth", Outcome::Denied, Some(&format!("{who} forbidden")))
            }
            Err(Error::AuthenticationFailed) => self.event("auth", Outcome::Denied, Some(&who)),
            Err(_) => self.event("auth", Outcome::Failed, Some(&who)),
        }
        r
    }

    /// Intentos fallidos de entrar en la cuenta en uso. Hay que pedirlo antes de
    /// autenticarse: al entrar bien, la cuenta vuelve a cero. No ve a quien prueba
    /// credenciales sobre una copia de los datos.
    pub fn failed_logins(&self) -> Result<FailedLogins> {
        #[derive(Deserialize)]
        struct Line {
            ts: u64,
            op: String,
            outcome: String,
            detail: Option<String>,
        }
        let account = self.current_account()?;
        let count = self.keystore.auth_state(&account)?.failed_attempts;
        if count == 0 {
            return Ok(FailedLogins::default());
        }
        let who = format!("account={account} op=");
        let log = self.log.tail(64 * 1024).unwrap_or_default();
        let last = log
            .lines()
            .rev()
            .filter_map(|l| crypton_storage::read_json_str::<Line>(l, "registro").ok())
            .find(|l| l.op == "auth" && l.detail.as_ref().is_some_and(|d| d.starts_with(&who)));
        Ok(FailedLogins {
            count,
            last_unix: last.filter(|l| l.outcome == "denied").map(|l| l.ts),
        })
    }

    /// Autoriza `op` y devuelve el material para desellar claves.
    fn unlock_for(&self, credential: &Credential, op: Operation) -> Result<Unlocked> {
        self.authorize(credential, op)?.into_keys()
    }

    /// Inicio de sesión: autentica la cuenta en uso (sin comprobar ninguna
    /// operación concreta) y devuelve su resumen.
    pub fn authenticate(&self, credential: &Credential) -> Result<AccountSummary> {
        let access = self.authorize(credential, Operation::Login)?;
        if let Ok(unlocked) = access.keys() {
            self.tidy_messages(unlocked);
        }
        self.account_summary(&access.account)
    }

    /// Crea una cuenta. Solo un administrador.
    pub fn add_account(
        &mut self,
        credential: &Credential,
        name: &str,
        role: Role,
        new_credential: &Credential,
    ) -> Result<AccountSummary> {
        let access = self.authorize(credential, Operation::ManageAccounts)?;
        // Al dejar de haber una única cuenta, esta instancia sigue con la del
        // administrador que acaba de autenticarse.
        if self.account.is_none() {
            self.account = Some(access.account.clone());
        }
        let master = if role.has_key_access() {
            Some(access.keys()?)
        } else {
            None
        };
        match self
            .keystore
            .add_account(master, name, role, new_credential, now_unix())
        {
            Ok(()) => {
                self.event(
                    "account.add",
                    Outcome::Ok,
                    Some(&format!("account={name} role={}", role.name())),
                );
                self.account_summary(name)
            }
            Err(e) => {
                self.event("account.add", Outcome::Failed, None);
                Err(e)
            }
        }
    }

    /// Elimina una cuenta. Solo un administrador; nunca el último. Si la cuenta
    /// tenía acceso a las claves, renueva la del almacén; devuelve un aviso si no
    /// se pudo.
    pub fn remove_account(
        &mut self,
        credential: &Credential,
        name: &str,
    ) -> Result<(AccountSummary, Option<String>)> {
        let summary = self.account_summary(name)?;
        let access = self.authorize(credential, Operation::ManageAccounts)?;
        let mut warning = None;
        let mut done = false;
        if summary.role.has_key_access() {
            let change = AccessChange {
                remove: Some(name),
                ..AccessChange::none(credential)
            };
            match self.renew_master(&access, change) {
                Ok(()) => done = true,
                Err(why) => warning = why,
            }
        }
        if !done {
            self.keystore.remove_account(name)?;
        }
        self.event(
            "account.remove",
            Outcome::Ok,
            Some(&format!("account={}", summary.name)),
        );
        if self
            .account
            .as_deref()
            .is_some_and(|a| a.eq_ignore_ascii_case(name))
        {
            self.account = None;
        }
        Ok((summary, warning))
    }

    /// Desbloquea una cuenta bloqueada por intentos fallidos (transición
    /// `desbloquear() [admin autenticado]` de la máquina de estados).
    pub fn unblock_account(&self, credential: &Credential, name: &str) -> Result<AccountSummary> {
        let target = self.account_summary(name)?;
        self.authorize(credential, Operation::ManageAccounts)?;
        self.keystore
            .save_auth_state(&target.name, Default::default())?;
        self.event(
            "account.unblock",
            Outcome::Ok,
            Some(&format!("account={}", target.name)),
        );
        self.account_summary(name)
    }

    // ---- identidades ---------------------------------------------------

    /// Identidades propias y contactos.
    pub fn identities(&self) -> Vec<IdentitySummary> {
        let own = self.keystore.identities().iter().map(|i| {
            (
                &i.document,
                i.trust,
                i.revocation.as_ref(),
                i.revoked_by.as_ref(),
                true,
                i.token(),
                true,
            )
        });
        let others = self.keystore.contacts().iter().map(|c| {
            (
                &c.document,
                c.trust,
                c.revocation.as_ref(),
                c.revoked_by.as_ref(),
                false,
                None,
                c.verified_unix.is_some(),
            )
        });
        let mut out: Vec<IdentitySummary> = own
            .chain(others)
            .filter_map(|(d, trust, rev, by, local, token, verified)| {
                Some(IdentitySummary {
                    fingerprint: d.fingerprint().ok()?,
                    name: d.name.clone(),
                    created_unix: d.created_unix,
                    trust,
                    local,
                    token: token.map(str::to_owned),
                    // Los registros guardados ya se verificaron al aplicarse.
                    successor: rev.and_then(|r| r.successor().ok().flatten()),
                    predecessor: None,
                    revoked_by: by.cloned(),
                    hybrid: d.xwing_public.is_some(),
                    verified,
                })
            })
            .collect();
        let links: Vec<(Fingerprint, Fingerprint)> = out
            .iter()
            .filter_map(|i| i.successor.map(|s| (i.fingerprint, s)))
            .collect();
        for (pred, succ) in links {
            if let Some(i) = out.iter_mut().find(|i| i.fingerprint == succ) {
                i.predecessor = Some(pred);
            }
        }
        // La comprobación pasa a la sucesora: la anterior la firmó. Solo si
        // conserva el nombre: un contacto no puede avalar a «otra persona». En
        // cadena, como mucho tantos pasos como identidades.
        for _ in 0..out.len() {
            let inherited: Vec<(Fingerprint, String)> = out
                .iter()
                .filter(|i| i.verified)
                .filter_map(|i| Some((i.successor?, i.name.clone())))
                .collect();
            let mut changed = false;
            for i in &mut out {
                if !i.verified
                    && inherited
                        .iter()
                        .any(|(f, n)| *f == i.fingerprint && n.eq_ignore_ascii_case(&i.name))
                {
                    i.verified = true;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        out
    }

    /// Busca una identidad por nombre exacto (sin distinguir mayúsculas) o por
    /// prefijo de huella (≥ 8 caracteres hex).
    pub fn resolve(&self, selector: &str) -> Result<IdentitySummary> {
        let all = self.identities();
        let by_fp: Vec<_> = all
            .iter()
            .filter(|i| i.fingerprint.matches_prefix(selector))
            .collect();
        let matches = if by_fp.is_empty() {
            all.iter()
                .filter(|i| i.name.eq_ignore_ascii_case(selector.trim()))
                .collect()
        } else {
            by_fp
        };
        match matches.as_slice() {
            [one] => Ok((*one).clone()),
            [] => Err(Error::IdentityNotFound(selector.to_owned())),
            _ => Err(Error::AmbiguousIdentity(selector.to_owned())),
        }
    }

    /// Pone un token a disposición de las operaciones mientras esté conectado
    /// (ADR-0019). Todavía no hay ninguno real: solo el simulado de las pruebas.
    pub fn connect_token(&mut self, token: Arc<dyn KeyToken>) -> Result<()> {
        self.keystore.connect_token(token)
    }

    pub fn disconnect_token(&mut self, serial: &str) {
        self.keystore.disconnect_token(serial);
    }

    /// CU-09: aprovisiona una identidad propia.
    pub fn create_identity(
        &mut self,
        credential: &Credential,
        name: &str,
    ) -> Result<IdentitySummary> {
        self.create_identity_in(credential, name, None)
    }

    /// Como `create_identity`, con las claves generadas y guardadas en el token
    /// conectado con ese número de serie.
    pub fn create_token_identity(
        &mut self,
        credential: &Credential,
        name: &str,
        serial: &str,
    ) -> Result<IdentitySummary> {
        self.create_identity_in(credential, name, Some(serial))
    }

    fn create_identity_in(
        &mut self,
        credential: &Credential,
        name: &str,
        token: Option<&str>,
    ) -> Result<IdentitySummary> {
        if self
            .identities()
            .iter()
            .any(|i| i.local && i.trust.is_active() && i.name.eq_ignore_ascii_case(name))
        {
            return Err(Error::Policy(format!(
                "ya existe una identidad propia activa llamada «{name}»"
            )));
        }
        let unlocked = self.unlock_for(credential, Operation::CreateIdentity)?;
        let r = match token {
            None => self.keystore.create_identity(&unlocked, name, now_unix()),
            Some(t) => self
                .keystore
                .create_token_identity(&unlocked, t, name, now_unix()),
        };
        match r {
            Ok(p) => {
                let fp = p.fingerprint();
                self.event("identity.create", Outcome::Ok, Some(&fp.display_short()));
                self.resolve(&fp.to_hex())
            }
            Err(e) => {
                self.event("identity.create", Outcome::Failed, None);
                Err(e)
            }
        }
    }

    /// Documento público (JSON) de una identidad, para entregarlo a otros.
    pub fn export_identity(&self, selector: &str) -> Result<String> {
        let id = self.resolve(selector)?;
        let doc = self.document_of(&id.fingerprint)?;
        crypton_storage::to_json_pretty(doc)
    }

    fn document_of(&self, fp: &Fingerprint) -> Result<&IdentityDocument> {
        self.keystore
            .identities()
            .iter()
            .map(|i| &i.document)
            .chain(self.keystore.contacts().iter().map(|c| &c.document))
            .find(|d| d.fingerprint().ok().as_ref() == Some(fp))
            .ok_or_else(|| Error::IdentityNotFound(fp.display_short()))
    }

    /// Importa un documento de identidad de un tercero (verifica autofirma).
    /// Decidir en quién se confía es tarea del administrador.
    pub fn import_contact(
        &mut self,
        credential: &Credential,
        document_json: &str,
    ) -> Result<IdentitySummary> {
        Ok(self.import_received(credential, document_json)?.contact)
    }

    /// Como [`Crypton::import_contact`], pero dice si el archivo era un cambio
    /// de identidad y a quién sustituye. Reconoce los dos tipos por su formato.
    pub fn import_received(
        &mut self,
        credential: &Credential,
        json: &str,
    ) -> Result<ContactImport> {
        let received = ReceivedIdentity::parse(json)?;
        self.authorize(credential, Operation::ImportContact)?;
        let res = match received {
            ReceivedIdentity::Document(d) => self
                .keystore
                .add_contact(*d, now_unix())
                .map(|p| (None, p.fingerprint())),
            ReceivedIdentity::Change(c) => self
                .keystore
                .apply_identity_change(*c, now_unix())
                .map(|(old, new)| (Some(old), new)),
        };
        match res {
            Ok((old, fp)) => {
                self.event("contact.import", Outcome::Ok, Some(&fp.display_short()));
                Ok(ContactImport {
                    contact: self.resolve(&fp.to_hex())?,
                    replaced: old.map(|o| self.resolve(&o.to_hex())).transpose()?,
                })
            }
            Err(e) => {
                self.event("contact.import", Outcome::Denied, None);
                Err(e)
            }
        }
    }

    /// Marca la huella de un contacto como comprobada con su titular (o quita la
    /// marca). `claim`, si se indica, es lo que la otra persona leyó o envió: si
    /// no coincide por completo, no se marca.
    pub fn set_contact_verified(
        &mut self,
        credential: &Credential,
        selector: &str,
        verified: bool,
        claim: Option<&str>,
    ) -> Result<IdentitySummary> {
        let id = self.resolve(selector)?;
        if id.local {
            return Err(Error::Policy(
                "es una identidad propia: no hace falta comprobarla".into(),
            ));
        }
        self.authorize(credential, Operation::VerifyContact)?;
        if claim.is_some_and(|c| !id.fingerprint.matches_claim(c)) {
            self.event(
                "contact.verify",
                Outcome::Denied,
                Some(&id.fingerprint.display_short()),
            );
            return Err(Error::Policy(format!(
                "la huella NO coincide con la de «{}»: no le cifres nada y vuelve a pedirle su documento",
                id.name
            )));
        }
        self.keystore
            .set_contact_verified(&id.fingerprint, verified.then(now_unix))?;
        // La marca se hereda de la identidad anterior: quitarla incluye a toda
        // la cadena, o seguiría constando.
        let mut prev = id.predecessor.filter(|_| !verified);
        while let Some(fp) = prev {
            self.keystore.set_contact_verified(&fp, None)?;
            prev = self
                .resolve(&fp.to_hex())?
                .predecessor
                .filter(|p| *p != id.fingerprint);
        }
        self.event(
            if verified {
                "contact.verify"
            } else {
                "contact.unverify"
            },
            Outcome::Ok,
            Some(&id.fingerprint.display_short()),
        );
        self.resolve(&id.fingerprint.to_hex())
    }

    /// Cambio de una identidad propia ya sustituida (JSON), en un solo archivo.
    pub fn export_identity_change(&self, old: &str) -> Result<String> {
        let id = self.resolve(old)?;
        if !id.local {
            return Err(Error::Policy(
                "solo se exporta el cambio de identidades propias".into(),
            ));
        }
        crypton_storage::to_json_pretty(&self.keystore.identity_change(&id.fingerprint)?)
    }

    pub fn remove_contact(
        &mut self,
        credential: &Credential,
        selector: &str,
    ) -> Result<IdentitySummary> {
        let id = self.resolve(selector)?;
        if id.local {
            return Err(Error::Policy(
                "es una identidad propia: usa la revocación".into(),
            ));
        }
        self.authorize(credential, Operation::RemoveContact)?;
        self.keystore.remove_contact(&id.fingerprint)?;
        self.event(
            "contact.remove",
            Outcome::Ok,
            Some(&id.fingerprint.display_short()),
        );
        Ok(id)
    }

    /// CU-10: revoca una identidad propia y devuelve el registro firmado (JSON)
    /// para distribuirlo, también por medios offline.
    pub fn revoke_identity(
        &mut self,
        credential: &Credential,
        selector: &str,
        reason: RevocationReason,
    ) -> Result<String> {
        let id = self.resolve(selector)?;
        if !id.local {
            return Err(Error::Policy(
                "solo se pueden revocar identidades propias; para un contacto, importa su registro de revocación".into(),
            ));
        }
        let unlocked = self.unlock_for(credential, Operation::RevokeIdentity)?;
        match self
            .keystore
            .revoke_identity(&unlocked, &id.fingerprint, reason, now_unix())
        {
            Ok(rec) => {
                self.event(
                    "identity.revoke",
                    Outcome::Ok,
                    Some(&id.fingerprint.display_short()),
                );
                crypton_storage::to_json_pretty(&rec)
            }
            Err(e) => {
                self.event("identity.revoke", Outcome::Failed, None);
                Err(e)
            }
        }
    }

    /// Revoca un contacto por decisión de un administrador de esta
    /// instalación, sin registro de su titular (ADR-0013). Para que otras
    /// instalaciones lo apliquen, emite después una lista de revocación.
    pub fn revoke_contact(
        &mut self,
        credential: &Credential,
        selector: &str,
        reason: RevocationReason,
    ) -> Result<RevocationApplied> {
        let id = self.resolve(selector)?;
        if id.local {
            return Err(Error::Policy(
                "es una identidad propia: usa su revocación firmada".into(),
            ));
        }
        let before = self.identities();
        let access = self.authorize(credential, Operation::RevokeContact)?;
        match self
            .keystore
            .revoke_contact(&id.fingerprint, reason, &access.account, now_unix())
        {
            Ok(()) => {
                self.event(
                    "contact.revoke",
                    Outcome::Ok,
                    Some(&id.fingerprint.display_short()),
                );
                Ok(RevocationApplied {
                    identity: self.resolve(&id.fingerprint.to_hex())?,
                    distrusted: self.distrusted(&before, &[id.fingerprint]),
                })
            }
            Err(e) => {
                self.event("contact.revoke", Outcome::Failed, None);
                Err(e)
            }
        }
    }

    /// Aplica un registro de revocación recibido de otra instalación.
    ///
    /// No exige autenticación: solo puede quitar confianza y su firma se
    /// comprueba con la clave de la identidad revocada (ADR-0013).
    pub fn import_revocation(&mut self, record_json: &str) -> Result<RevocationApplied> {
        if matches!(
            ReceivedIdentity::parse(record_json),
            Ok(ReceivedIdentity::Change(_))
        ) {
            return Err(Error::Policy(
                "es un cambio de identidad completo: impórtalo como contacto".into(),
            ));
        }
        let rec: RevocationRecord =
            crypton_storage::read_json_str(record_json, "registro de revocación")?;
        let before = self.identities();
        match self.keystore.apply_revocation(rec) {
            Ok(fp) => {
                self.event("revocation.import", Outcome::Ok, Some(&fp.display_short()));
                Ok(RevocationApplied {
                    identity: self.resolve(&fp.to_hex())?,
                    distrusted: self.distrusted(&before, &[fp]),
                })
            }
            Err(e) => {
                self.event("revocation.import", Outcome::Denied, None);
                Err(match e {
                    // Sin su documento no se puede comprobar la firma, y anotarla
                    // sin más permitiría vetar a cualquiera.
                    Error::IdentityNotFound(who) => Error::IdentityNotFound(format!(
                        "{who}: esta revocación NO queda anotada. Guarda el archivo y aplícalo otra vez si importas a ese contacto"
                    )),
                    e => e,
                })
            }
        }
    }

    /// Las identidades activas que en `before` avalaba alguna de `revoked`, aunque
    /// fuera a través de otras, y que ya no constan como comprobadas.
    fn distrusted(
        &self,
        before: &[IdentitySummary],
        revoked: &[Fingerprint],
    ) -> Vec<IdentitySummary> {
        let now = self.identities();
        let mut out: Vec<IdentitySummary> = vec![];
        for start in revoked {
            // La revocación pudo no cambiar nada: entonces sigue avalando.
            if now
                .iter()
                .any(|i| i.fingerprint == *start && i.successor.is_some())
            {
                continue;
            }
            let mut at = *start;
            // Con un tope, por si unos registros se apuntaran entre sí.
            for _ in 0..before.len() {
                let next = before
                    .iter()
                    .find(|i| i.fingerprint == at)
                    .and_then(|i| i.successor);
                let Some(next) = next else { break };
                at = next;
                out.extend(
                    now.iter()
                        .filter(|i| {
                            i.fingerprint == next
                                && i.trust.is_active()
                                && !i.verified
                                && !i.local
                                && out.iter().all(|o| o.fingerprint != next)
                        })
                        .cloned()
                        .collect::<Vec<_>>(),
                );
            }
        }
        out
    }

    // ---- contenedores --------------------------------------------------

    fn recipient_key(&self, id: &IdentitySummary) -> Result<RecipientKey> {
        if !id.trust.is_active() {
            return Err(Error::IdentityRevoked(format!(
                "{} ({})",
                id.name,
                id.fingerprint.display_short()
            )));
        }
        let public = self.document_of(&id.fingerprint)?.verify()?;
        Ok(RecipientKey {
            fingerprint: id.fingerprint,
            x25519_public: public.x25519_public,
            xwing_public: public.xwing_public,
        })
    }

    /// CU-01: cifra `input` para los destinatarios indicados.
    pub fn encrypt_file(
        &self,
        credential: &Credential,
        input: &Path,
        output: &Path,
        recipients: &[String],
        sign_as: Option<&str>,
        overwrite: bool,
    ) -> Result<EncryptReport> {
        let choices = EncryptChoices {
            sign_as,
            overwrite,
            hide_recipient_count: false,
            hybrid: false,
        };
        self.encrypt_file_with(credential, input, output, recipients, choices)
    }

    /// Como [`Crypton::encrypt_file`], con todas las opciones.
    pub fn encrypt_file_with(
        &self,
        credential: &Credential,
        input: &Path,
        output: &Path,
        recipients: &[String],
        choices: EncryptChoices<'_>,
    ) -> Result<EncryptReport> {
        self.encrypt_source(credential, Source::File(input), output, recipients, choices)
    }

    /// Cifra un texto sin escribirlo antes en ningún archivo. El contenedor es
    /// igual que el de un archivo de texto.
    pub fn encrypt_text(
        &self,
        credential: &Credential,
        text: &Secret<String>,
        output: &Path,
        recipients: &[String],
        choices: EncryptChoices<'_>,
    ) -> Result<EncryptReport> {
        if text.expose().len() > MAX_TEXT_LEN {
            return Err(Error::Policy(format!(
                "el texto pasa de {} KiB: guárdalo en un archivo y cífralo",
                MAX_TEXT_LEN / 1024
            )));
        }
        let source = Source::Text(text.expose());
        self.encrypt_source(credential, source, output, recipients, choices)
    }

    fn encrypt_source(
        &self,
        credential: &Credential,
        source: Source<'_>,
        output: &Path,
        recipients: &[String],
        choices: EncryptChoices<'_>,
    ) -> Result<EncryptReport> {
        let EncryptChoices {
            sign_as,
            overwrite,
            hide_recipient_count,
            hybrid,
        } = choices;
        if recipients.is_empty() {
            return Err(Error::Policy("indica al menos un destinatario".into()));
        }
        let signer_id = match sign_as {
            Some(sel) => {
                let id = self.resolve(sel)?;
                if !id.local {
                    return Err(Error::Policy(
                        "solo se puede firmar con una identidad propia".into(),
                    ));
                }
                if !id.trust.is_active() {
                    return Err(Error::IdentityRevoked(id.fingerprint.display_short()));
                }
                Some(id)
            }
            None => None,
        };
        let unlocked = self.unlock_for(credential, Operation::Encrypt)?;
        // Solo la firma necesita una clave privada; cifrar usa claves públicas.
        let signer_keys = match &signer_id {
            Some(id) => Some(self.keystore.identity_keys(&unlocked, &id.fingerprint)?),
            None => None,
        };
        drop(unlocked);

        let mut ids = Vec::new();
        for sel in recipients {
            let id = self.resolve(sel)?;
            if !ids
                .iter()
                .any(|i: &IdentitySummary| i.fingerprint == id.fingerprint)
            {
                ids.push(id);
            }
        }
        let keys = ids
            .iter()
            .map(|i| self.recipient_key(i))
            .collect::<Result<Vec<_>>>()?;
        let classic: Vec<_> = ids
            .iter()
            .filter(|i| !i.hybrid)
            .map(|i| i.name.as_str())
            .collect();
        if hybrid && !classic.is_empty() {
            return Err(Error::Policy(format!(
                "sin clave post-cuántica: {}. Hay que rotar esas identidades e importar su documento nuevo, o cifrar sin esa protección",
                classic.join(", ")
            )));
        }
        // ST-14: cifrar a un contacto confía en que no esté revocado.
        let mut warnings = if ids.iter().any(|i| !i.local) {
            self.revocation_check(true)?
        } else {
            vec![]
        };
        let unchecked: Vec<_> = ids
            .iter()
            .filter(|i| !i.verified)
            .map(|i| format!("«{}»", i.name))
            .collect();
        if !unchecked.is_empty() {
            warnings.push(format!(
                "no consta que hayas comprobado con su titular la huella de {}",
                unchecked.join(", ")
            ));
        }

        let res = (|| -> Result<(PathBuf, crypton_format::EncryptSummary)> {
            let reader: Box<dyn Read + '_> = match source {
                Source::File(input) => Box::new(self.progress_reader(input)?),
                Source::Text(text) => Box::new(text.as_bytes()),
            };
            let mut out = AtomicOutput::create(output, overwrite)?;
            let summary = {
                let mut w = BulkWriter::new(out.file(), self.profile().write_size());
                let s = crypton_format::encrypt(
                    reader,
                    &mut w,
                    &keys,
                    &EncryptOptions {
                        block_size: self.profile().default_block_size(),
                        signer: signer_keys.as_ref().map(|k| Signer {
                            x25519_public: k.x25519().public_key(),
                            xwing_digest: k.xwing_digest(),
                            ed25519: k.ed25519(),
                        }),
                        hide_recipient_count,
                        format: if hybrid {
                            WriteFormat::V1Hybrid
                        } else {
                            WriteFormat::V1
                        },
                    },
                )?;
                w.flush()?;
                s
            };
            let path = out.commit()?;
            Ok((path, summary))
        })()
        .map_err(|e| self.cancelled_or(e));

        match res {
            Ok((path, s)) => {
                self.event(
                    "encrypt",
                    Outcome::Ok,
                    Some(&format!(
                        "recipients={} blocks={} signed={} hybrid={hybrid}",
                        ids.len(),
                        s.blocks,
                        signer_id.is_some()
                    )),
                );
                Ok(EncryptReport {
                    output: path,
                    container_sha256: hex::encode(s.container_sha256),
                    recipients: ids,
                    signed_by: signer_id,
                    plaintext_len: s.plaintext_len,
                    container_len: s.container_len,
                    blocks: s.blocks,
                    hybrid,
                    warnings,
                })
            }
            Err(e) => {
                self.event("encrypt", Outcome::Failed, None);
                Err(e)
            }
        }
    }

    /// Claves privadas con las que se puede descifrar: identidades propias
    /// activas o *sustituidas* por rotación. Una identidad comprometida o
    /// dada de baja no opera (ST-13). Las de un token van al final, para no
    /// usarlo sin necesidad, y las que no se pueden abrir ahora se devuelven
    /// aparte: pueden no hacer falta.
    fn active_keys(&self, unlocked: &Unlocked) -> Result<ActiveKeys> {
        let mut ids: Vec<_> = self
            .keystore
            .identities()
            .iter()
            .filter(|i| i.trust.can_decrypt())
            .collect();
        ids.sort_by_key(|i| i.token().is_some());
        let (mut keys, mut unavailable) = (vec![], None);
        for i in ids {
            match self
                .keystore
                .identity_keys(unlocked, &i.document.fingerprint()?)
            {
                Ok(k) => keys.push(k),
                Err(e @ Error::Token(_)) => {
                    unavailable.get_or_insert(e);
                }
                Err(e) => return Err(e),
            }
        }
        Ok(ActiveKeys { keys, unavailable })
    }

    /// ST-14, D-11: avisa si la información de revocación está obsoleta. Si
    /// además supera el plazo de bloqueo y la operación confía en un contacto
    /// (`enforce`), la rechaza.
    fn revocation_check(&self, enforce: bool) -> Result<Vec<String>> {
        let status = self.revocation_status();
        match status.warning(now_unix()) {
            None => Ok(vec![]),
            Some(w) if enforce && status.freshness.is_blocked() => {
                Err(Error::StaleRevocationList(w))
            }
            Some(w) => Ok(vec![w]),
        }
    }

    fn signature_depends_on_contact(status: &SignatureStatus) -> bool {
        matches!(status, SignatureStatus::Known(i) if !i.local)
    }

    /// Identifica al firmante verificado por el formato.
    fn signature_status(&self, signer: Option<SignerPublic>) -> SignatureStatus {
        match signer {
            None => SignatureStatus::Unsigned,
            Some(sp) => {
                let fp = fingerprint_of(
                    &sp.x25519_public,
                    &sp.ed25519_public,
                    sp.xwing_digest.as_ref(),
                );
                match self.identities().into_iter().find(|i| i.fingerprint == fp) {
                    Some(i) => SignatureStatus::Known(i),
                    None => SignatureStatus::Unknown(fp),
                }
            }
        }
    }

    fn decrypt_into<W: Write>(
        &self,
        unlocked: &Unlocked,
        input: &Path,
        output: W,
    ) -> Result<crypton_format::DecryptSummary> {
        let ActiveKeys { keys, unavailable } = self.active_keys(unlocked)?;
        let dks: Vec<DecryptionKey<'_>> = keys
            .iter()
            .map(|k| DecryptionKey {
                fingerprint: k.fingerprint(),
                secret: k.x25519(),
                xwing: k.xwing(),
            })
            .collect();
        let reader = self.progress_reader(input)?;
        crypton_format::decrypt(reader, output, &dks).map_err(|e| match (e, unavailable) {
            // Quizá era para la identidad de un token que falta: no se afirma
            // que no se es destinatario sin haberlo comprobado.
            (Error::NotRecipient, Some(missing)) => missing,
            (e, _) => self.cancelled_or(e),
        })
    }

    /// CU-03: descifra. El resultado solo aparece en `output` si todo el
    /// contenedor se verificó; ante cualquier fallo no queda nada en disco.
    pub fn decrypt_file(
        &self,
        credential: &Credential,
        input: &Path,
        output: &Path,
        overwrite: bool,
    ) -> Result<DecryptReport> {
        self.decrypt_file_with(credential, input, output, overwrite, false)
    }

    /// Como `decrypt_file`, pero además exige la firma válida de una
    /// identidad conocida y activa (CU-02). Si no la hay, no se escribe nada
    /// y devuelve `UntrustedSignature`.
    pub fn decrypt_file_signed_only(
        &self,
        credential: &Credential,
        input: &Path,
        output: &Path,
        overwrite: bool,
    ) -> Result<DecryptReport> {
        self.decrypt_file_with(credential, input, output, overwrite, true)
    }

    fn decrypt_file_with(
        &self,
        credential: &Credential,
        input: &Path,
        output: &Path,
        overwrite: bool,
        require_trusted_signature: bool,
    ) -> Result<DecryptReport> {
        let unlocked = self.unlock_for(credential, Operation::Decrypt)?;
        let res = (|| -> Result<(PathBuf, crypton_format::DecryptSummary, DecryptReport)> {
            let mut out = AtomicOutput::create(output, overwrite)?;
            let summary = {
                let mut w = BulkWriter::new(out.file(), self.profile().write_size());
                let s = self.decrypt_into(&unlocked, input, &mut w)?;
                w.flush()?;
                s
            };
            let status = self.signature_status(summary.signer);
            if require_trusted_signature && !status.is_trusted() {
                // `out` se descarta: el temporal se borra sin publicar nada.
                return Err(Error::UntrustedSignature(status.describe()));
            }
            // Exigir la firma de un contacto confía en que no esté revocado.
            // Descifrar lo propio nunca se bloquea; solo se avisa.
            let warnings = self.revocation_check(
                require_trusted_signature && Self::signature_depends_on_contact(&status),
            )?;
            if crypton_platform::is_from_internet(input) {
                out.mark_from_internet();
            }
            let mut report = DecryptReport {
                unfinished: 0,
                output: output.to_path_buf(),
                recipient: self.resolve(&summary.recipient.to_hex())?,
                signature: status,
                plaintext_len: summary.plaintext_len,
                blocks: summary.blocks,
                warnings,
            };
            // Lo último: después no puede fallar nada.
            report.output = out.commit()?;
            Ok((report.output.clone(), summary, report))
        })();
        match res {
            Ok((path, s, report)) => {
                self.event(
                    "decrypt",
                    Outcome::Ok,
                    Some(&format!(
                        "blocks={} signed={}",
                        s.blocks,
                        s.signer.is_some()
                    )),
                );
                Ok(DecryptReport {
                    unfinished: crypton_storage::abandoned_temps(output_folder(&path))
                        .map_or(0, |v| v.len()),
                    ..report
                })
            }
            Err(e) => {
                self.event(
                    "decrypt",
                    if e.is_integrity()
                        || matches!(
                            e,
                            Error::UntrustedSignature(_) | Error::StaleRevocationList(_)
                        )
                    {
                        Outcome::Denied
                    } else {
                        Outcome::Failed
                    },
                    None,
                );
                Err(e)
            }
        }
    }

    /// CU-04: verifica integridad y autenticidad completas sin escribir nada.
    pub fn verify_file(&self, credential: &Credential, input: &Path) -> Result<VerifyReport> {
        let unlocked = self.unlock_for(credential, Operation::Verify)?;
        match self.decrypt_into(&unlocked, input, io::sink()) {
            Ok(s) => {
                self.event("verify", Outcome::Ok, Some(&format!("blocks={}", s.blocks)));
                let signature = self.signature_status(s.signer);
                let warnings = self.revocation_check(false)?;
                Ok(VerifyReport {
                    recipient: self.resolve(&s.recipient.to_hex())?,
                    signature,
                    plaintext_len: s.plaintext_len,
                    blocks: s.blocks,
                    warnings,
                })
            }
            Err(e) => {
                self.event("verify", Outcome::Denied, None);
                Err(e)
            }
        }
    }

    /// Lee en memoria un contenedor con texto, sin escribir nada en el disco. El
    /// texto solo se entrega si todo el contenedor se verificó.
    pub fn read_text(&self, credential: &Credential, input: &Path) -> Result<TextReport> {
        let unlocked = self.unlock_for(credential, Operation::Decrypt)?;
        let res = (|| {
            let mut sink = TextSink {
                buf: Secret::new(Vec::with_capacity(MAX_TEXT_LEN)),
                too_long: false,
            };
            let s = match self.decrypt_into(&unlocked, input, &mut sink) {
                Err(_) if sink.too_long => {
                    return Err(Error::Policy(format!(
                        "el contenido pasa de {} KiB: descífralo a un archivo",
                        MAX_TEXT_LEN / 1024
                    )))
                }
                r => r?,
            };
            let bytes = std::mem::take(sink.buf.expose_mut());
            let text = String::from_utf8(bytes).map(Secret::new).map_err(|e| {
                drop(Secret::new(e.into_bytes()));
                Error::Policy(
                    "el contenido no es un texto que se pueda leer aquí: descífralo a un archivo"
                        .into(),
                )
            })?;
            let report = VerifyReport {
                recipient: self.resolve(&s.recipient.to_hex())?,
                signature: self.signature_status(s.signer),
                plaintext_len: s.plaintext_len,
                blocks: s.blocks,
                warnings: self.revocation_check(false)?,
            };
            Ok(TextReport { report, text })
        })();
        match &res {
            Ok(r) => self.event(
                "decrypt",
                Outcome::Ok,
                Some(&format!("blocks={} view=true", r.report.blocks)),
            ),
            Err(e) => self.event(
                "decrypt",
                if e.is_integrity() {
                    Outcome::Denied
                } else {
                    Outcome::Failed
                },
                None,
            ),
        }
        res
    }

    /// Borra el archivo original después de cifrarlo. Solo lo hace si el contenedor
    /// se puede abrir aquí, se verifica entero y contiene exactamente ese archivo.
    /// Borrar no impide que se pueda recuperar del disco.
    pub fn remove_original(
        &self,
        credential: &Credential,
        original: &Path,
        container: &Path,
    ) -> Result<()> {
        let unlocked = self.unlock_for(credential, Operation::Decrypt)?;
        let res = (|| {
            let before = std::fs::symlink_metadata(original)?;
            if !before.is_file() {
                return Err(Error::Policy(
                    "el original es un acceso a otro archivo: no se ha borrado".into(),
                ));
            }
            let differs = || {
                Error::Policy("el original ya no es igual que lo cifrado: no se ha borrado".into())
            };
            let mut same = SameAs {
                file: BufReader::new(File::open(original)?),
                differs: false,
            };
            match self.decrypt_into(&unlocked, container, &mut same) {
                Err(_) if same.differs => return Err(differs()),
                r => r?,
            };
            // Ni más largo, ni cambiado mientras se comparaba.
            let after = std::fs::symlink_metadata(original)?;
            let stamp = |m: &std::fs::Metadata| (m.is_file(), m.len(), m.modified().ok());
            if !same.file.fill_buf()?.is_empty() || stamp(&before) != stamp(&after) {
                return Err(differs());
            }
            drop(same);
            std::fs::remove_file(original)?;
            Ok(())
        })();
        let outcome = match &res {
            Ok(()) => Outcome::Ok,
            Err(_) => Outcome::Failed,
        };
        self.event("original.remove", outcome, None);
        res
    }

    /// CU-06 / RF-05: metadatos públicos, sin credencial ni claves.
    pub fn inspect_file(input: &Path, known: Option<&Crypton>) -> Result<InspectReport> {
        let container_len = std::fs::metadata(input)?.len();
        let info = crypton_format::inspect(BufReader::new(File::open(input)?))?;
        let ids = known.map(|c| c.identities()).unwrap_or_default();
        let recipients = info
            .recipient_refs
            .iter()
            .map(|r| {
                (
                    hex::encode(r),
                    ids.iter().find(|i| &i.fingerprint.short() == r).cloned(),
                )
            })
            .collect();
        Ok(InspectReport {
            info,
            container_len,
            recipients,
        })
    }

    // ---- ciclo de vida de claves (RF-16, CU-15) ------------------------

    /// Cambia la credencial de la cuenta en uso. Deriva una clave nueva con
    /// los parámetros actuales del perfil y renueva la del almacén, para que la
    /// credencial anterior no abra nada de lo que se guarde después. Las
    /// identidades no cambian. Devuelve un aviso si la del almacén no se renovó.
    pub fn change_credential(
        &mut self,
        current: &Credential,
        new: &Credential,
    ) -> Result<Option<String>> {
        if current.expose() == new.expose() {
            return Err(Error::Policy(
                "la credencial nueva debe ser distinta de la actual".into(),
            ));
        }
        let access = self.authorize(current, Operation::ChangeOwnCredential)?;
        let params = self.profile().argon2();
        let change = AccessChange {
            params: Some(params),
            ..AccessChange::none(new)
        };
        let renewal = self.renew_master(&access, change);
        let done = match renewal {
            Ok(()) => Ok(()),
            Err(_) => self.keystore.change_credential(&access, new, params),
        };
        match done {
            Ok(()) => {
                self.event("credential.change", Outcome::Ok, None);
                self.note_credential_change();
                Ok(renewal.err().flatten())
            }
            Err(e) => {
                self.event("credential.change", Outcome::Failed, None);
                Err(e)
            }
        }
    }

    /// Rota una identidad propia: crea una nueva (con el mismo nombre si no se
    /// indica otro) y revoca la anterior como sustituida, nombrando a la nueva.
    pub fn rotate_identity(
        &mut self,
        credential: &Credential,
        selector: &str,
        new_name: Option<&str>,
    ) -> Result<RotationReport> {
        let old = self.resolve(selector)?;
        if !old.local {
            return Err(Error::Policy(
                "solo se pueden rotar identidades propias".into(),
            ));
        }
        let name = new_name.unwrap_or(&old.name).to_owned();
        let unlocked = self.unlock_for(credential, Operation::RotateIdentity)?;
        let res = self
            .keystore
            .rotate_identity(&unlocked, &old.fingerprint, &name, now_unix());
        match res {
            Ok((new, record)) => {
                let new_fp = new.fingerprint();
                self.event(
                    "identity.rotate",
                    Outcome::Ok,
                    Some(&format!(
                        "{} -> {}",
                        old.fingerprint.display_short(),
                        new_fp.display_short()
                    )),
                );
                Ok(RotationReport {
                    old: self.resolve(&old.fingerprint.to_hex())?,
                    new: self.resolve(&new_fp.to_hex())?,
                    revocation_json: crypton_storage::to_json_pretty(&record)?,
                    document_json: self.export_identity(&new_fp.to_hex())?,
                    change_json: self.export_identity_change(&old.fingerprint.to_hex())?,
                })
            }
            Err(e) => {
                self.event("identity.rotate", Outcome::Failed, None);
                Err(e)
            }
        }
    }

    /// Certificado de revocación anticipado (JSON) para guardar fuera del
    /// equipo: permite revocar la identidad aunque se pierdan las claves o la
    /// credencial. No cambia el estado de la identidad.
    pub fn revocation_certificate(
        &self,
        credential: &Credential,
        selector: &str,
        reason: RevocationReason,
    ) -> Result<String> {
        let id = self.resolve(selector)?;
        if !id.local {
            return Err(Error::Policy(
                "solo se emiten certificados de identidades propias".into(),
            ));
        }
        let unlocked = self.unlock_for(credential, Operation::RevocationCertificate)?;
        let rec =
            self.keystore
                .revocation_certificate(&unlocked, &id.fingerprint, reason, now_unix())?;
        self.event(
            "identity.revocation-cert",
            Outcome::Ok,
            Some(&id.fingerprint.display_short()),
        );
        crypton_storage::to_json_pretty(&rec)
    }

    /// Comprueba una copia de seguridad sin restaurarla (HU-11) con una
    /// cuenta de la copia (`None`: la única que tenga).
    pub fn verify_backup(
        backup: &Path,
        account: Option<&str>,
        credential: &Credential,
        key_file: Option<&KeyFile>,
    ) -> Result<BackupSummary> {
        let json = crypton_platform::read_document(backup)?;
        Keystore::verify_backup(&json, account, credential, key_file)
    }

    // ---- copia de seguridad (CU-15) ------------------------------------

    pub fn backup(
        &self,
        credential: &Credential,
        output: &Path,
        overwrite: bool,
    ) -> Result<PathBuf> {
        let unlocked = self.unlock_for(credential, Operation::Backup)?;
        let json = self.keystore.export_backup(&unlocked, now_unix())?;
        let mut out = AtomicOutput::create(output, overwrite)?;
        out.file().write_all(json.as_bytes())?;
        let p = out.commit()?;
        self.event("backup", Outcome::Ok, None);
        self.save_backup_state();
        Ok(p)
    }

    /// Anota qué contiene la copia recién hecha. Un fallo no la invalida: solo
    /// se seguirá recordando hacerla.
    fn save_backup_state(&self) {
        let st = BackupState {
            last_unix: now_unix(),
            identities: self.own_fingerprints(),
            credential_changed: false,
        };
        let _ = crypton_storage::write_json_atomic(&self.home().join(BACKUP_STATE_FILE), &st);
    }

    fn own_fingerprints(&self) -> Vec<String> {
        self.keystore
            .identities()
            .iter()
            .filter_map(|i| i.document.fingerprint().ok())
            .map(|f| f.to_hex())
            .collect()
    }

    fn backup_state(&self) -> Option<BackupState> {
        crypton_storage::read_json(&self.home().join(BACKUP_STATE_FILE)).ok()
    }

    /// La última copia se abre con la credencial de antes.
    fn note_credential_change(&self) {
        if let Some(mut st) = self.backup_state() {
            st.credential_changed = true;
            let _ = crypton_storage::write_json_atomic(&self.home().join(BACKUP_STATE_FILE), &st);
        }
    }

    /// Última copia de seguridad hecha desde esta carpeta y qué le falta.
    pub fn backup_status(&self) -> BackupStatus {
        let own = self.own_fingerprints();
        let needed = !own.is_empty();
        match self.backup_state() {
            Some(st) => BackupStatus {
                last_unix: Some(st.last_unix),
                missing: own.iter().filter(|f| !st.identities.contains(f)).count(),
                credential_changed: st.credential_changed,
                needed,
            },
            None => BackupStatus {
                needed,
                ..Default::default()
            },
        }
    }

    /// Restaura una copia en un directorio sin almacén. Exige la credencial
    /// de una cuenta de administrador de la copia.
    pub fn restore(
        home: &Path,
        backup: &Path,
        account: Option<&str>,
        credential: &Credential,
        key_file: Option<&KeyFile>,
    ) -> Result<Self> {
        let json = crypton_platform::read_document(backup)?;
        let ks = Keystore::restore_backup(home, &json, account, credential, key_file)?;
        let mut me = Self::from_keystore(ks);
        if let Some(a) = account {
            me.select_account(Some(a))?;
        }
        me.event("restore", Outcome::Ok, None);
        me.save_backup_state();
        Ok(me)
    }

    // ---- revocación y antigüedad (ST-14, ADR-0013) ---------------------

    /// Estado de la información de revocación. No exige autenticación.
    pub fn revocation_status(&self) -> RevocationStatus {
        let policy = self.keystore.revocation_policy();
        let ids = self.identities();
        RevocationStatus {
            freshness: self.keystore.revocation_freshness(now_unix()),
            warn_age_secs: self.keystore.revocation_warn_age_secs(),
            block_age_secs: self.keystore.revocation_block_age_secs(),
            from_profile: policy.warn_age_secs.is_none()
                && self.keystore.revocation_block_age_secs()
                    == self.profile().revocation_block_age_secs(),
            authorities: policy
                .authorities
                .iter()
                .filter_map(|a| {
                    let fp = a.fingerprint().ok()?;
                    Some(AuthoritySummary {
                        fingerprint: fp,
                        identity: ids.iter().find(|i| i.fingerprint == fp).cloned(),
                        last_issued_unix: a.last_issued_unix,
                        last_sequence: a.last_sequence,
                    })
                })
                .collect(),
        }
    }

    /// Cambia los plazos de aviso y de bloqueo, en días (`Some(None)` vuelve
    /// al del perfil). Solo un administrador.
    pub fn set_revocation_policy(
        &mut self,
        credential: &Credential,
        warn_days: Option<Option<u64>>,
        block_days: Option<Option<u64>>,
    ) -> Result<RevocationStatus> {
        self.authorize(credential, Operation::ManageRevocationPolicy)?;
        let secs = |d: Option<Option<u64>>| d.map(|d| d.map(|d| d.saturating_mul(DAY_SECS)));
        self.keystore
            .set_revocation_policy(secs(warn_days), secs(block_days))?;
        self.event("revocation.policy", Outcome::Ok, None);
        Ok(self.revocation_status())
    }

    /// Confía en una identidad conocida como autoridad de revocación.
    pub fn add_revocation_authority(
        &mut self,
        credential: &Credential,
        selector: &str,
    ) -> Result<IdentitySummary> {
        let id = self.resolve(selector)?;
        self.authorize(credential, Operation::ManageRevocationPolicy)?;
        self.keystore.add_authority(&id.fingerprint, now_unix())?;
        self.event(
            "revocation.authority-add",
            Outcome::Ok,
            Some(&id.fingerprint.display_short()),
        );
        Ok(id)
    }

    pub fn remove_revocation_authority(
        &mut self,
        credential: &Credential,
        selector: &str,
    ) -> Result<Fingerprint> {
        // La autoridad puede haber dejado de ser una identidad conocida.
        let fp = match self.resolve(selector) {
            Ok(id) => id.fingerprint,
            Err(_) => self
                .revocation_status()
                .authorities
                .into_iter()
                .map(|a| a.fingerprint)
                .find(|fp| fp.matches_prefix(selector))
                .ok_or_else(|| Error::IdentityNotFound(selector.to_owned()))?,
        };
        self.authorize(credential, Operation::ManageRevocationPolicy)?;
        self.keystore.remove_authority(&fp)?;
        self.event(
            "revocation.authority-remove",
            Outcome::Ok,
            Some(&fp.display_short()),
        );
        Ok(fp)
    }

    /// Emite (JSON) la lista de revocación de esta instalación firmada por
    /// una identidad propia activa, que pasa a ser autoridad local.
    pub fn issue_revocation_list(
        &mut self,
        credential: &Credential,
        issuer: &str,
    ) -> Result<String> {
        let id = self.resolve(issuer)?;
        if !id.local {
            return Err(Error::Policy(
                "solo una identidad propia puede emitir listas".into(),
            ));
        }
        let unlocked = self.unlock_for(credential, Operation::IssueRevocationList)?;
        match self
            .keystore
            .issue_revocation_list(&unlocked, &id.fingerprint, now_unix())
        {
            Ok(list) => {
                self.event(
                    "revocation.issue-list",
                    Outcome::Ok,
                    Some(&format!(
                        "issuer={} seq={} entries={}",
                        id.fingerprint.display_short(),
                        list.sequence,
                        list.entries.len()
                    )),
                );
                crypton_storage::to_json_pretty(&list)
            }
            Err(e) => {
                self.event("revocation.issue-list", Outcome::Failed, None);
                Err(e)
            }
        }
    }

    /// Aplica una lista de revocación de una autoridad de confianza. Como un
    /// registro de revocación, no exige autenticación: solo quita confianza,
    /// y su firma y su secuencia se comprueban.
    pub fn import_revocation_list(&mut self, list_json: &str) -> Result<RevocationListReport> {
        let list: RevocationList =
            crypton_storage::read_json_str(list_json, "lista de revocación")?;
        let before = self.identities();
        match self.keystore.import_revocation_list(&list, now_unix()) {
            Ok(r) => {
                self.event(
                    "revocation.import-list",
                    Outcome::Ok,
                    Some(&format!(
                        "issuer={} seq={} revoked={}",
                        r.issuer.display_short(),
                        r.sequence,
                        r.newly_revoked.len()
                    )),
                );
                Ok(RevocationListReport {
                    issuer: self.resolve(&r.issuer.to_hex())?,
                    issued_at_unix: r.issued_at_unix,
                    sequence: r.sequence,
                    newly_revoked: r
                        .newly_revoked
                        .iter()
                        .filter_map(|fp| self.resolve(&fp.to_hex()).ok())
                        .collect(),
                    distrusted: self.distrusted(&before, &r.newly_revoked),
                    unknown_entries: r.unknown_entries,
                })
            }
            Err(e) => {
                self.event("revocation.import-list", Outcome::Denied, None);
                Err(e)
            }
        }
    }

    // ---- diagnóstico (RF-11, CU-11) ------------------------------------

    /// Resumen del estado para Guardian (ADR-0024): solo cantidades y
    /// resultados. No exige autenticación, porque no usa ninguna clave.
    pub fn health(&self) -> KeystoreHealth {
        let now = now_unix();
        let accounts = self.accounts();
        let revocation = self.revocation_status();
        let known = |a: &&AuthoritySummary| a.identity.is_some();
        KeystoreHealth {
            accounts_locked: accounts
                .iter()
                .filter(|a| a.locked_until_unix.is_some())
                .count(),
            admin_accounts: accounts.iter().filter(|a| a.role == Role::Admin).count(),
            authorities_unknown: revocation.authorities.iter().filter(|a| !known(a)).count(),
            authorities_revoked: revocation
                .authorities
                .iter()
                .filter(|a| a.identity.as_ref().is_some_and(|i| !i.trust.is_active()))
                .count(),
            revocation: revocation.health(now),
            own_identities_active: self
                .identities()
                .iter()
                .filter(|i| i.local && i.trust.is_active())
                .count(),
            leftover_temps: crypton_storage::stale_temps(self.home())
                .map(|v| v.len())
                .unwrap_or(0),
            backup: self.backup_status().health(now),
        }
    }

    /// Diagnóstico del almacén para el operador o el administrador. No
    /// desella ninguna clave: el operador no tiene acceso a ellas.
    pub fn diagnose(&self, credential: &Credential) -> Result<DiagnosticReport> {
        self.authorize(credential, Operation::Diagnose)?;
        let ids = self.identities();
        let accounts = self.accounts();
        let revocation = self.revocation_status();
        let health = self.health();
        // Un registro dañado también se enseña.
        let events = std::fs::read(self.log.path()).unwrap_or_default();
        let events = String::from_utf8_lossy(&events);
        let lines: Vec<&str> = events.lines().filter(|l| !l.trim().is_empty()).collect();

        self.event(
            "diagnose",
            Outcome::Ok,
            Some(&format!("findings={}", health.problems())),
        );
        Ok(DiagnosticReport {
            home: self.home().to_path_buf(),
            profile: self.profile(),
            keystore_format: crypton_keystore::KEYSTORE_FORMAT,
            identities_total: ids.iter().filter(|i| i.local).count(),
            identities_active: ids
                .iter()
                .filter(|i| i.local && i.trust.is_active())
                .count(),
            contacts_total: ids.iter().filter(|i| !i.local).count(),
            contacts_active: ids
                .iter()
                .filter(|i| !i.local && i.trust.is_active())
                .count(),
            accounts,
            revocation,
            leftover_temp_files: health.leftover_temps,
            event_log_entries: lines.len(),
            recent_events: lines[lines.len().saturating_sub(10)..]
                .iter()
                .map(|l| (*l).to_owned())
                .collect(),
            health,
            storage: storage_health(self.home()),
        })
    }
}
