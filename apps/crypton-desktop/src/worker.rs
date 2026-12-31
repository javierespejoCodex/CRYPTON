//! Ejecución de operaciones en un hilo aparte.
//!
//! Argon2id tarda una fracción de segundo a propósito: si se ejecutara en el
//! hilo de la interfaz, la ventana se congelaría. El trabajador ejecuta una
//! operación cada vez sobre la API y devuelve el resultado por un canal.

use std::path::PathBuf;
use std::sync::{mpsc, Arc, Mutex};

use crate::i18n::{self, tr, tr_dyn, trf};
use crate::mail::{self, MailDone};
use crypton_api::portable::{verify_medium, MediumReport};
use crypton_api::{
    AccountSummary, BackupStatus, ContactImport, Credential, Crypton, DecryptReport,
    DiagnosticReport, EncryptChoices, EncryptReport, Error, FailedLogins, Fingerprint,
    IdentitySummary, InspectReport, KeyFile, KeystoreHealth, Profile, Progress, RevocationReason,
    RevocationStatus, Role, Secret, TextReport, VerifyReport,
};

/// Operación solicitada por la interfaz.
#[derive(Debug)]
pub enum Job {
    Init {
        home: PathBuf,
        profile: Profile,
        credential: Credential,
    },
    /// Restaura una copia de seguridad en la carpeta de datos (sin almacén).
    Restore {
        home: PathBuf,
        backup: PathBuf,
        account: Option<String>,
        credential: Credential,
        key_file: Option<PathBuf>,
    },
    Unlock {
        /// Cuenta elegida; `None`: la única que haya.
        account: Option<String>,
        credential: Credential,
        /// Archivo de clave (segundo factor), si la cuenta lo exige.
        key_file: Option<PathBuf>,
    },
    /// Borra de una carpeta los restos de operaciones cortadas de golpe.
    RemoveUnfinished {
        folder: PathBuf,
    },
    /// Comprueba otra copia de CRYPTON con la clave de publicación de esta.
    CheckCopy {
        root: PathBuf,
        key: Option<[u8; 32]>,
    },
    /// Borra un archivo que se descifró en esta sesión.
    RemovePlain {
        path: PathBuf,
    },
    /// Borra los originales (archivo, contenedor) tras comprobar cada contenedor.
    RemoveOriginals {
        credential: Credential,
        items: Vec<(PathBuf, PathBuf)>,
    },
    /// Crea (`Some`, ruta nueva) o retira (`None`) el archivo de clave de la
    /// cuenta en uso.
    SetKeyFile {
        credential: Credential,
        output: Option<PathBuf>,
    },
    CreateIdentity {
        credential: Credential,
        name: String,
    },
    ImportContact {
        credential: Credential,
        path: PathBuf,
    },
    ImportRevocation {
        path: PathBuf,
    },
    ExportIdentity {
        fingerprint: Fingerprint,
        path: PathBuf,
    },
    Revoke {
        credential: Credential,
        fingerprint: Fingerprint,
        reason: RevocationReason,
        path: PathBuf,
    },
    RemoveContact {
        credential: Credential,
        fingerprint: Fingerprint,
    },
    RevokeContact {
        credential: Credential,
        fingerprint: Fingerprint,
        reason: RevocationReason,
    },
    Encrypt {
        credential: Credential,
        input: PathBuf,
        output: PathBuf,
        recipients: Vec<Fingerprint>,
        sign_as: Option<Fingerprint>,
        overwrite: bool,
        hide_recipient_count: bool,
        hybrid: bool,
    },
    /// Una nota escrita en la aplicación.
    EncryptText {
        credential: Credential,
        text: Secret<String>,
        output: PathBuf,
        recipients: Vec<Fingerprint>,
        sign_as: Option<Fingerprint>,
        overwrite: bool,
        hide_recipient_count: bool,
        hybrid: bool,
    },
    /// Varios archivos, cada uno en su propio contenedor (entrada, salida).
    EncryptMany {
        credential: Credential,
        items: Vec<(PathBuf, PathBuf)>,
        recipients: Vec<Fingerprint>,
        sign_as: Option<Fingerprint>,
        overwrite: bool,
        hide_recipient_count: bool,
        hybrid: bool,
    },
    Decrypt {
        credential: Credential,
        input: PathBuf,
        output: PathBuf,
        overwrite: bool,
    },
    /// Descifra un texto en memoria, sin escribir nada.
    ReadText {
        credential: Credential,
        input: PathBuf,
    },
    /// Varios contenedores (entrada, salida). Uno que falle no detiene al resto.
    DecryptMany {
        credential: Credential,
        items: Vec<(PathBuf, PathBuf)>,
        overwrite: bool,
        /// Solo con firma válida de una identidad conocida y activa.
        require_signature: bool,
    },
    Verify {
        credential: Credential,
        input: PathBuf,
    },
    Inspect {
        input: PathBuf,
    },
    /// Copia un contenedor (importar al medio o exportar) tras comprobar su
    /// estructura. Nunca sobrescribe.
    CopyFile {
        from: PathBuf,
        to: PathBuf,
    },
    Backup {
        credential: Credential,
        output: PathBuf,
    },
    ChangeCredential {
        current: Credential,
        new: Credential,
    },
    Rotate {
        credential: Credential,
        fingerprint: Fingerprint,
        name: String,
        dir: PathBuf,
    },
    /// Vuelve a guardar el cambio de una identidad ya sustituida.
    ExportChange {
        fingerprint: Fingerprint,
        path: PathBuf,
    },
    /// Marca (o desmarca) la huella de un contacto como comprobada.
    VerifyContact {
        credential: Credential,
        fingerprint: Fingerprint,
        verified: bool,
        claim: Option<String>,
    },
    RevocationCert {
        credential: Credential,
        fingerprint: Fingerprint,
        path: PathBuf,
    },
    VerifyBackup {
        account: Option<String>,
        credential: Credential,
        key_file: Option<PathBuf>,
        path: PathBuf,
    },
    AddAccount {
        credential: Credential,
        name: String,
        role: Role,
        new: Credential,
    },
    RemoveAccount {
        credential: Credential,
        name: String,
    },
    UnblockAccount {
        credential: Credential,
        name: String,
    },
    AddAuthority {
        credential: Credential,
        fingerprint: Fingerprint,
    },
    RemoveAuthority {
        credential: Credential,
        fingerprint: Fingerprint,
    },
    SetRevocationPolicy {
        credential: Credential,
        /// `Some(None)`: volver a la antigüedad del perfil.
        warn_days: Option<Option<u64>>,
        block_days: Option<Option<u64>>,
    },
    IssueRevocationList {
        credential: Credential,
        issuer: Fingerprint,
        path: PathBuf,
    },
    ImportRevocationList {
        path: PathBuf,
    },
    Diagnose {
        credential: Credential,
    },
    /// Mensajes (etapa 3).
    Mail {
        credential: Credential,
        action: mail::Action,
    },
}

impl Job {
    /// Descripción para la barra de estado.
    pub fn label(&self) -> &'static str {
        match self {
            Job::Init { .. } => tr("Creando el almacén de claves…"),
            Job::Restore { .. } => tr("Restaurando la copia de seguridad…"),
            Job::Unlock { .. } => tr("Comprobando la credencial…"),
            Job::CreateIdentity { .. } => tr("Creando la identidad…"),
            Job::ImportContact { .. } => tr("Importando el contacto…"),
            Job::ImportRevocation { .. } => tr("Aplicando la revocación…"),
            Job::ExportIdentity { .. } | Job::ExportChange { .. } => tr("Exportando la identidad…"),
            Job::VerifyContact { .. } => tr("Guardando la comprobación…"),
            Job::Revoke { .. } => tr("Revocando la identidad…"),
            Job::RemoveContact { .. } => tr("Eliminando el contacto…"),
            Job::RevokeContact { .. } => tr("Revocando el contacto…"),
            Job::AddAccount { .. } => tr("Creando la cuenta…"),
            Job::RemoveAccount { .. } => tr("Eliminando la cuenta…"),
            Job::UnblockAccount { .. } => tr("Desbloqueando la cuenta…"),
            Job::AddAuthority { .. } | Job::RemoveAuthority { .. } => {
                tr("Cambiando las autoridades de revocación…")
            }
            Job::SetRevocationPolicy { .. } => tr("Cambiando la política de revocación…"),
            Job::IssueRevocationList { .. } => tr("Emitiendo la lista de revocación…"),
            Job::ImportRevocationList { .. } => tr("Aplicando la lista de revocación…"),
            Job::Mail { action, .. } => action.label(),
            Job::Diagnose { .. } => tr("Diagnosticando…"),
            Job::Encrypt { .. } | Job::EncryptText { .. } => tr("Cifrando…"),
            Job::EncryptMany { .. } => tr("Cifrando los archivos…"),
            Job::Decrypt { .. } | Job::DecryptMany { .. } | Job::ReadText { .. } => {
                tr("Verificando y descifrando…")
            }
            Job::Verify { .. } => tr("Verificando…"),
            Job::Inspect { .. } => tr("Leyendo metadatos…"),
            Job::CopyFile { .. } => tr("Copiando el contenedor…"),
            Job::RemoveUnfinished { .. } => tr("Borrando restos…"),
            Job::CheckCopy { .. } => tr("Comprobando la copia de CRYPTON…"),
            Job::RemovePlain { .. } => tr("Borrando el archivo…"),
            Job::RemoveOriginals { .. } => tr("Comprobando y borrando…"),
            Job::Backup { .. } => tr("Guardando la copia de seguridad…"),
            Job::ChangeCredential { .. } => tr("Cambiando la credencial…"),
            Job::SetKeyFile { .. } => tr("Cambiando el archivo de clave…"),
            Job::Rotate { .. } => tr("Rotando la identidad…"),
            Job::RevocationCert { .. } => tr("Emitiendo el certificado de revocación…"),
            Job::VerifyBackup { .. } => tr("Comprobando la copia de seguridad…"),
        }
    }

    /// La operación se autoriza con la credencial de la sesión abierta.
    pub fn uses_session_credential(&self) -> bool {
        !matches!(
            self,
            Job::Init { .. }
                | Job::Unlock { .. }
                | Job::Restore { .. }
                | Job::VerifyBackup { .. }
                | Job::CheckCopy { .. }
        )
    }

    /// Operaciones que autentican sin sesión abierta: un fallo cuenta como
    /// intento de acceso fallido, no como pérdida de la sesión.
    pub fn is_unlock(&self) -> bool {
        matches!(self, Job::Unlock { .. } | Job::Restore { .. })
    }
}

/// Resultado correcto de una operación.
#[derive(Debug)]
pub enum Outcome {
    Initialized(Credential, AccountSummary),
    Restored(Credential, AccountSummary),
    /// Con un aviso si la clave del almacén no se pudo renovar.
    CredentialChanged(Credential, Option<String>),
    /// Con los intentos fallidos que hubo antes de entrar.
    Unlocked(Credential, AccountSummary, FailedLogins),
    Diagnosed(DiagnosticReport),
    /// Archivo de clave creado (ruta) o retirado (`None`).
    KeyFileChanged(Option<PathBuf>, Option<String>),
    Message(String),
    /// Hecho, pero hay algo que hacer además.
    MessageAndWarning(String, String),
    ContactImported(ContactImport),
    Encrypted(EncryptReport),
    /// Lote: contenedores creados y, si se detuvo, el archivo que falló.
    EncryptedMany(BatchReport),
    Decrypted(DecryptReport),
    TextRead(TextReport),
    DecryptedMany(DecryptBatch),
    /// Carpeta limpiada y restos que había.
    UnfinishedRemoved(PathBuf, usize),
    PlainRemoved(PathBuf),
    /// Copia de CRYPTON comprobada, o por qué no se ha podido.
    CopyChecked(PathBuf, Result<MediumReport, String>),
    OriginalsRemoved {
        removed: usize,
        /// Los que no se borraron y por qué.
        failed: Vec<(PathBuf, String)>,
    },
    Verified(VerifyReport),
    Inspected(InspectReport),
    Mail(Box<MailDone>),
}

/// Resultado de cifrar varios archivos.
#[derive(Debug, Clone, Default)]
pub struct BatchReport {
    pub reports: Vec<EncryptReport>,
    /// Archivo en el que se detuvo el lote y motivo; los anteriores quedan
    /// cifrados y completos.
    pub failed: Option<(PathBuf, String)>,
    /// Archivos que no llegaron a procesarse.
    pub pending: usize,
}

/// Resultado de descifrar varios contenedores.
#[derive(Debug, Clone, Default)]
pub struct DecryptBatch {
    pub reports: Vec<DecryptReport>,
    /// Contenedores que no se abrieron y motivo; de ellos no se escribe nada.
    pub failed: Vec<(PathBuf, String)>,
    /// No procesados porque se canceló.
    pub pending: usize,
}

#[derive(Debug)]
pub struct Done {
    pub was_unlock: bool,
    /// La operación usaba la credencial de la sesión abierta: si falla la
    /// autenticación, la sesión deja de ser válida. No es así al comprobar
    /// o restaurar una copia, que usan la credencial de la copia.
    pub session_auth: bool,
    pub result: Result<Outcome, Error>,
    /// Identidades tras la operación (para refrescar la vista).
    pub identities: Vec<IdentitySummary>,
    pub profile: Option<Profile>,
    pub view: View,
}

/// Datos públicos del almacén para refrescar la vista (sin secretos).
#[derive(Debug, Clone, Default)]
pub struct View {
    pub accounts: Vec<AccountSummary>,
    pub revocation: Option<RevocationStatus>,
    pub backup: BackupStatus,
    pub health: Option<KeystoreHealth>,
}

impl View {
    fn of(c: &Crypton) -> Self {
        Self {
            accounts: c.accounts(),
            revocation: Some(c.revocation_status()),
            backup: c.backup_status(),
            health: Some(c.health()),
        }
    }
}

pub struct Worker {
    crypton: Arc<Mutex<Option<Crypton>>>,
    tx: mpsc::Sender<Done>,
    rx: mpsc::Receiver<Done>,
    busy: Option<&'static str>,
    /// Progreso y cancelación de la operación en curso.
    progress: Progress,
}

impl std::fmt::Debug for Worker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Worker").field("busy", &self.busy).finish()
    }
}

impl Worker {
    /// Abre el almacén si existe. Devuelve también el error de apertura si el
    /// almacén existe pero no se puede leer.
    pub fn new(home: &std::path::Path) -> (Self, Option<Error>) {
        let (crypton, err) = if Crypton::exists(home) {
            match Crypton::open(home) {
                Ok(c) => (Some(c), None),
                Err(e) => (None, Some(e)),
            }
        } else {
            (None, None)
        };
        let (tx, rx) = mpsc::channel();
        (
            Self {
                crypton: Arc::new(Mutex::new(crypton)),
                tx,
                rx,
                busy: None,
                progress: Progress::new(),
            },
            err,
        )
    }

    pub fn snapshot(&self) -> (bool, Vec<IdentitySummary>, Option<Profile>, View) {
        let g = self.crypton.lock().unwrap_or_else(|p| p.into_inner());
        match g.as_ref() {
            Some(c) => (true, c.identities(), Some(c.profile()), View::of(c)),
            None => (false, vec![], None, View::default()),
        }
    }

    /// Relee el almacén si otro proceso lo cambió y no hay nada en curso.
    pub fn refresh(&self) -> bool {
        if self.busy.is_some() {
            return false;
        }
        let Ok(mut g) = self.crypton.try_lock() else {
            return false;
        };
        // Un error (p. ej. medio retirado) lo dará la siguiente operación.
        g.as_mut()
            .is_some_and(|c| c.may_have_changed() && c.refresh().unwrap_or(false))
    }

    /// Resumen actual para Guardian, si no hay nada en curso.
    pub fn health(&self) -> Option<KeystoreHealth> {
        if self.busy.is_some() {
            return None;
        }
        self.crypton.try_lock().ok()?.as_ref().map(Crypton::health)
    }

    pub fn busy(&self) -> Option<&'static str> {
        self.busy
    }

    /// Progreso de la operación en curso (cifrar, descifrar, verificar).
    pub fn progress(&self) -> Option<&Progress> {
        self.busy.map(|_| &self.progress)
    }

    /// Lanza una operación. Solo una a la vez.
    pub fn submit(&mut self, job: Job, repaint: impl Fn() + Send + 'static) {
        if self.busy.is_some() {
            return;
        }
        self.busy = Some(job.label());
        self.progress = Progress::new();
        let progress = self.progress.clone();
        let crypton = Arc::clone(&self.crypton);
        let tx = self.tx.clone();
        // Los mensajes del resultado, en el idioma de la interfaz.
        let lang = i18n::lang();
        std::thread::spawn(move || {
            i18n::set_lang(lang);
            let was_unlock = job.is_unlock();
            let session_auth = job.uses_session_credential();
            let mut slot = crypton.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(c) = slot.as_ref() {
                c.set_progress(Some(progress));
            }
            let result = run(job, &mut slot);
            if let Some(c) = slot.as_ref() {
                c.set_progress(None);
            }
            let (identities, profile, view) = match slot.as_ref() {
                Some(c) => (c.identities(), Some(c.profile()), View::of(c)),
                None => (vec![], None, View::default()),
            };
            drop(slot);
            let _ = tx.send(Done {
                was_unlock,
                session_auth,
                result,
                identities,
                profile,
                view,
            });
            repaint();
        });
    }

    pub fn poll(&mut self) -> Option<Done> {
        let d = self.rx.try_recv().ok()?;
        self.busy = None;
        Some(d)
    }
}

fn run(job: Job, slot: &mut Option<Crypton>) -> Result<Outcome, Error> {
    if let Job::VerifyBackup {
        account,
        credential,
        key_file,
        path,
    } = job
    {
        let kf = key_file.as_deref().map(KeyFile::read).transpose()?;
        let s = Crypton::verify_backup(&path, account.as_deref(), &credential, kf.as_ref())?;
        return Ok(Outcome::Message(trf("Copia válida: perfil {}, {} cuentas, {} identidades ({} activas), {} contactos; todas las claves se pueden desellar.", &[&s.profile, &s.accounts, &s.identities, &s.active_identities, &s.contacts])));
    }
    if let Job::CheckCopy { root, key } = job {
        let r = verify_medium(&root, key.as_ref()).map_err(|e| tr_dyn(&e.to_string()));
        return Ok(Outcome::CopyChecked(root, r));
    }
    if let Job::Init {
        home,
        profile,
        credential,
    } = job
    {
        let c = Crypton::init(&home, profile, &credential)?;
        let me = c.authenticate(&credential)?;
        *slot = Some(c);
        return Ok(Outcome::Initialized(credential, me));
    }
    if let Job::Restore {
        home,
        backup,
        account,
        credential,
        key_file,
    } = job
    {
        let kf = key_file.as_deref().map(KeyFile::read).transpose()?;
        let c = Crypton::restore(&home, &backup, account.as_deref(), &credential, kf.as_ref())?;
        let me = c.authenticate(&credential)?;
        *slot = Some(c);
        return Ok(Outcome::Restored(credential, me));
    }
    let c = slot
        .as_mut()
        .ok_or_else(|| Error::KeystoreNotFound("(sin almacén abierto)".into()))?;
    // La CLI puede haber cambiado identidades, contactos o revocaciones. Leer
    // metadatos o copiar un contenedor no usa el almacén.
    if !matches!(
        job,
        Job::Inspect { .. }
            | Job::CopyFile { .. }
            | Job::RemoveUnfinished { .. }
            | Job::RemovePlain { .. }
    ) {
        c.refresh()?;
    }
    match job {
        Job::Init { .. } | Job::Restore { .. } => unreachable!("tratado arriba"),
        Job::VerifyBackup { .. } | Job::CheckCopy { .. } => unreachable!("tratado arriba"),
        Job::ChangeCredential { current, new } => {
            let warning = c.change_credential(&current, &new)?;
            Ok(Outcome::CredentialChanged(new, warning))
        }
        Job::Rotate {
            credential,
            fingerprint,
            name,
            dir,
        } => {
            let r = c.rotate_identity(&credential, &fingerprint.to_hex(), Some(&name))?;
            let path = dir.join(format!("{}.cambio.json", &r.new.fingerprint.to_hex()[..16]));
            // La renovación ya está hecha: si falla la escritura, hay que decirlo.
            crypton_api::write_whole(&path, &r.change_json, true).map_err(|e| {
                Error::Policy(format!(
                    "la identidad ya se ha renovado, pero no se ha podido guardar el archivo para tus contactos ({e}). Guárdalo con «Exportar cambio…» en la identidad anterior"
                ))
            })?;
            Ok(Outcome::Message(trf(
                "Identidad «{}» sustituida por «{}» ({}). Envía a tus contactos este archivo: {}. Lo importan con «Importar contacto…».",
                &[
                    &r.old.name,
                    &r.new.name,
                    &r.new.fingerprint.display_short(),
                    &path.display(),
                ],
            )))
        }
        Job::ExportChange { fingerprint, path } => {
            crypton_api::write_whole(
                &path,
                c.export_identity_change(&fingerprint.to_hex())?,
                true,
            )?;
            Ok(Outcome::Message(trf(
                "Cambio de identidad guardado en {}",
                &[&path.display()],
            )))
        }
        Job::VerifyContact {
            credential,
            fingerprint,
            verified,
            claim,
        } => {
            let id = c.set_contact_verified(
                &credential,
                &fingerprint.to_hex(),
                verified,
                claim.as_deref(),
            )?;
            Ok(Outcome::Message(if verified {
                trf("Huella de «{}» marcada como comprobada.", &[&id.name])
            } else {
                trf("Quitada la marca de comprobada a «{}».", &[&id.name])
            }))
        }
        Job::RevocationCert {
            credential,
            fingerprint,
            path,
        } => {
            let cert = c.revocation_certificate(
                &credential,
                &fingerprint.to_hex(),
                RevocationReason::Compromised,
            )?;
            crypton_api::write_whole(&path, cert, true)?;
            let active = c
                .resolve(&fingerprint.to_hex())
                .is_ok_and(|i| i.trust.is_active());
            Ok(Outcome::Message(if active {
                trf("Certificado de revocación guardado en {}. La identidad sigue activa; guarda el archivo fuera de este equipo.", &[&path.display()])
            } else {
                trf("Aviso de clave robada guardado en {}. Envíalo a tus contactos: dejarán de fiarse de la identidad antigua y de la que avaló hasta comprobar su huella. Aquí sigue descifrando lo antiguo.", &[&path.display()])
            }))
        }
        Job::Unlock {
            account,
            credential,
            key_file,
        } => {
            c.select_account(account.as_deref())?;
            c.set_key_file(key_file.as_deref().map(KeyFile::read).transpose()?);
            let failed = c.failed_logins().unwrap_or_default();
            let me = c.authenticate(&credential)?;
            Ok(Outcome::Unlocked(credential, me, failed))
        }
        Job::SetKeyFile { credential, output } => match output {
            Some(path) => {
                let kf = KeyFile::generate()?;
                kf.write_new(&path)?;
                let warning = c
                    .set_account_key_file(&credential, Some(kf))
                    .inspect_err(|_| {
                        let _ = std::fs::remove_file(&path);
                    })?;
                Ok(Outcome::KeyFileChanged(Some(path), warning))
            }
            None => {
                let warning = c.set_account_key_file(&credential, None)?;
                Ok(Outcome::KeyFileChanged(None, warning))
            }
        },
        Job::CreateIdentity { credential, name } => {
            let id = c.create_identity(&credential, &name)?;
            Ok(Outcome::Message(trf(
                "Identidad «{}» creada. Huella: {}",
                &[&id.name, &id.fingerprint],
            )))
        }
        Job::ImportContact { credential, path } => {
            let r = c.import_received(&credential, &crypton_api::read_document(&path)?)?;
            Ok(Outcome::ContactImported(r))
        }
        Job::ImportRevocation { path } => {
            let r = c.import_revocation(&crypton_api::read_document(&path)?)?;
            Ok(mail::revocation_applied(&r))
        }
        Job::ExportIdentity { fingerprint, path } => {
            let doc = c.export_identity(&fingerprint.to_hex())?;
            crypton_api::write_whole(&path, doc, true)?;
            Ok(Outcome::Message(trf(
                "Documento público guardado en {}",
                &[&path.display()],
            )))
        }
        Job::Revoke {
            credential,
            fingerprint,
            reason,
            path,
        } => {
            let record = c.revoke_identity(&credential, &fingerprint.to_hex(), reason)?;
            crypton_api::write_whole(&path, record, true)?;
            Ok(Outcome::Message(trf(
                "Identidad revocada. Distribuye {} a tus contactos para que la apliquen.",
                &[&path.display()],
            )))
        }
        Job::RemoveContact {
            credential,
            fingerprint,
        } => {
            let id = c.remove_contact(&credential, &fingerprint.to_hex())?;
            Ok(Outcome::Message(trf(
                "Contacto «{}» eliminado.",
                &[&id.name],
            )))
        }
        Job::RevokeContact {
            credential,
            fingerprint,
            reason,
        } => {
            let r = c.revoke_contact(&credential, &fingerprint.to_hex(), reason)?;
            let id = &r.identity;
            let done = trf("Contacto «{}» revocado ({}). Emite una lista de revocación para que otras instalaciones lo apliquen.", &[&id.name, &i18n::trust(&id.trust)]);
            Ok(mail::with_distrusted(done, &r.distrusted))
        }
        Job::AddAccount {
            credential,
            name,
            role,
            new,
        } => {
            let a = c.add_account(&credential, &name, role, &new)?;
            Ok(Outcome::Message(trf(
                "Cuenta «{}» creada ({}).",
                &[&a.name, &i18n::role(a.role)],
            )))
        }
        Job::RemoveAccount { credential, name } => {
            let (a, warning) = c.remove_account(&credential, &name)?;
            let done = trf("Cuenta «{}» eliminada.", &[&a.name]);
            Ok(match warning {
                Some(w) => Outcome::MessageAndWarning(done, i18n::tr_dyn(&w)),
                None => Outcome::Message(done),
            })
        }
        Job::UnblockAccount { credential, name } => {
            let a = c.unblock_account(&credential, &name)?;
            Ok(Outcome::Message(trf(
                "Cuenta «{}» desbloqueada.",
                &[&a.name],
            )))
        }
        Job::AddAuthority {
            credential,
            fingerprint,
        } => {
            let id = c.add_revocation_authority(&credential, &fingerprint.to_hex())?;
            Ok(Outcome::Message(trf(
                "«{}» es ahora autoridad de revocación. Aplica sus listas con «Aplicar lista…».",
                &[&id.name],
            )))
        }
        Job::RemoveAuthority {
            credential,
            fingerprint,
        } => {
            let fp = c.remove_revocation_authority(&credential, &fingerprint.to_hex())?;
            Ok(Outcome::Message(trf(
                "{} ya no es autoridad de revocación.",
                &[&fp.display_short()],
            )))
        }
        Job::SetRevocationPolicy {
            credential,
            warn_days,
            block_days,
        } => {
            c.set_revocation_policy(&credential, warn_days, block_days)?;
            Ok(Outcome::Message(
                tr("Política de revocación actualizada.").into(),
            ))
        }
        Job::IssueRevocationList {
            credential,
            issuer,
            path,
        } => {
            let list = c.issue_revocation_list(&credential, &issuer.to_hex())?;
            crypton_api::write_whole(&path, list, true)?;
            Ok(Outcome::Message(trf("Lista de revocación guardada en {}. Distribúyela a las instalaciones que confían en esta autoridad.", &[&path.display()])))
        }
        Job::ImportRevocationList { path } => {
            let r = c.import_revocation_list(&crypton_api::read_document(&path)?)?;
            Ok(mail::list_applied(&r))
        }
        Job::Mail { credential, action } => mail::run(c, &credential, action),
        Job::Diagnose { credential } => c.diagnose(&credential).map(Outcome::Diagnosed),
        Job::Encrypt {
            credential,
            input,
            output,
            recipients,
            sign_as,
            overwrite,
            hide_recipient_count,
            hybrid,
        } => {
            let sel: Vec<String> = recipients.iter().map(|f| f.to_hex()).collect();
            let signer = sign_as.map(|f| f.to_hex());
            c.encrypt_file_with(
                &credential,
                &input,
                &output,
                &sel,
                EncryptChoices {
                    sign_as: signer.as_deref(),
                    overwrite,
                    hide_recipient_count,
                    hybrid,
                },
            )
            .map(Outcome::Encrypted)
        }
        Job::EncryptText {
            credential,
            text,
            output,
            recipients,
            sign_as,
            overwrite,
            hide_recipient_count,
            hybrid,
        } => {
            let sel: Vec<String> = recipients.iter().map(|f| f.to_hex()).collect();
            let signer = sign_as.map(|f| f.to_hex());
            let choices = EncryptChoices {
                sign_as: signer.as_deref(),
                overwrite,
                hide_recipient_count,
                hybrid,
            };
            c.encrypt_text(&credential, &text, &output, &sel, choices)
                .map(Outcome::Encrypted)
        }
        Job::ReadText { credential, input } => {
            c.read_text(&credential, &input).map(Outcome::TextRead)
        }
        Job::EncryptMany {
            credential,
            items,
            recipients,
            sign_as,
            overwrite,
            hide_recipient_count,
            hybrid,
        } => {
            let sel: Vec<String> = recipients.iter().map(|f| f.to_hex()).collect();
            let signer = sign_as.map(|f| f.to_hex());
            let progress = c.progress();
            let n = items.len();
            let mut batch = BatchReport::default();
            for (k, (input, output)) in items.iter().enumerate() {
                if let Some(p) = &progress {
                    p.set_item(k as u64 + 1, n as u64);
                }
                match c.encrypt_file_with(
                    &credential,
                    input,
                    output,
                    &sel,
                    EncryptChoices {
                        sign_as: signer.as_deref(),
                        overwrite,
                        hide_recipient_count,
                        hybrid,
                    },
                ) {
                    Ok(r) => batch.reports.push(r),
                    // Si falla el primero (credencial, rol…), es un error normal.
                    Err(e) if batch.reports.is_empty() => return Err(e),
                    Err(e) => {
                        batch.failed = Some((input.clone(), tr_dyn(&e.to_string())));
                        batch.pending = n - k - 1;
                        break;
                    }
                }
            }
            Ok(Outcome::EncryptedMany(batch))
        }
        Job::Decrypt {
            credential,
            input,
            output,
            overwrite,
        } => c
            .decrypt_file(&credential, &input, &output, overwrite)
            .map(Outcome::Decrypted),
        Job::DecryptMany {
            credential,
            items,
            overwrite,
            require_signature,
        } => {
            let progress = c.progress();
            let n = items.len();
            let mut batch = DecryptBatch::default();
            // Rutas que nunca se sobrescriben: los propios contenedores del lote
            // y lo que se va escribiendo (dos pueden tener el mismo destino).
            let key = |p: &PathBuf| p.to_string_lossy().to_lowercase();
            let mut keep: Vec<String> = items.iter().map(|(i, _)| key(i)).collect();
            for (k, (input, output)) in items.iter().enumerate() {
                if let Some(p) = &progress {
                    p.set_item(k as u64 + 1, n as u64);
                }
                let overwrite = overwrite && !keep.contains(&key(output));
                let res = if require_signature {
                    c.decrypt_file_signed_only(&credential, input, output, overwrite)
                } else {
                    c.decrypt_file(&credential, input, output, overwrite)
                };
                match res {
                    Ok(r) => {
                        keep.push(key(output));
                        batch.reports.push(r);
                    }
                    Err(Error::Cancelled) if batch.reports.is_empty() => {
                        return Err(Error::Cancelled)
                    }
                    Err(Error::Cancelled) => {
                        batch.pending = n - k;
                        break;
                    }
                    // Credencial, rol o bloqueo: afecta a todos, no a este archivo.
                    Err(e) if e.is_authentication() || matches!(e, Error::Forbidden { .. }) => {
                        return Err(e)
                    }
                    Err(e) => batch.failed.push((input.clone(), tr_dyn(&e.to_string()))),
                }
            }
            Ok(Outcome::DecryptedMany(batch))
        }
        Job::Verify { credential, input } => {
            c.verify_file(&credential, &input).map(Outcome::Verified)
        }
        Job::Inspect { input } => Crypton::inspect_file(&input, Some(c)).map(Outcome::Inspected),
        Job::RemoveUnfinished { folder } => {
            let n = crypton_api::host::remove_unfinished(&folder)?;
            Ok(Outcome::UnfinishedRemoved(folder, n))
        }
        Job::RemovePlain { path } => {
            std::fs::remove_file(&path)?;
            Ok(Outcome::PlainRemoved(path))
        }
        Job::RemoveOriginals { credential, items } => {
            let progress = c.progress();
            let (n, mut removed, mut failed) = (items.len(), 0, vec![]);
            for (k, (original, container)) in items.into_iter().enumerate() {
                if let Some(p) = &progress {
                    p.set_item(k as u64 + 1, n as u64);
                }
                match c.remove_original(&credential, &original, &container) {
                    Ok(()) => removed += 1,
                    Err(e)
                        if removed == 0
                            && (e.is_authentication() || matches!(e, Error::Cancelled)) =>
                    {
                        return Err(e)
                    }
                    Err(e) => {
                        let stop = matches!(e, Error::Cancelled);
                        failed.push((original, tr_dyn(&e.to_string())));
                        if stop {
                            break;
                        }
                    }
                }
            }
            Ok(Outcome::OriginalsRemoved { removed, failed })
        }
        Job::CopyFile { from, to } => {
            // Solo se copian contenedores CRP con estructura válida.
            Crypton::inspect_file(&from, Some(c))?;
            if to.exists() {
                return Err(Error::OutputExists(to.display().to_string()));
            }
            let mut src = std::fs::File::open(&from)?;
            let mut dst = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&to)?;
            if let Err(e) = std::io::copy(&mut src, &mut dst).and_then(|_| dst.sync_all()) {
                drop(dst);
                let _ = std::fs::remove_file(&to);
                return Err(e.into());
            }
            if crypton_api::is_from_internet(&from) {
                crypton_api::mark_from_internet(&to);
            }
            Ok(Outcome::Message(trf(
                "Contenedor copiado a {}. Su contenido no se ha modificado.",
                &[&to.display()],
            )))
        }
        Job::Backup { credential, output } => {
            let p = c.backup(&credential, &output, true)?;
            Ok(Outcome::Message(trf("Copia de seguridad guardada en {}. Las claves siguen protegidas por tu credencial.", &[&p.display()])))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn run_job(w: &mut Worker, job: Job) -> Done {
        w.submit(job, || {});
        loop {
            if let Some(d) = w.poll() {
                return d;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn cred() -> Credential {
        Credential::new("credencial-escritorio".into())
    }

    #[test]
    fn full_flow_through_worker() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let (mut w, err) = Worker::new(&home);
        assert!(err.is_none());
        assert!(!w.snapshot().0, "sin almacén todavía");

        let d = run_job(
            &mut w,
            Job::Init {
                home: home.clone(),
                profile: Profile::Minimal,
                credential: cred(),
            },
        );
        assert!(matches!(d.result, Ok(Outcome::Initialized(..))));
        assert_eq!(d.profile, Some(Profile::Minimal));

        let d = run_job(
            &mut w,
            Job::Unlock {
                account: None,
                credential: Credential::new("incorrecta-123".into()),
                key_file: None,
            },
        );
        assert!(d.was_unlock && matches!(d.result, Err(Error::AuthenticationFailed)));
        let d = run_job(
            &mut w,
            Job::Unlock {
                account: None,
                credential: cred(),
                key_file: None,
            },
        );
        match d.result {
            Ok(Outcome::Unlocked(_, me, _)) => assert_eq!(me.role, Role::Admin),
            other => panic!("{other:?}"),
        }

        let d = run_job(
            &mut w,
            Job::CreateIdentity {
                credential: cred(),
                name: "Ana".into(),
            },
        );
        assert!(d.result.is_ok());
        let me = d.identities[0].fingerprint;

        let input = dir.path().join("nota.txt");
        std::fs::write(&input, b"contenido").unwrap();
        let ct = dir.path().join("nota.txt.crp");
        let d = run_job(
            &mut w,
            Job::Encrypt {
                credential: cred(),
                input: input.clone(),
                output: ct.clone(),
                recipients: vec![me],
                sign_as: Some(me),
                overwrite: false,
                hide_recipient_count: false,
                hybrid: false,
            },
        );
        assert!(
            matches!(d.result, Ok(Outcome::Encrypted(_))),
            "{:?}",
            d.result
        );

        let d = run_job(&mut w, Job::Inspect { input: ct.clone() });
        match d.result {
            Ok(Outcome::Inspected(r)) => assert!(crate::logic::access(&r, &d.identities).can_try()),
            other => panic!("{other:?}"),
        }

        // Copia de contenedores (Contenedores: importar/exportar).
        let copy = dir.path().join("copia.crp");
        let job = |to: &PathBuf, from: &PathBuf| Job::CopyFile {
            from: from.clone(),
            to: to.clone(),
        };
        let d = run_job(&mut w, job(&copy, &ct));
        assert!(
            matches!(d.result, Ok(Outcome::Message(_))),
            "{:?}",
            d.result
        );
        assert_eq!(std::fs::read(&copy).unwrap(), std::fs::read(&ct).unwrap());
        let d = run_job(&mut w, job(&copy, &ct));
        assert!(
            matches!(d.result, Err(Error::OutputExists(_))),
            "nunca sobrescribe"
        );
        let junk = dir.path().join("no-es.crp");
        std::fs::write(&junk, b"no es un contenedor").unwrap();
        let d = run_job(&mut w, job(&dir.path().join("x.crp"), &junk));
        assert!(d.result.is_err(), "solo copia contenedores válidos");
        assert!(!dir.path().join("x.crp").exists());

        let d = run_job(
            &mut w,
            Job::Verify {
                credential: cred(),
                input: ct.clone(),
            },
        );
        match d.result {
            Ok(Outcome::Verified(r)) => assert!(r.signature.is_trusted(), "{:?}", r.signature),
            other => panic!("{other:?}"),
        }

        let out = dir.path().join("nota.out");
        let left = dir.path().join(".crypton-Ab12Cd.tmp");
        std::fs::write(&left, "a medio descifrar").unwrap();
        let d = run_job(
            &mut w,
            Job::Decrypt {
                credential: cred(),
                input: ct,
                output: out.clone(),
                overwrite: false,
            },
        );
        assert!(matches!(d.result, Ok(Outcome::Decrypted(r)) if r.unfinished == 1));
        assert_eq!(std::fs::read(out).unwrap(), b"contenido");
        assert!(left.exists(), "avisa, pero no borra por su cuenta");
        let folder = dir.path().to_path_buf();
        let d = run_job(&mut w, Job::RemoveUnfinished { folder });
        assert!(matches!(d.result, Ok(Outcome::UnfinishedRemoved(_, 1))));
        assert!(!left.exists());

        // Un almacén existente se abre al arrancar.
        let (w2, err) = Worker::new(&home);
        assert!(err.is_none() && w2.snapshot().0);
    }

    #[test]
    fn key_lifecycle_through_worker() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let (mut w, _) = Worker::new(&home);
        run_job(
            &mut w,
            Job::Init {
                home,
                profile: Profile::Minimal,
                credential: cred(),
            },
        );
        let d = run_job(
            &mut w,
            Job::CreateIdentity {
                credential: cred(),
                name: "Ana".into(),
            },
        );
        let fp = d.identities[0].fingerprint;

        let new = Credential::new("credencial-nueva-1".into());
        let d = run_job(
            &mut w,
            Job::ChangeCredential {
                current: cred(),
                new: new.clone(),
            },
        );
        assert!(
            matches!(d.result, Ok(Outcome::CredentialChanged(_, None))),
            "{:?}",
            d.result
        );

        let cert = dir.path().join("cert.json");
        let d = run_job(
            &mut w,
            Job::RevocationCert {
                credential: new.clone(),
                fingerprint: fp,
                path: cert.clone(),
            },
        );
        assert!(d.result.is_ok() && cert.exists());

        let out = dir.path().join("rot");
        std::fs::create_dir_all(&out).unwrap();
        let d = run_job(
            &mut w,
            Job::Rotate {
                credential: new.clone(),
                fingerprint: fp,
                name: "Ana".into(),
                dir: out.clone(),
            },
        );
        assert!(d.result.is_ok(), "{:?}", d.result);
        assert_eq!(std::fs::read_dir(&out).unwrap().count(), 1);
        assert!(d.identities.iter().any(|i| i.predecessor == Some(fp)));

        let backup = dir.path().join("copia.json");
        run_job(
            &mut w,
            Job::Backup {
                credential: new.clone(),
                output: backup.clone(),
            },
        );
        let d = run_job(
            &mut w,
            Job::VerifyBackup {
                account: None,
                credential: new,
                key_file: None,
                path: backup.clone(),
            },
        );
        assert!(matches!(d.result, Ok(Outcome::Message(_))));
        let d = run_job(
            &mut w,
            Job::VerifyBackup {
                account: None,
                credential: cred(),
                key_file: None,
                path: backup,
            },
        );
        assert!(
            d.result.is_err(),
            "la credencial antigua no abre la copia nueva"
        );
    }

    /// Segundo factor desde la interfaz: crear, exigir y retirar.
    #[test]
    fn key_file_through_worker() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let (mut w, _) = Worker::new(&home);
        run_job(
            &mut w,
            Job::Init {
                home: home.clone(),
                profile: Profile::Minimal,
                credential: cred(),
            },
        );
        let kf = dir.path().join("llave.key");
        let d = run_job(
            &mut w,
            Job::SetKeyFile {
                credential: cred(),
                output: Some(kf.clone()),
            },
        );
        assert!(matches!(
            d.result,
            Ok(Outcome::KeyFileChanged(Some(_), None))
        ));
        assert!(kf.is_file());
        assert!(d.view.accounts[0].key_file);

        let (mut w, _) = Worker::new(&home);
        let unlock = |key_file| Job::Unlock {
            account: None,
            credential: cred(),
            key_file,
        };
        let d = run_job(&mut w, unlock(None));
        assert!(matches!(d.result, Err(Error::Policy(_))));
        let d = run_job(&mut w, unlock(Some(kf.clone())));
        assert!(matches!(d.result, Ok(Outcome::Unlocked(..))));
        // No sobrescribe un archivo existente.
        let d = run_job(
            &mut w,
            Job::SetKeyFile {
                credential: cred(),
                output: Some(kf.clone()),
            },
        );
        assert!(matches!(d.result, Err(Error::OutputExists(_))));
        let d = run_job(
            &mut w,
            Job::SetKeyFile {
                credential: cred(),
                output: None,
            },
        );
        assert!(matches!(d.result, Ok(Outcome::KeyFileChanged(None, None))));
        let (mut w, _) = Worker::new(&home);
        assert!(run_job(&mut w, unlock(None)).result.is_ok());
    }

    #[test]
    fn roles_and_revocation_through_worker() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let (mut w, _) = Worker::new(&home);
        run_job(
            &mut w,
            Job::Init {
                home,
                profile: Profile::Minimal,
                credential: cred(),
            },
        );
        let d = run_job(
            &mut w,
            Job::CreateIdentity {
                credential: cred(),
                name: "Ana".into(),
            },
        );
        let ana = d.identities[0].fingerprint;
        let user = Credential::new("lector-credencial".into());
        let d = run_job(
            &mut w,
            Job::AddAccount {
                credential: cred(),
                name: "lector".into(),
                role: Role::User,
                new: user.clone(),
            },
        );
        assert!(d.result.is_ok(), "{:?}", d.result);
        assert_eq!(d.view.accounts.len(), 2);

        // La lista emitida convierte a Ana en autoridad local, al día.
        let list = dir.path().join("lista.json");
        let d = run_job(
            &mut w,
            Job::IssueRevocationList {
                credential: cred(),
                issuer: ana,
                path: list.clone(),
            },
        );
        assert!(d.result.is_ok() && list.exists(), "{:?}", d.result);
        let st = d.view.revocation.unwrap();
        assert_eq!(st.authorities.len(), 1);
        assert!(!st.freshness.is_stale());

        // Entrar como usuario: no puede diagnosticar ni crear cuentas.
        let d = run_job(
            &mut w,
            Job::Unlock {
                account: Some("lector".into()),
                credential: user.clone(),
                key_file: None,
            },
        );
        match d.result {
            Ok(Outcome::Unlocked(_, me, _)) => assert_eq!(me.role, Role::User),
            other => panic!("{other:?}"),
        }
        let d = run_job(
            &mut w,
            Job::Diagnose {
                credential: user.clone(),
            },
        );
        assert!(matches!(d.result, Err(Error::Forbidden { .. })));

        // El administrador sí.
        run_job(
            &mut w,
            Job::Unlock {
                account: Some("admin".into()),
                credential: cred(),
                key_file: None,
            },
        );
        let d = run_job(&mut w, Job::Diagnose { credential: cred() });
        match d.result {
            Ok(Outcome::Diagnosed(r)) => assert_eq!(r.accounts.len(), 2),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn cancel_encrypt_through_worker() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let (mut w, _) = Worker::new(&home);
        run_job(
            &mut w,
            Job::Init {
                home: home.clone(),
                profile: Profile::Minimal,
                credential: cred(),
            },
        );
        run_job(
            &mut w,
            Job::CreateIdentity {
                credential: cred(),
                name: "Ana".into(),
            },
        );
        let (_, ids, _, _) = w.snapshot();
        let input = dir.path().join("grande.bin");
        std::fs::write(&input, vec![7u8; 4 << 20]).unwrap();
        let output = dir.path().join("grande.bin.crp");
        assert!(w.progress().is_none());
        w.submit(
            Job::Encrypt {
                credential: cred(),
                input,
                output: output.clone(),
                recipients: vec![ids[0].fingerprint],
                sign_as: None,
                overwrite: false,
                hide_recipient_count: false,
                hybrid: false,
            },
            || {},
        );
        // La autenticación (Argon2id) va antes de leer: la cancelación llega a tiempo.
        w.progress().expect("operación en curso").cancel();
        let d = loop {
            if let Some(d) = w.poll() {
                break d;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(matches!(d.result, Err(Error::Cancelled)), "{:?}", d.result);
        assert!(!output.exists());
        assert!(w.progress().is_none());
    }

    #[test]
    fn encrypt_many_through_worker() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let (mut w, _) = Worker::new(&home);
        run_job(
            &mut w,
            Job::Init {
                home: home.clone(),
                profile: Profile::Minimal,
                credential: cred(),
            },
        );
        run_job(
            &mut w,
            Job::CreateIdentity {
                credential: cred(),
                name: "Ana".into(),
            },
        );
        let (_, ids, _, _) = w.snapshot();
        let items: Vec<(PathBuf, PathBuf)> = ["a.txt", "b.txt", "c.txt"]
            .iter()
            .map(|n| {
                let p = dir.path().join(n);
                std::fs::write(&p, n.as_bytes()).unwrap();
                let mut o = p.clone().into_os_string();
                o.push(".crp");
                (p, PathBuf::from(o))
            })
            .collect();
        // b.txt.crp ya existe y no se sobrescribe: el lote se detiene ahí.
        std::fs::write(&items[1].1, b"ocupado").unwrap();
        let d = run_job(
            &mut w,
            Job::EncryptMany {
                credential: cred(),
                items: items.clone(),
                recipients: vec![ids[0].fingerprint],
                sign_as: None,
                overwrite: false,
                hide_recipient_count: false,
                hybrid: false,
            },
        );
        let Ok(Outcome::EncryptedMany(b)) = d.result else {
            panic!("{:?}", d.result);
        };
        assert_eq!(b.reports.len(), 1);
        assert_eq!(b.failed.as_ref().map(|f| &f.0), Some(&items[1].0));
        assert_eq!(b.pending, 1);
        assert!(items[0].1.exists());
        assert!(!items[2].1.exists());

        // Con sobrescritura, el lote completo.
        let d = run_job(
            &mut w,
            Job::EncryptMany {
                credential: cred(),
                items: items.clone(),
                recipients: vec![ids[0].fingerprint],
                sign_as: None,
                overwrite: true,
                hide_recipient_count: false,
                hybrid: false,
            },
        );
        let Ok(Outcome::EncryptedMany(b)) = d.result else {
            panic!("{:?}", d.result);
        };
        assert_eq!(b.reports.len(), 3);
        assert!(b.failed.is_none());
    }

    /// La CLI cambia el almacén con la aplicación abierta: se ve y no se pierde.
    #[test]
    fn changes_from_another_process_are_picked_up() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let (mut w, _) = Worker::new(&home);
        run_job(
            &mut w,
            Job::Init {
                home: home.clone(),
                profile: Profile::Minimal,
                credential: cred(),
            },
        );
        let mut cli = Crypton::open(&home).unwrap();
        cli.create_identity(&cred(), "Desde la CLI").unwrap();
        assert!(w.refresh());
        assert!(!w.refresh(), "solo avisa una vez");
        assert_eq!(w.snapshot().1.len(), 1);

        // Sin haber mirado antes, la operación también lo tiene en cuenta.
        cli.create_identity(&cred(), "Otra").unwrap();
        let d = run_job(
            &mut w,
            Job::CreateIdentity {
                credential: cred(),
                name: "Desde la aplicación".into(),
            },
        );
        assert!(d.result.is_ok(), "{:?}", d.result);
        assert_eq!(d.identities.len(), 3);
        assert_eq!(Crypton::open(&home).unwrap().identities().len(), 3);
    }

    #[test]
    fn decrypt_many_continues_after_a_failure() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let (mut w, _) = Worker::new(&home);
        run_job(
            &mut w,
            Job::Init {
                home: home.clone(),
                profile: Profile::Minimal,
                credential: cred(),
            },
        );
        run_job(
            &mut w,
            Job::CreateIdentity {
                credential: cred(),
                name: "Ana".into(),
            },
        );
        let me = w.snapshot().1[0].fingerprint;
        let out = dir.path().join("salida");
        std::fs::create_dir_all(&out).unwrap();
        // Dos archivos con el mismo nombre en carpetas distintas; el segundo, sin firma.
        let mut items = vec![];
        for (sub, sign_as) in [("uno", Some(me)), ("dos", None)] {
            let d = dir.path().join(sub);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("nota.txt"), sub).unwrap();
            let ct = d.join("nota.txt.crp");
            run_job(
                &mut w,
                Job::Encrypt {
                    credential: cred(),
                    input: d.join("nota.txt"),
                    output: ct.clone(),
                    recipients: vec![me],
                    sign_as,
                    overwrite: false,
                    hide_recipient_count: false,
                    hybrid: false,
                },
            );
            items.push((ct, out.join("nota.txt")));
        }
        let bad = dir.path().join("malo.crp");
        std::fs::write(&bad, b"no es un contenedor").unwrap();
        items.insert(0, (bad.clone(), out.join("malo")));
        let mut run = |items: &[(PathBuf, PathBuf)], credential, require_signature| {
            run_job(
                &mut w,
                Job::DecryptMany {
                    credential,
                    items: items.to_vec(),
                    overwrite: true,
                    require_signature,
                },
            )
            .result
        };

        // El malo no detiene al resto, y el segundo no pisa al primero aunque
        // se permita sobrescribir.
        let Ok(Outcome::DecryptedMany(b)) = run(&items, cred(), false) else {
            panic!()
        };
        assert_eq!((b.reports.len(), b.failed.len(), b.pending), (1, 2, 0));
        assert_eq!(b.failed[0].0, bad);
        assert_eq!(std::fs::read(out.join("nota.txt")).unwrap(), b"uno");
        assert!(!out.join("malo").exists());

        // Exigiendo firma, el que no la lleva no escribe nada.
        items[2].1 = out.join("otra.txt");
        let Ok(Outcome::DecryptedMany(b)) = run(&items, cred(), true) else {
            panic!()
        };
        assert_eq!((b.reports.len(), b.failed.len()), (1, 2));
        assert!(!out.join("otra.txt").exists());

        // Un destino que coincide con otro contenedor del lote no lo pisa.
        let original = std::fs::read(&items[2].0).unwrap();
        let clash = [(items[1].0.clone(), items[2].0.clone()), items[2].clone()];
        let Ok(Outcome::DecryptedMany(b)) = run(&clash, cred(), false) else {
            panic!()
        };
        assert_eq!((b.reports.len(), b.failed.len()), (1, 1));
        assert_eq!(std::fs::read(&items[2].0).unwrap(), original);

        // Una credencial que ya no vale detiene el lote entero.
        let wrong = Credential::new("otra-credencial-mala".to_owned());
        assert!(run(&items, wrong, false).is_err_and(|e| e.is_authentication()));
    }

    #[test]
    fn restore_backup_through_worker() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let (mut w, _) = Worker::new(&home);
        run_job(
            &mut w,
            Job::Init {
                home: home.clone(),
                profile: Profile::Minimal,
                credential: cred(),
            },
        );
        run_job(
            &mut w,
            Job::CreateIdentity {
                credential: cred(),
                name: "Ana".into(),
            },
        );
        let backup = dir.path().join("copia.json");
        let d = run_job(
            &mut w,
            Job::Backup {
                credential: cred(),
                output: backup.clone(),
            },
        );
        assert!(d.result.is_ok(), "{:?}", d.result);

        // Credencial equivocada de la copia: intento fallido, no fallo de sesión.
        let d = run_job(
            &mut w,
            Job::VerifyBackup {
                account: None,
                credential: Credential::new("incorrecta-123".into()),
                key_file: None,
                path: backup.clone(),
            },
        );
        assert!(!d.session_auth);
        assert!(matches!(d.result, Err(Error::AuthenticationFailed)));

        // Restaurar en otra carpeta vacía (otro equipo).
        let other = dir.path().join("otro");
        let (mut w2, _) = Worker::new(&other);
        assert!(!w2.snapshot().0);
        let restore = |credential: Credential, home: &std::path::Path| Job::Restore {
            home: home.to_path_buf(),
            backup: backup.clone(),
            account: None,
            credential,
            key_file: None,
        };
        let d = run_job(
            &mut w2,
            restore(Credential::new("incorrecta-123".into()), &other),
        );
        assert!(d.was_unlock && !d.session_auth);
        assert!(matches!(d.result, Err(Error::AuthenticationFailed)));
        assert!(
            !other.join("keystore.json").exists(),
            "nada escrito si falla"
        );

        let d = run_job(&mut w2, restore(cred(), &other));
        match &d.result {
            Ok(Outcome::Restored(_, me)) => assert_eq!(me.role, Role::Admin),
            other => panic!("{other:?}"),
        }
        assert_eq!(d.identities.len(), 1);
        assert_eq!(d.identities[0].name, "Ana");

        // Nunca sobre un almacén existente.
        let d = run_job(&mut w, restore(cred(), &home));
        assert!(d.result.is_err());
    }

    /// Escribir encima del archivo lo dejaría a medias si algo falla: el nuevo
    /// tiene que ocupar su sitio de una vez. El enlace mira el archivo antiguo.
    #[test]
    fn an_exported_file_is_replaced_whole() {
        let dir = tempfile::tempdir().unwrap();
        let (mut w, _) = Worker::new(dir.path());
        let cred = || Credential::new("credencial-de-exportar".into());
        let done = run_job(
            &mut w,
            Job::Init {
                home: dir.path().join("datos"),
                profile: Profile::Minimal,
                credential: cred(),
            },
        );
        done.result.unwrap();
        let done = run_job(
            &mut w,
            Job::CreateIdentity {
                credential: cred(),
                name: "Ana".into(),
            },
        );
        done.result.unwrap();
        let fingerprint = done.identities[0].fingerprint;
        let jobs: [fn(Fingerprint, PathBuf, Credential) -> Job; 2] = [
            |fingerprint, path, _| Job::ExportIdentity { fingerprint, path },
            |fingerprint, path, credential| Job::RevocationCert {
                credential,
                fingerprint,
                path,
            },
        ];
        for (i, job) in jobs.into_iter().enumerate() {
            let path = dir.path().join(format!("{i}.json"));
            let old = dir.path().join(format!("{i}.antiguo"));
            std::fs::write(&path, "anterior").unwrap();
            std::fs::hard_link(&path, &old).unwrap();
            run_job(&mut w, job(fingerprint, path.clone(), cred()))
                .result
                .unwrap();
            assert!(std::fs::read(&old).unwrap() == b"anterior", "{i}: a medias");
            assert!(std::fs::read(&path).unwrap() != b"anterior", "{i}");
        }
    }
}
