//! Ejecución de operaciones en un hilo aparte.
//!
//! Argon2id tarda una fracción de segundo a propósito: si se ejecutara en el
//! hilo de la interfaz, la ventana se congelaría. El trabajador ejecuta una
//! operación cada vez sobre la API y devuelve el resultado por un canal.

use std::path::PathBuf;
use std::sync::{mpsc, Arc, Mutex};

use crypton_api::{
    AccountSummary, Credential, Crypton, DecryptReport, DiagnosticReport, EncryptReport, Error,
    Fingerprint, IdentitySummary, InspectReport, Profile, RevocationReason, RevocationStatus, Role,
    StaleAction, VerifyReport,
};

/// Operación solicitada por la interfaz.
#[derive(Debug)]
pub enum Job {
    Init {
        home: PathBuf,
        profile: Profile,
        credential: Credential,
    },
    Unlock {
        /// Cuenta elegida; `None`: la única que haya.
        account: Option<String>,
        credential: Credential,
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
    },
    Decrypt {
        credential: Credential,
        input: PathBuf,
        output: PathBuf,
        overwrite: bool,
    },
    Verify {
        credential: Credential,
        input: PathBuf,
    },
    Inspect {
        input: PathBuf,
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
    RevocationCert {
        credential: Credential,
        fingerprint: Fingerprint,
        path: PathBuf,
    },
    VerifyBackup {
        account: Option<String>,
        credential: Credential,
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
        max_age_days: Option<Option<u64>>,
        on_stale: Option<StaleAction>,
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
}

impl Job {
    /// Descripción para la barra de estado.
    pub fn label(&self) -> &'static str {
        match self {
            Job::Init { .. } => "Creando el almacén de claves…",
            Job::Unlock { .. } => "Comprobando la credencial…",
            Job::CreateIdentity { .. } => "Creando la identidad…",
            Job::ImportContact { .. } => "Importando el contacto…",
            Job::ImportRevocation { .. } => "Aplicando la revocación…",
            Job::ExportIdentity { .. } => "Exportando la identidad…",
            Job::Revoke { .. } => "Revocando la identidad…",
            Job::RemoveContact { .. } => "Eliminando el contacto…",
            Job::RevokeContact { .. } => "Revocando el contacto…",
            Job::AddAccount { .. } => "Creando la cuenta…",
            Job::RemoveAccount { .. } => "Eliminando la cuenta…",
            Job::UnblockAccount { .. } => "Desbloqueando la cuenta…",
            Job::AddAuthority { .. } | Job::RemoveAuthority { .. } => {
                "Cambiando las autoridades de revocación…"
            }
            Job::SetRevocationPolicy { .. } => "Cambiando la política de revocación…",
            Job::IssueRevocationList { .. } => "Emitiendo la lista de revocación…",
            Job::ImportRevocationList { .. } => "Aplicando la lista de revocación…",
            Job::Diagnose { .. } => "Diagnosticando…",
            Job::Encrypt { .. } => "Cifrando…",
            Job::Decrypt { .. } => "Verificando y descifrando…",
            Job::Verify { .. } => "Verificando…",
            Job::Inspect { .. } => "Leyendo metadatos…",
            Job::Backup { .. } => "Guardando la copia de seguridad…",
            Job::ChangeCredential { .. } => "Cambiando la credencial…",
            Job::Rotate { .. } => "Rotando la identidad…",
            Job::RevocationCert { .. } => "Emitiendo el certificado de revocación…",
            Job::VerifyBackup { .. } => "Comprobando la copia de seguridad…",
        }
    }

    pub fn is_unlock(&self) -> bool {
        matches!(self, Job::Unlock { .. })
    }
}

/// Resultado correcto de una operación.
#[derive(Debug)]
pub enum Outcome {
    Initialized(Credential, AccountSummary),
    CredentialChanged(Credential),
    Unlocked(Credential, AccountSummary),
    Diagnosed(DiagnosticReport),
    Message(String),
    Encrypted(EncryptReport),
    Decrypted(DecryptReport),
    Verified(VerifyReport),
    Inspected(InspectReport),
}

#[derive(Debug)]
pub struct Done {
    pub was_unlock: bool,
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
}

impl View {
    fn of(c: &Crypton) -> Self {
        Self {
            accounts: c.accounts(),
            revocation: Some(c.revocation_status()),
        }
    }
}

pub struct Worker {
    crypton: Arc<Mutex<Option<Crypton>>>,
    tx: mpsc::Sender<Done>,
    rx: mpsc::Receiver<Done>,
    busy: Option<&'static str>,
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

    pub fn busy(&self) -> Option<&'static str> {
        self.busy
    }

    /// Lanza una operación. Solo una a la vez.
    pub fn submit(&mut self, job: Job, repaint: impl Fn() + Send + 'static) {
        if self.busy.is_some() {
            return;
        }
        self.busy = Some(job.label());
        let crypton = Arc::clone(&self.crypton);
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let was_unlock = job.is_unlock();
            let mut slot = crypton.lock().unwrap_or_else(|p| p.into_inner());
            let result = run(job, &mut slot);
            let (identities, profile, view) = match slot.as_ref() {
                Some(c) => (c.identities(), Some(c.profile()), View::of(c)),
                None => (vec![], None, View::default()),
            };
            drop(slot);
            let _ = tx.send(Done {
                was_unlock,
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
        path,
    } = job
    {
        let s = Crypton::verify_backup(&path, account.as_deref(), &credential)?;
        return Ok(Outcome::Message(format!(
            "Copia válida: perfil {}, {} cuentas, {} identidades ({} activas), {} contactos; todas las claves se pueden desellar.",
            s.profile, s.accounts, s.identities, s.active_identities, s.contacts
        )));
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
    let c = slot
        .as_mut()
        .ok_or_else(|| Error::KeystoreNotFound("(sin almacén abierto)".into()))?;
    match job {
        Job::Init { .. } => unreachable!("tratado arriba"),
        Job::VerifyBackup { .. } => unreachable!("tratado arriba"),
        Job::ChangeCredential { current, new } => {
            c.change_credential(&current, &new)?;
            Ok(Outcome::CredentialChanged(new))
        }
        Job::Rotate {
            credential,
            fingerprint,
            name,
            dir,
        } => {
            let r = c.rotate_identity(&credential, &fingerprint.to_hex(), Some(&name))?;
            let doc = dir.join(format!("{}.cid.json", &r.new.fingerprint.to_hex()[..16]));
            let rev = dir.join(format!(
                "{}.revocation.json",
                &r.old.fingerprint.to_hex()[..16]
            ));
            std::fs::write(&doc, &r.document_json)?;
            std::fs::write(&rev, &r.revocation_json)?;
            Ok(Outcome::Message(format!(
                "Identidad «{}» sustituida por «{}» ({}). Envía a tus contactos {} y {}.",
                r.old.name,
                r.new.name,
                r.new.fingerprint.display_short(),
                doc.display(),
                rev.display()
            )))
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
            std::fs::write(&path, cert)?;
            Ok(Outcome::Message(format!(
                "Certificado de revocación guardado en {}. La identidad sigue activa; guarda el archivo fuera de este equipo.",
                path.display()
            )))
        }
        Job::Unlock {
            account,
            credential,
        } => {
            c.select_account(account.as_deref())?;
            let me = c.authenticate(&credential)?;
            Ok(Outcome::Unlocked(credential, me))
        }
        Job::CreateIdentity { credential, name } => {
            let id = c.create_identity(&credential, &name)?;
            Ok(Outcome::Message(format!(
                "Identidad «{}» creada. Huella: {}",
                id.name, id.fingerprint
            )))
        }
        Job::ImportContact { credential, path } => {
            let id = c.import_contact(&credential, &std::fs::read_to_string(&path)?)?;
            Ok(Outcome::Message(format!(
                "Contacto «{}» importado. Huella: {} — compruébala con su titular por un canal independiente antes de cifrarle datos.",
                id.name, id.fingerprint
            )))
        }
        Job::ImportRevocation { path } => {
            let id = c.import_revocation(&std::fs::read_to_string(&path)?)?;
            Ok(Outcome::Message(format!(
                "Revocación aplicada: «{}» ({}) → {}",
                id.name,
                id.fingerprint.display_short(),
                id.trust
            )))
        }
        Job::ExportIdentity { fingerprint, path } => {
            let doc = c.export_identity(&fingerprint.to_hex())?;
            std::fs::write(&path, doc)?;
            Ok(Outcome::Message(format!(
                "Documento público guardado en {}",
                path.display()
            )))
        }
        Job::Revoke {
            credential,
            fingerprint,
            reason,
            path,
        } => {
            let record = c.revoke_identity(&credential, &fingerprint.to_hex(), reason)?;
            std::fs::write(&path, record)?;
            Ok(Outcome::Message(format!(
                "Identidad revocada. Distribuye {} a tus contactos para que la apliquen.",
                path.display()
            )))
        }
        Job::RemoveContact {
            credential,
            fingerprint,
        } => {
            let id = c.remove_contact(&credential, &fingerprint.to_hex())?;
            Ok(Outcome::Message(format!(
                "Contacto «{}» eliminado.",
                id.name
            )))
        }
        Job::RevokeContact {
            credential,
            fingerprint,
            reason,
        } => {
            let id = c.revoke_contact(&credential, &fingerprint.to_hex(), reason)?;
            Ok(Outcome::Message(format!(
                "Contacto «{}» revocado ({}). Emite una lista de revocación para que otras instalaciones lo apliquen.",
                id.name, id.trust
            )))
        }
        Job::AddAccount {
            credential,
            name,
            role,
            new,
        } => {
            let a = c.add_account(&credential, &name, role, &new)?;
            Ok(Outcome::Message(format!(
                "Cuenta «{}» creada ({}).",
                a.name, a.role
            )))
        }
        Job::RemoveAccount { credential, name } => {
            let a = c.remove_account(&credential, &name)?;
            Ok(Outcome::Message(format!("Cuenta «{}» eliminada.", a.name)))
        }
        Job::UnblockAccount { credential, name } => {
            let a = c.unblock_account(&credential, &name)?;
            Ok(Outcome::Message(format!(
                "Cuenta «{}» desbloqueada.",
                a.name
            )))
        }
        Job::AddAuthority {
            credential,
            fingerprint,
        } => {
            let id = c.add_revocation_authority(&credential, &fingerprint.to_hex())?;
            Ok(Outcome::Message(format!(
                "«{}» es ahora autoridad de revocación. Aplica sus listas con «Aplicar lista…».",
                id.name
            )))
        }
        Job::RemoveAuthority {
            credential,
            fingerprint,
        } => {
            let fp = c.remove_revocation_authority(&credential, &fingerprint.to_hex())?;
            Ok(Outcome::Message(format!(
                "{} ya no es autoridad de revocación.",
                fp.display_short()
            )))
        }
        Job::SetRevocationPolicy {
            credential,
            max_age_days,
            on_stale,
        } => {
            c.set_revocation_policy(&credential, max_age_days, on_stale)?;
            Ok(Outcome::Message(
                "Política de revocación actualizada.".into(),
            ))
        }
        Job::IssueRevocationList {
            credential,
            issuer,
            path,
        } => {
            let list = c.issue_revocation_list(&credential, &issuer.to_hex())?;
            std::fs::write(&path, list)?;
            Ok(Outcome::Message(format!(
                "Lista de revocación guardada en {}. Distribúyela a las instalaciones que confían en esta autoridad.",
                path.display()
            )))
        }
        Job::ImportRevocationList { path } => {
            let r = c.import_revocation_list(&std::fs::read_to_string(&path)?)?;
            let revoked: Vec<String> = r.newly_revoked.iter().map(|i| i.name.clone()).collect();
            Ok(Outcome::Message(format!(
                "Lista n.º {} de «{}» aplicada. {}",
                r.sequence,
                r.issuer.name,
                if revoked.is_empty() {
                    "Ninguna identidad conocida cambia de estado.".to_owned()
                } else {
                    format!("Revocadas: {}.", revoked.join(", "))
                }
            )))
        }
        Job::Diagnose { credential } => c.diagnose(&credential).map(Outcome::Diagnosed),
        Job::Encrypt {
            credential,
            input,
            output,
            recipients,
            sign_as,
            overwrite,
        } => {
            let sel: Vec<String> = recipients.iter().map(|f| f.to_hex()).collect();
            let signer = sign_as.map(|f| f.to_hex());
            c.encrypt_file(
                &credential,
                &input,
                &output,
                &sel,
                signer.as_deref(),
                overwrite,
            )
            .map(Outcome::Encrypted)
        }
        Job::Decrypt {
            credential,
            input,
            output,
            overwrite,
        } => c
            .decrypt_file(&credential, &input, &output, overwrite)
            .map(Outcome::Decrypted),
        Job::Verify { credential, input } => {
            c.verify_file(&credential, &input).map(Outcome::Verified)
        }
        Job::Inspect { input } => Crypton::inspect_file(&input, Some(c)).map(Outcome::Inspected),
        Job::Backup { credential, output } => {
            let p = c.backup(&credential, &output, true)?;
            Ok(Outcome::Message(format!(
                "Copia de seguridad guardada en {}. Las claves siguen protegidas por tu credencial.",
                p.display()
            )))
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
            },
        );
        assert!(d.was_unlock && matches!(d.result, Err(Error::AuthenticationFailed)));
        let d = run_job(
            &mut w,
            Job::Unlock {
                account: None,
                credential: cred(),
            },
        );
        match d.result {
            Ok(Outcome::Unlocked(_, me)) => assert_eq!(me.role, Role::Admin),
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
            },
        );
        assert!(
            matches!(d.result, Ok(Outcome::Encrypted(_))),
            "{:?}",
            d.result
        );

        let d = run_job(&mut w, Job::Inspect { input: ct.clone() });
        match d.result {
            Ok(Outcome::Inspected(r)) => assert!(crate::logic::openable_by_me(&r).is_some()),
            other => panic!("{other:?}"),
        }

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
        let d = run_job(
            &mut w,
            Job::Decrypt {
                credential: cred(),
                input: ct,
                output: out.clone(),
                overwrite: false,
            },
        );
        assert!(matches!(d.result, Ok(Outcome::Decrypted(_))));
        assert_eq!(std::fs::read(out).unwrap(), b"contenido");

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
            matches!(d.result, Ok(Outcome::CredentialChanged(_))),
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
        assert_eq!(std::fs::read_dir(&out).unwrap().count(), 2);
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
                path: backup.clone(),
            },
        );
        assert!(matches!(d.result, Ok(Outcome::Message(_))));
        let d = run_job(
            &mut w,
            Job::VerifyBackup {
                account: None,
                credential: cred(),
                path: backup,
            },
        );
        assert!(
            d.result.is_err(),
            "la credencial antigua no abre la copia nueva"
        );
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
            },
        );
        match d.result {
            Ok(Outcome::Unlocked(_, me)) => assert_eq!(me.role, Role::User),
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
            },
        );
        let d = run_job(&mut w, Job::Diagnose { credential: cred() });
        match d.result {
            Ok(Outcome::Diagnosed(r)) => assert_eq!(r.accounts.len(), 2),
            other => panic!("{other:?}"),
        }
    }
}
