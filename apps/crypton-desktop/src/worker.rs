//! Ejecución de operaciones en un hilo aparte.
//!
//! Argon2id tarda una fracción de segundo a propósito: si se ejecutara en el
//! hilo de la interfaz, la ventana se congelaría. El trabajador ejecuta una
//! operación cada vez sobre la API y devuelve el resultado por un canal.

use std::path::PathBuf;
use std::sync::{mpsc, Arc, Mutex};

use crypton_api::{
    Credential, Crypton, DecryptReport, EncryptReport, Error, Fingerprint, IdentitySummary,
    InspectReport, Profile, RevocationReason, VerifyReport,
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
        credential: Credential,
    },
    CreateIdentity {
        credential: Credential,
        name: String,
    },
    ImportContact {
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
        fingerprint: Fingerprint,
    },
    Encrypt {
        credential: Credential,
        input: PathBuf,
        output: PathBuf,
        recipients: Vec<Fingerprint>,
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
            Job::Encrypt { .. } => "Cifrando…",
            Job::Decrypt { .. } => "Verificando y descifrando…",
            Job::Verify { .. } => "Verificando…",
            Job::Inspect { .. } => "Leyendo metadatos…",
            Job::Backup { .. } => "Guardando la copia de seguridad…",
        }
    }

    pub fn is_unlock(&self) -> bool {
        matches!(self, Job::Unlock { .. })
    }
}

/// Resultado correcto de una operación.
#[derive(Debug)]
pub enum Outcome {
    Initialized(Credential),
    Unlocked(Credential),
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

    pub fn snapshot(&self) -> (bool, Vec<IdentitySummary>, Option<Profile>) {
        let g = self.crypton.lock().unwrap_or_else(|p| p.into_inner());
        match g.as_ref() {
            Some(c) => (true, c.identities(), Some(c.profile())),
            None => (false, vec![], None),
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
            let (identities, profile) = match slot.as_ref() {
                Some(c) => (c.identities(), Some(c.profile())),
                None => (vec![], None),
            };
            drop(slot);
            let _ = tx.send(Done {
                was_unlock,
                result,
                identities,
                profile,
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
    if let Job::Init {
        home,
        profile,
        credential,
    } = job
    {
        let c = Crypton::init(&home, profile, &credential)?;
        *slot = Some(c);
        return Ok(Outcome::Initialized(credential));
    }
    let c = slot
        .as_mut()
        .ok_or_else(|| Error::KeystoreNotFound("(sin almacén abierto)".into()))?;
    match job {
        Job::Init { .. } => unreachable!("tratado arriba"),
        Job::Unlock { credential } => {
            c.authenticate(&credential)?;
            Ok(Outcome::Unlocked(credential))
        }
        Job::CreateIdentity { credential, name } => {
            let id = c.create_identity(&credential, &name)?;
            Ok(Outcome::Message(format!(
                "Identidad «{}» creada. Huella: {}",
                id.name, id.fingerprint
            )))
        }
        Job::ImportContact { path } => {
            let id = c.import_contact(&std::fs::read_to_string(&path)?)?;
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
        Job::RemoveContact { fingerprint } => {
            let id = c.remove_contact(&fingerprint.to_hex())?;
            Ok(Outcome::Message(format!(
                "Contacto «{}» eliminado.",
                id.name
            )))
        }
        Job::Encrypt {
            credential,
            input,
            output,
            recipients,
            overwrite,
        } => {
            let sel: Vec<String> = recipients.iter().map(|f| f.to_hex()).collect();
            c.encrypt_file(&credential, &input, &output, &sel, overwrite)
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
        assert!(matches!(d.result, Ok(Outcome::Initialized(_))));
        assert_eq!(d.profile, Some(Profile::Minimal));

        let d = run_job(
            &mut w,
            Job::Unlock {
                credential: Credential::new("incorrecta-123".into()),
            },
        );
        assert!(d.was_unlock && matches!(d.result, Err(Error::AuthenticationFailed)));
        let d = run_job(&mut w, Job::Unlock { credential: cred() });
        assert!(matches!(d.result, Ok(Outcome::Unlocked(_))));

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
}
