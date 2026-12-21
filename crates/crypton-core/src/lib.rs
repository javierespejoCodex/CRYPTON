//! Núcleo de CRYPTON: orquesta los casos de uso sobre los módulos inferiores.
//!
//! No contiene interfaz ni primitivas: combina formato, keystore,
//! autenticación, identidad y almacenamiento. Toda operación que usa claves
//! incluye CU-07 (autenticar y autorizar) y deja un evento sin secretos (RF-09).

use std::fs::File;
use std::io::{self, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

use crypton_auth::LockoutPolicy;
use crypton_format::{DecryptionKey, EncryptOptions, RecipientKey, Signer, SignerPublic};
use crypton_identity::{fingerprint_of, IdentityDocument, IdentityKeys, RevocationRecord};
use crypton_keystore::{Keystore, Unlocked};
use crypton_storage::{AtomicOutput, EventLog, Outcome};

pub use crypton_auth::{Session, SessionState};
pub use crypton_format::ContainerInfo;
pub use crypton_identity::{RevocationReason, TrustState};
pub use crypton_keystore::BackupSummary;
pub use crypton_platform::{default_home, now_unix, PlatformInfo};
pub use crypton_types::{Credential, Error, Fingerprint, Profile, Result, MIN_CREDENTIAL_LEN};

/// Resumen de una identidad (propia o contacto).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentitySummary {
    pub fingerprint: Fingerprint,
    pub name: String,
    pub created_unix: u64,
    pub trust: TrustState,
    /// `true` si es una identidad propia (con claves privadas en el keystore).
    pub local: bool,
    /// Identidad que la sustituyó (revocación por rotación firmada).
    pub successor: Option<Fingerprint>,
    /// Identidad anterior que la nombró como sucesora: quien confiaba en
    /// aquella puede confiar en esta sin otra verificación fuera de banda.
    pub predecessor: Option<Fingerprint>,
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
}

#[derive(Debug, Clone)]
pub struct DecryptReport {
    pub output: PathBuf,
    pub recipient: IdentitySummary,
    pub signature: SignatureStatus,
    pub plaintext_len: u64,
    pub blocks: u64,
}

#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub recipient: IdentitySummary,
    pub signature: SignatureStatus,
    pub plaintext_len: u64,
    pub blocks: u64,
}

/// Metadatos públicos de un contenedor y, si se conocen, a quién corresponde
/// cada referencia de destinatario.
#[derive(Debug, Clone)]
pub struct InspectReport {
    pub info: ContainerInfo,
    pub container_len: u64,
    pub recipients: Vec<(String, Option<IdentitySummary>)>,
}

/// Instancia de CRYPTON sobre un directorio de datos.
#[derive(Debug)]
pub struct Crypton {
    keystore: Keystore,
    policy: LockoutPolicy,
    log: EventLog,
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

    pub fn exists(home: &Path) -> bool {
        Keystore::exists(home)
    }

    fn from_keystore(keystore: Keystore) -> Self {
        let log = keystore.event_log();
        Self {
            keystore,
            policy: LockoutPolicy::default(),
            log,
        }
    }

    pub fn home(&self) -> &Path {
        self.keystore.home()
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

    /// CU-07: autentica con la política de intentos.
    pub fn authenticate(&self, credential: &Credential) -> Result<Unlocked> {
        let r = crypton_auth::authenticate(&self.keystore, credential, now_unix(), &self.policy);
        match &r {
            Ok(_) => self.event("auth", Outcome::Ok, None),
            Err(Error::Locked { .. }) => self.event("auth", Outcome::Denied, Some("locked")),
            Err(Error::AuthenticationFailed) => self.event("auth", Outcome::Denied, None),
            Err(_) => self.event("auth", Outcome::Failed, None),
        }
        r
    }

    // ---- identidades ---------------------------------------------------

    /// Identidades propias y contactos.
    pub fn identities(&self) -> Vec<IdentitySummary> {
        let own = self
            .keystore
            .identities()
            .iter()
            .map(|i| (&i.document, i.trust, i.revocation.as_ref(), true));
        let others = self
            .keystore
            .contacts()
            .iter()
            .map(|c| (&c.document, c.trust, c.revocation.as_ref(), false));
        let mut out: Vec<IdentitySummary> = own
            .chain(others)
            .filter_map(|(d, trust, rev, local)| {
                Some(IdentitySummary {
                    fingerprint: d.fingerprint().ok()?,
                    name: d.name.clone(),
                    created_unix: d.created_unix,
                    trust,
                    local,
                    // Los registros guardados ya se verificaron al aplicarse.
                    successor: rev.and_then(|r| r.successor().ok().flatten()),
                    predecessor: None,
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

    /// CU-09: aprovisiona una identidad propia.
    pub fn create_identity(
        &mut self,
        credential: &Credential,
        name: &str,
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
        let unlocked = self.authenticate(credential)?;
        let r = self.keystore.create_identity(&unlocked, name, now_unix());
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
    pub fn import_contact(&mut self, document_json: &str) -> Result<IdentitySummary> {
        let doc: IdentityDocument =
            crypton_storage::read_json_str(document_json, "documento de identidad")?;
        match self.keystore.add_contact(doc, now_unix()) {
            Ok(p) => {
                let fp = p.fingerprint();
                self.event("contact.import", Outcome::Ok, Some(&fp.display_short()));
                self.resolve(&fp.to_hex())
            }
            Err(e) => {
                self.event("contact.import", Outcome::Denied, None);
                Err(e)
            }
        }
    }

    pub fn remove_contact(&mut self, selector: &str) -> Result<IdentitySummary> {
        let id = self.resolve(selector)?;
        if id.local {
            return Err(Error::Policy(
                "es una identidad propia: usa la revocación".into(),
            ));
        }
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
        let unlocked = self.authenticate(credential)?;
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

    /// Aplica un registro de revocación recibido de otra instalación.
    pub fn import_revocation(&mut self, record_json: &str) -> Result<IdentitySummary> {
        let rec: RevocationRecord =
            crypton_storage::read_json_str(record_json, "registro de revocación")?;
        match self.keystore.apply_revocation(rec) {
            Ok(fp) => {
                self.event("revocation.import", Outcome::Ok, Some(&fp.display_short()));
                self.resolve(&fp.to_hex())
            }
            Err(e) => {
                self.event("revocation.import", Outcome::Denied, None);
                Err(e)
            }
        }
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
        let unlocked = self.authenticate(credential)?;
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

        let res = (|| -> Result<(PathBuf, crypton_format::EncryptSummary)> {
            let reader = BufReader::new(File::open(input)?);
            let mut out = AtomicOutput::create(output, overwrite)?;
            let summary = {
                let mut w = BufWriter::new(out.file());
                let s = crypton_format::encrypt(
                    reader,
                    &mut w,
                    &keys,
                    &EncryptOptions {
                        block_size: self.profile().default_block_size(),
                        signer: signer_keys.as_ref().map(|k| Signer {
                            x25519_public: k.x25519.public_key(),
                            ed25519: &k.ed25519,
                        }),
                    },
                )?;
                w.flush()?;
                s
            };
            let path = out.commit()?;
            Ok((path, summary))
        })();

        match res {
            Ok((path, s)) => {
                self.event(
                    "encrypt",
                    Outcome::Ok,
                    Some(&format!(
                        "recipients={} blocks={} signed={}",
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
    /// dada de baja no opera (ST-13).
    fn active_keys(&self, unlocked: &Unlocked) -> Result<Vec<IdentityKeys>> {
        self.keystore
            .identities()
            .iter()
            .filter(|i| i.trust.can_decrypt())
            .map(|i| {
                self.keystore
                    .identity_keys(unlocked, &i.document.fingerprint()?)
            })
            .collect()
    }

    /// Identifica al firmante verificado por el formato.
    fn signature_status(&self, signer: Option<SignerPublic>) -> SignatureStatus {
        match signer {
            None => SignatureStatus::Unsigned,
            Some(sp) => {
                let fp = fingerprint_of(&sp.x25519_public, &sp.ed25519_public);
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
        let keys = self.active_keys(unlocked)?;
        let dks: Vec<DecryptionKey<'_>> = keys
            .iter()
            .map(|k| DecryptionKey {
                fingerprint: k.fingerprint(),
                secret: &k.x25519,
            })
            .collect();
        let reader = BufReader::new(File::open(input)?);
        crypton_format::decrypt(reader, output, &dks)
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
        let unlocked = self.authenticate(credential)?;
        let res = (|| -> Result<(PathBuf, crypton_format::DecryptSummary)> {
            let mut out = AtomicOutput::create(output, overwrite)?;
            let summary = {
                let mut w = BufWriter::new(out.file());
                let s = self.decrypt_into(&unlocked, input, &mut w)?;
                w.flush()?;
                s
            };
            if require_trusted_signature {
                let status = self.signature_status(summary.signer);
                if !status.is_trusted() {
                    // `out` se descarta: el temporal se borra sin publicar nada.
                    return Err(Error::UntrustedSignature(status.describe()));
                }
            }
            let path = out.commit()?;
            Ok((path, summary))
        })();
        match res {
            Ok((path, s)) => {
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
                    output: path,
                    recipient: self.resolve(&s.recipient.to_hex())?,
                    signature: self.signature_status(s.signer),
                    plaintext_len: s.plaintext_len,
                    blocks: s.blocks,
                })
            }
            Err(e) => {
                self.event(
                    "decrypt",
                    if e.is_integrity() || matches!(e, Error::UntrustedSignature(_)) {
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
        let unlocked = self.authenticate(credential)?;
        match self.decrypt_into(&unlocked, input, io::sink()) {
            Ok(s) => {
                self.event("verify", Outcome::Ok, Some(&format!("blocks={}", s.blocks)));
                Ok(VerifyReport {
                    recipient: self.resolve(&s.recipient.to_hex())?,
                    signature: self.signature_status(s.signer),
                    plaintext_len: s.plaintext_len,
                    blocks: s.blocks,
                })
            }
            Err(e) => {
                self.event("verify", Outcome::Denied, None);
                Err(e)
            }
        }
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

    /// Cambia la credencial del almacén. Vuelve a derivar la KEK con los
    /// parámetros actuales del perfil y vuelve a sellar todas las claves.
    pub fn change_credential(&mut self, current: &Credential, new: &Credential) -> Result<()> {
        if current.expose() == new.expose() {
            return Err(Error::Policy(
                "la credencial nueva debe ser distinta de la actual".into(),
            ));
        }
        let unlocked = self.authenticate(current)?;
        let params = self.profile().argon2();
        match self.keystore.change_credential(unlocked, new, params) {
            Ok(_) => {
                self.event("credential.change", Outcome::Ok, None);
                Ok(())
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
        let unlocked = self.authenticate(credential)?;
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
        let unlocked = self.authenticate(credential)?;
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

    /// Comprueba una copia de seguridad sin restaurarla (HU-11).
    pub fn verify_backup(backup: &Path, credential: &Credential) -> Result<BackupSummary> {
        let json = std::fs::read_to_string(backup)?;
        Keystore::verify_backup(&json, credential)
    }

    // ---- copia de seguridad (CU-15) ------------------------------------

    pub fn backup(
        &self,
        credential: &Credential,
        output: &Path,
        overwrite: bool,
    ) -> Result<PathBuf> {
        let unlocked = self.authenticate(credential)?;
        let json = self.keystore.export_backup(&unlocked, now_unix())?;
        let mut out = AtomicOutput::create(output, overwrite)?;
        out.file().write_all(json.as_bytes())?;
        let p = out.commit()?;
        self.event("backup", Outcome::Ok, None);
        Ok(p)
    }

    pub fn restore(home: &Path, backup: &Path, credential: &Credential) -> Result<Self> {
        let json = std::fs::read_to_string(backup)?;
        let ks = Keystore::restore_backup(home, &json, credential)?;
        let me = Self::from_keystore(ks);
        me.event("restore", Outcome::Ok, None);
        Ok(me)
    }
}
