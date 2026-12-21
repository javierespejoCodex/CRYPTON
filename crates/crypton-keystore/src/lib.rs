//! Almacén de claves (RF-01, RF-08, RF-16; jerarquía de claves, parte A).
//!
//! ```text
//! credencial ──Argon2id(sal, parámetros del perfil)──▶ KEK (solo en memoria)
//! KEK ──ChaCha20-Poly1305(nonce aleatorio, aad = huella)──▶ claves privadas selladas
//! ```
//!
//! En disco solo hay material sellado y datos públicos: copiar la carpeta no
//! basta para descifrar (HU-04, ST-01, ST-03). La KEK nunca se escribe.

use std::path::{Path, PathBuf};

use crypton_crypto::{aead, kdf, rng};
use crypton_identity::{
    IdentityDocument, IdentityKeys, PublicIdentity, RevocationReason, RevocationRecord, TrustState,
};
use crypton_storage::{ensure_private_dir, read_json, write_json_atomic, EventLog};
use crypton_types::{Argon2Params, Credential, Error, Fingerprint, Profile, Result, Secret};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

pub const KEYSTORE_FORMAT: &str = "crypton-keystore/v0";
pub const CONTACTS_FORMAT: &str = "crypton-contacts/v0";
pub const BACKUP_FORMAT: &str = "crypton-backup/v0";

pub const KEYSTORE_FILE: &str = "keystore.json";
pub const CONTACTS_FILE: &str = "contacts.json";
pub const AUTH_STATE_FILE: &str = "auth-state.json";
pub const EVENTS_FILE: &str = "events.log";

const CHECK_AAD: &[u8] = b"CRYPTON/v0/keystore/check";
const CHECK_PLAINTEXT: &[u8] = b"CRYPTON keystore v0";
const IDENTITY_AAD: &[u8] = b"CRYPTON/v0/keystore/identity";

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

/// Identidad propia guardada: documento público, estado y claves selladas.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredIdentity {
    pub document: IdentityDocument,
    pub trust: TrustState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation: Option<RevocationRecord>,
    sealed_keys: SealedBlob,
}

/// Identidad de un tercero (solo pública).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Contact {
    pub document: IdentityDocument,
    pub trust: TrustState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation: Option<RevocationRecord>,
    pub imported_at_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct KeystoreFile {
    format: String,
    profile: Profile,
    kdf: KdfRecord,
    check: SealedBlob,
    identities: Vec<StoredIdentity>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ContactsFile {
    format: String,
    contacts: Vec<Contact>,
}

impl Default for ContactsFile {
    fn default() -> Self {
        Self {
            format: CONTACTS_FORMAT.into(),
            contacts: vec![],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupFile {
    format: String,
    created_unix: u64,
    keystore: KeystoreFile,
    contacts: ContactsFile,
}

/// Contador de intentos fallidos persistente (política en `crypton-auth`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthState {
    pub failed_attempts: u32,
    pub locked_until_unix: u64,
}

/// Prueba de que el usuario se autenticó: contiene la KEK en memoria.
/// No se puede construir fuera de este módulo ni clonar.
pub struct Unlocked {
    kek: Secret<[u8; 32]>,
}

impl core::fmt::Debug for Unlocked {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Unlocked([REDACTED])")
    }
}

/// Almacén de claves de un directorio de datos.
#[derive(Debug)]
pub struct Keystore {
    home: PathBuf,
    file: KeystoreFile,
    contacts: ContactsFile,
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

impl KeystoreFile {
    fn validate(&self) -> Result<()> {
        if self.format != KEYSTORE_FORMAT {
            return Err(Error::Corrupt(format!(
                "formato de keystore «{}» no soportado",
                self.format
            )));
        }
        if self.kdf.algorithm != "argon2id" {
            return Err(Error::Corrupt(
                "algoritmo de derivación no soportado".into(),
            ));
        }
        self.kdf.params.validate()?;
        for id in &self.identities {
            let public = id.document.verify()?;
            if let Some(r) = &id.revocation {
                r.verify(&public)?;
            }
        }
        Ok(())
    }

    fn derive_kek(&self, credential: &Credential) -> Result<Secret<[u8; 32]>> {
        let salt =
            hex::decode(&self.kdf.salt).map_err(|_| Error::Corrupt("sal no válida".into()))?;
        kdf::argon2id(credential.as_bytes(), &salt, &self.kdf.params)
    }

    fn check_kek(&self, kek: &Secret<[u8; 32]>) -> Result<()> {
        match unseal(kek.expose(), CHECK_AAD, &self.check) {
            Ok(pt) if pt.expose().as_slice() == CHECK_PLAINTEXT => Ok(()),
            Ok(_) | Err(Error::IntegrityFailure) => Err(Error::AuthenticationFailed),
            Err(e) => Err(e),
        }
    }
}

impl Keystore {
    pub fn exists(home: &Path) -> bool {
        home.join(KEYSTORE_FILE).is_file()
    }

    /// Crea un almacén vacío protegido por `credential`.
    pub fn create(home: &Path, profile: Profile, credential: &Credential) -> Result<Self> {
        if Self::exists(home) {
            return Err(Error::KeystoreExists(home.display().to_string()));
        }
        check_credential_policy(credential)?;
        ensure_private_dir(home)?;
        let params = profile.argon2();
        let salt = rng::random_array::<16>()?;
        let kek = kdf::argon2id(credential.as_bytes(), &salt, &params)?;
        let file = KeystoreFile {
            format: KEYSTORE_FORMAT.into(),
            profile,
            kdf: KdfRecord {
                algorithm: "argon2id".into(),
                params,
                salt: hex::encode(salt),
            },
            check: seal(kek.expose(), CHECK_AAD, CHECK_PLAINTEXT)?,
            identities: vec![],
        };
        let ks = Self {
            home: home.to_path_buf(),
            file,
            contacts: ContactsFile::default(),
        };
        ks.save()?;
        Ok(ks)
    }

    pub fn open(home: &Path) -> Result<Self> {
        if !Self::exists(home) {
            return Err(Error::KeystoreNotFound(home.display().to_string()));
        }
        let file: KeystoreFile = read_json(&home.join(KEYSTORE_FILE))?;
        file.validate()?;
        let contacts_path = home.join(CONTACTS_FILE);
        let contacts: ContactsFile = if contacts_path.is_file() {
            read_json(&contacts_path)?
        } else {
            ContactsFile::default()
        };
        if contacts.format != CONTACTS_FORMAT {
            return Err(Error::Corrupt("formato de contactos no soportado".into()));
        }
        Ok(Self {
            home: home.to_path_buf(),
            file,
            contacts,
        })
    }

    fn save(&self) -> Result<()> {
        write_json_atomic(&self.home.join(KEYSTORE_FILE), &self.file)?;
        write_json_atomic(&self.home.join(CONTACTS_FILE), &self.contacts)
    }

    pub fn home(&self) -> &Path {
        &self.home
    }

    pub fn profile(&self) -> Profile {
        self.file.profile
    }

    pub fn kdf_params(&self) -> Argon2Params {
        self.file.kdf.params
    }

    pub fn event_log(&self) -> EventLog {
        EventLog::new(self.home.join(EVENTS_FILE))
    }

    /// Comprueba la credencial. No aplica la política de intentos: usar
    /// `crypton_auth::authenticate`.
    pub fn unlock(&self, credential: &Credential) -> Result<Unlocked> {
        let kek = self.file.derive_kek(credential)?;
        self.file.check_kek(&kek)?;
        Ok(Unlocked { kek })
    }

    pub fn auth_state(&self) -> Result<AuthState> {
        let p = self.home.join(AUTH_STATE_FILE);
        if p.is_file() {
            read_json(&p)
        } else {
            Ok(AuthState::default())
        }
    }

    pub fn save_auth_state(&self, st: AuthState) -> Result<()> {
        write_json_atomic(&self.home.join(AUTH_STATE_FILE), &st)
    }

    // ---- identidades propias -------------------------------------------

    pub fn identities(&self) -> &[StoredIdentity] {
        &self.file.identities
    }

    /// Aprovisiona una identidad nueva (CU-09).
    pub fn create_identity(
        &mut self,
        unlocked: &Unlocked,
        name: &str,
        now: u64,
    ) -> Result<PublicIdentity> {
        let keys = IdentityKeys::generate();
        let document = IdentityDocument::issue(&keys, name, now)?;
        let fp = keys.fingerprint();
        let sealed_keys = seal(
            unlocked.kek.expose(),
            &identity_aad(&fp),
            keys.to_secret_bytes().expose(),
        )?;
        let public = document.verify()?;
        self.file.identities.push(StoredIdentity {
            document,
            trust: TrustState::Active,
            revocation: None,
            sealed_keys,
        });
        if let Err(e) = self.save() {
            self.file.identities.pop();
            return Err(e);
        }
        Ok(public)
    }

    fn find_identity(&self, fp: &Fingerprint) -> Result<usize> {
        self.file
            .identities
            .iter()
            .position(|i| i.document.fingerprint().ok().as_ref() == Some(fp))
            .ok_or_else(|| Error::IdentityNotFound(fp.display_short()))
    }

    /// Desella las claves privadas de una identidad propia.
    pub fn identity_keys(&self, unlocked: &Unlocked, fp: &Fingerprint) -> Result<IdentityKeys> {
        unseal_identity(
            &unlocked.kek,
            &self.file.identities[self.find_identity(fp)?],
        )
    }

    /// Cambia la credencial (RF-16): deriva una KEK nueva con sal nueva y los
    /// parámetros indicados (permite recalibrar Argon2id, D-09) y vuelve a
    /// sellar todas las claves privadas. Las claves de identidad no cambian.
    ///
    /// La escritura es atómica: si falla, el almacén queda con la credencial
    /// anterior. Las copias de seguridad hechas antes siguen abriéndose con la
    /// credencial antigua.
    pub fn change_credential(
        &mut self,
        old: Unlocked,
        new: &Credential,
        params: Argon2Params,
    ) -> Result<Unlocked> {
        check_credential_policy(new)?;
        params.validate()?;
        let salt = rng::random_array::<16>()?;
        let kek = kdf::argon2id(new.as_bytes(), &salt, &params)?;
        let mut file = self.file.clone();
        file.kdf = KdfRecord {
            algorithm: "argon2id".into(),
            params,
            salt: hex::encode(salt),
        };
        file.check = seal(kek.expose(), CHECK_AAD, CHECK_PLAINTEXT)?;
        for id in &mut file.identities {
            let fp = id.document.fingerprint()?;
            let aad = identity_aad(&fp);
            let plain = unseal(old.kek.expose(), &aad, &id.sealed_keys).map_err(corrupt_sealed)?;
            id.sealed_keys = seal(kek.expose(), &aad, plain.expose())?;
        }
        write_json_atomic(&self.home.join(KEYSTORE_FILE), &file)?;
        self.file = file;
        // El contador de intentos pertenece a la credencial anterior.
        let _ = self.save_auth_state(AuthState::default());
        Ok(Unlocked { kek })
    }

    /// Rota una identidad propia (CU-15): crea una nueva y revoca la anterior
    /// como *sustituida*, con un registro firmado por la clave antigua que
    /// nombra a la nueva. La antigua conserva la capacidad de descifrar lo ya
    /// cifrado, pero nadie puede volver a cifrar hacia ella. Todo se guarda en
    /// una única escritura atómica.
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
        let new_keys = IdentityKeys::generate();
        let document = IdentityDocument::issue(&new_keys, new_name, now)?;
        let new_fp = new_keys.fingerprint();
        let sealed_keys = seal(
            unlocked.kek.expose(),
            &identity_aad(&new_fp),
            new_keys.to_secret_bytes().expose(),
        )?;
        let record = RevocationRecord::issue_superseded_by(&old_keys, &new_fp, now);

        let mut file = self.file.clone();
        let old = &mut file.identities[idx];
        old.trust
            .revoke(RevocationReason::Superseded, now, old_fp)?;
        old.revocation = Some(record.clone());
        file.identities.push(StoredIdentity {
            document: document.clone(),
            trust: TrustState::Active,
            revocation: None,
            sealed_keys,
        });
        write_json_atomic(&self.home.join(KEYSTORE_FILE), &file)?;
        self.file = file;
        Ok((document.verify()?, record))
    }

    /// Certificado de revocación anticipado (D-08): un registro firmado que
    /// **no** cambia el estado de la identidad. Se guarda fuera del equipo
    /// para poder revocar la identidad aunque se pierdan las claves o la
    /// credencial. Quien lo obtenga puede revocar la identidad, pero no
    /// suplantarla ni descifrar nada.
    pub fn revocation_certificate(
        &self,
        unlocked: &Unlocked,
        fp: &Fingerprint,
        reason: RevocationReason,
        now: u64,
    ) -> Result<RevocationRecord> {
        let idx = self.find_identity(fp)?;
        if !self.file.identities[idx].trust.is_active() {
            return Err(Error::IdentityRevoked(fp.display_short()));
        }
        if reason == RevocationReason::Superseded {
            return Err(Error::Policy(
                "un certificado anticipado no puede ser de sustitución: usa la rotación".into(),
            ));
        }
        let keys = self.identity_keys(unlocked, fp)?;
        Ok(RevocationRecord::issue(&keys, reason, now))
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
        let record = RevocationRecord::issue(&keys, reason, now);
        let before = self.file.identities[idx].clone();
        let id = &mut self.file.identities[idx];
        id.trust.revoke(reason, now, fp)?;
        id.revocation = Some(record.clone());
        if let Err(e) = self.save() {
            self.file.identities[idx] = before; // 3a: queda en su estado anterior
            return Err(e);
        }
        Ok(record)
    }

    // ---- contactos -----------------------------------------------------

    pub fn contacts(&self) -> &[Contact] {
        &self.contacts.contacts
    }

    /// Importa la identidad pública de un tercero tras verificar su autofirma.
    pub fn add_contact(&mut self, document: IdentityDocument, now: u64) -> Result<PublicIdentity> {
        let public = document.verify()?;
        let fp = public.fingerprint();
        if self.find_identity(&fp).is_ok() {
            return Err(Error::Policy(
                "esa identidad ya es una identidad local".into(),
            ));
        }
        if let Some(c) = self
            .contacts
            .contacts
            .iter()
            .find(|c| c.document.fingerprint().ok() == Some(fp))
        {
            return Err(if c.trust.is_active() {
                Error::Policy(format!(
                    "el contacto {} ya está importado",
                    fp.display_short()
                ))
            } else {
                Error::IdentityRevoked(fp.display_short())
            });
        }
        self.contacts.contacts.push(Contact {
            document,
            trust: TrustState::Active,
            revocation: None,
            imported_at_unix: now,
        });
        if let Err(e) = self.save() {
            self.contacts.contacts.pop();
            return Err(e);
        }
        Ok(public)
    }

    pub fn remove_contact(&mut self, fp: &Fingerprint) -> Result<()> {
        let before = self.contacts.contacts.len();
        self.contacts
            .contacts
            .retain(|c| c.document.fingerprint().ok().as_ref() != Some(fp));
        if self.contacts.contacts.len() == before {
            return Err(Error::IdentityNotFound(fp.display_short()));
        }
        self.save()
    }

    /// Aplica un registro de revocación recibido. Verifica la firma con la
    /// clave de la identidad revocada. Idempotente si ya estaba revocada.
    pub fn apply_revocation(&mut self, record: RevocationRecord) -> Result<Fingerprint> {
        let fp = record.fingerprint()?;
        if let Some(i) = self
            .contacts
            .contacts
            .iter()
            .position(|c| c.document.fingerprint().ok() == Some(fp))
        {
            let public = self.contacts.contacts[i].document.verify()?;
            record.verify(&public)?;
            let c = &mut self.contacts.contacts[i];
            if c.trust.is_active() {
                c.trust.revoke(record.reason, record.revoked_at_unix, &fp)?;
                c.revocation = Some(record);
                self.save()?;
            }
            return Ok(fp);
        }
        if let Ok(i) = self.find_identity(&fp) {
            let public = self.file.identities[i].document.verify()?;
            record.verify(&public)?;
            let id = &mut self.file.identities[i];
            if id.trust.is_active() {
                id.trust
                    .revoke(record.reason, record.revoked_at_unix, &fp)?;
                id.revocation = Some(record);
                self.save()?;
            }
            return Ok(fp);
        }
        Err(Error::IdentityNotFound(fp.display_short()))
    }

    // ---- copia de seguridad (RF-16, CU-15) -----------------------------

    /// Serializa una copia de seguridad. Las claves privadas siguen selladas
    /// con la KEK derivada de la credencial: la copia sin la credencial no
    /// permite descifrar. Exige haber autenticado (`Unlocked`).
    pub fn export_backup(&self, _proof: &Unlocked, now: u64) -> Result<String> {
        crypton_storage::to_json_pretty(&BackupFile {
            format: BACKUP_FORMAT.into(),
            created_unix: now,
            keystore: self.file.clone(),
            contacts: self.contacts.clone(),
        })
    }

    /// Comprueba una copia de seguridad sin restaurarla (HU-11): formato,
    /// documentos y revocaciones firmados, que `credential` la abre y que
    /// todas las claves privadas se pueden desellar.
    pub fn verify_backup(backup_json: &str, credential: &Credential) -> Result<BackupSummary> {
        let b = parse_backup(backup_json)?;
        let kek = b.keystore.derive_kek(credential)?;
        b.keystore.check_kek(&kek)?;
        for id in &b.keystore.identities {
            unseal_identity(&kek, id)?;
        }
        Ok(BackupSummary {
            created_unix: b.created_unix,
            profile: b.keystore.profile,
            identities: b.keystore.identities.len(),
            active_identities: b
                .keystore
                .identities
                .iter()
                .filter(|i| i.trust.is_active())
                .count(),
            contacts: b.contacts.contacts.len(),
        })
    }

    /// Restaura una copia en un directorio sin almacén, comprobando antes que
    /// `credential` la abre.
    pub fn restore_backup(home: &Path, backup_json: &str, credential: &Credential) -> Result<Self> {
        if Self::exists(home) {
            return Err(Error::KeystoreExists(home.display().to_string()));
        }
        let b = parse_backup(backup_json)?;
        let kek = b.keystore.derive_kek(credential)?;
        b.keystore.check_kek(&kek)?;
        ensure_private_dir(home)?;
        let ks = Self {
            home: home.to_path_buf(),
            file: b.keystore,
            contacts: b.contacts,
        };
        ks.save()?;
        Ok(ks)
    }
}

/// Resumen de una copia de seguridad comprobada.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupSummary {
    pub created_unix: u64,
    pub profile: Profile,
    pub identities: usize,
    pub active_identities: usize,
    pub contacts: usize,
}

fn check_credential_policy(credential: &Credential) -> Result<()> {
    if credential.expose().chars().count() < crypton_types::MIN_CREDENTIAL_LEN {
        return Err(Error::Policy(format!(
            "la credencial debe tener al menos {} caracteres",
            crypton_types::MIN_CREDENTIAL_LEN
        )));
    }
    Ok(())
}

fn corrupt_sealed(e: Error) -> Error {
    match e {
        Error::IntegrityFailure => Error::Corrupt("claves selladas alteradas".into()),
        other => other,
    }
}

fn unseal_identity(kek: &Secret<[u8; 32]>, id: &StoredIdentity) -> Result<IdentityKeys> {
    let fp = id.document.fingerprint()?;
    let mut bytes =
        unseal(kek.expose(), &identity_aad(&fp), &id.sealed_keys).map_err(corrupt_sealed)?;
    let keys = IdentityKeys::from_secret_bytes(bytes.expose())?;
    bytes.expose_mut().zeroize();
    if keys.fingerprint() != fp {
        return Err(Error::Corrupt(
            "las claves selladas no corresponden a la identidad".into(),
        ));
    }
    Ok(keys)
}

fn parse_backup(backup_json: &str) -> Result<BackupFile> {
    let b: BackupFile = crypton_storage::read_json_str(backup_json, "copia de seguridad")?;
    if b.format != BACKUP_FORMAT {
        return Err(Error::InvalidDocument(format!(
            "formato de copia «{}» no soportado",
            b.format
        )));
    }
    b.keystore.validate()?;
    if b.contacts.format != CONTACTS_FORMAT {
        return Err(Error::InvalidDocument(
            "formato de contactos no soportado".into(),
        ));
    }
    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cred(s: &str) -> Credential {
        Credential::new(s.to_owned())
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
    }

    #[test]
    fn change_credential_reseals_everything() {
        let d = tempfile::tempdir().unwrap();
        let old = cred("credencial-vieja");
        let new = cred("credencial-nueva");
        let mut ks = Keystore::create(d.path(), Profile::Minimal, &old).unwrap();
        let u = ks.unlock(&old).unwrap();
        let fp = ks.create_identity(&u, "Ana", 1).unwrap().fingerprint();
        let backup = ks.export_backup(&u, 2).unwrap();
        let before = std::fs::read_to_string(d.path().join(KEYSTORE_FILE)).unwrap();

        assert!(matches!(
            ks.change_credential(u, &cred("corta"), Profile::Minimal.argon2()),
            Err(Error::Policy(_))
        ));
        let u = ks.unlock(&old).unwrap();
        let u2 = ks
            .change_credential(u, &new, Profile::Minimal.argon2())
            .unwrap();
        assert_eq!(ks.identity_keys(&u2, &fp).unwrap().fingerprint(), fp);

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
        assert!(Keystore::verify_backup(&backup, &old).is_ok());
        assert!(Keystore::verify_backup(&backup, &new).is_err());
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
        let s = Keystore::verify_backup(&b, &c).unwrap();
        assert_eq!((s.identities, s.contacts, s.created_unix), (1, 0, 7));
        assert!(matches!(
            Keystore::verify_backup(&b, &cred("otra-credencial")),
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
            Keystore::verify_backup(&v.to_string(), &c),
            Err(Error::Corrupt(_))
        ));
        assert!(Keystore::verify_backup("{}", &c).is_err());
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
        let x = ks2.identity_keys(&u2, &fp).unwrap().x25519.to_bytes();
        assert!(
            !disk.contains(&hex::encode(x.expose())),
            "clave privada en claro en disco"
        );
    }
}
