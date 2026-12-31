//! Identidades criptográficas (RF-01, RF-08; ADR-0007).
//!
//! Una identidad tiene tres pares de claves: X25519 y X-Wing (recibir
//! contenedores clásicos e híbridos) y Ed25519 (firmar contenedores, su
//! documento público y sus registros de revocación). Su huella es un SHA-256
//! que cubre las tres claves públicas (ADR-0017).
//!
//! Las identidades v0, anteriores a X-Wing, solo tienen X25519 y Ed25519 y
//! otra huella. Siguen funcionando con contenedores clásicos; al rotarlas, la
//! sucesora ya es v1. No se crean nuevas.
//!
//! Ciclo de vida (memoria técnica, fig. «estado-identidad»): `Active` →
//! `Revoked`. *Revocada* es absorbente: nunca se reactiva; se aprovisiona una
//! identidad nueva y distinta.
//!
//! Hay dos formas de revocar: el registro firmado por la propia identidad
//! (`RevocationRecord`) y la lista fechada y firmada por una autoridad de
//! revocación (`RevocationList`, ADR-0013), que permite revocar sin la clave
//! del titular y medir la antigüedad de la información de revocación (ST-14).

use core::fmt;
use core::str::FromStr;

use crypton_crypto::ed25519::{self, Ed25519Key, Ed25519Secret};
use crypton_crypto::hash;
use crypton_crypto::x25519::{X25519Key, X25519Secret};
use crypton_crypto::xwing::{self, XWingKey, XWingSecret};
use crypton_types::{Error, Fingerprint, Result, Secret};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

pub const IDENTITY_FORMAT: &str = "crypton-identity/v1";
/// Identidad sin clave X-Wing. Se lee, pero no se emite.
pub const IDENTITY_FORMAT_V0: &str = "crypton-identity/v0";
pub const REVOCATION_FORMAT: &str = "crypton-revocation/v0";
pub const CHANGE_FORMAT: &str = "crypton-identity-change/v1";
pub const REVOCATION_LIST_FORMAT: &str = "crypton-revocation-list/v0";
/// Máximo de entradas de una lista (acota el trabajo de verificación).
pub const MAX_REVOCATION_LIST_ENTRIES: usize = 100_000;
pub const MAX_NAME_LEN: usize = 64;

const DOMAIN_FINGERPRINT_V0: &[u8] = b"CRYPTON/v0/identity-fingerprint";
const DOMAIN_FINGERPRINT: &[u8] = b"CRYPTON/v1/identity-fingerprint";
const DOMAIN_DOCUMENT_V0: &[u8] = b"CRYPTON/v0/identity-document";
const DOMAIN_DOCUMENT: &[u8] = b"CRYPTON/v1/identity-document";
const DOMAIN_REVOCATION: &[u8] = b"CRYPTON/v0/revocation";
const DOMAIN_SUCCESSOR: &[u8] = b"/successor";
const DOMAIN_REVOCATION_LIST: &[u8] = b"CRYPTON/v0/revocation-list";

/// Huella de una identidad a partir de sus claves públicas. De la clave X-Wing
/// entra su SHA-256 ([`xwing::public_digest`]); sin ella, es la huella v0.
pub fn fingerprint_of(
    x25519_public: &[u8; 32],
    ed25519_public: &[u8; 32],
    xwing_digest: Option<&[u8; 32]>,
) -> Fingerprint {
    Fingerprint::from_bytes(match xwing_digest {
        Some(d) => hash::sha256_parts(&[DOMAIN_FINGERPRINT, x25519_public, ed25519_public, d]),
        None => hash::sha256_parts(&[DOMAIN_FINGERPRINT_V0, x25519_public, ed25519_public]),
    })
}

/// Identidad propia lista para operar. No dice dónde están las claves privadas
/// ni permite extraerlas: están en memoria ([`IdentityKeys`]) o en un token
/// ([`KeyToken`]) que hace la operación en su interior (D-03, ADR-0019).
pub trait PrivateIdentity: fmt::Debug {
    fn x25519(&self) -> &dyn X25519Key;
    fn ed25519(&self) -> &dyn Ed25519Key;
    /// `None` en las identidades v0.
    fn xwing(&self) -> Option<&dyn XWingKey>;

    /// Resumen de la clave pública X-Wing, si la tiene.
    fn xwing_digest(&self) -> Option<[u8; 32]> {
        self.xwing().map(|k| xwing::public_digest(&k.public_key()))
    }

    fn fingerprint(&self) -> Fingerprint {
        fingerprint_of(
            &self.x25519().public_key(),
            &self.ed25519().public_key(),
            self.xwing_digest().as_ref(),
        )
    }
}

/// Token criptográfico: guarda claves privadas y opera con ellas sin
/// entregarlas. El desbloqueo del propio token (PIN, pulsación) es cosa suya.
/// Todo fallo se devuelve como [`Error::Token`].
pub trait KeyToken: fmt::Debug + Send + Sync {
    /// Número de serie: identifica al token, no lo autentica. Lo que lo
    /// autentica es tener las claves de la huella guardada.
    fn serial(&self) -> String;
    /// Genera dentro del token las claves de una identidad nueva.
    fn generate(&self) -> Result<Box<dyn PrivateIdentity>>;
    /// Identidad guardada en el token con esa huella.
    fn open(&self, fp: &Fingerprint) -> Result<Box<dyn PrivateIdentity>>;
}

/// Claves privadas de una identidad en memoria. Nunca salen del keystore en
/// claro.
#[derive(Debug)]
pub struct IdentityKeys {
    pub x25519: X25519Secret,
    pub ed25519: Ed25519Secret,
    /// Clave híbrida, independiente de las otras dos. Falta en las v0.
    pub xwing: Option<XWingSecret>,
}

impl IdentityKeys {
    pub fn generate() -> Self {
        Self {
            xwing: Some(XWingSecret::generate()),
            ..Self::generate_v0()
        }
    }

    /// Identidad v0, sin clave X-Wing. Solo para las pruebas de compatibilidad.
    pub fn generate_v0() -> Self {
        Self {
            x25519: X25519Secret::generate(),
            ed25519: Ed25519Secret::generate(),
            xwing: None,
        }
    }

    /// Serialización para sellarlas en el keystore: X25519 ‖ Ed25519 (64 B) y,
    /// si la tiene, ‖ semilla X-Wing (96 B en total).
    pub fn to_secret_bytes(&self) -> Secret<Vec<u8>> {
        // Capacidad exacta: al crecer dejaría copias sin borrar.
        let mut out = Secret::new(Vec::with_capacity(96));
        out.expose_mut()
            .extend_from_slice(self.x25519.to_bytes().expose());
        out.expose_mut()
            .extend_from_slice(self.ed25519.to_bytes().expose());
        if let Some(x) = &self.xwing {
            out.expose_mut().extend_from_slice(x.seed());
        }
        out
    }

    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self> {
        if ![64, 96].contains(&bytes.len()) {
            return Err(Error::Corrupt("longitud de material de identidad".into()));
        }
        let mut x = [0u8; 32];
        let mut e = [0u8; 32];
        x.copy_from_slice(&bytes[..32]);
        e.copy_from_slice(&bytes[32..64]);
        let xwing = (bytes.len() == 96).then(|| {
            let mut w = [0u8; 32];
            w.copy_from_slice(&bytes[64..]);
            let key = XWingSecret::from_seed(w);
            w.zeroize();
            key
        });
        let keys = Self {
            x25519: X25519Secret::from_bytes(x),
            ed25519: Ed25519Secret::from_bytes(&e),
            xwing,
        };
        x.zeroize();
        e.zeroize();
        Ok(keys)
    }
}

impl PrivateIdentity for IdentityKeys {
    fn x25519(&self) -> &dyn X25519Key {
        &self.x25519
    }

    fn ed25519(&self) -> &dyn Ed25519Key {
        &self.ed25519
    }

    fn xwing(&self) -> Option<&dyn XWingKey> {
        self.xwing.as_ref().map(|k| k as _)
    }
}

/// Identidad pública verificada.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicIdentity {
    pub name: String,
    pub created_unix: u64,
    pub x25519_public: [u8; 32],
    pub ed25519_public: [u8; 32],
    /// `None` en una identidad v0: solo admite contenedores clásicos.
    pub xwing_public: Option<Box<[u8; xwing::PUBLIC_LEN]>>,
}

impl PublicIdentity {
    pub fn fingerprint(&self) -> Fingerprint {
        let digest = self.xwing_public.as_deref().map(xwing::public_digest);
        fingerprint_of(&self.x25519_public, &self.ed25519_public, digest.as_ref())
    }

    fn signing_bytes(&self) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(match self.xwing_public {
            Some(_) => DOMAIN_DOCUMENT,
            None => DOMAIN_DOCUMENT_V0,
        });
        b.extend_from_slice(&(self.name.len() as u32).to_be_bytes());
        b.extend_from_slice(self.name.as_bytes());
        b.extend_from_slice(&self.created_unix.to_be_bytes());
        b.extend_from_slice(&self.x25519_public);
        b.extend_from_slice(&self.ed25519_public);
        if let Some(x) = &self.xwing_public {
            b.extend_from_slice(&x[..]);
        }
        b
    }
}

pub fn validate_name(name: &str) -> Result<()> {
    let n = name.chars().count();
    if n == 0 || n > MAX_NAME_LEN || name.trim() != name || name.chars().any(char::is_control) {
        return Err(Error::Policy(format!(
            "el nombre de identidad debe tener entre 1 y {MAX_NAME_LEN} caracteres, sin espacios en los extremos ni caracteres de control"
        )));
    }
    Ok(())
}

/// Para los nombres que entran ahora: además, sin caracteres invisibles o de
/// dirección, con los que un contacto parecería otro. No se exige al leer lo ya
/// guardado, que dejaría de abrirse.
pub fn validate_new_name(name: &str) -> Result<()> {
    validate_name(name)?;
    if name.chars().any(crypton_types::deceives) {
        return Err(Error::Policy(
            "el nombre de la identidad lleva caracteres invisibles, que lo harían pasar por otro"
                .into(),
        ));
    }
    Ok(())
}

/// Documento público autofirmado que se intercambia para poder cifrar a una
/// identidad. Su huella debe comprobarse por un canal independiente.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityDocument {
    pub format: String,
    pub name: String,
    pub created_unix: u64,
    pub x25519_public: String,
    pub ed25519_public: String,
    /// Obligatoria en v1 y prohibida en v0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xwing_public: Option<String>,
    pub fingerprint: String,
    pub self_signature: String,
}

impl IdentityDocument {
    pub fn issue(keys: &dyn PrivateIdentity, name: &str, created_unix: u64) -> Result<Self> {
        validate_new_name(name)?;
        let public = PublicIdentity {
            name: name.to_owned(),
            created_unix,
            x25519_public: keys.x25519().public_key(),
            ed25519_public: keys.ed25519().public_key(),
            xwing_public: keys.xwing().map(|k| Box::new(k.public_key())),
        };
        let sig = ed25519::sign_checked(keys.ed25519(), &public.signing_bytes())?;
        Ok(Self {
            format: match public.xwing_public {
                Some(_) => IDENTITY_FORMAT.into(),
                None => IDENTITY_FORMAT_V0.into(),
            },
            name: public.name.clone(),
            created_unix,
            x25519_public: hex::encode(public.x25519_public),
            ed25519_public: hex::encode(public.ed25519_public),
            xwing_public: public.xwing_public.as_ref().map(|x| hex::encode(&x[..])),
            fingerprint: public.fingerprint().to_hex(),
            self_signature: hex::encode(sig),
        })
    }

    /// Comprueba formato, huella y autofirma.
    pub fn verify(&self) -> Result<PublicIdentity> {
        let xwing_public = match (self.format.as_str(), &self.xwing_public) {
            (IDENTITY_FORMAT, Some(s)) => {
                let key = hex::decode(s)
                    .ok()
                    .and_then(|v| <[u8; xwing::PUBLIC_LEN]>::try_from(v).ok())
                    .filter(|k| xwing::validate_public(k).is_ok())
                    .ok_or_else(|| Error::InvalidDocument("clave X-Wing no válida".into()))?;
                Some(Box::new(key))
            }
            (IDENTITY_FORMAT_V0, None) => None,
            (IDENTITY_FORMAT, None) | (IDENTITY_FORMAT_V0, Some(_)) => {
                return Err(Error::InvalidDocument(
                    "las claves no corresponden al formato del documento".into(),
                ))
            }
            _ => {
                return Err(Error::InvalidDocument(format!(
                    "formato «{}» no soportado",
                    self.format
                )))
            }
        };
        validate_name(&self.name).map_err(|e| Error::InvalidDocument(e.to_string()))?;
        let public = PublicIdentity {
            name: self.name.clone(),
            created_unix: self.created_unix,
            x25519_public: decode32(&self.x25519_public, "clave X25519")?,
            ed25519_public: decode32(&self.ed25519_public, "clave Ed25519")?,
            xwing_public,
        };
        let declared = Fingerprint::from_hex(&self.fingerprint)?;
        if declared != public.fingerprint() {
            return Err(Error::InvalidDocument(
                "la huella no corresponde a las claves".into(),
            ));
        }
        let sig = decode64(&self.self_signature, "firma")?;
        if !ed25519::verify(&public.ed25519_public, &public.signing_bytes(), &sig) {
            return Err(Error::InvalidDocument("autofirma no válida".into()));
        }
        Ok(public)
    }

    pub fn fingerprint(&self) -> Result<Fingerprint> {
        Fingerprint::from_hex(&self.fingerprint)
    }
}

/// Motivo de revocación.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RevocationReason {
    /// La clave privada o la credencial pueden estar en manos de terceros.
    Compromised,
    /// Sustituida por una identidad nueva.
    Superseded,
    /// Dada de baja (dispositivo retirado, fin de uso).
    Retired,
}

impl RevocationReason {
    fn code(self) -> u8 {
        match self {
            Self::Compromised => 1,
            Self::Superseded => 2,
            Self::Retired => 3,
        }
    }
}

impl fmt::Display for RevocationReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Compromised => "comprometida",
            Self::Superseded => "sustituida",
            Self::Retired => "dada de baja",
        })
    }
}

impl FromStr for RevocationReason {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "compromised" | "comprometida" => Ok(Self::Compromised),
            "superseded" | "sustituida" => Ok(Self::Superseded),
            "retired" | "baja" => Ok(Self::Retired),
            _ => Err(Error::Policy(format!(
                "motivo de revocación desconocido «{s}» (compromised, superseded, retired)"
            ))),
        }
    }
}

/// Estado de confianza de una identidad.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum TrustState {
    Active,
    Revoked {
        reason: RevocationReason,
        revoked_at_unix: u64,
    },
}

impl TrustState {
    pub fn is_active(&self) -> bool {
        matches!(self, TrustState::Active)
    }

    /// ¿Puede esta identidad propia seguir descifrando contenedores antiguos?
    ///
    /// Solo si está activa o fue *sustituida* por rotación: sus claves no se
    /// consideran comprometidas y perder el acceso a los datos ya cifrados
    /// sería peor que conservarlo. Una identidad comprometida o dada de baja
    /// no opera en absoluto (ST-13). Nunca se cifra hacia una identidad que no
    /// esté activa.
    pub fn can_decrypt(&self) -> bool {
        matches!(
            self,
            TrustState::Active
                | TrustState::Revoked {
                    reason: RevocationReason::Superseded,
                    ..
                }
        )
    }

    /// ¿Añade algo saber ahora que se revocó por `reason`? Sí, si estaba activa o
    /// si constaba como sustituida y en realidad está comprometida o dada de baja:
    /// quien tenía la clave pudo firmar la sustitución. Así da igual qué llegue antes.
    pub fn is_worsened_by(&self, reason: RevocationReason) -> bool {
        match self {
            TrustState::Active => true,
            TrustState::Revoked { reason: known, .. } => {
                *known == RevocationReason::Superseded && reason != RevocationReason::Superseded
            }
        }
    }

    /// Transición a *Revocada*. Es absorbente: no se puede volver a *Activa* ni
    /// revocar dos veces, salvo para pasar de sustituida a comprometida o de baja.
    pub fn revoke(&mut self, reason: RevocationReason, at: u64, who: &Fingerprint) -> Result<()> {
        if !self.is_worsened_by(reason) {
            return Err(Error::IdentityRevoked(who.display_short()));
        }
        *self = TrustState::Revoked {
            reason,
            revoked_at_unix: at,
        };
        Ok(())
    }
}

impl fmt::Display for TrustState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TrustState::Active => f.write_str("activa"),
            TrustState::Revoked {
                reason: RevocationReason::Superseded,
                ..
            } => f.write_str("sustituida (solo descifrado)"),
            TrustState::Revoked { reason, .. } => write!(f, "revocada ({reason})"),
        }
    }
}

/// Registro de revocación firmado por la propia identidad, distribuible por
/// medios offline (CU-10).
///
/// En una rotación (motivo `superseded`) puede nombrar la identidad
/// **sucesora**: como la firma la clave antigua, los contactos que confiaban
/// en ella pueden aceptar la nueva sin otra verificación fuera de banda.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationRecord {
    pub format: String,
    pub fingerprint: String,
    pub reason: RevocationReason,
    pub revoked_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub successor: Option<String>,
    pub signature: String,
}

impl RevocationRecord {
    fn signing_bytes(
        fp: &Fingerprint,
        reason: RevocationReason,
        at: u64,
        successor: Option<&Fingerprint>,
    ) -> Vec<u8> {
        let mut b = Vec::with_capacity(DOMAIN_REVOCATION.len() + 32 + 1 + 8 + 41);
        b.extend_from_slice(DOMAIN_REVOCATION);
        b.extend_from_slice(fp.as_bytes());
        b.push(reason.code());
        b.extend_from_slice(&at.to_be_bytes());
        // Sin sucesora, los bytes firmados no cambian (registros anteriores siguen siendo válidos).
        if let Some(s) = successor {
            b.extend_from_slice(DOMAIN_SUCCESSOR);
            b.extend_from_slice(s.as_bytes());
        }
        b
    }

    pub fn issue(keys: &dyn PrivateIdentity, reason: RevocationReason, at: u64) -> Result<Self> {
        Self::build(keys, reason, at, None)
    }

    /// Revocación por rotación que nombra a la identidad sucesora.
    pub fn issue_superseded_by(
        keys: &dyn PrivateIdentity,
        successor: &Fingerprint,
        at: u64,
    ) -> Result<Self> {
        Self::build(keys, RevocationReason::Superseded, at, Some(successor))
    }

    fn build(
        keys: &dyn PrivateIdentity,
        reason: RevocationReason,
        at: u64,
        successor: Option<&Fingerprint>,
    ) -> Result<Self> {
        let fp = keys.fingerprint();
        let sig = ed25519::sign_checked(
            keys.ed25519(),
            &Self::signing_bytes(&fp, reason, at, successor),
        )?;
        Ok(Self {
            format: REVOCATION_FORMAT.into(),
            fingerprint: fp.to_hex(),
            reason,
            revoked_at_unix: at,
            successor: successor.map(Fingerprint::to_hex),
            signature: hex::encode(sig),
        })
    }

    pub fn fingerprint(&self) -> Result<Fingerprint> {
        Fingerprint::from_hex(&self.fingerprint)
    }

    /// Identidad sucesora declarada (solo en revocaciones por rotación).
    pub fn successor(&self) -> Result<Option<Fingerprint>> {
        self.successor
            .as_deref()
            .map(Fingerprint::from_hex)
            .transpose()
    }

    /// Comprueba que el registro corresponde a `identity` y está firmado por ella.
    pub fn verify(&self, identity: &PublicIdentity) -> Result<()> {
        if self.format != REVOCATION_FORMAT {
            return Err(Error::InvalidDocument(format!(
                "formato «{}» no soportado",
                self.format
            )));
        }
        let fp = self.fingerprint()?;
        if fp != identity.fingerprint() {
            return Err(Error::InvalidDocument(
                "la revocación es de otra identidad".into(),
            ));
        }
        let successor = self.successor()?;
        if successor.is_some() && self.reason != RevocationReason::Superseded {
            return Err(Error::InvalidDocument(
                "solo una revocación por sustitución puede nombrar sucesora".into(),
            ));
        }
        if successor == Some(fp) {
            return Err(Error::InvalidDocument(
                "una identidad no puede sucederse a sí misma".into(),
            ));
        }
        let sig = decode64(&self.signature, "firma")?;
        if !ed25519::verify(
            &identity.ed25519_public,
            &Self::signing_bytes(&fp, self.reason, self.revoked_at_unix, successor.as_ref()),
            &sig,
        ) {
            return Err(Error::InvalidDocument(
                "firma de revocación no válida".into(),
            ));
        }
        Ok(())
    }
}

/// Cambio de identidad en un solo archivo: el documento de la nueva y el
/// registro con el que la anterior la nombra sucesora. No añade confianza: cada
/// parte lleva su firma y se comprueban juntas.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityChange {
    pub format: String,
    pub document: IdentityDocument,
    pub revocation: RevocationRecord,
}

impl IdentityChange {
    pub fn new(document: IdentityDocument, revocation: RevocationRecord) -> Self {
        Self {
            format: CHANGE_FORMAT.into(),
            document,
            revocation,
        }
    }

    /// Comprueba las dos firmas y que `old` nombra justo a esta identidad.
    pub fn verify(&self, old: &PublicIdentity) -> Result<PublicIdentity> {
        if self.format != CHANGE_FORMAT {
            return Err(Error::InvalidDocument(format!(
                "formato «{}» no soportado",
                self.format
            )));
        }
        let new = self.document.verify()?;
        self.revocation.verify(old)?;
        if self.revocation.reason != RevocationReason::Superseded
            || self.revocation.successor()? != Some(new.fingerprint())
        {
            return Err(Error::InvalidDocument(
                "la identidad anterior no nombra sucesora a la nueva".into(),
            ));
        }
        Ok(new)
    }
}

/// Entrada de una lista de revocación.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationListEntry {
    pub fingerprint: String,
    pub reason: RevocationReason,
    pub revoked_at_unix: u64,
}

impl RevocationListEntry {
    pub fn new(fingerprint: &Fingerprint, reason: RevocationReason, revoked_at_unix: u64) -> Self {
        Self {
            fingerprint: fingerprint.to_hex(),
            reason,
            revoked_at_unix,
        }
    }

    pub fn fingerprint(&self) -> Result<Fingerprint> {
        Fingerprint::from_hex(&self.fingerprint)
    }
}

/// Lista de revocación fechada y firmada por una autoridad (ADR-0013).
///
/// * `issued_at_unix` permite calcular su antigüedad (ST-14).
/// * `sequence` crece con cada lista del mismo emisor: una lista anterior no
///   puede volver a aplicarse para ocultar revocaciones (anti-*rollback*).
/// * Es la lista **completa** del emisor, no un incremento: las entradas van
///   ordenadas por huella y sin repetir, para que la firma sea canónica.
/// * Solo admite los motivos `compromised` y `retired`: la sustitución por
///   rotación la declara el propio titular con su registro firmado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationList {
    pub format: String,
    pub issuer: String,
    pub issued_at_unix: u64,
    pub sequence: u64,
    pub entries: Vec<RevocationListEntry>,
    pub signature: String,
}

impl RevocationList {
    fn signing_bytes(
        issuer: &Fingerprint,
        issued_at: u64,
        sequence: u64,
        entries: &[(Fingerprint, RevocationReason, u64)],
    ) -> Vec<u8> {
        let mut b = Vec::with_capacity(DOMAIN_REVOCATION_LIST.len() + 52 + entries.len() * 41);
        b.extend_from_slice(DOMAIN_REVOCATION_LIST);
        b.extend_from_slice(issuer.as_bytes());
        b.extend_from_slice(&issued_at.to_be_bytes());
        b.extend_from_slice(&sequence.to_be_bytes());
        b.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        for (fp, reason, at) in entries {
            b.extend_from_slice(fp.as_bytes());
            b.push(reason.code());
            b.extend_from_slice(&at.to_be_bytes());
        }
        b
    }

    /// Emite y firma una lista. Ordena las entradas y rechaza duplicados,
    /// motivos no admitidos o que el emisor se incluya a sí mismo.
    pub fn issue(
        keys: &dyn PrivateIdentity,
        issued_at_unix: u64,
        sequence: u64,
        entries: Vec<RevocationListEntry>,
    ) -> Result<Self> {
        let issuer = keys.fingerprint();
        let mut parsed = parse_entries(&entries)?;
        parsed.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        check_entries(&issuer, &parsed)?;
        let sig = ed25519::sign_checked(
            keys.ed25519(),
            &Self::signing_bytes(&issuer, issued_at_unix, sequence, &parsed),
        )?;
        Ok(Self {
            format: REVOCATION_LIST_FORMAT.into(),
            issuer: issuer.to_hex(),
            issued_at_unix,
            sequence,
            entries: parsed
                .iter()
                .map(|(fp, r, at)| RevocationListEntry::new(fp, *r, *at))
                .collect(),
            signature: hex::encode(sig),
        })
    }

    pub fn issuer(&self) -> Result<Fingerprint> {
        Fingerprint::from_hex(&self.issuer)
    }

    /// Comprueba formato, forma canónica y firma del emisor `issuer`.
    pub fn verify(
        &self,
        issuer: &PublicIdentity,
    ) -> Result<Vec<(Fingerprint, RevocationReason, u64)>> {
        if self.format != REVOCATION_LIST_FORMAT {
            return Err(Error::InvalidDocument(format!(
                "formato «{}» no soportado",
                self.format
            )));
        }
        let fp = self.issuer()?;
        if fp != issuer.fingerprint() {
            return Err(Error::InvalidDocument("la lista es de otro emisor".into()));
        }
        let parsed = parse_entries(&self.entries)?;
        if parsed
            .windows(2)
            .any(|w| w[0].0.as_bytes() >= w[1].0.as_bytes())
        {
            return Err(Error::InvalidDocument(
                "entradas de la lista desordenadas o repetidas".into(),
            ));
        }
        check_entries(&fp, &parsed)?;
        let sig = decode64(&self.signature, "firma")?;
        if !ed25519::verify(
            &issuer.ed25519_public,
            &Self::signing_bytes(&fp, self.issued_at_unix, self.sequence, &parsed),
            &sig,
        ) {
            return Err(Error::InvalidDocument(
                "firma de la lista de revocación no válida".into(),
            ));
        }
        Ok(parsed)
    }
}

fn parse_entries(
    entries: &[RevocationListEntry],
) -> Result<Vec<(Fingerprint, RevocationReason, u64)>> {
    if entries.len() > MAX_REVOCATION_LIST_ENTRIES {
        return Err(Error::InvalidDocument(
            "la lista de revocación tiene demasiadas entradas".into(),
        ));
    }
    entries
        .iter()
        .map(|e| Ok((e.fingerprint()?, e.reason, e.revoked_at_unix)))
        .collect()
}

fn check_entries(
    issuer: &Fingerprint,
    sorted: &[(Fingerprint, RevocationReason, u64)],
) -> Result<()> {
    if sorted.windows(2).any(|w| w[0].0 == w[1].0) {
        return Err(Error::InvalidDocument(
            "la lista de revocación repite una identidad".into(),
        ));
    }
    for (fp, reason, _) in sorted {
        if fp == issuer {
            return Err(Error::InvalidDocument(
                "el emisor no puede revocarse en su propia lista: usa su registro de revocación"
                    .into(),
            ));
        }
        if *reason == RevocationReason::Superseded {
            return Err(Error::InvalidDocument(
                "una lista de revocación solo admite los motivos compromised y retired".into(),
            ));
        }
    }
    Ok(())
}

fn decode32(s: &str, what: &str) -> Result<[u8; 32]> {
    hex::decode(s)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| Error::InvalidDocument(format!("{what} no válida")))
}

fn decode64(s: &str, what: &str) -> Result<[u8; 64]> {
    hex::decode(s)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| Error::InvalidDocument(format!("{what} no válida")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn document_issue_and_verify() {
        let k = IdentityKeys::generate();
        let doc = IdentityDocument::issue(&k, "Javier", 1_800_000_000).unwrap();
        let p = doc.verify().unwrap();
        assert_eq!(p.fingerprint(), k.fingerprint());
        assert_eq!(doc.fingerprint().unwrap(), k.fingerprint());
    }

    #[test]
    fn fingerprint_covers_every_key() {
        let k = IdentityKeys::generate();
        let fp = k.fingerprint();
        let d = k.xwing_digest().unwrap();
        let (x, e) = (k.x25519.public_key(), k.ed25519.public_key());
        assert_eq!(fingerprint_of(&x, &e, Some(&d)), fp);
        assert_ne!(fingerprint_of(&x, &e, None), fp);
        assert_ne!(fingerprint_of(&e, &x, Some(&d)), fp);
        let other = IdentityKeys::generate().xwing_digest().unwrap();
        assert_ne!(fingerprint_of(&x, &e, Some(&other)), fp);
    }

    #[test]
    fn secret_bytes_roundtrip_in_both_versions() {
        for (k, len) in [
            (IdentityKeys::generate(), 96),
            (IdentityKeys::generate_v0(), 64),
        ] {
            let b = k.to_secret_bytes();
            assert_eq!(b.expose().len(), len);
            let again = IdentityKeys::from_secret_bytes(b.expose()).unwrap();
            assert_eq!(again.fingerprint(), k.fingerprint());
            assert!(IdentityKeys::from_secret_bytes(&b.expose()[1..]).is_err());
        }
    }

    #[test]
    fn v0_documents_are_read_and_versions_cannot_be_confused() {
        let k = IdentityKeys::generate_v0();
        let v0 = IdentityDocument::issue(&k, "Ana", 1).unwrap();
        assert_eq!(v0.format, IDENTITY_FORMAT_V0);
        assert!(v0.verify().unwrap().xwing_public.is_none());
        assert!(!serde_json::to_string(&v0).unwrap().contains("xwing"));

        let v1 = IdentityDocument::issue(&IdentityKeys::generate(), "Ana", 1).unwrap();
        assert!(v1.verify().unwrap().xwing_public.is_some());
        // Quitar la clave X-Wing, cambiar el formato o ambas cosas.
        let mut d = v1.clone();
        d.xwing_public = None;
        assert!(d.verify().is_err());
        d.format = IDENTITY_FORMAT_V0.into();
        assert!(d.verify().is_err());
        let mut d = v1.clone();
        d.format = IDENTITY_FORMAT_V0.into();
        assert!(d.verify().is_err());
        // Añadirla a una v0, o sustituirla por otra válida.
        let mut d = v0;
        d.xwing_public = v1.xwing_public.clone();
        assert!(d.verify().is_err());
        d.format = IDENTITY_FORMAT.into();
        assert!(d.verify().is_err());
        let mut d = v1.clone();
        let other = IdentityKeys::generate().xwing.unwrap().public_key();
        d.xwing_public = Some(hex::encode(other));
        assert!(d.verify().is_err());
    }

    #[test]
    fn tampered_document_rejected() {
        let k = IdentityKeys::generate();
        let doc = IdentityDocument::issue(&k, "Javier", 1).unwrap();

        let mut d = doc.clone();
        d.name = "Mallory".into();
        assert!(d.verify().is_err(), "nombre cambiado");

        let other = IdentityKeys::generate();
        let mut d = doc.clone();
        d.x25519_public = hex::encode(other.x25519.public_key());
        assert!(d.verify().is_err(), "clave sustituida");

        let mut d = doc;
        d.created_unix += 1;
        assert!(d.verify().is_err(), "fecha cambiada");
    }

    #[test]
    fn secret_bytes_roundtrip() {
        let k = IdentityKeys::generate();
        let k2 = IdentityKeys::from_secret_bytes(k.to_secret_bytes().expose()).unwrap();
        assert_eq!(k.fingerprint(), k2.fingerprint());
    }

    #[test]
    fn revocation_signed_and_bound_to_identity() {
        let k = IdentityKeys::generate();
        let p = IdentityDocument::issue(&k, "A", 1)
            .unwrap()
            .verify()
            .unwrap();
        let r = RevocationRecord::issue(&k, RevocationReason::Compromised, 5).unwrap();
        r.verify(&p).unwrap();

        let mut forged = r.clone();
        forged.reason = RevocationReason::Retired;
        assert!(forged.verify(&p).is_err());

        let mallory = IdentityKeys::generate();
        let mut forged =
            RevocationRecord::issue(&mallory, RevocationReason::Compromised, 5).unwrap();
        forged.fingerprint = p.fingerprint().to_hex();
        assert!(forged.verify(&p).is_err(), "firmada por otra clave");
    }

    #[test]
    fn successor_is_signed_and_restricted() {
        let old = IdentityKeys::generate();
        let new = IdentityKeys::generate();
        let p = IdentityDocument::issue(&old, "A", 1)
            .unwrap()
            .verify()
            .unwrap();
        let r = RevocationRecord::issue_superseded_by(&old, &new.fingerprint(), 9).unwrap();
        r.verify(&p).unwrap();
        assert_eq!(r.successor().unwrap(), Some(new.fingerprint()));

        // Cambiar la sucesora invalida la firma.
        let mut forged = r.clone();
        forged.successor = Some(IdentityKeys::generate().fingerprint().to_hex());
        assert!(forged.verify(&p).is_err());

        // Quitarla también.
        let mut forged = r.clone();
        forged.successor = None;
        assert!(forged.verify(&p).is_err());

        // Una revocación por compromiso no puede nombrar sucesora.
        let mut forged = r;
        forged.reason = RevocationReason::Compromised;
        assert!(forged.verify(&p).is_err());

        // Ni aunque lo firme la propia identidad: sucederse a sí misma, nombrar
        // sucesora por otro motivo o usar otro formato no significa nada.
        let itself = RevocationRecord::issue_superseded_by(&old, &old.fingerprint(), 9).unwrap();
        let reason = RevocationReason::Compromised;
        let named = RevocationRecord::build(&old, reason, 9, Some(&new.fingerprint())).unwrap();
        let mut format = RevocationRecord::issue(&old, reason, 9).unwrap();
        format.verify(&p).unwrap();
        format.format = "otro".into();
        // El registro de otra persona, válido para ella, no vale para esta.
        let foreign = RevocationRecord::issue(&new, reason, 9).unwrap();
        for (what, r) in [
            ("ella misma", itself),
            ("otro motivo", named),
            ("formato", format),
            ("otra persona", foreign),
        ] {
            assert!(
                matches!(r.verify(&p), Err(Error::InvalidDocument(_))),
                "{what}"
            );
        }
    }

    /// Quien cambia de identidad debe nombrar justo a la nueva: un documento
    /// ajeno, otro motivo o un registro de otra persona no sirven.
    #[test]
    fn identity_change_needs_the_exact_successor() {
        let issue = |k: &IdentityKeys| IdentityDocument::issue(k, "A", 1).unwrap();
        let old = IdentityKeys::generate();
        let new = IdentityKeys::generate();
        let other = IdentityKeys::generate();
        let p = issue(&old).verify().unwrap();
        let named = RevocationRecord::issue_superseded_by(&old, &new.fingerprint(), 9).unwrap();

        let good = IdentityChange::new(issue(&new), named.clone());
        assert_eq!(good.verify(&p).unwrap().fingerprint(), new.fingerprint());

        let mut format = good;
        format.format = "otro".into();
        let by_other =
            RevocationRecord::issue_superseded_by(&other, &new.fingerprint(), 9).unwrap();
        let unnamed = RevocationRecord::issue(&old, RevocationReason::Superseded, 9).unwrap();
        let compromised = RevocationRecord::issue(&old, RevocationReason::Compromised, 9).unwrap();
        for (what, change) in [
            ("formato", format),
            ("otra sucesora", IdentityChange::new(issue(&other), named)),
            ("sin nombrarla", IdentityChange::new(issue(&new), unnamed)),
            ("otro motivo", IdentityChange::new(issue(&new), compromised)),
            ("otra persona", IdentityChange::new(issue(&new), by_other)),
        ] {
            assert!(
                matches!(change.verify(&p), Err(Error::InvalidDocument(_))),
                "{what}"
            );
        }
    }

    #[test]
    fn reasons_and_states_are_read_and_shown() {
        for (names, reason, shown) in [
            (
                ["compromised", "Comprometida"],
                RevocationReason::Compromised,
                "comprometida",
            ),
            (
                ["superseded", "sustituida"],
                RevocationReason::Superseded,
                "sustituida",
            ),
            (
                ["retired", " baja "],
                RevocationReason::Retired,
                "dada de baja",
            ),
        ] {
            for n in names {
                assert_eq!(n.parse::<RevocationReason>().unwrap(), reason);
            }
            assert_eq!(reason.to_string(), shown);
        }
        assert!("otro".parse::<RevocationReason>().is_err());
        assert!(TrustState::Active.is_active());
        assert_eq!(TrustState::Active.to_string(), "activa");
        let revoked = TrustState::Revoked {
            reason: RevocationReason::Compromised,
            revoked_at_unix: 1,
        };
        assert_eq!(revoked.to_string(), "revocada (comprometida)");
    }

    #[test]
    fn list_size_is_limited() {
        let e = RevocationListEntry::new(
            &Fingerprint::from_bytes([1; 32]),
            RevocationReason::Retired,
            1,
        );
        let mut entries = vec![e; MAX_REVOCATION_LIST_ENTRIES];
        assert!(parse_entries(&entries).is_ok());
        entries.push(entries[0].clone());
        assert!(parse_entries(&entries).is_err());
    }

    #[test]
    fn decryption_policy_by_reason() {
        let fp = Fingerprint::from_bytes([1; 32]);
        assert!(TrustState::Active.can_decrypt());
        for (reason, can) in [
            (RevocationReason::Superseded, true),
            (RevocationReason::Compromised, false),
            (RevocationReason::Retired, false),
        ] {
            let mut s = TrustState::Active;
            s.revoke(reason, 1, &fp).unwrap();
            assert_eq!(s.can_decrypt(), can, "{reason}");
            assert!(!s.is_active());
        }
    }

    #[test]
    fn revoked_is_absorbing() {
        let fp = Fingerprint::from_bytes([1; 32]);
        let mut s = TrustState::Active;
        s.revoke(RevocationReason::Superseded, 1, &fp).unwrap();
        assert!(!s.is_active());
        assert!(s.revoke(RevocationReason::Superseded, 2, &fp).is_err());
        // Solo puede empeorar: quien la sustituyó pudo no tener ya derecho a hacerlo.
        let mut retired = s;
        retired.revoke(RevocationReason::Retired, 2, &fp).unwrap();
        assert!(!retired.can_decrypt());
        s.revoke(RevocationReason::Compromised, 2, &fp).unwrap();
        assert!(!s.can_decrypt());
        for reason in [
            RevocationReason::Superseded,
            RevocationReason::Retired,
            RevocationReason::Compromised,
        ] {
            assert!(s.revoke(reason, 3, &fp).is_err());
        }
    }

    fn list_fixture() -> (IdentityKeys, PublicIdentity, Fingerprint, Fingerprint) {
        let k = IdentityKeys::generate();
        let p = IdentityDocument::issue(&k, "Autoridad", 1)
            .unwrap()
            .verify()
            .unwrap();
        let a = IdentityKeys::generate().fingerprint();
        let b = IdentityKeys::generate().fingerprint();
        (k, p, a, b)
    }

    #[test]
    fn revocation_list_signed_canonical_and_bound() {
        let (k, p, a, b) = list_fixture();
        let list = RevocationList::issue(
            &k,
            100,
            3,
            vec![
                RevocationListEntry::new(&b, RevocationReason::Retired, 9),
                RevocationListEntry::new(&a, RevocationReason::Compromised, 8),
            ],
        )
        .unwrap();
        let entries = list.verify(&p).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(
            entries[0].0.as_bytes() < entries[1].0.as_bytes(),
            "ordenada"
        );

        // Cualquier campo alterado invalida la firma.
        for mutate in [
            (|l: &mut RevocationList| l.issued_at_unix += 1) as fn(&mut RevocationList),
            |l| l.sequence += 1,
            |l| {
                l.entries[0].reason = match l.entries[0].reason {
                    RevocationReason::Retired => RevocationReason::Compromised,
                    _ => RevocationReason::Retired,
                }
            },
            |l| l.entries[0].revoked_at_unix += 1,
            |l| {
                l.entries.pop();
            },
        ] {
            let mut forged = list.clone();
            mutate(&mut forged);
            assert!(forged.verify(&p).is_err());
        }

        // Desordenada (aunque la firma fuera de otra forma) se rechaza.
        let mut swapped = list.clone();
        swapped.entries.swap(0, 1);
        assert!(swapped.verify(&p).is_err());

        // Firmada por otra clave.
        let other = IdentityDocument::issue(&IdentityKeys::generate(), "X", 1)
            .unwrap()
            .verify()
            .unwrap();
        assert!(list.verify(&other).is_err());
    }

    #[test]
    fn revocation_list_rejects_bad_entries() {
        let (k, _, a, _) = list_fixture();
        let dup = vec![
            RevocationListEntry::new(&a, RevocationReason::Retired, 1),
            RevocationListEntry::new(&a, RevocationReason::Compromised, 2),
        ];
        assert!(RevocationList::issue(&k, 1, 1, dup).is_err());
        let own = vec![RevocationListEntry::new(
            &k.fingerprint(),
            RevocationReason::Retired,
            1,
        )];
        assert!(RevocationList::issue(&k, 1, 1, own).is_err());
        let superseded = vec![RevocationListEntry::new(
            &a,
            RevocationReason::Superseded,
            1,
        )];
        assert!(RevocationList::issue(&k, 1, 1, superseded).is_err());
        // Lista vacía: válida (confirma que no hay revocaciones nuevas).
        assert!(RevocationList::issue(&k, 1, 1, vec![]).is_ok());
    }

    #[test]
    fn names_validated() {
        assert!(validate_name("Ana López").is_ok());
        assert!(validate_name("").is_err());
        assert!(validate_name(" x").is_err());
        assert!(validate_name("a\nb").is_err());
        // Se leería «Ana», pero es otro nombre.
        for trick in ["A\u{200b}na", "\u{202e}anA", "Ana\u{2066}", "Ana\u{feff}"] {
            assert!(validate_new_name(trick).is_err(), "{trick:?}");
        }
        assert!(validate_new_name("Zoë Łuk 李").is_ok());
        assert!(validate_name(&"ñ".repeat(64)).is_ok());
        assert!(validate_name(&"x".repeat(65)).is_err());
    }
}
