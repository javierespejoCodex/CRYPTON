//! Identidades criptográficas (RF-01, RF-08; ADR-0007).
//!
//! Una identidad tiene dos pares de claves: X25519 (recibir contenedores) y
//! Ed25519 (firmar su documento público y sus registros de revocación). Su
//! huella es SHA-256 de ambas claves públicas con separación de dominio.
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

use crypton_crypto::ed25519::{self, Ed25519Secret};
use crypton_crypto::hash;
use crypton_crypto::x25519::X25519Secret;
use crypton_types::{Error, Fingerprint, Result, Secret};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

pub const IDENTITY_FORMAT: &str = "crypton-identity/v0";
pub const REVOCATION_FORMAT: &str = "crypton-revocation/v0";
pub const REVOCATION_LIST_FORMAT: &str = "crypton-revocation-list/v0";
/// Máximo de entradas de una lista (acota el trabajo de verificación).
pub const MAX_REVOCATION_LIST_ENTRIES: usize = 100_000;
pub const MAX_NAME_LEN: usize = 64;

const DOMAIN_FINGERPRINT: &[u8] = b"CRYPTON/v0/identity-fingerprint";
const DOMAIN_DOCUMENT: &[u8] = b"CRYPTON/v0/identity-document";
const DOMAIN_REVOCATION: &[u8] = b"CRYPTON/v0/revocation";
const DOMAIN_SUCCESSOR: &[u8] = b"/successor";
const DOMAIN_REVOCATION_LIST: &[u8] = b"CRYPTON/v0/revocation-list";

/// Huella de una identidad a partir de sus claves públicas.
pub fn fingerprint_of(x25519_public: &[u8; 32], ed25519_public: &[u8; 32]) -> Fingerprint {
    Fingerprint::from_bytes(hash::sha256_parts(&[
        DOMAIN_FINGERPRINT,
        x25519_public,
        ed25519_public,
    ]))
}

/// Claves privadas de una identidad. Nunca salen del keystore en claro.
#[derive(Debug)]
pub struct IdentityKeys {
    pub x25519: X25519Secret,
    pub ed25519: Ed25519Secret,
}

impl IdentityKeys {
    pub fn generate() -> Self {
        Self {
            x25519: X25519Secret::generate(),
            ed25519: Ed25519Secret::generate(),
        }
    }

    /// Serialización para sellarlas en el keystore (64 B: X25519 ‖ Ed25519).
    pub fn to_secret_bytes(&self) -> Secret<[u8; 64]> {
        let mut out = Secret::new([0u8; 64]);
        out.expose_mut()[..32].copy_from_slice(self.x25519.to_bytes().expose());
        out.expose_mut()[32..].copy_from_slice(self.ed25519.to_bytes().expose());
        out
    }

    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 64 {
            return Err(Error::Corrupt("longitud de material de identidad".into()));
        }
        let mut x = [0u8; 32];
        let mut e = [0u8; 32];
        x.copy_from_slice(&bytes[..32]);
        e.copy_from_slice(&bytes[32..]);
        let keys = Self {
            x25519: X25519Secret::from_bytes(x),
            ed25519: Ed25519Secret::from_bytes(&e),
        };
        x.zeroize();
        e.zeroize();
        Ok(keys)
    }

    pub fn fingerprint(&self) -> Fingerprint {
        fingerprint_of(&self.x25519.public_key(), &self.ed25519.public_key())
    }
}

/// Identidad pública verificada.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicIdentity {
    pub name: String,
    pub created_unix: u64,
    pub x25519_public: [u8; 32],
    pub ed25519_public: [u8; 32],
}

impl PublicIdentity {
    pub fn fingerprint(&self) -> Fingerprint {
        fingerprint_of(&self.x25519_public, &self.ed25519_public)
    }

    fn signing_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(DOMAIN_DOCUMENT.len() + 4 + self.name.len() + 8 + 64);
        b.extend_from_slice(DOMAIN_DOCUMENT);
        b.extend_from_slice(&(self.name.len() as u32).to_be_bytes());
        b.extend_from_slice(self.name.as_bytes());
        b.extend_from_slice(&self.created_unix.to_be_bytes());
        b.extend_from_slice(&self.x25519_public);
        b.extend_from_slice(&self.ed25519_public);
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

/// Documento público autofirmado que se intercambia para poder cifrar a una
/// identidad. Su huella debe comprobarse por un canal independiente.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityDocument {
    pub format: String,
    pub name: String,
    pub created_unix: u64,
    pub x25519_public: String,
    pub ed25519_public: String,
    pub fingerprint: String,
    pub self_signature: String,
}

impl IdentityDocument {
    pub fn issue(keys: &IdentityKeys, name: &str, created_unix: u64) -> Result<Self> {
        validate_name(name)?;
        let public = PublicIdentity {
            name: name.to_owned(),
            created_unix,
            x25519_public: keys.x25519.public_key(),
            ed25519_public: keys.ed25519.public_key(),
        };
        let sig = keys.ed25519.sign(&public.signing_bytes());
        Ok(Self {
            format: IDENTITY_FORMAT.into(),
            name: public.name.clone(),
            created_unix,
            x25519_public: hex::encode(public.x25519_public),
            ed25519_public: hex::encode(public.ed25519_public),
            fingerprint: public.fingerprint().to_hex(),
            self_signature: hex::encode(sig),
        })
    }

    /// Comprueba formato, huella y autofirma.
    pub fn verify(&self) -> Result<PublicIdentity> {
        if self.format != IDENTITY_FORMAT {
            return Err(Error::InvalidDocument(format!(
                "formato «{}» no soportado",
                self.format
            )));
        }
        validate_name(&self.name).map_err(|e| Error::InvalidDocument(e.to_string()))?;
        let public = PublicIdentity {
            name: self.name.clone(),
            created_unix: self.created_unix,
            x25519_public: decode32(&self.x25519_public, "clave X25519")?,
            ed25519_public: decode32(&self.ed25519_public, "clave Ed25519")?,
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

    /// Transición a *Revocada*. Es absorbente: no se puede revocar dos veces
    /// ni volver a *Activa*.
    pub fn revoke(&mut self, reason: RevocationReason, at: u64, who: &Fingerprint) -> Result<()> {
        match self {
            TrustState::Active => {
                *self = TrustState::Revoked {
                    reason,
                    revoked_at_unix: at,
                };
                Ok(())
            }
            TrustState::Revoked { .. } => Err(Error::IdentityRevoked(who.display_short())),
        }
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

    pub fn issue(keys: &IdentityKeys, reason: RevocationReason, at: u64) -> Self {
        Self::build(keys, reason, at, None)
    }

    /// Revocación por rotación que nombra a la identidad sucesora.
    pub fn issue_superseded_by(keys: &IdentityKeys, successor: &Fingerprint, at: u64) -> Self {
        Self::build(keys, RevocationReason::Superseded, at, Some(successor))
    }

    fn build(
        keys: &IdentityKeys,
        reason: RevocationReason,
        at: u64,
        successor: Option<&Fingerprint>,
    ) -> Self {
        let fp = keys.fingerprint();
        let sig = keys
            .ed25519
            .sign(&Self::signing_bytes(&fp, reason, at, successor));
        Self {
            format: REVOCATION_FORMAT.into(),
            fingerprint: fp.to_hex(),
            reason,
            revoked_at_unix: at,
            successor: successor.map(Fingerprint::to_hex),
            signature: hex::encode(sig),
        }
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
        keys: &IdentityKeys,
        issued_at_unix: u64,
        sequence: u64,
        entries: Vec<RevocationListEntry>,
    ) -> Result<Self> {
        let issuer = keys.fingerprint();
        let mut parsed = parse_entries(&entries)?;
        parsed.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        check_entries(&issuer, &parsed)?;
        let sig = keys.ed25519.sign(&Self::signing_bytes(
            &issuer,
            issued_at_unix,
            sequence,
            &parsed,
        ));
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
        let r = RevocationRecord::issue(&k, RevocationReason::Compromised, 5);
        r.verify(&p).unwrap();

        let mut forged = r.clone();
        forged.reason = RevocationReason::Retired;
        assert!(forged.verify(&p).is_err());

        let mallory = IdentityKeys::generate();
        let mut forged = RevocationRecord::issue(&mallory, RevocationReason::Compromised, 5);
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
        let r = RevocationRecord::issue_superseded_by(&old, &new.fingerprint(), 9);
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
        assert!(s.revoke(RevocationReason::Compromised, 2, &fp).is_err());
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
        assert!(validate_name(&"x".repeat(65)).is_err());
    }
}
