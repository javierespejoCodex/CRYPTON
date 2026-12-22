//! KEM híbrido X-Wing: X25519 + ML-KEM-768 (D-02, ADR-0017).
//!
//! **Experimental.** Sigue el borrador `draft-connolly-cfrg-xwing-kem` y usa
//! una biblioteca sin auditar. Es seguro mientras lo sea una de sus dos partes.

use crypton_types::{Error, Result, Secret};
use rand_core::{OsRng, RngCore};
use x_wing::{
    Ciphertext, DecapsulationKeyRejectNonContrib, Decapsulator, EncapsulationKey, KeyExport,
    KeyInit, TryDecapsulate,
};
use zeroize::Zeroize;

use crate::{rng, x25519::X25519Secret};

/// Clave pública: ML-KEM-768 (1184 B) ‖ X25519 (32 B).
pub const PUBLIC_LEN: usize = x_wing::ENCAPSULATION_KEY_SIZE;
/// Cifrado del secreto: ML-KEM-768 (1088 B) ‖ X25519 (32 B).
pub const CIPHERTEXT_LEN: usize = x_wing::CIPHERTEXT_SIZE;

const INVALID_KEY: Error = Error::Crypto("clave pública X-Wing no válida");

/// Clave privada X-Wing (semilla de 32 B). Se borra al destruirse y nunca se
/// imprime. Rechaza, como X25519 en CRYPTON, un secreto X25519 todo ceros.
pub struct XWingSecret {
    seed: Secret<[u8; 32]>,
    key: DecapsulationKeyRejectNonContrib,
}

impl XWingSecret {
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let key = Self::from_seed(seed);
        seed.zeroize();
        key
    }

    pub fn from_seed(mut seed: [u8; 32]) -> Self {
        let key = DecapsulationKeyRejectNonContrib::new(&seed.into());
        let kept = Secret::new(seed);
        seed.zeroize();
        Self { seed: kept, key }
    }

    pub fn seed(&self) -> &[u8; 32] {
        self.seed.expose()
    }

    pub fn public_key(&self) -> [u8; PUBLIC_LEN] {
        self.key.encapsulation_key().to_bytes().into()
    }

    /// Recupera el secreto compartido. Si `ct` no era para esta clave,
    /// devuelve otro secreto sin avisar (rechazo implícito de ML-KEM): quien
    /// llama debe comprobarlo con un cifrado autenticado.
    pub fn decapsulate(&self, ct: &[u8; CIPHERTEXT_LEN]) -> Result<Secret<[u8; 32]>> {
        let mut ss = self
            .key
            .try_decapsulate(&Ciphertext::from(*ct))
            .map_err(|_| Error::Crypto("cifrado X-Wing no válido"))?;
        let out = Secret::new(ss.into());
        ss.zeroize();
        Ok(out)
    }
}

/// Clave privada X-Wing en uso: en memoria o en un token (ADR-0019).
pub trait XWingKey: core::fmt::Debug {
    fn public_key(&self) -> [u8; PUBLIC_LEN];
    /// Ver [`XWingSecret::decapsulate`].
    fn decapsulate(&self, ct: &[u8; CIPHERTEXT_LEN]) -> Result<Secret<[u8; 32]>>;
}

impl XWingKey for XWingSecret {
    fn public_key(&self) -> [u8; PUBLIC_LEN] {
        self.public_key()
    }

    fn decapsulate(&self, ct: &[u8; CIPHERTEXT_LEN]) -> Result<Secret<[u8; 32]>> {
        self.decapsulate(ct)
    }
}

impl core::fmt::Debug for XWingSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("XWingSecret([REDACTED])")
    }
}

fn parse_public(public: &[u8; PUBLIC_LEN]) -> Result<EncapsulationKey> {
    let key = EncapsulationKey::try_from(&public[..]).map_err(|_| INVALID_KEY)?;
    // Parte X25519 de orden bajo: el secreto no dependería de ella.
    let mut x = [0u8; 32];
    x.copy_from_slice(&public[PUBLIC_LEN - 32..]);
    X25519Secret::generate()
        .agree(&x)
        .map_err(|_| INVALID_KEY)?;
    Ok(key)
}

/// Resumen de una clave pública. La huella de la identidad y el remitente de
/// un contenedor lo usan en lugar de la clave, que ocupa 1216 B.
pub fn public_digest(public: &[u8; PUBLIC_LEN]) -> [u8; 32] {
    crate::hash::sha256(public)
}

/// Comprueba que una clave pública es utilizable (FIPS 203 § 7.2 y X25519).
pub fn validate_public(public: &[u8; PUBLIC_LEN]) -> Result<()> {
    parse_public(public).map(|_| ())
}

/// Genera un secreto compartido para `public` y su cifrado.
pub fn encapsulate(public: &[u8; PUBLIC_LEN]) -> Result<([u8; CIPHERTEXT_LEN], Secret<[u8; 32]>)> {
    let key = parse_public(public)?;
    let mut random = rng::random_array::<64>()?;
    let out = encapsulate_with(&key, &random);
    random.zeroize();
    Ok(out)
}

fn encapsulate_with(
    key: &EncapsulationKey,
    random: &[u8; 64],
) -> ([u8; CIPHERTEXT_LEN], Secret<[u8; 32]>) {
    // La aleatoriedad llega siempre del generador del sistema (`rng`), igual
    // que en el resto de CRYPTON.
    let mut r = (*random).into();
    let (ct, mut ss) = key.encapsulate_deterministic(&r);
    r.zeroize();
    let out = Secret::new(ss.into());
    ss.zeroize();
    (ct.into(), out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Vectores del borrador 11 (apéndice C).
    #[test]
    fn draft_11_vectors() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../tests/xwing-draft-11.json")).unwrap();
        let get = |x: &serde_json::Value, k: &str| hex::decode(x[k].as_str().unwrap()).unwrap();
        assert_eq!(v.as_array().unwrap().len(), 3);
        for x in v.as_array().unwrap() {
            let sk = XWingSecret::from_seed(get(x, "sk").try_into().unwrap());
            assert_eq!(sk.public_key().to_vec(), get(x, "pk"));
            let key = parse_public(&sk.public_key()).unwrap();
            let (ct, ss) = encapsulate_with(&key, &get(x, "eseed").try_into().unwrap());
            assert_eq!(ct.to_vec(), get(x, "ct"));
            assert_eq!(ss.expose().to_vec(), get(x, "ss"));
            assert_eq!(sk.decapsulate(&ct).unwrap().expose(), ss.expose());
        }
    }

    #[test]
    fn roundtrip_and_implicit_rejection() {
        let (a, b) = (XWingSecret::generate(), XWingSecret::generate());
        let (ct, ss) = encapsulate(&a.public_key()).unwrap();
        assert_eq!(a.decapsulate(&ct).unwrap().expose(), ss.expose());
        assert_ne!(b.decapsulate(&ct).unwrap().expose(), ss.expose());
        let mut m = ct;
        m[0] ^= 1;
        assert_ne!(a.decapsulate(&m).unwrap().expose(), ss.expose());
    }

    #[test]
    fn invalid_public_keys_and_ciphertexts_are_rejected() {
        let sk = XWingSecret::generate();
        // Coeficientes ML-KEM sin reducir módulo q.
        let mut p = sk.public_key();
        p[..1152].fill(0xff);
        assert!(validate_public(&p).is_err() && encapsulate(&p).is_err());
        // Parte X25519 de orden bajo, en la clave y en el cifrado.
        let mut p = sk.public_key();
        p[PUBLIC_LEN - 32..].fill(0);
        assert!(validate_public(&p).is_err() && encapsulate(&p).is_err());
        let (mut ct, _) = encapsulate(&sk.public_key()).unwrap();
        ct[CIPHERTEXT_LEN - 32..].fill(0);
        assert!(sk.decapsulate(&ct).is_err());
        assert!(!format!("{sk:?}").contains(&hex::encode(sk.seed())));
    }
}
