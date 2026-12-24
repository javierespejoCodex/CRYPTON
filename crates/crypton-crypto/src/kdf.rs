//! Derivación de claves: HKDF-SHA-256 (RFC 5869) y Argon2id (RFC 9106).

use argon2::{Algorithm, Argon2, Block, Params, Version};
use crypton_types::{Argon2Params, Error, Result, Secret};
use hkdf::Hkdf;
use sha2::Sha256;

/// HKDF-SHA-256 con salida de 32 bytes. `info` separa claves por propósito: una
/// clave nunca se usa para dos fines distintos.
pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8]) -> Secret<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = Secret::new([0u8; 32]);
    hk.expand(info, okm.expose_mut())
        .expect("32 bytes es una longitud de salida válida para HKDF-SHA-256");
    okm
}

/// Deriva una clave de 32 bytes desde una credencial de baja entropía.
pub fn argon2id(credential: &[u8], salt: &[u8], params: &Argon2Params) -> Result<Secret<[u8; 32]>> {
    params.validate()?;
    let p = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(32))
        .map_err(|_| Error::Policy("parámetros de Argon2id no válidos".into()))?;
    // La biblioteca no borra su memoria de trabajo, que sale de la credencial.
    let mut memory = Secret::new(vec![Block::default(); p.block_count()]);
    let a = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);
    let mut out = Secret::new([0u8; 32]);
    a.hash_password_into_with_memory(credential, salt, out.expose_mut(), memory.expose_mut())
        .map_err(|_| Error::Crypto("derivación Argon2id"))?;
    Ok(out)
}
