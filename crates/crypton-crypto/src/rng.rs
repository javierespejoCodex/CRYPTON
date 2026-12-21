//! Entropía: siempre el CSPRNG del sistema operativo, nunca generadores propios.

use crypton_types::{Error, Result};
use rand_core::{OsRng, RngCore};

pub fn random_array<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    OsRng
        .try_fill_bytes(&mut out)
        .map_err(|_| Error::Crypto("el generador aleatorio del sistema no está disponible"))?;
    Ok(out)
}
