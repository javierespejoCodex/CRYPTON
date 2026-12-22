//! Utilidades compartidas por las pruebas.

mod sim_token;

use std::path::Path;

use crypton_types::Credential;

pub use sim_token::SimToken;
pub use tempfile::{tempdir, TempDir};

/// Marcador que se incluye en los datos de prueba para buscarlo después en
/// disco (ST-10: no debe aparecer en registros ni en el keystore).
pub const PLAINTEXT_MARKER: &[u8] = b"<<CRYPTON-PLAINTEXT-MARKER>>";

pub fn credential(s: &str) -> Credential {
    Credential::new(s.to_owned())
}

/// Datos pseudoaleatorios deterministas (xorshift), con el marcador al inicio.
pub fn sample_data(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    let mut v: Vec<u8> = (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect();
    let n = PLAINTEXT_MARKER.len().min(len);
    v[..n].copy_from_slice(&PLAINTEXT_MARKER[..n]);
    v
}

/// ¿Aparece `needle` en algún archivo bajo `dir` (recursivo)?
pub fn dir_contains(dir: &Path, needle: &[u8]) -> Vec<std::path::PathBuf> {
    let mut hits = vec![];
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if let Ok(bytes) = std::fs::read(&p) {
                if bytes.windows(needle.len()).any(|w| w == needle) {
                    hits.push(p);
                }
            }
        }
    }
    hits
}
