//! Huellas de identidad.

use core::fmt;

use crate::words::WORDS;
use crate::{Error, Result};

/// Huella de una identidad: SHA-256 de sus claves públicas con separación de
/// dominio (ver `crypton-identity`). Se muestra en hexadecimal.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    pub const LEN: usize = 32;
    /// Longitud de la referencia truncada que se guarda en el contenedor CRP.
    pub const SHORT_LEN: usize = 16;
    /// Longitud mínima de un prefijo hexadecimal aceptado como selector.
    pub const MIN_PREFIX_HEX: usize = 8;

    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Referencia truncada (16 B) usada en la cabecera CRP.
    pub fn short(&self) -> [u8; Self::SHORT_LEN] {
        let mut out = [0u8; Self::SHORT_LEN];
        out.copy_from_slice(&self.0[..Self::SHORT_LEN]);
        out
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn from_hex(s: &str) -> Result<Self> {
        let clean = normalize_hex(s);
        let bytes = hex::decode(&clean)
            .map_err(|_| Error::InvalidDocument("huella hexadecimal no válida".into()))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| Error::InvalidDocument("la huella debe tener 32 bytes".into()))?;
        Ok(Self(arr))
    }

    /// Forma legible y corta para la interfaz: 4 grupos de 4 caracteres.
    pub fn display_short(&self) -> String {
        let h = self.to_hex();
        format!("{} {} {} {}", &h[0..4], &h[4..8], &h[8..12], &h[12..16])
    }

    /// Palabras de comprobación: los primeros 16 bytes (128 bits), una palabra
    /// por byte (ADR-0018). Bastan para que nadie pueda fabricar otra identidad
    /// con las mismas palabras.
    pub fn words(&self) -> [&'static str; Self::SHORT_LEN] {
        self.short().map(|b| WORDS[usize::from(b)])
    }

    /// Las palabras en filas de cuatro, para leerlas.
    pub fn words_text(&self) -> String {
        let rows: Vec<String> = self.words().chunks(4).map(|r| r.join(" ")).collect();
        rows.join("\n")
    }

    /// Compara con lo que otra persona ha leído o enviado: la huella completa
    /// en hexadecimal o las 16 palabras, sin distinguir mayúsculas, tildes ni
    /// separadores. Un trozo no vale.
    pub fn matches_claim(&self, claim: &str) -> bool {
        if Self::from_hex(claim.trim()).is_ok_and(|f| f == *self) {
            return true;
        }
        let said: Vec<String> = claim
            .split(|c: char| !c.is_alphabetic())
            .filter(|w| !w.is_empty())
            .map(|w| w.chars().map(crate::credential_check::simplify).collect())
            .collect();
        said.iter().map(String::as_str).eq(self.words())
    }

    /// ¿Empieza la huella por este prefijo hexadecimal? (espacios ignorados)
    pub fn matches_prefix(&self, prefix: &str) -> bool {
        let p = normalize_hex(prefix);
        p.len() >= Self::MIN_PREFIX_HEX
            && p.chars().all(|c| c.is_ascii_hexdigit())
            && self.to_hex().starts_with(&p)
    }
}

fn normalize_hex(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .collect::<String>()
        .to_ascii_lowercase()
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fingerprint({})", self.to_hex())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_are_fixed_and_unambiguous() {
        // La lista es parte del formato: no puede cambiar.
        let mut sum = 0xcbf2_9ce4_8422_2325u64;
        for b in WORDS.join(" ").bytes() {
            sum = (sum ^ u64::from(b)).wrapping_mul(0x100_0000_01b3);
        }
        assert_eq!(sum, 0x583e_9d62_c81a_d1bb);
        for (i, a) in WORDS.iter().enumerate() {
            assert!(a.bytes().all(|b| b.is_ascii_lowercase()));
            assert!(WORDS[..i].iter().all(|b| a[..3] != b[..3]), "{a}");
        }
    }

    #[test]
    fn claims_must_be_complete() {
        let mut b = [0u8; 32];
        for (i, x) in b.iter_mut().enumerate() {
            *x = i as u8 * 7;
        }
        let fp = Fingerprint::from_bytes(b);
        let words = fp.words_text();
        assert!(fp.matches_claim(&words));
        assert!(fp.matches_claim(&words.to_uppercase().replace(' ', ", ")));
        assert!(fp.matches_claim(&format!(" {} ", fp.to_hex())));
        assert!(!fp.matches_claim(""));
        assert!(!fp.matches_claim(&fp.to_hex()[..32]), "media huella");
        assert!(!fp.matches_claim(&fp.words()[..15].join(" ")));
        let mut swapped = fp.words();
        swapped.swap(3, 4);
        assert!(!fp.matches_claim(&swapped.join(" ")));
    }

    #[test]
    fn hex_roundtrip_and_prefix() {
        let fp = Fingerprint::from_bytes([0xab; 32]);
        assert_eq!(Fingerprint::from_hex(&fp.to_hex()).unwrap(), fp);
        assert!(fp.matches_prefix("ABAB abab"));
        assert!(!fp.matches_prefix("abab"), "prefijo demasiado corto");
        assert!(!fp.matches_prefix("abababac"));
        assert_eq!(fp.display_short(), "abab abab abab abab");
    }
}
