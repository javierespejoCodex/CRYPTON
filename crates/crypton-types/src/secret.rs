//! Contenedor de secretos (RNF-05, RNF-08).

use core::fmt;
use zeroize::Zeroize;

/// Envuelve un valor secreto:
///
/// * se borra de memoria al destruirse (`zeroize`);
/// * su `Debug` nunca muestra el contenido;
/// * no implementa `Display` ni `Serialize`, para que no pueda acabar en un
///   registro o en un archivo por accidente.
pub struct Secret<T: Zeroize>(T);

impl<T: Zeroize> Secret<T> {
    pub fn new(value: T) -> Self {
        Self(value)
    }

    /// Acceso explícito al valor. El nombre obliga a que cada uso sea visible
    /// en revisión de código.
    pub fn expose(&self) -> &T {
        &self.0
    }

    pub fn expose_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl<T: Zeroize> Drop for Secret<T> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<T: Zeroize> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret([REDACTED])")
    }
}

impl<T: Zeroize + Clone> Clone for Secret<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

/// Credencial local del usuario (contraseña o frase de paso).
pub type Credential = Secret<String>;

impl Secret<String> {
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_reveals_value() {
        let s = Credential::new("contraseña-muy-secreta".to_owned());
        let shown = format!("{s:?}");
        assert!(!shown.contains("secreta"));
        assert_eq!(shown, "Secret([REDACTED])");
    }
}
