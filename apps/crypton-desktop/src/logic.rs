//! Lógica de la interfaz independiente del dibujo (comprobable sin ventana).
//!
//! Nada de aquí es criptografía: solo reglas de presentación y de prevención
//! de errores del usuario (RNF-14).

use std::path::{Path, PathBuf};

use crypton_api::{Fingerprint, IdentitySummary, InspectReport};

/// Bloqueo automático por inactividad (CU-08, evento `after(T_inactividad)`).
pub const INACTIVITY_TIMEOUT_SECS: u64 = 5 * 60;

pub fn default_encrypt_output(input: &Path) -> PathBuf {
    let mut s = input.as_os_str().to_owned();
    s.push(".crp");
    PathBuf::from(s)
}

pub fn default_decrypt_output(input: &Path) -> PathBuf {
    match input.extension() {
        Some(e) if e.eq_ignore_ascii_case("crp") => input.with_extension(""),
        _ => {
            let mut s = input.as_os_str().to_owned();
            s.push(".dec");
            PathBuf::from(s)
        }
    }
}

/// Resultado de revisar una selección de destinatarios antes de cifrar.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RecipientCheck {
    /// Impiden cifrar.
    pub errors: Vec<String>,
    /// Se muestran y se piden confirmar.
    pub warnings: Vec<String>,
}

impl RecipientCheck {
    pub fn can_encrypt(&self) -> bool {
        self.errors.is_empty()
    }
}

/// Revisa la selección de destinatarios (RNF-14: evitar errores de selección).
pub fn check_recipients(all: &[IdentitySummary], selected: &[Fingerprint]) -> RecipientCheck {
    let mut c = RecipientCheck::default();
    let chosen: Vec<&IdentitySummary> = all
        .iter()
        .filter(|i| selected.contains(&i.fingerprint))
        .collect();
    if chosen.is_empty() {
        c.errors.push("Selecciona al menos un destinatario.".into());
        return c;
    }
    for i in chosen.iter().filter(|i| !i.trust.is_active()) {
        c.errors.push(format!(
            "«{}» está revocada y no puede recibir contenedores.",
            i.name
        ));
    }
    if !chosen.iter().any(|i| i.local) {
        c.warnings.push(
            "No te incluyes como destinatario: no podrás abrir este contenedor tú mismo.".into(),
        );
    }
    // Nombres repetidos entre los elegidos: fácil confundir identidades.
    for (k, i) in chosen.iter().enumerate() {
        if chosen[..k]
            .iter()
            .any(|o| o.name.eq_ignore_ascii_case(&i.name))
        {
            c.warnings.push(format!(
                "Hay varias identidades llamadas «{}»: comprueba las huellas.",
                i.name
            ));
        }
    }
    c
}

/// ¿Alguna identidad propia activa figura entre los destinatarios?
pub fn openable_by_me(report: &InspectReport) -> Option<&IdentitySummary> {
    report
        .recipients
        .iter()
        .filter_map(|(_, id)| id.as_ref())
        .find(|i| i.local && i.trust.is_active())
}

pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

/// Segundos restantes hasta el bloqueo automático.
pub fn seconds_to_autolock(last_activity: u64, now: u64) -> u64 {
    INACTIVITY_TIMEOUT_SECS.saturating_sub(now.saturating_sub(last_activity))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypton_api::{RevocationReason, TrustState};

    fn id(byte: u8, name: &str, local: bool, active: bool) -> IdentitySummary {
        IdentitySummary {
            fingerprint: Fingerprint::from_bytes([byte; 32]),
            name: name.into(),
            created_unix: 0,
            trust: if active {
                TrustState::Active
            } else {
                TrustState::Revoked {
                    reason: RevocationReason::Compromised,
                    revoked_at_unix: 1,
                }
            },
            local,
            successor: None,
            predecessor: None,
            revoked_by: None,
        }
    }

    #[test]
    fn output_names() {
        assert_eq!(
            default_encrypt_output(Path::new("a/x.pdf")),
            PathBuf::from("a/x.pdf.crp")
        );
        assert_eq!(
            default_decrypt_output(Path::new("a/x.pdf.CRP")),
            PathBuf::from("a/x.pdf")
        );
        assert_eq!(
            default_decrypt_output(Path::new("a/x.bin")),
            PathBuf::from("a/x.bin.dec")
        );
    }

    #[test]
    fn recipient_checks() {
        let all = vec![
            id(1, "Yo", true, true),
            id(2, "Luis", false, true),
            id(3, "Viejo", false, false),
            id(4, "luis", false, true),
        ];
        let fp = |b| Fingerprint::from_bytes([b; 32]);

        assert!(!check_recipients(&all, &[]).can_encrypt());

        let c = check_recipients(&all, &[fp(1), fp(2)]);
        assert!(c.can_encrypt() && c.warnings.is_empty());

        let c = check_recipients(&all, &[fp(2)]);
        assert!(c.can_encrypt());
        assert_eq!(c.warnings.len(), 1, "aviso: no te incluyes");

        let c = check_recipients(&all, &[fp(1), fp(3)]);
        assert!(!c.can_encrypt(), "revocada");

        let c = check_recipients(&all, &[fp(1), fp(2), fp(4)]);
        assert!(c.warnings.iter().any(|w| w.contains("varias identidades")));
    }

    #[test]
    fn autolock_countdown() {
        assert_eq!(seconds_to_autolock(100, 100), INACTIVITY_TIMEOUT_SECS);
        assert_eq!(
            seconds_to_autolock(100, 100 + INACTIVITY_TIMEOUT_SECS + 5),
            0
        );
    }

    #[test]
    fn bytes() {
        assert_eq!(human_bytes(10), "10 B");
        assert_eq!(human_bytes(2048), "2.0 KiB");
        assert_eq!(human_bytes(5 * 1024 * 1024), "5.0 MiB");
    }
}
