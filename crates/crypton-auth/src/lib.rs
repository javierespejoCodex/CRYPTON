//! Autenticación y sesión (CU-07, CU-08, RF-03, RF-07).

use crypton_keystore::{AuthState, Keystore, Unlocked};
use crypton_types::{Credential, Error, Result};

/// Política de intentos: tras `free_attempts` fallos consecutivos, espera
/// creciente `base · 2^(fallos − libres)` segundos, con tope (ST-02).
///
/// Límite declarado: es una política del software. Quien copie la carpeta de
/// datos puede probar credenciales sin ella; contra eso protege el coste de
/// Argon2id, no este contador (ver docs/threat-model).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockoutPolicy {
    pub free_attempts: u32,
    pub base_delay_secs: u64,
    pub max_delay_secs: u64,
}

impl Default for LockoutPolicy {
    fn default() -> Self {
        Self {
            free_attempts: 3,
            base_delay_secs: 2,
            max_delay_secs: 3600,
        }
    }
}

impl LockoutPolicy {
    pub fn delay_after(&self, failures: u32) -> u64 {
        if failures < self.free_attempts {
            return 0;
        }
        let exp = (failures - self.free_attempts).min(32);
        self.base_delay_secs
            .saturating_mul(1u64 << exp)
            .min(self.max_delay_secs)
    }
}

/// Autentica contra el keystore aplicando la política de intentos.
/// El mensaje de error no distingue el motivo del fallo (CU-07 2a).
pub fn authenticate(
    ks: &Keystore,
    credential: &Credential,
    now: u64,
    policy: &LockoutPolicy,
) -> Result<Unlocked> {
    let mut st = ks.auth_state()?;
    if st.locked_until_unix > now {
        return Err(Error::Locked {
            retry_after_secs: st.locked_until_unix - now,
        });
    }
    match ks.unlock(credential) {
        Ok(u) => {
            if st != AuthState::default() {
                ks.save_auth_state(AuthState::default())?;
            }
            Ok(u)
        }
        Err(Error::AuthenticationFailed) => {
            st.failed_attempts = st.failed_attempts.saturating_add(1);
            let delay = policy.delay_after(st.failed_attempts);
            st.locked_until_unix = if delay > 0 { now + delay } else { 0 };
            ks.save_auth_state(st)?;
            Err(Error::AuthenticationFailed)
        }
        Err(e) => Err(e),
    }
}

/// Estado de una sesión (memoria técnica, fig. «estado-sesion»).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// Sin material de clave desbloqueado.
    Locked,
    /// Autenticada; material mínimo desbloqueado.
    Active { since: u64, last_activity: u64 },
    /// Bloqueo temporal por intentos fallidos.
    Blocked { until: u64 },
}

/// Sesión genérica sobre el material desbloqueado `T` (en la aplicación,
/// `Unlocked`). Cualquier salida de *Activa* destruye el material.
#[derive(Debug)]
pub struct Session<T> {
    state: SessionState,
    material: Option<T>,
    inactivity_timeout_secs: u64,
}

impl<T> Session<T> {
    pub fn new(inactivity_timeout_secs: u64) -> Self {
        Self {
            state: SessionState::Locked,
            material: None,
            inactivity_timeout_secs,
        }
    }

    pub fn state(&self) -> SessionState {
        self.state
    }

    /// `autenticado` → Activa.
    pub fn on_authenticated(&mut self, material: T, now: u64) {
        self.material = Some(material);
        self.state = SessionState::Active {
            since: now,
            last_activity: now,
        };
    }

    /// Fallo de autenticación → Bloqueada (con espera) o se mantiene bloqueada.
    pub fn on_auth_failed(&mut self, error: &Error, now: u64) {
        self.material = None;
        self.state = match error {
            Error::Locked { retry_after_secs } => SessionState::Blocked {
                until: now + retry_after_secs,
            },
            _ => SessionState::Locked,
        };
    }

    /// `bloquear()` (CU-08).
    pub fn lock(&mut self) {
        self.material = None;
        self.state = SessionState::Locked;
    }

    /// `falloCrítico` → estado seguro, nunca una sesión parcialmente autorizada.
    pub fn critical_failure(&mut self) {
        self.lock();
    }

    /// Eventos de tiempo: `after(T_inactividad)` y fin del bloqueo temporal.
    pub fn tick(&mut self, now: u64) {
        match self.state {
            SessionState::Active { last_activity, .. }
                if now.saturating_sub(last_activity) >= self.inactivity_timeout_secs =>
            {
                self.lock()
            }
            SessionState::Blocked { until } if now >= until => self.state = SessionState::Locked,
            _ => {}
        }
    }

    /// Usa el material de la sesión registrando actividad. Si la sesión no
    /// está activa (o acaba de expirar), exige volver a autenticarse.
    pub fn use_material(&mut self, now: u64) -> Result<&T> {
        self.tick(now);
        match (&mut self.state, &self.material) {
            (SessionState::Active { last_activity, .. }, Some(m)) => {
                *last_activity = now;
                Ok(m)
            }
            _ => Err(Error::SessionLocked),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypton_types::Profile;

    #[test]
    fn delays_grow_and_cap() {
        let p = LockoutPolicy::default();
        assert_eq!(
            (0..3).map(|f| p.delay_after(f)).collect::<Vec<_>>(),
            vec![0, 0, 0]
        );
        assert_eq!(p.delay_after(3), 2);
        assert_eq!(p.delay_after(4), 4);
        assert_eq!(p.delay_after(5), 8);
        assert_eq!(p.delay_after(100), 3600);
    }

    #[test]
    fn st02_repeated_failures_lock_then_success_resets() {
        let d = tempfile::tempdir().unwrap();
        let good = Credential::new("buena-credencial".into());
        let bad = Credential::new("mala-credencial".into());
        let ks = Keystore::create(d.path(), Profile::Minimal, &good).unwrap();
        let p = LockoutPolicy::default();
        let t = 1_000;
        for _ in 0..3 {
            assert!(matches!(
                authenticate(&ks, &bad, t, &p),
                Err(Error::AuthenticationFailed)
            ));
        }
        // Bloqueado incluso con la credencial correcta, sin probarla.
        assert!(matches!(
            authenticate(&ks, &good, t + 1, &p),
            Err(Error::Locked {
                retry_after_secs: 1
            })
        ));
        // Pasado el bloqueo, la credencial correcta entra y reinicia el contador.
        authenticate(&ks, &good, t + 2, &p).unwrap();
        assert_eq!(ks.auth_state().unwrap(), AuthState::default());
    }

    #[test]
    fn session_state_machine() {
        let mut s: Session<&str> = Session::new(60);
        assert_eq!(s.state(), SessionState::Locked);
        assert!(matches!(s.use_material(0), Err(Error::SessionLocked)));

        s.on_authenticated("kek", 100);
        assert_eq!(*s.use_material(130).unwrap(), "kek");
        assert_eq!(*s.use_material(189).unwrap(), "kek"); // actividad renueva
        s.tick(248);
        assert!(matches!(s.state(), SessionState::Active { .. }));
        s.tick(249);
        assert_eq!(s.state(), SessionState::Locked, "inactividad");
        assert!(s.use_material(250).is_err());

        s.on_authenticated("kek", 300);
        s.lock();
        assert!(s.use_material(301).is_err(), "bloqueo manual");

        s.on_authenticated("kek", 400);
        s.critical_failure();
        assert_eq!(s.state(), SessionState::Locked);

        s.on_auth_failed(
            &Error::Locked {
                retry_after_secs: 10,
            },
            500,
        );
        assert_eq!(s.state(), SessionState::Blocked { until: 510 });
        s.tick(509);
        assert!(matches!(s.state(), SessionState::Blocked { .. }));
        s.tick(510);
        assert_eq!(s.state(), SessionState::Locked);
    }
}
