//! Autenticación, autorización por rol y sesión (CU-07, CU-08, RF-03, RF-07;
//! ADR-0013).

use crypton_hardening::LockedBytes;
use crypton_keystore::{Access, AuthState, Keystore};
use crypton_types::{Credential, Error, Result, Role};

/// Operaciones que exigen autenticarse, para decidir qué rol las permite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Encrypt,
    Decrypt,
    Verify,
    /// Leer, enviar y gestionar conversaciones.
    Messages,
    CreateIdentity,
    RevokeIdentity,
    RotateIdentity,
    RevocationCertificate,
    ImportContact,
    VerifyContact,
    RemoveContact,
    RevokeContact,
    ManageRevocationPolicy,
    IssueRevocationList,
    Backup,
    ManageAccounts,
    ChangeOwnCredential,
    Diagnose,
    /// Inicio de sesión: solo comprueba la credencial (cualquier rol).
    Login,
}

impl Operation {
    /// Descripción para mensajes («la cuenta X no puede …»).
    pub fn describe(self) -> &'static str {
        match self {
            Operation::Encrypt => "cifrar",
            Operation::Decrypt => "descifrar",
            Operation::Verify => "verificar contenedores",
            Operation::Messages => "usar los mensajes",
            Operation::CreateIdentity => "aprovisionar identidades",
            Operation::RevokeIdentity => "revocar identidades",
            Operation::RotateIdentity => "rotar identidades",
            Operation::RevocationCertificate => "emitir certificados de revocación",
            Operation::ImportContact => "importar contactos",
            Operation::VerifyContact => "marcar huellas como comprobadas",
            Operation::RemoveContact => "eliminar contactos",
            Operation::RevokeContact => "revocar contactos",
            Operation::ManageRevocationPolicy => "cambiar la política de revocación",
            Operation::IssueRevocationList => "emitir listas de revocación",
            Operation::Backup => "hacer copias de seguridad",
            Operation::ManageAccounts => "gestionar cuentas",
            Operation::ChangeOwnCredential => "cambiar su credencial",
            Operation::Diagnose => "ejecutar el diagnóstico",
            Operation::Login => "iniciar sesión",
        }
    }

    /// Nombre estable para el registro de eventos.
    pub fn code(self) -> &'static str {
        match self {
            Operation::Encrypt => "encrypt",
            Operation::Decrypt => "decrypt",
            Operation::Verify => "verify",
            Operation::Messages => "messages",
            Operation::CreateIdentity => "identity.create",
            Operation::RevokeIdentity => "identity.revoke",
            Operation::RotateIdentity => "identity.rotate",
            Operation::RevocationCertificate => "identity.revocation-cert",
            Operation::ImportContact => "contact.import",
            Operation::VerifyContact => "contact.verify",
            Operation::RemoveContact => "contact.remove",
            Operation::RevokeContact => "contact.revoke",
            Operation::ManageRevocationPolicy => "revocation.policy",
            Operation::IssueRevocationList => "revocation.issue-list",
            Operation::Backup => "backup",
            Operation::ManageAccounts => "account.manage",
            Operation::ChangeOwnCredential => "credential.change",
            Operation::Diagnose => "diagnose",
            Operation::Login => "session.login",
        }
    }
}

/// Matriz de permisos (memoria técnica, «Actores»; ADR-0013).
///
/// * El administrador es una especialización del usuario: puede todo lo que
///   puede el usuario.
/// * El operador solo diagnostica; su cuenta no puede desellar claves.
/// * Cualquier cuenta puede cambiar su propia credencial.
pub fn permits(role: Role, op: Operation) -> bool {
    use Operation::*;
    match op {
        ChangeOwnCredential | Login => true,
        Encrypt | Decrypt | Verify | Messages => matches!(role, Role::User | Role::Admin),
        Diagnose => matches!(role, Role::Operator | Role::Admin),
        CreateIdentity
        | RevokeIdentity
        | RotateIdentity
        | RevocationCertificate
        | ImportContact
        | VerifyContact
        | RemoveContact
        | RevokeContact
        | ManageRevocationPolicy
        | IssueRevocationList
        | Backup
        | ManageAccounts => role == Role::Admin,
    }
}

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

    /// Lo que falta para poder probar otra vez. Nunca más de lo que toca: el
    /// reloj pudo ir adelantado al guardarlo.
    pub fn wait(&self, st: &AuthState, now: u64) -> u64 {
        st.locked_until_unix
            .saturating_sub(now)
            .min(self.delay_after(st.failed_attempts))
    }
}

/// Autentica una cuenta aplicando la política de intentos (CU-07 pasos 1–2).
/// El mensaje de error no distingue el motivo del fallo (CU-07 2a). Cada
/// cuenta tiene su propio contador.
pub fn authenticate(
    ks: &Keystore,
    account: &str,
    credential: &Credential,
    now: u64,
    policy: &LockoutPolicy,
) -> Result<Access> {
    let name = ks.account(account)?.name.clone();
    // De uno en uno: si varios procesos probaran a la vez, todos leerían el mismo
    // contador. Si no hay dónde esperar turno (carpeta de solo lectura), se sigue:
    // tampoco se podría guardar el contador.
    let _turn = match ks.attempt_turn() {
        Err(e @ Error::Policy(_)) => return Err(e),
        turn => turn.ok(),
    };
    let mut st = ks.auth_state(&name)?;
    let wait = policy.wait(&st, now);
    if wait > 0 {
        return Err(Error::Locked {
            retry_after_secs: wait,
        });
    }
    match ks.unlock_account(&name, credential) {
        Ok(access) => {
            if st != AuthState::default() {
                ks.save_auth_state(&name, AuthState::default())?;
            }
            Ok(access)
        }
        Err(Error::AuthenticationFailed) => {
            st.failed_attempts = st.failed_attempts.saturating_add(1);
            let delay = policy.delay_after(st.failed_attempts);
            st.locked_until_unix = if delay > 0 { now + delay } else { 0 };
            ks.save_auth_state(&name, st)?;
            Err(Error::AuthenticationFailed)
        }
        Err(e) => Err(e),
    }
}

/// CU-07 completo: autentica y comprueba que el rol permite `op` (paso 3).
/// Si no lo permite, el material desbloqueado se destruye antes de devolver
/// `Forbidden` (3a): nunca sale una sesión parcialmente autorizada.
pub fn authorize(
    ks: &Keystore,
    account: &str,
    credential: &Credential,
    op: Operation,
    now: u64,
    policy: &LockoutPolicy,
) -> Result<Access> {
    let access = authenticate(ks, account, credential, now, policy)?;
    if permits(access.role, op) {
        Ok(access)
    } else {
        Err(Error::Forbidden {
            account: access.account.clone(),
            role: access.role.to_string(),
            operation: op.describe().into(),
        })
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

/// Credencial que se conserva mientras dura una sesión, en memoria que el sistema
/// no lleva al archivo de paginación. Cada operación usa una copia breve.
#[derive(Debug)]
pub struct SessionCredential(LockedBytes);

impl SessionCredential {
    pub fn new(credential: &Credential) -> Self {
        Self(LockedBytes::copy_of(credential.as_bytes()))
    }

    pub fn copy(&self) -> Credential {
        Credential::new(String::from_utf8_lossy(self.0.as_slice()).into_owned())
    }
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

    /// Cambia el tiempo de bloqueo; cuenta desde la última actividad.
    pub fn set_inactivity_timeout(&mut self, secs: u64) {
        self.inactivity_timeout_secs = secs;
    }

    pub fn inactivity_timeout(&self) -> u64 {
        self.inactivity_timeout_secs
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
                authenticate(&ks, "admin", &bad, t, &p),
                Err(Error::AuthenticationFailed)
            ));
        }
        // Bloqueado incluso con la credencial correcta, sin probarla.
        assert!(matches!(
            authenticate(&ks, "admin", &good, t + 1, &p),
            Err(Error::Locked {
                retry_after_secs: 1
            })
        ));
        assert!(matches!(
            authenticate(&ks, "admin", &good, t, &p),
            Err(Error::Locked {
                retry_after_secs: 2
            })
        ));
        // Pasado el bloqueo, la credencial correcta entra y reinicia el contador.
        authenticate(&ks, "admin", &good, t + 2, &p).unwrap();
        assert_eq!(ks.auth_state("admin").unwrap(), AuthState::default());
    }

    #[test]
    fn roles_are_enforced_and_lockout_is_per_account() {
        let d = tempfile::tempdir().unwrap();
        let admin = Credential::new("admin-credencial".into());
        let user = Credential::new("usuario-cred".into());
        let op = Credential::new("operador-cred".into());
        let mut ks = Keystore::create(d.path(), Profile::Minimal, &admin).unwrap();
        let u = ks.unlock(&admin).unwrap();
        ks.add_account(Some(&u), "ana", Role::User, &user, 1)
            .unwrap();
        ks.add_account(None, "ops", Role::Operator, &op, 1).unwrap();
        let p = LockoutPolicy::default();

        authorize(&ks, "ana", &user, Operation::Decrypt, 10, &p).unwrap();
        assert!(matches!(
            authorize(&ks, "ana", &user, Operation::CreateIdentity, 10, &p),
            Err(Error::Forbidden { .. })
        ));
        assert!(matches!(
            authorize(&ks, "ops", &op, Operation::Decrypt, 10, &p),
            Err(Error::Forbidden { .. })
        ));
        authorize(&ks, "ops", &op, Operation::Diagnose, 10, &p).unwrap();
        authorize(&ks, "admin", &admin, Operation::Decrypt, 10, &p).unwrap();
        authorize(&ks, "admin", &admin, Operation::Diagnose, 10, &p).unwrap();

        // Los fallos de una cuenta no bloquean a las demás.
        for _ in 0..3 {
            let _ = authenticate(&ks, "ana", &op, 20, &p);
        }
        assert!(matches!(
            authenticate(&ks, "ana", &user, 20, &p),
            Err(Error::Locked { .. })
        ));
        authenticate(&ks, "admin", &admin, 20, &p).unwrap();
        assert!(matches!(
            authenticate(&ks, "nadie", &admin, 20, &p),
            Err(Error::Policy(_))
        ));
    }

    #[test]
    fn permission_matrix() {
        use Operation::*;
        let all = [
            Encrypt,
            Decrypt,
            Verify,
            Messages,
            CreateIdentity,
            RevokeIdentity,
            RotateIdentity,
            RevocationCertificate,
            ImportContact,
            VerifyContact,
            RemoveContact,
            RevokeContact,
            ManageRevocationPolicy,
            IssueRevocationList,
            Backup,
            ManageAccounts,
            ChangeOwnCredential,
            Diagnose,
            Login,
        ];
        // Cada operación se distingue en los mensajes y en el registro.
        let distinct = |f: fn(Operation) -> &'static str| {
            let names: std::collections::BTreeSet<_> = all.iter().map(|op| f(*op)).collect();
            names.len() == all.len() && !names.contains("")
        };
        assert!(distinct(Operation::describe) && distinct(Operation::code));
        for op in all {
            // El administrador hereda todo lo del usuario.
            if permits(Role::User, op) {
                assert!(permits(Role::Admin, op), "{op:?}");
            }
            // El operador nunca usa claves de datos ni gestiona confianza.
            if permits(Role::Operator, op) {
                assert!(
                    matches!(op, Diagnose | ChangeOwnCredential | Login),
                    "{op:?}"
                );
            }
        }
        assert!(!permits(Role::User, Backup));
        assert!(!permits(Role::User, VerifyContact));
    }

    #[test]
    fn a_shorter_timeout_applies_to_the_open_session() {
        let mut s: Session<&str> = Session::new(600);
        s.on_authenticated("kek", 100);
        s.set_inactivity_timeout(60);
        assert_eq!(s.inactivity_timeout(), 60);
        assert!(s.use_material(159).is_ok());
        assert!(s.use_material(219).is_err());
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

    #[test]
    fn the_session_credential_survives_the_locked_memory() {
        let c = SessionCredential::new(&Credential::new("contraseña ñ 🔑".into()));
        assert_eq!(c.copy().expose(), "contraseña ñ 🔑");
        assert!(!format!("{c:?}").contains("contraseña"));
        #[cfg(windows)]
        assert!(c.0.is_locked());
    }
}
