//! Token criptográfico simulado (ADR-0019).
//!
//! Se comporta como un token visto desde fuera (no entrega las claves, se
//! desconecta, falla), pero **no protege nada**: las claves están en la memoria
//! del proceso. Solo sirve para las pruebas.

use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use crypton_crypto::ed25519::{Ed25519Key, SIGNATURE_LEN};
use crypton_crypto::x25519::X25519Key;
use crypton_crypto::xwing::{self, XWingKey};
use crypton_identity::{IdentityKeys, KeyToken, PrivateIdentity};
use crypton_types::{Error, Fingerprint, Result, Secret};

#[derive(Default)]
struct State {
    slots: Mutex<Vec<Arc<IdentityKeys>>>,
    unplugged: AtomicBool,
    refuses: AtomicBool,
    bad_signatures: AtomicBool,
    wrong_keys: AtomicBool,
    no_post_quantum: AtomicBool,
    operations: AtomicUsize,
}

impl State {
    fn ready(&self) -> Result<()> {
        if self.unplugged.load(Ordering::SeqCst) {
            return Err(Error::Token("se ha desconectado el token".into()));
        }
        Ok(())
    }

    /// Una operación con clave privada.
    fn operate(&self) -> Result<()> {
        self.ready()?;
        if self.refuses.load(Ordering::SeqCst) {
            return Err(Error::Token("el token ha rechazado la operación".into()));
        }
        self.operations.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

/// Las copias son el mismo token.
#[derive(Clone)]
pub struct SimToken {
    serial: String,
    state: Arc<State>,
}

impl SimToken {
    pub fn new(serial: &str) -> Self {
        Self {
            serial: serial.to_owned(),
            state: Arc::default(),
        }
    }

    pub fn set_unplugged(&self, v: bool) {
        self.state.unplugged.store(v, Ordering::SeqCst);
    }

    /// Se deja abrir, pero falla al operar (retirado a mitad, PIN no aceptado).
    pub fn set_refuses(&self, v: bool) {
        self.state.refuses.store(v, Ordering::SeqCst);
    }

    /// Token averiado: sus firmas no son válidas.
    pub fn set_bad_signatures(&self, v: bool) {
        self.state.bad_signatures.store(v, Ordering::SeqCst);
    }

    /// Token manipulado: abre otras claves en lugar de las pedidas.
    pub fn set_wrong_keys(&self, v: bool) {
        self.state.wrong_keys.store(v, Ordering::SeqCst);
    }

    /// Token que solo admite las claves clásicas.
    pub fn set_no_post_quantum(&self, v: bool) {
        self.state.no_post_quantum.store(v, Ordering::SeqCst);
    }

    /// Operaciones con clave privada hechas hasta ahora.
    pub fn operations(&self) -> usize {
        self.state.operations.load(Ordering::SeqCst)
    }

    /// ¿Aparece alguna clave privada del token en `bytes`, en binario o en
    /// hexadecimal?
    pub fn leaked_into(&self, bytes: &[u8]) -> bool {
        let has = |n: &[u8]| bytes.windows(n.len()).any(|w| w == n);
        self.state.slots.lock().unwrap().iter().any(|k| {
            k.to_secret_bytes().expose().chunks(32).any(|part| {
                let hex: String = part.iter().map(|b| format!("{b:02x}")).collect();
                has(part) || has(hex.as_bytes())
            })
        })
    }

    fn handle(&self, keys: Arc<IdentityKeys>) -> Box<dyn PrivateIdentity> {
        Box::new(SimIdentity {
            keys,
            state: self.state.clone(),
        })
    }
}

impl fmt::Debug for SimToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SimToken({})", self.serial)
    }
}

impl KeyToken for SimToken {
    fn serial(&self) -> String {
        self.serial.clone()
    }

    fn generate(&self) -> Result<Box<dyn PrivateIdentity>> {
        self.state.ready()?;
        let keys = Arc::new(if self.state.no_post_quantum.load(Ordering::SeqCst) {
            IdentityKeys::generate_v0()
        } else {
            IdentityKeys::generate()
        });
        self.state.slots.lock().unwrap().push(keys.clone());
        Ok(self.handle(keys))
    }

    fn open(&self, fp: &Fingerprint) -> Result<Box<dyn PrivateIdentity>> {
        self.state.ready()?;
        if self.state.wrong_keys.load(Ordering::SeqCst) {
            return Ok(self.handle(Arc::new(IdentityKeys::generate())));
        }
        let slots = self.state.slots.lock().unwrap();
        let keys = slots
            .iter()
            .find(|k| k.fingerprint() == *fp)
            .ok_or_else(|| Error::Token("el token no tiene esa identidad".into()))?;
        Ok(self.handle(keys.clone()))
    }
}

struct SimIdentity {
    keys: Arc<IdentityKeys>,
    state: Arc<State>,
}

impl fmt::Debug for SimIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SimIdentity([REDACTED])")
    }
}

impl PrivateIdentity for SimIdentity {
    fn x25519(&self) -> &dyn X25519Key {
        self
    }

    fn ed25519(&self) -> &dyn Ed25519Key {
        self
    }

    fn xwing(&self) -> Option<&dyn XWingKey> {
        self.keys.xwing.as_ref().map(|_| self as _)
    }
}

impl X25519Key for SimIdentity {
    fn public_key(&self) -> [u8; 32] {
        self.keys.x25519.public_key()
    }

    fn agree(&self, peer: &[u8; 32]) -> Result<Secret<[u8; 32]>> {
        self.state.operate()?;
        self.keys.x25519.agree(peer)
    }
}

impl Ed25519Key for SimIdentity {
    fn public_key(&self) -> [u8; 32] {
        self.keys.ed25519.public_key()
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; SIGNATURE_LEN]> {
        self.state.operate()?;
        let mut sig = self.keys.ed25519.sign(message);
        if self.state.bad_signatures.load(Ordering::SeqCst) {
            sig[0] ^= 1;
        }
        Ok(sig)
    }
}

impl XWingKey for SimIdentity {
    fn public_key(&self) -> [u8; xwing::PUBLIC_LEN] {
        self.keys.xwing.as_ref().unwrap().public_key()
    }

    fn decapsulate(&self, ct: &[u8; xwing::CIPHERTEXT_LEN]) -> Result<Secret<[u8; 32]>> {
        self.state.operate()?;
        self.keys.xwing.as_ref().unwrap().decapsulate(ct)
    }
}
