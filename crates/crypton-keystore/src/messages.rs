//! Conversaciones guardadas (etapa 3, ADR-0021).
//!
//! Este módulo no sabe qué hay dentro: guarda, por cada conversación, un
//! **estado** y algunas **piezas** (mensajes sin cerrar y envíos sin acuse),
//! todo sellado con una clave derivada de la KEK del almacén.
//!
//! * Cada pieza tiene su propia clave, que solo está en el estado: cuando el
//!   estado deja de nombrarla ya no se puede abrir, aunque no se haya podido
//!   borrar el archivo.
//! * El estado es lo que manda y se sustituye de una vez. Las piezas nuevas se
//!   escriben antes; las que el estado ya no nombra se borran después. Un corte
//!   deja el estado anterior o el nuevo, nunca una mezcla.
//! * Los nombres de archivo no dicen con quién se habla: se derivan de la clave.
//! * Nada de esto entra en las copias de seguridad.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crypton_crypto::{aead, hash, kdf, rng};
use crypton_storage::{ensure_private_dir, leftover_temps, AtomicOutput, WriteLock};
use crypton_types::{Error, Result, Secret};

use crate::{disk_accounts_tag, read_opt, Keystore, LabelOf, Unlocked};

pub const MESSAGES_DIR: &str = "mensajes";
/// Las conversaciones selladas con la clave nueva mientras se renueva.
const STAGED_DIR: &str = "mensajes.nuevo";
/// Demuestra, sellada, que [`STAGED_DIR`] está completa y con qué clave.
const STAGED_MARK: &str = "completa";

const INFO: &[u8] = b"CRYPTON/v1/keystore/messages";
const AAD: &[u8] = b"CRYPTON/v1/keystore/messages/";
const MAGIC: &[u8; 6] = b"CRPL\x00\x01";
const STATE_EXT: &str = "conv";
const PIECE_EXT: &str = "pieza";
type Key = Secret<[u8; 32]>;

const HEADER_LEN: usize = MAGIC.len() + aead::NONCE_LEN;

/// Versión exacta de un estado leído, con las claves de sus piezas: solo se
/// puede sustituir esa.
#[derive(Debug)]
pub struct Revision {
    hash: [u8; 32],
    keys: BTreeMap<String, Key>,
}

/// Estado de una conversación, abierto.
#[derive(Debug)]
pub struct Record {
    pub name: String,
    pub revision: Revision,
    pub data: Secret<Vec<u8>>,
}

/// Pieza que se guarda junto a un estado. El nombre: letras ASCII minúsculas y
/// cifras.
#[derive(Debug)]
pub struct Piece<'a> {
    pub id: String,
    pub data: &'a [u8],
}

/// Acceso a las conversaciones de un almacén desbloqueado.
pub struct MessageStore {
    home: PathBuf,
    dir: PathBuf,
    key: Key,
    /// Las cuentas con las que se obtuvo la clave: si cambian, puede ser otra.
    accounts: [u8; 32],
}

impl core::fmt::Debug for MessageStore {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MessageStore([REDACTED])")
    }
}

impl Keystore {
    /// Falla si otro proceso ha cambiado las cuentas: quizá también la clave.
    pub fn messages(&self, unlocked: &Unlocked) -> Result<MessageStore> {
        let store = self.message_store(unlocked)?;
        store.check_accounts()?;
        if store.home.join(STAGED_DIR).exists() {
            let _turn = WriteLock::acquire(&store.home)?;
            store.check_accounts()?;
            store.finish_renewal()?;
        }
        Ok(store)
    }
}

impl MessageStore {
    pub(crate) fn new(home: &Path, unlocked: &Unlocked, accounts: [u8; 32]) -> Self {
        Self {
            home: home.to_path_buf(),
            dir: home.join(MESSAGES_DIR),
            key: kdf::hkdf_sha256(unlocked.kek.expose(), &[], INFO),
            accounts,
        }
    }

    fn check_accounts(&self) -> Result<()> {
        if disk_accounts_tag(&self.home)? != self.accounts {
            return Err(Error::ChangedElsewhere);
        }
        Ok(())
    }

    /// Copia todo, sellado con la clave de `to`, en una carpeta aparte. Hay que
    /// tener el turno.
    pub(crate) fn stage_renewal(&self, to: &Self, label_of: LabelOf<'_>) -> Result<()> {
        let staged = Self {
            home: to.home.clone(),
            dir: to.home.join(STAGED_DIR),
            key: Secret::new(*to.key.expose()),
            accounts: to.accounts,
        };
        let files = self.file_names()?;
        let suffix = format!(".{STATE_EXT}");
        if !files.iter().any(|f| f.ends_with(&suffix)) {
            return Ok(());
        }
        ensure_private_dir(&staged.dir)?;
        for file in files {
            let Some(name) = file.strip_suffix(&suffix) else {
                continue;
            };
            let opened = match self.load(name) {
                Ok(r) => r.and_then(|r| label_of(r.data.expose()).map(|l| (r, l))),
                Err(Error::Corrupt(_)) => None,
                Err(e) => return Err(e),
            };
            let Some((record, label)) = opened else {
                // Dañada: ya no se podía abrir, pero tiene que seguir constando.
                std::fs::copy(self.dir.join(&file), staged.dir.join(&file))?;
                continue;
            };
            let new = staged.name_for(&label);
            let mut keys = BTreeMap::new();
            for id in record.revision.keys.keys() {
                let key = Secret::new(rng::random_array::<32>()?);
                match self.piece(name, id, &record.revision) {
                    Ok(data) => {
                        staged.write(&key, &piece_file(&new, id), data.expose())?;
                    }
                    // Seguirá faltando, sin impedir abrir lo demás.
                    Err(Error::Corrupt(_)) => {}
                    Err(e) => return Err(e),
                }
                keys.insert(id.clone(), key);
            }
            let state = encode_state(&keys, record.data.expose());
            staged.write(&staged.key, &format!("{new}{suffix}"), state.expose())?;
        }
        staged.write(&staged.key, STAGED_MARK, &[])?;
        Ok(())
    }

    /// Pone en su sitio lo que dejó `stage_renewal`, si es de esta clave, o lo
    /// descarta: entonces la clave no llegó a cambiar. Hay que tener el turno.
    pub(crate) fn finish_renewal(&self) -> Result<()> {
        let staged = self.home.join(STAGED_DIR);
        if !staged.is_dir() {
            return Ok(());
        }
        let ours = read_opt(&staged.join(STAGED_MARK))?
            .is_some_and(|raw| Self::unseal(&self.key, STAGED_MARK, &raw).is_ok());
        if !ours {
            return retry(|| std::fs::remove_dir_all(&staged));
        }
        retry(|| std::fs::remove_dir_all(&self.dir))?;
        retry(|| std::fs::rename(&staged, &self.dir))?;
        remove(&self.dir.join(STAGED_MARK))
    }

    /// Nombre de archivo para una conversación: no revela `label`.
    pub fn name_for(&self, label: &[u8]) -> String {
        let mac = hash::hmac_sha256(self.key.expose(), label);
        hex::encode(&mac[..16])
    }

    fn seal(key: &Key, file_name: &str, data: &[u8]) -> Result<Vec<u8>> {
        let nonce = rng::random_array::<{ aead::NONCE_LEN }>()?;
        // El nombre va autenticado: cambiar un archivo por otro se detecta.
        let aad = [AAD, file_name.as_bytes()].concat();
        let ct = aead::seal(key.expose(), &nonce, &aad, data)?;
        Ok([MAGIC.as_slice(), &nonce, &ct].concat())
    }

    fn unseal(key: &Key, file_name: &str, raw: &[u8]) -> Result<Secret<Vec<u8>>> {
        let bad = || Error::Corrupt(format!("{MESSAGES_DIR}/{file_name}"));
        if raw.len() < HEADER_LEN || !raw.starts_with(MAGIC) {
            return Err(bad());
        }
        let nonce: [u8; aead::NONCE_LEN] =
            raw[MAGIC.len()..HEADER_LEN].try_into().map_err(|_| bad())?;
        let aad = [AAD, file_name.as_bytes()].concat();
        aead::open(key.expose(), &nonce, &aad, &raw[HEADER_LEN..])
            .map(Secret::new)
            .map_err(|_| bad())
    }

    /// Devuelve el resumen de lo escrito.
    fn write(&self, key: &Key, file_name: &str, data: &[u8]) -> Result<[u8; 32]> {
        let sealed = Self::seal(key, file_name, data)?;
        let mut out = AtomicOutput::create(&self.dir.join(file_name), true)?;
        out.file().write_all(&sealed)?;
        out.commit()?;
        Ok(hash::sha256(&sealed))
    }

    fn file_names(&self) -> Result<Vec<String>> {
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
            Err(e) => return Err(Error::Io(e)),
        };
        let mut names = vec![];
        for e in entries {
            if let Ok(n) = e?.file_name().into_string() {
                names.push(n);
            }
        }
        names.sort();
        Ok(names)
    }

    /// Todas las conversaciones que se pueden abrir y los nombres de las dañadas:
    /// una no debe impedir usar las demás.
    pub fn load_all(&self) -> Result<(Vec<Record>, Vec<String>)> {
        let (mut records, mut damaged) = (vec![], vec![]);
        for file in self.file_names()? {
            let Some(name) = file.strip_suffix(&format!(".{STATE_EXT}")) else {
                continue;
            };
            match self.load(name) {
                Ok(Some(r)) => records.push(r),
                Ok(None) => {}
                Err(Error::Corrupt(_)) => damaged.push(name.to_owned()),
                Err(e) => return Err(e),
            }
        }
        Ok((records, damaged))
    }

    pub fn load(&self, name: &str) -> Result<Option<Record>> {
        let file = format!("{name}.{STATE_EXT}");
        let Some(raw) = read_opt(&self.dir.join(&file))? else {
            return Ok(None);
        };
        let plain = Self::unseal(&self.key, &file, &raw)?;
        let (keys, data) = decode_state(plain.expose())
            .ok_or_else(|| Error::Corrupt(format!("{MESSAGES_DIR}/{file}")))?;
        Ok(Some(Record {
            name: name.to_owned(),
            revision: Revision {
                hash: hash::sha256(&raw),
                keys,
            },
            data: Secret::new(data.to_vec()),
        }))
    }

    /// Sustituye el estado `expected` (`None`: no debe existir) por `state`.
    /// `new` son las piezas que se añaden y `keep`, todas las que deben quedar.
    /// Si otro proceso lo cambió, no escribe nada.
    pub fn commit(
        &self,
        name: &str,
        expected: Option<&Revision>,
        state: &[u8],
        new: &[Piece<'_>],
        keep: &BTreeSet<String>,
    ) -> Result<Revision> {
        // `ensure_private_dir` ajusta permisos: solo hace falta al crearla.
        if !self.dir.is_dir() {
            ensure_private_dir(&self.dir)?;
        }
        let _turn = WriteLock::acquire(&self.home)?;
        self.check_accounts()?;
        self.check(name, expected)?;
        let mut keys: BTreeMap<String, Key> = expected
            .iter()
            .flat_map(|r| &r.keys)
            .filter(|(id, _)| keep.contains(*id))
            .map(|(id, k)| (id.clone(), Secret::new(*k.expose())))
            .collect();
        for p in new {
            let ok = (1..=64).contains(&p.id.len())
                && p.id
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
            if !ok || !keep.contains(&p.id) {
                return Err(Error::Crypto("pieza de conversación no válida"));
            }
            let key = Secret::new(rng::random_array::<32>()?);
            self.write(&key, &piece_file(name, &p.id), p.data)?;
            keys.insert(p.id.clone(), key);
        }
        if keys.len() != keep.len() {
            return Err(Error::Crypto("falta una pieza de la conversación"));
        }
        let file = format!("{name}.{STATE_EXT}");
        let hash = self.write(&self.key, &file, encode_state(&keys, state).expose())?;
        // Ya está hecho y lo sobrante no tiene clave: si no se puede borrar
        // ahora, se borrará en el cambio siguiente.
        let _ = self.sweep(name, keep);
        Ok(Revision { hash, keys })
    }

    fn check(&self, name: &str, expected: Option<&Revision>) -> Result<()> {
        let now = read_opt(&self.dir.join(format!("{name}.{STATE_EXT}")))?;
        if now.map(|raw| hash::sha256(&raw)) != expected.map(|r| r.hash) {
            return Err(Error::ChangedElsewhere);
        }
        Ok(())
    }

    /// Borra las piezas que no están en `keep` y los temporales de una escritura
    /// interrumpida. Hay que tener el turno.
    fn sweep(&self, name: &str, keep: &BTreeSet<String>) -> Result<()> {
        let prefix = format!("{name}-");
        let suffix = format!(".{PIECE_EXT}");
        for file in self.file_names()? {
            let piece = file
                .strip_prefix(&prefix)
                .and_then(|f| f.strip_suffix(&suffix));
            if piece.is_some_and(|id| !keep.contains(id)) {
                remove(&self.dir.join(&file))?;
            }
        }
        for tmp in leftover_temps(&self.dir)? {
            remove(&tmp)?;
        }
        Ok(())
    }

    pub fn piece(&self, name: &str, id: &str, revision: &Revision) -> Result<Secret<Vec<u8>>> {
        let file = piece_file(name, id);
        let key = revision
            .keys
            .get(id)
            .ok_or_else(|| Error::Corrupt(format!("{MESSAGES_DIR}/{file}")))?;
        let raw = read_opt(&self.dir.join(&file))?
            .ok_or_else(|| Error::Corrupt(format!("falta {MESSAGES_DIR}/{file}")))?;
        Self::unseal(key, &file, &raw)
    }

    /// Borra un estado que no se puede abrir.
    pub fn discard_damaged(&self, name: &str) -> Result<()> {
        let _turn = WriteLock::acquire(&self.home)?;
        self.check_accounts()?;
        remove(&self.dir.join(format!("{name}.{STATE_EXT}")))?;
        self.sweep(name, &BTreeSet::new())
    }

    /// Borra una conversación entera.
    pub fn remove(&self, name: &str, expected: &Revision) -> Result<()> {
        let _turn = WriteLock::acquire(&self.home)?;
        self.check_accounts()?;
        self.check(name, Some(expected))?;
        // Sin el estado no hay claves: el resto se queda en nada.
        remove(&self.dir.join(format!("{name}.{STATE_EXT}")))?;
        self.sweep(name, &BTreeSet::new())
    }
}

/// Borra un archivo. En Windows, el antivirus puede tenerlo abierto un momento.
fn remove(path: &Path) -> Result<()> {
    retry(|| std::fs::remove_file(path))
}

/// Lo que ya no existe cuenta como hecho.
fn retry(op: impl Fn() -> std::io::Result<()>) -> Result<()> {
    let mut tries = 0;
    loop {
        match op() {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound && tries < 5 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(Error::Io(e)),
            _ => return Ok(()),
        }
    }
}

/// `n | n × (longitud, nombre, clave) | estado`.
fn encode_state(keys: &BTreeMap<String, Key>, state: &[u8]) -> Secret<Vec<u8>> {
    let len = 4 + keys.keys().map(|id| 1 + id.len() + 32).sum::<usize>() + state.len();
    let mut out = Secret::new(Vec::with_capacity(len));
    let b = out.expose_mut();
    b.extend_from_slice(&(keys.len() as u32).to_be_bytes());
    for (id, key) in keys {
        b.push(id.len() as u8);
        b.extend_from_slice(id.as_bytes());
        b.extend_from_slice(key.expose());
    }
    b.extend_from_slice(state);
    out
}

fn decode_state(data: &[u8]) -> Option<(BTreeMap<String, Key>, &[u8])> {
    let (n, mut rest) = data.split_first_chunk::<4>()?;
    let mut keys = BTreeMap::new();
    for _ in 0..u32::from_be_bytes(*n) {
        let (len, r) = rest.split_first()?;
        let (id, r) = r.split_at_checked(*len as usize)?;
        let (key, r) = r.split_first_chunk::<32>()?;
        keys.insert(core::str::from_utf8(id).ok()?.to_owned(), Secret::new(*key));
        rest = r;
    }
    Some((keys, rest))
}

fn piece_file(name: &str, id: &str) -> String {
    format!("{name}-{id}.{PIECE_EXT}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Profile;
    use crypton_testkit::{credential, tempdir};

    fn keep(ids: &[&str]) -> BTreeSet<String> {
        ids.iter().map(|s| s.to_string()).collect()
    }

    fn piece<'a>(id: &str, data: &'a [u8]) -> Piece<'a> {
        Piece {
            id: id.into(),
            data,
        }
    }

    fn store(home: &std::path::Path) -> MessageStore {
        let cred = credential("una-credencial-larga");
        let ks = if Keystore::exists(home) {
            Keystore::open(home).unwrap()
        } else {
            Keystore::create(home, Profile::Minimal, &cred).unwrap()
        };
        ks.messages(&ks.unlock(&cred).unwrap()).unwrap()
    }

    #[test]
    fn state_and_pieces_are_sealed_and_cleaned() {
        let dir = tempdir().unwrap();
        let s = store(dir.path());
        assert!(s.load_all().unwrap().0.is_empty());
        let n = s.name_for(b"ana y blas");
        assert_ne!(n, s.name_for(b"ana y eva"));
        let r1 = s
            .commit(
                &n,
                None,
                b"estado uno",
                &[piece("a1", b"texto secreto")],
                &keep(&["a1"]),
            )
            .unwrap();
        assert_eq!(s.piece(&n, "a1", &r1).unwrap().expose(), b"texto secreto");
        for secret in [b"estado uno".as_slice(), b"texto secreto", b"ana y blas"] {
            assert!(crypton_testkit::dir_contains(dir.path(), secret).is_empty());
        }
        // Otra instancia del mismo almacén lee lo mismo.
        let s = store(dir.path());
        let r = s.load(&n).unwrap().unwrap();
        assert_eq!(
            (r.revision.hash, r.data.expose().as_slice()),
            (r1.hash, b"estado uno".as_slice())
        );

        let r2 = s.commit(&n, Some(&r1), b"dos", &[], &keep(&[])).unwrap();
        assert!(s.piece(&n, "a1", &r2).is_err(), "se borró");
        // Quien leyó la versión anterior no puede pisar la nueva.
        for old in [Some(&r1), None] {
            assert!(matches!(
                s.commit(&n, old, b"tres", &[], &keep(&[])),
                Err(Error::ChangedElsewhere)
            ));
        }
        s.remove(&n, &r2).unwrap();
        assert!(s.load(&n).unwrap().is_none());
    }

    /// Corte al renovar la clave cuando `keystore.json` ya es el nuevo y las
    /// conversaciones aún no están en su sitio: se termina al abrirlas.
    #[test]
    fn an_interrupted_renewal_is_finished_later() {
        let dir = tempdir().unwrap();
        let old = store(dir.path());
        let n = old.name_for(b"ana");
        old.commit(&n, None, b"uno", &[piece("a", b"1")], &keep(&["a"]))
            .unwrap();
        let (mensajes, before) = (dir.path().join(MESSAGES_DIR), dir.path().join("antes"));
        std::fs::create_dir(&before).unwrap();
        for f in old.file_names().unwrap() {
            std::fs::copy(mensajes.join(&f), before.join(&f)).unwrap();
        }

        let cred = credential("una-credencial-larga");
        let mut ks = Keystore::open(dir.path()).unwrap();
        let access = ks.unlock_account("admin", &cred).unwrap();
        let label = |_: &[u8]| Some(b"ana".to_vec());
        assert_eq!(
            ks.renew_master(&access, crate::AccessChange::none(&cred), &label)
                .unwrap(),
            crate::Renewal::Renewed
        );
        let new = store(dir.path());
        assert!(new.load(&n).unwrap().is_none(), "nombre nuevo");

        // Se vuelve a como estaba justo antes de colocar las conversaciones.
        std::fs::remove_dir_all(&mensajes).unwrap();
        std::fs::rename(&before, &mensajes).unwrap();
        old.stage_renewal(&new, &label).unwrap();
        assert!(dir.path().join(STAGED_DIR).join(STAGED_MARK).exists());

        let s = store(dir.path());
        assert!(!dir.path().join(STAGED_DIR).exists());
        let r = s.load(&s.name_for(b"ana")).unwrap().unwrap();
        assert_eq!(r.data.expose().as_slice(), b"uno");
        let p = s.piece(&s.name_for(b"ana"), "a", &r.revision).unwrap();
        assert_eq!(p.expose().as_slice(), b"1");
        assert_eq!(s.load_all().unwrap().0.len(), 1);
        // Con la clave antigua ya no se abre ni se escribe nada.
        assert!(old.commit(&n, None, b"x", &[], &keep(&[])).is_err());
    }

    #[test]
    fn an_interrupted_write_leaves_the_previous_state() {
        let dir = tempdir().unwrap();
        let s = store(dir.path());
        let n = s.name_for(b"x");
        let r = s
            .commit(&n, None, b"uno", &[piece("a", b"1")], &keep(&["a"]))
            .unwrap();
        // Corte después de escribir la pieza nueva y antes del estado.
        s.write(&Secret::new([1; 32]), &piece_file(&n, "b"), b"2")
            .unwrap();
        std::fs::write(s.dir.join(".crypton-corte.tmp"), b"resto").unwrap();
        let now = s.load(&n).unwrap().unwrap();
        assert_eq!(
            (now.revision.hash, now.data.expose().as_slice()),
            (r.hash, b"uno".as_slice())
        );
        let r = s.commit(&n, Some(&r), b"dos", &[], &keep(&["a"])).unwrap();
        assert!(s.piece(&n, "b", &r).is_err());
        assert_eq!(s.piece(&n, "a", &r).unwrap().expose(), b"1");
        assert_eq!(s.file_names().unwrap().len(), 2);
    }

    /// Si el archivo no se puede borrar, tampoco se puede leer.
    #[test]
    fn a_piece_dies_with_its_key() {
        let dir = tempdir().unwrap();
        let s = store(dir.path());
        let n = s.name_for(b"x");
        let r1 = s
            .commit(&n, None, b"uno", &[piece("a", b"1")], &keep(&["a"]))
            .unwrap();
        let path = s.dir.join(piece_file(&n, "a"));
        let raw = std::fs::read(&path).unwrap();
        let r2 = s.commit(&n, Some(&r1), b"dos", &[], &keep(&[])).unwrap();
        assert!(!path.exists());
        // Como si no se hubiera podido borrar.
        std::fs::write(&path, &raw).unwrap();
        assert!(s.piece(&n, "a", &r2).is_err());
        let r2 = s.load(&n).unwrap().unwrap().revision;
        assert!(s.piece(&n, "a", &r2).is_err());
        assert!(MessageStore::unseal(&s.key, &piece_file(&n, "a"), &raw).is_err());
        s.commit(&n, Some(&r2), b"tres", &[], &keep(&[])).unwrap();
        assert!(!path.exists(), "se borra en el cambio siguiente");
    }

    /// Un archivo abierto por otro programa no hace fallar el cambio.
    #[cfg(windows)]
    #[test]
    fn a_locked_piece_is_removed_later() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempdir().unwrap();
        let s = store(dir.path());
        let n = s.name_for(b"x");
        let r = s
            .commit(&n, None, b"uno", &[piece("a", b"1")], &keep(&["a"]))
            .unwrap();
        let path = s.dir.join(piece_file(&n, "a"));
        let antivirus = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&path)
            .unwrap();
        let r = s.commit(&n, Some(&r), b"dos", &[], &keep(&[])).unwrap();
        assert!(path.exists());
        drop(antivirus);
        s.commit(&n, Some(&r), b"tres", &[], &keep(&[])).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn tampering_and_swapping_files_is_detected() {
        let dir = tempdir().unwrap();
        let s = store(dir.path());
        let (a, b) = (s.name_for(b"a"), s.name_for(b"b"));
        for n in [&a, &b] {
            s.commit(n, None, n.as_bytes(), &[], &keep(&[])).unwrap();
        }
        let path = |n: &str| s.dir.join(format!("{n}.conv"));
        std::fs::copy(path(&a), path(&b)).unwrap();
        let (good, damaged) = s.load_all().unwrap();
        assert_eq!((good.len(), damaged.len()), (1, 1));
        let mut raw = std::fs::read(path(&a)).unwrap();
        *raw.last_mut().unwrap() ^= 1;
        std::fs::write(path(&a), &raw).unwrap();
        std::fs::write(path(&b), b"CRPL").unwrap();
        assert_eq!(s.load_all().unwrap().1.len(), 2);
    }

    #[test]
    fn damaged_files_are_reported_never_a_crash() {
        let dir = tempdir().unwrap();
        let s = store(dir.path());
        assert_eq!(format!("{s:?}"), "MessageStore([REDACTED])");
        let good = MessageStore::seal(&s.key, "f", b"x").unwrap();
        assert_eq!(
            MessageStore::unseal(&s.key, "f", &good).unwrap().expose(),
            b"x"
        );
        for len in 0..good.len() {
            let r = MessageStore::unseal(&s.key, "f", &good[..len]);
            assert!(matches!(r, Err(Error::Corrupt(_))), "{len}");
        }
        // La marca del formato no va sellada: se comprueba aparte.
        for i in 0..MAGIC.len() {
            let mut b = good.clone();
            b[i] ^= 1;
            assert!(MessageStore::unseal(&s.key, "f", &b).is_err(), "{i}");
        }
        // Que no se pueda leer la carpeta no es que no haya conversaciones.
        std::fs::write(&s.dir, b"no es una carpeta").unwrap();
        assert!(matches!(s.load_all(), Err(Error::Io(_))));
    }

    #[test]
    fn piece_names_are_checked() {
        let dir = tempdir().unwrap();
        let s = store(dir.path());
        let n = s.name_for(b"x");
        let long = "a".repeat(65);
        for bad in ["", "A", "a/b", "..", "a-b", "ñ", long.as_str()] {
            let r = s.commit(&n, None, b"e", &[piece(bad, b"1")], &keep(&[bad]));
            assert!(matches!(r, Err(Error::Crypto(_))), "{bad:?}");
        }
        // Nueva, pero no nombrada entre las que quedan; y al revés.
        let r = s.commit(&n, None, b"e", &[piece("a", b"1")], &keep(&["b"]));
        assert!(matches!(r, Err(Error::Crypto(_))));
        let r = s.commit(&n, None, b"e", &[], &keep(&["b"]));
        assert!(matches!(r, Err(Error::Crypto(_))));
        assert!(s.load(&n).unwrap().is_none());
        let longest = "9".repeat(64);
        let r = s
            .commit(&n, None, b"e", &[piece(&longest, b"1")], &keep(&[&longest]))
            .unwrap();
        assert_eq!(s.piece(&n, &longest, &r).unwrap().expose(), b"1");
    }

    /// Si el búfer creciera, quedaría en memoria una copia de las claves que
    /// nadie borra.
    #[test]
    fn the_state_is_encoded_without_reallocating() {
        let keys = ["a", "bcd", "efghi"]
            .map(|id| (id.to_owned(), Secret::new([7; 32])))
            .into();
        let out = encode_state(&keys, b"estado");
        assert_eq!(out.expose().len(), 4 + 3 + 9 + 3 * 32 + 6);
        assert_eq!(out.expose().capacity(), out.expose().len());
        let (back, state) = decode_state(out.expose()).unwrap();
        assert_eq!((back.len(), state), (3, &b"estado"[..]));
    }

    #[test]
    fn removing_a_file_retries_only_for_a_moment() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("x");
        remove(&path).unwrap();
        // Una carpeta no se puede borrar así: se acaba devolviendo el error.
        std::fs::create_dir(&path).unwrap();
        assert!(matches!(remove(&path), Err(Error::Io(_))));
    }

    #[cfg(windows)]
    #[test]
    fn removing_a_file_waits_for_the_antivirus() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempdir().unwrap();
        let path = dir.path().join("x");
        std::fs::write(&path, b"x").unwrap();
        let busy = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&path)
            .unwrap();
        let other = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(30));
            drop(busy);
        });
        remove(&path).unwrap();
        other.join().unwrap();
        assert!(!path.exists());
    }
}
