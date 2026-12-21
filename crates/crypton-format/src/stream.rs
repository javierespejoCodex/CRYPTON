//! Cifrado y descifrado en streaming de contenedores CRP.

use std::io::{Read, Write};

use crypton_crypto::aead::{self, AeadKey, NONCE_LEN, TAG_LEN};
use crypton_crypto::x25519::X25519Secret;
use crypton_crypto::{hash, kdf, rng, suite_name};
use crypton_types::{Error, Fingerprint, Result, Secret};
use zeroize::Zeroize;

use crate::header::{Header, RecipientEntry, MAX_BLOCK_SIZE, MAX_RECIPIENTS, MIN_BLOCK_SIZE};
use crate::io::{ChunkReader, DigestWriter};

const INFO_WRAP: &[u8] = b"CRYPTON/CRP/v0.1/wrap";
const INFO_HEADER: &[u8] = b"CRYPTON/CRP/v0.1/header";
const INFO_BLOCKS: &[u8] = b"CRYPTON/CRP/v0.1/blocks";

/// Clave pública de un destinatario.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecipientKey {
    pub fingerprint: Fingerprint,
    pub x25519_public: [u8; 32],
}

/// Clave privada con la que se intenta abrir un contenedor.
#[derive(Debug)]
pub struct DecryptionKey<'a> {
    pub fingerprint: Fingerprint,
    pub secret: &'a X25519Secret,
}

#[derive(Debug, Clone, Copy)]
pub struct EncryptOptions {
    pub block_size: u32,
}

impl Default for EncryptOptions {
    fn default() -> Self {
        Self {
            block_size: 64 * 1024,
        }
    }
}

#[derive(Debug, Clone)]
pub struct EncryptSummary {
    pub plaintext_len: u64,
    pub container_len: u64,
    pub blocks: u64,
    /// SHA-256 del contenedor completo (huella mostrada al usuario).
    pub container_sha256: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct DecryptSummary {
    pub plaintext_len: u64,
    pub blocks: u64,
    pub recipient: Fingerprint,
}

/// Metadatos públicos de un contenedor (RF-05). No requieren claves.
#[derive(Debug, Clone)]
pub struct ContainerInfo {
    pub version: (u8, u8),
    pub suite: u16,
    pub suite_name: Option<&'static str>,
    pub flags: u16,
    pub header_len: usize,
    pub block_size: u32,
    pub recipient_refs: Vec<[u8; Fingerprint::SHORT_LEN]>,
}

struct ContainerKeys {
    header: Secret<[u8; 32]>,
    blocks: Secret<[u8; 32]>,
}

fn derive_keys(cek: &[u8; 32], salt: &[u8; 16]) -> ContainerKeys {
    ContainerKeys {
        header: kdf::hkdf_sha256(cek, salt, INFO_HEADER),
        blocks: kdf::hkdf_sha256(cek, salt, INFO_BLOCKS),
    }
}

/// Nonce de bloque: índice de 64 bits (big-endian) y marca de último bloque en
/// el byte final. Con una clave de bloques única por contenedor nunca se repite.
fn block_nonce(index: u64, last: bool) -> [u8; NONCE_LEN] {
    let mut n = [0u8; NONCE_LEN];
    n[..8].copy_from_slice(&index.to_be_bytes());
    n[NONCE_LEN - 1] = u8::from(last);
    n
}

fn wrap_aad(key_ref: &[u8; 16], ephemeral: &[u8; 32]) -> [u8; 48] {
    let mut aad = [0u8; 48];
    aad[..16].copy_from_slice(key_ref);
    aad[16..].copy_from_slice(ephemeral);
    aad
}

fn wrap_key(shared: &[u8; 32], ephemeral: &[u8; 32], recipient: &[u8; 32]) -> Secret<[u8; 32]> {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(ephemeral);
    salt[32..].copy_from_slice(recipient);
    kdf::hkdf_sha256(shared, &salt, INFO_WRAP)
}

/// Encapsula la CEK para un destinatario (estilo HPKE base: X25519 efímero +
/// HKDF + AEAD). La clave efímera es única por entrada, por lo que el nonce
/// fijo no se repite nunca con la misma clave.
fn wrap_cek(cek: &[u8; 32], r: &RecipientKey) -> Result<RecipientEntry> {
    let eph = X25519Secret::generate();
    let eph_pub = eph.public_key();
    let shared = eph.agree(&r.x25519_public)?;
    let key = wrap_key(shared.expose(), &eph_pub, &r.x25519_public);
    let key_ref = r.fingerprint.short();
    let ct = aead::seal(
        key.expose(),
        &[0u8; NONCE_LEN],
        &wrap_aad(&key_ref, &eph_pub),
        cek,
    )?;
    Ok(RecipientEntry {
        key_ref,
        ephemeral_public: eph_pub,
        wrapped_cek: ct
            .try_into()
            .map_err(|_| Error::Crypto("longitud de CEK envuelta"))?,
    })
}

fn unwrap_cek(e: &RecipientEntry, secret: &X25519Secret) -> Option<Secret<[u8; 32]>> {
    let own_pub = secret.public_key();
    let shared = secret.agree(&e.ephemeral_public).ok()?;
    let key = wrap_key(shared.expose(), &e.ephemeral_public, &own_pub);
    let mut pt = aead::open(
        key.expose(),
        &[0u8; NONCE_LEN],
        &wrap_aad(&e.key_ref, &e.ephemeral_public),
        &e.wrapped_cek,
    )
    .ok()?;
    let cek = Secret::new(<[u8; 32]>::try_from(pt.as_slice()).ok()?);
    pt.zeroize();
    Some(cek)
}

/// Cifra `input` para `recipients` y escribe el contenedor en `output`.
pub fn encrypt<R: Read, W: Write>(
    input: R,
    output: W,
    recipients: &[RecipientKey],
    opts: &EncryptOptions,
) -> Result<EncryptSummary> {
    if recipients.is_empty() {
        return Err(Error::Policy("se necesita al menos un destinatario".into()));
    }
    if recipients.len() > MAX_RECIPIENTS {
        return Err(Error::Policy(format!(
            "como máximo {MAX_RECIPIENTS} destinatarios"
        )));
    }
    for (i, r) in recipients.iter().enumerate() {
        if recipients[..i]
            .iter()
            .any(|o| o.fingerprint.short() == r.fingerprint.short())
        {
            return Err(Error::Policy("destinatario duplicado".into()));
        }
    }
    if !(MIN_BLOCK_SIZE..=MAX_BLOCK_SIZE).contains(&opts.block_size) {
        return Err(Error::Policy("tamaño de bloque fuera de política".into()));
    }

    let cek = Secret::new(rng::random_array::<32>()?);
    let salt = rng::random_array::<16>()?;
    let entries = recipients
        .iter()
        .map(|r| wrap_cek(cek.expose(), r))
        .collect::<Result<Vec<_>>>()?;

    let mut header = Header::new(entries, salt, opts.block_size);
    let keys = derive_keys(cek.expose(), &salt);
    header.mac = hash::hmac_sha256(keys.header.expose(), &header.authenticated_bytes());

    let mut out = DigestWriter::new(output);
    out.write_all(&header.to_bytes())?;

    let cipher = AeadKey::new(keys.blocks.expose());
    let mut reader = ChunkReader::new(input, opts.block_size as usize);
    let mut index: u64 = 0;
    let mut plaintext_len: u64 = 0;
    loop {
        let (chunk, last) = reader.next_chunk()?;
        let ct = cipher.seal(&block_nonce(index, last), &header.mac, chunk)?;
        out.write_all(&ct)?;
        plaintext_len += chunk.len() as u64;
        index += 1;
        if last {
            break;
        }
    }
    let (container_sha256, container_len) = out.finish()?;
    Ok(EncryptSummary {
        plaintext_len,
        container_len,
        blocks: index,
        container_sha256,
    })
}

/// Descifra un contenedor. Cada bloque se autentica antes de escribirse en
/// `output`; si cualquier verificación falla, devuelve error y lo ya escrito
/// NO debe considerarse válido: quien llama escribe en un temporal y lo
/// descarta (CU-03 5a, ver `crypton-storage`).
pub fn decrypt<R: Read, W: Write>(
    mut input: R,
    mut output: W,
    keys: &[DecryptionKey<'_>],
) -> Result<DecryptSummary> {
    let header = Header::read_from(&mut input)?;

    let mut found = None;
    'outer: for e in &header.recipients {
        for k in keys.iter().filter(|k| k.fingerprint.short() == e.key_ref) {
            if let Some(cek) = unwrap_cek(e, k.secret) {
                found = Some((cek, k.fingerprint));
                break 'outer;
            }
        }
    }
    let (cek, recipient) = found.ok_or(Error::NotRecipient)?;

    let ck = derive_keys(cek.expose(), &header.salt);
    if !hash::hmac_sha256_verify(
        ck.header.expose(),
        &header.authenticated_bytes(),
        &header.mac,
    ) {
        return Err(Error::IntegrityFailure);
    }

    let cipher = AeadKey::new(ck.blocks.expose());
    let mut reader = ChunkReader::new(input, header.block_size as usize + TAG_LEN);
    let mut index: u64 = 0;
    let mut plaintext_len: u64 = 0;
    loop {
        let (chunk, last) = reader.next_chunk()?;
        if chunk.len() < TAG_LEN {
            return Err(Error::IntegrityFailure);
        }
        let mut pt = cipher.open(&block_nonce(index, last), &header.mac, chunk)?;
        let res = output.write_all(&pt);
        plaintext_len += pt.len() as u64;
        pt.zeroize();
        res?;
        index = index.checked_add(1).ok_or(Error::IntegrityFailure)?;
        if last {
            break;
        }
    }
    output.flush()?;
    Ok(DecryptSummary {
        plaintext_len,
        blocks: index,
        recipient,
    })
}

/// Lee solo la cabecera y devuelve sus metadatos públicos, sin claves (RF-05).
/// Su autenticidad no puede comprobarse sin una clave de destinatario.
pub fn inspect<R: Read>(mut input: R) -> Result<ContainerInfo> {
    let h = Header::read_from(&mut input)?;
    Ok(ContainerInfo {
        version: h.version,
        suite: h.suite,
        suite_name: suite_name(h.suite),
        flags: h.flags,
        header_len: h.len(),
        block_size: h.block_size,
        recipient_refs: h.recipients.iter().map(|r| r.key_ref).collect(),
    })
}
