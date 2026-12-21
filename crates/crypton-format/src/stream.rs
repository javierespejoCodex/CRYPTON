//! Cifrado y descifrado en streaming de contenedores CRP.

use std::io::{Read, Write};

use crypton_crypto::aead::{self, AeadKey, NONCE_LEN, TAG_LEN};
use crypton_crypto::ed25519::{self, Ed25519Secret};
use crypton_crypto::hash::Sha256Stream;
use crypton_crypto::x25519::X25519Secret;
use crypton_crypto::{hash, kdf, rng, suite_name};
use crypton_types::{Error, Fingerprint, Result, Secret};
use zeroize::Zeroize;

use crate::header::{
    Header, RecipientEntry, MAX_BLOCK_SIZE, MAX_RECIPIENTS, MIN_BLOCK_SIZE, TRAILER_LEN,
};
use crate::io::{ChunkReader, DigestWriter, TailReader};

const INFO_WRAP: &[u8] = b"CRYPTON/CRP/v0.1/wrap";
const INFO_HEADER: &[u8] = b"CRYPTON/CRP/v0.1/header";
const INFO_BLOCKS: &[u8] = b"CRYPTON/CRP/v0.1/blocks";
const INFO_SIGNER: &[u8] = b"CRYPTON/CRP/v0.2/signer";
const INFO_TRAILER: &[u8] = b"CRYPTON/CRP/v0.2/trailer";
const DOMAIN_SIGNATURE: &[u8] = b"CRYPTON/CRP/v0.2/signature";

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

/// Claves del remitente para firmar un contenedor (CU-02).
#[derive(Debug, Clone, Copy)]
pub struct Signer<'a> {
    /// Clave pública X25519 de la identidad firmante (necesaria para que el
    /// destinatario calcule su huella).
    pub x25519_public: [u8; 32],
    pub ed25519: &'a Ed25519Secret,
}

/// Claves públicas del remitente de un contenedor firmado, ya verificadas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignerPublic {
    pub x25519_public: [u8; 32],
    pub ed25519_public: [u8; 32],
}

#[derive(Debug, Clone, Copy)]
pub struct EncryptOptions<'a> {
    pub block_size: u32,
    /// Si está presente, el contenedor se firma (CRP 0.2).
    pub signer: Option<Signer<'a>>,
}

impl Default for EncryptOptions<'_> {
    fn default() -> Self {
        Self {
            block_size: 64 * 1024,
            signer: None,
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
    /// Remitente cuya firma se ha verificado; `None` si el contenedor no está firmado.
    pub signer: Option<SignerPublic>,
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
    /// Lleva firma. El remitente va cifrado: solo los destinatarios lo ven.
    pub signed: bool,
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
    if let Some(sg) = &opts.signer {
        let mut pk = [0u8; 64];
        pk[..32].copy_from_slice(&sg.x25519_public);
        pk[32..].copy_from_slice(&sg.ed25519.public_key());
        let key = kdf::hkdf_sha256(cek.expose(), &salt, INFO_SIGNER);
        let sealed = aead::seal(key.expose(), &[0u8; NONCE_LEN], &[], &pk)?;
        header.set_signer_box(
            sealed
                .try_into()
                .map_err(|_| Error::Crypto("longitud del remitente cifrado"))?,
        );
    }
    header.mac = hash::hmac_sha256(keys.header.expose(), &header.authenticated_bytes());

    let mut out = DigestWriter::new(output);
    let header_bytes = header.to_bytes();
    out.write_all(&header_bytes)?;
    // Resumen de lo que cubre la firma; solo se calcula si se firma (SHA-256
    // por software es más lento que ChaCha20-Poly1305 en CPU sin extensiones SHA).
    let mut signed_content = opts.signer.as_ref().map(|_| {
        let mut h = Sha256Stream::new();
        h.update(&header_bytes);
        h
    });

    let cipher = AeadKey::new(keys.blocks.expose());
    let mut reader = ChunkReader::new(input, opts.block_size as usize);
    let mut index: u64 = 0;
    let mut plaintext_len: u64 = 0;
    loop {
        let (chunk, last) = reader.next_chunk()?;
        let ct = cipher.seal(&block_nonce(index, last), &header.mac, chunk)?;
        out.write_all(&ct)?;
        if let Some(h) = signed_content.as_mut() {
            h.update(&ct);
        }
        plaintext_len += chunk.len() as u64;
        index += 1;
        if last {
            break;
        }
    }
    if let (Some(sg), Some(h)) = (&opts.signer, signed_content) {
        let digest = h.finalize();
        let sig = sg.ed25519.sign(&[DOMAIN_SIGNATURE, &digest].concat());
        let key = kdf::hkdf_sha256(cek.expose(), &salt, INFO_TRAILER);
        let trailer = aead::seal(key.expose(), &[0u8; NONCE_LEN], &header.mac, &sig)?;
        debug_assert_eq!(trailer.len(), TRAILER_LEN);
        out.write_all(&trailer)?;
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

    // Remitente (solo legible por los destinatarios).
    let signer = match &header.signer_box {
        Some(sb) => {
            let key = kdf::hkdf_sha256(cek.expose(), &header.salt, INFO_SIGNER);
            let mut pk = aead::open(key.expose(), &[0u8; NONCE_LEN], &[], sb)?;
            let parsed = SignerPublic {
                x25519_public: pk[..32].try_into().map_err(|_| Error::IntegrityFailure)?,
                ed25519_public: pk[32..64].try_into().map_err(|_| Error::IntegrityFailure)?,
            };
            pk.zeroize();
            Some(parsed)
        }
        None => None,
    };

    let mut tail = TailReader::new(input, if signer.is_some() { TRAILER_LEN } else { 0 });
    let mut signed_content = signer.map(|_| {
        let mut h = Sha256Stream::new();
        h.update(&header.to_bytes());
        h
    });

    let cipher = AeadKey::new(ck.blocks.expose());
    let mut index: u64 = 0;
    let mut plaintext_len: u64 = 0;
    {
        let mut reader = ChunkReader::new(&mut tail, header.block_size as usize + TAG_LEN);
        loop {
            let (chunk, last) = reader.next_chunk()?;
            if chunk.len() < TAG_LEN {
                return Err(Error::IntegrityFailure);
            }
            if let Some(h) = signed_content.as_mut() {
                h.update(chunk);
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
    }

    // La firma se comprueba antes de dar el contenido por válido (CU-03 paso 6).
    if let (Some(sp), Some(h)) = (&signer, signed_content) {
        let trailer = tail.into_tail();
        if trailer.len() != TRAILER_LEN {
            return Err(Error::IntegrityFailure);
        }
        let key = kdf::hkdf_sha256(cek.expose(), &header.salt, INFO_TRAILER);
        let sig: [u8; 64] = aead::open(key.expose(), &[0u8; NONCE_LEN], &header.mac, &trailer)?
            .try_into()
            .map_err(|_| Error::IntegrityFailure)?;
        let digest = h.finalize();
        if !ed25519::verify(
            &sp.ed25519_public,
            &[DOMAIN_SIGNATURE, &digest].concat(),
            &sig,
        ) {
            return Err(Error::IntegrityFailure);
        }
    }
    output.flush()?;
    Ok(DecryptSummary {
        plaintext_len,
        blocks: index,
        recipient,
        signer,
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
        signed: h.is_signed(),
    })
}
