//! Cifrado y descifrado en streaming de contenedores CRP.

use std::io::{Read, Write};

use crypton_crypto::aead::{self, AeadKey, NONCE_LEN, TAG_LEN};
use crypton_crypto::ed25519::{self, Ed25519Key};
use crypton_crypto::hash::Sha256Stream;
use crypton_crypto::x25519::{X25519Key, X25519Secret};
use crypton_crypto::xwing::{self, XWingKey, XWingSecret};
use crypton_crypto::{
    hash, kdf, rng, suite_name, SUITE_X25519_HKDF_SHA256_CHACHA20POLY1305 as SUITE_1,
    SUITE_XWING_HKDF_SHA256_CHACHA20POLY1305 as SUITE_2,
};
use crypton_types::{Error, Fingerprint, Result, Secret};
use zeroize::Zeroize;

use crate::header::{
    Header, RecipientEntry, ENTRY_X25519, ENTRY_XWING, MAX_BLOCK_SIZE, MAX_RECIPIENTS,
    MIN_BLOCK_SIZE, MIN_BLOCK_SIZE_V0, TRAILER_LEN, VERSION, VERSION_V0,
};
use crate::io::{ChunkReader, DigestWriter, TailReader};

/// Etiquetas de dominio: cada clave derivada y la firma usan la suya.
struct Labels {
    wrap: &'static [u8],
    header: &'static [u8],
    blocks: &'static [u8],
    signer: &'static [u8],
    trailer: &'static [u8],
    signature: &'static [u8],
}

/// CRP 1.x: llevan la suite, no la versión del formato.
const LABELS_SUITE_1: Labels = Labels {
    wrap: b"CRYPTON/CRP/suite-0001/wrap",
    header: b"CRYPTON/CRP/suite-0001/header",
    blocks: b"CRYPTON/CRP/suite-0001/blocks",
    signer: b"CRYPTON/CRP/suite-0001/signer",
    trailer: b"CRYPTON/CRP/suite-0001/trailer",
    signature: b"CRYPTON/CRP/suite-0001/signature",
};

const LABELS_SUITE_2: Labels = Labels {
    wrap: b"CRYPTON/CRP/suite-0002/wrap",
    header: b"CRYPTON/CRP/suite-0002/header",
    blocks: b"CRYPTON/CRP/suite-0002/blocks",
    signer: b"CRYPTON/CRP/suite-0002/signer",
    trailer: b"CRYPTON/CRP/suite-0002/trailer",
    signature: b"CRYPTON/CRP/suite-0002/signature",
};

const LABELS_V0: Labels = Labels {
    wrap: b"CRYPTON/CRP/v0.1/wrap",
    header: b"CRYPTON/CRP/v0.1/header",
    blocks: b"CRYPTON/CRP/v0.1/blocks",
    signer: b"CRYPTON/CRP/v0.2/signer",
    trailer: b"CRYPTON/CRP/v0.2/trailer",
    signature: b"CRYPTON/CRP/v0.2/signature",
};

/// Menor número de entradas cuando se oculta el número de destinatarios.
const MIN_PADDED_ENTRIES: usize = 4;

/// Clave pública de un destinatario.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientKey {
    pub fingerprint: Fingerprint,
    pub x25519_public: [u8; 32],
    /// Necesaria para la suite híbrida; las identidades v0 no la tienen.
    pub xwing_public: Option<Box<[u8; xwing::PUBLIC_LEN]>>,
}

/// Clave privada con la que se intenta abrir un contenedor.
#[derive(Debug)]
pub struct DecryptionKey<'a> {
    pub fingerprint: Fingerprint,
    pub secret: &'a dyn X25519Key,
    /// Clave de la suite híbrida, si la identidad la tiene.
    pub xwing: Option<&'a dyn XWingKey>,
}

/// Claves del remitente para firmar un contenedor (CU-02).
#[derive(Debug, Clone, Copy)]
pub struct Signer<'a> {
    /// Clave pública X25519 de la identidad firmante (necesaria para que el
    /// destinatario calcule su huella).
    pub x25519_public: [u8; 32],
    /// SHA-256 de su clave pública X-Wing, que también cubre la huella.
    pub xwing_digest: Option<[u8; 32]>,
    pub ed25519: &'a dyn Ed25519Key,
}

/// Claves públicas del remitente de un contenedor firmado, ya verificadas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignerPublic {
    pub x25519_public: [u8; 32],
    pub ed25519_public: [u8; 32],
    /// SHA-256 de su clave X-Wing; `None` si es una identidad v0.
    pub xwing_digest: Option<[u8; 32]>,
}

/// Formato en el que se escribe un contenedor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WriteFormat {
    #[default]
    V1,
    /// CRP 1.0 con la suite híbrida `0x0002` (X-Wing). Experimental.
    V1Hybrid,
    /// CRP 0.1/0.2. Solo para las pruebas de compatibilidad: revela a quién va
    /// dirigido el contenedor.
    LegacyV0,
}

#[derive(Debug, Clone, Copy)]
pub struct EncryptOptions<'a> {
    pub block_size: u32,
    /// Si está presente, el contenedor se firma.
    pub signer: Option<Signer<'a>>,
    /// Añade entradas falsas hasta la siguiente potencia de dos (mínimo 4)
    /// para no revelar cuántos destinatarios hay.
    pub hide_recipient_count: bool,
    pub format: WriteFormat,
}

impl Default for EncryptOptions<'_> {
    fn default() -> Self {
        Self {
            block_size: 64 * 1024,
            signer: None,
            hide_recipient_count: false,
            format: WriteFormat::V1,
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
    /// Entradas de destinatario. En CRP 1.0 puede haber entradas falsas: es
    /// el máximo de destinatarios, no el número exacto.
    pub recipient_entries: usize,
    /// Las entradas no dicen para quién son (CRP 1.0).
    pub anonymous: bool,
    /// Referencias de destinatario; solo existen en CRP 0.x.
    pub recipient_refs: Vec<[u8; Fingerprint::SHORT_LEN]>,
    /// Lleva firma. El remitente va cifrado: solo los destinatarios lo ven.
    pub signed: bool,
}

struct ContainerKeys {
    header: Secret<[u8; 32]>,
    blocks: Secret<[u8; 32]>,
}

fn derive_keys(cek: &[u8; 32], salt: &[u8; 16], labels: &Labels) -> ContainerKeys {
    ContainerKeys {
        header: kdf::hkdf_sha256(cek, salt, labels.header),
        blocks: kdf::hkdf_sha256(cek, salt, labels.blocks),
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

/// Datos asociados de la CEK envuelta: ligan la entrada a su tipo (1.0) o a la
/// referencia del destinatario (0.x), y a la clave efímera.
fn wrap_aad(key_ref: Option<&[u8; 16]>, ephemeral: &[u8; 32]) -> Vec<u8> {
    let mut aad = match key_ref {
        Some(r) => r.to_vec(),
        None => ENTRY_X25519.to_be_bytes().to_vec(),
    };
    aad.extend_from_slice(ephemeral);
    aad
}

fn wrap_key(
    shared: &[u8; 32],
    ephemeral: &[u8; 32],
    recipient: &[u8; 32],
    info: &[u8],
) -> Secret<[u8; 32]> {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(ephemeral);
    salt[32..].copy_from_slice(recipient);
    kdf::hkdf_sha256(shared, &salt, info)
}

/// Encapsula la CEK para un destinatario (estilo HPKE base: X25519 efímero +
/// HKDF + AEAD). La clave efímera es única por entrada, por lo que el nonce
/// fijo no se repite nunca con la misma clave.
fn wrap_cek(
    cek: &[u8; 32],
    recipient: &[u8; 32],
    key_ref: Option<[u8; 16]>,
) -> Result<RecipientEntry> {
    let labels = if key_ref.is_some() {
        &LABELS_V0
    } else {
        &LABELS_SUITE_1
    };
    let eph = X25519Secret::generate();
    let ephemeral_public = eph.public_key();
    let shared = eph.agree(recipient)?;
    let key = wrap_key(shared.expose(), &ephemeral_public, recipient, labels.wrap);
    let wrapped_cek = aead::seal(
        key.expose(),
        &[0u8; NONCE_LEN],
        &wrap_aad(key_ref.as_ref(), &ephemeral_public),
        cek,
    )?
    .try_into()
    .map_err(|_| Error::Crypto("longitud de CEK envuelta"))?;
    Ok(match key_ref {
        Some(key_ref) => RecipientEntry::Referenced {
            key_ref,
            ephemeral_public,
            wrapped_cek,
        },
        None => RecipientEntry::Anonymous {
            ephemeral_public,
            wrapped_cek,
        },
    })
}

/// Encapsula la CEK con X-Wing (suite híbrida). La clave de envoltura es única
/// por entrada, como en [`wrap_cek`].
fn wrap_cek_hybrid(cek: &[u8; 32], recipient: &[u8; xwing::PUBLIC_LEN]) -> Result<RecipientEntry> {
    let (ciphertext, shared) = xwing::encapsulate(recipient)?;
    let key = hybrid_wrap_key(shared.expose(), &ciphertext, recipient);
    let wrapped_cek = aead::seal(
        key.expose(),
        &[0u8; NONCE_LEN],
        &hybrid_wrap_aad(&ciphertext),
        cek,
    )?
    .try_into()
    .map_err(|_| Error::Crypto("longitud de CEK envuelta"))?;
    Ok(RecipientEntry::Hybrid {
        ciphertext: Box::new(ciphertext),
        wrapped_cek,
    })
}

fn hybrid_wrap_key(
    shared: &[u8; 32],
    ciphertext: &[u8; xwing::CIPHERTEXT_LEN],
    recipient: &[u8; xwing::PUBLIC_LEN],
) -> Secret<[u8; 32]> {
    let salt = hash::sha256_parts(&[ciphertext, recipient]);
    kdf::hkdf_sha256(shared, &salt, LABELS_SUITE_2.wrap)
}

fn hybrid_wrap_aad(ciphertext: &[u8; xwing::CIPHERTEXT_LEN]) -> Vec<u8> {
    [&ENTRY_XWING.to_be_bytes()[..], ciphertext].concat()
}

/// Entrada falsa: se construye igual que una real, pero con una clave
/// aleatoria para un destinatario que se descarta. Rellenar con bytes al azar
/// se podría distinguir, porque no toda cadena de 32 B es una clave X25519.
fn decoy_entry(hybrid: bool) -> Result<RecipientEntry> {
    let random = Secret::new(rng::random_array::<32>()?);
    if hybrid {
        return wrap_cek_hybrid(random.expose(), &XWingSecret::generate().public_key());
    }
    let nobody = X25519Secret::generate().public_key();
    wrap_cek(random.expose(), &nobody, None)
}

/// Baraja las entradas: su orden no debe decir nada (p. ej. que el remitente
/// se incluya siempre el primero).
fn shuffle<T>(items: &mut [T]) -> Result<()> {
    for i in (1..items.len()).rev() {
        // El sesgo de módulo es despreciable: 64 bits frente a un máximo de 64.
        let r = u64::from_be_bytes(rng::random_array::<8>()?);
        items.swap(i, (r % (i as u64 + 1)) as usize);
    }
    Ok(())
}

/// Un fallo criptográfico significa «no es para esta clave». Uno del token, no:
/// hay que contarlo, o parecería que no se es destinatario.
fn not_ours<T>(r: Result<T>) -> Result<Option<T>> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(e @ Error::Token(_)) => Err(e),
        Err(_) => Ok(None),
    }
}

/// Intenta abrir una entrada con una identidad. `None` si no es para ella;
/// error solo si falló el token que guarda su clave.
fn unwrap_cek(e: &RecipientEntry, key: &DecryptionKey<'_>) -> Result<Option<Secret<[u8; 32]>>> {
    let (key_ref, ephemeral, wrapped, labels) = match e {
        RecipientEntry::Anonymous {
            ephemeral_public,
            wrapped_cek,
        } => (None, ephemeral_public, wrapped_cek, &LABELS_SUITE_1),
        RecipientEntry::Referenced {
            key_ref,
            ephemeral_public,
            wrapped_cek,
        } => {
            if *key_ref != key.fingerprint.short() {
                return Ok(None);
            }
            (Some(key_ref), ephemeral_public, wrapped_cek, &LABELS_V0)
        }
        RecipientEntry::Hybrid {
            ciphertext,
            wrapped_cek,
        } => {
            // ML-KEM no avisa si el cifrado no era para esta clave: lo dice la
            // etiqueta de la CEK envuelta.
            let Some(sk) = key.xwing else {
                return Ok(None);
            };
            let Some(shared) = not_ours(sk.decapsulate(ciphertext))? else {
                return Ok(None);
            };
            let wk = hybrid_wrap_key(shared.expose(), ciphertext, &sk.public_key());
            return Ok(open_cek(&wk, &hybrid_wrap_aad(ciphertext), wrapped_cek));
        }
        RecipientEntry::Unknown { .. } => return Ok(None),
    };
    let own_pub = key.secret.public_key();
    let Some(shared) = not_ours(key.secret.agree(ephemeral))? else {
        return Ok(None);
    };
    let wk = wrap_key(shared.expose(), ephemeral, &own_pub, labels.wrap);
    Ok(open_cek(&wk, &wrap_aad(key_ref, ephemeral), wrapped))
}

fn open_cek(key: &Secret<[u8; 32]>, aad: &[u8], wrapped: &[u8; 48]) -> Option<Secret<[u8; 32]>> {
    let mut pt = aead::open(key.expose(), &[0u8; NONCE_LEN], aad, wrapped).ok()?;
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
    let legacy = opts.format == WriteFormat::LegacyV0;
    let hybrid = opts.format == WriteFormat::V1Hybrid;
    let (version, suite, min_block, labels) = match opts.format {
        WriteFormat::V1 => (VERSION, SUITE_1, MIN_BLOCK_SIZE, &LABELS_SUITE_1),
        WriteFormat::V1Hybrid => (VERSION, SUITE_2, MIN_BLOCK_SIZE, &LABELS_SUITE_2),
        WriteFormat::LegacyV0 => (VERSION_V0, SUITE_1, MIN_BLOCK_SIZE_V0, &LABELS_V0),
    };
    if legacy && opts.signer.is_some_and(|s| s.xwing_digest.is_some()) {
        return Err(Error::Policy(
            "CRP 0.2 no admite firmantes con clave X-Wing".into(),
        ));
    }
    if !(min_block..=MAX_BLOCK_SIZE).contains(&opts.block_size) {
        return Err(Error::Policy("tamaño de bloque fuera de política".into()));
    }

    let cek = Secret::new(rng::random_array::<32>()?);
    let salt = rng::random_array::<16>()?;
    let mut entries = recipients
        .iter()
        .map(|r| {
            if hybrid {
                // Nunca se degrada a la suite clásica: todos o ninguno.
                let pk = r.xwing_public.as_deref().ok_or_else(|| {
                    Error::Policy(format!(
                        "el destinatario {} no tiene clave post-cuántica",
                        r.fingerprint.display_short()
                    ))
                })?;
                return wrap_cek_hybrid(cek.expose(), pk);
            }
            wrap_cek(
                cek.expose(),
                &r.x25519_public,
                legacy.then(|| r.fingerprint.short()),
            )
        })
        .collect::<Result<Vec<_>>>()?;
    if !legacy {
        if opts.hide_recipient_count {
            let target = entries.len().next_power_of_two().max(MIN_PADDED_ENTRIES);
            while entries.len() < target {
                entries.push(decoy_entry(hybrid)?);
            }
        }
        shuffle(&mut entries)?;
    }

    let mut header = Header::new(version, suite, entries, salt, opts.block_size);
    let keys = derive_keys(cek.expose(), &salt, labels);
    if let Some(sg) = &opts.signer {
        let mut pk = [sg.x25519_public, sg.ed25519.public_key()].concat();
        if let Some(d) = &sg.xwing_digest {
            pk.extend_from_slice(d);
        }
        let key = kdf::hkdf_sha256(cek.expose(), &salt, labels.signer);
        header.set_signer_box(aead::seal(key.expose(), &[0u8; NONCE_LEN], &[], &pk)?);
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
        let sig = ed25519::sign_checked(sg.ed25519, &[labels.signature, &digest].concat())?;
        let key = kdf::hkdf_sha256(cek.expose(), &salt, labels.trailer);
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

/// Clave por clave y en su orden, para no usar un token si basta con una clave
/// anterior. Si falla un token, se prueban las demás antes de dar el error.
fn find_cek(
    entries: &[RecipientEntry],
    keys: &[DecryptionKey<'_>],
) -> Result<(Secret<[u8; 32]>, Fingerprint)> {
    let mut failed = None;
    for k in keys {
        for e in entries {
            match unwrap_cek(e, k) {
                Ok(Some(cek)) => return Ok((cek, k.fingerprint)),
                Ok(None) => {}
                Err(err) => {
                    failed.get_or_insert(err);
                    break;
                }
            }
        }
    }
    Err(failed.unwrap_or(Error::NotRecipient))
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
    let labels = match (header.is_v0(), header.suite) {
        (true, _) => &LABELS_V0,
        (false, SUITE_2) => &LABELS_SUITE_2,
        (false, _) => &LABELS_SUITE_1,
    };

    // Las entradas de CRP 1.0 no dicen para quién son: se prueba cada una con
    // cada identidad propia (como mucho 64 entradas).
    let (cek, recipient) = find_cek(&header.recipients, keys)?;

    let ck = derive_keys(cek.expose(), &header.salt, labels);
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
            let key = kdf::hkdf_sha256(cek.expose(), &header.salt, labels.signer);
            let mut pk = aead::open(key.expose(), &[0u8; NONCE_LEN], &[], sb)?;
            // 64 o 96 B: la cabecera ya comprobó la longitud del cifrado.
            let part = |i: usize| -> Option<[u8; 32]> { pk.get(i..i + 32)?.try_into().ok() };
            let parsed = SignerPublic {
                x25519_public: part(0).ok_or(Error::IntegrityFailure)?,
                ed25519_public: part(32).ok_or(Error::IntegrityFailure)?,
                xwing_digest: part(64),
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
            // CRP 1.0: un bloque final vacío solo es válido si es el único, para
            // que cada contenido tenga una sola división en bloques.
            if pt.is_empty() && index > 0 && !header.is_v0() {
                return Err(Error::IntegrityFailure);
            }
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
        let key = kdf::hkdf_sha256(cek.expose(), &header.salt, labels.trailer);
        let sig: [u8; 64] = aead::open(key.expose(), &[0u8; NONCE_LEN], &header.mac, &trailer)?
            .try_into()
            .map_err(|_| Error::IntegrityFailure)?;
        let digest = h.finalize();
        if !ed25519::verify(
            &sp.ed25519_public,
            &[labels.signature, &digest].concat(),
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
        recipient_entries: h.recipients.len(),
        anonymous: !h.is_v0(),
        recipient_refs: h
            .recipients
            .iter()
            .filter_map(|r| match r {
                RecipientEntry::Referenced { key_ref, .. } => Some(*key_ref),
                _ => None,
            })
            .collect(),
        signed: h.is_signed(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::Extension;

    /// Contenedor de una versión futura compatible: con una entrada de otro
    /// tipo y una extensión opcional que esta versión no conoce.
    fn future_container(critical: bool) -> (Vec<u8>, X25519Secret, Fingerprint) {
        let sk = X25519Secret::generate();
        let fp = Fingerprint::from_bytes([1; 32]);
        let cek = [5u8; 32];
        let salt = [6u8; 16];
        let entries = vec![
            RecipientEntry::Unknown {
                kind: 3,
                data: vec![0xaa; 1168],
            },
            wrap_cek(&cek, &sk.public_key(), None).unwrap(),
        ];
        let mut h = Header::new(VERSION, SUITE_1, entries, salt, MIN_BLOCK_SIZE);
        h.extensions.push(Extension {
            kind: if critical { 0x8abc } else { 0x0abc },
            value: b"futuro".to_vec(),
        });
        let ck = derive_keys(&cek, &salt, &LABELS_SUITE_1);
        h.mac = hash::hmac_sha256(ck.header.expose(), &h.authenticated_bytes());
        let mut out = h.to_bytes();
        let block = AeadKey::new(ck.blocks.expose())
            .seal(&block_nonce(0, true), &h.mac, b"hola")
            .unwrap();
        out.extend_from_slice(&block);
        (out, sk, fp)
    }

    fn open(ct: &[u8], sk: &X25519Secret, fp: Fingerprint) -> Result<Vec<u8>> {
        let mut out = vec![];
        let key = DecryptionKey {
            fingerprint: fp,
            secret: sk,
            xwing: None,
        };
        decrypt(ct, &mut out, &[key]).map(|_| out)
    }

    #[test]
    fn optional_novelties_are_ignored_but_authenticated() {
        let (ct, sk, fp) = future_container(false);
        assert_eq!(open(&ct, &sk, fp).unwrap(), b"hola");
        // Un bit de lo que no se entiende también está protegido.
        let i = ct.windows(6).position(|w| w == b"futuro").unwrap();
        for pos in [i, 100] {
            let mut m = ct.clone();
            m[pos] ^= 1;
            assert!(matches!(open(&m, &sk, fp), Err(Error::IntegrityFailure)));
        }
    }

    #[test]
    fn critical_novelties_are_rejected() {
        let (ct, sk, fp) = future_container(true);
        assert!(matches!(
            open(&ct, &sk, fp),
            Err(Error::UnsupportedExtension(0x8abc))
        ));
    }

    #[test]
    fn empty_last_block_is_only_valid_alone() {
        let sk = X25519Secret::generate();
        let fp = Fingerprint::from_bytes([1; 32]);
        let (cek, salt) = ([5u8; 32], [6u8; 16]);
        let entry = wrap_cek(&cek, &sk.public_key(), None).unwrap();
        let mut h = Header::new(VERSION, SUITE_1, vec![entry], salt, MIN_BLOCK_SIZE);
        let ck = derive_keys(&cek, &salt, &LABELS_SUITE_1);
        h.mac = hash::hmac_sha256(ck.header.expose(), &h.authenticated_bytes());
        let cipher = AeadKey::new(ck.blocks.expose());
        let full = vec![1u8; MIN_BLOCK_SIZE as usize];
        let build = |blocks: &[&[u8]]| {
            let mut out = h.to_bytes();
            for (i, b) in blocks.iter().enumerate() {
                let nonce = block_nonce(i as u64, i + 1 == blocks.len());
                out.extend_from_slice(&cipher.seal(&nonce, &h.mac, b).unwrap());
            }
            out
        };
        assert_eq!(open(&build(&[&[]]), &sk, fp).unwrap(), b"");
        assert_eq!(open(&build(&[&full]), &sk, fp).unwrap(), full);
        assert!(matches!(
            open(&build(&[&full, &[]]), &sk, fp),
            Err(Error::IntegrityFailure)
        ));
    }

    #[test]
    fn low_order_ephemeral_is_not_a_match() {
        let sk = X25519Secret::generate();
        let e = RecipientEntry::Anonymous {
            ephemeral_public: [0; 32],
            wrapped_cek: [0; 48],
        };
        let key = DecryptionKey {
            fingerprint: Fingerprint::from_bytes([1; 32]),
            secret: &sk,
            xwing: None,
        };
        assert!(unwrap_cek(&e, &key).unwrap().is_none());
    }

    /// Con dos destinatarios, cada uno sale primero la mitad de las veces: el
    /// orden no dice quién es el remitente.
    #[test]
    fn shuffling_two_entries_gives_both_orders() {
        let kept = (0..200)
            .filter(|_| {
                let mut v = [1, 2];
                shuffle(&mut v).unwrap();
                v == [1, 2]
            })
            .count();
        // Fuera de este margen, una vez de cada 10^13.
        assert!((47..=153).contains(&kept), "{kept}");
    }

    #[test]
    fn summaries_count_every_block() {
        let sk = X25519Secret::generate();
        let fp = Fingerprint::from_bytes([1; 32]);
        let data = vec![7u8; 2 * MIN_BLOCK_SIZE as usize + 5];
        let recipient = RecipientKey {
            fingerprint: fp,
            x25519_public: sk.public_key(),
            xwing_public: None,
        };
        let opts = EncryptOptions {
            block_size: MIN_BLOCK_SIZE,
            ..Default::default()
        };
        let mut ct = vec![];
        let e = encrypt(&data[..], &mut ct, &[recipient], &opts).unwrap();
        assert_eq!((e.plaintext_len, e.blocks), (data.len() as u64, 3));
        assert_eq!(e.container_len, ct.len() as u64);
        assert_eq!(e.container_sha256, hash::sha256(&ct));
        let key = DecryptionKey {
            fingerprint: fp,
            secret: &sk,
            xwing: None,
        };
        let d = decrypt(&ct[..], &mut vec![], &[key]).unwrap();
        assert_eq!((d.plaintext_len, d.blocks), (data.len() as u64, 3));
    }
}
