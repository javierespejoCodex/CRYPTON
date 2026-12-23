//! Vectores de prueba conocidos (KAT) de las primitivas (RNF-04).
//! Fuentes: RFC 8439, RFC 5869, RFC 4231, FIPS 180-4, RFC 7748, RFC 8032, RFC 9106.

use crypton_crypto::{
    aead,
    ed25519::{self, Ed25519Key},
    hash, kdf, rng, suite_name,
    x25519::{self, X25519Key},
    xwing::{self, XWingKey},
    SUITE_X25519_HKDF_SHA256_CHACHA20POLY1305, SUITE_XWING_HKDF_SHA256_CHACHA20POLY1305,
};

fn h(s: &str) -> Vec<u8> {
    hex::decode(s.replace([' ', '\n'], "")).unwrap()
}

fn arr32(s: &str) -> [u8; 32] {
    h(s).try_into().unwrap()
}

#[test]
fn chacha20poly1305_rfc8439_2_8_2() {
    let key = arr32("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    let nonce: [u8; 12] = h("070000004041424344454647").try_into().unwrap();
    let aad = h("50515253c0c1c2c3c4c5c6c7");
    let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let expected = h(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6
                      3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36
                      92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc
                      3ff4def08e4b7a9de576d26586cec64b6116
                      1ae10b594f09e26a7e902ecbd0600691",
    );
    let ct = aead::seal(&key, &nonce, &aad, pt).unwrap();
    assert_eq!(ct, expected);
    assert_eq!(aead::open(&key, &nonce, &aad, &ct).unwrap(), pt);

    // Prueba negativa: un bit alterado o un AAD distinto invalidan el mensaje.
    let mut bad = ct.clone();
    bad[0] ^= 1;
    assert!(aead::open(&key, &nonce, &aad, &bad).is_err());
    assert!(aead::open(&key, &nonce, b"otro aad", &ct).is_err());
}

#[test]
fn hkdf_sha256_rfc5869_case1() {
    let ikm = [0x0bu8; 22];
    let salt = h("000102030405060708090a0b0c");
    let info = h("f0f1f2f3f4f5f6f7f8f9");
    let okm = kdf::hkdf_sha256(&ikm, &salt, &info);
    // Primeros 32 bytes del OKM de 42 bytes del RFC.
    assert_eq!(
        okm.expose(),
        &arr32("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf")
    );
}

#[test]
fn sha256_and_hmac() {
    assert_eq!(
        hash::sha256(b"abc"),
        arr32("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    // RFC 4231, caso 2.
    let tag = hash::hmac_sha256(b"Jefe", b"what do ya want for nothing?");
    assert_eq!(
        tag,
        arr32("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
    );
    assert!(hash::hmac_sha256_verify(
        b"Jefe",
        b"what do ya want for nothing?",
        &tag
    ));
    assert!(!hash::hmac_sha256_verify(
        b"Jefe",
        b"what do ya want for nothing!",
        &tag
    ));
}

#[test]
fn hashing_in_parts_gives_the_same_result() {
    let whole = hash::sha256(b"abc");
    assert_eq!(hash::sha256_parts(&[b"a", b"", b"bc"]), whole);
    let mut s = hash::Sha256Stream::new();
    s.update(b"ab");
    s.update(b"c");
    assert_eq!(s.finalize(), whole);
}

/// No mide la calidad del generador del sistema: avisa si deja de usarse.
#[test]
fn random_bytes_come_from_the_system() {
    let a = rng::random_array::<32>().unwrap();
    let b = rng::random_array::<32>().unwrap();
    assert_ne!(a, b);
    assert!([a, b].iter().all(|r| r.iter().any(|x| *x != r[0])));
}

/// El resto de CRYPTON usa las claves así, igual que las de un token.
#[test]
fn keys_behave_the_same_through_their_traits() {
    let x = x25519::X25519Secret::from_bytes([7; 32]);
    let peer = x25519::X25519Secret::generate().public_key();
    let k: &dyn X25519Key = &x;
    assert_eq!(k.public_key(), x.public_key());
    assert_eq!(
        k.agree(&peer).unwrap().expose(),
        x.agree(&peer).unwrap().expose()
    );
    assert_eq!(x.to_bytes().expose(), &[7; 32]);

    let e = ed25519::Ed25519Secret::from_bytes(&[8; 32]);
    let k: &dyn Ed25519Key = &e;
    assert_eq!(k.public_key(), e.public_key());
    assert_eq!(k.sign(b"m").unwrap(), e.sign(b"m"));
    assert_eq!(ed25519::sign_checked(k, b"m").unwrap(), e.sign(b"m"));
    assert_eq!(e.to_bytes().expose(), &[8; 32]);

    let w = xwing::XWingSecret::from_seed([9; 32]);
    let k: &dyn XWingKey = &w;
    assert_eq!(k.public_key(), w.public_key());
    let (ct, shared) = xwing::encapsulate(&w.public_key()).unwrap();
    assert_eq!(k.decapsulate(&ct).unwrap().expose(), shared.expose());
    assert_eq!(w.seed(), &[9; 32]);
    assert_eq!(
        xwing::public_digest(&w.public_key()),
        hash::sha256(&w.public_key())
    );
}

/// Un token averiado que firma mal: la firma no llega a salir.
#[test]
fn a_wrong_signature_is_not_delivered() {
    #[derive(Debug)]
    struct Broken(ed25519::Ed25519Secret);
    impl Ed25519Key for Broken {
        fn public_key(&self) -> [u8; 32] {
            self.0.public_key()
        }
        fn sign(&self, m: &[u8]) -> crypton_types::Result<[u8; ed25519::SIGNATURE_LEN]> {
            let mut s = self.0.sign(m);
            s[0] ^= 1;
            Ok(s)
        }
    }
    let k = Broken(ed25519::Ed25519Secret::generate());
    assert!(ed25519::sign_checked(&k, b"m").is_err());
}

#[test]
fn printing_a_key_never_shows_it() {
    let shown = [
        format!("{:?}", aead::AeadKey::new(&[7; 32])),
        format!("{:?}", x25519::X25519Secret::from_bytes([7; 32])),
        format!("{:?}", ed25519::Ed25519Secret::from_bytes(&[7; 32])),
        format!("{:?}", xwing::XWingSecret::from_seed([7; 32])),
    ];
    for s in shown {
        assert!(s.ends_with("([REDACTED])"), "{s}");
    }
}

#[test]
fn suites_are_named_by_what_they_use() {
    let classic = suite_name(SUITE_X25519_HKDF_SHA256_CHACHA20POLY1305).unwrap();
    assert!(classic.starts_with("X25519 +"), "{classic}");
    let hybrid = suite_name(SUITE_XWING_HKDF_SHA256_CHACHA20POLY1305).unwrap();
    assert!(hybrid.contains("ML-KEM-768"), "{hybrid}");
    assert_eq!(suite_name(0), None);
}

#[test]
fn x25519_rfc7748_6_1() {
    let alice = x25519::X25519Secret::from_bytes(arr32(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ));
    let bob = x25519::X25519Secret::from_bytes(arr32(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    ));
    assert_eq!(
        alice.public_key(),
        arr32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    );
    assert_eq!(
        bob.public_key(),
        arr32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    );
    let shared = arr32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    assert_eq!(alice.agree(&bob.public_key()).unwrap().expose(), &shared);
    assert_eq!(bob.agree(&alice.public_key()).unwrap().expose(), &shared);
}

#[test]
fn x25519_rejects_low_order_point() {
    let k = x25519::X25519Secret::generate();
    assert!(k.agree(&[0u8; 32]).is_err());
}

#[test]
fn ed25519_rfc8032_test1() {
    let sk = ed25519::Ed25519Secret::from_bytes(&arr32(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    ));
    let pk = arr32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    assert_eq!(sk.public_key(), pk);
    let sig = sk.sign(b"");
    let expected: [u8; 64] = h("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b").try_into().unwrap();
    assert_eq!(sig, expected);
    assert!(ed25519::verify(&pk, b"", &sig));
    assert!(!ed25519::verify(&pk, b"x", &sig));
}

#[test]
fn argon2id_rfc9106_reference_vector() {
    // Vector de la sección 5.3 de RFC 9106 (usa secreto y datos asociados, que
    // nuestro adaptador no expone): se comprueba la biblioteca subyacente.
    use argon2_ref::*;
    let params = ParamsBuilder::new()
        .m_cost(32)
        .t_cost(3)
        .p_cost(4)
        .data(AssociatedData::new(&[0x04; 12]).unwrap())
        .output_len(32)
        .build()
        .unwrap();
    let a =
        Argon2::new_with_secret(&[0x03; 8], Algorithm::Argon2id, Version::V0x13, params).unwrap();
    let mut out = [0u8; 32];
    a.hash_password_into(&[0x01; 32], &[0x02; 16], &mut out)
        .unwrap();
    assert_eq!(
        out,
        arr32("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")
    );
}

#[test]
fn argon2id_adapter_is_deterministic_and_salted() {
    let p = crypton_types::Profile::Minimal.argon2();
    let a = kdf::argon2id(b"credencial", b"0123456789abcdef", &p).unwrap();
    let b = kdf::argon2id(b"credencial", b"0123456789abcdef", &p).unwrap();
    let c = kdf::argon2id(b"credencial", b"fedcba9876543210", &p).unwrap();
    assert_eq!(a.expose(), b.expose());
    assert_ne!(a.expose(), c.expose());
}

mod argon2_ref {
    pub use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};
}
