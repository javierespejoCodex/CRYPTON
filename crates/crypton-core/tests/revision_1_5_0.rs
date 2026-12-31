//! Fallos encontrados en la segunda revisión, sobre la 1.5.0. Cada prueba fallaba
//! antes de su arreglo.

use crypton_core::*;
use crypton_testkit::{credential, tempdir, TempDir};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

const C: &str = "una-credencial-larga";
const N: &str = "otra-credencial-nueva-2";

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let d = to.join(e.file_name());
        if e.path().is_dir() {
            copy_dir(&e.path(), &d)
        } else {
            fs::copy(e.path(), d).unwrap();
        }
    }
}

struct Env {
    dir: TempDir,
    ana: Crypton,
    blas: Crypton,
}

fn new(dir: &Path, name: &str) -> Crypton {
    let mut c = Crypton::init(&dir.join(name), Profile::Minimal, &credential(C)).unwrap();
    c.create_identity(&credential(C), name).unwrap();
    c
}

impl Env {
    fn new() -> Self {
        let dir = tempdir().unwrap();
        let (mut ana, mut blas) = (new(dir.path(), "Ana"), new(dir.path(), "Blas"));
        ana.import_contact(&credential(C), &blas.export_identity("Blas").unwrap())
            .unwrap();
        blas.import_contact(&credential(C), &ana.export_identity("Ana").unwrap())
            .unwrap();
        Self { dir, ana, blas }
    }

    /// Ana ya tiene una tarjeta de Blas.
    fn card() -> Self {
        let e = Self::new();
        e.blas
            .create_card(&credential(C), None, "Ana", &e.p("tarjeta"), false)
            .unwrap();
        rx(&e.ana, &e.p("tarjeta")).unwrap();
        e
    }

    fn p(&self, n: &str) -> PathBuf {
        self.dir.path().join(n)
    }

    /// Alguien con las claves de Blas la sustituye por otra suya.
    fn fake_change(&self) -> (Crypton, String) {
        copy_dir(&self.p("Blas"), &self.p("ladron"));
        let mut thief = Crypton::open(&self.p("ladron")).unwrap();
        let fp = thief.resolve("Blas").unwrap().fingerprint.to_hex();
        thief.rotate_identity(&credential(C), "Blas", None).unwrap();
        let change = thief.export_identity_change(&fp).unwrap();
        (thief, change)
    }

    /// Eva es una autoridad de Ana y conoce a Blas.
    fn authority(&mut self) -> Crypton {
        let mut eva = new(self.dir.path(), "Eva");
        eva.import_contact(&credential(C), &self.blas.export_identity("Blas").unwrap())
            .unwrap();
        self.ana
            .import_contact(&credential(C), &eva.export_identity("Eva").unwrap())
            .unwrap();
        self.ana
            .add_revocation_authority(&credential(C), "Eva")
            .unwrap();
        eva
    }

    /// Cambio de identidad de Blas que nombra como sucesora a Ana.
    fn change_to_ana(&self) -> String {
        let ks = crypton_keystore::Keystore::open(&self.p("Blas")).unwrap();
        let u = ks.unlock(&credential(C)).unwrap();
        let fp = ks.identities()[0].document.fingerprint().unwrap();
        let keys = ks.identity_keys(&u, &fp).unwrap();
        let ana = self.ana.resolve("Ana").unwrap().fingerprint;
        let rec = crypton_identity::RevocationRecord::issue_superseded_by(keys.as_ref(), &ana, 9)
            .unwrap();
        let doc: serde_json::Value =
            serde_json::from_str(&self.ana.export_identity("Ana").unwrap()).unwrap();
        serde_json::json!({
            "format": crypton_identity::CHANGE_FORMAT, "document": doc, "revocation": rec,
        })
        .to_string()
    }
}

fn draft(t: &str) -> MessageDraft {
    MessageDraft {
        text: Secret::new(t.into()),
        attachments: vec![],
    }
}

fn tx(c: &Crypton, to: &str, t: &str, out: &Path) -> Result<MessageReport> {
    c.send_message(&credential(C), None, to, draft(t), out, false)
}

fn rx(c: &Crypton, f: &Path) -> Result<MessageReceived> {
    c.receive_message(&credential(C), f)
}

fn active(c: &Crypton, name: &str) -> IdentitySummary {
    c.identities()
        .into_iter()
        .find(|i| i.trust.is_active() && i.name == name)
        .unwrap()
}

#[test]
fn a_contact_cannot_name_your_identity_as_its_successor() {
    let mut e = Env::card();
    let change = e.change_to_ana();
    let before = fs::read(e.p("Ana/contacts.json")).unwrap();
    assert!(matches!(
        e.ana.import_received(&credential(C), &change),
        Err(Error::Policy(_))
    ));
    // Tampoco como aviso dentro de un mensaje.
    e.ana
        .create_card(&credential(C), None, "Blas", &e.p("t2"), false)
        .unwrap();
    rx(&e.blas, &e.p("t2")).unwrap();
    e.blas
        .send_notice(&credential(C), None, "Ana", &change, &e.p("av"), false)
        .unwrap();
    let MessageReceived::Message { message, .. } = rx(&e.ana, &e.p("av")).unwrap() else {
        panic!()
    };
    assert!(e.ana.apply_notice(&credential(C), &message.id).is_err());
    assert_eq!(fs::read(e.p("Ana/contacts.json")).unwrap(), before);
    assert!(e.ana.resolve("Ana").unwrap().local);
    assert!(e.ana.resolve("Blas").unwrap().trust.is_active());
}

/// Un almacén que ya lo sufrió con una versión anterior vuelve a servir.
#[test]
fn a_keystore_with_its_own_identity_as_a_contact_is_rescued() {
    let e = Env::new();
    let path = e.p("Ana/contacts.json");
    let mut j: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let doc: serde_json::Value =
        serde_json::from_str(&e.ana.export_identity("Ana").unwrap()).unwrap();
    let mut own = j["contacts"][0].clone();
    own["document"] = doc;
    j["contacts"].as_array_mut().unwrap().push(own);
    fs::write(&path, j.to_string()).unwrap();
    let mut c = Crypton::open(&e.p("Ana")).unwrap();
    assert!(c.resolve("Ana").unwrap().local);
    c.set_contact_verified(&credential(C), "Blas", true, None)
        .unwrap();
    let j: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(j["contacts"].as_array().unwrap().len(), 1, "y se limpia");
}

#[test]
fn a_retirement_also_reaches_the_successor() {
    for via_list in [false, true] {
        let mut e = Env::new();
        e.ana
            .set_contact_verified(&credential(C), "Blas", true, None)
            .unwrap();
        let (_thief, change) = e.fake_change();
        let mut eva = e.authority();
        e.ana.import_received(&credential(C), &change).unwrap();
        assert!(active(&e.ana, "Blas").verified);
        let distrusted = if via_list {
            eva.revoke_contact(&credential(C), "Blas", RevocationReason::Retired)
                .unwrap();
            let list = eva.issue_revocation_list(&credential(C), "Eva").unwrap();
            let r = e.ana.import_revocation_list(&list).unwrap();
            assert_eq!(r.newly_revoked.len(), 1);
            r.distrusted
        } else {
            let rec = e
                .blas
                .revoke_identity(&credential(C), "Blas", RevocationReason::Retired)
                .unwrap();
            e.ana.import_revocation(&rec).unwrap().distrusted
        };
        let next = active(&e.ana, "Blas");
        assert!(!next.verified, "por lista: {via_list}");
        assert_eq!(distrusted, [next]);
        // El mismo cambio no la vuelve a avalar.
        assert!(e.ana.import_received(&credential(C), &change).is_err());
    }
}

#[test]
fn the_warning_follows_a_chain_of_successors() {
    let mut e = Env::new();
    let (mut thief, first) = e.fake_change();
    let hex = active(&thief, "Blas").fingerprint.to_hex();
    thief.rotate_identity(&credential(C), &hex, None).unwrap();
    let second = thief.export_identity_change(&hex).unwrap();
    for change in [first, second] {
        e.ana.import_received(&credential(C), &change).unwrap();
    }
    copy_dir(&e.p("Ana"), &e.p("Ana2"));
    let old = e.blas.resolve("Blas").unwrap().fingerprint.to_hex();
    let rec = e
        .blas
        .revoke_identity(&credential(C), "Blas", RevocationReason::Compromised)
        .unwrap();
    let last = active(&e.ana, "Blas");
    let r = e.ana.import_revocation(&rec).unwrap();
    assert_eq!(r.distrusted.as_slice(), std::slice::from_ref(&last));
    // Lo mismo si lo decide un administrador.
    let mut other = Crypton::open(&e.p("Ana2")).unwrap();
    let r = other
        .revoke_contact(&credential(C), &old, RevocationReason::Compromised)
        .unwrap();
    assert_eq!(r.distrusted, [last]);
    // Si ya se comprobó directamente con su titular, no hay de qué avisar.
    let r = e.ana.import_revocation(&rec).unwrap();
    assert_eq!(r.distrusted, []);
}

#[test]
fn a_replaced_identity_can_be_declared_stolen_later() {
    let mut e = Env::new();
    let old = e.blas.resolve("Blas").unwrap().fingerprint.to_hex();
    let (f, s) = (e.p("x"), e.p("x.crp"));
    fs::write(&f, "antiguo").unwrap();
    e.ana
        .encrypt_file(&credential(C), &f, &s, &["Blas".into()], None, false)
        .unwrap();
    e.blas
        .rotate_identity(&credential(C), "Blas", None)
        .unwrap();
    let change = e.blas.export_identity_change(&old).unwrap();
    e.ana.import_received(&credential(C), &change).unwrap();
    let rec = e
        .blas
        .revocation_certificate(&credential(C), &old, RevocationReason::Compromised)
        .unwrap();
    assert_eq!(e.ana.import_revocation(&rec).unwrap().distrusted.len(), 1);
    // Su dueño sigue abriendo lo antiguo.
    e.blas
        .decrypt_file(&credential(C), &s, &e.p("y"), false)
        .unwrap();
}

#[test]
fn an_unknown_revocation_says_it_is_not_recorded() {
    let mut e = Env::new();
    let mut eva = new(e.dir.path(), "Eva");
    let rec = eva
        .revoke_identity(&credential(C), "Eva", RevocationReason::Compromised)
        .unwrap();
    let r = e.ana.import_revocation(&rec);
    assert!(matches!(&r, Err(Error::IdentityNotFound(t)) if t.contains("NO queda anotada")));
}

/// La sucesora que anunció el ladrón sale del grupo aunque se editara entre medias.
#[test]
fn a_group_does_not_keep_a_stolen_successor() {
    for reason in [RevocationReason::Compromised, RevocationReason::Retired] {
        let mut e = Env::new();
        let k = credential(C);
        e.ana.set_contact_verified(&k, "Blas", true, None).unwrap();
        e.ana
            .create_group(&k, None, "Peña", &["Blas".into()])
            .unwrap();
        let old = e.ana.resolve("Blas").unwrap().fingerprint;
        let (thief, change) = e.fake_change();
        e.ana.import_received(&k, &change).unwrap();
        let fake = active(&e.ana, "Blas").fingerprint;
        let edit = GroupEdit {
            name: Some("Peña 2".into()),
            ..Default::default()
        };
        // Mientras vale, el grupo sigue el cambio.
        let g = e.ana.edit_group(&k, "Peña", &edit).unwrap();
        assert_eq!(g.members[0].person.fingerprint, fake);
        thief
            .create_card(&k, Some(&fake.to_hex()), "Ana", &e.p("t"), false)
            .unwrap();
        rx(&e.ana, &e.p("t")).unwrap();

        let rec = e.blas.revoke_identity(&k, "Blas", reason).unwrap();
        e.ana.import_revocation(&rec).unwrap();
        let g = &e.ana.groups(&k).unwrap()[0];
        assert_eq!(g.members[0].person.fingerprint, old);
        fs::create_dir_all(e.p("g")).unwrap();
        let r = e
            .ana
            .send_group_message(&k, "Peña 2", draft("secreto"), &e.p("g"));
        assert!(matches!(r, Err(Error::Message(_))), "{r:?}");
        // Se puede quitar al antiguo y meter a otra persona.
        let edit = GroupEdit {
            add: vec![fake.to_hex()],
            remove: vec![old.to_hex()],
            ..Default::default()
        };
        let g = e.ana.edit_group(&k, "Peña 2", &edit).unwrap();
        assert_eq!(g.members.len(), 1);
        assert_eq!(g.members[0].person.fingerprint, fake);
    }
}

#[test]
fn an_old_card_does_not_bring_back_keys_after_making_your_own() {
    let e = Env::card();
    tx(&e.ana, "Blas", "uno", &e.p("m1")).unwrap();
    rx(&e.blas, &e.p("m1")).unwrap();
    let (me, peer) = (
        e.ana.resolve("Ana").unwrap().fingerprint,
        e.ana.resolve("Blas").unwrap().fingerprint,
    );
    e.ana
        .delete_conversation(&credential(C), &me, &peer)
        .unwrap();
    e.ana
        .create_card(&credential(C), None, "Blas", &e.p("propia"), false)
        .unwrap();
    assert!(matches!(
        rx(&e.ana, &e.p("tarjeta")).unwrap(),
        MessageReceived::Card {
            messages_left: 7,
            ..
        }
    ));
    tx(&e.ana, "Blas", "llega", &e.p("m2")).unwrap();
    assert!(matches!(
        rx(&e.blas, &e.p("m2")).unwrap(),
        MessageReceived::Message { .. }
    ));
}

#[test]
fn a_damaged_conversation_can_be_discarded() {
    let e = Env::card();
    e.ana
        .create_group(&credential(C), None, "Peña", &["Blas".into()])
        .unwrap();
    let conv = |n: usize| {
        let mut all: Vec<_> = fs::read_dir(e.p("Ana/mensajes"))
            .unwrap()
            .map(|x| x.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "conv"))
            .collect();
        all.sort_by_key(|p| fs::metadata(p).unwrap().len());
        assert_eq!(all.len(), n);
        all.pop().unwrap()
    };
    // La mayor es la conversación; la otra, los grupos.
    let f = conv(2);
    let mut raw = fs::read(&f).unwrap();
    *raw.last_mut().unwrap() ^= 1;
    fs::write(&f, raw).unwrap();
    assert_eq!(e.ana.conversations(&credential(C)).unwrap().damaged, 1);
    assert!(rx(&e.ana, &e.p("tarjeta")).is_err());
    assert_eq!(
        e.ana.discard_damaged_conversations(&credential(C)).unwrap(),
        1
    );
    let all = e.ana.conversations(&credential(C)).unwrap();
    assert_eq!((all.damaged, all.groups.len()), (0, 1), "los grupos siguen");
    rx(&e.ana, &e.p("tarjeta")).unwrap();
    assert_eq!(
        e.ana.discard_damaged_conversations(&credential(C)).unwrap(),
        0
    );
}

/// La credencial y la clave del almacén cambian en el mismo guardado.
#[test]
fn credential_and_master_key_change_together() {
    let mut e = Env::card();
    let saved = |e: &Env| fs::read_to_string(e.p("Ana/keystore.json")).unwrap();
    let before = saved(&e);
    // Si la renovación no se puede preparar, se cambia la credencial y se avisa.
    fs::write(e.p("Ana/mensajes.nuevo"), "x").unwrap();
    let w = e
        .ana
        .change_credential(&credential(C), &credential(N))
        .unwrap();
    assert!(w.is_some());
    assert_ne!(saved(&e), before);
    e.ana.authenticate(&credential(N)).unwrap();
    // Un intento que no llega a guardarse no cambia nada.
    let mut ks = crypton_keystore::Keystore::open(&e.p("Ana")).unwrap();
    let access = ks.unlock_account("admin", &credential(N)).unwrap();
    let back = credential(C);
    let change = crypton_keystore::AccessChange {
        params: Some(Profile::Minimal.argon2()),
        ..crypton_keystore::AccessChange::none(&back)
    };
    let before = saved(&e);
    let r = ks.renew_master(&access, change, &|_: &[u8]| None);
    assert!(r.is_err());
    assert_eq!(saved(&e), before);
    let c = Crypton::open(&e.p("Ana")).unwrap();
    assert_eq!(c.conversations(&credential(N)).unwrap().list.len(), 1);
}

#[test]
fn a_wrong_clock_does_not_lock_you_out() {
    let e = Env::new();
    let ks = crypton_keystore::Keystore::open(&e.p("Blas")).unwrap();
    let p = crypton_auth::LockoutPolicy::default();
    let now = now_unix();
    for _ in 0..3 {
        let r = crypton_auth::authenticate(
            &ks,
            "admin",
            &credential("mala-credencial-1"),
            now + 365 * DAY_SECS,
            &p,
        );
        assert!(matches!(r, Err(Error::AuthenticationFailed)));
    }
    let r = crypton_auth::authenticate(&ks, "admin", &credential(C), now, &p);
    assert!(
        matches!(r, Err(Error::Locked { retry_after_secs }) if retry_after_secs == p.delay_after(3))
    );
}

#[test]
fn a_held_turn_is_reported() {
    let e = Env::new();
    let f = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(e.p("Blas/intentos.lock"))
        .unwrap();
    f.lock().unwrap();
    let start = std::time::Instant::now();
    let r = e.blas.authenticate(&credential(C));
    assert!(matches!(r, Err(Error::Policy(_))), "{r:?}");
    assert!(start.elapsed() < Duration::from_secs(20));
    f.unlock().unwrap();
    e.blas.authenticate(&credential(C)).unwrap();
}
