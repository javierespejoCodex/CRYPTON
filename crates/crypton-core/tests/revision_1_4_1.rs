//! Fallos de la revisión de la 1.4.1. Cada prueba repite un ataque que funcionaba.
#[path = "../../crypton-protocol/tests/common/mod.rs"]
mod common;
use common::{open, seal, Person};
use crypton_core::*;
use crypton_identity::{IdentityDocument, PrivateIdentity};
use crypton_protocol::{Attachment, Content};
use crypton_testkit::{credential, tempdir, TempDir};
use std::fs;
use std::path::{Path, PathBuf};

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
}
fn tx(c: &Crypton, to: &str, t: &str, out: &Path) -> Result<MessageReport> {
    let d = MessageDraft {
        text: Secret::new(t.into()),
        attachments: vec![],
    };
    c.send_message(&credential(C), None, to, d, out, false)
}
fn rx(c: &Crypton, f: &Path) -> Result<MessageReceived> {
    c.receive_message(&credential(C), f)
}
fn json(p: &Path) -> serde_json::Value {
    serde_json::from_slice(&fs::read(p).unwrap()).unwrap()
}
fn graft(old: &Path, now: &Path, to: &Path) {
    copy_dir(now, to);
    let mut k = json(&to.join("keystore.json"));
    k["accounts"] = json(old)["accounts"].clone();
    fs::write(to.join("keystore.json"), serde_json::to_vec(&k).unwrap()).unwrap();
}

#[test]
fn an_old_credential_does_not_open_new_identities() {
    let mut e = Env::new();
    let old = e.p("viejo.json");
    fs::copy(e.p("Blas/keystore.json"), &old).unwrap();
    assert_eq!(
        e.blas
            .change_credential(&credential(C), &credential(N))
            .unwrap(),
        None
    );
    // Identidad creada DESPUÉS del cambio.
    e.blas.create_identity(&credential(N), "Nueva").unwrap();
    let (f, s) = (e.p("x"), e.p("x.crp"));
    fs::write(&f, "secreto").unwrap();
    e.blas
        .encrypt_file(&credential(N), &f, &s, &["Nueva".into()], None, false)
        .unwrap();
    // Control: sin injerto, la credencial antigua no abre.
    copy_dir(&e.p("Blas"), &e.p("control"));
    assert!(Crypton::open(&e.p("control"))
        .unwrap()
        .decrypt_file(&credential(C), &s, &e.p("no"), false)
        .is_err());
    graft(&old, &e.p("Blas"), &e.p("robado"));
    let stolen = Crypton::open(&e.p("robado")).unwrap();
    assert!(stolen
        .decrypt_file(&credential(C), &s, &e.p("no"), false)
        .is_err());
    assert!(!e.p("no").exists());
    e.blas
        .decrypt_file(&credential(N), &s, &e.p("si"), false)
        .unwrap();
    assert_eq!(fs::read(e.p("si")).unwrap(), b"secreto");
}

/// Lo mismo con el archivo de clave añadido después, y con los mensajes.
#[test]
fn a_key_file_added_later_protects_messages() {
    let mut e = Env::card();
    let old = e.p("viejo.json");
    fs::copy(e.p("Blas/keystore.json"), &old).unwrap();
    let kf = KeyFile::generate().unwrap();
    assert_eq!(
        e.blas
            .set_account_key_file(&credential(C), Some(kf))
            .unwrap(),
        None
    );
    // La tarjeta de antes sigue valiendo: se ha vuelto a sellar.
    tx(&e.ana, "Blas", "tras el cambio", &e.p("m")).unwrap();
    let id = match rx(&e.blas, &e.p("m")).unwrap() {
        MessageReceived::Message { message, .. } => message.id,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        e.blas
            .read_message(&credential(C), &id)
            .unwrap()
            .text
            .expose(),
        "tras el cambio"
    );
    graft(&old, &e.p("Blas"), &e.p("robado"));
    let list = Crypton::open(&e.p("robado"))
        .unwrap()
        .conversations(&credential(C))
        .unwrap();
    assert!(list.list.is_empty() && list.damaged > 0);
}

/// Conversaciones, piezas pendientes, grupos y mensajes conservados sobreviven al
/// cambio de credencial, aunque se corte a medias.
#[test]
fn messages_survive_a_new_credential() {
    let mut e = Env::card();
    e.ana
        .create_card(&credential(C), None, "Blas", &e.p("t2"), false)
        .unwrap();
    rx(&e.blas, &e.p("t2")).unwrap();
    tx(&e.ana, "Blas", "conservado", &e.p("m1")).unwrap();
    rx(&e.blas, &e.p("m1")).unwrap();
    tx(&e.blas, "Ana", "pendiente", &e.p("m2")).unwrap();
    e.blas
        .create_group(&credential(C), None, "Peña", &["Ana".to_owned()])
        .unwrap();
    fs::write(e.p("Blas/mensajes/00.conv"), "dañada").unwrap();
    copy_dir(&e.p("Blas"), &e.p("antes"));

    assert_eq!(
        e.blas
            .change_credential(&credential(C), &credential(N))
            .unwrap(),
        None
    );
    let check = |c: &Crypton, cred: &str| {
        let all = c.conversations(&credential(cred)).unwrap();
        assert_eq!((all.list.len(), all.damaged, all.groups.len()), (1, 1, 1));
        let l = &all.list[0];
        assert_eq!((l.inbox.len(), l.pending.len()), (1, 1));
        let m = c.read_message(&credential(cred), &l.inbox[0].id).unwrap();
        assert_eq!(m.text.expose(), "conservado");
        l.pending[0].id.clone()
    };
    let id = check(&e.blas, N);
    e.blas
        .resend_message(&credential(N), &id, &e.p("otra-vez"), false)
        .unwrap();
    assert_eq!(
        fs::read(e.p("m2")).unwrap(),
        fs::read(e.p("otra-vez")).unwrap()
    );
    assert!(!e.p("Blas/mensajes.nuevo").exists());

    // Corte antes de escribir el almacén: vale lo anterior y lo nuevo se descarta.
    copy_dir(&e.p("Blas/mensajes"), &e.p("antes/mensajes.nuevo"));
    let c = Crypton::open(&e.p("antes")).unwrap();
    check(&c, C);
    assert!(!e.p("antes/mensajes.nuevo").exists());
}

/// Otra ventana abierta de antes no puede escribir con la clave antigua.
#[test]
fn a_stale_window_cannot_use_the_old_key() {
    let mut e = Env::card();
    let stale = Crypton::open(&e.p("Blas")).unwrap();
    e.blas
        .change_credential(&credential(C), &credential(N))
        .unwrap();
    assert!(matches!(
        stale.conversations(&credential(C)),
        Err(Error::ChangedElsewhere)
    ));
}

/// Con otra cuenta que use la clave no se puede renovar: hay que decirlo, y
/// hacerlo en cuanto se elimine.
#[test]
fn a_shared_key_is_reported_and_renewed_later() {
    let mut e = Env::new();
    e.blas
        .add_account(
            &credential(C),
            "pepe",
            Role::User,
            &credential("tercera-credencial-3"),
        )
        .unwrap();
    let w = e
        .blas
        .change_credential(&credential(C), &credential(N))
        .unwrap();
    assert!(w.is_some_and(|w| w.contains("otras cuentas")));
    let (_, w) = e.blas.remove_account(&credential(N), "pepe").unwrap();
    assert_eq!(w, None);
    e.blas
        .add_account(
            &credential(N),
            "opera",
            Role::Operator,
            &credential("tercera-credencial-3"),
        )
        .unwrap();
    assert_eq!(
        e.blas
            .change_credential(&credential(N), &credential(C))
            .unwrap(),
        None
    );
}

#[test]
fn a_removed_user_does_not_open_new_identities() {
    let mut e = Env::new();
    e.blas
        .add_account(&credential(C), "pepe", Role::User, &credential(N))
        .unwrap();
    let old = e.p("viejo.json");
    fs::copy(e.p("Blas/keystore.json"), &old).unwrap();
    e.blas.remove_account(&credential(C), "pepe").unwrap();
    e.blas.create_identity(&credential(C), "Nueva").unwrap();
    let (f, s) = (e.p("x"), e.p("x.crp"));
    fs::write(&f, "secreto").unwrap();
    e.blas
        .encrypt_file(&credential(C), &f, &s, &["Nueva".into()], None, false)
        .unwrap();
    graft(&old, &e.p("Blas"), &e.p("robado"));
    let mut r = Crypton::open(&e.p("robado")).unwrap();
    r.select_account(Some("pepe")).unwrap();
    assert!(r
        .decrypt_file(&credential(N), &s, &e.p("no"), false)
        .is_err());
}

#[test]
fn a_compromised_key_no_longer_vouches() {
    for (order, verified) in [(true, true), (true, false), (false, true)] {
        let mut e = Env::new();
        if verified {
            e.ana
                .set_contact_verified(&credential(C), "Blas", true, None)
                .unwrap();
        }
        copy_dir(&e.p("Blas"), &e.p("ladron"));
        let mut thief = Crypton::open(&e.p("ladron")).unwrap();
        let fp = thief.resolve("Blas").unwrap().fingerprint.to_hex();
        thief.rotate_identity(&credential(C), "Blas", None).unwrap();
        let fake = thief.export_identity_change(&fp).unwrap();
        let rec = e
            .blas
            .revoke_identity(&credential(C), "Blas", RevocationReason::Compromised)
            .unwrap();
        if !order {
            e.ana.import_revocation(&rec).unwrap();
            assert!(
                e.ana.import_received(&credential(C), &fake).is_err(),
                "control"
            );
            continue;
        }
        e.ana.import_received(&credential(C), &fake).unwrap();
        let r = e.ana.import_revocation(&rec).unwrap();
        assert!(matches!(
            r.identity.trust,
            TrustState::Revoked {
                reason: RevocationReason::Compromised,
                ..
            }
        ));
        let now = e
            .ana
            .identities()
            .into_iter()
            .find(|i| !i.local && i.trust.is_active())
            .unwrap();
        assert_eq!(r.distrusted.unwrap().fingerprint, now.fingerprint);
        assert!(!now.verified, "la marca no se hereda de una clave robada");
        let (f, s) = (e.p("x"), e.p("x.crp"));
        fs::write(&f, "para Blas").unwrap();
        let rep = e
            .ana
            .encrypt_file(
                &credential(C),
                &f,
                &s,
                &[now.fingerprint.to_hex()],
                None,
                false,
            )
            .unwrap();
        assert!(!rep.warnings.is_empty());
        // Ni repetir el cambio falso ni la revocación cambia nada.
        assert!(e.ana.import_received(&credential(C), &fake).is_err());
        assert!(e.ana.import_revocation(&rec).unwrap().distrusted.is_none());
    }
}

#[test]
fn revocations_of_strangers_are_remembered() {
    let mut e = Env::new();
    let eva = new(e.dir.path(), "Eva");
    let doc = eva.export_identity("Eva").unwrap();
    // Blas es la autoridad de Ana.
    e.ana
        .add_revocation_authority(&credential(C), "Blas")
        .unwrap();
    e.blas.import_contact(&credential(C), &doc).unwrap();
    e.blas
        .revoke_contact(&credential(C), "Eva", RevocationReason::Compromised)
        .unwrap();
    let list = e
        .blas
        .issue_revocation_list(&credential(C), "Blas")
        .unwrap();
    let r = e.ana.import_revocation_list(&list).unwrap();
    assert_eq!((r.newly_revoked.len(), r.unknown_entries), (0, 1));
    let rejected = |c: &mut Crypton| {
        assert!(matches!(
            c.import_contact(&credential(C), &doc),
            Err(Error::IdentityRevoked(_))
        ));
    };
    rejected(&mut e.ana);
    // Consta también tras cerrar y en las copias de seguridad.
    rejected(&mut Crypton::open(&e.p("Ana")).unwrap());
    e.ana.backup(&credential(C), &e.p("copia"), false).unwrap();
    rejected(
        &mut Crypton::restore(&e.p("otra"), &e.p("copia"), None, &credential(C), None).unwrap(),
    );
    // Eliminar un contacto revocado no lo rehabilita, y sigue saliendo en las listas.
    e.blas.remove_contact(&credential(C), "Eva").unwrap();
    rejected(&mut e.blas);
    let list = e
        .blas
        .issue_revocation_list(&credential(C), "Blas")
        .unwrap();
    assert!(list.contains(&eva.resolve("Eva").unwrap().fingerprint.to_hex()));
}

#[test]
fn parallel_attempts_are_all_counted() {
    let e = Env::new();
    let home = e.p("Blas");
    let gate = std::sync::Barrier::new(16);
    let tried = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|s| {
        for i in 0..16 {
            let (home, gate, tried) = (&home, &gate, &tried);
            s.spawn(move || {
                let c = Crypton::open(home).unwrap();
                gate.wait();
                if matches!(
                    c.authenticate(&credential(&format!("credencial-mala-{i:02}"))),
                    Err(Error::AuthenticationFailed)
                ) {
                    tried.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            });
        }
    });
    // Al tercer fallo empieza la espera: las demás ni se prueban.
    assert_eq!(tried.into_inner(), 3);
    assert_eq!(e.blas.failed_logins().unwrap().count, 3);
}

#[test]
fn a_hostile_backup_cannot_ask_for_minutes() {
    let e = Env::new();
    let b = e.p("copia");
    e.blas.backup(&credential(C), &b, false).unwrap();
    let mut j = json(&b);
    fn set(v: &mut serde_json::Value, n: &mut u32) {
        match v {
            serde_json::Value::Object(m) => {
                if m.contains_key("m_cost_kib") {
                    *n += 1;
                    m["m_cost_kib"] = 1048576.into();
                    m["t_cost"] = 64.into();
                    m["p_cost"] = 16.into();
                }
                m.values_mut().for_each(|v| set(v, n))
            }
            serde_json::Value::Array(a) => a.iter_mut().for_each(|v| set(v, n)),
            _ => {}
        }
    }
    let mut n = 0;
    set(&mut j, &mut n);
    fs::write(&b, serde_json::to_vec(&j).unwrap()).unwrap();
    let t = std::time::Instant::now();
    assert_eq!(n, 1);
    let r = Crypton::verify_backup(&b, None, &credential(C), None);
    assert!(matches!(r, Err(Error::Policy(_))), "{r:?}");
    assert!(t.elapsed().as_secs() < 5);
}

#[test]
fn an_old_card_does_not_reuse_keys() {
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
    rx(&e.ana, &e.p("tarjeta")).unwrap();
    // Quedan las siete sin gastar: todas llegan, y no hay una octava.
    for i in 0..7 {
        let f = e.p(&format!("n{i}"));
        tx(&e.ana, "Blas", "mensaje NUEVO", &f).unwrap();
        assert!(
            matches!(rx(&e.blas, &f).unwrap(), MessageReceived::Message { .. }),
            "{i}"
        );
    }
    assert!(tx(&e.ana, "Blas", "de más", &e.p("n8")).is_err());
    // Borrarla otra vez y volver a la tarjeta gastada: se rechaza, sin dejar nada.
    e.ana
        .delete_conversation(&credential(C), &me, &peer)
        .unwrap();
    assert!(matches!(
        rx(&e.ana, &e.p("tarjeta")),
        Err(Error::Message(_))
    ));
    let all = e.ana.conversations(&credential(C)).unwrap();
    assert!(all.list.is_empty() && all.damaged == 0);

    let e = Env::card();
    tx(&e.ana, "Blas", "uno", &e.p("m1")).unwrap();
    rx(&e.blas, &e.p("m1")).unwrap();
    e.ana
        .close_conversation(&credential(C), None, "Blas", &e.p("fin"), false)
        .unwrap();
    rx(&e.blas, &e.p("fin")).unwrap();
    assert!(matches!(
        rx(&e.ana, &e.p("tarjeta")),
        Err(Error::Message(_))
    ));
    // Con una nueva se vuelve a empezar.
    e.blas
        .create_card(&credential(C), None, "Ana", &e.p("nueva"), false)
        .unwrap();
    rx(&e.ana, &e.p("nueva")).unwrap();
    tx(&e.ana, "Blas", "tras cerrar", &e.p("m2")).unwrap();
    assert!(matches!(
        rx(&e.blas, &e.p("m2")).unwrap(),
        MessageReceived::Message { .. }
    ));
}

#[test]
fn gaps_are_reported_by_every_message() {
    let e = Env::card();
    tx(&e.ana, "Blas", "retenido", &e.p("m1")).unwrap();
    let r = e
        .ana
        .close_conversation(&credential(C), None, "Blas", &e.p("fin"), false)
        .unwrap();
    assert!(
        r.warnings.iter().any(|w| w.contains("sin confirmar")),
        "{:?}",
        r.warnings
    );
    assert!(matches!(
        rx(&e.blas, &e.p("fin")).unwrap(),
        MessageReceived::Closed {
            missing: 1,
            unconfirmed: 0,
            ..
        }
    ));
    // Un acuse también lo revela.
    let e = Env::card();
    e.ana
        .create_card(&credential(C), None, "Blas", &e.p("t2"), false)
        .unwrap();
    rx(&e.blas, &e.p("t2")).unwrap();
    tx(&e.blas, "Ana", "hola", &e.p("h")).unwrap();
    rx(&e.ana, &e.p("h")).unwrap();
    tx(&e.ana, "Blas", "retenido", &e.p("m1")).unwrap();
    tx(&e.blas, "Ana", "sigo aquí", &e.p("h2")).unwrap();
    rx(&e.ana, &e.p("h2")).unwrap();
    e.ana
        .send_ack(&credential(C), None, "Blas", &e.p("a"), false)
        .unwrap();
    assert!(matches!(
        rx(&e.blas, &e.p("a")).unwrap(),
        MessageReceived::Ack { missing: 1, .. }
    ));
    // Control con texto.
    let e = Env::card();
    tx(&e.ana, "Blas", "retenido", &e.p("m1")).unwrap();
    tx(&e.ana, "Blas", "siguiente", &e.p("m2")).unwrap();
    assert!(matches!(
        rx(&e.blas, &e.p("m2")).unwrap(),
        MessageReceived::Message { missing: 1, .. }
    ));
}

#[test]
fn an_unreadable_notice_does_not_spend_the_key() {
    let dir = tempdir().unwrap();
    let mut blas = new(dir.path(), "Blas");
    let ana = Person::new("Ana");
    let doc = IdentityDocument::issue(&ana.keys, "x", 1).unwrap();
    blas.import_contact(&credential(C), &serde_json::to_string(&doc).unwrap())
        .unwrap();
    let doc: IdentityDocument =
        serde_json::from_str(&blas.export_identity("Blas").unwrap()).unwrap();
    let to = doc.verify().unwrap();
    let f = dir.path().join("t");
    blas.create_card(&credential(C), None, &ana.fp().to_hex(), &f, false)
        .unwrap();
    let (card, _) = open(&fs::read(&f).unwrap(), ana.keys.xwing().unwrap()).unwrap();
    let now = now_unix();
    let mut ch = crypton_protocol::Channel::new(ana.fp(), to.fingerprint()).unwrap();
    ch.import_card(&card, &to, now).unwrap();
    let a = Attachment::new("aviso.json", vec![0xff, 0xfe, 0xff]).unwrap();
    let o = ch.prepare(Content::Notice(a), now).unwrap();
    let inner = seal(o.key.public(), Some(&ana), o.body.expose());
    let env = ch.record_sent(o, &inner);
    let m = dir.path().join("m");
    fs::write(&m, seal(to.xwing_public.as_deref().unwrap(), None, &env)).unwrap();
    for _ in 0..2 {
        assert!(matches!(rx(&blas, &m), Err(Error::Message(_))));
    }
    assert!(blas.conversations(&credential(C)).unwrap().list[0]
        .inbox
        .is_empty());
}

#[test]
fn a_restored_sender_is_not_mistaken_for_a_duplicate() {
    let e = Env::card();
    copy_dir(&e.p("Ana"), &e.p("copia"));
    for i in 0..3 {
        let f = e.p(&format!("m{i}"));
        tx(&e.ana, "Blas", "a", &f).unwrap();
        rx(&e.blas, &f).unwrap();
    }
    let r = Crypton::open(&e.p("copia")).unwrap();
    tx(&r, "Blas", "nuevo", &e.p("r")).unwrap();
    assert!(matches!(
        rx(&e.blas, &e.p("r")).unwrap(),
        MessageReceived::KeyReused { .. }
    ));
}
