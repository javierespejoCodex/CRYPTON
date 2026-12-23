//! Mensajes de punta a punta, con archivos y almacenes reales (ST-17 a ST-23).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crypton_core::{
    ConversationState, ConversationSummary, Crypton, Error, MessageDraft, MessageReceived,
    MessageReport, MessageView, NoticeApplied, Profile, RevocationReason, Role, Secret,
};
use crypton_testkit::{credential, dir_contains, tempdir, SimToken, TempDir};

const CRED: &str = "una-credencial-larga";

struct Env {
    dir: TempDir,
    ana: Crypton,
    blas: Crypton,
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let dest = to.join(e.file_name());
        if e.path().is_dir() {
            copy_dir(&e.path(), &dest);
        } else {
            fs::copy(e.path(), dest).unwrap();
        }
    }
}

fn introduce(a: &mut Crypton, b: &mut Crypton) {
    let (da, db) = (
        a.export_identity("Ana").unwrap(),
        b.export_identity("Blas").unwrap(),
    );
    a.import_contact(&credential(CRED), &db).unwrap();
    b.import_contact(&credential(CRED), &da).unwrap();
}

impl Env {
    /// Ana y Blas se conocen, pero no tienen tarjetas.
    fn new() -> Self {
        let dir = tempdir().unwrap();
        let new = |home: &str, name: &str| {
            let mut c =
                Crypton::init(&dir.path().join(home), Profile::Minimal, &credential(CRED)).unwrap();
            c.create_identity(&credential(CRED), name).unwrap();
            c
        };
        let (mut ana, mut blas) = (new("ana", "Ana"), new("blas", "Blas"));
        introduce(&mut ana, &mut blas);
        Self { dir, ana, blas }
    }

    /// Además, Ana puede escribir a Blas.
    fn with_card() -> Self {
        let e = Self::new();
        e.blas
            .create_card(&credential(CRED), None, "Ana", &e.path("tarjeta"), false)
            .unwrap();
        assert!(matches!(
            receive(&e.ana, &e.path("tarjeta")).unwrap(),
            MessageReceived::Card {
                messages_left: 8,
                ..
            }
        ));
        e
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }
}

fn send(c: &Crypton, to: &str, text: &str, out: &Path) -> Result<MessageReport, Error> {
    let draft = MessageDraft {
        text: Secret::new(text.to_owned()),
        attachments: vec![],
    };
    c.send_message(&credential(CRED), None, to, draft, out, false)
}

fn receive(c: &Crypton, input: &Path) -> Result<MessageReceived, Error> {
    c.receive_message(&credential(CRED), input)
}

fn message(r: MessageReceived) -> MessageView {
    match r {
        MessageReceived::Message { message, .. } => message,
        other => panic!("no es un mensaje: {other:?}"),
    }
}

fn only(c: &Crypton) -> ConversationSummary {
    let mut all = c.conversations(&credential(CRED)).unwrap();
    assert_eq!((all.list.len(), all.damaged), (1, 0));
    all.list.remove(0)
}

#[test]
fn a_conversation_with_files() {
    let e = Env::with_card();
    let cred = credential(CRED);
    fs::write(e.path("foto.bin"), vec![7u8; 100_000]).unwrap();
    let draft = MessageDraft {
        text: Secret::new("hola, Blas".into()),
        attachments: vec![e.path("foto.bin")],
    };
    let sent = e
        .ana
        .send_message(&cred, None, "Blas", draft, &e.path("m1"), false)
        .unwrap();
    assert_eq!(sent.messages_left, 7);
    assert!(sent.warnings[0].contains("huella"));
    assert_eq!(only(&e.ana).pending.len(), 1);

    let got = message(receive(&e.blas, &e.path("m1")).unwrap());
    assert_eq!(got.text.expose(), "hola, Blas");
    assert_eq!(got.attachments, [("foto.bin".to_owned(), 100_000)]);
    assert_eq!(got.from.as_ref().unwrap().name, "Ana");
    e.blas
        .save_attachment(&cred, &got.id, 0, &e.path("copia"), false)
        .unwrap();
    assert_eq!(fs::read(e.path("copia")).unwrap(), vec![7u8; 100_000]);

    // Responder confirma lo recibido, sin pedirlo.
    send(&e.blas, "Ana", "recibido", &e.path("m2")).unwrap();
    match receive(&e.ana, &e.path("m2")).unwrap() {
        MessageReceived::Message {
            message,
            acknowledged,
            ..
        } => assert_eq!(
            (message.text.expose().as_str(), acknowledged),
            ("recibido", 1)
        ),
        other => panic!("{other:?}"),
    }
    let c = only(&e.ana);
    assert!(c.pending.is_empty());
    assert_eq!(c.state, ConversationState::Established);

    // Un acuse suelto, y el cierre.
    e.ana
        .send_ack(&cred, None, "Blas", &e.path("ack"), false)
        .unwrap();
    assert!(matches!(
        receive(&e.blas, &e.path("ack")).unwrap(),
        MessageReceived::Ack {
            acknowledged: 1,
            ..
        }
    ));
    e.ana
        .close_conversation(&cred, None, "Blas", &e.path("fin"), false)
        .unwrap();
    assert!(matches!(
        receive(&e.blas, &e.path("fin")).unwrap(),
        MessageReceived::Closed { .. }
    ));
    for (c, to) in [(&e.ana, "Blas"), (&e.blas, "Ana")] {
        assert_eq!(only(c).state, ConversationState::Closed);
        assert!(send(c, to, "x", &e.path("tarde")).is_err());
    }
    assert!(!e.path("tarde").exists());
}

#[test]
fn st17_repeated_and_disordered_messages() {
    let e = Env::with_card();
    for i in 1..=3 {
        send(&e.ana, "Blas", &format!("n{i}"), &e.path(&format!("m{i}"))).unwrap();
    }
    match receive(&e.blas, &e.path("m3")).unwrap() {
        MessageReceived::Message { missing, .. } => assert_eq!(missing, 2),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        message(receive(&e.blas, &e.path("m1")).unwrap())
            .text
            .expose(),
        "n1"
    );
    for _ in 0..2 {
        assert!(matches!(
            receive(&e.blas, &e.path("m3")).unwrap(),
            MessageReceived::AlreadyOpened { .. }
        ));
    }
    message(receive(&e.blas, &e.path("m2")).unwrap());
    assert_eq!(only(&e.blas).inbox.len(), 3);
}

#[test]
fn st18_messages_and_cards_are_for_one_person() {
    let mut e = Env::with_card();
    let mut eva = Crypton::init(&e.path("eva"), Profile::Minimal, &credential(CRED)).unwrap();
    eva.create_identity(&credential(CRED), "Eva").unwrap();
    let doc = eva.export_identity("Eva").unwrap();
    e.blas.import_contact(&credential(CRED), &doc).unwrap();
    eva.import_contact(&credential(CRED), &e.blas.export_identity("Blas").unwrap())
        .unwrap();
    send(&e.ana, "Blas", "privado", &e.path("m")).unwrap();
    for f in ["m", "tarjeta"] {
        assert!(matches!(
            receive(&eva, &e.path(f)),
            Err(Error::NotRecipient)
        ));
    }
    // Eva no tiene tarjeta: no puede escribir a Blas.
    assert!(matches!(
        send(&eva, "Blas", "hola", &e.path("sin")),
        Err(Error::Message(_))
    ));
    assert!(!e.path("sin").exists());
    // Un contenedor corriente no pasa por mensaje.
    fs::write(e.path("claro"), b"CRPE").unwrap();
    for hybrid in [false, true] {
        let out = e.path(&format!("corriente{hybrid}"));
        e.ana
            .encrypt_file_with(
                &credential(CRED),
                &e.path("claro"),
                &out,
                &["Blas".into()],
                crypton_core::EncryptChoices {
                    sign_as: Some("Ana"),
                    hybrid,
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(matches!(receive(&e.blas, &out), Err(Error::Policy(_))));
    }
}

#[test]
fn st19_altered_files_are_rejected_and_spend_nothing() {
    let e = Env::with_card();
    send(&e.ana, "Blas", "hola", &e.path("m")).unwrap();
    let good = fs::read(e.path("m")).unwrap();
    let step = good.len() / 12;
    for i in (0..good.len()).step_by(step) {
        let mut bad = good.clone();
        bad[i] ^= 1;
        fs::write(e.path("malo"), &bad).unwrap();
        assert!(receive(&e.blas, &e.path("malo")).is_err(), "byte {i}");
    }
    assert!(only(&e.blas).inbox.is_empty());
    message(receive(&e.blas, &e.path("m")).unwrap());
}

#[test]
fn st20_st23_nothing_readable_is_left() {
    let e = Env::with_card();
    let cred = credential(CRED);
    let secret = "el-tesoro-esta-bajo-el-olivo";
    send(&e.ana, "Blas", secret, &e.path("m")).unwrap();
    let got = message(receive(&e.blas, &e.path("m")).unwrap());

    // Quien envía no puede volver a leerlo ni con su credencial.
    assert!(only(&e.ana).inbox.is_empty());
    assert!(receive(&e.ana, &e.path("m")).is_err());
    let sent = only(&e.ana).pending[0].id.clone();
    assert!(e.ana.read_message(&cred, &sent).is_err());

    // Quien recibe sí, hasta que lo cierra.
    let again = e.blas.read_message(&cred, &got.id[..8]).unwrap();
    assert_eq!(again.text.expose(), secret);
    e.blas.keep_message(&cred, &got.id, true).unwrap();
    assert!(!e.blas.close_message(&cred, &got.id).unwrap());
    e.blas.read_message(&cred, &got.id).unwrap();
    e.blas.keep_message(&cred, &got.id, false).unwrap();
    assert!(e.blas.close_message(&cred, &got.id).unwrap());
    assert!(e.blas.read_message(&cred, &got.id).is_err());
    // El archivo recibido ya no lo abre nadie.
    assert!(matches!(
        receive(&e.blas, &e.path("m")).unwrap(),
        MessageReceived::AlreadyOpened { .. }
    ));
    let pieces = fs::read_dir(e.path("blas/mensajes"))
        .unwrap()
        .filter(|f| f.as_ref().unwrap().path().extension().unwrap() == "pieza")
        .count();
    assert_eq!(pieces, 0);

    assert!(dir_contains(e.dir.path(), secret.as_bytes()).is_empty());
    // El registro no dice con quién se habla.
    let log = fs::read_to_string(e.ana.event_log_path()).unwrap();
    let line = log.lines().find(|l| l.contains("message.send")).unwrap();
    let blas = e.ana.resolve("Blas").unwrap().fingerprint;
    assert!(!line.contains(&blas.to_hex()[..8]) && !line.contains(&blas.display_short()));
}

#[test]
fn st21_an_old_copy_of_the_store() {
    let e = Env::with_card();
    copy_dir(&e.path("ana"), &e.path("vieja"));
    send(&e.ana, "Blas", "primero", &e.path("m1")).unwrap();
    message(receive(&e.blas, &e.path("m1")).unwrap());
    // La copia vuelve a usar la misma clave: Blas no lo acepta ni lo confunde
    // con el primero.
    let old = Crypton::open(&e.path("vieja")).unwrap();
    send(&old, "Blas", "segundo", &e.path("m2")).unwrap();
    assert!(matches!(
        receive(&e.blas, &e.path("m2")),
        Err(Error::Message(_)) | Ok(MessageReceived::AlreadyOpened { .. })
    ));
    assert_eq!(only(&e.blas).inbox.len(), 1);
}

#[test]
fn backups_do_not_carry_conversations() {
    let e = Env::with_card();
    let cred = credential(CRED);
    send(&e.ana, "Blas", "hola", &e.path("m")).unwrap();
    message(receive(&e.blas, &e.path("m")).unwrap());
    e.blas.backup(&cred, &e.path("copia"), false).unwrap();
    let restored = Crypton::restore(&e.path("nueva"), &e.path("copia"), None, &cred, None).unwrap();
    assert!(restored.conversations(&cred).unwrap().list.is_empty());
    assert!(matches!(
        receive(&restored, &e.path("m")),
        Err(Error::Message(_))
    ));
}

#[test]
fn st22_revoking_a_contact_deletes_the_keys() {
    let mut e = Env::with_card();
    let cred = credential(CRED);
    send(&e.ana, "Blas", "antes", &e.path("m1")).unwrap();
    send(&e.ana, "Blas", "después", &e.path("m2")).unwrap();
    let kept = message(receive(&e.blas, &e.path("m1")).unwrap());
    let rec = e
        .ana
        .revoke_identity(&cred, "Ana", RevocationReason::Compromised)
        .unwrap();
    e.blas.import_revocation(&rec).unwrap();
    assert!(receive(&e.blas, &e.path("m2")).is_err());
    let c = only(&e.blas);
    assert_eq!(c.state, ConversationState::Closed);
    // Lo ya recibido sigue siendo de Blas.
    e.blas.read_message(&cred, &kept.id).unwrap();
    assert!(matches!(
        send(&e.blas, "Ana", "x", &e.path("m3")),
        Err(Error::IdentityRevoked(_))
    ));
}

#[test]
fn failures_leave_everything_as_it_was() {
    let e = Env::with_card();
    let cred = credential(CRED);
    // Destino ocupado: no se gasta clave ni se anota el envío.
    fs::write(e.path("ocupado"), b"mio").unwrap();
    assert!(send(&e.ana, "Blas", "hola", &e.path("ocupado")).is_err());
    let c = only(&e.ana);
    assert_eq!((c.messages_left, c.pending.len()), (8, 0));

    // Si se pierde el archivo, se vuelve a crear idéntico.
    send(&e.ana, "Blas", "hola", &e.path("m")).unwrap();
    let id = only(&e.ana).pending[0].id.clone();
    e.ana
        .resend_message(&cred, &id, &e.path("otra-vez"), false)
        .unwrap();
    assert_eq!(
        fs::read(e.path("m")).unwrap(),
        fs::read(e.path("otra-vez")).unwrap()
    );

    // Corte antes de guardar la recepción: se repite sin perder nada.
    copy_dir(&e.path("blas"), &e.path("corte"));
    message(receive(&e.blas, &e.path("m")).unwrap());
    let cut = Crypton::open(&e.path("corte")).unwrap();
    message(receive(&cut, &e.path("m")).unwrap());
}

#[test]
fn one_damaged_conversation_does_not_block_the_rest() {
    let mut e = Env::with_card();
    let cred = credential(CRED);
    let mut eva = Crypton::init(&e.path("eva"), Profile::Minimal, &cred).unwrap();
    eva.create_identity(&cred, "Eva").unwrap();
    let doc = eva.export_identity("Eva").unwrap();
    e.blas.import_contact(&cred, &doc).unwrap();
    let conv = fs::read_dir(e.path("blas/mensajes"))
        .unwrap()
        .map(|f| f.unwrap().path())
        .next()
        .unwrap();
    e.blas
        .create_card(&cred, None, "Eva", &e.path("t2"), false)
        .unwrap();
    fs::write(conv, b"basura").unwrap();
    let all = e.blas.conversations(&cred).unwrap();
    assert_eq!((all.list.len(), all.damaged), (1, 1));
    send(&e.ana, "Blas", "hola", &e.path("m")).unwrap();
    assert!(matches!(
        receive(&e.blas, &e.path("m")),
        Err(Error::Corrupt(_))
    ));
}

#[test]
fn operators_cannot_use_messages() {
    let mut e = Env::with_card();
    e.ana
        .add_account(
            &credential(CRED),
            "tecnico",
            Role::Operator,
            &credential("otra-credencial-larga"),
        )
        .unwrap();
    e.ana.select_account(Some("tecnico")).unwrap();
    let op = credential("otra-credencial-larga");
    assert!(matches!(
        e.ana.conversations(&op),
        Err(Error::Forbidden { .. })
    ));
    assert!(matches!(
        e.ana.receive_message(&op, &e.path("tarjeta")),
        Err(Error::Forbidden { .. })
    ));
}

#[test]
fn a_notice_revokes_only_when_applied() {
    let mut e = Env::with_card();
    let cred = credential(CRED);
    assert!(e
        .ana
        .send_notice(
            &cred,
            None,
            "Blas",
            "{\"format\":\"otro\"}",
            &e.path("n"),
            false
        )
        .is_err());
    let cert = e
        .ana
        .revocation_certificate(&cred, "Ana", RevocationReason::Retired)
        .unwrap();
    e.ana
        .send_notice(&cred, None, "Blas", &cert, &e.path("n"), false)
        .unwrap();
    let got = message(receive(&e.blas, &e.path("n")).unwrap());
    assert!(e.blas.resolve("Ana").unwrap().trust.is_active());
    assert!(got.notice.is_some());
    // Un texto corriente no se puede aplicar.
    send(&e.ana, "Blas", "hola", &e.path("m")).unwrap();
    let text = message(receive(&e.blas, &e.path("m")).unwrap());
    assert!(e.blas.apply_notice(&cred, &text.id).is_err());
    assert!(matches!(
        e.blas.apply_notice(&cred, &got.id).unwrap(),
        NoticeApplied::Revoked(id) if id.name == "Ana"
    ));
    assert!(!e.blas.resolve("Ana").unwrap().trust.is_active());
}

#[test]
fn with_the_identity_in_a_token() {
    let dir = tempdir().unwrap();
    let cred = credential(CRED);
    let p = |n: &str| dir.path().join(n);
    let mut ana = Crypton::init(&p("ana"), Profile::Minimal, &cred).unwrap();
    let token = SimToken::new("SIM-1");
    ana.connect_token(Arc::new(token.clone())).unwrap();
    ana.create_token_identity(&cred, "Ana", "SIM-1").unwrap();
    let mut blas = Crypton::init(&p("blas"), Profile::Minimal, &cred).unwrap();
    blas.create_identity(&cred, "Blas").unwrap();
    introduce(&mut ana, &mut blas);

    blas.create_card(&cred, None, "Ana", &p("t"), false)
        .unwrap();
    receive(&ana, &p("t")).unwrap();
    // El token se niega: ni archivo ni clave gastada.
    token.set_refuses(true);
    assert!(matches!(
        send(&ana, "Blas", "hola", &p("m")),
        Err(Error::Token(_))
    ));
    assert!(matches!(
        ana.create_card(&cred, None, "Blas", &p("t2"), false),
        Err(Error::Token(_))
    ));
    assert!(!p("m").exists() && !p("t2").exists());
    token.set_refuses(false);
    assert_eq!(only(&ana).messages_left, 8);
    send(&ana, "Blas", "hola", &p("m")).unwrap();
    message(receive(&blas, &p("m")).unwrap());
    send(&blas, "Ana", "qué tal", &p("r")).unwrap();
    // Sin el token no se puede leer lo que llega, aunque se robe el almacén.
    ana.disconnect_token("SIM-1");
    assert!(matches!(receive(&ana, &p("r")), Err(Error::Token(_))));
    ana.connect_token(Arc::new(token)).unwrap();
    message(receive(&ana, &p("r")).unwrap());
}
