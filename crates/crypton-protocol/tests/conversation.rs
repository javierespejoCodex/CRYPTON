//! Reglas de la conversación con contenedores reales (ST-17 a ST-20, ST-22).

mod common;

use common::*;
use crypton_crypto::xwing::XWingSecret;
use crypton_identity::PrivateIdentity;
use crypton_protocol::*;
use proptest::prelude::*;

fn accepted(o: Outcome) -> Received {
    match o {
        Outcome::New(r) => r,
        o => panic!("no era nuevo: {o:?}"),
    }
}

#[test]
fn a_conversation_from_first_contact_to_close() {
    let (a, b, mut ca, mut cb) = pair();
    assert_eq!(ca.state(), State::Started);

    let hello = Content::Text {
        group: None,
        text: crypton_types::Secret::new("Hola, Blas".into()),
        attachments: vec![Attachment::new("plano.pdf", vec![7; 40_000]).unwrap()],
    };
    let file = send(&mut ca, &a, &b, hello, NOW).unwrap();
    assert_eq!(ca.pending().len(), 1);
    let r = accepted(receive(&mut cb, &b, &file, NOW + 5).unwrap());
    assert_eq!(text_of(&r), "Hola, Blas");
    let Content::Text { attachments, .. } = &r.content else {
        unreachable!()
    };
    assert_eq!(attachments[0].name(), "plano.pdf");
    assert_eq!(attachments[0].data.expose(), &vec![7; 40_000]);
    assert_eq!((r.counter, r.missing, cb.owed_acks()), (1, 0, 1));

    let ack = send(&mut cb, &b, &a, Content::Ack, NOW + 10).unwrap();
    let r = accepted(receive(&mut ca, &a, &ack, NOW + 20).unwrap());
    assert_eq!(r.acknowledged.len(), 1);
    assert!(ca.pending().is_empty());
    assert_eq!(ca.state(), State::Established);
    assert_eq!(ca.owed_acks(), 0, "un acuse no se confirma");
    assert_eq!(
        send(&mut ca, &a, &b, Content::Ack, NOW).unwrap_err(),
        ProtocolError::NothingToAcknowledge
    );

    // El siguiente ya usa claves que llegaron en un mensaje.
    let file = send(&mut ca, &a, &b, Content::text("dos"), NOW + 30).unwrap();
    assert_eq!(
        text_of(&accepted(receive(&mut cb, &b, &file, NOW + 31).unwrap())),
        "dos"
    );
    assert_eq!(cb.state(), State::Established);

    let bye = send(&mut ca, &a, &b, Content::Close, NOW + 40).unwrap();
    assert_eq!((ca.state(), ca.messages_left(NOW)), (State::Closed, 0));
    accepted(receive(&mut cb, &b, &bye, NOW + 41).unwrap());
    assert_eq!(cb.state(), State::Closed);
    assert_eq!(
        send(&mut cb, &b, &a, Content::text("tarde"), NOW + 42).unwrap_err(),
        ProtocolError::Closed
    );
    // Para seguir hace falta otra tarjeta.
    let card = ca.issue_card(&a.keys, NOW + 50).unwrap();
    cb.import_card(&card, &a.public, NOW + 50).unwrap();
    let again = send(&mut cb, &b, &a, Content::text("otra vez"), NOW + 51).unwrap();
    assert_eq!(
        accepted(receive(&mut ca, &a, &again, NOW + 52).unwrap()).counter,
        1
    );
}

/// ST-20: abierto un mensaje, ni el estado guardado ni la clave de identidad
/// permiten volver a leerlo.
#[test]
fn opened_messages_cannot_be_read_again() {
    let (a, b, mut ca, mut cb) = pair();
    let file = send(&mut ca, &a, &b, Content::text("secreto"), NOW).unwrap();
    let before = cb.to_secret_bytes().unwrap();
    accepted(receive(&mut cb, &b, &file, NOW).unwrap());

    // El atacante tiene el estado posterior y todas las claves de identidad.
    let after = cb.to_secret_bytes().unwrap();
    let (outer, _) = open(&file, b.keys.xwing().unwrap()).unwrap();
    let envelope = Envelope::parse(&outer).unwrap();
    let seeds = |state: &[u8]| -> Vec<[u8; 32]> {
        let v: serde_json::Value = serde_json::from_slice(state).unwrap();
        v["own_keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| {
                let mut s = [0; 32];
                hex::decode_to_slice(k["seed"].as_str().unwrap(), &mut s).unwrap();
                s
            })
            .collect()
    };
    let opens = |state: &[u8]| {
        seeds(state)
            .iter()
            .any(|s| open(envelope.inner, &XWingSecret::from_seed(*s)).is_ok())
    };
    assert!(
        opens(before.expose()),
        "la prueba sabe abrirlo si hay clave"
    );
    assert!(!opens(after.expose()));
    assert!(open(envelope.inner, b.keys.xwing().unwrap()).is_err());
    assert!(open(envelope.inner, a.keys.xwing().unwrap()).is_err());
    // Tampoco quien lo envió.
    let sender = ca.to_secret_bytes().unwrap();
    assert!(!opens(sender.expose()));
}

/// ST-17: el mismo archivo no se acepta dos veces, pero se vuelve a confirmar.
#[test]
fn replays_are_detected_and_lost_acks_recover() {
    let (a, b, mut ca, mut cb) = pair();
    let file = send(&mut ca, &a, &b, Content::text("uno"), NOW).unwrap();
    accepted(receive(&mut cb, &b, &file, NOW).unwrap());
    let _lost = send(&mut cb, &b, &a, Content::Ack, NOW).unwrap();
    assert_eq!(cb.owed_acks(), 0);
    for _ in 0..2 {
        assert!(matches!(
            receive(&mut cb, &b, &file, NOW).unwrap(),
            Outcome::Duplicate { ack_again: true }
        ));
        assert_eq!(cb.owed_acks(), 1);
    }
    let ack = send(&mut cb, &b, &a, Content::Ack, NOW).unwrap();
    accepted(receive(&mut ca, &a, &ack, NOW).unwrap());
    assert!(ca.pending().is_empty());
}

/// ST-18: nadie puede presentar como suyo, o a otro, un mensaje ajeno.
#[test]
fn messages_are_bound_to_both_people() {
    let (a, b, mut ca, mut cb) = pair();
    let eva = Person::new("Eva");
    // Eva abre con Blas un canal suyo y reenvía lo que Ana escribió para ella.
    let mut ce = eva.channel(&a);
    let card = ce.issue_card(&eva.keys, NOW).unwrap();
    let mut ca_eva = a.channel(&eva);
    ca_eva.import_card(&card, &eva.public, NOW).unwrap();
    let out = ca_eva.prepare(Content::text("para Eva"), NOW).unwrap();
    let body_for_eva = out.body.clone();

    let out = ca.prepare(Content::text("para Blas"), NOW).unwrap();
    let key = out.key.clone();
    let good = out.body.clone();
    let try_with = |channel: &Channel, signer: &Person, body: &[u8]| {
        let mut c = channel.clone();
        let before = c.to_secret_bytes().unwrap();
        let inner = seal(key.public(), Some(signer), body);
        let env = Envelope {
            key: key.id(),
            inner: &inner,
        };
        let file = seal(
            b.public.xwing_public.as_deref().unwrap(),
            None,
            &env.encode(),
        );
        let r = receive(&mut c, &b, &file, NOW);
        if r.is_err() {
            let after = c.to_secret_bytes().unwrap();
            assert_eq!(before.expose(), after.expose(), "un rechazo no cambia nada");
        }
        r.map(|_| ())
    };
    assert_eq!(
        try_with(&cb, &a, body_for_eva.expose()),
        Err(ProtocolError::WrongRecipient)
    );
    assert_eq!(
        try_with(&cb, &eva, good.expose()),
        Err(ProtocolError::WrongSender)
    );
    // Una clave de una capa y otra en la siguiente.
    let mut other = Body::parse(good.expose()).unwrap();
    other.key = ReceptionKey::generate(NOW + 1).id();
    let other = other.encode().unwrap();
    assert_eq!(
        try_with(&cb, &a, other.expose()),
        Err(ProtocolError::LayerMismatch)
    );
    // Ana firma un cuerpo que dice venir de Eva.
    let mut other = Body::parse(good.expose()).unwrap();
    other.from = eva.fp();
    let other = other.encode().unwrap();
    assert_eq!(
        try_with(&cb, &a, other.expose()),
        Err(ProtocolError::WrongSender)
    );
    assert_eq!(try_with(&cb, &a, good.expose()), Ok(()));

    // Sin firma tampoco vale.
    let inner = seal(key.public(), None, good.expose());
    let env = Envelope {
        key: key.id(),
        inner: &inner,
    };
    assert_eq!(
        cb.accept(&env, None, good.expose(), NOW).unwrap_err(),
        ProtocolError::WrongSender
    );
}

/// Un contacto con dos copias de su instalación repite números de mensaje
/// aunque use claves distintas.
#[test]
fn repeated_counters_are_refused() {
    let (a, b, mut ca, mut cb) = pair();
    let mut clone = ca.clone();
    let one = send(&mut ca, &a, &b, Content::text("uno"), NOW).unwrap();
    // La copia gasta otra clave: se le quita la que usó el original.
    let mut state: serde_json::Value =
        serde_json::from_slice(clone.to_secret_bytes().unwrap().expose()).unwrap();
    state["peer_keys"].as_array_mut().unwrap().pop();
    clone = Channel::from_secret_bytes(state.to_string().as_bytes()).unwrap();
    let other = send(&mut clone, &a, &b, Content::text("otro uno"), NOW).unwrap();
    accepted(receive(&mut cb, &b, &one, NOW).unwrap());
    assert_eq!(
        receive(&mut cb, &b, &other, NOW).unwrap_err(),
        ProtocolError::Repeated
    );
}

/// Al cerrar no queda ninguna clave, y lo que estuviera en camino ya no se abre.
#[test]
fn closing_deletes_every_key() {
    let (a, b, mut ca, mut cb) = pair();
    let late = send(&mut cb, &b, &a, Content::text("en camino"), NOW).unwrap();
    let bye = send(&mut ca, &a, &b, Content::Close, NOW).unwrap();
    accepted(receive(&mut cb, &b, &bye, NOW).unwrap());
    for c in [&ca, &cb] {
        let v: serde_json::Value =
            serde_json::from_slice(c.to_secret_bytes().unwrap().expose()).unwrap();
        for field in ["own_keys", "peer_keys", "pending", "owed"] {
            assert!(v[field].as_array().unwrap().is_empty(), "{field}");
        }
    }
    assert_eq!(
        receive(&mut ca, &a, &late, NOW).unwrap_err(),
        ProtocolError::UnknownKey
    );
}

/// ST-19: un acuse solo cuenta para mensajes pendientes con ese contacto.
#[test]
fn acknowledgements_cannot_be_invented() {
    let (a, b, mut ca, mut cb) = pair();
    let _file = send(&mut ca, &a, &b, Content::text("uno"), NOW).unwrap();
    let hello = send(&mut cb, &b, &a, Content::text("hola"), NOW).unwrap();
    // Blas dice haber recibido algo que no es ese mensaje.
    let (outer, _) = open(&hello, a.keys.xwing().unwrap()).unwrap();
    let env = Envelope::parse(&outer).unwrap();
    let Lookup::Open(key) = ca.lookup(&env, NOW).unwrap() else {
        panic!()
    };
    let (body, signer) = open(env.inner, key.as_ref()).unwrap();
    let mut body = Body::parse(&body).unwrap();
    body.acks = vec![[9; 32]];
    let body = body.encode().unwrap();
    let r = ca.accept(&env, signer, body.expose(), NOW).unwrap();
    assert!(r.acknowledged.is_empty());
    assert_eq!(ca.pending().len(), 1);
}

#[test]
fn cards_are_personal_signed_and_expire() {
    let (a, b) = (Person::new("Ana"), Person::new("Blas"));
    let eva = Person::new("Eva");
    assert_eq!(
        Channel::new(a.fp(), a.fp()).unwrap_err(),
        ProtocolError::WrongRecipient
    );
    let mut ca = a.channel(&b);
    assert_eq!(
        ca.issue_card(&eva.keys, NOW).unwrap_err(),
        ProtocolError::WrongSender,
        "Eva no puede ofrecer claves en nombre de Ana"
    );
    let card = ca.issue_card(&a.keys, NOW).unwrap();
    assert_eq!(Card::claimed_issuer(&card).unwrap(), a.fp());

    let mut ce = eva.channel(&a);
    assert_eq!(
        ce.import_card(&card, &a.public, NOW),
        Err(ProtocolError::WrongRecipient)
    );
    let mut cb = b.channel(&a);
    assert_eq!(
        cb.import_card(&card, &eva.public, NOW),
        Err(ProtocolError::WrongSender)
    );
    for i in [5, 40, 80, 90, 500, card.len() - 1] {
        let mut bad = card.clone();
        bad[i] ^= 1;
        assert!(cb.import_card(&bad, &a.public, NOW).is_err(), "byte {i}");
    }
    assert_eq!(
        cb.import_card(&card, &a.public, NOW + MAX_VALIDITY_SECS),
        Err(ProtocolError::Expired)
    );
    assert_eq!(cb.import_card(&card, &a.public, NOW), Ok(TARGET_KEYS));
    assert_eq!(cb.import_card(&card, &a.public, NOW), Ok(0), "repetida");
    // Volver a importarla no resucita las claves gastadas.
    for _ in 0..3 {
        send(&mut cb, &b, &a, Content::text("x"), NOW).unwrap();
    }
    assert_eq!(cb.import_card(&card, &a.public, NOW), Ok(0));
    assert_eq!(cb.messages_left(NOW), TARGET_KEYS - 3);
}

#[test]
fn without_keys_nothing_is_sent() {
    let (a, b, mut ca, mut cb) = pair();
    let files: Vec<_> = (0..TARGET_KEYS)
        .map(|i| send(&mut ca, &a, &b, Content::text(format!("{i}")), NOW).unwrap())
        .collect();
    let before = ca.to_secret_bytes().unwrap();
    assert_eq!(
        send(&mut ca, &a, &b, Content::text("nueve"), NOW).unwrap_err(),
        ProtocolError::NoKeys
    );
    assert_eq!(before.expose(), ca.to_secret_bytes().unwrap().expose());
    // Todos se abren, y un solo acuse los confirma y repone las claves.
    for f in files.iter().rev() {
        accepted(receive(&mut cb, &b, f, NOW).unwrap());
    }
    let ack = send(&mut cb, &b, &a, Content::Ack, NOW).unwrap();
    let r = accepted(receive(&mut ca, &a, &ack, NOW).unwrap());
    assert_eq!(r.acknowledged.len(), TARGET_KEYS);
    assert_eq!(ca.messages_left(NOW), TARGET_KEYS);
}

#[test]
fn rejected_content_does_not_spend_a_key() {
    let (_, _, mut ca, _) = pair();
    assert_eq!(
        ca.prepare(Content::text(""), NOW).unwrap_err(),
        ProtocolError::Content("el mensaje está vacío")
    );
    assert!(ca
        .prepare(Content::text("a".repeat(MAX_TEXT_LEN + 1)), NOW)
        .is_err());
    let huge = Content::Notice(Attachment::new("x", vec![0; MAX_BODY_LEN]).unwrap());
    assert!(ca.prepare(huge, NOW).is_err());
    assert_eq!(ca.messages_left(NOW), TARGET_KEYS);
}

#[test]
fn expiry_applies_to_keys_and_messages() {
    let (a, b, mut ca, mut cb) = pair();
    let day = 24 * 3600;
    assert_eq!(ca.messages_left(NOW + 90 * day - 1), TARGET_KEYS);
    assert_eq!(ca.messages_left(NOW + 90 * day), 0);
    let file = send(&mut ca, &a, &b, Content::text("x"), NOW + 60 * day).unwrap();
    // Caduca con la clave que usa, no 90 días después de escribirlo.
    assert_eq!(
        receive(&mut cb.clone(), &b, &file, NOW + 90 * day).unwrap_err(),
        ProtocolError::UnknownKey
    );
    let r = accepted(receive(&mut cb, &b, &file, NOW + 90 * day - 1).unwrap());
    assert!(!r.from_the_future);
    ca.purge(NOW + 90 * day);
    assert!(ca.pending().is_empty());
    assert_eq!(ca.messages_left(NOW + 90 * day), 0);

    // Reloj atrasado en quien recibe: se acepta, con aviso.
    let (a, b, mut ca, mut cb) = pair();
    let file = send(&mut ca, &a, &b, Content::text("x"), NOW + 1000).unwrap();
    assert!(accepted(receive(&mut cb, &b, &file, NOW).unwrap()).from_the_future);
}

#[test]
fn tampered_containers_are_rejected() {
    let (a, b, mut ca, mut cb) = pair();
    let file = send(&mut ca, &a, &b, Content::text("x"), NOW).unwrap();
    for i in (0..file.len()).step_by(211) {
        let mut bad = file.clone();
        bad[i] ^= 1;
        assert!(receive(&mut cb, &b, &bad, NOW).is_err(), "byte {i}");
    }
    accepted(receive(&mut cb, &b, &file, NOW).unwrap());
}

#[test]
fn short_messages_all_measure_the_same() {
    let (a, b, mut ca, mut cb) = pair();
    let first = send(&mut ca, &a, &b, Content::text("a"), NOW).unwrap();
    let longer = send(&mut ca, &a, &b, Content::text("b".repeat(3000)), NOW).unwrap();
    accepted(receive(&mut cb, &b, &first, NOW).unwrap());
    let ack = send(&mut cb, &b, &a, Content::Ack, NOW).unwrap();
    let close = send(&mut ca, &a, &b, Content::Close, NOW).unwrap();
    assert_eq!(first.len(), longer.len());
    assert_eq!(first.len(), ack.len());
    assert_eq!(first.len(), close.len());
    assert!(first.len() < 20 * 1024, "{}", first.len());
}

#[test]
fn saved_state_is_exact_and_debug_hides_keys() {
    let (a, b, mut ca, mut cb) = pair();
    let f = send(&mut ca, &a, &b, Content::text("texto delicado"), NOW).unwrap();
    let f2 = send(&mut ca, &a, &b, Content::text("dos"), NOW).unwrap();
    accepted(receive(&mut cb, &b, &f2, NOW).unwrap());
    let bytes = cb.to_secret_bytes().unwrap();
    let mut back = Channel::from_secret_bytes(bytes.expose()).unwrap();
    assert_eq!(back.to_secret_bytes().unwrap().expose(), bytes.expose());
    accepted(receive(&mut back, &b, &f, NOW).unwrap());

    let v: serde_json::Value = serde_json::from_slice(bytes.expose()).unwrap();
    let seed = v["own_keys"][0]["seed"].as_str().unwrap();
    assert!(!format!("{cb:?}").contains(seed));
    let sent = ca.to_secret_bytes().unwrap();
    assert!(!String::from_utf8_lossy(sent.expose()).contains("delicado"));
    let out = ca.prepare(Content::text("texto delicado"), NOW).unwrap();
    assert!(!format!("{out:?}").contains("delicado"));
    assert!(Channel::from_secret_bytes(b"{}").is_err());
}

/// Un estado guardado que no puede haber escrito CRYPTON no se carga.
#[test]
fn impossible_saved_states_are_refused() {
    use serde_json::{json, Value};
    let (a, b, mut ca, mut cb) = pair();
    let f = send(&mut ca, &a, &b, Content::text("uno"), NOW).unwrap();
    accepted(receive(&mut cb, &b, &f, NOW).unwrap());
    let load = |v: &Value| Channel::from_secret_bytes(v.to_string().as_bytes());
    let good: Value = serde_json::from_slice(cb.to_secret_bytes().unwrap().expose()).unwrap();
    load(&good).unwrap();

    type Change = fn(&mut Value);
    let changes: [(&str, Change); 9] = [
        ("formato", |v| v["format"] = json!("otro")),
        ("huella", |v| v["peer"] = json!("zz")),
        ("semilla corta", |v| v["own_keys"][0]["seed"] = json!("00")),
        ("clave del otro", |v| v["peer_keys"][0][0] = json!("00")),
        ("demasiadas claves", |v| {
            let k = v["own_keys"][0].clone();
            v["own_keys"] = json!(vec![k; 10_000]);
        }),
        ("hueco en el cero", |v| v["streams"][0][2] = json!([[0, 0]])),
        ("hueco al revés", |v| {
            v["streams"][0][1] = json!(9);
            v["streams"][0][2] = json!([[5, 4]]);
        }),
        ("hueco sin alcanzar", |v| {
            v["streams"][0][1] = json!(9);
            v["streams"][0][2] = json!([[4, 9]]);
        }),
        ("huecos mezclados", |v| {
            v["streams"][0][1] = json!(9);
            v["streams"][0][2] = json!([[2, 4], [4, 5]]);
        }),
    ];
    for (what, change) in changes {
        let mut v = good.clone();
        change(&mut v);
        assert_ne!(v, good, "{what}");
        assert!(load(&v).is_err(), "{what}");
    }
    let mut v = good;
    v["streams"][0][1] = json!(9);
    v["streams"][0][2] = json!([[2, 4], [6, 8]]);
    load(&v).unwrap();
}

#[derive(Debug, Clone)]
enum Step {
    Send(bool),
    Ack(bool),
    Card(bool),
    /// Entrega un archivo cualquiera de los que hay, a su destinatario.
    Deliver(usize),
    Wait(u16),
}

fn steps() -> impl Strategy<Value = Vec<Step>> {
    let step = prop_oneof![
        3 => any::<bool>().prop_map(Step::Send),
        2 => any::<bool>().prop_map(Step::Ack),
        1 => any::<bool>().prop_map(Step::Card),
        8 => any::<usize>().prop_map(Step::Deliver),
        1 => any::<u16>().prop_map(Step::Wait),
    ];
    prop::collection::vec(step, 1..60)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Un transporte que pierde, repite y desordena: ningún mensaje se muestra
    /// dos veces ni se confirma sin haberse abierto, y todo mensaje en vigor
    /// que llega por primera vez se puede abrir.
    #[test]
    fn any_order_loss_and_repetition(steps in steps()) {
        let (a, b, ca, cb) = pair();
        let people = [a, b];
        let mut ch = [ca, cb];
        let mut now = NOW;
        // (destinatario, archivo, texto si lo hay, veces entregado, enviado)
        let mut files: Vec<(usize, Vec<u8>, Option<String>, u32)> = vec![];
        let mut sent = [0usize; 2];
        let mut acked = [0usize; 2];
        let mut opened = [0usize; 2];
        for (n, step) in steps.into_iter().enumerate() {
            match step {
                Step::Send(w) => {
                    let w = usize::from(w);
                    let text = format!("mensaje {n}");
                    match send(&mut ch[w], &people[w], &people[1 - w], Content::text(&*text), now) {
                        Ok(f) => {
                            sent[w] += 1;
                            files.push((1 - w, f, Some(text), 0));
                        }
                        Err(e) => prop_assert_eq!(e, ProtocolError::NoKeys),
                    }
                }
                Step::Ack(w) => {
                    let w = usize::from(w);
                    match send(&mut ch[w], &people[w], &people[1 - w], Content::Ack, now) {
                        Ok(f) => files.push((1 - w, f, None, 0)),
                        Err(e) => prop_assert!(
                            matches!(e, ProtocolError::NoKeys | ProtocolError::NothingToAcknowledge)
                        ),
                    }
                }
                Step::Card(w) => {
                    let w = usize::from(w);
                    let card = ch[w].issue_card(&people[w].keys, now).unwrap();
                    ch[1 - w].import_card(&card, &people[w].public, now).unwrap();
                }
                Step::Deliver(i) if !files.is_empty() => {
                    let i = i % files.len();
                    let (to, file, text, times) = &mut files[i];
                    let to = *to;
                    match receive(&mut ch[to], &people[to], file, now).unwrap() {
                        Outcome::New(r) => {
                            prop_assert_eq!(*times, 0, "abierto dos veces");
                            if let Some(t) = text {
                                prop_assert_eq!(text_of(&r), t);
                                opened[to] += 1;
                            }
                            acked[to] += r.acknowledged.len();
                            prop_assert!(acked[to] <= opened[1 - to]);
                        }
                        Outcome::Duplicate { .. } => prop_assert!(*times > 0, "se perdió"),
                        Outcome::Reused => prop_assert!(false, "clave repetida"),
                    }
                    *times += 1;
                }
                Step::Deliver(_) => {}
                Step::Wait(s) => now += u64::from(s),
            }
            for (w, c) in ch.iter_mut().enumerate() {
                prop_assert_eq!(c.pending().len(), sent[w] - acked[w]);
                // Guardar y volver a leer de vez en cuando no cambia nada.
                if n % 8 == 7 {
                    let bytes = c.to_secret_bytes().unwrap();
                    *c = Channel::from_secret_bytes(bytes.expose()).unwrap();
                }
            }
        }
    }
}

/// El sobre dice con qué clave se abre: así se sabe de qué conversación es,
/// también si el mensaje ya se abrió.
#[test]
fn an_envelope_finds_its_conversation() {
    let (a, b, mut ca, mut cb) = pair();
    let (_, _, _, other) = pair();
    let next = ca.prepare(Content::text("hola"), NOW).unwrap();
    let key = next.key.id();
    assert!(cb.knows_key(&key));
    assert!(!other.knows_key(&key) && !ca.knows_key(&key));
    let file = send(&mut ca, &a, &b, Content::text("hola"), NOW).unwrap();
    accepted(receive(&mut cb, &b, &file, NOW).unwrap());
    assert!(cb.knows_key(&key));
}

/// Volver a dar una tarjeta ya gastada no reabre una conversación cerrada.
#[test]
fn a_spent_card_does_not_reopen_a_conversation() {
    let (a, b) = (Person::new("Ana"), Person::new("Blas"));
    let (mut ca, mut cb) = (a.channel(&b), b.channel(&a));
    let card = ca.issue_card(&a.keys, NOW).unwrap();
    cb.import_card(&card, &a.public, NOW).unwrap();
    for _ in 1..TARGET_KEYS {
        send(&mut cb, &b, &a, Content::text("x"), NOW).unwrap();
    }
    send(&mut cb, &b, &a, Content::Close, NOW).unwrap();
    assert_eq!(cb.import_card(&card, &a.public, NOW), Ok(0));
    assert_eq!(cb.state(), State::Closed);
}

/// Ni las que quedaban sin usar (el otro ya las borró), ni las gastadas aunque el
/// reloj saltara más allá de su caducidad y se corrigiera después.
#[test]
fn old_cards_never_bring_back_dead_keys() {
    let (a, b) = (Person::new("Ana"), Person::new("Blas"));
    let (mut ca, mut cb) = (a.channel(&b), b.channel(&a));
    let card = ca.issue_card(&a.keys, NOW).unwrap();
    cb.import_card(&card, &a.public, NOW).unwrap();
    let file = send(&mut cb, &b, &a, Content::text("uno"), NOW).unwrap();
    accepted(receive(&mut ca, &a, &file, NOW).unwrap());
    let mut jumped = cb.clone();
    jumped.purge(NOW + MAX_VALIDITY_SECS + 86_400);
    assert_eq!(
        jumped.import_card(&card, &a.public, NOW),
        Ok(TARGET_KEYS - 1)
    );

    // Borrada la conversación, solo quedan las gastadas.
    let mut again = b.channel(&a);
    again.forbid_keys(cb.spent_keys());
    assert_eq!(
        again.import_card(&card, &a.public, NOW),
        Ok(TARGET_KEYS - 1)
    );

    send(&mut cb, &b, &a, Content::Close, NOW).unwrap();
    assert_eq!(cb.import_card(&card, &a.public, NOW), Ok(0));
    assert_eq!(cb.state(), State::Closed);
}

/// Al llegar al máximo se retiran las claves más antiguas que no consta que
/// tenga el otro, y ninguna más de las necesarias.
#[test]
fn new_cards_retire_only_the_oldest_undelivered_keys() {
    let (a, b) = (Person::new("Ana"), Person::new("Blas"));
    let mut ca = a.channel(&b);
    let state = |c: &Channel| -> serde_json::Value {
        serde_json::from_slice(c.to_secret_bytes().unwrap().expose()).unwrap()
    };
    let seeds = |v: &serde_json::Value| -> Vec<String> {
        let keys = v["own_keys"].as_array().unwrap();
        keys.iter()
            .map(|k| k["seed"].as_str().unwrap().to_owned())
            .collect()
    };
    for n in 1..=MAX_LIVE_KEYS / TARGET_KEYS {
        ca.issue_card(&a.keys, NOW).unwrap();
        assert_eq!(seeds(&state(&ca)).len(), n * TARGET_KEYS);
    }
    let mut v = state(&ca);
    for i in 0..3 {
        v["own_keys"][i]["delivered"] = true.into();
    }
    let before = seeds(&v);
    let mut ca = Channel::from_secret_bytes(v.to_string().as_bytes()).unwrap();
    ca.issue_card(&a.keys, NOW).unwrap();
    let after = seeds(&state(&ca));
    assert_eq!(after.len(), MAX_LIVE_KEYS);
    assert_eq!(after[..3], before[..3]);
    assert_eq!(
        after[3..MAX_LIVE_KEYS - TARGET_KEYS],
        before[3 + TARGET_KEYS..]
    );
}

#[test]
fn cards_dated_far_ahead_are_refused() {
    let (a, b) = (Person::new("Ana"), Person::new("Blas"));
    let (mut ca, mut cb) = (a.channel(&b), b.channel(&a));
    let day = crypton_types::DAY_SECS;
    let card = cb.issue_card(&b.keys, NOW + day).unwrap();
    assert_eq!(
        ca.import_card(&card, &b.public, NOW).unwrap(),
        8,
        "un día vale"
    );
    let card = cb.issue_card(&b.keys, NOW + day + 1).unwrap();
    assert_eq!(
        ca.import_card(&card, &b.public, NOW),
        Err(ProtocolError::FromTheFuture)
    );
    // Si es el reloj propio el que se retrasa, las claves no se pierden.
    let behind = NOW - 30 * day;
    assert_eq!(ca.messages_left(behind), 0);
    assert!(matches!(
        ca.prepare(Content::text("x"), behind),
        Err(ProtocolError::FromTheFuture)
    ));
    assert_eq!(ca.messages_left(NOW), 8);
}

#[test]
fn keys_dated_far_ahead_are_not_kept() {
    let (a, b) = (Person::new("Ana"), Person::new("Blas"));
    let (mut ca, mut cb) = (a.channel(&b), b.channel(&a));
    let card = ca.issue_card(&a.keys, NOW).unwrap();
    cb.import_card(&card, &a.public, NOW).unwrap();
    let ahead = NOW + 60 * crypton_types::DAY_SECS;
    let f = send(&mut cb, &b, &a, Content::text("hola"), ahead).unwrap();
    let Outcome::New(r) = receive(&mut ca, &a, &f, NOW).unwrap() else {
        panic!()
    };
    assert!(r.from_the_future && r.keys_ignored, "se lee, pero se avisa");
    assert_eq!(ca.messages_left(NOW), 0);
}
