//! Grupos con tres instalaciones (ADR-0022, ST-24 a ST-27).

use std::path::{Path, PathBuf};

use crypton_core::{
    Crypton, Error, GroupEdit, GroupInfo, GroupReport, GroupStatus, MessageDraft, MessageReceived,
    MessageView, Profile, Role, Secret,
};
use crypton_testkit::{credential, dir_contains, tempdir, TempDir};

const CRED: &str = "una-credencial-larga";
const NAMES: [&str; 3] = ["Ana", "Blas", "Eva"];

struct Env {
    dir: TempDir,
    people: Vec<Crypton>,
}

fn install(dir: &Path, name: &str) -> Crypton {
    let mut c = Crypton::init(&dir.join(name), Profile::Minimal, &credential(CRED)).unwrap();
    c.create_identity(&credential(CRED), name).unwrap();
    c
}

fn introduce(a: &mut Crypton, b: &mut Crypton, an: &str, bn: &str) {
    let (da, db) = (
        a.export_identity(an).unwrap(),
        b.export_identity(bn).unwrap(),
    );
    a.import_contact(&credential(CRED), &db).unwrap();
    b.import_contact(&credential(CRED), &da).unwrap();
}

impl Env {
    /// Ana, Blas y Eva se conocen, y todos pueden escribir a todos.
    fn new() -> Self {
        let dir = tempdir().unwrap();
        let mut people: Vec<_> = NAMES.iter().map(|n| install(dir.path(), n)).collect();
        for (i, j) in [(0, 1), (0, 2), (1, 2)] {
            let (l, r) = people.split_at_mut(j);
            introduce(&mut l[i], &mut r[0], NAMES[i], NAMES[j]);
        }
        let e = Self { dir, people };
        for i in 0..3 {
            for j in (0..3).filter(|j| *j != i) {
                let f = e.path(&format!("t{i}{j}"));
                e.people[i]
                    .create_card(&credential(CRED), None, NAMES[j], &f, false)
                    .unwrap();
                e.people[j].receive_message(&credential(CRED), &f).unwrap();
            }
        }
        e
    }

    /// Además, Ana tiene un grupo con los tres.
    fn with_group() -> Self {
        let e = Self::new();
        let members = ["Blas".to_owned(), "Eva".to_owned()];
        let g = e.people[0]
            .create_group(&credential(CRED), None, "Peña", &members)
            .unwrap();
        assert_eq!(g.members.len(), 2);
        assert!(g.members.iter().all(|m| m.messages_left == 8));
        e
    }

    fn path(&self, n: &str) -> PathBuf {
        self.dir.path().join(n)
    }

    /// Envía al grupo; los archivos quedan en una carpeta nueva.
    fn send(&self, who: usize, text: &str, folder: &str) -> Result<GroupReport, Error> {
        let dir = self.path(folder);
        std::fs::create_dir_all(&dir).unwrap();
        self.people[who].send_group_message(&credential(CRED), "Peña", draft(text), &dir)
    }

    fn adopt(&self, who: usize, id: &str) {
        self.people[who].adopt_group(&credential(CRED), id).unwrap();
    }
}

fn draft(text: &str) -> MessageDraft {
    MessageDraft {
        text: Secret::new(text.to_owned()),
        attachments: vec![],
    }
}

/// La copia que corresponde a `name`.
fn copy_for<'a>(r: &'a GroupReport, name: &str) -> &'a Path {
    &r.sent.iter().find(|s| s.peer.name == name).unwrap().output
}

fn open(c: &Crypton, f: &Path) -> (MessageView, u64) {
    match c.receive_message(&credential(CRED), f).unwrap() {
        MessageReceived::Message {
            message, missing, ..
        } => (message, missing),
        other => panic!("{other:?}"),
    }
}

fn group(m: &MessageView) -> &GroupInfo {
    m.group.as_ref().expect("de un grupo")
}

fn names(people: &[crypton_core::GroupPerson]) -> Vec<&str> {
    people
        .iter()
        .map(|p| p.identity.as_ref().map_or("?", |i| i.name.as_str()))
        .collect()
}

/// ST-24: cada miembro recibe su copia, con la lista y el mismo código; nadie
/// abre la de otro.
#[test]
fn everyone_gets_the_same_message() {
    let e = Env::with_group();
    let r = e.send(0, "a las siete", "a").unwrap();
    assert_eq!((r.sent.len(), r.failed.len()), (2, 0));
    for s in &r.sent {
        let file = s.output.file_name().unwrap().to_str().unwrap();
        assert!(file.starts_with("mensaje-1-") && !file.contains(&s.peer.name));
    }
    let wrong = e.people[2].receive_message(&credential(CRED), copy_for(&r, "Blas"));
    assert!(matches!(wrong, Err(Error::NotRecipient)));

    let (blas, _) = open(&e.people[1], copy_for(&r, "Blas"));
    let (eva, _) = open(&e.people[2], copy_for(&r, "Eva"));
    for m in [&blas, &eva] {
        assert_eq!(m.text.expose(), "a las siete");
        let g = group(m);
        assert_eq!((g.name.as_str(), &g.status), ("Peña", &GroupStatus::New));
        let mut who = names(&g.members);
        who.sort();
        assert_eq!(who, NAMES);
        assert_eq!(Some(&g.code), r.code.as_ref());
    }

    // Blas adopta el grupo y responde a los dos: confirma a Ana y a nadie más.
    e.adopt(1, &blas.id);
    let again = e.people[1]
        .read_message(&credential(CRED), &blas.id)
        .unwrap();
    assert_eq!(group(&again).status, GroupStatus::Same);
    let r2 = e.send(1, "voy", "b").unwrap();
    assert_ne!(r.code, r2.code);
    let (ana, _) = open(&e.people[0], copy_for(&r2, "Ana"));
    assert_eq!(group(&ana).status, GroupStatus::Same);
    let pending = e.people[0].conversations(&credential(CRED)).unwrap().list;
    let left = |n: &str| {
        let x = pending
            .iter()
            .find(|c| c.peer.as_ref().unwrap().name == n)
            .unwrap();
        x.pending.len()
    };
    assert_eq!((left("Blas"), left("Eva")), (0, 1));

    // El mismo texto dos veces da códigos distintos, y no se pisan archivos.
    let r3 = e.send(1, "voy", "b").unwrap();
    assert_ne!(r2.code, r3.code);
    let file = copy_for(&r3, "Ana").file_name().unwrap().to_str().unwrap();
    assert!(file.starts_with("mensaje-2-"), "{file}");
    // Ni el texto ni el nombre del grupo quedan a la vista.
    for needle in ["a las siete".as_bytes(), "Peña".as_bytes()] {
        assert!(dir_contains(e.dir.path(), needle).is_empty());
    }
}

/// ST-25: altas y bajas. La lista de cada uno solo cambia si él quiere.
#[test]
fn members_join_and_leave() {
    let cred = credential(CRED);
    let e = Env::with_group();
    let r = e.send(0, "uno", "a").unwrap();
    for (i, n) in [(1, "Blas"), (2, "Eva")] {
        let (m, _) = open(&e.people[i], copy_for(&r, n));
        e.adopt(i, &m.id);
    }
    // Ana saca a Eva: solo sale una copia, y Eva no puede abrirla.
    let out = GroupEdit {
        remove: vec!["Eva".into()],
        ..Default::default()
    };
    e.people[0].edit_group(&cred, "peña", &out).unwrap();
    let r = e.send(0, "dos", "b").unwrap();
    assert_eq!(r.sent.len(), 1);
    assert!(e.people[2]
        .receive_message(&cred, copy_for(&r, "Blas"))
        .is_err());
    let (m, _) = open(&e.people[1], copy_for(&r, "Blas"));
    let GroupStatus::Differs {
        extra,
        missing,
        outsider,
        name_here,
    } = &group(&m).status
    else {
        panic!()
    };
    assert_eq!(names(missing), ["Eva"]);
    assert!(extra.is_empty() && !outsider && name_here.is_none());

    // Blas no lo ha adoptado: sigue enviando a los tres.
    let r = e.send(1, "tres", "c").unwrap();
    assert_eq!(r.sent.len(), 2);
    let (m2, _) = open(&e.people[0], copy_for(&r, "Ana"));
    assert!(
        matches!(&group(&m2).status, GroupStatus::Differs { extra, .. } if names(extra) == ["Eva"])
    );
    e.adopt(1, &m.id);
    assert_eq!(e.send(1, "cuatro", "d").unwrap().sent.len(), 1);

    // Eva, que ya no está, escribe con el identificador del grupo: se nota.
    let r = e.send(2, "sigo aquí", "e").unwrap();
    let (m, _) = open(&e.people[1], copy_for(&r, "Blas"));
    assert!(matches!(
        group(&m).status,
        GroupStatus::Differs { outsider: true, .. }
    ));

    // Vuelve a entrar, con otro nombre de grupo.
    let back = GroupEdit {
        name: Some("Mesa".into()),
        add: vec!["Eva".into()],
        ..Default::default()
    };
    let g = e.people[0].edit_group(&cred, "Peña", &back).unwrap();
    assert_eq!((g.name.as_str(), g.members.len()), ("Mesa", 2));
    // Nadie se queda solo en un grupo, ni se quita a quien no está.
    let all = GroupEdit {
        remove: vec!["Eva".into(), "Blas".into()],
        ..Default::default()
    };
    assert!(e.people[0].edit_group(&cred, "Mesa", &all).is_err());
    let nobody = GroupEdit {
        remove: vec!["Luis".into()],
        ..Default::default()
    };
    assert!(e.people[0].edit_group(&cred, "Mesa", &nobody).is_err());
    assert_eq!(e.people[0].groups(&cred).unwrap()[0].members.len(), 2);
}

/// ST-26: una copia perdida o desordenada no afecta a los demás.
#[test]
fn lost_and_unordered_copies() {
    let cred = credential(CRED);
    let e = Env::with_group();
    let r: Vec<_> = (1..=3)
        .map(|i| e.send(0, &format!("n{i}"), "a").unwrap())
        .collect();
    // A Blas le llegan todas; a Eva, la tercera, luego la primera.
    for x in &r {
        assert_eq!(open(&e.people[1], copy_for(x, "Blas")).1, 0);
    }
    assert_eq!(open(&e.people[2], copy_for(&r[2], "Eva")).1, 2);
    assert_eq!(
        open(&e.people[2], copy_for(&r[0], "Eva")).0.text.expose(),
        "n1"
    );
    // La segunda se perdió: Ana la vuelve a crear, idéntica, solo para Eva.
    let lost = copy_for(&r[1], "Eva");
    let before = std::fs::read(lost).unwrap();
    std::fs::remove_file(lost).unwrap();
    let all = e.people[0].conversations(&cred).unwrap().list;
    let eva = all
        .iter()
        .find(|c| c.peer.as_ref().unwrap().name == "Eva")
        .unwrap();
    let id = &eva.pending.iter().find(|p| p.counter == 2).unwrap().id;
    e.people[0]
        .resend_message(&cred, id, &e.path("otra"), false)
        .unwrap();
    assert_eq!(std::fs::read(e.path("otra")).unwrap(), before);
    let (m, _) = open(&e.people[2], &e.path("otra"));
    assert_eq!(Some(&group(&m).code), r[1].code.as_ref());
}

/// ST-27: a todos o a nadie, y sin gastar claves si no sale.
#[test]
fn all_or_nobody() {
    let cred = credential(CRED);
    let e = Env::with_group();
    for i in 0..8 {
        let f = e.path(&format!("x{i}"));
        e.people[0]
            .send_message(&cred, None, "Eva", draft("x"), &f, false)
            .unwrap();
    }
    let err = e.send(0, "no sale", "a").unwrap_err().to_string();
    assert!(err.contains("«Eva»") && !err.contains("Blas"), "{err}");
    assert_eq!(std::fs::read_dir(e.path("a")).unwrap().count(), 0);
    // Demasiado grande o vacío: tampoco.
    assert!(e.send(1, "", "a").is_err());
    let left = |n: &str| {
        let g = e.people[0].groups(&cred).unwrap().remove(0);
        let m = g
            .members
            .iter()
            .find(|m| m.person.identity.as_ref().unwrap().name == n);
        m.unwrap().messages_left
    };
    assert_eq!((left("Blas"), left("Eva")), (8, 0));

    // Una tarjeta para cada uno del grupo de Eva arregla lo suyo.
    e.people[2]
        .create_group(&cred, None, "Otra", &["Ana".into(), "Blas".into()])
        .unwrap();
    let cards = e.people[2]
        .create_group_cards(&cred, "Otra", e.dir.path())
        .unwrap();
    assert_eq!((cards.sent.len(), cards.code), (2, None));
    let card = cards.sent.iter().find(|s| s.peer.name == "Ana").unwrap();
    e.people[0].receive_message(&cred, &card.output).unwrap();
    assert_eq!(left("Eva"), 8);
    assert_eq!(e.send(0, "ahora sí", "a").unwrap().sent.len(), 2);
}

#[test]
fn renewed_identities_strangers_and_roles() {
    let cred = credential(CRED);
    let mut e = Env::with_group();
    // Eva renueva su identidad: al importar el cambio, el grupo la sigue.
    e.people[2]
        .rotate_identity(&cred, "Eva", Some("Eva nueva"))
        .unwrap();
    let change = e.people[2].export_identity_change("Eva").unwrap();
    e.people[0].import_received(&cred, &change).unwrap();
    let g = e.people[0].groups(&cred).unwrap().remove(0);
    let people: Vec<_> = g.members.iter().map(|m| m.person.clone()).collect();
    assert_eq!(people.len(), 2);
    assert!(names(&people).contains(&"Eva nueva"));
    // Sin claves para la nueva identidad no se envía a nadie.
    assert!(e.send(0, "x", "a").is_err());

    // Dos grupos no pueden llamarse igual, ni llevar nombres engañosos.
    let blas = ["Blas".to_owned()];
    for name in ["peña", "", "a\u{202e}b"] {
        assert!(e.people[0].create_group(&cred, None, name, &blas).is_err());
    }
    // Un grupo que se llame como el identificador de otro no lo suplanta.
    let id = e.people[0].groups(&cred).unwrap()[0].id.clone();
    let trap = e.people[0].create_group(&cred, None, &id, &blas).unwrap();
    let rename = GroupEdit {
        name: Some("Peña".into()),
        ..Default::default()
    };
    let same = e.people[0].edit_group(&cred, &id, &rename).unwrap();
    assert_eq!(same.id, id);
    e.people[0].delete_group(&cred, &trap.id).unwrap();
    let all = e.people[0].conversations(&cred).unwrap();
    assert_eq!((all.groups.len(), all.groups_damaged), (1, false));

    // Solo contactos: ni uno mismo ni desconocidos.
    for who in ["Ana", "Luis"] {
        assert!(e.people[0]
            .create_group(&cred, None, "Otro", &[who.into()])
            .is_err());
    }
    // Una conversación entre dos no se confunde con los grupos guardados.
    let all = e.people[0].conversations(&cred).unwrap();
    assert_eq!((all.list.len(), all.damaged), (2, 0));

    let op = credential("otra-credencial-larga");
    e.people[0]
        .add_account(&cred, "op", Role::Operator, &op)
        .unwrap();
    e.people[0].select_account(Some("op")).unwrap();
    assert!(e.people[0].groups(&op).is_err());

    e.people[1].delete_group(&cred, "nada").unwrap_err();
}
