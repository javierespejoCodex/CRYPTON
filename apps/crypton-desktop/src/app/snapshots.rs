//! Todas las pantallas, en los dos idiomas y a varios anchos de ventana:
//! nada debe salirse de sus márgenes.
//!
//! `screens_fit_in_…` recorre las pantallas sin dibujarlas y
//! comprueba, con el árbol de accesibilidad, que ningún elemento pasa del
//! borde derecho de la ventana; corre en la integración continua.
//!
//! `snapshots` además guarda las capturas para revisarlas a ojo. Necesita
//! GPU, así que no corre en la integración continua:
//!
//! ```text
//! CRYPTON_SNAPSHOT_DIR=<carpeta> cargo test -p crypton-desktop snapshots -- --ignored
//! ```

use std::path::{Path, PathBuf};
use std::time::Duration;

use crypton_api::portable::Startup;
use crypton_api::{Credential, Crypton, MessageDraft, Profile, Secret};
use eframe::egui;
use egui_kittest::kittest::{NodeT, Queryable};
use egui_kittest::Harness;

use super::fingerprint::FingerprintDialog;
use super::messages::Pending;
use super::{dec_step, enc_step, CryptonApp, RotateDialog, Section};
use crate::i18n::{self, tr, Lang};
use crate::mail::Action;
use crate::theme::Appearance;
use crate::worker::{Done, Job, Outcome, Worker};

/// Credencial de la cuenta de este almacén de prueba (solo existe en una
/// carpeta temporal).
fn cred() -> Credential {
    Credential::new("credencial-capturas".into())
}

fn run(w: &mut Worker, job: Job) -> Done {
    w.submit(job, || {});
    loop {
        if let Some(d) = w.poll() {
            return d;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Almacén con identidad propia de nombre largo, un contacto y un contenedor.
fn fixture(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let home = dir.join("home");
    let other = dir.join("otro");
    for (h, name) in [
        (&home, "Ana Prueba Fernández de la Torre"),
        (&other, "Luis Pérez Martínez-Villanueva"),
    ] {
        let (mut w, _) = Worker::new(h);
        run(
            &mut w,
            Job::Init {
                home: h.clone(),
                profile: Profile::Minimal,
                credential: cred(),
            },
        );
        let d = run(
            &mut w,
            Job::CreateIdentity {
                credential: cred(),
                name: name.into(),
            },
        );
        if h == &other {
            let fp = d.identities[0].fingerprint;
            run(
                &mut w,
                Job::ExportIdentity {
                    fingerprint: fp,
                    path: dir.join("luis.cid.json"),
                },
            );
        }
    }
    let (mut w, _) = Worker::new(&home);
    let d = run(
        &mut w,
        Job::ImportContact {
            credential: cred(),
            path: dir.join("luis.cid.json"),
        },
    );
    let recipients: Vec<_> = d.identities.iter().map(|i| i.fingerprint).collect();
    let own = d.identities.iter().find(|i| i.local).map(|i| i.fingerprint);
    let input = dir.join("informe trimestral de resultados confidenciales.txt");
    std::fs::write(&input, b"contenido de prueba").unwrap();
    let ct = dir.join("informe trimestral de resultados confidenciales.txt.crp");
    run(
        &mut w,
        Job::Encrypt {
            credential: cred(),
            input: input.clone(),
            output: ct.clone(),
            recipients,
            sign_as: own,
            overwrite: false,
            hide_recipient_count: false,
            hybrid: false,
        },
    );
    (home, input, ct)
}

/// Luis (la otra instalación de `fixture`) y Ana se dan tarjetas y Luis escribe:
/// deja en `dir` un mensaje sin abrir por cada nombre de `files`.
fn letters(dir: &Path, home: &Path, files: &[String]) {
    let (mut ana, mut luis) = (
        Crypton::open(home).unwrap(),
        Crypton::open(&dir.join("otro")).unwrap(),
    );
    let own = |c: &Crypton| {
        let ids = c.identities();
        ids.iter().find(|i| i.local).unwrap().fingerprint.to_hex()
    };
    let (a, l) = (own(&ana), own(&luis));
    let doc = ana.export_identity(&a).unwrap();
    luis.import_contact(&cred(), &doc).unwrap();
    for (from, to, peer) in [(&ana, &luis, &l), (&luis, &ana, &a)] {
        let f = dir.join("tarjeta.crp");
        from.create_card(&cred(), None, peer, &f, true).unwrap();
        to.receive_message(&cred(), &f).unwrap();
    }
    for f in files {
        let draft = MessageDraft {
            text: Secret::new("Quedamos el jueves a las siete, donde siempre. ".repeat(6)),
            attachments: vec![dir.join("luis.cid.json")],
        };
        luis.send_message(&cred(), None, &a, draft, &dir.join(f), false)
            .unwrap();
    }
    ana.refresh().unwrap();
}

/// Luis escribe a un grupo con Ana y con Eva, a quien Ana no conoce. Devuelve el
/// archivo de Ana; en `dir` quedan el documento de Eva y una tarjeta para Ana.
fn group_letter(dir: &Path) -> PathBuf {
    let mut luis = Crypton::open(&dir.join("otro")).unwrap();
    let mut eva = Crypton::init(&dir.join("eva"), Profile::Minimal, &cred()).unwrap();
    eva.create_identity(&cred(), "Eva Ruiz").unwrap();
    let doc = eva.export_identity("Eva Ruiz").unwrap();
    std::fs::write(dir.join("eva.cid.json"), &doc).unwrap();
    luis.import_contact(&cred(), &doc).unwrap();
    let ids = luis.identities();
    let own = ids.iter().find(|i| i.local).unwrap().fingerprint.to_hex();
    let ana = ids.iter().find(|i| i.name.starts_with("Ana")).unwrap();
    let ana = ana.fingerprint.to_hex();
    for (id, name) in [(&own, "luis"), (&ana, "ana")] {
        let doc = luis.export_identity(id).unwrap();
        eva.import_contact(&cred(), &doc).unwrap();
        let card = dir.join(format!("de-eva-para-{name}.crp"));
        eva.create_card(&cred(), None, id, &card, false).unwrap();
    }
    luis.receive_message(&cred(), &dir.join("de-eva-para-luis.crp"))
        .unwrap();
    luis.create_group(
        &cred(),
        None,
        "Equipo de proyecto",
        &[ana, "Eva Ruiz".into()],
    )
    .unwrap();
    let out = dir.join("para-el-grupo");
    std::fs::create_dir(&out).unwrap();
    let draft = MessageDraft {
        text: Secret::new("Reunión el martes.".into()),
        attachments: vec![],
    };
    let r = luis
        .send_group_message(&cred(), "Equipo de proyecto", draft, &out)
        .unwrap();
    let mine = r.sent.iter().find(|s| s.peer.name.starts_with("Ana"));
    mine.unwrap().output.clone()
}

/// Importa a Eva y su tarjeta en la aplicación.
fn meet_eva(app: &mut CryptonApp, ctx: &egui::Context, dir: &Path) {
    app.submit(
        ctx,
        Job::ImportContact {
            credential: cred(),
            path: dir.join("eva.cid.json"),
        },
    );
    settle(app);
    app.fingerprint = None;
    app.receive_file(ctx, dir.join("de-eva-para-ana.crp"));
    settle(app);
    app.mail(ctx, Action::List);
    settle(app);
}

/// App con la sesión abierta.
fn unlocked(home: PathBuf) -> CryptonApp {
    let mut app = CryptonApp::new(home, Profile::Minimal, Startup::NotPortable);
    app.worker.submit(
        Job::Unlock {
            account: None,
            credential: cred(),
            key_file: None,
        },
        || {},
    );
    loop {
        if let Some(d) = app.worker.poll() {
            assert!(matches!(d.result, Ok(Outcome::Unlocked(..))));
            app.handle(d);
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(app.active());
    app
}

/// Espera a que termine la operación en curso y la entrega a la app.
pub(super) fn settle(app: &mut CryptonApp) {
    for _ in 0..6000 {
        match app.worker.poll() {
            Some(d) => {
                app.handle(d);
                return;
            }
            None if app.worker.busy().is_none() => return,
            None => std::thread::sleep(Duration::from_millis(10)),
        }
    }
}

/// Dibuja una pantalla y comprueba que nada se sale por la derecha. Con
/// `out`, guarda además la captura (necesita GPU).
fn shot(
    out: Option<&Path>,
    name: &str,
    width: f32,
    app: CryptonApp,
    prepare: impl FnOnce(&mut CryptonApp, &egui::Context),
) -> CryptonApp {
    let mut app = app;
    // Cada captura usa un contexto nuevo: hay que volver a aplicar el tema.
    app.theme_applied = None;
    let lang = app.lang;
    let mut harness = Harness::builder()
        .with_size(egui::vec2(width, 1500.0))
        .with_pixels_per_point(1.0)
        .build_ui_state(|ui, app: &mut CryptonApp| app.draw(ui), app);
    harness.run_steps(2);
    let ctx = harness.ctx.clone();
    harness.input_mut().focused = !name.ends_with("sin-foco");
    prepare(harness.state_mut(), &ctx);
    settle(harness.state_mut());
    harness.run_steps(4);
    let name = format!("{}-{name}-{}", lang.code(), width as u32);
    let limit = f64::from(width) + 0.5;
    let outside: Vec<String> = harness
        .query_all_by(move |n| n.bounding_box().is_some_and(|b| b.x1 > limit))
        .map(|n| {
            let n = n.accesskit_node();
            format!(
                "{:?} {:?} (x1 = {:?})",
                n.role(),
                n.label().or_else(|| n.value()).unwrap_or_default(),
                n.bounding_box().map(|b| b.x1)
            )
        })
        .collect();
    assert!(
        outside.is_empty(),
        "{name}: elementos fuera de la ventana:\n{}",
        outside.join("\n")
    );
    // Con `CRYPTON_SNAPSHOT_ONLY` solo se guardan las que contienen ese texto.
    let wanted = std::env::var("CRYPTON_SNAPSHOT_ONLY").map_or(true, |only| name.contains(&only));
    if let Some(out) = out.filter(|_| wanted) {
        let img = harness.render().expect("render");
        img.save(out.join(format!("{name}.png"))).unwrap();
    }
    // Recupera el estado para la siguiente captura.
    std::mem::replace(
        harness.state_mut(),
        CryptonApp::new(PathBuf::new(), Profile::Minimal, Startup::NotPortable),
    )
}

/// Todas las pantallas en un idioma; cada ancho en su hilo y con su almacén.
fn all_screens(out: Option<&Path>, lang: Lang) {
    std::thread::scope(|s| {
        for width in [540.0, 700.0, 900.0, 1200.0] {
            s.spawn(move || screens_at(out, lang, width));
        }
    });
}

fn screens_at(out: Option<&Path>, lang: Lang, width: f32) {
    let dir = tempfile::tempdir().unwrap();
    let (home, input, ct) = fixture(dir.path());
    let letter = dir.path().join("carta.crp");
    letters(dir.path(), &home, &["carta.crp".into()]);

    // Sin preferencia guardada, la app toma el idioma del hilo.
    i18n::set_lang(lang);
    let empty = dir.path().join(format!("vacio-{}-{width}", lang.code()));
    let first = CryptonApp::new(empty.clone(), Profile::Minimal, Startup::NotPortable);
    assert_eq!(first.lang, lang);
    let first = shot(out, "00-primer-uso", width, first, |_, _| {});
    let _ = shot(out, "00-restaurar", width, first, |a, _| {
        a.restore.active = true;
        a.restore.backup = Some(dir.path().join("copia de seguridad del almacén.json"));
    });
    let _ = shot(
        out,
        "00-credencial-debil",
        width,
        CryptonApp::new(empty.clone(), Profile::Minimal, Startup::NotPortable),
        |a, _| {
            a.cred_input = "contraseña2024".into();
            a.cred_confirm = "contraseña".into();
        },
    );
    let _ = shot(
        out,
        "00-credencial-sugerida",
        width,
        CryptonApp::new(empty.clone(), Profile::Minimal, Startup::NotPortable),
        |a, _| {
            let phrase = "puente lana tigre yogur radio nube costa";
            a.cred_input = phrase.into();
            a.cred_confirm = phrase.into();
            a.suggested = phrase.into();
        },
    );
    let locked = CryptonApp::new(home.clone(), Profile::Minimal, Startup::NotPortable);
    let c = ct.clone();
    shot(out, "00-acceso", width, locked, |a, _| {
        a.open_after_unlock(vec![c]);
    });

    let mut app = unlocked(home.clone());
    for s in Section::ALL {
        app = shot(
            out,
            &format!("{:02}-{}", s.number(), s.label()),
            width,
            app,
            |a, _| {
                a.section = s;
            },
        );
    }
    for local in [true, false] {
        app = shot(
            out,
            if local {
                "50-huella-propia"
            } else {
                "51-huella-contacto"
            },
            width,
            app,
            |a, _| {
                a.section = Section::Identities;
                let id = a.identities.iter().find(|i| i.local == local).unwrap();
                let mut d = FingerprintDialog::new(id.fingerprint);
                if !local {
                    d.claim = id.fingerprint.words_text();
                }
                a.fingerprint = Some(d);
            },
        );
    }
    app = shot(out, "52-renovar", width, app, |a, _| {
        a.fingerprint = None;
        let id = a.identities.iter().find(|i| i.local).unwrap();
        a.rotate = Some(RotateDialog {
            fingerprint: id.fingerprint,
            old_name: id.name.clone(),
            new_name: id.name.clone(),
        });
    });
    // Guardian con averías detectadas durante la sesión.
    app = shot(out, "54-guardian-averias", width, app, |a, _| {
        a.rotate = None;
        a.section = Section::Guardian;
        a.watch.storage = Some(crypton_api::StorageHealth {
            log_bytes: 0,
            log_unreadable: 3,
            log_future: 2,
            free_bytes: Some(40 * 1024 * 1024),
            open_to_others: Some(true),
        });
        a.watch.trend = crypton_api::guardian::Trend {
            clock_back_secs: 3600,
            log_shrunk: true,
        };
        a.last_check = Some((crypton_api::now_unix(), "comprobación de Guardian"));
    });
    let copies = tempfile::tempdir().unwrap();
    app = shot(out, "56-guardian-otra-copia", width, app, |a, ctx| {
        a.section = Section::Guardian;
        let (_, key, package) = super::watch::damaged_medium(copies.path());
        a.release_key = Some(key);
        a.check_copy(ctx, &package);
        settle(a);
    });
    app = shot(out, "56-guardian-copia-alterada", width, app, |a, ctx| {
        a.check_copy(ctx, &copies.path().join("CRYPTON"));
    });
    app.copy_check = None;
    app.release_key = None;
    app = shot(out, "55-guardian-plan", width, app, |a, _| {
        let temp = a.home.join(".crypton-resto.tmp");
        let old = std::time::SystemTime::now() - Duration::from_secs(3600);
        std::fs::File::create(temp)
            .unwrap()
            .set_modified(old)
            .unwrap();
        a.health = a.worker.health();
        a.prepare(crypton_api::guardian::Action::CleanTemporaries);
        assert!(a.plan.is_some());
    });
    app.apply_plan();
    // Software alterado, y la confirmación antes de repararlo.
    let medium = tempfile::tempdir().unwrap();
    let (startup, key, _) = super::watch::damaged_medium(medium.path());
    let before = std::mem::replace(&mut app.startup, startup);
    let embedded = app.release_key.replace(key);
    for dark in [false, true] {
        app.prefs.appearance = dark.then_some(Appearance::Dark);
        let tag = if dark { "-oscuro" } else { "" };
        app = shot(out, &format!("56-bloqueado{tag}"), width, app, |_, _| {});
        app = shot(out, &format!("57-reparar{tag}"), width, app, |a, _| {
            a.prepare(crypton_api::guardian::Action::RepairSoftware);
            assert!(a.plan.is_some());
        });
        app.plan = None;
    }
    app.prefs.appearance = None;
    app.startup = before;
    app.release_key = embedded;
    app.watch.restart(vec![]);
    app.last_check = None;
    // Con los primeros pasos ocultos queda el recordatorio de la copia.
    app = shot(out, "53-inicio-recordatorio", width, app, |a, _| {
        a.rotate = None;
        a.section = Section::Home;
        a.prefs.steps_hidden = true;
    });
    // Solo para verlas: las medidas no cambian con el color.
    if out.is_some() && width == 900.0 {
        app.prefs.appearance = Some(Appearance::Dark);
        app.prefs.steps_hidden = false;
        for s in Section::ALL {
            app = shot(
                out,
                &format!("60-oscuro-{}", s.label()),
                width,
                app,
                |a, _| a.section = s,
            );
        }
        app = shot(out, "61-oscuro-huella", width, app, |a, _| {
            let id = a.identities.iter().find(|i| !i.local).unwrap();
            a.fingerprint = Some(FingerprintDialog::new(id.fingerprint));
        });
        app.fingerprint = None;
        app.prefs.appearance = None;
    }
    app.prefs.steps_hidden = false;
    let i = input.clone();
    app = shot(out, "20-cifrar-destinatarios", width, app, |a, _| {
        a.section = Section::Encrypt;
        a.set_encrypt_input(i);
        a.enc.step = enc_step::RECIPIENTS;
        let all: Vec<_> = a.identities.iter().map(|i| i.fingerprint).collect();
        a.groups.set("Equipo de proyecto", all.clone());
        a.groups.set("Familia", all.clone());
        a.enc.group_name = "Familia".into();
        a.last_recipients.extend(all);
    });
    app = shot(out, "21-cifrar-revision", width, app, |a, _| {
        a.section = Section::Encrypt;
        let all: Vec<_> = a.identities.iter().map(|i| i.fingerprint).collect();
        a.enc.selected.extend(all);
        a.enc.step = enc_step::REVIEW;
    });
    app = shot(out, "21-cifrar-nota", width, app, |a, _| {
        a.start_note();
        a.enc.step = enc_step::FILE;
        let note = a.enc.note.as_mut().unwrap().expose_mut();
        note.push_str("Reunión el martes a las 9.");
    });
    app = shot(out, "21-cifrar-nota-revision", width, app, |a, _| {
        a.enc.step = enc_step::REVIEW;
    });
    let (i, o) = (input.clone(), dir.path().join("resultado.crp"));
    app = shot(out, "22-cifrar-resultado", width, app, |a, ctx| {
        a.set_encrypt_input(i.clone());
        let recipients = a.identities.iter().map(|i| i.fingerprint).collect();
        a.submit_from(
            ctx,
            Section::Encrypt,
            Job::Encrypt {
                credential: cred(),
                input: i,
                output: o,
                recipients,
                sign_as: None,
                overwrite: false,
                hide_recipient_count: false,
                hybrid: false,
            },
        );
    });
    app = shot(out, "22-cifrar-borrar-original", width, app, |a, _| {
        a.enc.originals.asking = true;
    });
    app = shot(out, "80-ayuda", width, app, |a, _| a.help.open = true);
    app = shot(out, "80-ayuda-buscar", width, app, |a, _| {
        a.help.query = "he olvidado la contraseña".into();
    });
    app = shot(out, "80-ayuda-ficha", width, app, |a, _| {
        a.help.card = Some(crate::help::help().cards[0].title.clone());
    });
    app = shot(out, "81-inicio-avisos", width, app, |a, _| {
        a.help.open = false;
        a.section = Section::Home;
        a.warn_failed_logins(crypton_api::FailedLogins {
            count: 3,
            last_unix: Some(crypton_api::now_unix() - 7200),
        });
        a.note_plain_file(input.clone());
        a.plain.ask = Some(input.clone());
    });
    app = shot(out, "82-cerrar", width, app, |a, _| a.plain.leaving = true);
    app.plain.leaving = false;
    app.failed_logins = None;
    let c = ct.clone();
    app = shot(out, "30-descifrar", width, app, |a, ctx| {
        a.section = Section::Decrypt;
        a.set_decrypt_input(ctx, c);
    });
    let c = ct.clone();
    app = shot(out, "31-descifrar-verificado", width, app, |a, ctx| {
        a.section = Section::Decrypt;
        a.submit_from(
            ctx,
            Section::Decrypt,
            Job::Verify {
                credential: cred(),
                input: c,
            },
        );
    });
    app = shot(out, "31-descifrar-leer", width, app, |a, ctx| {
        a.read_text(ctx)
    });
    assert!(app.dec.text.is_some(), "{:?}", app.dec.error);
    let c = ct.clone();
    app = shot(out, "32-descifrar-varios", width, app, |a, _| {
        a.section = Section::Decrypt;
        a.dec = crate::app::DecryptForm {
            input: Some(c.clone()),
            extra: vec![c],
            ..Default::default()
        };
    });
    // Un resto de otro descifrado, cortado de golpe.
    std::fs::write(dir.path().join(".crypton-Ab12Cd.tmp"), "a medias").unwrap();
    // Uno se abre y el otro falla: un archivo que no es un contenedor.
    let items = vec![
        (ct.clone(), dir.path().join(format!("{lang:?}-{width}.txt"))),
        (input.clone(), dir.path().join("no.txt")),
    ];
    app = shot(
        out,
        "33-descifrar-varios-resultado",
        width,
        app,
        |a, ctx| {
            a.submit_from(
                ctx,
                Section::Decrypt,
                Job::DecryptMany {
                    credential: cred(),
                    items,
                    overwrite: false,
                    require_signature: false,
                },
            );
        },
    );
    let f = letter.clone();
    app = shot(out, "70-mensaje-recibido", width, app, |a, ctx| {
        a.receive_file(ctx, f);
    });
    app = shot(out, "71-mensaje-escribir", width, app, |a, _| {
        a.mail.reveal();
        a.mail.text = "Recibido. ¿Llevo los planos?".into();
        a.mail.attach(vec![input.clone()]);
    });
    assert!(a_reply_is_possible(&app));
    if out.is_some() && width == 900.0 {
        app.prefs.appearance = Some(Appearance::Dark);
        app = shot(out, "72-oscuro-mensaje", width, app, |_, _| {});
        app.prefs.appearance = None;
    }
    app = shot(out, "71-mensaje-sin-foco", width, app, |_, _| {});
    app = shot(out, "71-mensaje-aviso-bloqueo", width, app, |a, _| {
        let then = crypton_api::now_unix() + 20 - a.session.inactivity_timeout();
        let c = crypton_api::SessionCredential::new(&cred());
        a.session.on_authenticated(c, then);
    });
    // Sesión recién usada: si no, en un equipo lento se bloquearía a mitad de la prueba.
    let c = crypton_api::SessionCredential::new(&cred());
    app.session.on_authenticated(c, crypton_api::now_unix());
    app = shot(out, "73-mensaje-borrar", width, app, |a, _| {
        a.mail.ask(false)
    });
    app.mail.close_dialog();
    let f = group_letter(dir.path());
    app = shot(out, "75-grupo-recibido", width, app, |a, ctx| {
        a.mail.text.clear();
        a.mail.attachments.clear();
        a.receive_file(ctx, f);
    });
    app = shot(out, "76-grupo-falta-una-tarjeta", width, app, |a, ctx| {
        // La pantalla puede estar pidiendo la lista: con el hilo ocupado se descartaría.
        settle(a);
        let id = a.mail.opened_id().unwrap();
        a.mail(ctx, Action::GroupAdopt { id: id.clone() });
        settle(a);
        a.mail(ctx, Action::List);
        settle(a);
        a.mail.group = Some(a.mail.groups()[0].id.clone());
        a.mail(ctx, Action::Read { id });
    });
    app = shot(out, "77-grupo-escribir", width, app, |a, ctx| {
        settle(a);
        meet_eva(a, ctx, dir.path());
        let g = a.mail.groups()[0].clone();
        assert!(g.members.iter().all(|m| m.messages_left > 0));
        a.mail.forget_group = Some(g.id.clone());
        a.mail.group = Some(g.id);
        a.mail.group_form = Some(Default::default());
        a.mail.text = "Allí estaré.".into();
    });
    if out.is_some() && width == 900.0 {
        app.prefs.appearance = Some(Appearance::Dark);
        app = shot(out, "78-oscuro-grupo", width, app, |_, _| {});
        app.prefs.appearance = None;
    }
    let f = letter.clone();
    app = shot(out, "74-descifrar-mensaje", width, app, |a, ctx| {
        a.section = Section::Decrypt;
        a.set_decrypt_input(ctx, f);
    });
    let c = ct.clone();
    let _ = shot(out, "40-contenedores", width, app, |a, ctx| {
        a.section = Section::Containers;
        a.inspect_container(ctx, c);
    });
    i18n::set_lang(Lang::Es);
}

fn a_reply_is_possible(app: &CryptonApp) -> bool {
    app.mail.conversations().iter().any(|c| c.messages_left > 0)
}

fn save_snapshots(lang: Lang) {
    let Some(out) = std::env::var_os("CRYPTON_SNAPSHOT_DIR").map(PathBuf::from) else {
        eprintln!("CRYPTON_SNAPSHOT_DIR sin definir: no se generan capturas");
        return;
    };
    // De idioma en idioma: con ocho dispositivos gráficos a la vez aborta.
    static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    std::fs::create_dir_all(&out).unwrap();
    all_screens(Some(&out), lang);
}

#[test]
#[ignore = "necesita GPU; ver la cabecera del módulo"]
fn snapshots_es() {
    save_snapshots(Lang::Es);
}

#[test]
#[ignore = "necesita GPU; ver la cabecera del módulo"]
fn snapshots_en() {
    save_snapshots(Lang::En);
}

/// Sin GPU: las mismas pantallas, solo la comprobación de márgenes.
#[test]
fn screens_fit_in_spanish() {
    all_screens(None, Lang::Es);
}

#[test]
fn screens_fit_in_english() {
    all_screens(None, Lang::En);
}

/// El idioma se aplica al momento y se guarda como preferencia de la
/// interfaz, fuera del almacén de claves.
#[test]
fn language_switch_is_immediate_and_saved_outside_the_keystore() {
    let dir = tempfile::tempdir().unwrap();
    let (home, _, _) = fixture(dir.path());
    i18n::set_lang(Lang::Es);
    let keystore = std::fs::read(home.join("keystore.json")).unwrap();

    let mut app = unlocked(home.clone());
    assert_eq!(app.lang, Lang::Es);
    app.set_language(Lang::En);
    assert_eq!(i18n::lang(), Lang::En);
    assert_eq!(tr("Configuración"), "Settings");
    assert_eq!(
        enc_step::NAMES.map(tr),
        [
            "File",
            "Recipients",
            "Review",
            "Authorize and encrypt",
            "Result"
        ]
    );
    assert_eq!(
        dec_step::NAMES.map(tr),
        [
            "Container",
            "Verification",
            "Destination",
            "Decrypt",
            "Result"
        ]
    );
    assert_eq!(app.dialog.labels_mut().cancel, "Cancel");
    assert!(home.join(crate::prefs::FILE).is_file());
    assert_eq!(
        std::fs::read(home.join("keystore.json")).unwrap(),
        keystore,
        "el almacén de claves no cambia"
    );

    // Al volver a abrir, aunque el hilo esté en español, manda la preferencia.
    i18n::set_lang(Lang::Es);
    let again = CryptonApp::new(home.clone(), Profile::Minimal, Startup::NotPortable);
    assert_eq!(again.lang, Lang::En);
    assert_eq!(i18n::lang(), Lang::En);
    i18n::set_lang(Lang::Es);
}

/// Doble clic en un contenedor: se abre en su sección al iniciar sesión, solo
/// seleccionado; descifrar sigue siendo decisión del usuario.
#[test]
fn files_given_at_startup_open_after_unlock() {
    let dir = tempfile::tempdir().unwrap();
    let (home, input, ct) = fixture(dir.path());
    i18n::set_lang(Lang::Es);
    let ctx = egui::Context::default();
    let mut app = CryptonApp::new(home.clone(), Profile::Minimal, Startup::NotPortable);
    app.open_after_unlock(vec![ct.clone()]);
    app.open_pending(&ctx);
    assert!(app.dec.input.is_none(), "sin sesión no se abre nada");

    let mut app = unlocked(home);
    app.open_after_unlock(vec![ct.clone()]);
    app.open_pending(&ctx);
    assert_eq!(app.section, Section::Decrypt);
    assert_eq!(app.dec.input.as_ref(), Some(&ct));
    assert!(app.pending_open.is_empty() && app.dec.result.is_none());
    settle(&mut app);
    assert!(app.inspection_of(Some(&ct)).is_some_and(|r| r.is_ok()));

    app.open_after_unlock(vec![ct.clone(), ct.with_extension("no")]);
    app.open_pending(&ctx);
    assert_eq!(app.section, Section::Encrypt, "no todos son contenedores");
    app.open_after_unlock(vec![input.clone()]);
    app.open_pending(&ctx);
    assert_eq!(app.enc.input.as_ref(), Some(&input));
}

/// Primeros pasos: el archivo de prueba no pisa nada, queda listo para cifrarlo
/// para uno mismo y, tras cifrarlo, el paso se recuerda.
#[test]
fn first_steps_test_file_and_preferences() {
    let dir = tempfile::tempdir().unwrap();
    let (home, _, _) = fixture(dir.path());
    i18n::set_lang(Lang::Es);
    let mut app = unlocked(home.clone());
    let busy = dir.path().join("ocupada");
    std::fs::create_dir(&busy).unwrap();
    let taken = busy.join("prueba-crypton.txt");
    std::fs::write(&taken, "mis notas").unwrap();
    app.start_test_file(&busy);
    assert_eq!(std::fs::read(&taken).unwrap(), b"mis notas");
    assert!(app.enc.input.is_none());

    app.start_test_file(dir.path());
    app.start_test_file(dir.path());
    assert_eq!(app.section, Section::Encrypt);
    let input = app.enc.input.clone().unwrap();
    let own = app.current_identity().unwrap().fingerprint;
    assert_eq!(app.enc.selected.iter().copied().collect::<Vec<_>>(), [own]);
    assert!(!app.prefs.tested);
    let ctx = egui::Context::default();
    app.submit(
        &ctx,
        Job::Encrypt {
            credential: cred(),
            input: input.clone(),
            output: input.with_extension("crp"),
            recipients: vec![own],
            sign_as: None,
            overwrite: false,
            hide_recipient_count: false,
            hybrid: false,
        },
    );
    settle(&mut app);
    app.prefs.lock_minutes = Some(1);
    app.prefs.appearance = Some(Appearance::Dark);
    app.save_prefs();

    let mut again = unlocked(home);
    assert!(again.prefs.tested);
    assert_eq!(again.prefs.appearance, Some(Appearance::Dark));
    let now = crypton_api::now_unix();
    again.lock_if_inactive(now + 50);
    assert!(again.active());
    again.lock_if_inactive(now + 70);
    assert!(!again.active(), "se bloquea al minuto elegido");
}

/// Importar un contacto abre la comparación; marcarlo quita el aviso.
#[test]
fn importing_a_contact_offers_the_comparison() {
    let dir = tempfile::tempdir().unwrap();
    let (home, _, _) = fixture(dir.path());
    let mut app = unlocked(home);
    let ctx = egui::Context::default();
    let fingerprint = app
        .identities
        .iter()
        .find(|i| !i.local)
        .unwrap()
        .fingerprint;
    app.submit(
        &ctx,
        Job::RemoveContact {
            credential: cred(),
            fingerprint,
        },
    );
    settle(&mut app);
    app.submit(
        &ctx,
        Job::ImportContact {
            credential: cred(),
            path: dir.path().join("luis.cid.json"),
        },
    );
    settle(&mut app);
    let fp = app.fingerprint.as_ref().unwrap().fingerprint;
    app.submit(
        &ctx,
        Job::VerifyContact {
            credential: cred(),
            fingerprint: fp,
            verified: true,
            claim: Some(fp.words_text()),
        },
    );
    settle(&mut app);
    assert!(app.identities.iter().all(|i| i.verified));
}

/// Recibir, responder y borrar desde la pantalla. El texto desaparece al enviarlo
/// y al bloquear la sesión.
#[test]
fn messages_from_the_screen() {
    let dir = tempfile::tempdir().unwrap();
    let (home, _, _) = fixture(dir.path());
    letters(dir.path(), &home, &["m1.crp".into(), "m2.crp".into()]);
    let p = |n: &str| dir.path().join(n);
    let mut app = unlocked(home);
    let ctx = egui::Context::default();

    app.receive_file(&ctx, p("m1.crp"));
    assert_eq!(app.section, Section::Messages);
    settle(&mut app);
    assert!(app.mail.opened_text().unwrap().contains("jueves"));
    // Quien escribe queda elegido para responderle.
    let luis = app.identities.iter().find(|i| !i.local).unwrap();
    assert_eq!(app.mail.peer, Some(luis.fingerprint));

    app.mail.me = app.current_identity().map(|i| i.fingerprint);
    app.mail.text = "de acuerdo".into();
    // Si no se puede guardar el archivo, lo escrito no se pierde.
    app.send_pending(&ctx, Pending::Text, p("no-existe").join("r.crp"));
    settle(&mut app);
    assert_eq!(app.mail.text, "de acuerdo");
    app.send_pending(&ctx, Pending::Text, p("r.crp"));
    settle(&mut app);
    assert!(app.mail.text.is_empty());
    let other = Crypton::open(&p("otro")).unwrap();
    other.receive_message(&cred(), &p("r.crp")).unwrap();

    app.mail(&ctx, Action::List);
    settle(&mut app);
    let id = app.mail.conversations()[0].inbox[0].id.clone();
    app.mail(&ctx, Action::Delete { id });
    settle(&mut app);
    assert!(app.mail.opened_text().is_none());

    // El mensaje llega con la sesión ya bloqueada: no se enseña.
    app.mail.text = "a medias".into();
    app.receive_file(&ctx, p("m2.crp"));
    app.on_locked("bloqueo");
    settle(&mut app);
    assert!(app.mail.text.is_empty() && app.mail.opened_text().is_none());
    assert!(app.mail.conversations().is_empty() && app.mail.peer.is_none());
}

/// Lo escrito no se queda en el historial de deshacer del editor.
#[test]
fn the_editor_forgets_what_was_sent() {
    use egui::text_edit::TextEditState;
    let dir = tempfile::tempdir().unwrap();
    let (home, _, _) = fixture(dir.path());
    letters(dir.path(), &home, &[]);
    let mut app = unlocked(home);
    app.section = Section::Messages;
    app.mail.peer = app
        .identities
        .iter()
        .find(|i| !i.local)
        .map(|i| i.fingerprint);
    let mut h = Harness::builder()
        .with_size(egui::vec2(900.0, 1500.0))
        .build_ui_state(|ui, app: &mut CryptonApp| app.draw(ui), app);
    h.run_steps(2);
    settle(h.state_mut());
    h.run_steps(2);
    let editor = super::messages::editor_id();
    h.get_by_role(egui::accesskit::Role::MultilineTextInput)
        .focus();
    h.run_steps(1);
    h.get_by_role(egui::accesskit::Role::MultilineTextInput)
        .type_text("muy secreto");
    h.run_steps(2);
    assert_eq!(h.state().mail.text, "muy secreto");
    assert!(TextEditState::load(&h.ctx, editor).is_some());
    h.state_mut().on_locked("bloqueo");
    h.run_steps(1);
    assert!(h.state().mail.text.is_empty());
    assert!(TextEditState::load(&h.ctx, editor).is_none());
}

/// Una nota se escribe, se cifra y se lee sin que el texto pase por el disco, y
/// desaparece de la memoria al bloquear.
#[test]
fn a_note_never_touches_the_disk() {
    use egui::accesskit::Role::MultilineTextInput;
    use egui::text_edit::TextEditState;
    const TEXT: &str = "el tesoro está en la isla";
    let dir = tempfile::tempdir().unwrap();
    let (home, _, _) = fixture(dir.path());
    let mut app = unlocked(home);
    app.section = Section::Encrypt;
    let mut h = Harness::builder()
        .with_size(egui::vec2(900.0, 1500.0))
        .build_ui_state(|ui, app: &mut CryptonApp| app.draw(ui), app);
    let editor = super::encrypt::note_id();
    let write = |h: &mut Harness<'_, CryptonApp>| {
        h.run_steps(2);
        h.get_by_label("Escribir una nota…").click();
        h.run_steps(2);
        h.get_by_role(MultilineTextInput).focus();
        h.run_steps(1);
        h.get_by_role(MultilineTextInput).type_text(TEXT);
        h.run_steps(2);
        let app = h.state();
        assert_eq!(app.enc.note.as_ref().unwrap().expose(), TEXT);
        assert!(app.capture_blocked);
        assert!(TextEditState::load(&h.ctx, editor).is_some());
    };
    write(&mut h);
    h.state_mut().on_locked("bloqueo");
    h.run_steps(1);
    assert!(h.state().enc.note.is_none());
    assert!(TextEditState::load(&h.ctx, editor).is_none());

    let home = h.state().home.clone();
    *h.state_mut() = unlocked(home);
    h.state_mut().section = Section::Encrypt;
    write(&mut h);
    h.get_by_label("Siguiente: destinatarios").click();
    h.run_steps(2);
    let ctx = h.ctx.clone();
    let app = h.state_mut();
    let me = app.identities.iter().find(|i| i.local).unwrap().fingerprint;
    app.enc.selected.insert(me);
    app.enc.step = enc_step::REVIEW;
    app.target = Some(super::Target::EncryptOutput);
    app.handle_picked(&ctx, dir.path().join("secreto"));
    let saved = dir.path().join("secreto.txt.crp");
    assert_eq!(app.enc.output.as_ref(), Some(&saved));
    h.run_steps(2);
    h.get_by_label("Autorizar y cifrar").click();
    h.run_steps(1);
    settle(h.state_mut());
    h.run_steps(2);
    assert!(h.state().enc.result.is_some(), "{:?}", h.state().enc.error);
    assert!(h.state().enc.note.is_none(), "cifrada, ya no hace falta");
    assert!(TextEditState::load(&h.ctx, editor).is_none());

    let app = h.state_mut();
    app.section = Section::Decrypt;
    app.set_decrypt_input(&ctx, saved.clone());
    settle(app);
    h.run_steps(2);
    h.get_by_label("Verificar autenticidad").click();
    h.run_steps(1);
    settle(h.state_mut());
    h.run_steps(2);
    let read = |h: &mut Harness<'_, CryptonApp>| {
        h.get_by_label("Leer sin guardar").click();
        h.run_steps(1);
        settle(h.state_mut());
        h.run_steps(2);
        assert!(h.query_by_label(TEXT).is_some());
    };
    read(&mut h);
    h.get_by_label("Cerrar el texto").click();
    h.run_steps(2);
    assert!(h.query_by_label(TEXT).is_none());
    read(&mut h);
    h.state_mut().section = Section::Home;
    h.run_steps(2);
    assert!(h.state().dec.text.is_none(), "al cambiar de sección");
    h.state_mut().section = Section::Decrypt;
    h.run_steps(2);
    read(&mut h);
    h.state_mut().on_locked("bloqueo");
    assert!(h.state().dec.text.is_none(), "al bloquear");

    // Si la sesión se bloquea mientras se abre, no se enseña.
    let home = h.state().home.clone();
    let mut app = unlocked(home);
    app.dec.input = Some(saved);
    app.read_text(&ctx);
    app.on_locked("bloqueo");
    settle(&mut app);
    assert!(app.dec.text.is_none());

    let mut folders = vec![dir.path().to_path_buf()];
    while let Some(f) = folders.pop() {
        for e in std::fs::read_dir(f).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                folders.push(p);
            } else if let Ok(data) = std::fs::read(&p) {
                let found = data.windows(TEXT.len()).any(|w| w == TEXT.as_bytes());
                assert!(!found, "sin cifrar en {}", p.display());
            }
        }
    }
}

/// Recibir de un grupo, adoptarlo, responder a todos y cambiarlo.
#[test]
fn groups_from_the_screen() {
    let dir = tempfile::tempdir().unwrap();
    let (home, _, _) = fixture(dir.path());
    letters(dir.path(), &home, &[]);
    let file = group_letter(dir.path());
    let p = |n: &str| dir.path().join(n);
    let mut app = unlocked(home);
    let ctx = egui::Context::default();
    app.receive_file(&ctx, file);
    settle(&mut app);
    let id = app.mail.opened_id().unwrap();
    app.mail(&ctx, Action::GroupAdopt { id });
    settle(&mut app);
    app.mail(&ctx, Action::List);
    settle(&mut app);
    let g = app.mail.groups()[0].clone();
    app.mail.group = Some(g.id.clone());

    // A Eva no se le puede escribir: no sale nada y el texto sigue ahí.
    std::fs::create_dir(p("salida")).unwrap();
    app.mail.text = "voy".into();
    app.send_to_group(&ctx, false, p("salida"));
    settle(&mut app);
    assert_eq!(app.mail.text, "voy");
    assert_eq!(std::fs::read_dir(p("salida")).unwrap().count(), 0);

    // Llega su tarjeta: lo que está a medio escribir sigue yendo al grupo.
    meet_eva(&mut app, &ctx, dir.path());
    assert_eq!(app.mail.group.as_ref(), Some(&g.id));
    app.send_to_group(&ctx, false, p("salida"));
    settle(&mut app);
    assert!(app.mail.text.is_empty());
    let files: Vec<_> = std::fs::read_dir(p("salida"))
        .unwrap()
        .map(|f| f.unwrap().path())
        .collect();
    assert_eq!(files.len(), 2);
    for who in ["otro", "eva"] {
        let c = Crypton::open(&p(who)).unwrap();
        let opened = files
            .iter()
            .filter(|f| c.receive_message(&cred(), f).is_ok());
        assert_eq!(opened.count(), 1);
    }

    // Quitar a Luis y cambiar el nombre: solo se piden las diferencias.
    let eva = app
        .identities
        .iter()
        .find(|i| i.name == "Eva Ruiz")
        .unwrap();
    let eva = eva.fingerprint;
    app.mail.group_form = Some(super::mail_groups::GroupForm::edit(&g));
    let form = app.mail.group_form.as_mut().unwrap();
    form.name = "Las dos".into();
    form.members.retain(|m| *m == eva);
    let action = app.group_action().unwrap();
    assert!(
        matches!(&action, Action::GroupEdit { edit, .. } if edit.add.is_empty() && edit.remove.len() == 1)
    );
    app.mail(&ctx, action);
    settle(&mut app);
    assert!(app.mail.group_form.is_none());
    app.mail(&ctx, Action::List);
    settle(&mut app);
    let g = &app.mail.groups()[0];
    assert_eq!((g.name.as_str(), g.members.len()), ("Las dos", 1));

    app.on_locked("bloqueo");
    assert!(app.mail.groups().is_empty() && app.mail.group.is_none());
}

/// Lo que queda sin cifrar: el original se borra solo tras comprobar el
/// contenedor, lo descifrado se recuerda y cerrar la ventana avisa antes.
#[test]
fn what_is_left_unencrypted_is_remembered() {
    use egui::{ViewportCommand, ViewportEvent, ViewportId};
    let dir = tempfile::tempdir().unwrap();
    let (home, input, _) = fixture(dir.path());
    let content = std::fs::read(&input).unwrap();
    let mut h = Harness::builder()
        .with_size(egui::vec2(900.0, 1500.0))
        .build_ui_state(
            |ui, app: &mut CryptonApp| app.draw(ui),
            unlocked(home.clone()),
        );
    let click = |h: &mut Harness<'_, CryptonApp>, label: &str| {
        h.run_steps(2);
        h.get_by_label(label).click();
        h.run_steps(1);
        settle(h.state_mut());
        h.run_steps(2);
    };

    // Cifrar con nombre neutro.
    let app = h.state_mut();
    app.section = Section::Encrypt;
    app.set_encrypt_input(input.clone());
    let me = app.identities.iter().find(|i| i.local).unwrap().fingerprint;
    app.enc.selected.insert(me);
    app.enc.step = enc_step::REVIEW;
    click(&mut h, "Ocultar el nombre del archivo");
    click(&mut h, "Autorizar y cifrar");
    let ct = h.state().enc.result.as_ref().unwrap().output.clone();
    let name = ct.file_name().unwrap().to_str().unwrap();
    assert!(name.starts_with("documento-") && name.ends_with(".txt.crp"));

    // Un original que ha cambiado no se borra.
    std::fs::write(&input, b"otra cosa").unwrap();
    click(&mut h, "Borrar los originales…");
    assert!(input.exists(), "falta confirmar");
    click(&mut h, "Comprobar y borrar");
    assert!(input.exists());
    let result = h.state().enc.originals.result.clone().unwrap();
    assert_eq!(result.0, crate::theme::Level::Warn, "{}", result.1);
    std::fs::write(&input, &content).unwrap();
    click(&mut h, "Borrar los originales…");
    click(&mut h, "Comprobar y borrar");
    assert!(!input.exists(), "{:?}", h.state().enc.originals.result);

    // Al descifrarlo, se recuerda.
    let out = dir.path().join("abierto.txt");
    let ctx = h.ctx.clone();
    let app = h.state_mut();
    let job = Job::Decrypt {
        credential: cred(),
        input: ct,
        output: out.clone(),
        overwrite: false,
    };
    app.submit_from(&ctx, Section::Decrypt, job);
    settle(app);
    assert_eq!(app.plain_files(), std::slice::from_ref(&out));

    let close = |app: &mut CryptonApp| -> Vec<ViewportCommand> {
        let mut raw = egui::RawInput::default();
        let root = raw.viewports.entry(ViewportId::ROOT).or_default();
        root.events.push(ViewportEvent::Close);
        let mut o = egui::Context::default().run_ui(raw, |ui| app.close_guard(ui.ctx()));
        o.textures_delta.clear();
        let all = o.viewport_output.values();
        all.flat_map(|v| v.commands.clone()).collect()
    };
    let stopped = |c: &[ViewportCommand]| c.contains(&ViewportCommand::CancelClose);
    assert!(stopped(&close(h.state_mut())));
    h.run_steps(2);
    assert!(h.query_by_label("Quedan archivos sin cifrar").is_some());
    let shown = out.display().to_string();
    assert!(h.query_by_label(&shown).is_some());

    // Con la sesión bloqueada se dice cuántos, no cuáles.
    h.state_mut().on_locked("bloqueo");
    h.run_steps(2);
    assert!(h.query_by_label(&shown).is_none());
    assert!(stopped(&close(h.state_mut())));
    h.run_steps(2);
    click(&mut h, "Volver");

    // Otra cuenta no ve la lista; la misma, sí.
    let app = h.state_mut();
    let mut me = app.me.clone().unwrap();
    app.start_session(cred(), me.clone(), crypton_api::now_unix());
    app.section = Section::Home;
    click(&mut h, "Borrar…");
    assert!(out.exists(), "falta confirmar");
    click(&mut h, "Sí, borrar");
    assert!(!out.exists());
    assert!(!stopped(&close(h.state_mut())), "ya no queda nada");

    std::fs::write(&out, b"x").unwrap();
    let app = h.state_mut();
    app.note_plain_file(out.clone());
    me.name = "otra".into();
    app.start_session(cred(), me, crypton_api::now_unix());
    assert!(app.plain_files().is_empty());
    app.note_plain_file(out);
    h.run_steps(2);
    assert!(stopped(&close(h.state_mut())));
    click(&mut h, "Cerrar sin borrarlos");
    assert!(!stopped(&close(h.state_mut())), "ya se ha decidido");
}

/// Los intentos fallidos se dicen al entrar, y la ayuda funciona sin sesión.
#[test]
fn failed_logins_are_told_and_help_needs_no_session() {
    let dir = tempfile::tempdir().unwrap();
    let (home, _, _) = fixture(dir.path());
    let app = unlocked(home.clone());
    assert!(app.failed_logins.is_none());
    let c = Crypton::open(&home).unwrap();
    for _ in 0..2 {
        assert!(c
            .authenticate(&Credential::new("otra cosa".into()))
            .is_err());
    }
    let mut h = Harness::builder()
        .with_size(egui::vec2(900.0, 1500.0))
        .build_ui_state(|ui, app: &mut CryptonApp| app.draw(ui), unlocked(home));
    h.run_steps(2);
    assert!(h.state().failed_logins.as_ref().unwrap().contains(": 2."));
    h.get_by_label("Entendido").click();
    h.run_steps(2);
    assert!(h.state().failed_logins.is_none());

    h.state_mut().on_locked("bloqueo");
    h.run_steps(2);
    h.key_press(egui::Key::F1);
    h.run_steps(2);
    h.get_by_label("Crear tu identidad").click();
    h.run_steps(2);
    assert!(h.query_by_label("‹ Volver").is_some());
    h.key_press(egui::Key::Escape);
    h.run_steps(2);
    assert!(!h.state().help.open);
}

/// Al usar otra ventana, los textos privados dejan de verse y siguen ahí al volver.
#[test]
fn private_texts_are_covered_without_focus() {
    const NOTE: &str = "Las llaves están bajo la maceta";
    let dir = tempfile::tempdir().unwrap();
    let (home, _, _) = fixture(dir.path());
    letters(dir.path(), &home, &["carta.crp".into()]);
    let mut h = Harness::builder()
        .with_size(egui::vec2(900.0, 1500.0))
        .build_ui_state(|ui, app: &mut CryptonApp| app.draw(ui), unlocked(home));
    let focus = |h: &mut Harness<'_, CryptonApp>, on: bool| {
        h.input_mut().focused = on;
        h.run_steps(3);
    };
    let seen = |h: &Harness<'_, CryptonApp>, text: &str| {
        let has = |n: &egui_kittest::Node<'_>| {
            let n = n.accesskit_node();
            [n.label(), n.value()]
                .into_iter()
                .flatten()
                .any(|t| t.contains(text))
        };
        h.root().children_recursive().any(|n| has(&n))
    };

    // Una nota a medio escribir.
    let app = h.state_mut();
    app.section = Section::Encrypt;
    app.start_note();
    app.enc.note.as_mut().unwrap().expose_mut().push_str(NOTE);
    let editor = super::encrypt::note_id();
    h.run_steps(2);
    h.ctx.memory_mut(|m| m.request_focus(editor));
    h.run_steps(2);
    assert!(seen(&h, NOTE));
    focus(&mut h, false);
    assert!(!seen(&h, NOTE));
    assert!(seen(&h, tr("Oculto mientras usas otra ventana")));
    focus(&mut h, true);
    assert!(seen(&h, NOTE));
    assert!(
        h.ctx.memory(|m| m.has_focus(editor)),
        "se sigue escribiendo"
    );

    // Un mensaje abierto.
    let ctx = h.ctx.clone();
    let app = h.state_mut();
    app.receive_file(&ctx, dir.path().join("carta.crp"));
    settle(app);
    app.mail.reveal();
    h.run_steps(2);
    settle(h.state_mut());
    h.run_steps(2);
    assert!(seen(&h, "Quedamos el jueves"));
    focus(&mut h, false);
    assert!(!seen(&h, "Quedamos el jueves"));

    // Lo que no es privado no se tapa, y se puede desactivar.
    h.state_mut().prefs.never_cover = true;
    h.run_steps(2);
    assert!(seen(&h, "Quedamos el jueves"));
    h.state_mut().prefs.never_cover = false;
    h.state_mut().section = Section::Guardian;
    h.run_steps(2);
    assert!(!seen(&h, tr("Oculto mientras usas otra ventana")));
}

/// La frase sugerida es la credencial: se oculta como los mensajes, también antes
/// de crear el almacén.
#[test]
fn a_suggested_credential_is_private() {
    let dir = tempfile::tempdir().unwrap();
    let (home, _, _) = fixture(dir.path());
    let first = CryptonApp::new(
        dir.path().join("nuevo"),
        Profile::Minimal,
        Startup::NotPortable,
    );
    let mut inside = unlocked(home);
    inside.section = Section::Settings;
    for app in [first, inside] {
        let mut h = Harness::builder()
            .with_size(egui::vec2(900.0, 3000.0))
            .build_ui_state(|ui, app: &mut CryptonApp| app.draw(ui), app);
        h.run_steps(2);
        assert!(!h.state().private_text());
        h.get_all_by_label(tr("Sugerir una frase"))
            .next()
            .unwrap()
            .click();
        h.run_steps(2);
        let phrase = h.state().suggested.clone();
        assert!(!phrase.is_empty() && h.query_by_label(&phrase).is_some());
        assert!(h.state().private_text(), "tampoco sale en las capturas");
        h.input_mut().focused = false;
        h.run_steps(3);
        assert!(h.query_by_label(&phrase).is_none());
        h.input_mut().focused = true;
        h.run_steps(3);
        assert!(h.query_by_label(&phrase).is_some());
    }
}

/// El aviso sale antes del bloqueo, no alarga la sesión y se va con la actividad.
#[test]
fn the_lock_is_announced() {
    use egui::{UserAttentionType, ViewportCommand};
    let dir = tempfile::tempdir().unwrap();
    let (home, _, _) = fixture(dir.path());
    let mut h = Harness::builder()
        .with_size(egui::vec2(900.0, 700.0))
        .build_ui_state(|ui, app: &mut CryptonApp| app.draw(ui), unlocked(home));
    let idle_for = |app: &mut CryptonApp, secs: u64| {
        let then = crypton_api::now_unix() - secs;
        app.session
            .on_authenticated(crypton_api::SessionCredential::new(&cred()), then);
    };
    let calls = |app: &mut CryptonApp| -> Vec<UserAttentionType> {
        let ctx = egui::Context::default();
        let mut o = ctx.run_ui(Default::default(), |ui| app.call_before_lock(ui.ctx()));
        o.textures_delta.clear();
        let all = o.viewport_output.values().flat_map(|v| v.commands.clone());
        all.filter_map(|c| match c {
            ViewportCommand::RequestUserAttention(k) => Some(k),
            _ => None,
        })
        .collect()
    };
    let timeout = h.state().session.inactivity_timeout();
    let shown = |h: &Harness<'_, CryptonApp>| {
        h.query_by_label_contains("La sesión se bloquea en")
            .is_some()
    };

    h.run_steps(2);
    idle_for(h.state_mut(), timeout - 60);
    h.run_steps(2);
    assert!(!shown(&h) && calls(h.state_mut()).is_empty());

    idle_for(h.state_mut(), timeout - 20);
    h.run_steps(2);
    assert!(shown(&h));
    assert!(h
        .query_by_label("Se perderá lo que estás escribiendo.")
        .is_none());
    h.state_mut().mail.text = "a medias".into();
    h.run_steps(2);
    assert!(h
        .query_by_label("Se perderá lo que estás escribiendo.")
        .is_some());
    assert_eq!(calls(h.state_mut()), [UserAttentionType::Informational]);
    assert!(calls(h.state_mut()).is_empty(), "se avisa una vez");
    let left = h.state().seconds_to_lock(crypton_api::now_unix()).unwrap();
    assert!(left <= 20, "enseñar el aviso no alarga la sesión: {left}");

    h.key_press(egui::Key::A);
    h.run_steps(2);
    assert!(!shown(&h) && h.state().active());
    assert_eq!(calls(h.state_mut()), [UserAttentionType::Reset]);

    idle_for(h.state_mut(), timeout);
    h.run_steps(2);
    assert!(!shown(&h) && !h.state().active());
}
