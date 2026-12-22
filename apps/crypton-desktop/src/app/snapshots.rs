//! Todas las pantallas, en los dos idiomas y a varios anchos de ventana:
//! nada debe salirse de sus márgenes.
//!
//! `screens_fit_in_both_languages` recorre las pantallas sin dibujarlas y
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
use crypton_api::{Credential, Profile};
use eframe::egui;
use egui_kittest::kittest::{NodeT, Queryable};
use egui_kittest::Harness;

use super::{dec_step, enc_step, CryptonApp, Section};
use crate::i18n::{self, tr, Lang};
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
fn settle(app: &mut CryptonApp) {
    for _ in 0..500 {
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
    app.theme_applied = false;
    let lang = app.lang;
    let mut harness = Harness::builder()
        .with_size(egui::vec2(width, 1500.0))
        .with_pixels_per_point(1.0)
        .build_ui_state(|ui, app: &mut CryptonApp| app.draw(ui), app);
    harness.run_steps(2);
    let ctx = harness.ctx.clone();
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
    if let Some(out) = out {
        let img = harness.render().expect("render");
        img.save(out.join(format!("{name}.png"))).unwrap();
    }
    // Recupera el estado para la siguiente captura.
    std::mem::replace(
        harness.state_mut(),
        CryptonApp::new(PathBuf::new(), Profile::Minimal, Startup::NotPortable),
    )
}

/// Recorre todas las pantallas en los dos idiomas y a los cuatro anchos.
fn all_screens(out: Option<&Path>) {
    let dir = tempfile::tempdir().unwrap();
    let (home, input, ct) = fixture(dir.path());

    for lang in Lang::ALL {
        // Sin preferencia guardada, la app toma el idioma del hilo.
        i18n::set_lang(lang);
        for width in [540.0, 700.0, 900.0, 1200.0] {
            let empty = dir.path().join(format!("vacio-{}-{width}", lang.code()));
            let first = CryptonApp::new(empty.clone(), Profile::Minimal, Startup::NotPortable);
            assert_eq!(first.lang, lang);
            let first = shot(out, "00-primer-uso", width, first, |_, _| {});
            let _ = shot(out, "00-restaurar", width, first, |a, _| {
                a.restore.active = true;
                a.restore.backup = Some(dir.path().join("copia de seguridad del almacén.json"));
            });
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
            let c = ct.clone();
            app = shot(out, "32-descifrar-varios", width, app, |a, _| {
                a.section = Section::Decrypt;
                a.dec = crate::app::DecryptForm {
                    input: Some(c.clone()),
                    extra: vec![c],
                    ..Default::default()
                };
            });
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
            let c = ct.clone();
            let _ = shot(out, "40-contenedores", width, app, |a, ctx| {
                a.section = Section::Containers;
                a.inspect_container(ctx, c);
            });
        }
    }
    i18n::set_lang(Lang::Es);
}

#[test]
#[ignore = "necesita GPU; ver la cabecera del módulo"]
fn snapshots() {
    let Some(out) = std::env::var_os("CRYPTON_SNAPSHOT_DIR").map(PathBuf::from) else {
        eprintln!("CRYPTON_SNAPSHOT_DIR sin definir: no se generan capturas");
        return;
    };
    std::fs::create_dir_all(&out).unwrap();
    all_screens(Some(&out));
}

/// Sin GPU: las mismas pantallas, solo la comprobación de márgenes.
#[test]
fn screens_fit_in_both_languages() {
    all_screens(None);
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
