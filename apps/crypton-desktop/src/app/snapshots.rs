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
use crypton_api::{Credential, Profile};
use eframe::egui;
use egui_kittest::kittest::{NodeT, Queryable};
use egui_kittest::Harness;

use super::fingerprint::FingerprintDialog;
use super::{dec_step, enc_step, CryptonApp, RotateDialog, Section};
use crate::i18n::{self, tr, Lang};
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
    app.theme_applied = None;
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

/// Recorre todas las pantallas en un idioma y a los cuatro anchos.
fn all_screens(out: Option<&Path>, lang: Lang) {
    let dir = tempfile::tempdir().unwrap();
    let (home, input, ct) = fixture(dir.path());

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
    i18n::set_lang(Lang::Es);
}

fn save_snapshots(lang: Lang) {
    let Some(out) = std::env::var_os("CRYPTON_SNAPSHOT_DIR").map(PathBuf::from) else {
        eprintln!("CRYPTON_SNAPSHOT_DIR sin definir: no se generan capturas");
        return;
    };
    std::fs::create_dir_all(&out).unwrap();
    all_screens(Some(&out), lang);
}

// Una prueba por idioma: se ejecutan a la vez.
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
