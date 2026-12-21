//! Capturas de todas las pantallas a varios anchos de ventana, para revisar
//! que nada se sale de sus márgenes.
//!
//! Necesita GPU, así que no corre en la integración continua:
//!
//! ```text
//! CRYPTON_SNAPSHOT_DIR=<carpeta> cargo test -p crypton-desktop snapshots -- --ignored
//! ```

use std::path::{Path, PathBuf};
use std::time::Duration;

use crypton_api::portable::Startup;
use crypton_api::{Credential, Profile};
use eframe::egui;
use egui_kittest::Harness;

use super::{enc_step, CryptonApp, Section};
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

fn shot(
    out: &Path,
    name: &str,
    width: f32,
    app: CryptonApp,
    prepare: impl FnOnce(&mut CryptonApp, &egui::Context),
) -> CryptonApp {
    let mut app = app;
    // Cada captura usa un contexto nuevo: hay que volver a aplicar el tema.
    app.theme_applied = false;
    let mut harness = Harness::builder()
        .with_size(egui::vec2(width, 1500.0))
        .build_ui_state(|ui, app: &mut CryptonApp| app.draw(ui), app);
    harness.run_steps(2);
    let ctx = harness.ctx.clone();
    prepare(harness.state_mut(), &ctx);
    settle(harness.state_mut());
    harness.run_steps(4);
    let img = harness.render().expect("render");
    img.save(out.join(format!("{name}-{}.png", width as u32)))
        .unwrap();
    // Recupera el estado para la siguiente captura.
    std::mem::replace(
        harness.state_mut(),
        CryptonApp::new(PathBuf::new(), Profile::Minimal, Startup::NotPortable),
    )
}

#[test]
#[ignore = "necesita GPU; ver la cabecera del módulo"]
fn snapshots() {
    let Some(out) = std::env::var_os("CRYPTON_SNAPSHOT_DIR").map(PathBuf::from) else {
        eprintln!("CRYPTON_SNAPSHOT_DIR sin definir: no se generan capturas");
        return;
    };
    std::fs::create_dir_all(&out).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (home, input, ct) = fixture(dir.path());

    for width in [540.0, 700.0, 900.0, 1200.0] {
        let empty = dir.path().join(format!("vacio-{width}"));
        let first = CryptonApp::new(empty.clone(), Profile::Minimal, Startup::NotPortable);
        let first = shot(&out, "00-primer-uso", width, first, |_, _| {});
        let _ = shot(&out, "00-restaurar", width, first, |a, _| {
            a.restore.active = true;
            a.restore.backup = Some(dir.path().join("copia de seguridad del almacén.json"));
        });
        let locked = CryptonApp::new(home.clone(), Profile::Minimal, Startup::NotPortable);
        shot(&out, "00-acceso", width, locked, |_, _| {});

        let mut app = unlocked(home.clone());
        for s in Section::ALL {
            app = shot(
                &out,
                &format!("{:02}-{}", s.number(), s.label()),
                width,
                app,
                |a, _| {
                    a.section = s;
                },
            );
        }
        let i = input.clone();
        app = shot(&out, "20-cifrar-destinatarios", width, app, |a, _| {
            a.section = Section::Encrypt;
            a.set_encrypt_input(i);
            a.enc.step = enc_step::RECIPIENTS;
        });
        app = shot(&out, "21-cifrar-revision", width, app, |a, _| {
            a.section = Section::Encrypt;
            let all: Vec<_> = a.identities.iter().map(|i| i.fingerprint).collect();
            a.enc.selected.extend(all);
            a.enc.step = enc_step::REVIEW;
        });
        let c = ct.clone();
        app = shot(&out, "30-descifrar", width, app, |a, ctx| {
            a.section = Section::Decrypt;
            a.set_decrypt_input(ctx, c);
        });
        let c = ct.clone();
        app = shot(&out, "31-descifrar-verificado", width, app, |a, ctx| {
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
        let _ = shot(&out, "40-contenedores", width, app, |a, ctx| {
            a.section = Section::Containers;
            a.inspect_container(ctx, c);
        });
    }
}
