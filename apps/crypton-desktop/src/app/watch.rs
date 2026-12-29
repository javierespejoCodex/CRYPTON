//! Vigilancia con la sesión abierta (ADR-0024): repite las comprobaciones en
//! un hilo aparte y avisa una vez de cada causa nueva.
//!
//! No es un servicio: solo funciona con CRYPTON abierto y una sesión iniciada.

use std::path::PathBuf;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crypton_api::guardian::{Advice, Cause, Monitor, Severity, Trend};
use crypton_api::portable::{self, Startup};
use crypton_api::{now_unix, storage_health, StorageHealth};
use eframe::egui;

use super::CryptonApp;
use crate::i18n::{tr, tr_dyn, trf};
use crate::theme::Level;

const EVERY: Duration = Duration::from_secs(60);
/// Volver a leer todos los archivos del medio es más lento.
const SOFTWARE_EVERY: Duration = Duration::from_secs(10 * 60);

/// Resultado de una pasada.
#[derive(Debug)]
pub(super) struct Checked {
    pub storage: Option<StorageHealth>,
    /// `None` si no tocaba o no se ha podido comprobar.
    pub software: Option<Startup>,
}

#[derive(Debug)]
pub(super) struct Watch {
    tx: mpsc::Sender<Checked>,
    rx: mpsc::Receiver<Checked>,
    running: bool,
    last: Option<Instant>,
    last_software: Instant,
    monitor: Monitor,
    pub storage: Option<StorageHealth>,
    pub trend: Trend,
    /// Causas de las que ya se ha avisado en esta sesión.
    known: Vec<Cause>,
    exe: Option<PathBuf>,
}

impl Watch {
    pub fn new() -> Self {
        let (tx, rx) = mpsc::channel();
        Self {
            tx,
            rx,
            running: false,
            last: None,
            last_software: Instant::now(),
            monitor: Monitor::new(Instant::now(), now_unix()),
            storage: None,
            trend: Trend::default(),
            known: vec![],
            exe: std::env::current_exe().ok(),
        }
    }

    pub fn is_running(&self) -> bool {
        self.running
    }

    /// Empieza de cero con cada sesión. `known`: lo que ya se ve al entrar.
    pub fn restart(&mut self, known: Vec<Cause>) {
        self.last = None;
        self.monitor = Monitor::new(Instant::now(), now_unix());
        self.storage = None;
        self.trend = Trend::default();
        self.known = known;
    }

    /// Avisos que aún no se han dado, y los da por dados.
    fn fresh(&mut self, advice: &[Advice]) -> Vec<(Severity, Cause)> {
        let mut out = vec![];
        for a in advice {
            if a.severity() > Severity::Info && !self.known.contains(&a.cause) {
                self.known.push(a.cause);
                out.push((a.severity(), a.cause));
            }
        }
        out
    }
}

/// Vuelve a comprobar el medio. Si lo han retirado no hay nada que concluir.
fn check_software(exe: Option<PathBuf>) -> Option<Startup> {
    let present = || exe.as_ref().is_some_and(|e| e.is_file());
    let once = || match portable::startup_check() {
        Ok(Startup::NotPortable) if present() => Some(unverifiable("falta el marcador")),
        Ok(Startup::NotPortable) => None,
        Ok(s) => Some(s),
        Err(e) if present() => Some(unverifiable(&e.to_string())),
        Err(_) => None,
    };
    match once()? {
        // Puede haberse retirado el medio a mitad de la lectura.
        Startup::Blocked(_) => {
            std::thread::sleep(Duration::from_secs(2));
            once()
        }
        s => Some(s),
    }
}

/// Estado de un medio que no se puede comprobar.
pub(crate) fn unverifiable(why: &str) -> Startup {
    Startup::Blocked(portable::MediumReport {
        root: portable::portable_root().unwrap_or_default(),
        version: None,
        floor: None,
        signature: portable::SignatureCheck::Invalid,
        files_checked: 0,
        problems: vec![format!("no se puede comprobar el medio: {why}")],
        warnings: vec![],
        issues: portable::MediumIssues {
            manifest_unreadable: true,
            ..Default::default()
        },
    })
}

impl CryptonApp {
    /// Recoge los resultados y lanza la siguiente pasada cuando toca.
    pub(super) fn watch_tick(&mut self, ctx: &egui::Context) {
        while let Ok(done) = self.watch.rx.try_recv() {
            self.watch.running = false;
            self.checked(done);
        }
        if self.active() && self.watch.last.is_none_or(|t| t.elapsed() >= EVERY) {
            let software = self.watch.last_software.elapsed() >= SOFTWARE_EVERY;
            self.watch_now(ctx, software);
        }
    }

    /// Lanza una pasada, si no hay otra en marcha.
    pub(super) fn watch_now(&mut self, ctx: &egui::Context, software: bool) {
        if self.watch.running {
            return;
        }
        let software = software && !matches!(self.startup, Startup::NotPortable);
        self.watch.running = true;
        self.watch.last = Some(Instant::now());
        if software {
            self.watch.last_software = Instant::now();
        }
        let (tx, home, ctx) = (self.watch.tx.clone(), self.home.clone(), ctx.clone());
        let exe = self.watch.exe.clone();
        std::thread::spawn(move || {
            let _ = tx.send(Checked {
                storage: storage_health(&home),
                software: software.then(|| check_software(exe)).flatten(),
            });
            ctx.request_repaint();
        });
    }

    /// Aplica el resultado de una pasada.
    pub(super) fn checked(&mut self, done: Checked) {
        if let Some(s) = done.software {
            let blocked = matches!(s, Startup::Blocked(_));
            self.startup = s;
            if blocked && self.active() {
                // Estado seguro: no se sigue con un programa dudoso.
                if let Some(p) = self.worker.progress() {
                    p.cancel();
                }
                self.on_locked(tr(
                    "Sesión bloqueada: el software del medio ha cambiado desde que se abrió.",
                ));
            }
        }
        if !self.active() {
            return;
        }
        let now = now_unix();
        self.watch.storage = done.storage;
        self.watch.trend =
            self.watch
                .monitor
                .observe(Instant::now(), now, done.storage.map(|s| s.log_bytes));
        // Los bloqueos y los plazos de revocación cambian solos con el tiempo.
        if let Some(h) = self.worker.health() {
            self.health = Some(h);
        }
        self.last_check = Some((now, "comprobación de Guardian"));
        let advice = self.advice();
        for (severity, cause) in self.watch.fresh(&advice) {
            let level = if severity == Severity::Error {
                Level::Error
            } else {
                Level::Warn
            };
            self.push(level, trf("{}. Mira Guardian.", &[&tr_dyn(cause.text())]));
        }
    }
}

/// Medio firmado e instalado al que después se le altera un archivo.
#[cfg(test)]
pub(super) fn damaged_medium(dir: &std::path::Path) -> (Startup, [u8; 32], std::path::PathBuf) {
    use crypton_update::{write_release, ReleaseKey, Version};
    let key = ReleaseKey::generate();
    let package = dir.join("paquete");
    std::fs::create_dir_all(package.join("docs")).unwrap();
    std::fs::write(package.join("docs").join("LEEME.txt"), "guía").unwrap();
    let v = Version::current();
    write_release(&package, &key, v, v, 1_700_000_000).unwrap();
    let root = dir.join("CRYPTON");
    let public = key.public_key();
    portable::install(&package, &root, &public).unwrap();
    std::fs::write(root.join("docs").join("LEEME.txt"), "alterado").unwrap();
    let r = portable::verify_medium(&root, Some(&public)).unwrap();
    (Startup::Blocked(r), public, package)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::logic::Section;
    use crate::worker::Job;
    use crypton_api::{Credential, Profile};
    use std::path::Path;

    const CRED: &str = "vigilancia-larga-88";

    pub(in crate::app) fn open(home: &Path, startup: Startup) -> CryptonApp {
        let cred = || Credential::new(CRED.into());
        let mut app = CryptonApp::new(home.to_path_buf(), Profile::Minimal, startup);
        app.submit(
            &egui::Context::default(),
            Job::Init {
                home: home.to_path_buf(),
                profile: Profile::Minimal,
                credential: cred(),
            },
        );
        for _ in 0..6000 {
            if let Some(d) = app.worker.poll() {
                app.handle(d);
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(app.active());
        app.messages.clear();
        app
    }

    #[test]
    fn everything_is_hidden_from_screen_captures_unless_allowed() {
        let dir = tempfile::tempdir().unwrap();
        use egui::ViewportCommand::ContentProtected;
        let mut app = open(dir.path(), Startup::NotPortable);
        let mut sent = |section, allow, note: bool| {
            app.section = section;
            app.prefs.allow_captures = allow;
            app.enc.note = note.then(|| crypton_api::Secret::new("nota".into()));
            let mut out = egui::Context::default().run_ui(egui::RawInput::default(), |ui| {
                app.mail_housekeeping(ui.ctx());
            });
            // Aquí no hay tarjeta gráfica a la que enviarlas.
            out.textures_delta.clear();
            out.viewport_output
                .values()
                .flat_map(|v| v.commands.clone())
                .filter(|c| matches!(c, ContentProtected(_)))
                .collect::<Vec<_>>()
        };
        let (hidden, shown) = ([ContentProtected(true)], [ContentProtected(false)]);
        assert_eq!(sent(Section::Home, false, false), hidden);
        assert_eq!(sent(Section::Home, false, false), [], "una sola vez");
        assert_eq!(sent(Section::Home, true, false), shown);
        // Aunque se permitan, los textos privados no salen.
        assert_eq!(sent(Section::Messages, true, false), hidden);
        assert_eq!(sent(Section::Encrypt, true, false), shown);
        assert_eq!(sent(Section::Encrypt, true, true), hidden);
        assert_eq!(sent(Section::Home, true, true), shown);
    }

    /// Una pasada real, con su hilo.
    fn pass(app: &mut CryptonApp) {
        let ctx = egui::Context::default();
        app.watch.last = None;
        app.watch_tick(&ctx);
        assert!(app.watch.is_running());
        for _ in 0..1000 {
            if !app.watch.is_running() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
            app.watch_tick(&ctx);
        }
        panic!("la pasada no termina");
    }

    #[test]
    fn a_fault_during_the_session_is_announced_once() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = open(dir.path(), Startup::NotPortable);
        pass(&mut app);
        // La falta de copia ya se veía al entrar: no se anuncia.
        let quiet = app.messages.len();
        assert!(app.watch.storage.is_some());

        std::fs::write(dir.path().join("events.log"), "x\n").unwrap();
        pass(&mut app);
        assert!(app.watch.trend.log_shrunk);
        assert_eq!(app.messages.len(), quiet + 1, "{:?}", app.messages);
        assert!(app.advice().iter().any(|a| a.cause == Cause::LogUnreliable));
        pass(&mut app);
        assert_eq!(app.messages.len(), quiet + 1, "no se repite");
    }

    /// Limpiar temporales: se prepara, se confirma y se comprueba otra vez.
    #[test]
    fn leftovers_are_cleaned_through_a_plan() {
        use crypton_api::guardian::Action;
        let dir = tempfile::tempdir().unwrap();
        let mut app = open(dir.path(), Startup::NotPortable);
        app.prepare(Action::CleanTemporaries);
        assert!(app.plan.is_none(), "no hay nada que limpiar");

        let temp = dir.path().join(".crypton-resto.tmp");
        let old = std::time::SystemTime::now() - Duration::from_secs(3600);
        std::fs::File::create(&temp)
            .unwrap()
            .set_modified(old)
            .unwrap();
        pass(&mut app);
        app.prepare(Action::CleanTemporaries);
        assert!(app.plan.is_some() && temp.exists(), "preparar no borra");
        app.apply_plan();
        assert!(app.plan.is_none() && !temp.exists());
        assert_eq!(app.health.unwrap().leftover_temps, 0);

        // Bloquear la sesión descarta lo que estuviera sin confirmar.
        std::fs::File::create(&temp)
            .unwrap()
            .set_modified(old)
            .unwrap();
        pass(&mut app);
        app.prepare(Action::CleanTemporaries);
        app.on_locked("x");
        app.apply_plan();
        assert!(temp.exists());
    }

    #[test]
    fn altered_software_locks_the_session() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = open(dir.path(), Startup::NotPortable);
        app.checked(Checked {
            storage: None,
            software: Some(unverifiable("prueba")),
        });
        assert!(!app.active());
        assert!(matches!(app.startup, Startup::Blocked(_)));
    }

    /// Software alterado: se repara desde la copia del medio y, si falla, con
    /// un paquete elegido; siempre tras confirmar.
    #[test]
    fn a_blocked_medium_is_repaired_after_confirming() {
        let dir = tempfile::tempdir().unwrap();
        let (startup, key, package) = damaged_medium(dir.path());
        let Startup::Blocked(r) = &startup else {
            panic!("debía estar alterado")
        };
        let root = r.root.clone();
        let mut app = CryptonApp::new(
            dir.path().join("datos"),
            crypton_api::Profile::Portable,
            startup,
        );
        app.release_key = Some(key);
        let readme = root.join("docs").join("LEEME.txt");
        std::fs::remove_dir_all(root.join("recovery")).unwrap();
        app.prepare(crypton_api::guardian::Action::RepairSoftware);
        assert!(app.plan.is_none(), "sin copia de recuperación");
        app.target = Some(super::super::Target::RepairPackage);
        app.handle_picked(&egui::Context::default(), package);
        assert!(app.plan.is_some());
        assert_eq!(std::fs::read_to_string(&readme).unwrap(), "alterado");
        app.apply_plan();
        assert!(matches!(app.startup, Startup::Intact(_)));
        assert_eq!(std::fs::read_to_string(&readme).unwrap(), "guía");
    }

    #[test]
    fn nothing_runs_without_a_session() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = open(dir.path(), Startup::NotPortable);
        app.on_locked("x");
        app.watch_tick(&egui::Context::default());
        assert!(!app.watch.is_running());
    }
}
