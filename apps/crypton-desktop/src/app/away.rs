//! Bloqueo cuando nadie está delante o los datos ya no están: Windows se
//! bloquea, el equipo se suspende o se retira la memoria USB.
//!
//! Una operación en marcha no se corta, igual que en el bloqueo por
//! inactividad: termina, y su resultado no se enseña hasta volver a entrar.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use crypton_api::{host, portable::Startup};
use eframe::egui;

use super::CryptonApp;
use crate::i18n::tr;

const EVERY: Duration = Duration::from_millis(900);
/// Veces seguidas que tienen que faltar los datos: un USB puede tardar un
/// momento en responder.
const MISSES: u8 = 2;

/// Windows va a suspender el equipo y espera a que se bloquee la sesión.
static SUSPENDING: AtomicBool = AtomicBool::new(false);
static WINDOW: OnceLock<egui::Context> = OnceLock::new();

#[derive(Debug)]
pub(super) struct Away {
    suspending: &'static AtomicBool,
    desktop_locked: fn() -> bool,
    last: Option<Instant>,
    misses: u8,
    exe: Option<PathBuf>,
}

impl Away {
    pub fn new() -> Self {
        Self {
            suspending: &SUSPENDING,
            desktop_locked: host::desktop_locked,
            last: None,
            misses: 0,
            exe: std::env::current_exe().ok(),
        }
    }
}

/// Pide a Windows que avise antes de suspender el equipo.
pub fn listen(ctx: &egui::Context) {
    if WINDOW.set(ctx.clone()).is_ok() {
        host::on_suspend(before_suspend);
    }
}

/// La llama Windows desde otro hilo. Espera a que la ventana borre la credencial
/// de la memoria, sin agotar el tiempo que Windows concede.
fn before_suspend() {
    SUSPENDING.store(true, Ordering::SeqCst);
    if let Some(ctx) = WINDOW.get() {
        ctx.request_repaint();
    }
    let start = Instant::now();
    while SUSPENDING.load(Ordering::SeqCst) && start.elapsed() < Duration::from_millis(1500) {
        std::thread::sleep(Duration::from_millis(10));
    }
}

impl CryptonApp {
    pub(super) fn lock_if_away(&mut self, ctx: &egui::Context) {
        if self.away.suspending.load(Ordering::SeqCst) {
            if self.active() {
                self.on_locked(tr("Sesión bloqueada: el equipo se iba a suspender."));
                self.wipe_editors(ctx);
            }
            // Después de bloquear: es lo que Windows está esperando.
            self.away.suspending.store(false, Ordering::SeqCst);
        }
        if self.away.last.is_some_and(|t| t.elapsed() < EVERY) {
            return;
        }
        self.away.last = Some(Instant::now());
        if !self.active() {
            self.away.misses = 0;
            return;
        }
        if (self.away.desktop_locked)() {
            self.on_locked(tr("Sesión bloqueada: se ha bloqueado Windows."));
            return;
        }
        let there = |p: &PathBuf| p.try_exists().unwrap_or(false);
        let software = matches!(self.startup, Startup::NotPortable)
            || self.away.exe.as_ref().is_none_or(there);
        if there(&self.home) && software {
            self.away.misses = 0;
            return;
        }
        self.away.misses += 1;
        if self.away.misses >= MISSES {
            self.on_locked(tr(
                "Sesión bloqueada: no se encuentra la carpeta de datos. ¿Has retirado el USB?",
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::watch::tests::open;
    use super::*;
    use egui::text_edit::TextEditState;

    /// Una comprobación, sin esperar a que toque.
    fn check(app: &mut CryptonApp) -> bool {
        app.away.last = None;
        app.lock_if_away(&egui::Context::default());
        app.active()
    }

    fn alone(app: &mut CryptonApp) -> &'static AtomicBool {
        let flag = Box::leak(Box::new(AtomicBool::new(false)));
        app.away.suspending = flag;
        app.away.desktop_locked = || false;
        flag
    }

    #[test]
    fn the_session_is_locked_with_windows() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = open(dir.path(), Startup::NotPortable);
        alone(&mut app);
        assert!(check(&mut app), "sin motivo no se bloquea");
        app.away.desktop_locked = || true;
        app.lock_if_away(&egui::Context::default());
        assert!(app.active(), "una vez por segundo");
        assert!(!check(&mut app));
        assert_eq!(app.messages.len(), 1);
        check(&mut app);
        assert_eq!(app.messages.len(), 1, "se dice una vez");
    }

    #[test]
    fn the_session_is_locked_before_answering_the_suspension() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = open(dir.path(), Startup::NotPortable);
        let flag = alone(&mut app);
        assert!(check(&mut app));
        flag.store(true, Ordering::SeqCst);
        // Lo que se estaba escribiendo, con la ventana minimizada: no se dibuja.
        let (ctx, editor) = (egui::Context::default(), super::super::encrypt::note_id());
        app.start_note();
        TextEditState::default().store(&ctx, editor);
        // Sin esperar al siguiente segundo.
        app.lock_if_away(&ctx);
        assert!(!app.active() && app.enc.note.is_none());
        assert!(TextEditState::load(&ctx, editor).is_none());
        assert!(!flag.load(Ordering::SeqCst), "Windows puede seguir");
    }

    #[test]
    fn the_session_is_locked_when_the_data_disappears() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("datos");
        std::fs::create_dir(&home).unwrap();
        let mut app = open(&home, Startup::NotPortable);
        alone(&mut app);
        let away = dir.path().join("retirada");
        std::fs::rename(&home, &away).unwrap();
        assert!(check(&mut app), "un fallo suelto no basta");
        std::fs::rename(&away, &home).unwrap();
        assert!(check(&mut app));
        std::fs::rename(&home, &away).unwrap();
        assert!(check(&mut app), "la cuenta empieza de cero");
        assert!(!check(&mut app));
    }
}
