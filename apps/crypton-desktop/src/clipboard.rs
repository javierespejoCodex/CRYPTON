//! Lo que se copia desde CRYPTON (una credencial sugerida, un borrador) no debe
//! quedar en el historial del portapapeles de Windows (Win+V) ni subirse a la
//! nube, y se quita al poco rato. Otro programa puede leerlo mientras está. En
//! Linux copia la interfaz, sin nada de esto.
#![cfg_attr(not(any(windows, test)), allow(dead_code))]

use std::hash::{BuildHasher, RandomState};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use eframe::egui::{Context, FullOutput, OutputCommand, Plugin};

/// Cuánto dura en el portapapeles lo que se copia.
pub const KEEP: Duration = Duration::from_secs(30);

/// Se queda con los textos que la interfaz iba a copiar y se los da a la función
/// que lleva. Va en el último punto antes del sistema: el texto seleccionado con
/// el ratón se copia después de dibujar la ventana.
#[derive(Debug)]
pub struct PrivateClipboard(pub fn(String));

impl Plugin for PrivateClipboard {
    fn debug_name(&self) -> &'static str {
        "portapapeles privado"
    }

    fn output_hook(&mut self, _: &Context, output: &mut FullOutput) {
        output.platform_output.commands.retain_mut(|c| match c {
            OutputCommand::CopyText(t) => {
                (self.0)(std::mem::take(t));
                false
            }
            _ => true,
        });
    }
}

/// Lo que hay en el portapapeles del sistema.
enum Found {
    Text(crypton_api::Secret<String>),
    /// Vacío, una imagen, archivos…
    Other,
    /// Lo está usando otro programa.
    Busy,
}

trait Board {
    fn read(&mut self) -> Found;
    /// `false`: no se ha podido.
    fn clear(&mut self) -> bool;
}

/// Lo último que copió CRYPTON y sigue pendiente de borrar. No guarda el texto,
/// solo con qué reconocerlo.
struct Copied {
    keys: RandomState,
    last: Option<(u64, Instant)>,
}

impl Copied {
    fn note(&mut self, text: &str, now: Instant) {
        self.last = Some((self.keys.hash_one(text), now + KEEP));
    }

    fn expired(&self, now: Instant) -> bool {
        self.last.is_some_and(|(_, until)| now >= until)
    }

    /// Lo borra si nadie ha copiado otra cosa después. Si el portapapeles está
    /// ocupado queda pendiente, para reintentarlo enseguida.
    fn wipe(&mut self, board: &mut impl Board, now: Instant) {
        let Some((hash, _)) = self.last else { return };
        let done = match board.read() {
            Found::Text(t) if self.keys.hash_one(t.expose().as_str()) == hash => board.clear(),
            Found::Text(_) | Found::Other => true,
            Found::Busy => false,
        };
        self.last = (!done).then_some((hash, now));
    }
}

static COPIED: LazyLock<Mutex<Copied>> = LazyLock::new(|| {
    Mutex::new(Copied {
        keys: RandomState::new(),
        last: None,
    })
});
/// Se acaba de copiar algo y aún no se ha dicho.
static TELL: AtomicBool = AtomicBool::new(false);

fn copied() -> MutexGuard<'static, Copied> {
    COPIED.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(windows)]
struct System;

#[cfg(windows)]
impl Board for System {
    fn read(&mut self) -> Found {
        match arboard::Clipboard::new().and_then(|mut c| c.get_text()) {
            Ok(t) => Found::Text(crypton_api::Secret::new(t)),
            Err(arboard::Error::ContentNotAvailable | arboard::Error::ConversionFailure) => {
                Found::Other
            }
            Err(_) => Found::Busy,
        }
    }

    fn clear(&mut self) -> bool {
        arboard::Clipboard::new()
            .and_then(|mut c| c.clear())
            .is_ok()
    }
}

/// Copia `text` marcado para que ni el historial ni otros programas que vigilan
/// el portapapeles lo guarden. Si no se puede, no se copia: nunca sin la marca.
#[cfg(windows)]
pub fn copy_private(text: String) {
    use arboard::SetExtWindows;
    let text = crypton_api::Secret::new(text);
    let mut copied = copied();
    let done = arboard::Clipboard::new().and_then(|mut c| {
        c.set()
            .exclude_from_monitoring()
            .exclude_from_cloud()
            .exclude_from_history()
            .text(text.expose().as_str())
    });
    if done.is_ok() {
        copied.note(text.expose(), Instant::now());
        TELL.store(true, Ordering::Relaxed);
    }
}

/// Borra lo copiado cuando pasa su tiempo.
pub fn tick() {
    let now = Instant::now();
    let due = copied().expired(now);
    if due {
        wipe();
    }
}

/// Borra ya lo copiado: al bloquear la sesión.
pub fn wipe() {
    #[cfg(windows)]
    copied().wipe(&mut System, Instant::now());
}

/// Al cerrar no habrá otra ocasión: insiste un momento si está ocupado.
pub fn wipe_before_exit() {
    for _ in 0..20 {
        wipe();
        if copied().last.is_none() {
            return;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// ¿Hay que decir que se ha copiado algo? Una vez por copia.
pub fn take_notice() -> bool {
    TELL.swap(false, Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use eframe::egui::RawInput;
    use std::cell::RefCell;

    thread_local! {
        static TEXTS: RefCell<Vec<String>> = const { RefCell::new(vec![]) };
    }

    /// La interfaz copiaría sin la marca lo que quedara en su salida.
    #[test]
    fn no_text_reaches_the_clipboard_without_the_mark() {
        for private in [false, true] {
            let ctx = Context::default();
            if private {
                ctx.add_plugin(PrivateClipboard(|t| TEXTS.with_borrow_mut(|c| c.push(t))));
            }
            // Como el texto seleccionado: después de dibujar.
            ctx.on_end_pass(
                "selección",
                std::sync::Arc::new(|ui| {
                    ui.ctx().copy_text("seleccionado".into());
                }),
            );
            let mut out = ctx.run_ui(RawInput::default(), |ui| ui.ctx().copy_text("botón".into()));
            out.textures_delta.clear();
            let left = out.platform_output.commands.len();
            assert_eq!(left, if private { 0 } else { 2 });
        }
        TEXTS.with_borrow(|c| assert_eq!(*c, ["botón", "seleccionado"]));
    }

    /// `None`: algo que no es texto.
    struct Fake {
        text: Option<String>,
        busy: bool,
    }

    impl Board for Fake {
        fn read(&mut self) -> Found {
            match &self.text {
                _ if self.busy => Found::Busy,
                Some(t) => Found::Text(crypton_api::Secret::new(t.clone())),
                None => Found::Other,
            }
        }
        fn clear(&mut self) -> bool {
            self.text = None;
            true
        }
    }

    #[test]
    fn only_what_crypton_copied_is_wiped() {
        let now = Instant::now();
        let mut c = Copied {
            keys: RandomState::new(),
            last: None,
        };
        let mut board = Fake {
            text: Some("de otro programa".into()),
            busy: false,
        };
        c.wipe(&mut board, now);
        assert!(board.text.is_some(), "CRYPTON no había copiado nada");

        board.text = Some("frase sugerida".into());
        c.note("frase sugerida", now);
        assert!(!c.expired(now + KEEP / 2) && c.expired(now + KEEP));
        // Ocupado: sigue pendiente y toca ya.
        board.busy = true;
        c.wipe(&mut board, now);
        assert!(c.expired(now));
        board.busy = false;
        c.wipe(&mut board, now);
        assert!(board.text.is_none() && c.last.is_none());

        // La persona ha copiado otra cosa después: no se toca.
        c.note("frase sugerida", now);
        board.text = Some("la lista de la compra".into());
        c.wipe(&mut board, now + KEEP);
        assert!(board.text.is_some() && c.last.is_none());
        board.text = None;
        c.note("frase sugerida", now);
        c.wipe(&mut board, now + KEEP);
        assert!(c.last.is_none());
    }

    /// Con el portapapeles de verdad, que es de quien usa el equipo: solo en la
    /// integración continua o en una estación de ventanas aparte. En un proceso
    /// propio: las demás pruebas también recogen el aviso y borran al bloquear.
    #[cfg(windows)]
    #[test]
    fn the_windows_clipboard_is_wiped() {
        let allowed = |v| std::env::var_os(v).is_some();
        if !allowed("CI") && !allowed("CRYPTON_TEST_CLIPBOARD") {
            return;
        }
        const ALONE: &str = "CRYPTON_TEST_CLIPBOARD_ALONE";
        if !allowed(ALONE) {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "clipboard::tests::the_windows_clipboard_is_wiped",
                ])
                .env(ALONE, "1")
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&out.stdout);
            assert!(out.status.success() && said.contains("1 passed"), "{said}");
            return;
        }
        let read = || arboard::Clipboard::new().unwrap().get_text().ok();
        for text in ["frase de prueba", "dos\nlíneas\r\ny ñ 😀"] {
            copy_private(text.into());
            assert_eq!(read().as_deref(), Some(text));
            assert!(take_notice());
            tick();
            assert!(read().is_some(), "aún no toca");
            wipe();
            assert_eq!(read(), None);
        }
        copy_private("de CRYPTON".into());
        arboard::Clipboard::new()
            .unwrap()
            .set_text("ajeno")
            .unwrap();
        wipe_before_exit();
        assert_eq!(read().as_deref(), Some("ajeno"));
        arboard::Clipboard::new().unwrap().clear().unwrap();
    }
}
