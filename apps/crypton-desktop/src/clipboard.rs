//! Lo que se copia desde CRYPTON (una credencial sugerida, un borrador) no debe
//! quedar en el historial del portapapeles de Windows (Win+V) ni subirse a la nube.

use eframe::egui::{Context, FullOutput, OutputCommand, Plugin};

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

/// Copia `text` marcado para que ni el historial ni otros programas que vigilan
/// el portapapeles lo guarden. Si no se puede, no se copia: nunca sin la marca.
#[cfg(windows)]
pub fn copy_private(text: String) {
    use arboard::SetExtWindows;
    if let Ok(mut c) = arboard::Clipboard::new() {
        let _ = c
            .set()
            .exclude_from_monitoring()
            .exclude_from_cloud()
            .exclude_from_history()
            .text(text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use eframe::egui::RawInput;
    use std::cell::RefCell;

    thread_local! {
        static COPIED: RefCell<Vec<String>> = const { RefCell::new(vec![]) };
    }

    /// La interfaz copiaría sin la marca lo que quedara en su salida.
    #[test]
    fn no_text_reaches_the_clipboard_without_the_mark() {
        for private in [false, true] {
            let ctx = Context::default();
            if private {
                ctx.add_plugin(PrivateClipboard(|t| COPIED.with_borrow_mut(|c| c.push(t))));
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
        COPIED.with_borrow(|c| assert_eq!(*c, ["botón", "seleccionado"]));
    }
}
