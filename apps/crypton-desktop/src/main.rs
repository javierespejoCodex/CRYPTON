//! `crypton-desktop` — interfaz de escritorio de CRYPTON (RF-19).
//!
//! Usa exclusivamente `crypton-api`, igual que la CLI.
//! Opciones: `--home <carpeta>` y `--profile <desktop|portable|minimal>`
//! (también la variable `CRYPTON_HOME`). Los archivos indicados detrás se abren
//! tras iniciar sesión (doble clic en un `.crp`). Desde un medio CRYPTON el perfil
//! por defecto es portable y, antes de nada, se comprueba la integridad del
//! software del medio (SC-02).

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod clipboard;
mod groups;
mod help;
mod i18n;
mod instance;
mod logic;
mod mail;
mod prefs;
mod theme;
mod worker;

use std::ffi::OsString;
use std::path::PathBuf;

use crypton_api::portable;
use crypton_api::{default_home, Profile};
use eframe::egui;
use instance::Claim;

/// Opciones de arranque.
#[derive(Debug)]
struct Args {
    home: PathBuf,
    profile: Profile,
    /// Archivos que abrir al iniciar sesión, con la ruta completa.
    open: Vec<PathBuf>,
}

fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Args, String> {
    let mut home: Option<PathBuf> = None;
    let mut profile = if portable::portable_root().is_some() {
        Profile::Portable
    } else {
        Profile::Desktop
    };
    let mut open = vec![];
    let mut only_files = false;
    let mut args = args.into_iter();
    while let Some(a) = args.next() {
        // Las rutas pueden no ser UTF-8; las opciones sí lo son.
        let text = a.to_string_lossy().into_owned();
        if only_files || !text.starts_with('-') {
            open.push(std::path::absolute(&a).unwrap_or_else(|_| a.into()));
            continue;
        }
        match text.as_str() {
            "--" => only_files = true,
            "--home" => home = Some(args.next().ok_or("falta la carpeta tras --home")?.into()),
            "--profile" => {
                profile = args
                    .next()
                    .ok_or("falta el perfil tras --profile")?
                    .to_string_lossy()
                    .parse()
                    .map_err(|e: crypton_api::Error| e.to_string())?
            }
            other => return Err(format!("opción desconocida: {other}")),
        }
    }
    let home = match home {
        Some(h) => h,
        None => default_home(profile).map_err(|e| e.to_string())?,
    };
    Ok(Args {
        home,
        profile,
        open,
    })
}

/// Mensaje cuando la ventana no se puede abrir: sin GPU ni controlador
/// gráfico compatible, o sin sesión gráfica.
fn start_failure_message(detail: &str) -> String {
    format!(
        "CRYPTON no ha podido abrir su ventana.\n\n\
         Lo más probable es que este equipo no tenga una tarjeta gráfica o un controlador \
         compatible (Vulkan, DirectX 12, Metal u OpenGL), o que no haya una sesión gráfica.\n\n\
         Tus datos no se han tocado. Puedes usar la línea de órdenes, que no necesita gráficos: \
         crypton --help\n\nDetalle técnico: {detail}"
    )
}

/// Muestra el error de arranque: en un cuadro de diálogo en Windows (la
/// aplicación no tiene consola) y en la salida de error en todas partes.
fn report_start_failure(detail: &str) {
    let msg = start_failure_message(detail);
    eprintln!("{msg}");
    #[cfg(windows)]
    {
        rfd::MessageDialog::new()
            .set_title("CRYPTON")
            .set_description(&msg)
            .set_level(rfd::MessageLevel::Error)
            .set_buttons(rfd::MessageButtons::Ok)
            .show();
    }
    #[cfg(not(windows))]
    {
        // Si se abrió desde el escritorio no hay terminal: se intenta un
        // diálogo con las herramientas habituales, si están instaladas.
        let shown = std::process::Command::new("zenity")
            .args(["--error", "--title=CRYPTON", "--no-markup", "--text", &msg])
            .status()
            .is_ok_and(|s| s.success())
            || std::process::Command::new("kdialog")
                .args(["--title", "CRYPTON", "--error", &msg])
                .status()
                .is_ok_and(|s| s.success());
        let _ = shown;
    }
}

/// Bibliotecas ajenas junto al programa: se sale sin crear la ventana, porque
/// al iniciar los gráficos Windows las cargaría.
fn refuse_foreign_libraries(why: &str) -> std::process::ExitCode {
    let msg = format!("CRYPTON no se ha abierto.\n\n{why}.\n\nTus datos no se han tocado.");
    eprintln!("{msg}");
    #[cfg(windows)]
    {
        rfd::MessageDialog::new()
            .set_title("CRYPTON")
            .set_description(&msg)
            .set_level(rfd::MessageLevel::Error)
            .show();
    }
    std::process::ExitCode::from(8)
}

/// Windows también busca bibliotecas en la carpeta actual, que al abrir un `.crp`
/// con doble clic es la del archivo: la elige quien lo envía. Se cambia por la
/// del sistema y devuelve la anterior.
fn leave_current_dir() -> PathBuf {
    let dir = std::env::current_dir().unwrap_or_default();
    #[cfg(windows)]
    if let Some(root) = std::env::var_os("SystemRoot") {
        let _ = std::env::set_current_dir(PathBuf::from(root).join("System32"));
    }
    dir
}

fn main() -> std::process::ExitCode {
    crypton_api::host::harden_process();
    if let Err(e) = crypton_api::host::check_program_folder() {
        return refuse_foreign_libraries(&e.to_string());
    }
    crypton_api::host::shield_memory();
    let Args {
        home,
        profile,
        open,
    } = match parse_args(std::env::args_os().skip(1)) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };
    let home = std::path::absolute(&home).unwrap_or(home);
    let start_dir = leave_current_dir();
    // Con una ventana ya abierta se le pasan los archivos, en lugar de abrir otra.
    let window = instance::claim(&home);
    if matches!(window, Claim::Taken) {
        return match instance::hand_over(&home, &open) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: CRYPTON ya está abierto y no se le puede avisar: {e}");
                std::process::ExitCode::from(1)
            }
        };
    }
    if let Some(root) = portable::portable_root() {
        let _ = portable::cleanup_leftovers(&root);
    }
    let startup =
        portable::startup_check().unwrap_or_else(|e| app::watch::unverifiable(&e.to_string()));
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("CRYPTON")
            .with_inner_size([900.0, 620.0])
            .with_min_inner_size([680.0, 440.0]),
        ..Default::default()
    };
    // Sin GPU, eframe devuelve un error o, según el sistema, entra en pánico
    // al crear la ventana: en ambos casos se explica al usuario. Tras un
    // pánico no se vuelve a usar nada de lo capturado: el proceso termina.
    let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        eframe::run_native(
            "CRYPTON",
            options,
            Box::new(move |cc| {
                #[cfg(windows)]
                cc.egui_ctx
                    .add_plugin(clipboard::PrivateClipboard(clipboard::copy_private));
                app::away::listen(&cc.egui_ctx);
                let mut app = app::CryptonApp::new(home, profile, startup);
                app.open_after_unlock(open);
                app.keep_window(window);
                app.start_in(start_dir);
                Ok(Box::new(app))
            }),
        )
    }));
    clipboard::wipe_before_exit();
    let detail = match run {
        Ok(Ok(())) => return std::process::ExitCode::SUCCESS,
        Ok(Err(e)) => e.to_string(),
        Err(p) => p
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| p.downcast_ref::<&str>().map(|s| (*s).to_owned()))
            .unwrap_or_else(|| "error interno al crear la ventana".into()),
    };
    report_start_failure(&detail);
    std::process::ExitCode::from(3)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(a: &[&str]) -> Result<Args, String> {
        parse_args(a.iter().map(OsString::from))
    }

    #[test]
    fn files_to_open_are_separated_from_options() {
        let a = parse(&["--home", "datos", "informe final.pdf.crp"]).unwrap();
        assert_eq!(a.home, PathBuf::from("datos"));
        assert_eq!(a.open.len(), 1);
        assert!(a.open[0].is_absolute() && a.open[0].ends_with("informe final.pdf.crp"));
        // Tras «--», todo son archivos.
        let a = parse(&["--home", "d", "--", "--raro.crp"]).unwrap();
        assert!(a.open[0].ends_with("--raro.crp"));
        assert!(parse(&["--desconocida"]).is_err());
        assert!(parse(&["--home"]).is_err());
    }
}
