//! `crypton-desktop` — interfaz de escritorio de CRYPTON (RF-19).
//!
//! Usa exclusivamente `crypton-api`, igual que la CLI.
//! Opciones: `--home <carpeta>` y `--profile <desktop|portable|minimal>`
//! (también la variable `CRYPTON_HOME`). Desde un medio CRYPTON el perfil
//! por defecto es portable y, antes de nada, se comprueba la integridad del
//! software del medio (SC-02).

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod i18n;
mod logic;
mod prefs;
mod theme;
mod worker;

use std::path::PathBuf;

use crypton_api::portable::{self, Startup};
use crypton_api::{default_home, Profile};
use eframe::egui;

fn parse_args() -> Result<(PathBuf, Profile), String> {
    let mut home: Option<PathBuf> = None;
    let mut profile = if portable::portable_root().is_some() {
        Profile::Portable
    } else {
        Profile::Desktop
    };
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--home" => home = Some(args.next().ok_or("falta la carpeta tras --home")?.into()),
            "--profile" => {
                profile = args
                    .next()
                    .ok_or("falta el perfil tras --profile")?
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
    Ok((home, profile))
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

fn main() -> std::process::ExitCode {
    let (home, profile) = match parse_args() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };
    if let Some(root) = portable::portable_root() {
        let _ = portable::cleanup_leftovers(&root);
    }
    let startup = portable::startup_check().unwrap_or_else(|e| {
        Startup::Blocked(portable::MediumReport {
            root: portable::portable_root().unwrap_or_default(),
            version: None,
            floor: None,
            signature: portable::SignatureCheck::Invalid,
            files_checked: 0,
            problems: vec![format!("no se puede comprobar el medio: {e}")],
            warnings: vec![],
        })
    });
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
            Box::new(move |_cc| Ok(Box::new(app::CryptonApp::new(home, profile, startup)))),
        )
    }));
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
