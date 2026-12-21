//! `crypton-desktop` — interfaz de escritorio de CRYPTON (RF-19).
//!
//! Usa exclusivamente `crypton-api`, igual que la CLI.
//! Opciones: `--home <carpeta>` y `--profile <desktop|portable|minimal>`
//! (también la variable `CRYPTON_HOME`). Desde un medio CRYPTON el perfil
//! por defecto es portable y, antes de nada, se comprueba la integridad del
//! software del medio (SC-02).

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod logic;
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

fn main() -> eframe::Result<()> {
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
            .with_title("CRYPTON — prototipo, no certificado")
            .with_inner_size([1180.0, 780.0])
            .with_min_inner_size([860.0, 560.0]),
        ..Default::default()
    };
    eframe::run_native(
        "CRYPTON",
        options,
        Box::new(move |_cc| Ok(Box::new(app::CryptonApp::new(home, profile, startup)))),
    )
}
