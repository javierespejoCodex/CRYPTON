//! Comprobar otra copia de CRYPTON (un USB, un paquete descargado) sin ejecutar
//! nada de ella: la firma y cada archivo, con la clave que lleva este programa.

use std::path::{Path, PathBuf};

use crypton_api::portable::{MediumReport, SignatureCheck, Version, PORTABLE_MARKER};
use eframe::egui;

use super::{CryptonApp, Target};
use crate::i18n::{tr, tr_dyn, trf};
use crate::logic;
use crate::theme::{self, Level};
use crate::worker::Job;

/// Una carpeta preparada para engañar podría traer miles de nombres.
const SHOWN: usize = 8;

/// El paquete puede venir con la carpeta CRYPTON junto a la ayuda. Sin seguir
/// enlaces: la carpeta puede ser de cualquiera.
fn copy_root(picked: &Path) -> PathBuf {
    let inside = picked.join("CRYPTON");
    let is_copy = |p: &Path| {
        let real = |p: &Path| std::fs::symlink_metadata(p);
        real(p).is_ok_and(|m| m.is_dir())
            && real(&p.join(PORTABLE_MARKER)).is_ok_and(|m| m.is_file())
    };
    if !is_copy(picked) && is_copy(&inside) {
        inside
    } else {
        picked.to_path_buf()
    }
}

/// Lo que se puede afirmar de la copia, y nada más.
fn verdict(r: &MediumReport) -> (Level, &'static str) {
    if !r.is_intact() {
        let text = tr("No la uses: no está firmada con la clave de CRYPTON o algo ha cambiado desde que se firmó.");
        (Level::Error, text)
    } else if matches!(r.signature, SignatureCheck::Verified { .. }) {
        let text =
            tr("Auténtica: está firmada con la clave de CRYPTON y ningún programa ha cambiado.");
        (Level::Ok, text)
    } else {
        let text = tr("Autenticidad sin comprobar: este programa no lleva la clave de publicación. Los archivos coinciden con su lista, pero cualquiera pudo hacer esa lista.");
        (Level::Warn, text)
    }
}

/// Aviso si la copia no es de la misma versión que este programa.
fn version_note(copy: Option<Version>, running: Version) -> Option<(Level, String)> {
    let v = copy.filter(|v| *v != running)?;
    Some(if v < running {
        let text = trf(
            "Es la versión {}, más antigua que la que estás usando ({}).",
            &[&v, &running],
        );
        (Level::Warn, text)
    } else {
        let text = trf(
            "Es la versión {}, más nueva que la que estás usando ({}).",
            &[&v, &running],
        );
        (Level::Info, text)
    })
}

impl CryptonApp {
    pub(super) fn check_copy(&mut self, ctx: &egui::Context, picked: &Path) {
        self.copy_check = None;
        let root = copy_root(picked);
        let key = self.release_key;
        self.submit(ctx, Job::CheckCopy { root, key });
    }

    pub(super) fn copy_card(&mut self, ui: &mut egui::Ui) {
        theme::card(ui, tr("Comprobar otra copia de CRYPTON"), |ui| {
            theme::hint(
                ui,
                tr("Antes de usar o dar a alguien un USB o un paquete descargado, comprueba si es auténtico. No se ejecuta nada de esa carpeta."),
            );
            let button = egui::Button::new(tr("Elegir la carpeta…"));
            if ui.add_enabled(self.idle(), button).clicked() {
                self.target = Some(Target::CheckCopy);
                self.dialog.pick_directory();
            }
            let Some((root, result)) = &self.copy_check else {
                return;
            };
            ui.add_space(3.0);
            theme::path_label(ui, root);
            let r = match result {
                Ok(r) => r,
                Err(e) => {
                    theme::notice(ui, Level::Error, logic::visible(e).expose().as_str());
                    return;
                }
            };
            let (level, text) = verdict(r);
            theme::notice(ui, level, text);
            if let Some((level, text)) = version_note(r.version, Version::current()) {
                theme::notice(ui, level, text);
            }
            for (level, list) in [(Level::Error, &r.problems), (Level::Warn, &r.warnings)] {
                for p in list.iter().take(SHOWN) {
                    let text = tr_dyn(p);
                    theme::notice(ui, level, logic::visible(&text).expose().as_str());
                }
                if list.len() > SHOWN {
                    ui.label(trf("… y {} más.", &[&(list.len() - SHOWN)]));
                }
            }
            theme::hint(
                ui,
                tr("Vale tanto como el CRYPTON que estás usando ahora: uno falso diría lo que quisiera. Si después cambia algo en esa carpeta, compruébala otra vez."),
            );
        });
        ui.add_space(4.0);
    }
}

#[cfg(test)]
mod tests {
    use super::super::snapshots::settle;
    use super::super::watch::tests::open;
    use super::*;
    use crypton_api::portable::Startup;
    use crypton_update::{write_release, ReleaseKey};

    fn check(app: &mut CryptonApp, p: &Path) -> Result<MediumReport, String> {
        app.check_copy(&egui::Context::default(), p);
        settle(app);
        app.copy_check.clone().unwrap().1
    }

    #[test]
    fn a_changed_or_foreign_copy_is_not_called_authentic() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("datos");
        let mut app = open(&home, Startup::NotPortable);
        let key = ReleaseKey::generate();
        app.release_key = Some(key.public_key());
        let copy = dir.path().join("paquete").join("CRYPTON");
        std::fs::create_dir_all(copy.join("docs")).unwrap();
        std::fs::create_dir_all(copy.join("bin")).unwrap();
        std::fs::write(copy.join("docs/LEEME.txt"), "guía").unwrap();
        std::fs::write(copy.join("bin/crypton.exe"), "programa").unwrap();
        let v = Version::current();
        write_release(&copy, &key, v, v, 1_700_000_000).unwrap();

        // También si se elige la carpeta de encima.
        for p in [copy.as_path(), copy.parent().unwrap()] {
            let r = check(&mut app, p).unwrap();
            assert_eq!((verdict(&r).0, &r.root), (Level::Ok, &copy));
        }
        // Una DLL ajena junto al programa.
        std::fs::write(copy.join("bin/version.dll"), "ajena").unwrap();
        assert_eq!(verdict(&check(&mut app, &copy).unwrap()).0, Level::Error);
        std::fs::remove_file(copy.join("bin/version.dll")).unwrap();
        // El programa, cambiado.
        std::fs::write(copy.join("bin/crypton.exe"), "programA").unwrap();
        assert_eq!(verdict(&check(&mut app, &copy).unwrap()).0, Level::Error);
        std::fs::write(copy.join("bin/crypton.exe"), "programa").unwrap();
        assert_eq!(verdict(&check(&mut app, &copy).unwrap()).0, Level::Ok);
        // Firmada por otro.
        app.release_key = Some(ReleaseKey::generate().public_key());
        assert_eq!(verdict(&check(&mut app, &copy).unwrap()).0, Level::Error);
        // Sin clave con la que comparar no se afirma que sea auténtica.
        app.release_key = None;
        assert_eq!(verdict(&check(&mut app, &copy).unwrap()).0, Level::Warn);
        // Una carpeta cualquiera.
        assert!(check(&mut app, dir.path()).is_err());

        // Al bloquear no queda a la vista, tampoco si llega después.
        app.on_locked("bloqueo");
        assert!(app.copy_check.is_none());
        app.check_copy(&egui::Context::default(), &copy);
        settle(&mut app);
        assert!(app.copy_check.is_none());
    }

    #[test]
    fn another_version_is_told() {
        let (old, now): (Version, Version) = ("1.0.0".parse().unwrap(), "1.4.0".parse().unwrap());
        assert!(version_note(Some(now), now).is_none());
        assert_eq!(version_note(Some(old), now).unwrap().0, Level::Warn);
        assert_eq!(version_note(Some(now), old).unwrap().0, Level::Info);
    }
}
