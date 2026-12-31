//! Lo que enseña el selector de archivos: lo mismo que el sistema, menos los
//! enlaces que llevan a la red. Solo con mirar uno, Windows se conecta y se
//! identifica ante ese servidor; un USB ajeno podría traerlo preparado.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crypton_api::host::leads_to_network;
use egui_file_dialog::{
    Disks, FileDialog, FileSystem, Metadata, NativeFileSystem, UserDirectories,
};

struct Local;

pub(super) fn dialog() -> FileDialog {
    FileDialog::with_file_system(Arc::new(Local))
}

impl FileSystem for Local {
    fn read_dir(&self, path: &Path) -> io::Result<Vec<PathBuf>> {
        let mut all = NativeFileSystem.read_dir(path)?;
        all.retain(|p| !leads_to_network(p));
        Ok(all)
    }

    fn metadata(&self, path: &Path) -> io::Result<Metadata> {
        NativeFileSystem.metadata(path)
    }
    fn is_dir(&self, path: &Path) -> bool {
        NativeFileSystem.is_dir(path)
    }
    fn is_file(&self, path: &Path) -> bool {
        NativeFileSystem.is_file(path)
    }
    fn get_disks(&self, canonicalize_paths: bool) -> Disks {
        NativeFileSystem.get_disks(canonicalize_paths)
    }
    fn is_path_hidden(&self, path: &Path) -> bool {
        NativeFileSystem.is_path_hidden(path)
    }
    fn create_dir(&self, path: &Path) -> io::Result<()> {
        NativeFileSystem.create_dir(path)
    }
    fn user_dirs(&self, canonicalize_paths: bool) -> Option<UserDirectories> {
        NativeFileSystem.user_dirs(canonicalize_paths)
    }
    fn current_dir(&self) -> io::Result<PathBuf> {
        NativeFileSystem.current_dir()
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    /// Crear enlaces simbólicos pide privilegios: en la integración continua los hay.
    #[test]
    fn a_link_to_the_network_is_not_listed() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("normal.txt");
        std::fs::write(&file, "hola").unwrap();
        let trap = dir.path().join("trampa.txt");
        let made = std::os::windows::fs::symlink_file(r"\\localhost\no-existe\x", &trap);
        if made.is_err() && std::env::var_os("CI").is_none() {
            return;
        }
        made.unwrap();
        std::os::windows::fs::symlink_file(&file, dir.path().join("otro.txt")).unwrap();
        assert_eq!(NativeFileSystem.read_dir(dir.path()).unwrap().len(), 3);
        let shown = Local.read_dir(dir.path()).unwrap();
        assert!(shown.len() == 2 && !shown.contains(&trap), "{shown:?}");
    }
}
