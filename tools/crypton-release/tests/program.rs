//! El programa tal como se usa, con claves de prueba en carpetas temporales.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn copy_to(dir: &Path) -> PathBuf {
    let exe = Path::new(env!("CARGO_BIN_EXE_crypton-release"));
    let copy = dir.join(exe.file_name().unwrap());
    std::fs::copy(exe, &copy).unwrap();
    copy
}

fn run(exe: &Path, args: &[&Path]) -> Output {
    Command::new(exe).args(args).output().unwrap()
}

#[test]
fn a_medium_is_signed_with_a_new_key() {
    let dir = tempfile::tempdir().unwrap();
    let exe = copy_to(dir.path());
    let (key, out) = (dir.path().join("prueba.key"), dir.path().join("medio"));
    let p = Path::new;
    assert!(run(&exe, &[p("keygen"), p("-o"), &key]).status.success());
    let bin = PathBuf::from(format!("prueba={}", exe.display()));
    let args = [p("package"), p("--out"), &out, p("--key"), &key];
    let args = [&args[..], &[p("--bin"), &bin]].concat();
    assert!(run(&exe, &args).status.success());
    let sign = [p("sign"), p("--root"), &out, p("--key"), &key];
    assert!(run(&exe, &sign).status.success());
}

/// Windows podría ejecutar esa biblioteca dentro del programa que lee la clave.
#[cfg(windows)]
#[test]
fn it_refuses_to_run_next_to_a_library() {
    let dir = tempfile::tempdir().unwrap();
    let exe = copy_to(dir.path());
    std::fs::write(dir.path().join("ajena.dll"), b"no es una biblioteca").unwrap();
    let key = dir.path().join("prueba.key");
    let r = run(&exe, &[Path::new("keygen"), Path::new("-o"), &key]);
    assert!(!r.status.success());
    assert!(String::from_utf8_lossy(&r.stderr).contains("ajena.dll"));
    assert!(!key.exists());
}
