//! En Windows, que una DLL falsa junto al ejecutable no se cargue.

#![allow(clippy::print_stdout)] // Así se habla con Cargo.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc") {
        return;
    }
    // Las bibliotecas enlazadas se buscan solo en la carpeta del sistema
    // (`LOAD_LIBRARY_SEARCH_SYSTEM32`).
    println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    // Estas arrastran otras a las que eso no alcanza (CRYPTBASE, GLU32): se cargan
    // al usarlas, después de `check_program_folder`.
    for dll in ["advapi32.dll", "opengl32.dll"] {
        println!("cargo:rustc-link-arg-bins=/DELAYLOAD:{dll}");
    }
    println!("cargo:rustc-link-arg-bins=delayimp.lib");
}
