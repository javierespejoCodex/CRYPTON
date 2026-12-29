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
    // Estas arrastran otras a las que eso no alcanza (CRYPTBASE, GLU32…): se cargan
    // al usarlas, después de `check_program_folder`.
    for dll in [
        "advapi32.dll",
        "opengl32.dll",
        "powrprof.dll",
        "wtsapi32.dll",
    ] {
        println!("cargo:rustc-link-arg-bins=/DELAYLOAD:{dll}");
    }
    println!("cargo:rustc-link-arg-bins=delayimp.lib");
    // Pila sombra del procesador (Intel CET, AMD): impide desviar el programa
    // cambiando a dónde vuelve una función. ARM64 usa otro mecanismo.
    if std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("x86_64") {
        println!("cargo:rustc-link-arg-bins=/CETCOMPAT");
    }
    // Con manifiesto propio, Windows no lee uno de fuera (`programa.exe.manifest`)
    // ni la carpeta `programa.exe.local`, que permiten cambiar las bibliotecas.
    println!("cargo:rustc-link-arg-bins=/MANIFEST:EMBED");
    println!("cargo:rustc-link-arg-bins=/MANIFESTUAC:level='asInvoker' uiAccess='false'");
}
