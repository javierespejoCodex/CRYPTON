//! Protecciones que solo se le pueden pedir al sistema operativo con `unsafe`
//! (ADR-0026). Es el único módulo de CRYPTON que lo usa: aquí no hay claves,
//! formatos ni decisiones, solo llamadas al sistema con una envoltura segura.
//!
//! Todas son de mejor esfuerzo: si el sistema no las admite, CRYPTON sigue
//! funcionando como sin ellas. Dificultan el trabajo a otro programa del mismo
//! usuario; no detienen a un administrador ni a un equipo comprometido.

mod locked;
#[cfg(windows)]
mod windows;

pub use locked::LockedBytes;

/// Lo primero que debe ejecutar un programa. Al fallar no deja en el disco ni
/// envía una copia de la memoria. En Linux, además, otro programa del usuario
/// no puede engancharse a él. En Windows, además, no carga bibliotecas de la
/// red ni las que otros programas inyectan en todos, y no puede lanzar procesos.
pub fn harden_process() {
    #[cfg(windows)]
    windows::harden_process();
    #[cfg(target_os = "linux")]
    {
        use rustix::process::{
            set_dumpable_behavior, setrlimit, DumpableBehavior, Resource, Rlimit,
        };
        let none = Rlimit {
            current: Some(0),
            maximum: Some(0),
        };
        let _ = setrlimit(Resource::Core, none);
        let _ = set_dumpable_behavior(DumpableBehavior::NotDumpable);
    }
}

/// Impide que otro programa del mismo usuario lea o cambie la memoria de este.
/// En Windows usa una biblioteca del sistema que arrastra otra buscada junto al
/// programa: hay que llamarla **después** de comprobar esa carpeta. En Linux ya
/// lo hace [`harden_process`].
pub fn shield_memory() {
    #[cfg(windows)]
    windows::shield_memory();
}

/// ¿Está bloqueada, o sin nadie delante, la sesión de Windows? `false` si no se
/// sabe y en los demás sistemas. Hay que llamarla después de comprobar la
/// carpeta del programa, como [`shield_memory`].
pub fn desktop_locked() -> bool {
    #[cfg(windows)]
    return windows::desktop_locked();
    #[cfg(not(windows))]
    false
}

/// Llama a `f` justo antes de que el equipo se suspenda. Windows espera a que
/// vuelva, pero solo un par de segundos. Se puede pedir una vez; devuelve `false`
/// si no se ha podido, y en los demás sistemas. Misma condición que la anterior.
pub fn on_suspend(f: fn()) -> bool {
    #[cfg(windows)]
    return windows::on_suspend(f);
    #[cfg(not(windows))]
    {
        let _ = f;
        false
    }
}

/// ¿Pueden otros usuarios del equipo entrar en `path`? `None` si no se sabe o
/// si el disco se puede llevar a otro equipo, donde los permisos no protegen.
#[cfg(windows)]
pub fn open_to_others(path: &std::path::Path) -> Option<bool> {
    windows::open_to_others(path)
}

/// Deja una carpeta recién creada solo para su dueño, los administradores y el
/// sistema, si heredó permisos para más gente. Solo en discos fijos: en una
/// memoria USB, su dueño no podría entrar desde otro equipo.
#[cfg(windows)]
pub fn restrict_new_dir(path: &std::path::Path) -> std::io::Result<()> {
    windows::restrict_new_dir(path)
}
