//! Llamadas a Windows. Cada bloque `unsafe` contiene una sola.

use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::null_mut;

use windows_sys::core::PWSTR;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetFileSecurityW, SetFileSecurityW, SetKernelObjectSecurity, DACL_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
};
use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetVolumePathNameW};
use windows_sys::Win32::System::Diagnostics::Debug::{
    GetErrorMode, SetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX,
};
use windows_sys::Win32::System::ErrorReporting::{
    WerSetFlags, WER_FAULT_REPORTING_FLAG_NOHEAP, WER_FAULT_REPORTING_NO_UI,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, ProcessChildProcessPolicy, ProcessExtensionPointDisablePolicy,
    ProcessImageLoadPolicy, SetProcessMitigationPolicy, PROCESS_MITIGATION_POLICY,
};

/// `DRIVE_FIXED`: ni extraíble, ni de red, ni en memoria.
const DRIVE_FIXED: u32 = 3;

/// `DisableExtensionPoints`: bibliotecas que otros programas meten en todos
/// (ganchos de ventana, `AppInit_DLLs`, métodos de entrada antiguos).
const NO_EXTENSION_POINTS: u32 = 1;
/// `NoRemoteImages`, `NoLowMandatoryLabelImages` y `PreferSystem32Images`.
const SAFE_IMAGES: u32 = 0b111;
/// `NoChildProcessCreation`.
const NO_CHILDREN: u32 = 1;

const POLICIES: [(PROCESS_MITIGATION_POLICY, u32); 3] = [
    (ProcessExtensionPointDisablePolicy, NO_EXTENSION_POINTS),
    (ProcessImageLoadPolicy, SAFE_IMAGES),
    (ProcessChildProcessPolicy, NO_CHILDREN),
];

/// Qué puede hacer con este proceso cada cual: el sistema, todo; su dueño, solo
/// ver que existe, esperarlo y cerrarlo (`PROCESS_QUERY_LIMITED_INFORMATION`,
/// `SYNCHRONIZE`, `PROCESS_TERMINATE`), y no cambiar esta lista. Un
/// administrador puede saltársela.
const PROCESS_ACCESS: &str = "D:P(A;;0x1fffff;;;SY)(A;;0x101001;;;OW)";

pub fn harden_process() {
    // SAFETY: no recibe punteros.
    let mode = unsafe { GetErrorMode() };
    // SAFETY: no recibe punteros.
    unsafe { SetErrorMode(mode | SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX) };
    // SAFETY: no recibe punteros.
    unsafe { WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP | WER_FAULT_REPORTING_NO_UI) };
    for (policy, flags) in POLICIES {
        // SAFETY: estas políticas ocupan un `u32` de indicadores, que vive toda la llamada.
        unsafe { SetProcessMitigationPolicy(policy, (&raw const flags).cast(), size_of::<u32>()) };
    }
}

pub fn shield_memory() {
    let Ok(rules) = Descriptor::parse(PROCESS_ACCESS) else {
        return;
    };
    // SAFETY: devuelve un valor fijo que no hay que cerrar.
    let me = unsafe { GetCurrentProcess() };
    // SAFETY: `rules` es un descriptor válido que vive toda la llamada.
    unsafe { SetKernelObjectSecurity(me, DACL_SECURITY_INFORMATION, rules.0) };
}

pub fn open_to_others(path: &Path) -> Option<bool> {
    if !on_fixed_disk(path) {
        return None;
    }
    Some(grants_others(&folder_rules(path).ok()?))
}

pub fn restrict_new_dir(path: &Path) -> io::Result<()> {
    if open_to_others(path) != Some(true) {
        return Ok(());
    }
    let Some(rules) = private_rules(&folder_rules(path)?) else {
        return Ok(());
    };
    let rules = Descriptor::parse(&rules)?;
    let path = wide(path);
    // SAFETY: ruta acabada en cero y descriptor válido; los dos viven toda la llamada.
    check(unsafe { SetFileSecurityW(path.as_ptr(), DACL_SECURITY_INFORMATION, rules.0) })
}

/// ¿Da la lista algún permiso a grupos en los que entra cualquiera? El texto es
/// SDDL: `O:…D:…(A;indicadores;permisos;;;a quién)…`.
fn grants_others(sddl: &str) -> bool {
    // Todos, usuarios autenticados, usuarios, invitados e interactivos.
    const ANYONE: [&str; 5] = ["WD", "AU", "BU", "BG", "IU"];
    let Some((_, dacl)) = sddl.split_once("D:") else {
        return true; // Sin lista, Windows deja entrar a cualquiera.
    };
    dacl.contains("NO_ACCESS_CONTROL")
        || dacl
            .split('(')
            .skip(1)
            .filter_map(|ace| ace.split(')').next())
            .map(|ace| ace.split(';').collect::<Vec<_>>())
            .any(|ace| {
                ace.first().is_some_and(|kind| kind.contains('A')) && {
                    ace.get(5).is_some_and(|who| ANYONE.contains(who))
                }
            })
}

/// Permisos para una carpeta privada con el dueño de `current`. `None` si es de
/// los administradores (programa elevado): dejaría fuera a la persona.
fn private_rules(current: &str) -> Option<String> {
    let owner = current.strip_prefix("O:")?.split("D:").next()?;
    (owner.starts_with("S-1-5-21-") || owner == "LA")
        .then(|| format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{owner})"))
}

fn on_fixed_disk(path: &Path) -> bool {
    let path = wide(path);
    let mut root = [0u16; 1024];
    // SAFETY: ruta acabada en cero y búfer propio con su tamaño real.
    let found = unsafe { GetVolumePathNameW(path.as_ptr(), root.as_mut_ptr(), root.len() as u32) };
    if found == 0 {
        return false;
    }
    // SAFETY: la llamada anterior dejó en `root` un texto acabado en cero.
    let kind = unsafe { GetDriveTypeW(root.as_ptr()) };
    kind == DRIVE_FIXED
}

/// Dueño y permisos de una carpeta, en SDDL.
fn folder_rules(path: &Path) -> io::Result<String> {
    const WHAT: u32 = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let path = wide(path);
    let mut len = 0;
    // SAFETY: con tamaño cero no escribe en el búfer, solo dice cuánto hace falta.
    unsafe { GetFileSecurityW(path.as_ptr(), WHAT, null_mut(), 0, &mut len) };
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    // `u64` para que quede alineado como pide un descriptor.
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    let sd: PSECURITY_DESCRIPTOR = buf.as_mut_ptr().cast();
    // SAFETY: `buf` tiene al menos `len` bytes y está alineado.
    check(unsafe { GetFileSecurityW(path.as_ptr(), WHAT, sd, len, &mut len) })?;
    describe(sd, WHAT, &buf)
}

/// Pasa a SDDL el descriptor `sd`, que está dentro de `_alive`.
fn describe(sd: PSECURITY_DESCRIPTOR, what: u32, _alive: &[u64]) -> io::Result<String> {
    let mut text: PWSTR = null_mut();
    let mut len = 0;
    // SAFETY: `sd` lo rellenó Windows y sigue vivo; los dos últimos son variables propias.
    check(unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            what,
            &mut text,
            &mut len,
        )
    })?;
    // SAFETY: al acertar, `text` apunta a `len` caracteres que nadie más usa.
    let chars = unsafe { std::slice::from_raw_parts(text, len as usize) };
    let out = String::from_utf16_lossy(chars);
    // SAFETY: lo reservó la llamada anterior con `LocalAlloc` y ya se ha copiado.
    unsafe { LocalFree(text.cast()) };
    Ok(out.trim_end_matches('\0').to_owned())
}

/// Descriptor de seguridad creado por Windows a partir de SDDL.
struct Descriptor(PSECURITY_DESCRIPTOR);

impl Descriptor {
    fn parse(sddl: &str) -> io::Result<Self> {
        let sddl: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: texto acabado en cero, variable propia y tamaño que no se pide.
        check(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        })?;
        Ok(Self(sd))
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: lo reservó Windows con `LocalAlloc` y solo se libera aquí.
        unsafe { LocalFree(self.0) };
    }
}

fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain([0]).collect()
}

fn check(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};
    use windows_sys::Win32::Foundation::{CloseHandle, LUID};
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_DEBUG_NAME,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessMitigationPolicy, OpenProcess, OpenProcessToken, PROCESS_CREATE_THREAD,
        PROCESS_DUP_HANDLE, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE, PROCESS_VM_READ,
        PROCESS_VM_WRITE,
    };

    const CHILD: &str = "CRYPTON_HARDENING_CHILD";
    const WRITE_DAC: u32 = 0x40000;

    /// Lanza esta misma prueba en otro proceso: las protecciones no se pueden
    /// quitar y afectarían a las demás. `true` si se está dentro de él.
    fn inside(role: &str) -> bool {
        std::env::var(CHILD).is_ok_and(|v| v == role)
    }

    fn child(test: &str, role: &str) -> Command {
        let mut c = Command::new(std::env::current_exe().unwrap());
        c.args(["--exact", test, "--nocapture"]).env(CHILD, role);
        c
    }

    fn can_open(pid: u32, access: u32) -> bool {
        // SAFETY: no recibe punteros.
        let h = unsafe { OpenProcess(access, 0, pid) };
        if h.is_null() {
            return false;
        }
        // SAFETY: `h` se acaba de abrir y no se usa después.
        unsafe { CloseHandle(h) };
        true
    }

    /// Renuncia al permiso de depuración, con el que un administrador abre
    /// cualquier proceso: se mide lo que puede hacer un programa normal.
    fn act_as_a_normal_program() {
        let mut token = null_mut();
        // SAFETY: devuelve un valor fijo que no hay que cerrar.
        let me = unsafe { GetCurrentProcess() };
        // SAFETY: variable propia que vive toda la llamada.
        check(unsafe { OpenProcessToken(me, TOKEN_ADJUST_PRIVILEGES, &mut token) }).unwrap();
        let mut debug = LUID::default();
        // SAFETY: nombre constante acabado en cero y variable propia.
        check(unsafe { LookupPrivilegeValueW(null_mut(), SE_DEBUG_NAME, &mut debug) }).unwrap();
        let off = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: debug,
                Attributes: 0,
            }],
        };
        // SAFETY: lista propia de un elemento; el estado anterior no se pide.
        // También acierta si el proceso no tenía ese permiso.
        check(unsafe { AdjustTokenPrivileges(token, 0, &off, 0, null_mut(), null_mut()) }).unwrap();
        // SAFETY: `token` se abrió aquí y no se usa después.
        unsafe { CloseHandle(token) };
    }

    #[test]
    fn a_hardened_process_reports_nothing_and_has_its_policies() {
        if !inside("policies") {
            let name = "windows::tests::a_hardened_process_reports_nothing_and_has_its_policies";
            assert!(child(name, "policies").status().unwrap().success());
            return;
        }
        harden_process();
        // SAFETY: no recibe punteros.
        let mode = unsafe { GetErrorMode() };
        assert_ne!(mode & SEM_NOGPFAULTERRORBOX, 0);
        for (policy, flags) in POLICIES {
            // SAFETY: devuelve un valor fijo que no hay que cerrar.
            let me = unsafe { GetCurrentProcess() };
            let mut now = 0u32;
            // SAFETY: variable propia con su tamaño real.
            let ok = unsafe {
                GetProcessMitigationPolicy(me, policy, (&raw mut now).cast(), size_of::<u32>())
            };
            assert_ne!(ok, 0, "{policy}: {}", io::Error::last_os_error());
            assert_eq!(now & flags, flags, "política {policy}");
        }
        assert!(Command::new("cmd").args(["/c", "exit"]).status().is_err());
    }

    /// Se ataca de verdad, desde otro proceso del mismo usuario.
    #[test]
    fn another_program_cannot_read_a_shielded_process() {
        use std::io::{BufRead, BufReader, Read};
        for role in ["shielded", "plain"] {
            if inside(role) {
                if role == "shielded" {
                    shield_memory();
                }
                eprintln!("listo");
                let _ = io::stdin().read(&mut [0]);
                return;
            }
        }
        act_as_a_normal_program();
        let name = "windows::tests::another_program_cannot_read_a_shielded_process";
        for (role, exposed) in [("plain", true), ("shielded", false)] {
            let mut c = child(name, role)
                .stdin(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let mut line = String::new();
            BufReader::new(c.stderr.take().unwrap())
                .read_line(&mut line)
                .unwrap();
            assert_eq!(line.trim(), "listo");
            for access in [
                PROCESS_VM_READ,
                PROCESS_VM_WRITE,
                PROCESS_CREATE_THREAD,
                PROCESS_DUP_HANDLE,
                WRITE_DAC,
            ] {
                assert_eq!(can_open(c.id(), access), exposed, "{role}: {access:#x}");
            }
            // Cerrarlo desde el Administrador de tareas sigue funcionando.
            assert!(can_open(
                c.id(),
                PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION
            ));
            drop(c.stdin.take());
            assert!(c.wait().unwrap().success());
        }
    }

    #[test]
    fn a_new_folder_open_to_everyone_is_closed() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("datos");
        std::fs::create_dir(&dir).unwrap();
        let everyone = Descriptor::parse("D:P(A;OICI;FA;;;WD)").unwrap();
        let path = wide(&dir);
        // SAFETY: ruta acabada en cero y descriptor válido; los dos viven toda la llamada.
        check(unsafe { SetFileSecurityW(path.as_ptr(), DACL_SECURITY_INFORMATION, everyone.0) })
            .unwrap();
        if !on_fixed_disk(&dir) {
            return;
        }
        assert_eq!(open_to_others(&dir), Some(true));
        let elevated = private_rules(&folder_rules(&dir).unwrap()).is_none();
        restrict_new_dir(&dir).unwrap();
        // Lo que crea un programa elevado es de los administradores: no se toca.
        assert_eq!(open_to_others(&dir), Some(elevated));
        // Su dueño sigue pudiendo usarla, y lo que crea hereda los permisos.
        std::fs::create_dir(dir.join("dentro")).unwrap();
        std::fs::write(dir.join("dentro/archivo"), b"x").unwrap();
        assert_eq!(open_to_others(&dir.join("dentro")), Some(elevated));
        assert_eq!(std::fs::read(dir.join("dentro/archivo")).unwrap(), b"x");
    }

    #[test]
    fn reads_who_can_enter() {
        for (sddl, open) in [
            ("O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", false),
            ("O:S-1-5-21-1D:AI(A;OICIID;FA;;;S-1-5-21-1)", false),
            ("O:BAD:(A;OICIID;0x1200a9;;;BU)", true),
            ("O:BAD:(A;ID;FA;;;SY)(A;OICIIOID;SDGXGWGR;;;AU)", true),
            ("O:BAD:(D;;FA;;;WD)(A;;FA;;;SY)", false),
            ("O:BAD:NO_ACCESS_CONTROL", true),
            ("O:BA", true),
        ] {
            assert_eq!(grants_others(sddl), open, "{sddl}");
        }
        assert_eq!(
            private_rules("O:S-1-5-21-7D:(A;;FA;;;WD)").unwrap(),
            "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;S-1-5-21-7)"
        );
        assert_eq!(private_rules("O:BAD:(A;;FA;;;WD)"), None);
    }
}
