//! Landlock (archivos), `seccomp` (llamadas al sistema) y límites de recursos.
//!
//! El ayudante se encierra a sí mismo, intenta salir y se sustituye por el
//! programa, que hereda el encierro y no puede quitárselo.

use std::ffi::OsString;
use std::io;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use landlock::{
    path_beneath_rules, Access, AccessFs, AccessNet, CompatLevel, Compatible, Ruleset, RulesetAttr,
    RulesetCreatedAttr, RulesetStatus, Scope, ABI,
};
use rustix::process::{getpid, getppid, setrlimit, Resource, Rlimit, Signal};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule,
};

use crate::guard::{no_cage, number, Escape, LEAK};
use crate::{converse, Bait, Failure, Request};

type Error = Box<dyn std::error::Error>;

/// Bibliotecas del sistema. No contienen datos de la persona.
const LIBRARIES: [&str; 5] = ["/lib", "/lib64", "/usr/lib", "/usr/lib64", "/usr/local/lib"];
/// Datos del equipo que consultan los programas de cálculo.
const READABLE: [&str; 6] = [
    "/etc/ld.so.cache",
    "/dev/null",
    "/dev/urandom",
    "/proc/cpuinfo",
    "/proc/meminfo",
    "/sys/devices/system/cpu",
];

/// Proceso que no sobrevive a esta función, pase lo que pase.
struct Owned(Child);

impl Drop for Owned {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub(crate) fn run(r: &Request<'_>, bait: &Bait, deadline: Instant) -> Result<Vec<u8>, Failure> {
    let work = tempfile::Builder::new()
        .prefix("crypton-recinto-")
        .tempdir()?;
    let child = Command::new(std::path::absolute(r.helper)?)
        .args(bait.args(r.private)?)
        .arg(std::process::id().to_string())
        .arg(r.limits.memory.to_string())
        .arg(work.path())
        .arg(std::path::absolute(r.folder)?)
        .arg(std::path::absolute(r.program)?)
        .args(r.args)
        // Nada del entorno de la persona.
        .env_clear()
        .env("TMPDIR", work.path())
        .current_dir(work.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut child = Owned(child);
    let (Some(stdin), Some(stdout)) = (child.0.stdin.take(), child.0.stdout.take()) else {
        return Err(Failure::Crashed);
    };
    let out = converse(stdin, stdout, r.input, r.limits.output, deadline)?;
    let status = loop {
        if let Some(s) = child.0.try_wait()? {
            break s;
        }
        if Instant::now() >= deadline {
            return Err(Failure::TimedOut);
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    match status.code() {
        Some(0) => Ok(out),
        // El programa podría imitar estos códigos: solo cambiaría el aviso.
        Some(LEAK) => Err(Failure::NotIsolated),
        Some(code) => Err(match reason(code) {
            Some(why) => Failure::Unavailable(why.into()),
            None => Failure::Crashed,
        }),
        None => Err(Failure::Crashed),
    }
}

fn reason(code: i32) -> Option<&'static str> {
    Some(match code {
        no_cage::START => "no se ha podido limitar o arrancar el programa",
        no_cage::PARENT => "el proceso que lo lanzó ya no existe",
        no_cage::INHERITED => "no se han podido cerrar los archivos heredados",
        no_cage::FILES => "hace falta Linux 6.2 o posterior con Landlock",
        no_cage::CALLS => "no se ha podido aplicar seccomp",
        _ => return None,
    })
}

/// Dentro del ayudante. Si todo va bien no vuelve: el programa ocupa su lugar.
pub(crate) fn enter(escape: &Escape, args: &mut impl Iterator<Item = OsString>) -> Option<i32> {
    let parent: i32 = number(args)?;
    let memory: u64 = number(args)?;
    let work: PathBuf = args.next()?.into();
    let folder: PathBuf = args.next()?.into();
    let program = args.next()?;
    if let Err(step) = close(parent, &work, &folder) {
        return Some(step);
    }
    if escape.succeeds() {
        return Some(LEAK);
    }
    if limit(memory).is_err() {
        return Some(no_cage::START);
    }
    let _ = Command::new(program).args(args).exec();
    Some(no_cage::START)
}

/// Si falla, el paso que no se ha podido dar.
fn close(parent: i32, work: &Path, folder: &Path) -> Result<(), i32> {
    die_with(parent).map_err(|_| no_cage::PARENT)?;
    no_inherited_files().map_err(|_| no_cage::INHERITED)?;
    files(work, folder).map_err(|_| no_cage::FILES)?;
    calls().map_err(|_| no_cage::CALLS)
}

/// Si CRYPTON muere, este proceso también.
fn die_with(parent: i32) -> Result<(), Error> {
    rustix::process::set_parent_process_death_signal(Some(Signal::KILL))?;
    if getppid().map(|p| p.as_raw_nonzero().get()) != Some(parent) {
        return Err("el proceso que lo lanzó ya no existe".into());
    }
    Ok(())
}

/// Un archivo abierto que se heredase escaparía a Landlock. Algunos terminales y
/// lanzadores los dejan: se cierran al arrancar el programa, y se comprueba.
fn no_inherited_files() -> Result<(), Error> {
    close_fds::set_fds_cloexec(3, &[]);
    for entry in std::fs::read_dir("/proc/self/fdinfo")? {
        let name = entry?.file_name();
        if matches!(name.to_str(), Some("0" | "1" | "2")) {
            continue;
        }
        let info = match std::fs::read_to_string(Path::new("/proc/self/fdinfo").join(&name)) {
            Ok(i) => i,
            // El que usaba `read_dir` para listar.
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        let flags = info
            .lines()
            .find_map(|l| l.strip_prefix("flags:"))
            .and_then(|f| i32::from_str_radix(f.trim(), 8).ok())
            .ok_or("no se entiende fdinfo")?;
        if flags & libc::O_CLOEXEC == 0 {
            return Err("queda un archivo heredado".into());
        }
    }
    Ok(())
}

fn files(work: &Path, folder: &Path) -> Result<(), Error> {
    let run = AccessFs::from_read(ABI::V3);
    let read = AccessFs::ReadFile | AccessFs::ReadDir;
    let write = AccessFs::from_all(ABI::V3) & !AccessFs::Execute;
    let status = Ruleset::default()
        // Antes de la versión 3 se podían vaciar archivos ajenos.
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(ABI::V3))?
        // Lo que añadan los núcleos posteriores, si está. La red ya la cierra
        // `seccomp` en todos.
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(AccessFs::from_all(ABI::V5))?
        .handle_access(AccessNet::from_all(ABI::V4))?
        .scope(Scope::from_all(ABI::V6))?
        .create()?
        .add_rules(path_beneath_rules(LIBRARIES, run))?
        .add_rules(path_beneath_rules(READABLE, read))?
        .add_rules(path_beneath_rules([folder], run))?
        .add_rules(path_beneath_rules([work], write))?
        .restrict_self()?;
    if status.ruleset == RulesetStatus::NotEnforced || !status.no_new_privs {
        return Err("Landlock no se ha aplicado".into());
    }
    Ok(())
}

/// Lista cerrada: lo que no está responde «no existe». Quedan fuera la red, crear
/// procesos, `io_uring`, `ptrace`, las señales a otros procesos y `ioctl`.
fn calls() -> Result<(), Error> {
    #[cfg_attr(not(target_arch = "x86_64"), allow(unused_mut))]
    let mut allowed = vec![
        // Archivos (los decide Landlock)
        libc::SYS_openat,
        libc::SYS_close,
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_readv,
        libc::SYS_writev,
        libc::SYS_pread64,
        libc::SYS_pwrite64,
        libc::SYS_lseek,
        libc::SYS_fstat,
        libc::SYS_newfstatat,
        libc::SYS_statx,
        libc::SYS_faccessat,
        libc::SYS_faccessat2,
        libc::SYS_readlinkat,
        libc::SYS_getdents64,
        libc::SYS_getcwd,
        libc::SYS_ftruncate,
        libc::SYS_fsync,
        libc::SYS_fdatasync,
        libc::SYS_mkdirat,
        libc::SYS_unlinkat,
        libc::SYS_renameat,
        libc::SYS_renameat2,
        libc::SYS_dup,
        libc::SYS_dup3,
        libc::SYS_pipe2,
        libc::SYS_ppoll,
        // Memoria
        libc::SYS_brk,
        libc::SYS_mmap,
        libc::SYS_munmap,
        libc::SYS_mremap,
        libc::SYS_mprotect,
        libc::SYS_madvise,
        // Hilos, propio proceso y reloj
        libc::SYS_futex,
        libc::SYS_set_robust_list,
        libc::SYS_set_tid_address,
        libc::SYS_rseq,
        libc::SYS_membarrier,
        libc::SYS_sched_yield,
        libc::SYS_sched_getaffinity,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_sigaltstack,
        libc::SYS_restart_syscall,
        libc::SYS_execve,
        libc::SYS_exit,
        libc::SYS_exit_group,
        libc::SYS_getpid,
        libc::SYS_getppid,
        libc::SYS_gettid,
        libc::SYS_getuid,
        libc::SYS_geteuid,
        libc::SYS_getgid,
        libc::SYS_getegid,
        libc::SYS_getrusage,
        libc::SYS_sysinfo,
        libc::SYS_uname,
        libc::SYS_getrandom,
        libc::SYS_clock_gettime,
        libc::SYS_clock_getres,
        libc::SYS_clock_nanosleep,
        libc::SYS_nanosleep,
        libc::SYS_gettimeofday,
    ];
    #[cfg(target_arch = "x86_64")]
    allowed.extend([
        libc::SYS_arch_prctl,
        libc::SYS_open,
        libc::SYS_stat,
        libc::SYS_lstat,
        libc::SYS_access,
        libc::SYS_readlink,
        libc::SYS_mkdir,
        libc::SYS_unlink,
        libc::SYS_rename,
        libc::SYS_dup2,
        libc::SYS_pipe,
        libc::SYS_poll,
    ]);
    let only = |arg: u8, op: SeccompCmpOp, value: u64| -> Result<SeccompRule, Error> {
        Ok(SeccompRule::new(vec![SeccompCondition::new(
            arg,
            SeccompCmpArgLen::Dword,
            op,
            value,
        )?])?)
    };
    let equal = |arg: u8, value: i32| only(arg, SeccompCmpOp::Eq, value as u64);
    let thread = libc::CLONE_THREAD as u64;
    let fcntl = [
        libc::F_DUPFD,
        libc::F_DUPFD_CLOEXEC,
        libc::F_GETFD,
        libc::F_SETFD,
        libc::F_GETFL,
        libc::F_SETFL,
    ];
    let mut rules: std::collections::BTreeMap<i64, Vec<SeccompRule>> =
        allowed.into_iter().map(|c| (c, vec![])).collect();
    rules.extend([
        // Hilos sí, procesos no. `clone3` no se puede examinar: al responder que
        // no existe, las bibliotecas usan `clone`.
        (
            libc::SYS_clone,
            vec![only(0, SeccompCmpOp::MaskedEq(thread), thread)?],
        ),
        // Solo sobre sí mismo.
        (libc::SYS_prlimit64, vec![equal(0, 0)?]),
        (
            libc::SYS_tgkill,
            vec![equal(0, getpid().as_raw_nonzero().get())?],
        ),
        (libc::SYS_prctl, vec![equal(0, libc::PR_SET_NAME)?]),
        (
            libc::SYS_fcntl,
            fcntl
                .iter()
                .map(|c| equal(1, *c))
                .collect::<Result<_, _>>()?,
        ),
    ]);
    let filter: BpfProgram = SeccompFilter::new(
        rules,
        SeccompAction::Errno(libc::ENOSYS as u32),
        SeccompAction::Allow,
        std::env::consts::ARCH.try_into()?,
    )?
    .try_into()?;
    seccompiler::apply_filter(&filter)?;
    Ok(())
}

fn limit(memory: u64) -> io::Result<()> {
    let set = |what, value| {
        setrlimit(
            what,
            Rlimit {
                current: Some(value),
                maximum: Some(value),
            },
        )
    };
    set(Resource::Core, 0)?;
    set(Resource::Nofile, 64)?;
    set(Resource::Fsize, 64 * 1024 * 1024)?;
    set(Resource::As, memory)?;
    Ok(())
}
