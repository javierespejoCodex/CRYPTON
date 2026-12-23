//! `AppContainer` sin capacidades, dentro de un *job*, con `win-custody`.
//!
//! El proceso nace ya dentro de los dos: no hay un momento en que esté suelto.
//! `unsafe` queda en la biblioteca (ADR-0025).

use std::ffi::OsString;
use std::fs::{File, TryLockError};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use win_custody::{
    anonymous_pipe, AppContainerAccess, AppContainerProfile, Job, JobLimits, Launch, Process,
    WaitOutcome,
};

use crate::{converse, guard, Bait, Failure, Request};

/// Siempre el mismo, para que su identidad no cambie: así no se acumulan
/// permisos de recintos antiguos en la carpeta del programa.
const PROFILE: &str = "CRYPTON.Recinto";
const NETWORK: [&str; 3] = [
    "internetClient",
    "internetClientServer",
    "privateNetworkClientServer",
];
const PROBE_MEMORY: usize = 64 * 1024 * 1024;

/// Perfil recién creado; se borra con todo lo que el programa haya dejado en él.
struct Profile(Option<AppContainerProfile>);

impl Profile {
    fn create() -> io::Result<Self> {
        let open = || {
            AppContainerProfile::create_or_open(PROFILE, "CRYPTON", "Programa aislado por CRYPTON")
        };
        let mut profile = open()?;
        if !profile.was_created() {
            // Resto de una ejecución interrumpida.
            profile.delete()?;
            profile = open()?;
        }
        Ok(Self(Some(profile)))
    }

    fn get(&self) -> &AppContainerProfile {
        self.0.as_ref().expect("presente hasta borrarlo")
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = p.delete();
        }
    }
}

/// El perfil es único, así que los recintos van de uno en uno.
fn turn(deadline: Instant) -> Result<File, Failure> {
    let file = File::create(std::env::temp_dir().join("crypton-recinto.lock"))?;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(TryLockError::WouldBlock) => return Err(Failure::Busy),
            Err(TryLockError::Error(e)) => return Err(e.into()),
        }
    }
}

pub(crate) fn run(r: &Request<'_>, bait: &Bait, deadline: Instant) -> Result<Vec<u8>, Failure> {
    let unavailable = |e: io::Error| Failure::Unavailable(e.to_string());
    let _turn = turn(deadline)?;
    let profile = Profile::create().map_err(unavailable)?;
    let own = tempfile::Builder::new()
        .prefix("crypton-recinto-")
        .tempdir()?;
    let (bin, work) = (own.path().join("bin"), own.path().join("trabajo"));
    std::fs::create_dir(&bin)?;
    std::fs::create_dir(&work)?;
    let grant = |path: &Path, access| {
        profile
            .get()
            .ensure_path_access(path, access)
            .map_err(unavailable)
    };
    grant(&bin, AppContainerAccess::ReadExecute)?;
    grant(&work, AppContainerAccess::ReadWrite)?;
    // Copia: así no se tocan los permisos de la carpeta de CRYPTON.
    let helper = bin.join("crypton-cage.exe");
    std::fs::copy(r.helper, &helper)?;

    let probe = Caged {
        profile: profile.get(),
        work: &work,
        program: helper,
        args: bait.args(r.private)?,
        memory: PROBE_MEMORY,
    };
    match probe.run(&[], 0, deadline)? {
        (guard::CLOSED, _) => {}
        (guard::LEAK, _) => return Err(Failure::NotIsolated),
        (code, _) => {
            return Err(Failure::Unavailable(format!(
                "la comprobación terminó con el código {code}"
            )))
        }
    }

    grant(r.folder, AppContainerAccess::ReadExecute)?;
    let program = Caged {
        profile: profile.get(),
        work: &work,
        program: std::path::absolute(r.program)?,
        args: r.args.to_vec(),
        memory: usize::try_from(r.limits.memory).unwrap_or(usize::MAX),
    };
    match program.run(r.input, r.limits.output, deadline)? {
        (0, out) => Ok(out),
        _ => Err(Failure::Crashed),
    }
}

struct Caged<'a> {
    profile: &'a AppContainerProfile,
    work: &'a Path,
    program: PathBuf,
    args: Vec<OsString>,
    memory: usize,
}

impl Caged<'_> {
    fn run(
        &self,
        input: &[u8],
        output: usize,
        deadline: Instant,
    ) -> Result<(i32, Vec<u8>), Failure> {
        // Al cerrarse, por cualquier motivo, Windows mata lo que quede dentro.
        let job = Job::create(
            &JobLimits::new()
                .kill_on_close(true)
                .die_on_unhandled_exception(true)
                .active_processes(1)
                .job_memory(self.memory),
        )?;
        let (child_in, our_in) = anonymous_pipe()?;
        let (our_out, child_out) = anonymous_pipe()?;
        let mut launch = Launch::new(&self.program);
        launch
            .args(&self.args)
            .app_container(self.profile)
            .current_dir(self.work)
            // Nada del entorno de la persona. Windows exige `LOCALAPPDATA` y la
            // cambia por la del recinto.
            .env_clear()
            .env("LOCALAPPDATA", self.work)
            .env("TEMP", self.work)
            .env("TMP", self.work)
            .stdin(&child_in)
            .stdout(&child_out);
        if let Some(root) = std::env::var_os("SystemRoot") {
            launch.env("SystemRoot", root);
        }
        // Parado hasta comprobar que Windows le ha dado la identidad pedida.
        let child = launch
            .spawn_suspended_in_job(&job)
            .map_err(|e| Failure::Unavailable(e.to_string()))?;
        if !confined(child.process())? {
            return Err(Failure::NotIsolated);
        }
        let child = child.resume()?;
        drop(launch);
        drop((child_in, child_out));
        let result = converse(
            File::from(our_in),
            File::from(our_out),
            input,
            output,
            deadline,
        )
        .and_then(|out| {
            let left = deadline.saturating_duration_since(Instant::now());
            if child.wait(Some(left))? != WaitOutcome::Signaled {
                return Err(Failure::TimedOut);
            }
            let code = child.exit_code()?.ok_or(Failure::Crashed)?;
            Ok((code as i32, out))
        });
        // No se sigue hasta que haya muerto: después se borra su carpeta.
        let _ = job.terminate(1);
        let _ = child.wait(Some(Duration::from_secs(5)));
        result
    }
}

fn confined(p: &Process) -> io::Result<bool> {
    if !p.is_app_container()? {
        return Ok(false);
    }
    for capability in NETWORK {
        if p.has_capability(capability)? {
            return Ok(false);
        }
    }
    Ok(true)
}
