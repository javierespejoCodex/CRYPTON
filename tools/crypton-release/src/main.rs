//! `crypton-release` — publicación de CRYPTON Portable (RNF-16, ADR-0014).
//!
//! * `keygen`: crea la clave de publicación. Guárdala fuera del medio y de
//!   la máquina de compilación habitual: su compromiso invalida el modelo.
//! * `package`: arma un medio (`bin/<plataforma>/`, `docs/`) y lo firma.
//! * `sign`: vuelve a firmar el software de un medio ya armado.
//!
//! La clave pública se incluye en los binarios al compilar con la variable
//! `CRYPTON_RELEASE_PUBKEY` (ver `scripts/package-portable.ps1`).

#![allow(clippy::print_stdout)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use crypton_platform::{check_program_folder, harden_process, shield_memory};
use crypton_types::{Error, Result, Secret};
use crypton_update::{key_id, write_release, ReleaseKey, Version};

#[derive(Parser, Debug)]
#[command(
    name = "crypton-release",
    version,
    about = "Publicación de CRYPTON Portable"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Crea una clave de publicación nueva (no sobrescribe).
    Keygen {
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Muestra la clave pública y su identificador.
    Pubkey { key: PathBuf },
    /// Arma un medio en una carpeta vacía y firma su manifiesto.
    Package {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        key: PathBuf,
        /// Binario de una plataforma: `<plataforma>=<ruta>` (p. ej.
        /// `windows-x86_64=target/release/crypton.exe`). Repetible.
        #[arg(long = "bin", required = true)]
        bins: Vec<String>,
        /// Carpeta o archivo de documentación que se copia en docs/. Repetible.
        #[arg(long = "doc")]
        docs: Vec<PathBuf>,
        /// Versión (por defecto, la de este programa).
        #[arg(long)]
        version: Option<String>,
        /// Versión mínima permitida desde esta (por defecto, la misma versión).
        #[arg(long)]
        min_version: Option<String>,
    },
    /// Firma de nuevo el software de un medio ya armado.
    Sign {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        version: Option<String>,
        #[arg(long)]
        min_version: Option<String>,
    },
}

fn main() -> ExitCode {
    // Lee la clave de publicación: las mismas protecciones que el producto, y antes
    // de tocar ningún archivo.
    harden_process();
    let ready = check_program_folder().map(|()| shield_memory());
    match ready.and_then(|()| run(Cli::parse())) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn read_key(path: &Path) -> Result<ReleaseKey> {
    let text = Secret::new(fs::read_to_string(path)?);
    ReleaseKey::from_text(text.expose())
}

fn versions(version: Option<String>, min: Option<String>) -> Result<(Version, Version)> {
    let v = match version {
        Some(v) => v.parse()?,
        None => Version::current(),
    };
    let m = match min {
        Some(m) => m.parse()?,
        None => v,
    };
    Ok((v, m))
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn copy_tree(src: &Path, dst: &Path) -> Result<()> {
    if src.is_file() {
        let name = src
            .file_name()
            .ok_or_else(|| Error::Policy(format!("ruta no válida: {}", src.display())))?;
        fs::create_dir_all(dst)?;
        fs::copy(src, dst.join(name))?;
        return Ok(());
    }
    fs::create_dir_all(dst)?;
    for e in fs::read_dir(src)? {
        let e = e?;
        let to = dst.join(e.file_name());
        if e.file_type()?.is_dir() {
            copy_tree(&e.path(), &to)?;
        } else {
            fs::copy(e.path(), to)?;
        }
    }
    Ok(())
}

fn run(cli: Cli) -> Result<()> {
    match cli.cmd {
        Cmd::Keygen { output } => {
            let key = ReleaseKey::generate();
            {
                use std::io::Write;
                let mut f =
                    crypton_update::new_private_file(&output).map_err(|e| match e.kind() {
                        std::io::ErrorKind::AlreadyExists => {
                            Error::OutputExists(output.display().to_string())
                        }
                        _ => Error::Io(e),
                    })?;
                f.write_all(key.to_text().expose().as_bytes())?;
                f.sync_all()?;
            }
            let pk = key.public_key();
            println!("Clave de publicación creada en {}", output.display());
            println!("Clave pública: {}", hex_encode(&pk));
            println!("Identificador: {}", key_id(&pk));
            println!("Guárdala fuera de línea; quien la tenga puede publicar software que los medios aceptarán.");
        }
        Cmd::Pubkey { key } => {
            let pk = read_key(&key)?.public_key();
            println!("{}", hex_encode(&pk));
            println!("Identificador: {}", key_id(&pk));
        }
        Cmd::Package {
            out,
            key,
            bins,
            docs,
            version,
            min_version,
        } => {
            let key = read_key(&key)?;
            let (v, m) = versions(version, min_version)?;
            if out.exists() && fs::read_dir(&out)?.next().is_some() {
                return Err(Error::Policy(format!("{} no está vacía", out.display())));
            }
            for b in &bins {
                let (platform, path) = b.split_once('=').ok_or_else(|| {
                    Error::Policy(format!("--bin «{b}»: usa <plataforma>=<ruta>"))
                })?;
                if platform.is_empty() || platform.contains(['/', '\\', '.']) {
                    return Err(Error::Policy(format!("plataforma no válida: «{platform}»")));
                }
                copy_tree(Path::new(path), &out.join("bin").join(platform))?;
            }
            for d in &docs {
                copy_tree(d, &out.join("docs"))?;
            }
            let manifest = write_release(&out, &key, v, m, now())?;
            println!(
                "Medio {} armado y firmado: versión {} (mínima {}), {} archivos, clave {}.",
                out.display(),
                manifest.version,
                manifest.min_version,
                manifest.files.len(),
                key_id(&key.public_key())
            );
        }
        Cmd::Sign {
            root,
            key,
            version,
            min_version,
        } => {
            let key = read_key(&key)?;
            let (v, m) = versions(version, min_version)?;
            let manifest = write_release(&root, &key, v, m, now())?;
            println!(
                "Manifiesto firmado: versión {} (mínima {}), {} archivos.",
                manifest.version,
                manifest.min_version,
                manifest.files.len()
            );
        }
    }
    Ok(())
}

fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
