//! `crypton` — interfaz de terminal de CRYPTON (RF-19).
//!
//! No contiene lógica criptográfica: traduce órdenes a llamadas de
//! `crypton-api` y presenta los resultados.

#![allow(clippy::print_stdout)]

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use crypton_api::{
    default_home, Credential, Crypton, Error, IdentitySummary, PlatformInfo, Profile,
    RevocationReason, TrustState, API_VERSION, MIN_CREDENTIAL_LEN,
};

#[derive(Parser, Debug)]
#[command(
    name = "crypton",
    version,
    about = "CRYPTON — cifrado autenticado de archivos, offline (prototipo de la etapa 1)",
    long_about = "CRYPTON — cifrado autenticado de archivos para uno o varios destinatarios, sin conexión.\n\
                  Prototipo de investigación (etapa 1): no es un producto certificado. Ver docs/user-guide."
)]
struct Cli {
    /// Directorio de datos (keystore, contactos, registro). Por defecto depende del perfil.
    #[arg(long, global = true, env = "CRYPTON_HOME")]
    home: Option<PathBuf>,

    /// Perfil de ejecución: desktop, portable o minimal.
    #[arg(long, global = true, default_value = "desktop")]
    profile: String,

    /// Lee la credencial de la primera línea de la entrada estándar (automatización).
    #[arg(long, global = true)]
    credential_stdin: bool,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Crea el almacén de claves protegido por una credencial.
    Init,
    /// Gestiona identidades propias.
    #[command(subcommand)]
    Identity(IdentityCmd),
    /// Gestiona identidades de terceros (destinatarios).
    #[command(subcommand)]
    Contact(ContactCmd),
    /// Lista identidades propias y contactos.
    List,
    /// Cifra un archivo para uno o varios destinatarios (CU-01).
    Encrypt {
        input: PathBuf,
        /// Destinatario: nombre o prefijo de huella (≥ 8 hex). Repetible.
        #[arg(short = 'r', long = "to", required = true)]
        recipients: Vec<String>,
        /// Archivo de salida (por defecto, <entrada>.crp).
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Sobrescribe la salida si existe.
        #[arg(long)]
        force: bool,
    },
    /// Descifra un contenedor tras verificarlo por completo (CU-03).
    Decrypt {
        input: PathBuf,
        #[arg(short, long)]
        output: Option<PathBuf>,
        #[arg(long)]
        force: bool,
    },
    /// Verifica integridad y autenticidad sin escribir el contenido (CU-04).
    Verify { input: PathBuf },
    /// Muestra los metadatos públicos de un contenedor, sin credencial (CU-06).
    Inspect { input: PathBuf },
    /// Guarda una copia de seguridad del almacén (las claves siguen selladas).
    Backup {
        #[arg(short, long)]
        output: PathBuf,
        #[arg(long)]
        force: bool,
    },
    /// Restaura una copia de seguridad en un directorio de datos vacío.
    Restore { input: PathBuf },
    /// Muestra plataforma, perfil, directorio de datos y versión.
    Info,
}

#[derive(Subcommand, Debug)]
enum IdentityCmd {
    /// Aprovisiona una identidad nueva (CU-09).
    Create {
        #[arg(long)]
        name: String,
    },
    /// Exporta el documento público de una identidad para entregarlo a otros.
    Export {
        selector: String,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Revoca una identidad propia y genera el registro de revocación (CU-10).
    Revoke {
        selector: String,
        /// compromised, superseded o retired.
        #[arg(long)]
        reason: String,
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// No pide confirmación.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand, Debug)]
enum ContactCmd {
    /// Importa el documento público de un tercero.
    Import { file: PathBuf },
    /// Elimina un contacto.
    Remove { selector: String },
    /// Aplica un registro de revocación recibido.
    ImportRevocation { file: PathBuf },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(exit_code(&e))
        }
    }
}

/// Códigos de salida estables para automatización.
fn exit_code(e: &Error) -> u8 {
    match e {
        Error::AuthenticationFailed | Error::Locked { .. } | Error::SessionLocked => 3,
        Error::NotRecipient => 4,
        e if e.is_integrity() => 2,
        _ => 1,
    }
}

struct Ctx {
    home: PathBuf,
    profile: Profile,
    stdin_credential: bool,
}

impl Ctx {
    fn open(&self) -> Result<Crypton, Error> {
        Crypton::open(&self.home)
    }

    fn credential(&self, prompt: &str) -> Result<Credential, Error> {
        if self.stdin_credential {
            let mut line = String::new();
            std::io::stdin().lock().read_line(&mut line)?;
            let trimmed = line.trim_end_matches(['\r', '\n']).to_owned();
            line.clear();
            return Ok(Credential::new(trimmed));
        }
        Ok(Credential::new(rpassword::prompt_password(prompt)?))
    }
}

fn run(cli: Cli) -> Result<(), Error> {
    let profile: Profile = cli.profile.parse()?;
    let home = match cli.home {
        Some(h) => h,
        None => default_home(profile)?,
    };
    let ctx = Ctx {
        home,
        profile,
        stdin_credential: cli.credential_stdin,
    };

    match cli.cmd {
        Cmd::Init => {
            let cred = ctx.credential(&format!(
                "Nueva credencial (mínimo {MIN_CREDENTIAL_LEN} caracteres): "
            ))?;
            if !ctx.stdin_credential {
                let again = ctx.credential("Repite la credencial: ")?;
                if again.expose() != cred.expose() {
                    return Err(Error::Policy("las credenciales no coinciden".into()));
                }
            }
            let c = Crypton::init(&ctx.home, ctx.profile, &cred)?;
            println!("Almacén de claves creado en {}", c.home().display());
            println!("Perfil: {}", c.profile());
            println!("Siguiente paso: crypton identity create --name \"Tu nombre\"");
        }

        Cmd::Identity(IdentityCmd::Create { name }) => {
            let mut c = ctx.open()?;
            let cred = ctx.credential("Credencial: ")?;
            let id = c.create_identity(&cred, &name)?;
            println!("Identidad creada: {}", id.name);
            println!("Huella: {}", id.fingerprint);
            println!(
                "Compártela con: crypton identity export \"{}\" -o {}.cid.json",
                id.name, id.name
            );
        }

        Cmd::Identity(IdentityCmd::Export { selector, output }) => {
            let c = ctx.open()?;
            let doc = c.export_identity(&selector)?;
            write_text_or_stdout(output.as_deref(), &doc)?;
        }

        Cmd::Identity(IdentityCmd::Revoke {
            selector,
            reason,
            output,
            yes,
        }) => {
            let mut c = ctx.open()?;
            let reason: RevocationReason = reason.parse()?;
            let id = c.resolve(&selector)?;
            if !yes
                && !ctx.stdin_credential
                && !confirm(&format!(
                    "Vas a revocar «{}» ({}) como {reason}. Es irreversible. ¿Continuar? [s/N] ",
                    id.name,
                    id.fingerprint.display_short()
                ))?
            {
                println!("Cancelado: no se ha modificado nada.");
                return Ok(());
            }
            let cred = ctx.credential("Credencial: ")?;
            let record = c.revoke_identity(&cred, &id.fingerprint.to_hex(), reason)?;
            let out = output.unwrap_or_else(|| {
                PathBuf::from(format!(
                    "{}.revocation.json",
                    &id.fingerprint.to_hex()[..16]
                ))
            });
            write_text_or_stdout(Some(&out), &record)?;
            eprintln!("Identidad revocada. Distribuye {} a tus contactos (crypton contact import-revocation).", out.display());
        }

        Cmd::Contact(ContactCmd::Import { file }) => {
            let mut c = ctx.open()?;
            let id = c.import_contact(&std::fs::read_to_string(&file)?)?;
            println!("Contacto importado: {}", id.name);
            println!("Huella: {}", id.fingerprint);
            println!("Comprueba la huella con su titular por un canal independiente antes de cifrarle datos.");
        }

        Cmd::Contact(ContactCmd::Remove { selector }) => {
            let mut c = ctx.open()?;
            let id = c.remove_contact(&selector)?;
            println!(
                "Contacto eliminado: {} ({})",
                id.name,
                id.fingerprint.display_short()
            );
        }

        Cmd::Contact(ContactCmd::ImportRevocation { file }) => {
            let mut c = ctx.open()?;
            let id = c.import_revocation(&std::fs::read_to_string(&file)?)?;
            println!(
                "Revocación aplicada: {} ({}) → {}",
                id.name,
                id.fingerprint.display_short(),
                id.trust
            );
        }

        Cmd::List => {
            let c = ctx.open()?;
            print_identities(&c.identities());
        }

        Cmd::Encrypt {
            input,
            recipients,
            output,
            force,
        } => {
            let c = ctx.open()?;
            let output = output.unwrap_or_else(|| append_ext(&input, "crp"));
            let cred = ctx.credential("Credencial: ")?;
            let r = c.encrypt_file(&cred, &input, &output, &recipients, force)?;
            println!("Contenedor: {}", r.output.display());
            println!("Huella (SHA-256): {}", r.container_sha256);
            println!(
                "Tamaño: {} B en claro → {} B cifrado ({} bloques)",
                r.plaintext_len, r.container_len, r.blocks
            );
            for id in &r.recipients {
                println!(
                    "Destinatario: {} ({})",
                    id.name,
                    id.fingerprint.display_short()
                );
            }
        }

        Cmd::Decrypt {
            input,
            output,
            force,
        } => {
            let c = ctx.open()?;
            let output = output.unwrap_or_else(|| default_decrypt_output(&input));
            let cred = ctx.credential("Credencial: ")?;
            let r = c.decrypt_file(&cred, &input, &output, force)?;
            println!("Verificado y descifrado: {}", r.output.display());
            println!(
                "{} B, {} bloques, como {} ({})",
                r.plaintext_len,
                r.blocks,
                r.recipient.name,
                r.recipient.fingerprint.display_short()
            );
        }

        Cmd::Verify { input } => {
            let c = ctx.open()?;
            let cred = ctx.credential("Credencial: ")?;
            let r = c.verify_file(&cred, &input)?;
            println!(
                "Contenedor íntegro y auténtico: {} B, {} bloques, para {} ({})",
                r.plaintext_len,
                r.blocks,
                r.recipient.name,
                r.recipient.fingerprint.display_short()
            );
        }

        Cmd::Inspect { input } => {
            let known = ctx.open().ok();
            let r = Crypton::inspect_file(&input, known.as_ref())?;
            let i = &r.info;
            println!("Formato:        CRP {}.{}", i.version.0, i.version.1);
            println!(
                "Suite:          0x{:04x} {}",
                i.suite,
                i.suite_name.unwrap_or("(desconocida)")
            );
            println!("Flags:          0x{:04x}", i.flags);
            println!("Cabecera:       {} B", i.header_len);
            println!("Bloque:         {} B", i.block_size);
            println!("Tamaño total:   {} B", r.container_len);
            println!("Destinatarios:  {}", r.recipients.len());
            for (key_ref, id) in &r.recipients {
                match id {
                    Some(id) => println!("  {key_ref}  {} ({})", id.name, id.trust),
                    None => println!("  {key_ref}  (desconocido)"),
                }
            }
            println!(
                "Nota: la autenticidad de la cabecera solo se comprueba con `crypton verify`."
            );
        }

        Cmd::Backup { output, force } => {
            let c = ctx.open()?;
            let cred = ctx.credential("Credencial: ")?;
            let p = c.backup(&cred, &output, force)?;
            println!("Copia de seguridad guardada en {}", p.display());
            println!("Las claves privadas siguen protegidas por tu credencial; guárdala en un lugar distinto.");
        }

        Cmd::Restore { input } => {
            let cred = ctx.credential("Credencial de la copia: ")?;
            let c = Crypton::restore(&ctx.home, &input, &cred)?;
            println!("Almacén restaurado en {}", c.home().display());
            print_identities(&c.identities());
        }

        Cmd::Info => {
            let p = PlatformInfo::detect();
            println!(
                "CRYPTON {} (API {API_VERSION}) — prototipo etapa 1, no certificado",
                env!("CARGO_PKG_VERSION")
            );
            println!(
                "Plataforma: {} / {}{}",
                p.os,
                p.arch,
                if p.declared {
                    ""
                } else {
                    " (no declarada: sin garantías)"
                }
            );
            match ctx.open() {
                Ok(c) => {
                    println!("Directorio de datos: {}", c.home().display());
                    println!("Perfil del almacén: {}", c.profile());
                    println!("Identidades: {}", c.identities().len());
                    println!("Registro de eventos: {}", c.event_log_path().display());
                }
                Err(_) => println!(
                    "Directorio de datos: {} (sin almacén; ejecuta `crypton init`)",
                    ctx.home.display()
                ),
            }
        }
    }
    Ok(())
}

fn print_identities(ids: &[IdentitySummary]) {
    if ids.is_empty() {
        println!("(sin identidades)");
        return;
    }
    println!("{:<8} {:<20} {:<20} NOMBRE", "TIPO", "HUELLA", "ESTADO");
    for i in ids {
        let state = match i.trust {
            TrustState::Active => "activa".to_owned(),
            t => t.to_string(),
        };
        println!(
            "{:<8} {:<20} {:<20} {}",
            if i.local { "propia" } else { "contacto" },
            i.fingerprint.display_short(),
            state,
            i.name
        );
    }
}

fn append_ext(p: &Path, ext: &str) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(".");
    s.push(ext);
    PathBuf::from(s)
}

fn default_decrypt_output(input: &Path) -> PathBuf {
    match input.extension() {
        Some(e) if e.eq_ignore_ascii_case("crp") => input.with_extension(""),
        _ => append_ext(input, "dec"),
    }
}

fn write_text_or_stdout(path: Option<&Path>, text: &str) -> Result<(), Error> {
    match path {
        Some(p) => {
            std::fs::write(p, text)?;
            eprintln!("Escrito en {}", p.display());
        }
        None => println!("{text}"),
    }
    Ok(())
}

fn confirm(question: &str) -> Result<bool, Error> {
    print!("{question}");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer)?;
    Ok(matches!(
        answer.trim().to_lowercase().as_str(),
        "s" | "si" | "sí" | "y" | "yes"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_names() {
        assert_eq!(
            append_ext(Path::new("a/informe.pdf"), "crp"),
            PathBuf::from("a/informe.pdf.crp")
        );
        assert_eq!(
            default_decrypt_output(Path::new("a/informe.pdf.crp")),
            PathBuf::from("a/informe.pdf")
        );
        assert_eq!(
            default_decrypt_output(Path::new("x.bin")),
            PathBuf::from("x.bin.dec")
        );
    }

    #[test]
    fn cli_definition_is_valid() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }
}
