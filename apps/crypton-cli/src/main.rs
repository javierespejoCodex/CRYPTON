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
    RevocationReason, SignatureStatus, TrustState, API_VERSION, MIN_CREDENTIAL_LEN,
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
        /// Firma el contenedor con esta identidad propia (CU-02). Solo los
        /// destinatarios ven quién firma.
        #[arg(long, value_name = "IDENTIDAD")]
        sign_as: Option<String>,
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
        /// Exige la firma de una identidad conocida y activa; si no, no escribe nada (salida 5).
        #[arg(long)]
        require_signature: bool,
    },
    /// Verifica integridad y autenticidad sin escribir el contenido (CU-04).
    Verify {
        input: PathBuf,
        /// Falla (salida 5) si no lo firma una identidad conocida y activa.
        #[arg(long)]
        require_signature: bool,
    },
    /// Muestra los metadatos públicos de un contenedor, sin credencial (CU-06).
    Inspect { input: PathBuf },
    /// Guarda una copia de seguridad del almacén (las claves siguen selladas).
    Backup {
        #[arg(short, long)]
        output: PathBuf,
        #[arg(long)]
        force: bool,
    },
    /// Comprueba una copia de seguridad sin restaurarla.
    BackupCheck { input: PathBuf },
    /// Restaura una copia de seguridad en un directorio de datos vacío.
    Restore { input: PathBuf },
    /// Gestiona la credencial del almacén.
    #[command(subcommand)]
    Credential(CredentialCmd),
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
    /// Sustituye una identidad propia por otra nueva (CU-15). La anterior
    /// sigue descifrando lo antiguo, pero ya no recibe contenedores nuevos.
    Rotate {
        selector: String,
        /// Nombre de la identidad nueva (por defecto, el mismo).
        #[arg(long)]
        name: Option<String>,
        /// Carpeta donde guardar el documento nuevo y el registro de revocación.
        #[arg(long, default_value = ".")]
        out_dir: PathBuf,
    },
    /// Emite un certificado de revocación anticipado para guardarlo fuera del
    /// equipo (sirve aunque se pierdan las claves o la credencial).
    RevocationCert {
        selector: String,
        /// compromised o retired.
        #[arg(long, default_value = "compromised")]
        reason: String,
        #[arg(short, long)]
        output: PathBuf,
    },
}

#[derive(Subcommand, Debug)]
enum CredentialCmd {
    /// Cambia la credencial y vuelve a sellar todas las claves privadas.
    Change,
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
        Error::UntrustedSignature(_) => 5,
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
            match id.predecessor.and_then(|p| c.resolve(&p.to_hex()).ok()) {
                Some(prev) => println!(
                    "Avalada por «{}» ({}): su revocación firmada la nombra como sucesora.",
                    prev.name,
                    prev.fingerprint.display_short()
                ),
                None => println!("Comprueba la huella con su titular por un canal independiente antes de cifrarle datos."),
            }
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
            if let Some(next) = id.successor {
                println!(
                    "Su sucesora firmada es {next}. Importa su documento con `crypton contact import`."
                );
            }
        }

        Cmd::List => {
            let c = ctx.open()?;
            print_identities(&c.identities());
        }

        Cmd::Encrypt {
            input,
            recipients,
            output,
            sign_as,
            force,
        } => {
            let c = ctx.open()?;
            let output = output.unwrap_or_else(|| append_ext(&input, "crp"));
            let cred = ctx.credential("Credencial: ")?;
            let r = c.encrypt_file(
                &cred,
                &input,
                &output,
                &recipients,
                sign_as.as_deref(),
                force,
            )?;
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
            match &r.signed_by {
                Some(s) => println!(
                    "Firmado por: {} ({})",
                    s.name,
                    s.fingerprint.display_short()
                ),
                None => println!(
                    "Sin firma (usa --sign-as para que los destinatarios sepan que es tuyo)."
                ),
            }
        }

        Cmd::Decrypt {
            input,
            output,
            force,
            require_signature,
        } => {
            let c = ctx.open()?;
            let output = output.unwrap_or_else(|| default_decrypt_output(&input));
            let cred = ctx.credential("Credencial: ")?;
            let r = if require_signature {
                c.decrypt_file_signed_only(&cred, &input, &output, force)?
            } else {
                c.decrypt_file(&cred, &input, &output, force)?
            };
            println!("Verificado y descifrado: {}", r.output.display());
            println!(
                "{} B, {} bloques, como {} ({})",
                r.plaintext_len,
                r.blocks,
                r.recipient.name,
                r.recipient.fingerprint.display_short()
            );
            print_signature(&r.signature);
        }

        Cmd::Verify {
            input,
            require_signature,
        } => {
            let c = ctx.open()?;
            let cred = ctx.credential("Credencial: ")?;
            let r = c.verify_file(&cred, &input)?;
            println!(
                "Contenedor íntegro: {} B, {} bloques, para {} ({})",
                r.plaintext_len,
                r.blocks,
                r.recipient.name,
                r.recipient.fingerprint.display_short()
            );
            print_signature(&r.signature);
            if require_signature && !r.signature.is_trusted() {
                return Err(Error::UntrustedSignature(r.signature.describe()));
            }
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
            println!(
                "Flags:          0x{:04x}{}",
                i.flags,
                if i.signed {
                    " (firmado; el remitente solo se ve al descifrar)"
                } else {
                    ""
                }
            );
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

        Cmd::Identity(IdentityCmd::Rotate {
            selector,
            name,
            out_dir,
        }) => {
            let mut c = ctx.open()?;
            let cred = ctx.credential("Credencial: ")?;
            let r = c.rotate_identity(&cred, &selector, name.as_deref())?;
            std::fs::create_dir_all(&out_dir)?;
            let doc = out_dir.join(format!("{}.cid.json", &r.new.fingerprint.to_hex()[..16]));
            let rev = out_dir.join(format!(
                "{}.revocation.json",
                &r.old.fingerprint.to_hex()[..16]
            ));
            std::fs::write(&doc, &r.document_json)?;
            std::fs::write(&rev, &r.revocation_json)?;
            println!(
                "Identidad sustituida: «{}» ({}) → «{}» ({})",
                r.old.name,
                r.old.fingerprint.display_short(),
                r.new.name,
                r.new.fingerprint.display_short()
            );
            println!("Huella nueva: {}", r.new.fingerprint);
            println!("Documento público nuevo: {}", doc.display());
            println!("Registro de revocación:  {}", rev.display());
            println!("Envía ambos a tus contactos. La identidad anterior seguirá descifrando lo antiguo.");
        }

        Cmd::Identity(IdentityCmd::RevocationCert {
            selector,
            reason,
            output,
        }) => {
            let c = ctx.open()?;
            let reason: RevocationReason = reason.parse()?;
            if output.exists() {
                return Err(Error::OutputExists(output.display().to_string()));
            }
            let cred = ctx.credential("Credencial: ")?;
            let cert = c.revocation_certificate(&cred, &selector, reason)?;
            std::fs::write(&output, cert)?;
            println!("Certificado de revocación guardado en {}", output.display());
            println!("La identidad sigue activa. Guarda el archivo fuera de este equipo: quien lo tenga puede revocarla.");
        }

        Cmd::Credential(CredentialCmd::Change) => {
            let mut c = ctx.open()?;
            let current = ctx.credential("Credencial actual: ")?;
            let new = ctx.credential(&format!(
                "Credencial nueva (mínimo {MIN_CREDENTIAL_LEN} caracteres): "
            ))?;
            if !ctx.stdin_credential {
                let again = ctx.credential("Repite la credencial nueva: ")?;
                if again.expose() != new.expose() {
                    return Err(Error::Policy("las credenciales no coinciden".into()));
                }
            }
            c.change_credential(&current, &new)?;
            println!("Credencial cambiada. Todas las claves se han vuelto a sellar.");
            println!("Las copias de seguridad anteriores siguen usando la credencial antigua: haz una copia nueva.");
        }

        Cmd::BackupCheck { input } => {
            let cred = ctx.credential("Credencial de la copia: ")?;
            let s = Crypton::verify_backup(&input, &cred)?;
            println!(
                "Copia válida: se abre con esa credencial y todas las claves se pueden desellar."
            );
            println!(
                "Perfil: {} · identidades: {} ({} activas) · contactos: {}",
                s.profile, s.identities, s.active_identities, s.contacts
            );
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

fn print_signature(s: &SignatureStatus) {
    let mark = if s.is_trusted() { "✔" } else { "⚠" };
    println!("Autoría: {mark} {}", s.describe());
}

fn print_identities(ids: &[IdentitySummary]) {
    if ids.is_empty() {
        println!("(sin identidades)");
        return;
    }
    println!("{:<8} {:<20} {:<29} NOMBRE", "TIPO", "HUELLA", "ESTADO");
    for i in ids {
        let state = match i.trust {
            TrustState::Active => "activa".to_owned(),
            t => t.to_string(),
        };
        let link = match (i.successor, i.predecessor) {
            (Some(s), _) => format!("  → sustituida por {}", s.display_short()),
            (None, Some(p)) => format!("  ← sucesora de {}", p.display_short()),
            _ => String::new(),
        };
        println!(
            "{:<8} {:<20} {:<29} {}{link}",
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
