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
    default_home, now_unix, Credential, Crypton, Error, IdentitySummary, PlatformInfo, Profile,
    RevocationFreshness, RevocationReason, RevocationStatus, RevokedBy, Role, SignatureStatus,
    StaleAction, TrustState, API_VERSION, DAY_SECS, MIN_CREDENTIAL_LEN,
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

    /// Cuenta con la que te autenticas (obligatoria si el almacén tiene varias).
    #[arg(long, global = true, env = "CRYPTON_ACCOUNT")]
    account: Option<String>,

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
    /// Gestiona la credencial de tu cuenta.
    #[command(subcommand)]
    Credential(CredentialCmd),
    /// Gestiona las cuentas locales y sus roles (administrador).
    #[command(subcommand)]
    Account(AccountCmd),
    /// Listas de revocación, autoridades y antigüedad máxima (ST-14).
    #[command(subcommand)]
    Revocation(RevocationCmd),
    /// Diagnóstico del almacén sin usar claves (operador o administrador).
    Diagnose,
    /// Muestra plataforma, perfil, directorio de datos y versión.
    Info,
}

#[derive(Subcommand, Debug)]
enum AccountCmd {
    /// Lista las cuentas, su rol y si están bloqueadas.
    List,
    /// Crea una cuenta con su propia credencial.
    Add {
        name: String,
        /// user (cifra y descifra), admin (además gestiona identidades,
        /// contactos, copias y cuentas) u operator (solo diagnóstico, sin
        /// acceso a claves).
        #[arg(long)]
        role: String,
    },
    /// Elimina una cuenta (nunca el último administrador).
    Remove { name: String },
    /// Desbloquea una cuenta bloqueada por intentos fallidos.
    Unblock { name: String },
}

#[derive(Subcommand, Debug)]
enum RevocationCmd {
    /// Antigüedad de la información de revocación y autoridades.
    Status,
    /// Cambia la antigüedad máxima o qué hacer cuando se supera.
    Policy {
        /// Antigüedad máxima en días.
        #[arg(long, conflicts_with = "profile_default")]
        max_age_days: Option<u64>,
        /// Vuelve a la antigüedad máxima del perfil.
        #[arg(long)]
        profile_default: bool,
        /// warn (avisar) o reject (rechazar cifrar a contactos y exigir su firma).
        #[arg(long)]
        on_stale: Option<String>,
    },
    /// Confía en las listas firmadas por esta identidad.
    AuthorityAdd { selector: String },
    /// Deja de confiar en una autoridad.
    AuthorityRemove { selector: String },
    /// Emite la lista de revocación de esta instalación firmada por una identidad propia.
    Issue {
        /// Identidad propia que firma la lista.
        #[arg(long = "as", value_name = "IDENTIDAD")]
        issuer: String,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Aplica una lista de revocación de una autoridad.
    Import { file: PathBuf },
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
    /// Cambia la credencial de tu cuenta.
    Change,
}

#[derive(Subcommand, Debug)]
enum ContactCmd {
    /// Importa el documento público de un tercero.
    Import { file: PathBuf },
    /// Elimina un contacto.
    Remove { selector: String },
    /// Revoca un contacto sin su registro (administrador). Distribúyelo con
    /// `crypton revocation issue`.
    Revoke {
        selector: String,
        /// compromised o retired.
        #[arg(long)]
        reason: String,
        /// No pide confirmación.
        #[arg(long)]
        yes: bool,
    },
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
        Error::Forbidden { .. } => 6,
        Error::StaleRevocationList(_) => 7,
        e if e.is_integrity() => 2,
        _ => 1,
    }
}

struct Ctx {
    home: PathBuf,
    profile: Profile,
    account: Option<String>,
    stdin_credential: bool,
}

impl Ctx {
    fn open(&self) -> Result<Crypton, Error> {
        let mut c = Crypton::open(&self.home)?;
        c.select_account(self.account.as_deref())?;
        Ok(c)
    }

    /// Pide la credencial de la cuenta en uso, nombrándola si hay varias.
    fn credential_for(&self, c: &Crypton) -> Result<Credential, Error> {
        match c.current_account() {
            Ok(a) if c.accounts().len() > 1 => self.credential(&format!("Credencial de «{a}»: ")),
            Ok(_) => self.credential("Credencial: "),
            Err(e) => Err(e),
        }
    }

    fn new_credential(&self, what: &str) -> Result<Credential, Error> {
        let new = self.credential(&format!(
            "{what} (mínimo {MIN_CREDENTIAL_LEN} caracteres): "
        ))?;
        if !self.stdin_credential {
            let again = self.credential("Repítela: ")?;
            if again.expose() != new.expose() {
                return Err(Error::Policy("las credenciales no coinciden".into()));
            }
        }
        Ok(new)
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
        account: cli.account,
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
            println!(
                "Cuenta: {} (administrador). Crea cuentas de usuario con `crypton account add`.",
                c.current_account()?
            );
            println!("Siguiente paso: crypton identity create --name \"Tu nombre\"");
        }

        Cmd::Identity(IdentityCmd::Create { name }) => {
            let mut c = ctx.open()?;
            let cred = ctx.credential_for(&c)?;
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
            let cred = ctx.credential_for(&c)?;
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
            let doc = std::fs::read_to_string(&file)?;
            let cred = ctx.credential_for(&c)?;
            let id = c.import_contact(&cred, &doc)?;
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
            let cred = ctx.credential_for(&c)?;
            let id = c.remove_contact(&cred, &selector)?;
            println!(
                "Contacto eliminado: {} ({})",
                id.name,
                id.fingerprint.display_short()
            );
        }

        Cmd::Contact(ContactCmd::Revoke {
            selector,
            reason,
            yes,
        }) => {
            let mut c = ctx.open()?;
            let reason: RevocationReason = reason.parse()?;
            let id = c.resolve(&selector)?;
            if !yes
                && !ctx.stdin_credential
                && !confirm(&format!(
                    "Vas a revocar el contacto «{}» ({}) como {reason} sin su registro. Es irreversible. ¿Continuar? [s/N] ",
                    id.name,
                    id.fingerprint.display_short()
                ))?
            {
                println!("Cancelado: no se ha modificado nada.");
                return Ok(());
            }
            let cred = ctx.credential_for(&c)?;
            let id = c.revoke_contact(&cred, &id.fingerprint.to_hex(), reason)?;
            println!(
                "Contacto revocado: {} ({}) → {}",
                id.name,
                id.fingerprint.display_short(),
                id.trust
            );
            println!("Para que otras instalaciones lo apliquen: crypton revocation issue --as <identidad>");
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
            let cred = ctx.credential_for(&c)?;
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
            print_warnings(&r.warnings);
        }

        Cmd::Decrypt {
            input,
            output,
            force,
            require_signature,
        } => {
            let c = ctx.open()?;
            let output = output.unwrap_or_else(|| default_decrypt_output(&input));
            let cred = ctx.credential_for(&c)?;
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
            print_warnings(&r.warnings);
        }

        Cmd::Verify {
            input,
            require_signature,
        } => {
            let c = ctx.open()?;
            let cred = ctx.credential_for(&c)?;
            let r = c.verify_file(&cred, &input)?;
            println!(
                "Contenedor íntegro: {} B, {} bloques, para {} ({})",
                r.plaintext_len,
                r.blocks,
                r.recipient.name,
                r.recipient.fingerprint.display_short()
            );
            print_signature(&r.signature);
            print_warnings(&r.warnings);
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
            let cred = ctx.credential_for(&c)?;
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
            let cred = ctx.credential_for(&c)?;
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
            let cred = ctx.credential_for(&c)?;
            let cert = c.revocation_certificate(&cred, &selector, reason)?;
            std::fs::write(&output, cert)?;
            println!("Certificado de revocación guardado en {}", output.display());
            println!("La identidad sigue activa. Guarda el archivo fuera de este equipo: quien lo tenga puede revocarla.");
        }

        Cmd::Credential(CredentialCmd::Change) => {
            let mut c = ctx.open()?;
            let account = c.current_account()?;
            let current = ctx.credential(&format!("Credencial actual de «{account}»: "))?;
            let new = ctx.new_credential("Credencial nueva")?;
            c.change_credential(&current, &new)?;
            println!("Credencial de «{account}» cambiada.");
            println!("Las copias de seguridad anteriores siguen usando la credencial antigua: haz una copia nueva.");
        }

        Cmd::BackupCheck { input } => {
            let cred = ctx.credential("Credencial de la copia: ")?;
            let s = Crypton::verify_backup(&input, ctx.account.as_deref(), &cred)?;
            println!(
                "Copia válida: se abre con esa credencial y todas las claves se pueden desellar."
            );
            println!(
                "Perfil: {} · cuentas: {} · identidades: {} ({} activas) · contactos: {}",
                s.profile, s.accounts, s.identities, s.active_identities, s.contacts
            );
        }

        Cmd::Restore { input } => {
            let cred = ctx.credential("Credencial de administrador de la copia: ")?;
            let c = Crypton::restore(&ctx.home, &input, ctx.account.as_deref(), &cred)?;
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
                    println!("Cuentas: {}", c.accounts().len());
                    println!("Identidades: {}", c.identities().len());
                    let st = c.revocation_status();
                    println!("Revocación: {}", freshness_text(&st));
                    println!("Registro de eventos: {}", c.event_log_path().display());
                }
                Err(_) => println!(
                    "Directorio de datos: {} (sin almacén; ejecuta `crypton init`)",
                    ctx.home.display()
                ),
            }
        }

        Cmd::Account(AccountCmd::List) => {
            let c = ctx.open()?;
            let now = now_unix();
            println!("{:<20} {:<14} ESTADO", "CUENTA", "ROL");
            for a in c.accounts() {
                let state = match a.locked_until_unix {
                    Some(t) => format!(
                        "bloqueada {} s ({} fallos)",
                        t.saturating_sub(now),
                        a.failed_attempts
                    ),
                    None => "activa".into(),
                };
                println!("{:<20} {:<14} {state}", a.name, a.role.to_string());
            }
        }

        Cmd::Account(AccountCmd::Add { name, role }) => {
            let mut c = ctx.open()?;
            let role: Role = role.parse()?;
            let cred = ctx.credential_for(&c)?;
            let new = ctx.new_credential(&format!("Credencial para «{name}»"))?;
            let a = c.add_account(&cred, &name, role, &new)?;
            println!("Cuenta creada: {} ({})", a.name, a.role);
            println!("Para usarla: crypton --account {} …", a.name);
        }

        Cmd::Account(AccountCmd::Remove { name }) => {
            let mut c = ctx.open()?;
            let cred = ctx.credential_for(&c)?;
            let a = c.remove_account(&cred, &name)?;
            println!("Cuenta eliminada: {} ({})", a.name, a.role);
        }

        Cmd::Account(AccountCmd::Unblock { name }) => {
            let c = ctx.open()?;
            let cred = ctx.credential_for(&c)?;
            let a = c.unblock_account(&cred, &name)?;
            println!("Cuenta desbloqueada: {}", a.name);
        }

        Cmd::Revocation(RevocationCmd::Status) => {
            let c = ctx.open()?;
            print_revocation_status(&c.revocation_status());
        }

        Cmd::Revocation(RevocationCmd::Policy {
            max_age_days,
            profile_default,
            on_stale,
        }) => {
            let mut c = ctx.open()?;
            let on_stale: Option<StaleAction> = on_stale.map(|s| s.parse()).transpose()?;
            let max_age = if profile_default {
                Some(None)
            } else {
                max_age_days.map(Some)
            };
            if max_age.is_none() && on_stale.is_none() {
                print_revocation_status(&c.revocation_status());
                return Ok(());
            }
            let cred = ctx.credential_for(&c)?;
            let st = c.set_revocation_policy(&cred, max_age, on_stale)?;
            print_revocation_status(&st);
        }

        Cmd::Revocation(RevocationCmd::AuthorityAdd { selector }) => {
            let mut c = ctx.open()?;
            let cred = ctx.credential_for(&c)?;
            let id = c.add_revocation_authority(&cred, &selector)?;
            println!(
                "Autoridad de revocación: {} ({})",
                id.name,
                id.fingerprint.display_short()
            );
            println!("Importa sus listas con `crypton revocation import`.");
        }

        Cmd::Revocation(RevocationCmd::AuthorityRemove { selector }) => {
            let mut c = ctx.open()?;
            let cred = ctx.credential_for(&c)?;
            let fp = c.remove_revocation_authority(&cred, &selector)?;
            println!("Ya no es autoridad: {}", fp.display_short());
        }

        Cmd::Revocation(RevocationCmd::Issue { issuer, output }) => {
            let mut c = ctx.open()?;
            let cred = ctx.credential_for(&c)?;
            let list = c.issue_revocation_list(&cred, &issuer)?;
            write_text_or_stdout(output.as_deref(), &list)?;
            eprintln!("Distribúyela a las instalaciones que confían en esta autoridad (crypton revocation import).");
        }

        Cmd::Revocation(RevocationCmd::Import { file }) => {
            let mut c = ctx.open()?;
            let r = c.import_revocation_list(&std::fs::read_to_string(&file)?)?;
            println!(
                "Lista aplicada: emisor {} ({}), secuencia {}, emitida hace {} días",
                r.issuer.name,
                r.issuer.fingerprint.display_short(),
                r.sequence,
                now_unix().saturating_sub(r.issued_at_unix) / DAY_SECS
            );
            for id in &r.newly_revoked {
                println!(
                    "Revocada: {} ({}) → {}",
                    id.name,
                    id.fingerprint.display_short(),
                    id.trust
                );
            }
            if r.newly_revoked.is_empty() {
                println!("Ninguna identidad conocida cambia de estado.");
            }
            if r.unknown_entries > 0 {
                println!(
                    "{} entradas de identidades que no conoces.",
                    r.unknown_entries
                );
            }
        }

        Cmd::Diagnose => {
            let c = ctx.open()?;
            let cred = ctx.credential_for(&c)?;
            let d = c.diagnose(&cred)?;
            println!("Directorio de datos: {}", d.home.display());
            println!("Perfil: {} · formato: {}", d.profile, d.keystore_format);
            println!(
                "Identidades propias: {} ({} activas) · contactos: {} ({} activos)",
                d.identities_total, d.identities_active, d.contacts_total, d.contacts_active
            );
            println!(
                "Cuentas: {}",
                d.accounts
                    .iter()
                    .map(|a| format!("{} ({})", a.name, a.role))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            println!("Revocación: {}", freshness_text(&d.revocation));
            println!(
                "Registro de eventos: {} entradas · temporales sin borrar: {}",
                d.event_log_entries, d.leftover_temp_files
            );
            if d.findings.is_empty() {
                println!("Sin problemas detectados.");
            } else {
                println!("Problemas:");
                for f in &d.findings {
                    println!("  ⚠ {f}");
                }
            }
            if !d.recent_events.is_empty() {
                println!("Últimos eventos:");
                for e in &d.recent_events {
                    println!("  {e}");
                }
            }
        }
    }
    Ok(())
}

fn print_warnings(warnings: &[String]) {
    for w in warnings {
        println!("Aviso: ⚠ {w}");
    }
}

fn freshness_text(st: &RevocationStatus) -> String {
    let now = now_unix();
    let max = st.max_age_secs / DAY_SECS;
    match st.freshness {
        RevocationFreshness::NotConfigured => {
            "sin autoridades de revocación (solo registros de cada titular)".into()
        }
        RevocationFreshness::Fresh { age_secs, .. } => format!(
            "al día: lista de hace {} días (máximo {max})",
            age_secs / DAY_SECS
        ),
        RevocationFreshness::Stale { .. } => {
            format!("⚠ {}", st.warning(now).unwrap_or_else(|| "obsoleta".into()))
        }
    }
}

fn print_revocation_status(st: &RevocationStatus) {
    println!("Estado: {}", freshness_text(st));
    println!(
        "Antigüedad máxima: {} días{} · si se supera: {}",
        st.max_age_secs / DAY_SECS,
        if st.max_age_from_profile {
            " (la del perfil)"
        } else {
            ""
        },
        st.on_stale
    );
    if st.authorities.is_empty() {
        println!("Autoridades: ninguna");
    }
    for a in &st.authorities {
        let name = a
            .identity
            .as_ref()
            .map(|i| format!("{} [{}]", i.name, i.trust))
            .unwrap_or_else(|| "(desconocida)".into());
        let last = match (a.last_sequence, a.last_issued_unix) {
            (Some(s), Some(t)) => format!(
                "última lista n.º {s}, hace {} días",
                now_unix().saturating_sub(t) / DAY_SECS
            ),
            _ => "sin listas aplicadas".into(),
        };
        println!(
            "Autoridad: {} {name} — {last}",
            a.fingerprint.display_short()
        );
    }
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
        let link = match (i.successor, i.predecessor, &i.revoked_by) {
            (Some(s), _, _) => format!("  → sustituida por {}", s.display_short()),
            (None, Some(p), _) => format!("  ← sucesora de {}", p.display_short()),
            (_, _, Some(RevokedBy::Authority { fingerprint })) => {
                format!("  (por la autoridad {}…)", &fingerprint[..16])
            }
            (_, _, Some(RevokedBy::Admin { account })) => {
                format!("  (por el administrador «{account}»)")
            }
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
