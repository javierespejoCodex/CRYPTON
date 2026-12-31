//! `crypton` — interfaz de terminal de CRYPTON (RF-19).
//!
//! No contiene lógica criptográfica: traduce órdenes a llamadas de
//! `crypton-api` y presenta los resultados.

#![allow(clippy::print_stdout)]

mod groups;
mod guardian;
mod messages;

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use crypton_api::portable::{self, MediumReport, SignatureCheck, Startup};
use crypton_api::{
    default_home, host, now_unix, Credential, Crypton, EncryptChoices, Error, IdentitySummary,
    KeyFile, PlatformInfo, Profile, RevocationFreshness, RevocationListReport, RevocationReason,
    RevocationStatus, RevokedBy, Role, SignatureStatus, TrustState, API_VERSION, DAY_SECS,
    MIN_CREDENTIAL_LEN,
};

#[derive(Parser, Debug)]
#[command(
    name = "crypton",
    version,
    about = "CRYPTON — cifrado autenticado de archivos, sin conexión",
    long_about = "CRYPTON — cifrado autenticado de archivos para uno o varios destinatarios, sin conexión.\n\
                  No es un producto homologado ni certificado. Ver docs/user-guide."
)]
struct Cli {
    /// Directorio de datos (keystore, contactos, registro). Por defecto depende del perfil.
    #[arg(long, global = true, env = "CRYPTON_HOME")]
    home: Option<PathBuf>,

    /// Perfil de ejecución: desktop, portable o minimal. Por defecto,
    /// portable si se ejecuta desde un medio CRYPTON y desktop si no.
    #[arg(long, global = true)]
    profile: Option<String>,

    /// Archivo de clave (segundo factor) de la cuenta, guardado fuera del medio.
    #[arg(long, global = true, env = "CRYPTON_KEY_FILE", value_name = "ARCHIVO")]
    key_file: Option<PathBuf>,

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
        /// Oculta cuántos destinatarios hay, añadiendo destinatarios falsos
        /// hasta 4, 8, 16, 32 o 64 (84 bytes cada uno; 1172 con --post-quantum).
        #[arg(long)]
        hide_recipient_count: bool,
        /// Protección post-cuántica (X25519 + ML-KEM-768). Experimental: exige
        /// que todos los destinatarios tengan clave híbrida.
        #[arg(long)]
        post_quantum: bool,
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
    /// Mensajes con un contacto, en archivos que os intercambiáis (sin red).
    #[command(subcommand)]
    Message(messages::MessageCmd),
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
    /// Vigilancia de CRYPTON: estado, qué se puede arreglar y arreglarlo.
    #[command(subcommand)]
    Guardian(guardian::GuardianCmd),
    /// Medio portable: integridad del software, instalación, actualización y reparación.
    #[command(subcommand)]
    Medium(MediumCmd),
    /// Muestra plataforma, perfil, directorio de datos y versión.
    Info,
    /// Rastros que el sistema deja en este equipo (R13).
    #[command(subcommand)]
    Host(HostCmd),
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
    /// Cambia los plazos de aviso y de bloqueo de la lista de revocación.
    Policy {
        /// Días a partir de los que se avisa.
        #[arg(long, conflicts_with = "profile_default")]
        warn_days: Option<u64>,
        /// Días a partir de los que no se cifra a contactos ni se acepta su
        /// firma como exigida.
        #[arg(long, conflicts_with = "profile_default")]
        block_days: Option<u64>,
        /// Vuelve a los plazos del perfil.
        #[arg(long)]
        profile_default: bool,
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
    /// Guarda en un solo archivo el cambio de una identidad ya sustituida (la
    /// nueva y el registro que la avala), para enviarlo a tus contactos.
    ExportChange {
        /// La identidad anterior.
        selector: String,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Muestra la huella completa y en palabras, para comprobarla de viva voz.
    Fingerprint { selector: String },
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
    /// Archivo de clave: segundo factor que se guarda fuera del medio.
    #[command(subcommand)]
    KeyFile(KeyFileCmd),
}

#[derive(Subcommand, Debug)]
enum KeyFileCmd {
    /// Crea un archivo de clave nuevo y lo exige desde ahora a tu cuenta
    /// (si ya tenía uno, indica el actual con --key-file).
    Create {
        /// Dónde guardarlo: fuera del medio portable (otro USB, el móvil…).
        output: PathBuf,
    },
    /// Deja de exigir archivo de clave a tu cuenta (indica el actual con --key-file).
    Remove,
}

#[derive(Subcommand, Debug)]
enum HostCmd {
    /// Borra lo que Windows guarda de la aplicación de escritorio y revela
    /// desde dónde se usó: caché de sombreadores (D3DSCache) y MuiCache.
    /// Ejecútalo con la aplicación de escritorio cerrada.
    #[command(alias = "clean-gpu-cache")]
    CleanTraces,
    /// Borra de una carpeta los temporales de CRYPTON (`.crypton-*.tmp`) que dejó una
    /// operación cortada de golpe. Los de un descifrado llevan datos sin cifrar.
    CleanLeftovers {
        #[arg(value_name = "CARPETA")]
        folder: PathBuf,
    },
}

#[derive(Subcommand, Debug)]
enum MediumCmd {
    /// Comprueba firma, resúmenes, versión y archivos inesperados de un medio.
    Verify {
        /// Raíz del medio (por defecto, el medio desde el que se ejecuta).
        #[arg(long)]
        root: Option<PathBuf>,
        /// Clave pública de publicación (hex), obtenida por un canal de confianza.
        #[arg(long)]
        pubkey: Option<String>,
    },
    /// Instala o actualiza el software de un medio desde un paquete firmado (CU-13).
    Install {
        /// Paquete: carpeta con manifest/, bin/ y docs/.
        #[arg(long)]
        from: PathBuf,
        /// Medio de destino (por defecto, el medio desde el que se ejecuta).
        #[arg(long)]
        to: Option<PathBuf>,
        #[arg(long)]
        pubkey: Option<String>,
        /// No pide confirmación.
        #[arg(long)]
        yes: bool,
    },
    /// Reinstala la misma versión del software desde la copia firmada de
    /// recovery/ o desde un paquete firmado (CU-12).
    Repair {
        #[arg(long)]
        root: Option<PathBuf>,
        #[command(flatten)]
        from: guardian::From,
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand, Debug)]
enum ContactCmd {
    /// Importa el documento público de un tercero, o su cambio de identidad.
    Import { file: PathBuf },
    /// Marca la huella de un contacto como comprobada con su titular.
    Verify {
        selector: String,
        /// Lo que te ha leído o enviado su titular por otro canal: las 16
        /// palabras o la huella completa.
        #[arg(long, required_unless_present = "undo", conflicts_with = "undo")]
        fingerprint: Option<String>,
        /// Quita la marca.
        #[arg(long)]
        undo: bool,
    },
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
    host::harden_process();
    let cli = Cli::parse();
    if let Err(e) = startup_gate(&cli.cmd) {
        eprintln!("error: {e}");
        return ExitCode::from(exit_code(&e));
    }
    host::shield_memory();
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
        Error::SoftwareIntegrity(_) => 8,
        Error::PackageRejected(_) => 9,
        Error::Message(_) => 10,
        e if e.is_integrity() => 2,
        _ => 1,
    }
}

/// Comprobación de integridad al arrancar desde un medio (SC-02, ST-04).
/// Con el software alterado solo se permiten `medium` y `guardian` (diagnóstico
/// y reparación), `host` e `info`.
fn startup_gate(cmd: &Cmd) -> Result<(), Error> {
    if let Some(root) = portable::portable_root() {
        // Restos de una actualización anterior (el ejecutable sustituido no
        // se puede borrar mientras está en uso en Windows).
        let _ = portable::cleanup_leftovers(&root);
    }
    let startup = match portable::startup_check() {
        Ok(s) => s,
        Err(e) => {
            return Err(Error::SoftwareIntegrity(format!(
                "no se puede comprobar el medio: {e}"
            )))
        }
    };
    match startup {
        // En un medio, lo mismo sale de comprobarlo entero.
        Startup::NotPortable => host::check_program_folder(),
        Startup::Intact(r) => {
            for w in &r.warnings {
                eprintln!("aviso: {w}");
            }
            Ok(())
        }
        Startup::Blocked(r) => {
            for p in &r.problems {
                eprintln!("problema: {p}");
            }
            if matches!(
                cmd,
                Cmd::Medium(_) | Cmd::Guardian(_) | Cmd::Info | Cmd::Host(_)
            ) {
                eprintln!("aviso: el software de este medio no está íntegro; solo se permite diagnosticar y reparar");
                Ok(())
            } else {
                Err(Error::SoftwareIntegrity(
                    "el software de este medio está alterado, incompleto o bloqueado; \
                     ejecuta `crypton medium verify` y `crypton medium repair` desde una copia de confianza"
                        .into(),
                ))
            }
        }
    }
}

struct Ctx {
    home: PathBuf,
    profile: Profile,
    account: Option<String>,
    stdin_credential: bool,
    key_file: Option<PathBuf>,
}

impl Ctx {
    fn open(&self) -> Result<Crypton, Error> {
        let mut c = Crypton::open(&self.home)?;
        c.select_account(self.account.as_deref())?;
        c.set_key_file(self.read_key_file()?);
        Ok(c)
    }

    fn read_key_file(&self) -> Result<Option<KeyFile>, Error> {
        let Some(p) = &self.key_file else {
            return Ok(None);
        };
        if let Some(root) = portable::portable_root() {
            if portable::is_inside(&root, p) {
                eprintln!(
                    "aviso: el archivo de clave está dentro del medio: quien tenga el medio tiene también el segundo factor"
                );
            }
        }
        KeyFile::read(p).map(Some)
    }

    fn confirm(&self, question: &str, yes: bool) -> Result<(), Error> {
        if yes {
            return Ok(());
        }
        print!("{question} [s/N] ");
        std::io::stdout().flush()?;
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        if matches!(
            line.trim().to_lowercase().as_str(),
            "s" | "si" | "sí" | "y" | "yes"
        ) {
            Ok(())
        } else {
            Err(Error::Policy("operación cancelada".into()))
        }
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
            // Con sitio de sobra, para no dejar copias al crecer; se borra al soltarse.
            let mut line = Credential::new(String::with_capacity(4096));
            std::io::stdin().lock().read_line(line.expose_mut())?;
            let trimmed = line.expose().trim_end_matches(['\r', '\n']).to_owned();
            return Ok(Credential::new(trimmed));
        }
        Ok(Credential::new(rpassword::prompt_password(prompt)?))
    }
}

fn run(cli: Cli) -> Result<(), Error> {
    let profile: Profile = match &cli.profile {
        Some(p) => p.parse()?,
        None if portable::portable_root().is_some() => Profile::Portable,
        None => Profile::Desktop,
    };
    let home = match cli.home {
        Some(h) => h,
        None => default_home(profile)?,
    };
    let ctx = Ctx {
        home,
        profile,
        account: cli.account,
        stdin_credential: cli.credential_stdin,
        key_file: cli.key_file,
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
            print_backup_reminder(&c);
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
            let doc = crypton_api::read_document(&file)?;
            let cred = ctx.credential_for(&c)?;
            let id = c.import_contact(&cred, &doc)?;
            println!("Contacto importado: {}", id.name);
            println!("Huella: {}", id.fingerprint);
            if let Some(prev) = id.predecessor.and_then(|p| c.resolve(&p.to_hex()).ok()) {
                println!(
                    "Avalada por «{}» ({}): su revocación firmada la nombra como sucesora.",
                    prev.name,
                    prev.fingerprint.display_short()
                );
            }
            if id.verified {
                println!("Su huella ya consta como comprobada.");
            } else {
                println!("Comprueba la huella con su titular por un canal independiente antes de cifrarle datos. En palabras:");
                for row in id.fingerprint.words_text().lines() {
                    println!("  {row}");
                }
                println!(
                    "Después: crypton contact verify \"{}\" --fingerprint \"<las palabras que te lea>\"",
                    id.name
                );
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
            let r = c.revoke_contact(&cred, &id.fingerprint.to_hex(), reason)?;
            let id = &r.identity;
            println!(
                "Contacto revocado: {} ({}) → {}",
                id.name,
                id.fingerprint.display_short(),
                id.trust
            );
            print_distrusted(&r.distrusted);
            println!("Para que otras instalaciones lo apliquen: crypton revocation issue --as <identidad>");
        }

        Cmd::Contact(ContactCmd::ImportRevocation { file }) => {
            let mut c = ctx.open()?;
            let r = c.import_revocation(&crypton_api::read_document(&file)?)?;
            let id = &r.identity;
            println!(
                "Revocación aplicada: {} ({}) → {}",
                id.name,
                id.fingerprint.display_short(),
                id.trust
            );
            print_distrusted(&r.distrusted);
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
            hide_recipient_count,
            post_quantum,
            force,
        } => {
            let c = ctx.open()?;
            let output = output.unwrap_or_else(|| append_ext(&input, "crp"));
            let cred = ctx.credential_for(&c)?;
            let r = c.encrypt_file_with(
                &cred,
                &input,
                &output,
                &recipients,
                EncryptChoices {
                    sign_as: sign_as.as_deref(),
                    overwrite: force,
                    hide_recipient_count,
                    hybrid: post_quantum,
                },
            )?;
            println!("Contenedor: {}", r.output.display());
            println!("Huella (SHA-256): {}", r.container_sha256);
            println!(
                "Tamaño: {} B en claro → {} B cifrado ({} bloques)",
                r.plaintext_len, r.container_len, r.blocks
            );
            if r.hybrid {
                println!("Protección post-cuántica: sí (experimental)");
            }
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
            if r.unfinished > 0 {
                println!(
                    "Aviso: ⚠ restos de operaciones interrumpidas en esa carpeta, que pueden llevar datos \
                     sin cifrar: {}. Para borrarlos: crypton host clean-leftovers \"{}\"",
                    r.unfinished,
                    crypton_api::host::output_folder(&r.output).display()
                );
            }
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
                "Firma:          {}",
                if i.signed {
                    "firmado (el remitente solo se ve al descifrar)"
                } else {
                    "sin firma"
                }
            );
            println!("Cabecera:       {} B", i.header_len);
            println!("Bloque:         {} B", i.block_size);
            println!("Tamaño total:   {} B", r.container_len);
            if i.anonymous {
                println!(
                    "Destinatarios:  como mucho {} (el contenedor no dice para quién es)",
                    i.recipient_entries
                );
            } else {
                println!("Destinatarios:  {}", i.recipient_entries);
            }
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

        Cmd::Message(cmd) => messages::run(&ctx, cmd)?,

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
            crypton_api::write_whole(&doc, &r.document_json, true)?;
            crypton_api::write_whole(&rev, &r.revocation_json, true)?;
            let change = out_dir.join(format!("{}.cambio.json", &r.new.fingerprint.to_hex()[..16]));
            crypton_api::write_whole(&change, &r.change_json, true)?;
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
            println!("Los dos en un archivo:   {}", change.display());
            println!("Envía ese último a tus contactos (o los dos primeros si usan una versión anterior). La identidad anterior seguirá descifrando lo antiguo.");
            print_backup_reminder(&c);
        }

        Cmd::Identity(IdentityCmd::ExportChange { selector, output }) => {
            let c = ctx.open()?;
            if output.exists() {
                return Err(Error::OutputExists(output.display().to_string()));
            }
            crypton_api::write_whole(&output, c.export_identity_change(&selector)?, false)?;
            println!("Cambio de identidad guardado en {}", output.display());
        }

        Cmd::Identity(IdentityCmd::Fingerprint { selector }) => {
            let c = ctx.open()?;
            let id = c.resolve(&selector)?;
            println!(
                "{} ({})",
                id.name,
                if id.local { "propia" } else { "contacto" }
            );
            println!("Huella: {}", id.fingerprint);
            println!("Palabras:");
            for row in id.fingerprint.words_text().lines() {
                println!("  {row}");
            }
        }

        Cmd::Contact(ContactCmd::Verify {
            selector,
            fingerprint,
            undo,
        }) => {
            let mut c = ctx.open()?;
            let cred = ctx.credential_for(&c)?;
            let id = c.set_contact_verified(&cred, &selector, !undo, fingerprint.as_deref())?;
            println!(
                "Huella de {} ({}): {}",
                id.name,
                id.fingerprint.display_short(),
                if id.verified {
                    "comprobada"
                } else {
                    "sin comprobar"
                }
            );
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
            crypton_api::write_whole(&output, cert, false)?;
            println!("Certificado de revocación guardado en {}", output.display());
            if c.resolve(&selector).is_ok_and(|i| i.trust.is_active()) {
                println!("La identidad sigue activa. Guarda el archivo fuera de este equipo: quien lo tenga puede revocarla.");
            } else {
                println!("Envíalo a tus contactos: dejarán de fiarse de la identidad antigua y de la que avaló hasta comprobar su huella. Aquí sigue descifrando lo antiguo.");
            }
        }

        Cmd::Credential(CredentialCmd::Change) => {
            let mut c = ctx.open()?;
            let account = c.current_account()?;
            let current = ctx.credential(&format!("Credencial actual de «{account}»: "))?;
            let new = ctx.new_credential("Credencial nueva")?;
            let warning = c.change_credential(&current, &new)?;
            println!("Credencial de «{account}» cambiada.");
            println!("Las copias de seguridad anteriores siguen usando la credencial antigua: haz una copia nueva.");
            print_warnings(warning.as_slice());
        }

        Cmd::Credential(CredentialCmd::KeyFile(KeyFileCmd::Create { output })) => {
            if let Some(root) = portable::portable_root() {
                if portable::is_inside(&root, &output) {
                    return Err(Error::Policy(
                        "el archivo de clave no puede guardarse dentro del medio portable: \
                         guárdalo en otro dispositivo"
                            .into(),
                    ));
                }
            }
            let mut c = ctx.open()?;
            let account = c.current_account()?;
            let cred = ctx.credential(&format!("Credencial de «{account}»: "))?;
            let kf = KeyFile::generate()?;
            kf.write_new(&output)?;
            let warning = c.set_account_key_file(&cred, Some(kf)).inspect_err(|_| {
                let _ = std::fs::remove_file(&output);
            })?;
            println!(
                "La cuenta «{account}» exige desde ahora el archivo de clave {}.",
                output.display()
            );
            println!("Guárdalo fuera del medio y haz una copia: sin él, la cuenta no se abre.");
            println!(
                "Las copias de seguridad anteriores siguen sin exigirlo: haz una copia nueva."
            );
            print_warnings(warning.as_slice());
        }

        Cmd::Credential(CredentialCmd::KeyFile(KeyFileCmd::Remove)) => {
            let mut c = ctx.open()?;
            let account = c.current_account()?;
            let cred = ctx.credential(&format!("Credencial de «{account}»: "))?;
            let warning = c.set_account_key_file(&cred, None)?;
            println!("La cuenta «{account}» ya no exige archivo de clave.");
            print_warnings(warning.as_slice());
        }

        Cmd::BackupCheck { input } => {
            let cred = ctx.credential("Credencial de la copia: ")?;
            let kf = ctx.read_key_file()?;
            let s = Crypton::verify_backup(&input, ctx.account.as_deref(), &cred, kf.as_ref())?;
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
            let kf = ctx.read_key_file()?;
            let c = Crypton::restore(
                &ctx.home,
                &input,
                ctx.account.as_deref(),
                &cred,
                kf.as_ref(),
            )?;
            println!("Almacén restaurado en {}", c.home().display());
            print_identities(&c.identities());
        }

        Cmd::Host(HostCmd::CleanLeftovers { folder }) => {
            let n = crypton_api::host::remove_unfinished(&folder)?;
            println!("Restos de operaciones interrumpidas borrados: {n}.");
        }

        Cmd::Host(HostCmd::CleanTraces) => {
            let r = crypton_api::host::clean_gpu_cache();
            if !r.supported {
                println!(
                    "Esta plataforma no tiene una caché de sombreadores conocida que limpiar."
                );
            } else if r.found == 0 {
                println!("No hay entradas de CRYPTON en la caché de sombreadores.");
            } else {
                println!(
                    "Entradas de CRYPTON en la caché de sombreadores: {} encontradas, {} borradas.",
                    r.found, r.removed
                );
                if r.in_use > 0 {
                    println!(
                        "{} en uso: cierra la aplicación de escritorio y vuelve a ejecutar esta orden.",
                        r.in_use
                    );
                }
            }
            if cfg!(windows) {
                let m = crypton_api::host::clean_mui_cache();
                if m.unreadable {
                    println!(
                        "No se pudo acceder a MuiCache (registro de Windows): no se ha limpiado."
                    );
                } else if m.found == 0 {
                    println!("No hay entradas de CRYPTON en MuiCache (registro de Windows).");
                } else {
                    println!(
                        "Entradas de CRYPTON en MuiCache (registro de Windows): {} encontradas, {} borradas.",
                        m.found, m.removed
                    );
                }
            }
            println!("Prefetch, BAM y Amcache no se pueden borrar desde CRYPTON (ver la guía de usuario).");
        }

        Cmd::Info => {
            let p = PlatformInfo::detect();
            println!(
                "CRYPTON {} (API {API_VERSION}) — no certificado",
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
            match portable::portable_root() {
                Some(root) => {
                    match portable::verify_medium(&root, portable::embedded_release_key().as_ref())
                    {
                        Ok(r) => println!(
                            "Medio portable: {} — {}",
                            root.display(),
                            medium_summary(&r)
                        ),
                        Err(e) => println!("Medio portable: {} — {e}", root.display()),
                    }
                }
                None => println!("Medio portable: no (se ejecuta desde una instalación local)"),
            }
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
                let factor = if a.key_file {
                    " · archivo de clave"
                } else {
                    ""
                };
                println!("{:<20} {:<14} {state}{factor}", a.name, a.role.to_string());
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
            let (a, warning) = c.remove_account(&cred, &name)?;
            println!("Cuenta eliminada: {} ({})", a.name, a.role);
            print_warnings(warning.as_slice());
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
            warn_days,
            block_days,
            profile_default,
        }) => {
            let mut c = ctx.open()?;
            let (warn, block) = if profile_default {
                (Some(None), Some(None))
            } else {
                (warn_days.map(Some), block_days.map(Some))
            };
            if warn.is_none() && block.is_none() {
                print_revocation_status(&c.revocation_status());
                return Ok(());
            }
            let cred = ctx.credential_for(&c)?;
            let st = c.set_revocation_policy(&cred, warn, block)?;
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
            let r = c.import_revocation_list(&crypton_api::read_document(&file)?)?;
            print_revocation_list(&r);
        }

        Cmd::Medium(MediumCmd::Verify { root, pubkey }) => {
            let root = medium_root(root)?;
            let key = trusted_key(pubkey.as_deref(), false)?;
            let r = portable::verify_medium(&root, key.as_ref())?;
            print_medium(&r);
            if let Some(v) = r.version.filter(|v| *v < portable::Version::current()) {
                println!(
                    "aviso: el medio tiene la versión {v}, anterior a la de esta copia ({})",
                    portable::Version::current()
                );
            }
            if !r.is_intact() {
                return Err(Error::SoftwareIntegrity(format!(
                    "el medio {} no está íntegro",
                    root.display()
                )));
            }
        }

        Cmd::Medium(MediumCmd::Install {
            from,
            to,
            pubkey,
            yes,
        }) => {
            let to = medium_root(to)?;
            let key = trusted_key(pubkey.as_deref(), true)?.expect("clave exigida");
            let pkg = portable::verify_medium(&from, Some(&key))?;
            println!(
                "Paquete: versión {} · {} archivos · {}",
                pkg.version.map(|v| v.to_string()).unwrap_or_default(),
                pkg.files_checked,
                signature_text(&pkg.signature)
            );
            if !pkg.is_trusted() {
                for pr in &pkg.problems {
                    println!("problema: {pr}");
                }
                return Err(Error::PackageRejected(
                    "el paquete no está íntegro o no lo firma la clave de publicación de confianza"
                        .into(),
                ));
            }
            println!("Destino: {}", to.display());
            println!(
                "Se sustituyen bin/, docs/ y manifest/. No se tocan: {}.",
                portable::DATA_DIRS.join("/, ") + "/"
            );
            ctx.confirm("¿Instalar?", yes)?;
            let r = portable::install(&from, &to, &key)?;
            match r.previous {
                Some(p) => println!("Actualizado de {p} a {}.", r.installed),
                None => println!("Instalada la versión {} en un medio nuevo.", r.installed),
            }
            if !r.recovery_saved {
                println!("aviso: no se pudo guardar la copia de recuperación en recovery/");
            }
            print_medium(&r.after);
        }

        Cmd::Medium(MediumCmd::Repair { root, from, yes }) => {
            guardian::repair(&ctx, root, &from, yes)?;
        }

        Cmd::Guardian(cmd) => guardian::run(&ctx, cmd)?,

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
            guardian::print_diagnosis(&c, &d)?;
            if !d.recent_events.is_empty() {
                println!("Últimos eventos:");
                for e in &d.recent_events {
                    // Un registro manipulado no debe poder dar órdenes a la terminal.
                    println!("{}", messages::printable(e).expose());
                }
            }
        }
    }
    Ok(())
}

fn print_distrusted(distrusted: &[crypton_api::IdentitySummary]) {
    for new in distrusted {
        println!(
            "Aviso: ⚠ la identidad nueva de «{}» ({}) la avaló una clave que ya no es de fiar: \
             compara su huella con esa persona antes de cifrarle nada",
            new.name,
            new.fingerprint.display_short()
        );
    }
}

fn print_warnings(warnings: &[String]) {
    for w in warnings {
        println!("Aviso: ⚠ {w}");
    }
}

fn freshness_text(st: &RevocationStatus) -> String {
    let now = now_unix();
    match st.freshness {
        RevocationFreshness::NotConfigured => {
            "sin autoridades de revocación (solo registros de cada titular)".into()
        }
        RevocationFreshness::Fresh { age_secs, .. } => {
            format!("al día: lista de hace {} días", age_secs / DAY_SECS)
        }
        RevocationFreshness::Stale { .. } => {
            format!("⚠ {}", st.warning(now).unwrap_or_else(|| "obsoleta".into()))
        }
    }
}

fn print_revocation_list(r: &RevocationListReport) {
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
    print_distrusted(&r.distrusted);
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

fn print_revocation_status(st: &RevocationStatus) {
    println!("Estado: {}", freshness_text(st));
    println!(
        "Plazos{}: aviso a partir de {} días; bloqueo de cifrar a contactos a partir de {}",
        if st.from_profile { " (del perfil)" } else { "" },
        st.warn_age_secs / DAY_SECS,
        st.block_age_secs / DAY_SECS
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

fn print_backup_reminder(c: &Crypton) {
    if let Some(why) = c.backup_status().reminder(now_unix()) {
        println!("Aviso: {why}. Haz una con `crypton backup -o <archivo>`.");
    }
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
        let unchecked = if i.verified || !i.trust.is_active() {
            ""
        } else {
            "  (huella sin comprobar)"
        };
        let classic = if i.hybrid || !i.trust.is_active() {
            ""
        } else {
            "  (sin clave post-cuántica)"
        };
        println!(
            "{:<8} {:<20} {:<29} {}{classic}{unchecked}{link}",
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
            // Un dispositivo (`/dev/stdout`, `NUL`) no se puede sustituir.
            if p.exists() && !p.is_file() {
                std::fs::write(p, text)?;
            } else {
                crypton_api::write_whole(p, text, true)?;
            }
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

/// Raíz del medio indicada o, si no, la del medio desde el que se ejecuta.
fn medium_root(root: Option<PathBuf>) -> Result<PathBuf, Error> {
    root.or_else(portable::portable_root).ok_or_else(|| {
        Error::Policy("no se ejecuta desde un medio CRYPTON: indica la carpeta del medio".into())
    })
}

/// Clave de publicación de confianza: `--pubkey` o la incluida al compilar.
fn trusted_key(pubkey: Option<&str>, required: bool) -> Result<Option<[u8; 32]>, Error> {
    let key = match pubkey {
        Some(k) => Some(portable::parse_public_key(k)?),
        None => portable::embedded_release_key(),
    };
    if key.is_none() && required {
        return Err(Error::Policy(
            "esta compilación no incluye la clave de publicación: indica --pubkey \
             (obtenida por un canal de confianza)"
                .into(),
        ));
    }
    Ok(key)
}

fn signature_text(s: &SignatureCheck) -> String {
    match s {
        SignatureCheck::Verified { key_id } => format!("firma verificada (clave {key_id})"),
        SignatureCheck::NoTrustedKey => "firma sin comprobar (no hay clave de publicación)".into(),
        SignatureCheck::Invalid => "FIRMA NO VÁLIDA".into(),
    }
}

fn medium_summary(r: &MediumReport) -> String {
    let state = if r.is_trusted() {
        "íntegro y auténtico"
    } else if r.is_intact() {
        "íntegro (autenticidad sin comprobar)"
    } else {
        "NO ÍNTEGRO"
    };
    format!(
        "versión {} · {state}",
        r.version
            .map(|v| v.to_string())
            .unwrap_or_else(|| "?".into())
    )
}

fn print_medium(r: &MediumReport) {
    println!("Medio: {}", r.root.display());
    println!("Estado: {}", medium_summary(r));
    println!("Firma: {}", signature_text(&r.signature));
    println!(
        "Archivos comprobados: {}{}",
        r.files_checked,
        r.floor
            .map(|f| format!(" · versión mínima permitida: {f}"))
            .unwrap_or_default()
    );
    for p in &r.problems {
        println!("problema: {p}");
    }
    for w in &r.warnings {
        println!("aviso: {w}");
    }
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
