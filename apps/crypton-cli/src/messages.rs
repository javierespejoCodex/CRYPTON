//! Órdenes `crypton message`: conversar con un contacto intercambiando archivos
//! (etapa 3, ADR-0020 y 0021).
//!
//! El texto nunca se pasa como argumento: quedaría en el historial de la
//! terminal y a la vista de otros procesos.

use std::fs::File;
use std::io::{BufRead, IsTerminal, Read, Write};
use std::path::PathBuf;

use clap::Subcommand;
use crypton_api::{
    now_unix, ConversationState, ConversationSummary, Credential, Crypton, Error, Fingerprint,
    GroupStatus, IdentitySummary, MessageDraft, MessageReceived, MessageReport, MessageView,
    NoticeApplied, Secret, DAY_SECS,
};

use crate::groups::{self, GroupCmd};
use crate::{print_distrusted, print_revocation_list, print_warnings, Ctx};

/// Lo que se lee como mucho; el límite exacto (1 MiB) lo pone el protocolo.
const MAX_INPUT: usize = 1024 * 1024 + 4;
/// Cifras del identificador que se muestran.
const ID_LEN: usize = 12;

#[derive(Subcommand, Debug)]
pub enum MessageCmd {
    /// Crea una tarjeta para que un contacto, y solo él, pueda escribirte.
    Card(Outgoing),
    /// Escribe un mensaje. El texto se teclea al pedirlo o llega por la entrada
    /// estándar; no se guarda y no podrás volver a leerlo.
    Send {
        #[command(flatten)]
        to: Outgoing,
        #[command(flatten)]
        input: TextInput,
    },
    /// Abre un archivo recibido: un mensaje, una tarjeta, un acuse o un cierre.
    Receive { file: PathBuf },
    /// Lista las conversaciones, sin mostrar el contenido de los mensajes.
    List,
    /// Vuelve a mostrar un mensaje recibido que no has borrado.
    Read { id: String },
    /// Guarda sin cifrar un adjunto de un mensaje recibido.
    SaveAttachment {
        id: String,
        /// Número del adjunto, tal como aparece al leer el mensaje.
        number: usize,
        #[arg(short, long)]
        output: PathBuf,
        #[arg(long)]
        force: bool,
    },
    /// Aplica la revocación o el cambio de identidad que trae un mensaje.
    ApplyNotice { id: String },
    /// Marca un mensaje recibido para conservarlo.
    Keep {
        id: String,
        /// Quita la marca.
        #[arg(long)]
        undo: bool,
    },
    /// Borra un mensaje recibido.
    Delete { id: String },
    /// Confirma lo recibido sin escribir nada. Cualquier mensaje tuyo ya lo hace.
    Ack(Outgoing),
    /// Vuelve a crear, idéntico, un mensaje que el otro no ha confirmado.
    Resend {
        id: String,
        #[arg(short, long)]
        output: PathBuf,
        #[arg(long)]
        force: bool,
    },
    /// Envía una revocación, una lista de revocación o un cambio de identidad.
    Notice {
        #[command(flatten)]
        to: Outgoing,
        /// Archivo JSON con el documento.
        #[arg(long, value_name = "ARCHIVO")]
        file: PathBuf,
    },
    /// Cierra una conversación en las dos partes. No se puede reabrir.
    Close(Outgoing),
    /// Grupos: un mensaje es una copia cifrada para cada miembro.
    #[command(subcommand)]
    Group(GroupCmd),
    /// Borra las conversaciones guardadas que están dañadas y no se pueden abrir.
    DiscardDamaged {
        /// No pide confirmación.
        #[arg(long)]
        yes: bool,
    },
    /// Borra una conversación solo aquí, con sus claves y mensajes.
    Forget {
        /// Contacto: nombre o prefijo de huella.
        contact: String,
        /// Identidad propia de la conversación, si hay varias.
        #[arg(long = "as", value_name = "IDENTIDAD")]
        me: Option<String>,
        /// No pide confirmación.
        #[arg(long)]
        yes: bool,
    },
}

/// De dónde sale lo que se envía.
#[derive(clap::Args, Debug)]
pub struct TextInput {
    /// Lee el texto de un archivo UTF-8 (que seguirá ahí, sin cifrar).
    #[arg(long, value_name = "ARCHIVO")]
    text_file: Option<PathBuf>,
    /// Adjunta un archivo. Repetible.
    #[arg(long, value_name = "ARCHIVO")]
    pub attach: Vec<PathBuf>,
    /// Envía solo los adjuntos, sin texto.
    #[arg(long, requires = "attach", conflicts_with = "text_file")]
    no_text: bool,
}

impl TextInput {
    pub fn remind(&self) {
        if self.text_file.is_some() {
            println!("El archivo con el texto sigue en tu equipo, sin cifrar.");
        }
    }
}

/// `before_typing` se comprueba antes de pedir que se teclee.
pub fn message_text(
    input: &TextInput,
    before_typing: impl FnOnce() -> Result<(), Error>,
) -> Result<Secret<String>, Error> {
    match &input.text_file {
        _ if input.no_text => Ok(Secret::new(String::new())),
        Some(p) => read_text(File::open(p)?),
        None if std::io::stdin().is_terminal() => {
            before_typing()?;
            type_text()
        }
        None => read_text(std::io::stdin().lock()),
    }
}

/// Lo común a todo lo que se envía.
#[derive(clap::Args, Debug)]
pub struct Outgoing {
    /// Contacto: nombre o prefijo de huella (≥ 8 hex).
    contact: String,
    /// Archivo que le entregarás. Su nombre va a la vista.
    #[arg(short, long)]
    output: PathBuf,
    /// Identidad propia con la que escribes, si tienes varias.
    #[arg(long = "as", value_name = "IDENTIDAD")]
    me: Option<String>,
    /// Sobrescribe la salida si existe.
    #[arg(long)]
    force: bool,
}

impl Outgoing {
    fn me(&self) -> Option<&str> {
        self.me.as_deref()
    }
}

pub fn run(ctx: &Ctx, cmd: MessageCmd) -> Result<(), Error> {
    let mut c = ctx.open()?;
    let cred = ctx.credential_for(&c)?;
    match cmd {
        MessageCmd::Card(o) => {
            let r = c.create_card(&cred, o.me(), &o.contact, &o.output, o.force)?;
            println!("Tarjeta para {}: {}", person(&r.peer), r.output.display());
            println!("Entrégasela: con ella podrá escribirte hasta 8 mensajes en 90 días.");
            print_warnings(&r.warnings);
        }

        MessageCmd::Send { to, input } => {
            // Antes de que nadie escriba un texto que no se podría enviar.
            let text = message_text(&input, || check_can_send(&c, &cred, &to))?;
            let draft = MessageDraft {
                text,
                attachments: input.attach.clone(),
            };
            let r = c.send_message(&cred, to.me(), &to.contact, draft, &to.output, to.force)?;
            print_sent("Mensaje", &r);
            input.remind();
        }

        MessageCmd::Receive { file } => {
            let r = c.receive_message(&cred, &file)?;
            print_received(ctx, &c, &cred, r)?;
        }

        MessageCmd::List => {
            let all = c.conversations(&cred)?;
            if all.list.is_empty() {
                println!("(sin conversaciones)");
            }
            for conversation in &all.list {
                print_conversation(conversation);
            }
            if all.damaged > 0 {
                println!(
                    "Aviso: ⚠ {} conversaciones guardadas están dañadas y no se pueden abrir. Para borrarlas: crypton message discard-damaged",
                    all.damaged
                );
            }
        }

        MessageCmd::Read { id } => print_message(&c.read_message(&cred, &id)?),

        MessageCmd::SaveAttachment {
            id,
            number,
            output,
            force,
        } => {
            let index = number
                .checked_sub(1)
                .ok_or_else(|| Error::Policy("los adjuntos se numeran desde 1".into()))?;
            let p = c.save_attachment(&cred, &id, index, &output, force)?;
            println!("Adjunto guardado sin cifrar en {}", p.display());
        }

        MessageCmd::ApplyNotice { id } => print_applied(&c.apply_notice(&cred, &id)?),

        MessageCmd::Keep { id, undo } => {
            c.keep_message(&cred, &id, !undo)?;
            println!(
                "{}",
                if undo {
                    "El mensaje ya no está marcado para conservarlo."
                } else {
                    "El mensaje se conserva, sellado en tu almacén: quien tenga tu credencial podrá leerlo."
                }
            );
        }

        MessageCmd::Delete { id } => {
            if !c.close_message(&cred, &id)? {
                return Err(Error::Policy(format!(
                    "ese mensaje está marcado para conservarlo; quita antes la marca: \
                     crypton message keep {id} --undo"
                )));
            }
            println!("Mensaje borrado.");
        }

        MessageCmd::Ack(o) => {
            let r = c.send_ack(&cred, o.me(), &o.contact, &o.output, o.force)?;
            print_sent("Acuse", &r);
        }

        MessageCmd::Resend { id, output, force } => {
            let p = c.resend_message(&cred, &id, &output, force)?;
            println!("El mismo mensaje, de nuevo en {}", p.display());
        }

        MessageCmd::Notice { to, file } => {
            let json = crypton_api::read_document(&file)?;
            let r = c.send_notice(&cred, to.me(), &to.contact, &json, &to.output, to.force)?;
            print_sent("Aviso", &r);
        }

        MessageCmd::Close(o) => {
            let r = c.close_conversation(&cred, o.me(), &o.contact, &o.output, o.force)?;
            println!(
                "Conversación con {} cerrada: {}",
                person(&r.peer),
                r.output.display()
            );
            println!("Entrega el archivo para que se cierre también en su equipo.");
            print_warnings(&r.warnings);
        }

        MessageCmd::Group(cmd) => groups::run(&c, &cred, cmd)?,

        MessageCmd::DiscardDamaged { yes } => {
            let damaged = c.conversations(&cred)?.damaged;
            if damaged == 0 {
                println!("No hay ninguna conversación dañada.");
                return Ok(());
            }
            if !ctx.stdin_credential {
                ctx.confirm(
                    &format!(
                        "Vas a borrar {damaged} conversaciones que no se pueden abrir. No se sabe con quién eran \
                         y es irreversible. Si has restaurado a mano una carpeta antigua, vuelve antes a poner \
                         la completa. ¿Continuar?"
                    ),
                    yes,
                )?;
            }
            let n = c.discard_damaged_conversations(&cred)?;
            println!("Conversaciones dañadas borradas: {n}. Pide a esos contactos una tarjeta nueva; no abras una de antes.");
        }

        MessageCmd::Forget { contact, me, yes } => {
            let all = c.conversations(&cred)?.list;
            let found = find_conversation(&all, &contact, me.as_deref())?;
            let who = other(found);
            if !ctx.stdin_credential {
                ctx.confirm(
                    &format!(
                        "Vas a borrar la conversación con {who}: sus claves y {} mensajes \
                         recibidos. Es irreversible. ¿Continuar?",
                        found.inbox.len()
                    ),
                    yes,
                )?;
            }
            c.delete_conversation(&cred, &found.me_fingerprint, &found.peer_fingerprint)?;
            println!("Conversación con {who} borrada. No se le ha avisado.");
        }
    }
    Ok(())
}

// ---- entrada ---------------------------------------------------------------

/// Lee hasta el final. Reserva el sitio de una vez para no dejar copias.
fn read_text(from: impl Read) -> Result<Secret<String>, Error> {
    let mut bytes = Secret::new(Vec::with_capacity(MAX_INPUT));
    from.take(MAX_INPUT as u64)
        .read_to_end(bytes.expose_mut())?;
    let text = std::str::from_utf8(bytes.expose())
        .map_err(|_| Error::Policy("el texto no está en UTF-8".into()))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    Ok(Secret::new(text.trim_end_matches(['\r', '\n']).to_owned()))
}

/// Texto tecleado: termina con una línea que solo tiene un punto.
fn type_text() -> Result<Secret<String>, Error> {
    println!("Escribe el mensaje. Para terminar, una línea con solo un punto:");
    let mut text = Secret::new(String::with_capacity(MAX_INPUT));
    let mut line = Secret::new(String::with_capacity(4096));
    let mut stdin = std::io::stdin().lock();
    loop {
        line.expose_mut().clear();
        // Sin el punto final (Ctrl+C, terminal cerrada) no se envía a medias.
        if stdin.read_line(line.expose_mut())? == 0 {
            return Err(Error::Cancelled);
        }
        if line.expose().trim_end() == "." {
            break;
        }
        if text.expose().len() + line.expose().len() > MAX_INPUT {
            return Err(Error::Policy("el texto es demasiado largo".into()));
        }
        text.expose_mut().push_str(line.expose());
    }
    let len = text.expose().trim_end_matches(['\r', '\n']).len();
    text.expose_mut().truncate(len);
    Ok(text)
}

fn check_can_send(c: &Crypton, cred: &Credential, to: &Outgoing) -> Result<(), Error> {
    if !to.force && to.output.exists() {
        return Err(Error::OutputExists(to.output.display().to_string()));
    }
    let peer = c.resolve(&to.contact)?.fingerprint;
    let me = to.me().map(|m| c.resolve(m)).transpose()?;
    let own = c.identities();
    let own = own.iter().filter(|i| i.local && i.trust.is_active());
    if me.is_none() && own.count() > 1 {
        return Err(Error::Policy(
            "tienes varias identidades: indica con cuál escribes con --as".into(),
        ));
    }
    let ready = c.conversations(cred)?.list.iter().any(|x| {
        x.peer_fingerprint == peer
            && me
                .as_ref()
                .is_none_or(|m| m.fingerprint == x.me_fingerprint)
            && x.state != ConversationState::Closed
            && x.messages_left > 0
    });
    if ready {
        Ok(())
    } else {
        Err(Error::Message(
            "no tienes claves para escribir a ese contacto: pídele una tarjeta \
             (crypton message card) o espera a que responda"
                .into(),
        ))
    }
}

fn find_conversation<'a>(
    all: &'a [ConversationSummary],
    contact: &str,
    me: Option<&str>,
) -> Result<&'a ConversationSummary, Error> {
    // También las de contactos o identidades ya eliminados, por su huella.
    let is = |id: &Option<IdentitySummary>, fp: &Fingerprint, wanted: &str| {
        fp.matches_prefix(wanted)
            || id
                .as_ref()
                .is_some_and(|i| i.name.eq_ignore_ascii_case(wanted.trim()))
    };
    let mut found = all.iter().filter(|x| {
        is(&x.peer, &x.peer_fingerprint, contact)
            && me.is_none_or(|m| is(&x.me, &x.me_fingerprint, m))
    });
    match (found.next(), found.next()) {
        (Some(x), None) => Ok(x),
        (None, _) => Err(Error::Policy(format!(
            "no hay ninguna conversación con «{contact}»"
        ))),
        _ => Err(Error::Policy(format!(
            "hay varias conversaciones con «{contact}»: indica su huella, o tu identidad con --as"
        ))),
    }
}

// ---- salida ----------------------------------------------------------------

pub fn person(id: &IdentitySummary) -> String {
    format!("{} ({})", id.name, id.fingerprint.display_short())
}

fn other(x: &ConversationSummary) -> String {
    match &x.peer {
        Some(p) => person(p),
        None => format!(
            "un contacto eliminado ({})",
            x.peer_fingerprint.display_short()
        ),
    }
}

pub fn short(id: &str) -> &str {
    id.get(..ID_LEN).unwrap_or(id)
}

fn ago(unix: u64) -> String {
    let secs = now_unix().saturating_sub(unix);
    match secs {
        0..=59 => "hace un momento".into(),
        60..=3599 => format!("hace {} min", secs / 60),
        3600..=86_399 => format!("hace {} h", secs / 3600),
        _ => format!("hace {} días", secs / DAY_SECS),
    }
}

/// El texto lo elige el otro: sin esto podría mover el cursor, cambiar el
/// título o el portapapeles de la terminal, o fingir avisos de CRYPTON. Los
/// caracteres de control y los que invierten la lectura se ven como «<U+001B>»,
/// y cada línea lleva un margen.
pub(crate) fn printable(text: &str) -> Secret<String> {
    let mut out = Secret::new(String::with_capacity(text.len() * 2 + 16));
    let s = out.expose_mut();
    for (i, line) in text.split('\n').enumerate() {
        if i > 0 {
            s.push('\n');
        }
        s.push_str("  │ ");
        for c in line.strip_suffix('\r').unwrap_or(line).chars() {
            let deceives = c.is_control() && c != '\t'
                || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
            if deceives {
                s.push_str(&format!("<U+{:04X}>", c as u32));
            } else {
                s.push(c);
            }
        }
    }
    out
}

fn print_sent(what: &str, r: &MessageReport) {
    println!("{what} para {}: {}", person(&r.peer), r.output.display());
    println!(
        "Entrégale ese archivo. Mensajes que puedes enviar hasta que responda: {}",
        r.messages_left
    );
    print_warnings(&r.warnings);
}

fn print_message(m: &MessageView) {
    let from = match &m.from {
        Some(p) => person(p),
        None => format!(
            "un contacto eliminado ({})",
            m.from_fingerprint.display_short()
        ),
    };
    let id = short(&m.id);
    println!("Mensaje {id} de {from}");
    println!("Número {} · escrito {}", m.counter, ago(m.created_unix));
    if let Some(g) = &m.group {
        groups::print_info(id, g);
    }
    if !m.text.expose().is_empty() {
        println!("{}", printable(m.text.expose()).expose());
    }
    for (i, (name, len)) in m.attachments.iter().enumerate() {
        println!("Adjunto {}: {name} ({len} B)", i + 1);
    }
    if !m.attachments.is_empty() {
        println!("Para guardar uno: crypton message save-attachment {id} <número> -o <archivo>");
    }
    if m.notice.is_some() {
        println!("Trae una revocación o un cambio de identidad, todavía sin aplicar.");
        println!("Para comprobarlo y aplicarlo: crypton message apply-notice {id}");
    }
}

fn print_received(
    ctx: &Ctx,
    c: &Crypton,
    cred: &Credential,
    r: MessageReceived,
) -> Result<(), Error> {
    match r {
        MessageReceived::Card {
            peer,
            messages_left,
        } => println!(
            "Tarjeta de {}: ya puedes escribirle ({messages_left} mensajes).",
            person(&peer)
        ),
        MessageReceived::Ack {
            peer,
            acknowledged,
            missing,
        } => {
            println!("{} confirma {acknowledged} mensajes tuyos.", person(&peer));
            if missing > 0 {
                println!("Aviso: ⚠ faltan {} mensajes anteriores suyos", missing_count(missing));
            }
        }
        MessageReceived::Closed {
            peer,
            missing,
            unconfirmed,
        } => {
            println!(
                "{} ha cerrado la conversación: sus claves se han borrado.",
                person(&peer)
            );
            if missing > 0 {
                println!("Aviso: ⚠ faltan {} mensajes suyos que ya no se podrán abrir", missing_count(missing));
            }
            if unconfirmed > 0 {
                println!("Aviso: ⚠ no llegó a confirmar {unconfirmed} mensajes tuyos");
            }
        }
        MessageReceived::KeyReused { .. } => println!(
            "Es un mensaje distinto, cifrado con una clave que ya se había usado: no se puede abrir. \
             Pide que lo escriban otra vez y envía una tarjeta nueva."
        ),
        MessageReceived::AlreadyOpened { peer, ack_again } => {
            println!(
                "Este mensaje{} ya se había abierto: no se puede volver a abrir.",
                peer.map(|p| format!(" de {}", person(&p)))
                    .unwrap_or_default()
            );
            if ack_again {
                println!("Parece que no le llegó tu confirmación: irá otra vez con lo próximo que le envíes.");
            }
        }
        MessageReceived::Message {
            message,
            acknowledged,
            missing,
            warnings,
        } => {
            print_message(&message);
            if acknowledged > 0 {
                println!("Confirma {acknowledged} mensajes tuyos.");
            }
            if missing > 0 {
                println!("Aviso: ⚠ faltan {} mensajes anteriores suyos", missing_count(missing));
            }
            print_warnings(&warnings);
            offer_delete(ctx, c, cred, &message)?;
        }
    }
    Ok(())
}

/// Cuántos mensajes faltan. Los huecos más antiguos dejan de contarse.
fn missing_count(n: u64) -> String {
    if n >= crypton_api::MISSING_AT_LEAST {
        format!("al menos {n}")
    } else {
        n.to_string()
    }
}

/// Con el mensaje leído, lo normal es borrarlo. Si queda algo por hacer con él
/// o no hay nadie delante, solo se recuerda cómo.
fn offer_delete(ctx: &Ctx, c: &Crypton, cred: &Credential, m: &MessageView) -> Result<(), Error> {
    let id = short(&m.id);
    // Sin el mensaje no se podría adoptar su lista.
    let group = m
        .group
        .as_ref()
        .is_some_and(|g| g.status != GroupStatus::Same);
    let pending = !m.attachments.is_empty() || m.notice.is_some() || group;
    if !pending && !ctx.stdin_credential && std::io::stdin().is_terminal() {
        print!("¿Borrarlo ya? Si no, queda sellado en tu almacén. [S/n] ");
        std::io::stdout().flush()?;
        let mut answer = String::new();
        // Fin de la entrada no es un sí: borrar no tiene vuelta atrás.
        let read = std::io::stdin().lock().read_line(&mut answer)?;
        let yes = matches!(
            answer.trim().to_lowercase().as_str(),
            "" | "s" | "si" | "sí" | "y" | "yes"
        );
        if read > 0 && yes {
            c.close_message(cred, &m.id)?;
            println!("Borrado del almacén. El texto sigue en esta ventana: ciérrala o límpiala.");
            return Ok(());
        }
    }
    println!("Sigue sellado en tu almacén. Para borrarlo: crypton message delete {id}");
    Ok(())
}

fn print_conversation(x: &ConversationSummary) {
    let state = match x.state {
        ConversationState::Started => "iniciada",
        ConversationState::Established => "establecida",
        ConversationState::Closed => "cerrada",
    };
    let me =
        x.me.as_ref()
            .map_or_else(|| x.me_fingerprint.display_short(), |i| i.name.clone());
    println!("{} — {state}, como {me}", other(x));
    if x.state != ConversationState::Closed {
        println!(
            "  puedes enviarle {} mensajes · recibidos sin confirmar: {}",
            x.messages_left, x.owed_acks
        );
    }
    for m in &x.inbox {
        println!(
            "  recibido {}  n.º {} · {}{}",
            short(&m.id),
            m.counter,
            ago(m.received_unix),
            if m.kept { " · conservado" } else { "" }
        );
    }
    for m in &x.pending {
        println!(
            "  enviado  {}  n.º {} · {} · sin confirmar",
            short(&m.id),
            m.counter,
            ago(m.created_unix)
        );
    }
}

fn print_applied(done: &NoticeApplied) {
    match done {
        NoticeApplied::Revoked(r) => {
            let id = &r.identity;
            println!("Revocación aplicada: {} → {}", person(id), id.trust);
            print_distrusted(&r.distrusted);
        }
        NoticeApplied::RevocationList(r) => print_revocation_list(r),
        NoticeApplied::IdentityChange(i) => {
            if let Some(old) = &i.replaced {
                println!("Identidad anterior: {} → {}", person(old), old.trust);
            }
            println!("Identidad nueva: {}", person(&i.contact));
            println!("Para seguir conversando hace falta una tarjeta nueva de cada uno.");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn received_text_cannot_control_the_terminal() {
        let shown = printable("hola\r\n\u{1b}[2J\u{7}ñ\tfin\u{202e}\u{9b}");
        assert_eq!(
            shown.expose(),
            "  │ hola\n  │ <U+001B>[2J<U+0007>ñ\tfin<U+202E><U+009B>"
        );
        // Un retorno de carro suelto borraría lo ya escrito en la línea.
        assert_eq!(printable("a\rb").expose(), "  │ a<U+000D>b");
    }

    #[test]
    fn text_input() {
        let read = |b: &[u8]| read_text(b).map(|s| s.expose().clone());
        assert_eq!(
            read("\u{feff}uno\r\ndos\r\n".as_bytes()).unwrap(),
            "uno\r\ndos"
        );
        assert!(read(&[0xff, 0xfe, b'a', 0]).is_err());
        // Pasa del límite: se lee lo justo para que el protocolo lo rechace.
        let long = vec![b'a'; MAX_INPUT + 10];
        assert!(read(&long).unwrap().len() > 1024 * 1024);
    }

    #[test]
    fn short_ids() {
        assert_eq!(short(&"a".repeat(64)).len(), ID_LEN);
        const { assert!(ID_LEN >= Fingerprint::MIN_PREFIX_HEX) };
    }
}
