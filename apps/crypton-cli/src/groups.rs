//! Órdenes `crypton message group` (ADR-0022).

use std::path::{Path, PathBuf};

use clap::Subcommand;
use crypton_api::{
    Credential, Crypton, Error, GroupEdit, GroupInfo, GroupPerson, GroupReport, GroupStatus,
    GroupSummary, MessageDraft,
};

use crate::messages::{message_text, person, short, TextInput};
use crate::print_warnings;

#[derive(Subcommand, Debug)]
pub enum GroupCmd {
    /// Crea un grupo aquí. Los demás lo conocen al recibir el primer mensaje.
    Create {
        name: String,
        /// Miembro: nombre o prefijo de huella. Repetible.
        #[arg(long = "with", value_name = "CONTACTO", required = true)]
        members: Vec<String>,
        /// Identidad propia con la que escribes, si tienes varias.
        #[arg(long = "as", value_name = "IDENTIDAD")]
        me: Option<String>,
    },
    /// Lista tus grupos y a quién puedes escribir de cada uno.
    List,
    /// Cambia el nombre o los miembros, solo aquí. Los demás lo ven en tu
    /// siguiente mensaje y deciden si hacen lo mismo.
    Edit {
        group: String,
        #[arg(long, value_name = "NOMBRE")]
        rename: Option<String>,
        /// Añade a un contacto. Repetible.
        #[arg(long, value_name = "CONTACTO")]
        add: Vec<String>,
        /// Saca a un miembro: dejarás de enviarle. Repetible.
        #[arg(long, value_name = "MIEMBRO")]
        remove: Vec<String>,
    },
    /// Adopta el nombre y los miembros que dice un mensaje recibido.
    Adopt {
        /// Identificador del mensaje.
        id: String,
    },
    /// Escribe al grupo: crea un archivo distinto para cada miembro.
    Send {
        group: String,
        /// Carpeta, que ya debe existir, para los archivos.
        #[arg(short = 'd', long, value_name = "CARPETA")]
        dir: PathBuf,
        #[command(flatten)]
        input: TextInput,
    },
    /// Crea una tarjeta para cada miembro, para que puedan escribirte.
    Cards {
        group: String,
        #[arg(short = 'd', long, value_name = "CARPETA")]
        dir: PathBuf,
    },
    /// Olvida un grupo aquí. No avisa a nadie ni borra las conversaciones.
    Delete { group: String },
}

pub fn run(c: &Crypton, cred: &Credential, cmd: GroupCmd) -> Result<(), Error> {
    match cmd {
        GroupCmd::Create { name, members, me } => {
            let g = c.create_group(cred, me.as_deref(), &name, &members)?;
            print_group(&g);
        }
        GroupCmd::List => {
            let all = c.groups(cred)?;
            if all.is_empty() {
                println!("(sin grupos)");
            }
            all.iter().for_each(print_group);
        }
        GroupCmd::Edit {
            group,
            rename,
            add,
            remove,
        } => {
            if rename.is_none() && add.is_empty() && remove.is_empty() {
                return Err(Error::Policy(
                    "indica qué cambiar: --rename, --add o --remove".into(),
                ));
            }
            let edit = GroupEdit {
                name: rename,
                add,
                remove,
            };
            print_group(&c.edit_group(cred, &group, &edit)?);
            println!("El cambio es solo tuyo: los demás lo verán en tu siguiente mensaje.");
        }
        GroupCmd::Adopt { id } => print_group(&c.adopt_group(cred, &id)?),
        GroupCmd::Send { group, dir, input } => {
            check_ready(c, cred, &group, &dir)?;
            let draft = MessageDraft {
                text: message_text(&input, || Ok(()))?,
                attachments: input.attach.clone(),
            };
            let r = c.send_group_message(cred, &group, draft, &dir)?;
            print_report("Mensaje", &r);
            input.remind();
        }
        GroupCmd::Cards { group, dir } => {
            let r = c.create_group_cards(cred, &group, &dir)?;
            print_report("Tarjeta", &r);
        }
        GroupCmd::Delete { group } => {
            c.delete_group(cred, &group)?;
            println!("Grupo olvidado aquí. Los demás pueden seguir enviándote mensajes.");
        }
    }
    Ok(())
}

/// Antes de que nadie escriba un texto que no se podría enviar. El núcleo lo
/// vuelve a comprobar.
fn check_ready(c: &Crypton, cred: &Credential, group: &str, dir: &Path) -> Result<(), Error> {
    if !dir.is_dir() {
        return Err(Error::Policy(format!(
            "la carpeta no existe: {}",
            dir.display()
        )));
    }
    let wanted = group.trim().to_lowercase();
    let all = c.groups(cred)?;
    let Some(g) = all.iter().find(|g| g.name.to_lowercase() == wanted) else {
        return Ok(());
    };
    let blocked: Vec<_> = g
        .members
        .iter()
        .filter(|m| m.messages_left == 0)
        .map(|m| who(&m.person))
        .collect();
    if blocked.is_empty() {
        return Ok(());
    }
    Err(Error::Message(format!(
        "ahora no puedes escribir a {}: pídele una tarjeta o su nueva identidad, o quítalo del grupo",
        blocked.join(", ")
    )))
}

fn who(p: &GroupPerson) -> String {
    p.identity.as_ref().map_or_else(
        || format!("alguien que no conoces ({})", p.fingerprint.display_short()),
        person,
    )
}

fn print_group(g: &GroupSummary) {
    println!(
        "{} ({}) — como {}",
        g.name,
        short(&g.id),
        g.me.identity
            .as_ref()
            .map_or_else(|| g.me.fingerprint.display_short(), |i| i.name.clone())
    );
    for m in &g.members {
        let note = match (&m.person.identity, m.messages_left) {
            (None, _) => "importa su documento de identidad".to_owned(),
            (Some(i), _) if !i.trust.is_active() => i.trust.to_string(),
            (_, 0) => "necesitas una tarjeta suya".to_owned(),
            (_, n) => format!("puedes enviarle {n}"),
        };
        println!("  {} · {note}", who(&m.person));
    }
}

fn print_report(what: &str, r: &GroupReport) {
    for s in &r.sent {
        println!("{what} para {}: {}", person(&s.peer), s.output.display());
    }
    println!("Entrega a cada uno el suyo: los demás no pueden abrirlo.");
    if let Some(code) = &r.code {
        println!("Código del mensaje: {}", spaced(code));
    }
    for (name, why) in &r.failed {
        println!("Aviso: ⚠ sin archivo para {name}: {why}");
    }
    print_warnings(&r.warnings);
}

/// En grupos de 8, para compararlo sin perderse.
fn spaced(code: &str) -> String {
    let groups: Vec<_> = code
        .as_bytes()
        .chunks(8)
        .map(String::from_utf8_lossy)
        .collect();
    groups.join(" ")
}

/// El grupo de un mensaje recibido.
pub fn print_info(message: &str, g: &GroupInfo) {
    println!("Enviado al grupo «{}»:", g.name);
    for p in &g.members {
        println!("  {}", who(p));
    }
    println!("Código del mensaje: {}", spaced(&g.code));
    println!("Si a otro miembro le sale otro código, no habéis recibido lo mismo.");
    let list = |people: &[GroupPerson]| people.iter().map(who).collect::<Vec<_>>().join(", ");
    match &g.status {
        GroupStatus::Same => return,
        GroupStatus::New => println!("Todavía no tienes este grupo."),
        GroupStatus::Differs {
            name_here,
            extra,
            missing,
            outsider,
        } => {
            println!("Aviso: ⚠ no coincide con tu grupo");
            if *outsider {
                println!("  quien escribe NO está en tu lista");
            }
            if let Some(n) = name_here {
                println!("  aquí se llama «{n}»");
            }
            if !extra.is_empty() {
                println!("  lo reciben y no están en tu lista: {}", list(extra));
            }
            if !missing.is_empty() {
                println!("  están en tu lista y no lo reciben: {}", list(missing));
            }
        }
    }
    println!("Para adoptar esta lista: crypton message group adopt {message}");
}
