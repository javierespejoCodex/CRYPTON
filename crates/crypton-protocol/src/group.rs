//! Lo que un mensaje dice de su grupo (ADR-0022).
//!
//! No hay estado común: cada copia lleva la lista completa de miembros, dentro
//! de lo que firma el remitente, y cada uno decide si la adopta.

use crypton_crypto::hash::sha256;
use crypton_crypto::rng;
use crypton_types::Fingerprint;

use crate::wire::Reader;
use crate::{Attachment, ProtocolError, Result};
use crypton_types::deceives;

/// Miembros de un grupo, contando a quien escribe.
pub const MAX_GROUP_MEMBERS: usize = 16;
/// Nombre de un grupo, en bytes UTF-8.
pub const MAX_GROUP_NAME_LEN: usize = 64;
const DOMAIN: &[u8] = b"CRYPTON/MSG/0.1/group";

/// Grupo al que se envía un mensaje. Es igual en todas sus copias.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupHeader {
    id: [u8; 16],
    /// Distinto en cada envío: el código no permite adivinar el texto.
    send: [u8; 16],
    name: String,
    members: Vec<Fingerprint>,
}

impl GroupHeader {
    /// `members` incluye a quien escribe; se ordenan aquí.
    pub fn new(id: [u8; 16], name: &str, members: Vec<Fingerprint>) -> Result<Self> {
        Self::with_send(id, rng::random_array()?, name, members)
    }

    /// Con el identificador de envío fijo: para los vectores de prueba.
    pub fn with_send(
        id: [u8; 16],
        send: [u8; 16],
        name: &str,
        mut members: Vec<Fingerprint>,
    ) -> Result<Self> {
        check_group_name(name)?;
        members.sort();
        let group = Self {
            id,
            send,
            name: name.to_owned(),
            members,
        };
        group.check_members()?;
        Ok(group)
    }

    pub fn id(&self) -> &[u8; 16] {
        &self.id
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Ordenados por huella, con quien escribe incluido.
    pub fn members(&self) -> &[Fingerprint] {
        &self.members
    }

    fn check_members(&self) -> Result<()> {
        if !(2..=MAX_GROUP_MEMBERS).contains(&self.members.len()) {
            return Err(ProtocolError::Content(
                "un grupo tiene entre 2 y 16 miembros",
            ));
        }
        if self.members.windows(2).any(|w| w[0] >= w[1]) {
            return Err(ProtocolError::Malformed("miembros repetidos o sin ordenar"));
        }
        Ok(())
    }

    /// Las dos partes del mensaje tienen que figurar en la lista.
    pub(crate) fn check_parties(&self, from: &Fingerprint, to: &Fingerprint) -> Result<()> {
        if from == to || !self.members.contains(from) || !self.members.contains(to) {
            return Err(ProtocolError::Malformed("la lista de miembros no cuadra"));
        }
        Ok(())
    }

    pub(crate) fn encoded_len(&self) -> usize {
        16 + 16 + 1 + self.name.len() + 1 + Fingerprint::LEN * self.members.len()
    }

    pub(crate) fn encode(&self, b: &mut Vec<u8>) {
        b.extend_from_slice(&self.id);
        b.extend_from_slice(&self.send);
        b.push(self.name.len() as u8);
        b.extend_from_slice(self.name.as_bytes());
        b.push(self.members.len() as u8);
        for m in &self.members {
            b.extend_from_slice(m.as_bytes());
        }
    }

    pub(crate) fn parse(r: &mut Reader<'_>) -> Result<Self> {
        let (id, send) = (r.array()?, r.array()?);
        let n = usize::from(r.u8()?);
        let name = core::str::from_utf8(r.take(n)?)
            .map_err(|_| ProtocolError::Malformed("nombre de grupo no UTF-8"))?
            .to_owned();
        check_group_name(&name)?;
        let n = usize::from(r.u8()?);
        if n > MAX_GROUP_MEMBERS {
            return Err(ProtocolError::Malformed("demasiados miembros"));
        }
        let members = (0..n).map(|_| r.fingerprint()).collect::<Result<_>>()?;
        let group = Self {
            id,
            send,
            name,
            members,
        };
        group.check_members()?;
        Ok(group)
    }

    /// Resumen de lo que tiene que ser igual en todas las copias. Si dos
    /// miembros obtienen códigos distintos, no han recibido lo mismo.
    pub fn code(&self, text: &str, attachments: &[Attachment]) -> [u8; 32] {
        let mut b = DOMAIN.to_vec();
        self.encode(&mut b);
        b.extend_from_slice(&sha256(text.as_bytes()));
        b.push(attachments.len() as u8);
        for a in attachments {
            b.extend_from_slice(&sha256(a.name().as_bytes()));
            b.extend_from_slice(&sha256(a.data.expose()));
        }
        sha256(&b)
    }
}

/// Identificador de un grupo nuevo.
pub fn new_group_id() -> Result<[u8; 16]> {
    Ok(rng::random_array()?)
}

/// El nombre lo elige otro y se enseña: sin caracteres que lo disfracen.
pub fn check_group_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > MAX_GROUP_NAME_LEN
        || name.trim() != name
        || name.chars().any(deceives)
    {
        return Err(ProtocolError::Content("nombre de grupo no válido"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn members(n: usize) -> Vec<Fingerprint> {
        (0..n)
            .map(|i| Fingerprint::from_bytes([i as u8; 32]))
            .collect()
    }

    fn parse(group: &GroupHeader) -> Result<GroupHeader> {
        let mut b = vec![];
        group.encode(&mut b);
        GroupHeader::parse(&mut Reader::new(&b))
    }

    #[test]
    fn the_largest_group_is_accepted() {
        let name = "n".repeat(MAX_GROUP_NAME_LEN);
        let mut group = GroupHeader::new([7; 16], &name, members(MAX_GROUP_MEMBERS)).unwrap();
        assert_eq!(parse(&group).unwrap(), group);
        assert_eq!(group.id(), &[7; 16]);

        // Con más se rechaza antes de leer la lista.
        group.members = members(MAX_GROUP_MEMBERS + 1);
        assert_eq!(
            parse(&group).unwrap_err(),
            ProtocolError::Malformed("demasiados miembros")
        );
        assert!(check_group_name(&"n".repeat(MAX_GROUP_NAME_LEN + 1)).is_err());
    }

    #[test]
    fn every_new_group_has_its_own_id() {
        assert_ne!(new_group_id().unwrap(), new_group_id().unwrap());
    }
}
