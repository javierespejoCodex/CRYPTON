//! Lectura y escritura de campos en *big-endian*.

use crypton_types::Fingerprint;

use crate::{ProtocolError, Result, VERSION};

pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self(data)
    }

    /// Marca y versión con las que empieza cada estructura.
    pub fn start(&mut self, magic: &[u8; 4]) -> Result<()> {
        if self.take(4)? != magic {
            return Err(ProtocolError::Malformed("no es lo que se esperaba"));
        }
        let v: [u8; 2] = self.array()?;
        if v != VERSION {
            return Err(ProtocolError::UnsupportedVersion(v[0], v[1]));
        }
        Ok(())
    }

    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.0.len() {
            return Err(ProtocolError::Malformed("está incompleto"));
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?
            .try_into()
            .map_err(|_| ProtocolError::Malformed("está incompleto"))
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }

    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    pub fn fingerprint(&mut self) -> Result<Fingerprint> {
        Ok(Fingerprint::from_bytes(self.array()?))
    }

    pub fn rest(self) -> &'a [u8] {
        self.0
    }
}
