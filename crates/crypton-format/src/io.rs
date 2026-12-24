//! Lectura por bloques con anticipación de fin de archivo y escritura con resumen.

use std::io::{self, Read, Write};

use crypton_crypto::hash::Sha256Stream;
use zeroize::Zeroize;

/// Lee bloques de tamaño fijo y sabe si cada bloque es el último, mirando un
/// byte por delante. El búfer se borra al destruirse.
pub(crate) struct ChunkReader<R> {
    inner: R,
    size: usize,
    buf: Vec<u8>,
    carry: Option<u8>,
}

impl<R: Read> ChunkReader<R> {
    pub(crate) fn new(inner: R, size: usize) -> Self {
        Self {
            inner,
            size,
            buf: Vec::with_capacity(size),
            carry: None,
        }
    }

    /// Devuelve el siguiente bloque (hasta `size` bytes) y si es el último.
    /// Tras devolver el último no debe volver a llamarse.
    pub(crate) fn next_chunk(&mut self) -> io::Result<(&[u8], bool)> {
        self.buf.zeroize();
        self.buf.clear();
        if let Some(b) = self.carry.take() {
            self.buf.push(b);
        }
        fill(&mut self.inner, &mut self.buf, self.size)?;
        if self.buf.len() < self.size {
            return Ok((&self.buf, true));
        }
        let mut one = [0u8; 1];
        loop {
            match self.inner.read(&mut one) {
                Ok(0) => return Ok((&self.buf, true)),
                Ok(_) => {
                    self.carry = Some(one[0]);
                    return Ok((&self.buf, false));
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }
}

impl<R> Drop for ChunkReader<R> {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

fn fill<R: Read>(r: &mut R, buf: &mut Vec<u8>, target: usize) -> io::Result<()> {
    let mut filled = buf.len();
    buf.resize(target, 0);
    while filled < target {
        match r.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                buf.truncate(filled);
                return Err(e);
            }
        }
    }
    buf.truncate(filled);
    Ok(())
}

/// Lector que retiene los últimos `tail_len` bytes del flujo: lo que expone
/// termina justo antes de ellos. Sirve para leer los bloques sin consumir la
/// firma final, cuya posición solo se conoce al llegar al fin del archivo.
pub(crate) struct TailReader<R> {
    inner: R,
    tail_len: usize,
    held: Vec<u8>,
    eof: bool,
}

impl<R: Read> TailReader<R> {
    pub(crate) fn new(inner: R, tail_len: usize) -> Self {
        Self {
            inner,
            tail_len,
            held: Vec::new(),
            eof: false,
        }
    }

    /// Bytes retenidos al final. Solo es la cola completa si se leyó hasta el
    /// fin; puede ser más corta si el flujo era más corto que la cola.
    pub(crate) fn into_tail(self) -> Vec<u8> {
        self.held
    }
}

impl<R: Read> Read for TailReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if self.held.len() > self.tail_len {
                let n = out.len().min(self.held.len() - self.tail_len);
                out[..n].copy_from_slice(&self.held[..n]);
                self.held.drain(..n);
                return Ok(n);
            }
            if self.eof {
                return Ok(0);
            }
            let mut tmp = [0u8; 8192];
            match self.inner.read(&mut tmp) {
                Ok(0) => self.eof = true,
                Ok(n) => self.held.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }
}

/// Escritor que calcula el SHA-256 y la longitud de lo escrito.
pub(crate) struct DigestWriter<W> {
    inner: W,
    hash: Sha256Stream,
    len: u64,
}

impl<W: Write> DigestWriter<W> {
    pub(crate) fn new(inner: W) -> Self {
        Self {
            inner,
            hash: Sha256Stream::new(),
            len: 0,
        }
    }

    pub(crate) fn finish(mut self) -> io::Result<([u8; 32], u64)> {
        self.inner.flush()?;
        Ok((self.hash.finalize(), self.len))
    }
}

impl<W: Write> Write for DigestWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(data)?;
        self.hash.update(&data[..n]);
        self.len += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunks(data: &[u8], size: usize) -> Vec<(Vec<u8>, bool)> {
        let mut r = ChunkReader::new(data, size);
        let mut out = vec![];
        loop {
            let (c, last) = r.next_chunk().unwrap();
            out.push((c.to_vec(), last));
            if last {
                return out;
            }
        }
    }

    #[test]
    fn tail_reader_holds_back_the_tail() {
        let data: Vec<u8> = (0..20_000u32).map(|i| i as u8).collect();
        let mut t = TailReader::new(&data[..], 80);
        let mut body = vec![];
        t.read_to_end(&mut body).unwrap();
        assert_eq!(body, &data[..data.len() - 80]);
        assert_eq!(t.into_tail(), &data[data.len() - 80..]);

        let mut t = TailReader::new(&b"corto"[..], 80);
        let mut body = vec![];
        t.read_to_end(&mut body).unwrap();
        assert!(body.is_empty());
        assert_eq!(t.into_tail(), b"corto");

        let mut t = TailReader::new(&b"abc"[..], 0);
        let mut body = vec![];
        t.read_to_end(&mut body).unwrap();
        assert_eq!(body, b"abc");
    }

    #[test]
    fn last_chunk_detection() {
        assert_eq!(chunks(b"", 4), vec![(vec![], true)]);
        assert_eq!(chunks(b"abcd", 4), vec![(b"abcd".to_vec(), true)]);
        assert_eq!(
            chunks(b"abcdef", 4),
            vec![(b"abcd".to_vec(), false), (b"ef".to_vec(), true)]
        );
        assert_eq!(
            chunks(b"abcdefgh", 4),
            vec![(b"abcd".to_vec(), false), (b"efgh".to_vec(), true)]
        );
    }

    /// Lector que da, en orden, trozos y errores; después, fin de archivo.
    struct Script(Vec<std::result::Result<&'static [u8], io::ErrorKind>>);

    impl Read for Script {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if self.0.is_empty() {
                return Ok(0);
            }
            match self.0.remove(0) {
                Ok(b) => {
                    out[..b.len()].copy_from_slice(b);
                    Ok(b.len())
                }
                Err(k) => Err(k.into()),
            }
        }
    }

    /// Una interrupción se reintenta; cualquier otro error llega a quien lee, y
    /// nunca pasa por ser el final del archivo.
    #[test]
    fn interruptions_are_retried_and_errors_are_reported() {
        use io::ErrorKind::{Interrupted, TimedOut};
        let first = |script| {
            ChunkReader::new(Script(script), 4)
                .next_chunk()
                .map(|(c, last)| (c.to_vec(), last))
        };
        // Al llenar el bloque y al mirar si hay más.
        assert_eq!(
            first(vec![
                Err(Interrupted),
                Ok(b"ab"),
                Err(Interrupted),
                Ok(b"cd"),
                Err(Interrupted),
                Ok(b"e"),
            ])
            .unwrap(),
            (b"abcd".to_vec(), false)
        );
        for script in [
            vec![Ok(&b"ab"[..]), Err(TimedOut)],
            vec![Ok(&b"abcd"[..]), Err(TimedOut)],
        ] {
            assert_eq!(first(script).unwrap_err().kind(), TimedOut);
        }

        let tail = |script| {
            let mut t = TailReader::new(Script(script), 2);
            let mut out = [0; 8];
            t.read(&mut out).map(|n| out[..n].to_vec())
        };
        assert_eq!(tail(vec![Err(Interrupted), Ok(b"abcd")]).unwrap(), b"ab");
        assert_eq!(
            tail(vec![Err(TimedOut), Ok(b"abcd")]).unwrap_err().kind(),
            TimedOut
        );
    }

    /// El resumen y la longitud son los de lo que se escribió de verdad, aunque
    /// el destino acepte menos de lo que se le da.
    #[test]
    fn digest_covers_exactly_what_was_written() {
        struct Slow<'a>(&'a mut Vec<u8>, &'a mut usize);
        impl Write for Slow<'_> {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                let n = data.len().min(3);
                self.0.extend_from_slice(&data[..n]);
                Ok(n)
            }
            fn flush(&mut self) -> io::Result<()> {
                *self.1 += 1;
                Ok(())
            }
        }
        let (mut out, mut flushes) = (vec![], 0);
        let mut w = DigestWriter::new(Slow(&mut out, &mut flushes));
        w.write_all(b"hola ").unwrap();
        w.flush().unwrap();
        w.write_all(b"mundo").unwrap();
        let (sha, len) = w.finish().unwrap();
        assert_eq!((out.as_slice(), len, flushes), (&b"hola mundo"[..], 10, 2));
        assert_eq!(sha, crypton_crypto::hash::sha256(b"hola mundo"));
    }
}
