//! Secretos que duran toda la sesión, en memoria que el sistema no copia al disco.

use std::fmt;

use zeroize::Zeroize;

/// Bytes en páginas propias y bloqueadas: el sistema no las lleva al archivo de
/// paginación (en Linux, tampoco a los volcados) y se borran al soltarse. No
/// protege de la hibernación, que copia la memoria entera.
pub struct LockedBytes {
    /// Con sitio de sobra para que las páginas usadas no las comparta nadie: al
    /// desbloquearlas no se desbloquea el secreto de otro.
    buf: Vec<u8>,
    start: usize,
    /// Bytes bloqueados: un número entero de páginas.
    span: usize,
    len: usize,
    locked: bool,
}

impl LockedBytes {
    pub fn copy_of(data: &[u8]) -> Self {
        let page = system::page_size();
        let span = data.len().max(1).next_multiple_of(page);
        let mut buf = vec![0u8; span + page];
        let start = buf.as_ptr().align_offset(page);
        let pages = &mut buf[start..start + span];
        // Antes de copiar: el secreto nunca está en memoria sin bloquear.
        let locked = system::lock(pages);
        pages[..data.len()].copy_from_slice(data);
        Self {
            buf,
            start,
            span,
            len: data.len(),
            locked,
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf[self.start..self.start + self.len]
    }

    /// `false` si el sistema no lo permitió (en Linux hay un límite por usuario).
    pub fn is_locked(&self) -> bool {
        self.locked
    }
}

impl Drop for LockedBytes {
    fn drop(&mut self) {
        let pages = &mut self.buf[self.start..self.start + self.span];
        pages.zeroize();
        if self.locked {
            system::unlock(pages);
        }
    }
}

impl fmt::Debug for LockedBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LockedBytes([REDACTED])")
    }
}

#[cfg(windows)]
mod system {
    use windows_sys::Win32::System::Memory::{VirtualLock, VirtualUnlock};

    /// La de x86-64 y ARM64.
    pub fn page_size() -> usize {
        4096
    }

    pub fn lock(pages: &mut [u8]) -> bool {
        // SAFETY: `pages` es memoria propia y viva; bloquearla no la modifica.
        unsafe { VirtualLock(pages.as_ptr().cast(), pages.len()) != 0 }
    }

    pub fn unlock(pages: &mut [u8]) {
        // SAFETY: `pages` es memoria propia y viva que bloqueó `lock`.
        unsafe { VirtualUnlock(pages.as_ptr().cast(), pages.len()) };
    }
}

#[cfg(target_os = "linux")]
mod system {
    use rustix::mm::{madvise, mlock, munlock, Advice};

    pub fn page_size() -> usize {
        rustix::param::page_size()
    }

    pub fn lock(pages: &mut [u8]) -> bool {
        // SAFETY: páginas enteras, propias y vivas; el consejo no toca su contenido.
        let _ = unsafe {
            madvise(
                pages.as_mut_ptr().cast(),
                pages.len(),
                Advice::LinuxDontDump,
            )
        };
        // SAFETY: páginas enteras, propias y vivas; bloquearlas no las modifica.
        unsafe { mlock(pages.as_mut_ptr().cast(), pages.len()).is_ok() }
    }

    pub fn unlock(pages: &mut [u8]) {
        // SAFETY: páginas enteras, propias y vivas que bloqueó `lock`.
        let _ = unsafe { munlock(pages.as_mut_ptr().cast(), pages.len()) };
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod system {
    pub fn page_size() -> usize {
        4096
    }

    pub fn lock(_: &mut [u8]) -> bool {
        false
    }

    pub fn unlock(_: &mut [u8]) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_the_bytes_and_locks_whole_pages_of_its_own() {
        let page = system::page_size();
        for len in [0, 1, 32, page, page + 1] {
            let data: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let l = LockedBytes::copy_of(&data);
            assert_eq!(l.as_slice(), data);
            let start = l.as_slice().as_ptr() as usize;
            assert_eq!(start % page, 0);
            assert_eq!(l.span % page, 0);
            assert!(l.span >= len.max(1) && l.start + l.span <= l.buf.len());
            #[cfg(windows)]
            assert!(l.is_locked());
        }
    }

    #[test]
    fn debug_never_reveals_value() {
        let l = LockedBytes::copy_of(b"secreta");
        assert_eq!(format!("{l:?}"), "LockedBytes([REDACTED])");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn the_system_counts_it_as_locked() {
        let l = LockedBytes::copy_of(b"secreta");
        if l.is_locked() {
            let status = std::fs::read_to_string("/proc/self/status").unwrap();
            let line = status.lines().find(|s| s.starts_with("VmLck")).unwrap();
            assert!(!line.contains(" 0 kB"), "{line}");
        }
    }
}
