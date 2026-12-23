//! Lo que solo se ve comparando dos momentos de la misma sesión.

use std::time::Instant;

/// Diferencia que se admite entre el reloj del equipo y el tiempo transcurrido
/// (ajustes automáticos de hora).
const CLOCK_MARGIN_SECS: u64 = 2 * 60;

/// Cambios sospechosos desde que se abrió la sesión.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Trend {
    /// Cuánto se ha atrasado el reloj del equipo.
    pub clock_back_secs: u64,
    /// El registro de eventos, que solo crece, se ha acortado.
    pub log_shrunk: bool,
}

/// Recuerda la observación anterior. No lee nada por su cuenta.
#[derive(Debug, Clone)]
pub struct Monitor {
    at: Instant,
    clock: u64,
    log_bytes: u64,
    trend: Trend,
}

impl Monitor {
    pub fn new(at: Instant, clock: u64) -> Self {
        Self {
            at,
            clock,
            log_bytes: 0,
            trend: Trend::default(),
        }
    }

    /// Anota la hora del equipo y el tamaño del registro (`None` si ahora no
    /// se puede leer).
    pub fn observe(&mut self, at: Instant, clock: u64, log_bytes: Option<u64>) -> Trend {
        let expected = self
            .clock
            .saturating_add(at.saturating_duration_since(self.at).as_secs());
        let back = expected.saturating_sub(clock);
        if back > CLOCK_MARGIN_SECS {
            self.trend.clock_back_secs += back;
        } else {
            // Corregir la hora hacia delante retira el aviso.
            let ahead = clock.saturating_sub(expected);
            self.trend.clock_back_secs = self.trend.clock_back_secs.saturating_sub(ahead);
            if self.trend.clock_back_secs <= CLOCK_MARGIN_SECS {
                self.trend.clock_back_secs = 0;
            }
        }
        self.at = at;
        self.clock = clock;
        if let Some(n) = log_bytes {
            // No se retira: que vuelva a crecer no devuelve lo borrado.
            self.trend.log_shrunk |= n < self.log_bytes;
            self.log_bytes = n;
        }
        self.trend
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn clock_going_back_is_noticed() {
        let t0 = Instant::now();
        let mut m = Monitor::new(t0, 10_000);
        let min = Duration::from_secs(60);
        // Marcha normal, ajuste pequeño y suspensión del equipo.
        assert_eq!(m.observe(t0 + min, 10_060, None), Trend::default());
        assert_eq!(m.observe(t0 + 2 * min, 10_090, None), Trend::default());
        assert_eq!(m.observe(t0 + 3 * min, 50_000, None), Trend::default());
        // Una hora atrás: se avisa hasta que se corrige.
        let t = m.observe(t0 + 4 * min, 50_060 - 3600, None);
        assert_eq!(t.clock_back_secs, 3600);
        let t = m.observe(t0 + 5 * min, 50_120 - 3600, None);
        assert_eq!(t.clock_back_secs, 3600);
        assert_eq!(m.observe(t0 + 6 * min, 50_180, None), Trend::default());
    }

    #[test]
    fn a_shrinking_log_is_noticed_for_the_whole_session() {
        let t = Instant::now();
        let mut m = Monitor::new(t, 0);
        assert!(!m.observe(t, 0, Some(500)).log_shrunk);
        assert!(!m.observe(t, 0, None).log_shrunk, "sin leer no se juzga");
        assert!(!m.observe(t, 0, Some(600)).log_shrunk);
        assert!(m.observe(t, 0, Some(0)).log_shrunk);
        assert!(m.observe(t, 0, Some(900)).log_shrunk);
    }
}
