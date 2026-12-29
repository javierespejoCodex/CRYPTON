//! Aviso antes del bloqueo por inactividad: al bloquearse se pierde lo que se
//! estaba escribiendo. El aviso no alarga la sesión; solo lo hace la actividad.

use crypton_api::{now_unix, SessionState};
use eframe::egui::{self, UserAttentionType, ViewportCommand};

use super::CryptonApp;
use crate::i18n::{tr, trf};
use crate::logic;
use crate::theme::{self, Level};

/// Segundos antes del bloqueo.
const BEFORE: u64 = 30;

impl CryptonApp {
    pub(super) fn seconds_to_lock(&self, now: u64) -> Option<u64> {
        let SessionState::Active { last_activity, .. } = self.session.state() else {
            return None;
        };
        let timeout = self.session.inactivity_timeout();
        Some(logic::seconds_to_autolock(timeout, last_activity, now))
    }

    /// También con la ventana minimizada: hace parpadear su botón en la barra de
    /// tareas, una vez por aviso.
    pub(super) fn call_before_lock(&mut self, ctx: &egui::Context) {
        let soon = self
            .seconds_to_lock(now_unix())
            .is_some_and(|n| n <= BEFORE);
        if soon != std::mem::replace(&mut self.lock_soon, soon) {
            let kind = if soon {
                UserAttentionType::Informational
            } else {
                UserAttentionType::Reset
            };
            ctx.send_viewport_cmd(ViewportCommand::RequestUserAttention(kind));
        }
    }

    pub(super) fn lock_warning(&self, ctx: &egui::Context) {
        let Some(left) = self.seconds_to_lock(now_unix()).filter(|n| *n <= BEFORE) else {
            return;
        };
        egui::Area::new(egui::Id::unique("crypton-lock-warning"))
            .order(egui::Order::Tooltip)
            .anchor(egui::Align2::CENTER_TOP, [0.0, 48.0])
            .interactable(false)
            .show(ctx, |ui| {
                let width = 460.0_f32.min(ctx.content_rect().width() - 40.0);
                egui::Frame::popup(ui.style()).show(ui, |ui| {
                    ui.set_width(width);
                    let text = trf("La sesión se bloquea en {} s.", &[&left]);
                    theme::notice(ui, Level::Warn, text);
                    if self.unsaved_text() {
                        ui.label(tr("Se perderá lo que estás escribiendo."));
                    }
                    ui.label(tr("Para seguir, mueve el ratón o pulsa una tecla."));
                });
            });
    }

    fn unsaved_text(&self) -> bool {
        !self.mail.text.is_empty()
            || self
                .enc
                .note
                .as_ref()
                .is_some_and(|n| !n.expose().is_empty())
    }
}
