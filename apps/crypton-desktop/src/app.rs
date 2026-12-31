//! Vista de la aplicación de escritorio (especificación de interfaz,
//! `docs/ui/README.md`).
//!
//! La interfaz solo recoge datos, llama a la API mediante el trabajador y
//! muestra resultados (RF-19): no contiene lógica criptográfica ni maneja
//! claves. Este módulo guarda el estado y dibuja el armazón (barra lateral,
//! cabecera y pie); cada sección está en su submódulo.

pub(crate) mod away;
mod browse;
mod containers;
mod copy_check;
mod cover;
mod credential;
mod decrypt;
mod dialogs;
mod encrypt;
mod fingerprint;
mod guardian;
mod help_window;
mod home;
mod identities;
mod idle;
mod mail_groups;
mod messages;
mod plain;
mod session;
mod settings;
#[cfg(test)]
mod snapshots;
mod steps;
pub(crate) mod watch;

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Duration;

use crypton_api::host::output_folder;
use crypton_api::portable::{SignatureCheck, Startup};
use crypton_api::{
    now_unix, AccountSummary, BackupStatus, Credential, DecryptReport, DiagnosticReport,
    EncryptReport, FailedLogins, Fingerprint, IdentitySummary, InspectReport, KeystoreHealth,
    PlatformInfo, Profile, RevocationReason, RevocationStatus, Role, Secret, Session,
    SessionCredential, SessionState, VerifyReport,
};
use eframe::egui::{self, Key, KeyboardShortcut, Modifiers, RichText};
use egui_file_dialog::{FileDialog, FileDialogLabels};

use crate::groups::Groups;
use crate::i18n::{self, tr, tr_dyn, trf, Lang};
use crate::instance::{self, Claim};
use crate::logic::{self, Availability, Op, Section, DEFAULT_LOCK_MINUTES};
use crate::mail::MailDone;
use crate::prefs::UiPrefs;
use crate::theme::{self, Level};
use crate::worker::{BatchReport, DecryptBatch, Done, Job, Outcome, Worker};

/// Para qué se abrió el diálogo de archivos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    EncryptInput,
    EncryptOutput,
    DecryptInput,
    DecryptOutput,
    /// Carpeta de destino de un lote.
    DecryptDir,
    InspectContainer,
    ImportToMedium,
    ExportContainer,
    ImportContact,
    ImportRevocation,
    Export(Fingerprint),
    RevokeRecord(Fingerprint, RevocationReason),
    RevocationCert(Fingerprint),
    RotateDir(Fingerprint),
    ExportChange(Fingerprint),
    /// Carpeta donde crear el archivo de prueba.
    TestDir,
    Backup,
    VerifyBackup,
    IssueList(Fingerprint),
    ImportList,
    /// Otra copia de CRYPTON que comprobar.
    CheckCopy,
    /// Paquete firmado con el que reparar (software alterado).
    RepairPackage,
    /// Archivo de clave para desbloquear (pantalla bloqueada).
    LoginKeyFile,
    /// Dónde guardar un archivo de clave nuevo.
    NewKeyFile,
    /// Copia de seguridad que restaurar (primer uso).
    RestoreBackup,
    /// Archivo de clave de la cuenta de la copia (primer uso).
    RestoreKeyFile,
    /// Mensaje o tarjeta recibidos.
    MailIn,
    /// Dónde guardar el archivo para el contacto.
    MailOut(messages::Pending),
    /// Archivos que adjuntar.
    MailAttach,
    /// Documento que enviar como aviso.
    MailNotice,
    /// Dónde guardar un adjunto, ya sin cifrar.
    MailAttachment,
    MailResend,
    /// Carpeta para los archivos de un grupo.
    MailGroupDir {
        cards: bool,
    },
}

/// Restaurar una copia en el primer uso.
#[derive(Debug, Default)]
struct RestoreForm {
    /// La pantalla de primer uso muestra «Restaurar» en lugar de «Crear».
    active: bool,
    backup: Option<PathBuf>,
    account: String,
    key_file: Option<PathBuf>,
}

/// Pasos del asistente de cifrado (especificación § 6).
mod enc_step {
    pub const FILE: usize = 0;
    pub const RECIPIENTS: usize = 1;
    pub const REVIEW: usize = 2;
    pub const RUNNING: usize = 3;
    pub const RESULT: usize = 4;
    /// Textos en español; se traducen al dibujarlos.
    pub const NAMES: [&str; 5] = [
        "Archivo",
        "Destinatarios",
        "Revisión",
        "Autorizar y cifrar",
        "Resultado",
    ];
}

/// Pasos del asistente de descifrado (especificación § 7).
mod dec_step {
    pub const SELECT: usize = 0;
    pub const VERIFY: usize = 1;
    pub const DESTINATION: usize = 2;
    pub const RUNNING: usize = 3;
    pub const RESULT: usize = 4;
    /// Textos en español; se traducen al dibujarlos.
    pub const NAMES: [&str; 5] = [
        "Contenedor",
        "Verificación",
        "Destino",
        "Descifrar",
        "Resultado",
    ];
}

#[derive(Debug, Default)]
struct EncryptForm {
    step: usize,
    input: Option<PathBuf>,
    /// Nota escrita aquí, en lugar de `input`: no pasa por ningún archivo.
    note: Option<Secret<String>>,
    input_size: Option<u64>,
    /// Lote: archivos además de `input`; cada uno va a `<archivo>.crp`.
    extra: Vec<PathBuf>,
    output: Option<PathBuf>,
    selected: BTreeSet<Fingerprint>,
    filter: String,
    /// Nombre del grupo que guardar, actualizar o eliminar.
    group_name: String,
    /// Identidad propia con la que firmar (CU-02); `None`: sin firma.
    sign_as: Option<Fingerprint>,
    /// La firma toma la identidad activa una sola vez; luego manda el usuario.
    sign_defaulted: bool,
    /// Añadir destinatarios falsos para no revelar cuántos hay.
    hide_count: bool,
    /// Suite híbrida post-cuántica (experimental).
    hybrid: bool,
    overwrite: bool,
    /// Confirmación explícita de los avisos de la revisión.
    ack_warnings: bool,
    result: Option<EncryptReport>,
    batch: Option<BatchReport>,
    verify: Option<(Level, String)>,
    originals: plain::Originals,
    /// El contenedor no lleva el nombre del archivo.
    neutral_name: bool,
    error: Option<String>,
}

#[derive(Debug, Default)]
struct DecryptForm {
    step: usize,
    input: Option<PathBuf>,
    /// Lote: contenedores además de `input`.
    extra: Vec<PathBuf>,
    /// Carpeta de destino del lote; `None`: junto a cada contenedor.
    out_dir: Option<PathBuf>,
    require_signature: bool,
    batch: Option<DecryptBatch>,
    output: Option<PathBuf>,
    overwrite: bool,
    verified: Option<VerifyReport>,
    result: Option<DecryptReport>,
    /// Texto abierto sin guardarlo en el disco.
    text: Option<decrypt::OpenText>,
    error: Option<String>,
}

#[derive(Debug, Default)]
struct ContainersForm {
    path: Option<PathBuf>,
    verify: Option<(Level, String)>,
    error: Option<String>,
}

#[derive(Debug)]
struct RotateDialog {
    fingerprint: Fingerprint,
    old_name: String,
    new_name: String,
}

/// Formularios de credencial, archivo de clave y copias.
#[derive(Default)]
struct KeysForm {
    current: String,
    new: String,
    confirm: String,
    backup_credential: String,
    factor_credential: String,
}

impl std::fmt::Debug for KeysForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeysForm([REDACTED])")
    }
}

impl KeysForm {
    fn clear(&mut self) {
        clear(&mut self.current);
        clear(&mut self.new);
        clear(&mut self.confirm);
        clear(&mut self.backup_credential);
        clear(&mut self.factor_credential);
    }
}

#[derive(Debug)]
struct RevokeDialog {
    fingerprint: Fingerprint,
    name: String,
    /// Identidad propia (registro firmado) o contacto (decisión del administrador).
    local: bool,
    reason: RevocationReason,
    confirm_text: String,
}

/// Formularios de cuentas y política de revocación.
struct AdminForm {
    new_name: String,
    new_role: Role,
    new_credential: String,
    new_confirm: String,
    warn_days: String,
    block_days: String,
    authority: Option<Fingerprint>,
    issuer: Option<Fingerprint>,
}

impl Default for AdminForm {
    fn default() -> Self {
        Self {
            new_name: String::new(),
            new_role: Role::User,
            new_credential: String::new(),
            new_confirm: String::new(),
            warn_days: String::new(),
            block_days: String::new(),
            authority: None,
            issuer: None,
        }
    }
}

impl std::fmt::Debug for AdminForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AdminForm([REDACTED])")
    }
}

impl AdminForm {
    fn clear(&mut self) {
        clear(&mut self.new_credential);
        clear(&mut self.new_confirm);
    }
}

pub struct CryptonApp {
    home: PathBuf,
    platform: PlatformInfo,
    worker: Worker,
    has_keystore: bool,
    profile: Option<Profile>,
    init_profile: Profile,
    session: Session<SessionCredential>,
    /// La última sesión terminó por un fallo de autorización (estado seguro).
    safe_error: bool,
    /// Motivo del último intento de inicio de sesión fallido.
    login_error: Option<String>,
    identities: Vec<IdentitySummary>,
    accounts: Vec<AccountSummary>,
    revocation: Option<RevocationStatus>,
    backup: BackupStatus,
    /// Resumen sin nombres para Guardian.
    health: Option<KeystoreHealth>,
    /// Cuenta elegida en la pantalla de desbloqueo.
    login_account: Option<String>,
    /// Archivo de clave elegido para desbloquear (segundo factor).
    login_key_file: Option<PathBuf>,
    /// Comprobación del medio portable (SC-02).
    startup: Startup,
    /// Última comprobación del sistema (integridad o diagnóstico); el texto
    /// está en español y se traduce al mostrarlo.
    last_check: Option<(u64, &'static str)>,
    /// Cuenta de la sesión activa y su rol.
    me: Option<AccountSummary>,
    /// Identidad propia que firma por defecto («identidad activa»).
    active_identity: Option<Fingerprint>,
    section: Section,
    /// Sección que lanzó la operación en curso (para mostrar su resultado).
    origin: Option<Section>,
    /// Metadatos públicos del último contenedor inspeccionado.
    inspect: Option<(PathBuf, Result<InspectReport, String>)>,
    pending_inspect: Option<PathBuf>,
    /// Archivos indicados al arrancar (doble clic), hasta poder abrirlos.
    pending_open: Vec<PathBuf>,
    /// Bloqueo que evita dos ventanas con la misma carpeta de datos.
    window: Claim,
    last_poll: Option<std::time::Instant>,
    /// Comprobaciones periódicas de Guardian.
    watch: watch::Watch,
    /// Grupos de destinatarios (fuera del almacén de claves).
    groups: Groups,
    /// Destinatarios del último cifrado de esta sesión; no se guarda en disco.
    last_recipients: BTreeSet<Fingerprint>,

    cred_input: String,
    cred_confirm: String,
    new_identity_name: String,
    enc: EncryptForm,
    dec: DecryptForm,
    cont: ContainersForm,
    restore: RestoreForm,
    mail: messages::MailForm,
    /// La ventana está excluida de las capturas de pantalla.
    capture_blocked: bool,
    /// Hay que borrar el historial de deshacer de la nota.
    wipe_note: bool,
    away: away::Away,
    /// Archivos descifrados que siguen en el disco.
    plain: plain::PlainFiles,
    help: help_window::HelpWindow,
    cover: cover::Cover,
    /// Ya se ha avisado de que la sesión está a punto de bloquearse.
    lock_soon: bool,
    /// Otra copia de CRYPTON y lo que se ha encontrado en ella.
    copy_check: Option<(PathBuf, Result<crypton_api::portable::MediumReport, String>)>,
    /// Aviso de intentos fallidos de entrar en la cuenta.
    failed_logins: Option<String>,
    revoke: Option<RevokeDialog>,
    rotate: Option<RotateDialog>,
    fingerprint: Option<fingerprint::FingerprintDialog>,
    /// Plan de Guardian pendiente de confirmar.
    plan: Option<crypton_api::guardian::Plan>,
    /// Clave de publicación incluida al compilar.
    release_key: Option<[u8; 32]>,
    pending_rotate_name: String,
    keys: KeysForm,
    admin: AdminForm,
    diagnostic: Option<DiagnosticReport>,
    zoom: f32,
    /// Idioma de la interfaz (preferencia, fuera del almacén de claves).
    lang: Lang,
    /// El resto de las preferencias; `lang` y `zoom` mandan sobre estas.
    prefs: UiPrefs,
    /// Frase sugerida como credencial, mientras se muestra.
    suggested: String,
    /// Aspecto aplicado (`true`: oscuro).
    theme_applied: Option<bool>,

    dialog: FileDialog,
    target: Option<Target>,
    messages: Vec<(Level, String)>,
}

impl std::fmt::Debug for CryptonApp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CryptonApp")
            .field("home", &self.home)
            .finish_non_exhaustive()
    }
}

impl CryptonApp {
    pub fn new(home: PathBuf, init_profile: Profile, startup: Startup) -> Self {
        // Preferencias de la interfaz: antes que cualquier texto. Sin
        // preferencia guardada se mantiene el idioma actual (español).
        let prefs = UiPrefs::load(&home);
        let lang = prefs.lang.unwrap_or_else(i18n::lang);
        i18n::set_lang(lang);
        let (worker, open_error) = Worker::new(&home);
        let (has_keystore, identities, profile, view) = worker.snapshot();
        let last_check = (!matches!(startup, Startup::NotPortable))
            .then(|| (now_unix(), "integridad del software al arrancar"));
        let groups = Groups::load(&home);
        let mut app = Self {
            home,
            platform: PlatformInfo::detect(),
            worker,
            has_keystore,
            profile,
            init_profile,
            session: Session::new(prefs.lock_minutes.unwrap_or(DEFAULT_LOCK_MINUTES) * 60),
            safe_error: false,
            login_error: None,
            identities,
            accounts: view.accounts,
            revocation: view.revocation,
            backup: view.backup,
            health: view.health,
            login_account: None,
            login_key_file: None,
            startup,
            last_check,
            me: None,
            active_identity: None,
            section: Section::Home,
            origin: None,
            inspect: None,
            pending_inspect: None,
            pending_open: vec![],
            window: Claim::Unknown,
            last_poll: None,
            watch: watch::Watch::new(),
            groups,
            last_recipients: BTreeSet::new(),
            cred_input: String::new(),
            cred_confirm: String::new(),
            new_identity_name: String::new(),
            enc: EncryptForm::default(),
            dec: DecryptForm::default(),
            cont: ContainersForm::default(),
            restore: RestoreForm::default(),
            mail: messages::MailForm::new(),
            capture_blocked: false,
            wipe_note: false,
            away: away::Away::new(),
            plain: plain::PlainFiles::default(),
            help: help_window::HelpWindow::default(),
            cover: cover::Cover::default(),
            lock_soon: false,
            copy_check: None,
            failed_logins: None,
            revoke: None,
            rotate: None,
            fingerprint: None,
            plan: None,
            release_key: crypton_api::portable::embedded_release_key(),
            pending_rotate_name: String::new(),
            keys: KeysForm::default(),
            admin: AdminForm::default(),
            diagnostic: None,
            zoom: prefs.zoom.unwrap_or(1.0),
            lang,
            prefs,
            suggested: String::new(),
            theme_applied: None,
            dialog: browse::dialog()
                .labels(file_dialog_labels(lang))
                .id(egui::Id::unique("crypton-file-dialog")),
            target: None,
            messages: vec![],
        };
        if let Some(e) = open_error {
            app.push(
                Level::Error,
                trf(
                    "No se pudo abrir el almacén: {}",
                    &[&tr_dyn(&e.to_string())],
                ),
            );
        }
        if let Startup::Intact(r) = &app.startup {
            if !matches!(r.signature, SignatureCheck::Verified { .. }) {
                app.push(
                    Level::Warn,
                    tr("Software del medio íntegro, pero esta compilación no incluye la clave de publicación: su autenticidad no se ha comprobado."),
                );
            }
        }
        app
    }

    /// Archivos que abrir en cuanto haya sesión.
    pub fn open_after_unlock(&mut self, paths: Vec<PathBuf>) {
        self.pending_open = paths;
    }

    /// Carpeta con la que se abren los diálogos de archivos.
    pub fn start_in(&mut self, dir: PathBuf) {
        self.dialog.config_mut().initial_directory = dir;
    }

    pub fn keep_window(&mut self, window: Claim) {
        self.window = window;
    }

    fn lock_if_inactive(&mut self, now: u64) {
        let was_active = self.active();
        self.session.tick(now);
        if was_active && !self.active() {
            self.on_locked(tr("Sesión bloqueada por inactividad."));
        }
    }

    /// Una vez por segundo: recoge los cambios que otro proceso haya hecho en el
    /// almacén y atiende a los que han querido abrir otra ventana (toma sus
    /// archivos y pasa esta al frente).
    fn poll_other_processes(&mut self, ctx: &egui::Context) {
        if self
            .last_poll
            .is_some_and(|t| t.elapsed() < Duration::from_millis(900))
        {
            return;
        }
        self.last_poll = Some(std::time::Instant::now());
        if self.worker.refresh() {
            let (_, identities, profile, view) = self.worker.snapshot();
            self.identities = identities;
            self.profile = profile;
            self.accounts = view.accounts;
            self.revocation = view.revocation;
            self.backup = view.backup;
            self.health = view.health;
            self.push(
                Level::Info,
                tr("Otro programa ha cambiado el almacén: la vista se ha actualizado."),
            );
        }
        // En el primer uso la carpeta de datos no existía al arrancar.
        if matches!(self.window, Claim::Unknown) && self.has_keystore {
            self.window = instance::claim(&self.home);
        }
        if !matches!(self.window, Claim::Mine(_)) {
            return;
        }
        if let Some(paths) = instance::collect(&self.home) {
            for p in paths {
                if !self.pending_open.contains(&p) {
                    self.pending_open.push(p);
                }
            }
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        }
    }

    /// Abre los archivos pendientes en la sección que les corresponde. Solo
    /// los selecciona: nunca descifra ni cifra nada por sí solo.
    fn open_pending(&mut self, ctx: &egui::Context) {
        if self.pending_open.is_empty()
            || !self.active()
            || !self.idle()
            || self.identities.is_empty()
        {
            return;
        }
        let paths = std::mem::take(&mut self.pending_open);
        if !paths.iter().any(|p| p.exists()) {
            self.push(
                Level::Warn,
                trf("No se encuentra el archivo: {}", &[&paths[0].display()]),
            );
        } else if !self.has_keys() {
            // Un operador solo puede ver los metadatos públicos.
            self.section = Section::Containers;
            self.inspect_container(ctx, paths[0].clone());
        } else if logic::all_containers(&paths) {
            self.section = Section::Decrypt;
            self.set_decrypt_inputs(ctx, &paths);
        } else {
            self.section = Section::Encrypt;
            self.set_encrypt_inputs(&paths);
        }
    }

    /// Cambia el idioma de la interfaz al momento, sin reiniciar.
    fn set_language(&mut self, lang: Lang) {
        if lang == self.lang {
            return;
        }
        self.lang = lang;
        i18n::set_lang(lang);
        *self.dialog.labels_mut() = file_dialog_labels(lang);
        self.save_prefs();
    }

    /// Guarda las preferencias de la interfaz en su propio archivo, fuera del almacén de claves.
    fn save_prefs(&mut self) {
        let prefs = UiPrefs {
            lang: Some(self.lang),
            zoom: Some(self.zoom),
            ..self.prefs
        };
        if let Err(e) = prefs.save(&self.home) {
            self.push(
                Level::Warn,
                trf(
                    "No se pudieron guardar las preferencias: {}",
                    &[&tr_dyn(&e.to_string())],
                ),
            );
        }
    }

    fn push(&mut self, level: Level, msg: impl Into<String>) {
        self.messages.push((level, msg.into()));
        let n = self.messages.len();
        if n > 8 {
            self.messages.drain(..n - 8);
        }
    }

    fn active(&self) -> bool {
        matches!(self.session.state(), SessionState::Active { .. })
    }

    fn idle(&self) -> bool {
        self.worker.busy().is_none()
    }

    /// Operación en curso: barra de progreso, si se conoce, y botón para
    /// cancelar. Cancelar no deja ningún archivo a medias.
    fn running(&self, ui: &mut egui::Ui, label: &str) {
        let Some(p) = self.worker.progress() else {
            return;
        };
        ui.ctx().request_repaint_after(Duration::from_millis(150));
        match p.item() {
            Some((i, n)) => ui.label(trf("{} Archivo {} de {}.", &[&label, &i, &n])),
            None => ui.label(label),
        };
        let fraction = p.fraction();
        let bar = egui::ProgressBar::new(fraction.unwrap_or(0.0)).animate(true);
        ui.add(match fraction {
            Some(f) => bar.text(format!(
                "{} / {} · {:.0} %",
                logic::human_bytes(p.done()),
                logic::human_bytes(p.total()),
                f * 100.0
            )),
            None => bar,
        });
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            if p.is_cancelled() {
                ui.spinner();
                ui.label(tr("Cancelando…"));
            } else if ui
                .button(tr("Cancelar"))
                .on_hover_text(tr(
                    "Detiene la operación sin dejar ningún archivo a medias.",
                ))
                .clicked()
            {
                p.cancel();
            }
        });
    }

    fn role(&self) -> Option<Role> {
        self.me.as_ref().map(|m| m.role)
    }

    fn is_admin(&self) -> bool {
        self.role() == Some(Role::Admin)
    }

    /// Puede cifrar, descifrar y ver identidades (usuario o administrador).
    fn has_keys(&self) -> bool {
        self.role().is_some_and(Role::has_key_access)
    }

    fn availability(&self, s: Section) -> Availability {
        match self.role() {
            Some(r) => logic::availability(s, r),
            None => Availability::NotForRole,
        }
    }

    fn revocation_warning(&self) -> Option<String> {
        self.revocation
            .as_ref()?
            .warning(now_unix())
            .map(|w| tr_dyn(&w))
    }

    /// Identidades propias activas.
    fn own_active(&self) -> Vec<&IdentitySummary> {
        self.identities
            .iter()
            .filter(|i| i.local && i.trust.is_active())
            .collect()
    }

    /// Identidad activa vigente: la elegida o, si no, la primera propia activa.
    fn current_identity(&self) -> Option<&IdentitySummary> {
        let own = self.own_active();
        self.active_identity
            .and_then(|fp| own.iter().find(|i| i.fingerprint == fp).copied())
            .or_else(|| own.first().copied())
    }

    /// Credencial de la sesión activa, registrando actividad. `None` si la
    /// sesión ha expirado (la interfaz pasa a la pantalla de desbloqueo).
    fn session_credential(&mut self) -> Option<Credential> {
        let c = self.session.use_material(now_unix()).ok()?;
        Some(c.copy())
    }

    fn submit(&mut self, ctx: &egui::Context, job: Job) {
        let ctx = ctx.clone();
        self.worker.submit(job, move || ctx.request_repaint());
    }

    /// Lanza una operación cuyo resultado muestra la sección `from`.
    fn submit_from(&mut self, ctx: &egui::Context, from: Section, job: Job) {
        if let Job::Inspect { input } = &job {
            self.pending_inspect = Some(input.clone());
        }
        self.origin = Some(from);
        self.submit(ctx, job);
    }

    fn open_dialog(&mut self, target: Target, save: bool) {
        self.target = Some(target);
        if save {
            self.dialog.save_file();
        } else {
            self.dialog.pick_file();
        }
    }

    /// Al bloquear se descarta todo lo que pueda revelar contenido o
    /// credenciales (especificación § 8); las rutas elegidas se conservan.
    fn on_locked(&mut self, why: &str) {
        self.session.lock();
        clear(&mut self.cred_input);
        clear(&mut self.cred_confirm);
        clear(&mut self.suggested);
        self.enc.result = None;
        self.enc.batch = None;
        self.enc.verify = None;
        self.enc.originals = plain::Originals::default();
        self.plain.lock();
        self.failed_logins = None;
        self.drop_note();
        if self.enc.input.is_none() {
            self.enc.step = enc_step::FILE;
        } else if self.enc.step > enc_step::REVIEW {
            self.enc.step = enc_step::REVIEW;
        }
        self.dec.text = None;
        self.dec.verified = None;
        self.dec.result = None;
        self.dec.batch = None;
        self.last_recipients.clear();
        if self.dec.step > dec_step::VERIFY {
            self.dec.step = dec_step::SELECT;
        }
        self.inspect = None;
        self.cont.verify = None;
        self.mail.lock();
        self.revoke = None;
        self.rotate = None;
        self.fingerprint = None;
        self.plan = None;
        self.keys.clear();
        self.admin.clear();
        self.diagnostic = None;
        self.copy_check = None;
        crate::clipboard::wipe();
        self.push(Level::Info, why);
    }

    /// Tras autenticarse, la sección inicial es Inicio.
    fn start_session(&mut self, credential: Credential, me: AccountSummary, now: u64) {
        self.session
            .on_authenticated(SessionCredential::new(&credential), now);
        self.safe_error = false;
        self.login_error = None;
        self.me = Some(me);
        self.plain_for_account();
        if !matches!(
            self.availability(self.section),
            Availability::Available | Availability::ReadOnly
        ) {
            self.section = Section::Home;
        }
        self.watch.restart(vec![]);
        let known = self.advice().iter().map(|a| a.cause).collect();
        self.watch.restart(known);
    }

    fn warn_failed_logins(&mut self, f: FailedLogins) {
        if f.count == 0 {
            return;
        }
        let mut text = trf(
            "Intentos fallidos de entrar en tu cuenta desde la última vez que entraste: {}.",
            &[&f.count],
        );
        if let Some(t) = f.last_unix {
            text.push(' ');
            text += &trf(
                "El último, hace {}.",
                &[&home::ago(now_unix().saturating_sub(t))],
            );
        }
        text.push(' ');
        text += tr(
            "Si no fuiste tú, alguien ha estado probando: cambia tu credencial en Configuración.",
        );
        self.push(Level::Warn, text.clone());
        self.failed_logins = Some(text);
    }

    fn handle(&mut self, done: Done) {
        let now = now_unix();
        self.has_keystore = done.profile.is_some();
        self.profile = done.profile;
        self.identities = done.identities;
        self.accounts = done.view.accounts;
        self.revocation = done.view.revocation;
        self.backup = done.view.backup;
        self.health = done.view.health;
        let origin = self.origin.take();
        match done.result {
            Ok(Outcome::Restored(c, me)) => {
                self.start_session(c, me, now);
                self.restore = RestoreForm::default();
                self.push(
                    Level::Ok,
                    tr("Copia restaurada: identidades, contactos y cuentas recuperados. Comprueba el estado en Guardian."),
                );
                self.section = Section::Home;
            }
            Ok(Outcome::Initialized(c, me)) => {
                self.start_session(c, me, now);
                self.push(
                    Level::Ok,
                    tr("Almacén creado. Aprovisiona ahora tu identidad en Identidades."),
                );
                self.section = Section::Identities;
            }
            Ok(Outcome::CredentialChanged(c, warning)) => {
                // La sesión sigue activa, ahora con la credencial nueva.
                self.session
                    .on_authenticated(SessionCredential::new(&c), now);
                self.keys.clear();
                self.push(
                    Level::Ok,
                    tr("Credencial cambiada. Las copias anteriores siguen usando la credencial antigua: haz una copia nueva."),
                );
                if let Some(w) = warning {
                    self.push(Level::Warn, tr_dyn(&w));
                }
            }
            Ok(Outcome::KeyFileChanged(path, warning)) => {
                if let Some(me) = self.me.as_mut() {
                    me.key_file = path.is_some();
                }
                clear(&mut self.keys.factor_credential);
                match path {
                    Some(p) => {
                        self.push(
                            Level::Ok,
                            trf("Tu cuenta exige desde ahora el archivo de clave {}. Guárdalo fuera del medio y haz una copia; las copias de seguridad anteriores no lo exigen.", &[&p.display()]),
                        );
                        self.login_key_file = Some(p);
                    }
                    None => self.push(Level::Ok, tr("Tu cuenta ya no exige archivo de clave.")),
                }
                if let Some(w) = warning {
                    self.push(Level::Warn, tr_dyn(&w));
                }
            }
            Ok(Outcome::Unlocked(c, me, failed)) => {
                let m = trf(
                    "Sesión iniciada: «{}» ({}).",
                    &[&me.name, &i18n::role(me.role)],
                );
                self.start_session(c, me, now);
                self.push(Level::Ok, m);
                self.warn_failed_logins(failed);
            }
            Ok(Outcome::Diagnosed(r)) => {
                let level = if r.health.problems() == 0 {
                    Level::Ok
                } else {
                    Level::Warn
                };
                self.push(
                    level,
                    trf(
                        "Diagnóstico completado: {} hallazgos.",
                        &[&r.health.problems()],
                    ),
                );
                self.last_check = Some((now, "diagnóstico del almacén"));
                self.diagnostic = Some(r);
            }
            Ok(Outcome::MessageAndWarning(m, w)) => {
                if origin == Some(Section::Messages) {
                    self.mail.note(format!("{m} {w}"));
                }
                self.push(Level::Ok, m);
                self.push(Level::Warn, w);
            }
            Ok(Outcome::Message(m)) => {
                self.new_identity_name.clear();
                if origin == Some(Section::Messages) {
                    self.mail.note(m.clone());
                }
                self.push(Level::Ok, m);
            }
            // Si la sesión se bloqueó entretanto, no se enseña nada.
            Ok(Outcome::Mail(done)) => {
                if let MailDone::AttachmentSaved(p) = &*done {
                    self.note_plain_file(p.clone());
                }
                if self.active() {
                    self.handle_mail(*done);
                }
            }
            Ok(Outcome::ContactImported(r)) => {
                let c = &r.contact;
                let m = match &r.replaced {
                    Some(old) => trf("Cambio de identidad aplicado: «{}» usa ahora la huella {}. La anterior ({}) ya no recibirá contenedores.", &[&c.name, &c.fingerprint.display_short(), &old.fingerprint.display_short()]),
                    None => trf("Contacto «{}» importado ({}).", &[&c.name, &c.fingerprint.display_short()]),
                };
                // Importar y comprobar van seguidos: se ofrece en el momento.
                if origin == Some(Section::Messages) {
                    self.mail.note(m.clone());
                }
                if !c.verified {
                    self.fingerprint = Some(fingerprint::FingerprintDialog::new(c.fingerprint));
                }
                self.push(Level::Ok, m);
            }
            Ok(Outcome::Encrypted(r)) => {
                self.note_encrypted();
                self.push(
                    Level::Ok,
                    trf("Archivo cifrado: {}", &[&r.output.display()]),
                );
                for w in &r.warnings {
                    self.push(Level::Warn, tr_dyn(w));
                }
                self.last_recipients = r.recipients.iter().map(|i| i.fingerprint).collect();
                self.drop_note();
                self.enc.originals =
                    plain::Originals::new(self.enc_inputs(), std::slice::from_ref(&r));
                self.enc.result = Some(r);
                self.enc.batch = None;
                self.enc.error = None;
                self.enc.step = enc_step::RESULT;
            }
            Ok(Outcome::EncryptedMany(b)) => {
                if !b.reports.is_empty() {
                    self.note_encrypted();
                }
                self.push(Level::Ok, trf("{} archivos cifrados.", &[&b.reports.len()]));
                if let Some((p, why)) = &b.failed {
                    self.push(
                        Level::Warn,
                        trf("El lote se detuvo en {}: {}", &[&p.display(), &why]),
                    );
                }
                if let Some(r) = b.reports.first() {
                    self.last_recipients = r.recipients.iter().map(|i| i.fingerprint).collect();
                }
                self.enc.originals = plain::Originals::new(self.enc_inputs(), &b.reports);
                self.enc.result = None;
                self.enc.batch = Some(b);
                self.enc.error = None;
                self.enc.step = enc_step::RESULT;
            }
            Ok(Outcome::Decrypted(r)) => {
                self.push(Level::Ok, tr("Contenedor verificado y descifrado."));
                self.note_plain(std::slice::from_ref(&r));
                self.dec.result = Some(r);
                self.dec.error = None;
                self.dec.step = dec_step::RESULT;
            }
            // Si la sesión se bloqueó entretanto, no se enseña nada.
            Ok(Outcome::TextRead(r)) => {
                if self.active() {
                    self.show_text(r);
                }
            }
            Ok(Outcome::UnfinishedRemoved(folder, n)) => {
                let batch = self.dec.batch.iter_mut().flat_map(|b| &mut b.reports);
                for r in self.dec.result.iter_mut().chain(batch) {
                    if output_folder(&r.output) == folder {
                        r.unfinished = 0;
                    }
                }
                self.push(
                    Level::Ok,
                    trf("Restos de operaciones interrumpidas borrados: {}.", &[&n]),
                );
            }
            Ok(Outcome::DecryptedMany(b)) => {
                self.push(
                    if b.failed.is_empty() && b.pending == 0 {
                        Level::Ok
                    } else {
                        Level::Warn
                    },
                    trf(
                        "{} de {} contenedores descifrados.",
                        &[
                            &b.reports.len(),
                            &(b.reports.len() + b.failed.len() + b.pending),
                        ],
                    ),
                );
                self.note_plain(&b.reports);
                self.dec.batch = Some(b);
                self.dec.error = None;
                self.dec.step = dec_step::RESULT;
            }
            Ok(Outcome::CopyChecked(root, r)) => {
                if self.active() {
                    self.copy_check = Some((root, r));
                }
            }
            Ok(Outcome::PlainRemoved(path)) => self.plain_removed(&path),
            Ok(Outcome::OriginalsRemoved { removed, failed }) => {
                self.originals_removed(removed, &failed)
            }
            Ok(Outcome::Verified(r)) => {
                let level = warn_if(signature_level(&r.signature), &r.warnings);
                let text = trf(
                    "Contenedor íntegro y auténtico, destinado a «{}». Autoría: {}.{}",
                    &[
                        &r.recipient.name,
                        &i18n::signature(&r.signature),
                        &warnings_text(&r.warnings),
                    ],
                );
                match origin {
                    Some(Section::Decrypt) => {
                        self.dec.error = None;
                        self.dec.verified = Some(r);
                        self.dec.step = dec_step::DESTINATION;
                    }
                    Some(Section::Encrypt) => self.enc.verify = Some((level, text)),
                    _ => self.cont.verify = Some((level, text)),
                }
                self.push(level, tr("Contenedor verificado."));
            }
            Ok(Outcome::Inspected(r)) => {
                if let Some(p) = self.pending_inspect.take() {
                    self.inspect = Some((p, Ok(r)));
                }
            }
            Err(e @ crypton_api::Error::Cancelled) => {
                // Cancelada por el usuario: se vuelve al paso anterior, sin error.
                self.enc.originals.removing = false;
                if self.enc.step == enc_step::RUNNING {
                    self.enc.step = enc_step::REVIEW;
                }
                if self.dec.step == dec_step::RUNNING {
                    self.dec.step = dec_step::DESTINATION;
                }
                self.push(Level::Info, logic::friendly_error(Op::Other, &e));
            }
            Err(e) => {
                if done.was_unlock {
                    self.session.on_auth_failed(&e, now);
                } else if e.is_authentication() && done.session_auth {
                    // La credencial de la sesión ya no sirve: estado seguro.
                    self.session.critical_failure();
                    self.safe_error = true;
                }
                let op = match (origin, self.dec.step) {
                    (Some(Section::Encrypt), _) if self.enc.step == enc_step::RUNNING => {
                        Op::Encrypt
                    }
                    (Some(Section::Decrypt), s) if s == dec_step::RUNNING => Op::Decrypt,
                    (Some(_), _) => Op::Verify,
                    (None, _) => Op::Other,
                };
                let msg = logic::friendly_error(op, &e);
                if done.was_unlock || !self.active() {
                    self.login_error = Some(msg.clone());
                }
                if let Some(p) = self.pending_inspect.take() {
                    self.inspect = Some((p, Err(msg.clone())));
                }
                let removing = self.enc.originals.removing;
                self.plain_failed(&msg);
                match origin {
                    Some(Section::Encrypt) if removing => {}
                    Some(Section::Encrypt) => {
                        if self.enc.step == enc_step::RUNNING {
                            self.enc.step = enc_step::REVIEW;
                            self.enc.error = Some(msg.clone());
                        } else {
                            self.enc.verify = Some((Level::Error, msg.clone()));
                        }
                    }
                    Some(Section::Decrypt) => {
                        if self.dec.step == dec_step::RUNNING {
                            self.dec.step = dec_step::DESTINATION;
                        }
                        self.dec.error = Some(msg.clone());
                    }
                    Some(Section::Containers) => self.cont.error = Some(msg.clone()),
                    Some(Section::Messages) => self.mail.fail(msg.clone()),
                    _ => {}
                }
                self.push(Level::Error, msg);
            }
        }
    }

    // ---------------------------------------------------------------- armazón

    /// Estado de la sesión, diferenciado (especificación § 8).
    fn session_status(&self) -> (Level, String) {
        let busy = self.worker.busy();
        match self.session.state() {
            SessionState::Blocked { until } => (
                Level::Error,
                trf(
                    "Bloqueo temporal ({} s)",
                    &[&until.saturating_sub(now_unix())],
                ),
            ),
            _ if busy.is_some() && !self.active() => (Level::Info, tr("Autenticando…").into()),
            SessionState::Active { .. } if busy.is_some() => {
                (Level::Info, tr("Ejecutando operación").into())
            }
            SessionState::Active { .. } => (Level::Ok, tr("Activa").into()),
            _ if self.safe_error => (Level::Error, tr("Error seguro: bloqueada").into()),
            _ => (Level::Info, tr("Bloqueada").into()),
        }
    }

    /// Estado de integridad del software, sin prometer más de lo comprobado.
    fn integrity_status(&self) -> (Level, &'static str) {
        match &self.startup {
            Startup::NotPortable => (Level::Info, tr("Instalación local (sin manifiesto)")),
            Startup::Intact(r) if matches!(r.signature, SignatureCheck::Verified { .. }) => {
                (Level::Ok, tr("Íntegro y firmado"))
            }
            Startup::Intact(_) => (Level::Warn, tr("Íntegro, firma sin comprobar")),
            Startup::Blocked(_) => (Level::Error, tr("No íntegro")),
        }
    }

    fn header(&mut self, ui: &mut egui::Ui) {
        // Con poco ancho se omiten los textos accesorios: nunca se recorta.
        let narrow = ui.available_width() < 640.0;
        ui.horizontal(|ui| {
            theme::logo(ui, 22.0, theme::TEAL, theme::NAVY_DARK);
            ui.label(
                RichText::new("CRYPTON")
                    .size(15.0)
                    .strong()
                    .color(theme::WHITE),
            )
            .on_hover_text(trf("Versión {}", &[&env!("CARGO_PKG_VERSION")]));
            ui.add_space(8.0);
            let (lvl, text) = self.session_status();
            theme::badge(ui, lvl, &text);
            if let (Some(me), true, false) = (&self.me, self.active(), narrow) {
                ui.label(
                    RichText::new(format!("{} · {}", me.name, i18n::role(me.role))).color(theme::ON_NAVY_MUTED),
                )
                .on_hover_text(tr("Cuenta y rol de la sesión"));
            }
            let (lvl, text) = self.integrity_status();
            if !narrow {
                ui.add_space(6.0);
                ui.label(RichText::new(tr("Software")).small().color(theme::ON_NAVY_MUTED));
            }
            let short = match lvl {
                Level::Ok => tr("Íntegro"),
                Level::Error => tr("No íntegro"),
                Level::Warn => tr("Sin firma"),
                Level::Info => tr("Local"),
            };
            ui.add(egui::Label::new(
                RichText::new(format!("{} {short}", lvl.symbol())).color(match lvl {
                    Level::Info => theme::ON_NAVY_MUTED,
                    Level::Ok => egui::Color32::from_rgb(0x8F, 0xD6, 0x9A),
                    Level::Warn => egui::Color32::from_rgb(0xF2, 0xC0, 0x6B),
                    Level::Error => egui::Color32::from_rgb(0xF2, 0x8B, 0x8B),
                }),
            ))
            .on_hover_text(trf("Integridad del software: {}", &[&text]));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button(tr("Ayuda")).on_hover_text("F1").clicked() {
                    self.help.open = !self.help.open;
                }
                if let Some(left) = self.seconds_to_lock(now_unix()) {
                    if ui
                        .add(theme::primary(tr("🔒 Bloquear")))
                        .on_hover_text(
                            tr("Bloquear la sesión (Ctrl+L): oculta la información y exige volver a autenticarse."),
                        )
                        .clicked()
                    {
                        self.on_locked(tr("Sesión bloqueada."));
                    } else {
                        ui.label(
                            RichText::new(format!("{}:{:02}", left / 60, left % 60))
                                .small()
                                .color(theme::ON_NAVY_MUTED),
                        )
                        .on_hover_text(tr("Tiempo hasta el bloqueo automático por inactividad"));
                    }
                }
            });
        });
    }

    fn footer(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(
                    RichText::new(format!("CRYPTON {}", env!("CARGO_PKG_VERSION")))
                        .small()
                        .color(theme::muted()),
                );
                if !self.platform.declared {
                    ui.label(
                        RichText::new(tr("⚠ Plataforma no soportada"))
                            .small()
                            .color(theme::warn()),
                    )
                    .on_hover_text(trf(
                        "{} / {} no figura entre las plataformas soportadas: sin garantías.",
                        &[&self.platform.os, &self.platform.arch],
                    ));
                }
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    if let Some(label) = self.worker.busy() {
                        ui.spinner();
                        ui.label(label);
                        ui.separator();
                    }
                    match self.messages.last() {
                        Some((level, msg)) => {
                            ui.label(RichText::new(level.symbol()).color(level.color()).strong());
                            ui.add(
                                egui::Label::new(RichText::new(msg).color(theme::ink())).truncate(),
                            )
                            .on_hover_text(
                                self.messages
                                    .iter()
                                    .rev()
                                    .map(|(l, m)| format!("{} {m}", l.symbol()))
                                    .collect::<Vec<_>>()
                                    .join("\n"),
                            );
                        }
                        None => {
                            ui.label(RichText::new(tr("Listo")).color(theme::muted()));
                        }
                    }
                });
            });
        });
    }

    /// Barra lateral. Plegada (`compact`) solo muestra los iconos.
    fn sidebar(&mut self, ui: &mut egui::Ui, compact: bool) {
        ui.add_space(8.0);
        for s in Section::ALL {
            let avail = self.availability(s);
            if avail == Availability::NotForRole {
                continue;
            }
            let selected = self.section == s;
            let size = egui::vec2(ui.available_width(), 30.0);
            let (rect, resp) = ui.allocate_exact_size(size, egui::Sense::click());
            let painter = ui.painter();
            if selected {
                painter.rect_filled(rect, egui::CornerRadius::same(4), theme::NAVY_SOFT);
                let bar = egui::Rect::from_min_size(rect.min, egui::vec2(3.0, rect.height()));
                painter.rect_filled(bar, egui::CornerRadius::same(1), theme::TEAL);
            } else if resp.hovered() {
                painter.rect_filled(
                    rect,
                    egui::CornerRadius::same(4),
                    theme::NAVY_SOFT.gamma_multiply(0.5),
                );
            }
            let fg = if selected {
                theme::WHITE
            } else {
                theme::ON_NAVY_MUTED
            };
            let icon_pos = if compact {
                rect.center()
            } else {
                egui::pos2(rect.left() + 20.0, rect.center().y)
            };
            painter.text(
                icon_pos,
                egui::Align2::CENTER_CENTER,
                s.icon(),
                egui::FontId::proportional(15.0),
                fg,
            );
            if !compact {
                painter.text(
                    egui::pos2(rect.left() + 38.0, rect.center().y),
                    egui::Align2::LEFT_CENTER,
                    s.label(),
                    egui::FontId::proportional(13.5),
                    fg,
                );
            }
            let tip = match avail {
                Availability::ReadOnly => {
                    trf("{} · solo consulta · Ctrl+{}", &[&s.label(), &s.number()])
                }
                _ => format!("{} · Ctrl+{}", s.label(), s.number()),
            };
            let resp = resp.on_hover_text(tip);
            if resp.clicked() {
                self.section = s;
            }
            ui.add_space(2.0);
        }
    }

    /// Atajos de teclado (especificación § 12).
    fn shortcuts(&mut self, ctx: &egui::Context) {
        if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::F1)) {
            self.help.open = !self.help.open;
        }
        if self.help.open && ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Escape)) {
            self.help.open = false;
        }
        if !self.active() {
            return;
        }
        let lock = KeyboardShortcut::new(Modifiers::COMMAND, Key::L);
        if ctx.input_mut(|i| i.consume_shortcut(&lock)) {
            self.on_locked(tr("Sesión bloqueada."));
            return;
        }
        let keys = [
            Key::Num1,
            Key::Num2,
            Key::Num3,
            Key::Num4,
            Key::Num5,
            Key::Num6,
            Key::Num7,
            Key::Num8,
        ];
        for (k, s) in keys.into_iter().zip(Section::ALL) {
            if ctx.input_mut(|i| i.consume_shortcut(&KeyboardShortcut::new(Modifiers::COMMAND, k)))
                && self.availability(s) != Availability::NotForRole
            {
                self.section = s;
            }
        }
        if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Escape)) {
            self.revoke = None;
            self.rotate = None;
            self.fingerprint = None;
            self.plan = None;
            self.plain.leaving = false;
            self.mail.close_dialog();
        }
    }

    /// Archivos arrastrados a la ventana: van a la sección visible.
    fn dropped_file(&mut self, ctx: &egui::Context) {
        let paths: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .map(|f| f.path().to_path_buf())
                .filter(|p| !p.as_os_str().is_empty())
                .collect()
        });
        let Some(path) = paths.first().cloned() else {
            return;
        };
        if !self.active() {
            return;
        }
        // Cifrar y Descifrar admiten varios archivos y carpetas; lo demás, uno.
        if self.section == Section::Encrypt && self.enc.step <= enc_step::REVIEW {
            self.set_encrypt_inputs(&paths);
            return;
        }
        if self.section == Section::Decrypt {
            if self.dec.step != dec_step::RUNNING && self.idle() {
                self.set_decrypt_inputs(ctx, &paths);
            }
            return;
        }
        if !path.is_file() {
            return;
        }
        if self.section == Section::Messages {
            self.receive_file(ctx, path);
            return;
        }
        match self.section {
            Section::Containers => self.inspect_container(ctx, path),
            _ => self.push(
                Level::Info,
                tr("Para usar un archivo arrastrado, abre Cifrar, Descifrar, Contenedores o Mensajes."),
            ),
        }
    }

    /// Archivos y carpetas elegidos para cifrar: uno es una operación normal;
    /// varios, un lote (un contenedor por archivo, junto al original).
    fn set_encrypt_inputs(&mut self, paths: &[PathBuf]) {
        let mut files = logic::expand_inputs(paths).into_iter();
        let Some(first) = files.next() else {
            self.push(Level::Info, tr("No hay archivos que cifrar en lo elegido."));
            return;
        };
        self.set_encrypt_input(first);
        self.enc.extra = files.collect();
    }

    fn set_encrypt_input(&mut self, path: PathBuf) {
        self.drop_note();
        self.enc.extra.clear();
        self.enc.batch = None;
        self.enc.input_size = std::fs::metadata(&path).ok().map(|m| m.len());
        self.enc.output = Some(logic::default_encrypt_output(&path));
        self.enc.input = Some(path);
        self.enc.result = None;
        self.enc.verify = None;
        self.enc.originals = plain::Originals::default();
        self.enc.neutral_name = false;
        self.enc.error = None;
        self.enc.step = enc_step::FILE;
    }

    /// Contenedores elegidos para descifrar: uno sigue el asistente completo;
    /// varios forman un lote.
    fn set_decrypt_inputs(&mut self, ctx: &egui::Context, paths: &[PathBuf]) {
        let mut files = logic::expand_containers(paths);
        if files.is_empty() {
            self.push(Level::Info, tr("No hay contenedores en lo elegido."));
            return;
        }
        let first = files.remove(0);
        if files.is_empty() {
            self.set_decrypt_input(ctx, first);
        } else {
            self.dec = DecryptForm {
                input: Some(first),
                extra: files,
                ..DecryptForm::default()
            };
        }
    }

    fn set_decrypt_input(&mut self, ctx: &egui::Context, path: PathBuf) {
        self.dec = DecryptForm {
            output: Some(logic::default_decrypt_output(&path)),
            input: Some(path.clone()),
            ..DecryptForm::default()
        };
        self.submit_from(ctx, Section::Decrypt, Job::Inspect { input: path });
    }

    fn inspect_container(&mut self, ctx: &egui::Context, path: PathBuf) {
        self.cont.path = Some(path.clone());
        self.cont.verify = None;
        self.cont.error = None;
        self.submit_from(ctx, Section::Containers, Job::Inspect { input: path });
    }

    /// Inspección vigente para `path`, si la hay.
    fn inspection_of(&self, path: Option<&PathBuf>) -> Option<&Result<InspectReport, String>> {
        let (p, r) = self.inspect.as_ref()?;
        (Some(p) == path).then_some(r)
    }

    fn handle_picked(&mut self, ctx: &egui::Context, path: PathBuf) {
        let Some(target) = self.target.take() else {
            return;
        };
        match target {
            Target::MailIn => self.receive_file(ctx, path),
            Target::MailOut(what) => self.send_pending(ctx, what, path),
            Target::MailAttach => self.mail.attach(vec![path]),
            Target::MailNotice => self.notice_picked(path),
            Target::MailAttachment => self.save_attachment(ctx, path),
            Target::MailResend => self.save_again(ctx, path),
            Target::MailGroupDir { cards } => self.send_to_group(ctx, cards, path),
            Target::CheckCopy => self.check_copy(ctx, &path),
            Target::RepairPackage => {
                self.prepare_from(crypton_api::guardian::Action::RepairSoftware, Some(&path))
            }
            Target::LoginKeyFile => self.login_key_file = Some(path),
            Target::RestoreBackup => self.restore.backup = Some(path),
            Target::RestoreKeyFile => self.restore.key_file = Some(path),
            Target::NewKeyFile => {
                if let Some(root) = crypton_api::portable::portable_root() {
                    if crypton_api::portable::is_inside(&root, &path) {
                        self.push(
                            Level::Error,
                            tr("El archivo de clave no puede guardarse dentro del medio: elige otro dispositivo."),
                        );
                        return;
                    }
                }
                let credential = Credential::new(std::mem::take(&mut self.keys.factor_credential));
                self.submit(
                    ctx,
                    Job::SetKeyFile {
                        credential,
                        output: Some(path),
                    },
                );
            }
            Target::EncryptInput => self.set_encrypt_input(path),
            Target::EncryptOutput => {
                // El diálogo ya pidió confirmación si el archivo existía.
                let output = match &self.enc.note {
                    Some(_) => logic::note_output(&path),
                    None => path.clone(),
                };
                // Con otro nombre no ha confirmado nada.
                self.enc.overwrite = output == path && path.exists();
                self.enc.output = Some(output);
                // Manda el nombre que se acaba de escribir.
                self.enc.neutral_name = false;
            }
            Target::DecryptInput => self.set_decrypt_input(ctx, path),
            Target::DecryptOutput => {
                self.dec.overwrite = path.exists();
                self.dec.output = Some(path);
            }
            Target::DecryptDir => self.dec.out_dir = Some(path),
            Target::InspectContainer => self.inspect_container(ctx, path),
            Target::ImportToMedium => {
                if let Some(dir) = containers::medium_containers_dir() {
                    let name = path.file_name().map(PathBuf::from).unwrap_or_default();
                    self.submit(
                        ctx,
                        Job::CopyFile {
                            from: path,
                            to: dir.join(name),
                        },
                    );
                }
            }
            Target::ExportContainer => {
                if let Some(from) = self.cont.path.clone() {
                    self.submit(ctx, Job::CopyFile { from, to: path });
                }
            }
            Target::ImportContact => {
                if let Some(credential) = self.session_credential() {
                    self.submit(ctx, Job::ImportContact { credential, path });
                }
            }
            Target::ImportList => self.submit(ctx, Job::ImportRevocationList { path }),
            Target::IssueList(issuer) => {
                if let Some(credential) = self.session_credential() {
                    self.submit(
                        ctx,
                        Job::IssueRevocationList {
                            credential,
                            issuer,
                            path,
                        },
                    );
                }
            }
            Target::ImportRevocation => self.submit(ctx, Job::ImportRevocation { path }),
            Target::Export(fingerprint) => {
                self.submit(ctx, Job::ExportIdentity { fingerprint, path })
            }
            Target::RevokeRecord(fingerprint, reason) => {
                if let Some(credential) = self.session_credential() {
                    self.submit(
                        ctx,
                        Job::Revoke {
                            credential,
                            fingerprint,
                            reason,
                            path,
                        },
                    );
                }
            }
            Target::RevocationCert(fingerprint) => {
                if let Some(credential) = self.session_credential() {
                    self.submit(
                        ctx,
                        Job::RevocationCert {
                            credential,
                            fingerprint,
                            path,
                        },
                    );
                }
            }
            Target::RotateDir(fingerprint) => {
                if let Some(credential) = self.session_credential() {
                    let name = std::mem::take(&mut self.pending_rotate_name);
                    self.submit(
                        ctx,
                        Job::Rotate {
                            credential,
                            fingerprint,
                            name,
                            dir: path,
                        },
                    );
                }
            }
            Target::ExportChange(fingerprint) => {
                self.submit(ctx, Job::ExportChange { fingerprint, path })
            }
            Target::TestDir => self.start_test_file(&path),
            Target::VerifyBackup => {
                let typed = std::mem::take(&mut self.keys.backup_credential);
                let credential = if typed.is_empty() {
                    self.session_credential()
                } else {
                    Some(Credential::new(typed))
                };
                let account = self.me.as_ref().map(|m| m.name.clone());
                let key_file = self.login_key_file.clone();
                if let Some(credential) = credential {
                    self.submit(
                        ctx,
                        Job::VerifyBackup {
                            account,
                            credential,
                            key_file,
                            path,
                        },
                    );
                }
            }
            Target::Backup => {
                if let Some(credential) = self.session_credential() {
                    self.submit(
                        ctx,
                        Job::Backup {
                            credential,
                            output: path,
                        },
                    );
                }
            }
        }
    }
}

impl eframe::App for CryptonApp {
    /// También se ejecuta con la ventana minimizada.
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_other_processes(ctx);
        // El bloqueo por inactividad no puede depender de que se dibuje.
        self.lock_if_inactive(now_unix());
        self.lock_if_away(ctx);
        self.wipe_editors(ctx);
        self.watch_tick(ctx);
        self.close_guard(ctx);
        self.call_before_lock(ctx);
        crate::clipboard::tick();
        ctx.request_repaint_after(Duration::from_secs(1));
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.draw(ui);
    }
}

impl CryptonApp {
    /// Dibuja la ventana completa (separado de `eframe::App` para poder
    /// renderizar las pantallas en pruebas).
    fn draw(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let dark = self.prefs.appearance.unwrap_or_default().is_dark(&ctx);
        if self.theme_applied != Some(dark) {
            theme::apply(&ctx, dark);
            self.theme_applied = Some(dark);
        }
        ctx.set_zoom_factor(self.zoom);
        i18n::set_lang(self.lang);
        let now = now_unix();

        // Eventos de la máquina de estados de sesión.
        let was_active = self.active();
        if was_active && ctx.input(|i| !i.events.is_empty()) {
            let _ = self.session.use_material(now);
        }
        self.lock_if_inactive(now);
        while let Some(done) = self.worker.poll() {
            self.handle(done);
        }
        if was_active && !self.active() && self.safe_error {
            self.on_locked(tr(
                "Sesión bloqueada: la credencial de la sesión dejó de ser válida.",
            ));
        }
        self.shortcuts(&ctx);
        self.dropped_file(&ctx);
        self.open_pending(&ctx);
        self.mail_housekeeping(&ctx);
        if crate::clipboard::take_notice() {
            let secs = crate::clipboard::KEEP.as_secs();
            let text = trf(
                "Copiado. Se quitará del portapapeles en {} s o al bloquear la sesión.",
                &[&secs],
            );
            self.push(Level::Info, text);
        }
        let covered = self.update_cover(&ctx);
        ctx.request_repaint_after(Duration::from_secs(1));

        // Ancho lógico de la ventana: por debajo de este umbral la barra
        // lateral se pliega a iconos para no recortar el contenido.
        let compact = ui.available_width() < 820.0;
        egui::Panel::top("header")
            .frame(
                egui::Frame::new()
                    .fill(theme::NAVY)
                    .inner_margin(egui::Margin::symmetric(12, 7)),
            )
            .show(ui, |ui| self.header(ui));
        egui::Panel::bottom("footer")
            .frame(
                egui::Frame::new()
                    .fill(theme::surface())
                    .inner_margin(egui::Margin::symmetric(12, 3))
                    .stroke(egui::Stroke::new(1.0, theme::line())),
            )
            .show(ui, |ui| self.footer(ui));

        let blocked = matches!(self.startup, Startup::Blocked(_));
        if self.active() && !blocked {
            egui::Panel::left("nav")
                .resizable(false)
                .exact_size(if compact { 48.0 } else { 172.0 })
                .frame(
                    egui::Frame::new()
                        .fill(theme::NAVY_DARK)
                        .inner_margin(egui::Margin::symmetric(6, 4)),
                )
                .show(ui, |ui| self.sidebar(ui, compact));
        }

        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(theme::paper())
                    .inner_margin(egui::Margin::symmetric(18, 12)),
            )
            .show(ui, |ui| {
                // Todo el contenido se desplaza: con la ventana pequeña aparecen
                // barras de desplazamiento en lugar de recortarse.
                let full = ui.available_width();
                let width = full.min(860.0);
                // En pantallas anchas el contenido queda centrado.
                let margin = ((full - width) / 2.0).floor();
                if self.active() && ctx.input(|i| !i.raw.hovered_files.is_empty()) {
                    theme::notice(
                        ui,
                        Level::Info,
                        tr("Suelta el archivo para usarlo en esta sección."),
                    );
                }
                if covered {
                    self.cover_screen(ui);
                    return;
                }
                egui::ScrollArea::both()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.horizontal_top(|ui| {
                            ui.add_space(margin);
                            ui.vertical(|ui| {
                                ui.set_max_width(width);
                                self.screen(ui);
                            });
                        });
                    });
            });

        if self.active() {
            self.revoke_window(&ctx);
            self.rotate_window(&ctx);
            self.fingerprint_window(&ctx);
            if !covered {
                self.mail_window(&ctx);
            }
        }
        self.plan_window(&ctx);
        self.plain_window(&ctx);
        self.help_window(&ctx);
        self.lock_warning(&ctx);
        self.dialog.update(&ctx);
        if let Some(paths) = self.dialog.take_picked_multiple() {
            let target = self.target.take();
            if self.active() {
                match target {
                    Some(Target::DecryptInput) => self.set_decrypt_inputs(&ctx, &paths),
                    Some(Target::MailAttach) => self.mail.attach(paths),
                    _ => self.set_encrypt_inputs(&paths),
                }
            }
        }
        if let Some(path) = self.dialog.take_picked() {
            let before_session = matches!(
                self.target,
                Some(
                    Target::RepairPackage
                        | Target::LoginKeyFile
                        | Target::RestoreBackup
                        | Target::RestoreKeyFile
                )
            );
            if self.active() || before_session {
                self.handle_picked(&ctx, path);
            }
        }
    }
}

// ---------------------------------------------------------------- utilidades

fn clear(s: &mut String) {
    // Sobrescribe antes de vaciar para no dejar la credencial en el búfer.
    let n = s.len();
    s.clear();
    s.push_str(&"\0".repeat(n));
    s.clear();
}

fn warnings_text(warnings: &[String]) -> String {
    warnings
        .iter()
        .map(|w| format!("\n⚠ {}", tr_dyn(w)))
        .collect()
}

fn warn_if(level: Level, warnings: &[String]) -> Level {
    if warnings.is_empty() || level == Level::Error {
        level
    } else {
        Level::Warn
    }
}

fn signature_level(s: &crypton_api::SignatureStatus) -> Level {
    match s {
        _ if s.is_trusted() => Level::Ok,
        crypton_api::SignatureStatus::Unsigned => Level::Info,
        _ => Level::Warn,
    }
}

fn trust_text(t: &crypton_api::TrustState) -> RichText {
    match t {
        crypton_api::TrustState::Active => RichText::new(tr("✔ activa")).color(theme::ok()),
        other => RichText::new(format!("✖ {}", i18n::trust(other))).color(theme::err()),
    }
}

fn kind_text(local: bool) -> &'static str {
    if local {
        tr("propia")
    } else {
        tr("contacto")
    }
}

/// Textos del diálogo de archivos: los de la biblioteca están en inglés.
fn file_dialog_labels(lang: Lang) -> FileDialogLabels {
    if lang == Lang::En {
        return FileDialogLabels::default();
    }
    FileDialogLabels {
        title_select_directory: "Abrir carpeta".into(),
        title_select_file: "Abrir archivo".into(),
        title_select_multiple: "Abrir varios".into(),
        title_save_file: "Guardar archivo".into(),
        cancel: "Cancelar".into(),
        overwrite: "Sobrescribir".into(),
        reload: "⟲  Recargar".into(),
        working_directory: "↗  Abrir directorio de trabajo".into(),
        select_all: "Seleccionar todo".into(),
        show_hidden: " Mostrar archivos ocultos".into(),
        show_system_files: " Mostrar archivos del sistema".into(),
        heading_pinned: "Fijados".into(),
        heading_places: "Lugares".into(),
        heading_devices: "Dispositivos".into(),
        heading_removable_devices: "Extraíbles".into(),
        home_dir: "Inicio".into(),
        desktop_dir: "Escritorio".into(),
        documents_dir: "Documentos".into(),
        downloads_dir: "Descargas".into(),
        audio_dir: "Música".into(),
        pictures_dir: "Imágenes".into(),
        videos_dir: "Vídeos".into(),
        pin_folder: "Fijar carpeta".into(),
        unpin_folder: "Quitar carpeta".into(),
        rename_pinned_folder: "Renombrar carpeta".into(),
        selected_directory: "Carpeta seleccionada:".into(),
        selected_file: "Archivo seleccionado:".into(),
        selected_items: "Elementos seleccionados:".into(),
        file_name: "Nombre:".into(),
        file_filter_all_files: "Todos los archivos".into(),
        save_extension_any: "Cualquiera".into(),
        open_button: "Abrir".into(),
        save_button: "Guardar".into(),
        cancel_button: "Cancelar".into(),
        overwrite_file_modal_text: "ya existe. ¿Quieres sobrescribirlo?".into(),
        err_empty_folder_name: "El nombre de la carpeta no puede estar vacío".into(),
        err_empty_file_name: "El nombre del archivo no puede estar vacío".into(),
        err_directory_exists: "Ya existe una carpeta con ese nombre".into(),
        err_file_exists: "Ya existe un archivo con ese nombre".into(),
    }
}

/// Selector de identidad; `label` es la etiqueta visible que lo nombra
/// (accesibilidad: lectores de pantalla).
fn pick_identity(
    ui: &mut egui::Ui,
    id: &str,
    label: egui::Id,
    value: &mut Option<Fingerprint>,
    options: &[(Fingerprint, String)],
) {
    if value.is_some_and(|v| !options.iter().any(|(f, _)| *f == v)) {
        *value = None;
    }
    let shown = value
        .and_then(|v| options.iter().find(|(f, _)| *f == v))
        .map(|(_, n)| n.clone())
        .unwrap_or_else(|| tr("(elige)").into());
    egui::ComboBox::from_id_salt(id)
        .selected_text(shown)
        .show_ui(ui, |ui| {
            for (fp, name) in options {
                ui.selectable_value(value, Some(*fp), name);
            }
        })
        .response
        .labelled_by(label);
}

impl CryptonApp {
    /// Pantalla de la zona central según el estado.
    fn screen(&mut self, ui: &mut egui::Ui) {
        if let Startup::Blocked(r) = &self.startup {
            let r = r.clone();
            self.blocked_screen(ui, &r);
        } else if !self.has_keystore {
            self.init_screen(ui);
        } else if !self.active() {
            self.unlock_screen(ui);
        } else {
            if matches!(self.availability(self.section), Availability::NotForRole) {
                self.section = Section::Home;
            }
            if let Some(w) = self.failed_logins.clone() {
                theme::notice(ui, Level::Warn, w);
                if ui.button(tr("Entendido")).clicked() {
                    self.failed_logins = None;
                }
                ui.add_space(6.0);
            }
            match self.section {
                Section::Home => self.home_screen(ui),
                Section::Encrypt => self.encrypt_screen(ui),
                Section::Decrypt => self.decrypt_screen(ui),
                Section::Containers => self.containers_screen(ui),
                Section::Identities => self.identities_screen(ui),
                Section::Messages => self.messages_screen(ui),
                Section::Guardian => self.guardian_screen(ui),
                Section::Settings => self.settings_screen(ui),
            }
        }
    }
}
