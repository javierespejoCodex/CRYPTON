//! Vista de la aplicación de escritorio.
//!
//! La interfaz solo recoge datos, llama a la API mediante el trabajador y
//! muestra resultados (RF-19): no contiene lógica criptográfica.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Duration;

use crypton_api::portable::{self, InstallMode, MediumReport, SignatureCheck, Startup};
use crypton_api::{
    now_unix, AccountSummary, Credential, DiagnosticReport, Error, Fingerprint, IdentitySummary,
    InspectReport, PlatformInfo, Profile, RevocationFreshness, RevocationReason, RevocationStatus,
    Role, Session, SessionState, SignatureStatus, StaleAction, TrustState, DAY_SECS,
    MIN_CREDENTIAL_LEN,
};
use eframe::egui::{self, Color32, RichText};
use egui_file_dialog::{FileDialog, FileDialogLabels};

use crate::logic::{self, INACTIVITY_TIMEOUT_SECS};
use crate::worker::{Done, Job, Outcome, Worker};

const WARN: Color32 = Color32::from_rgb(0xB0, 0x6A, 0x00);
const ERR: Color32 = Color32::from_rgb(0xC0, 0x30, 0x30);
const OK: Color32 = Color32::from_rgb(0x1E, 0x8C, 0x4E);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Encrypt,
    Decrypt,
    Identities,
    Backup,
    Admin,
}

/// Para qué se abrió el diálogo de archivos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    EncryptInput,
    EncryptOutput,
    DecryptInput,
    DecryptOutput,
    ImportContact,
    ImportRevocation,
    Export(Fingerprint),
    RevokeRecord(Fingerprint, RevocationReason),
    RevocationCert(Fingerprint),
    RotateDir(Fingerprint),
    Backup,
    VerifyBackup,
    IssueList(Fingerprint),
    ImportList,
    /// Archivo de clave para desbloquear (pantalla bloqueada).
    LoginKeyFile,
    /// Dónde guardar un archivo de clave nuevo.
    NewKeyFile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Level {
    Info,
    Ok,
    Warn,
    Error,
}

#[derive(Debug, Default)]
struct EncryptForm {
    input: Option<PathBuf>,
    output: Option<PathBuf>,
    selected: BTreeSet<Fingerprint>,
    /// Identidad propia con la que firmar (CU-02); `None`: sin firma.
    sign_as: Option<Fingerprint>,
    /// La firma se propone por defecto una sola vez; luego manda el usuario.
    sign_defaulted: bool,
    overwrite: bool,
    confirming: bool,
    result: Option<String>,
}

#[derive(Debug, Default)]
struct DecryptForm {
    input: Option<PathBuf>,
    output: Option<PathBuf>,
    overwrite: bool,
    inspect: Option<InspectReport>,
    result: Option<(Level, String)>,
}

#[derive(Debug)]
struct RotateDialog {
    fingerprint: Fingerprint,
    old_name: String,
    new_name: String,
}

/// Formulario de cambio de credencial y de comprobación de copias.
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

/// Formulario de la pestaña Administración.
struct AdminForm {
    new_name: String,
    new_role: Role,
    new_credential: String,
    new_confirm: String,
    max_age_days: String,
    on_stale: Option<StaleAction>,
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
            max_age_days: String::new(),
            on_stale: None,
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
    session: Session<Credential>,
    identities: Vec<IdentitySummary>,
    accounts: Vec<AccountSummary>,
    revocation: Option<RevocationStatus>,
    /// Cuenta elegida en la pantalla de desbloqueo.
    login_account: Option<String>,
    /// Archivo de clave elegido para desbloquear (segundo factor).
    login_key_file: Option<PathBuf>,
    /// Comprobación del medio portable al arrancar (SC-02).
    startup: Startup,
    /// Cuenta de la sesión activa y su rol.
    me: Option<AccountSummary>,
    tab: Tab,

    cred_input: String,
    cred_confirm: String,
    new_identity_name: String,
    enc: EncryptForm,
    dec: DecryptForm,
    revoke: Option<RevokeDialog>,
    rotate: Option<RotateDialog>,
    pending_rotate_name: String,
    keys: KeysForm,
    admin: AdminForm,
    diagnostic: Option<DiagnosticReport>,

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
        let (worker, open_error) = Worker::new(&home);
        let (has_keystore, identities, profile, view) = worker.snapshot();
        let mut app = Self {
            home,
            platform: PlatformInfo::detect(),
            worker,
            has_keystore,
            profile,
            init_profile,
            session: Session::new(INACTIVITY_TIMEOUT_SECS),
            identities,
            accounts: view.accounts,
            revocation: view.revocation,
            login_account: None,
            login_key_file: None,
            startup,
            me: None,
            tab: Tab::Encrypt,
            cred_input: String::new(),
            cred_confirm: String::new(),
            new_identity_name: String::new(),
            enc: EncryptForm::default(),
            dec: DecryptForm::default(),
            revoke: None,
            rotate: None,
            pending_rotate_name: String::new(),
            keys: KeysForm::default(),
            admin: AdminForm::default(),
            diagnostic: None,
            dialog: FileDialog::new()
                .labels(spanish_labels())
                .id(egui::Id::unique("crypton-file-dialog")),
            target: None,
            messages: vec![],
        };
        if let Some(e) = open_error {
            app.push(Level::Error, format!("No se pudo abrir el almacén: {e}"));
        }
        if let Startup::Intact(r) = &app.startup {
            let (level, msg) = match &r.signature {
                SignatureCheck::Verified { key_id } => (
                    Level::Ok,
                    format!("Software del medio comprobado: íntegro y firmado (clave {key_id})."),
                ),
                _ => (
                    Level::Warn,
                    "Software del medio íntegro, pero esta compilación no incluye la clave de publicación: su autenticidad no se ha comprobado.".to_owned(),
                ),
            };
            let warnings: Vec<String> = r
                .warnings
                .iter()
                .filter(|w| !w.contains("clave de publicación"))
                .cloned()
                .collect();
            app.push(level, msg);
            for w in warnings {
                app.push(Level::Warn, w);
            }
        }
        app
    }

    fn push(&mut self, level: Level, msg: impl Into<String>) {
        self.messages.push((level, msg.into()));
        let n = self.messages.len();
        if n > 6 {
            self.messages.drain(..n - 6);
        }
    }

    fn active(&self) -> bool {
        matches!(self.session.state(), SessionState::Active { .. })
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

    fn revocation_warning(&self) -> Option<String> {
        self.revocation.as_ref()?.warning(now_unix())
    }

    /// Credencial de la sesión activa, registrando actividad. `None` si la
    /// sesión ha expirado (la interfaz pasa a la pantalla de desbloqueo).
    fn session_credential(&mut self) -> Option<Credential> {
        self.session.use_material(now_unix()).ok().cloned()
    }

    fn submit(&mut self, ctx: &egui::Context, job: Job) {
        let ctx = ctx.clone();
        self.worker.submit(job, move || ctx.request_repaint());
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
    /// credenciales; las rutas elegidas se conservan.
    fn on_locked(&mut self, why: &str) {
        self.session.lock();
        clear(&mut self.cred_input);
        clear(&mut self.cred_confirm);
        self.enc.confirming = false;
        self.enc.result = None;
        self.dec.inspect = None;
        self.dec.result = None;
        self.revoke = None;
        self.rotate = None;
        self.keys.clear();
        self.admin.clear();
        self.diagnostic = None;
        self.push(Level::Info, why);
    }

    /// Tras autenticarse, la pestaña inicial depende del rol.
    fn start_session(&mut self, credential: Credential, me: AccountSummary, now: u64) {
        self.session.on_authenticated(credential, now);
        let keys = me.role.has_key_access();
        self.me = Some(me);
        if !keys {
            self.tab = Tab::Admin;
        } else if self.tab == Tab::Admin && !self.is_admin() {
            self.tab = Tab::Encrypt;
        }
    }

    fn handle(&mut self, done: Done) {
        let now = now_unix();
        self.has_keystore = done.profile.is_some();
        self.profile = done.profile;
        self.identities = done.identities;
        self.accounts = done.view.accounts;
        self.revocation = done.view.revocation;
        match done.result {
            Ok(Outcome::Initialized(c, me)) => {
                self.start_session(c, me, now);
                self.push(
                    Level::Ok,
                    "Almacén creado. Crea ahora tu identidad en la pestaña Identidades.",
                );
                self.tab = Tab::Identities;
            }
            Ok(Outcome::CredentialChanged(c)) => {
                // La sesión sigue activa, ahora con la credencial nueva.
                self.session.on_authenticated(c, now);
                self.keys.clear();
                self.push(
                    Level::Ok,
                    "Credencial cambiada. Las copias anteriores siguen usando la credencial antigua: haz una copia nueva.",
                );
            }
            Ok(Outcome::KeyFileChanged(path)) => {
                if let Some(me) = self.me.as_mut() {
                    me.key_file = path.is_some();
                }
                self.keys.factor_credential.clear();
                match path {
                    Some(p) => {
                        self.push(
                            Level::Ok,
                            format!(
                                "Tu cuenta exige desde ahora el archivo de clave {}. Guárdalo fuera del medio y haz una copia. Las copias de seguridad anteriores no lo exigen: haz una nueva.",
                                p.display()
                            ),
                        );
                        self.login_key_file = Some(p);
                    }
                    None => self.push(Level::Ok, "Tu cuenta ya no exige archivo de clave."),
                }
            }
            Ok(Outcome::Unlocked(c, me)) => {
                let m = format!("Sesión desbloqueada: «{}» ({}).", me.name, me.role);
                self.start_session(c, me, now);
                self.push(Level::Ok, m);
            }
            Ok(Outcome::Diagnosed(r)) => {
                let level = if r.findings.is_empty() {
                    Level::Ok
                } else {
                    Level::Warn
                };
                self.push(
                    level,
                    format!("Diagnóstico: {} problemas.", r.findings.len()),
                );
                self.diagnostic = Some(r);
            }
            Ok(Outcome::Message(m)) => {
                self.new_identity_name.clear();
                self.push(Level::Ok, m);
            }
            Ok(Outcome::Encrypted(r)) => {
                let to: Vec<String> = r.recipients.iter().map(|i| i.name.clone()).collect();
                let signed = match &r.signed_by {
                    Some(i) => format!("{} ({})", i.name, i.fingerprint.display_short()),
                    None => "sin firma".into(),
                };
                self.enc.result = Some(format!(
                    "Contenedor: {}\nHuella SHA-256: {}\n{} → {} en {} bloques\nDestinatarios: {}\nFirma: {signed}{}",
                    r.output.display(),
                    r.container_sha256,
                    logic::human_bytes(r.plaintext_len),
                    logic::human_bytes(r.container_len),
                    r.blocks,
                    to.join(", "),
                    warnings_text(&r.warnings)
                ));
                self.push(Level::Ok, format!("Cifrado: {}", r.output.display()));
                for w in &r.warnings {
                    self.push(Level::Warn, format!("Aviso: {w}"));
                }
            }
            Ok(Outcome::Decrypted(r)) => {
                let m = format!(
                    "Verificado y descifrado en {} ({}, como «{}»).\nAutoría: {}.{}",
                    r.output.display(),
                    logic::human_bytes(r.plaintext_len),
                    r.recipient.name,
                    r.signature.describe(),
                    warnings_text(&r.warnings)
                );
                let level = warn_if(signature_level(&r.signature), &r.warnings);
                self.dec.result = Some((level, m.clone()));
                self.push(level, m);
            }
            Ok(Outcome::Verified(r)) => {
                let m = format!(
                    "Contenedor íntegro: {}, {} bloques, para «{}».\nAutoría: {}.{}",
                    logic::human_bytes(r.plaintext_len),
                    r.blocks,
                    r.recipient.name,
                    r.signature.describe(),
                    warnings_text(&r.warnings)
                );
                let level = warn_if(signature_level(&r.signature), &r.warnings);
                self.dec.result = Some((level, m.clone()));
                self.push(level, m);
            }
            Ok(Outcome::Inspected(r)) => self.dec.inspect = Some(r),
            Err(e) => {
                if done.was_unlock {
                    self.session.on_auth_failed(&e, now);
                } else if e.is_authentication() {
                    // La credencial de la sesión ya no sirve: estado seguro.
                    self.session.critical_failure();
                }
                if e.is_integrity()
                    || matches!(
                        e,
                        Error::NotRecipient
                            | Error::UntrustedSignature(_)
                            | Error::StaleRevocationList(_)
                    )
                {
                    self.dec.result = Some((Level::Error, e.to_string()));
                }
                self.push(Level::Error, e.to_string());
            }
        }
    }

    // ---------------------------------------------------------------- vistas

    fn top_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading(RichText::new("CRYPTON").strong());
            ui.label(RichText::new(format!("v{}", env!("CARGO_PKG_VERSION"))).weak());
            if let Some(p) = self.profile {
                ui.label(RichText::new(format!("perfil {p}")).weak());
            }
            if !matches!(self.startup, Startup::NotPortable) {
                ui.label(RichText::new("medio portable").weak())
                    .on_hover_text(self.home.display().to_string());
            }
            if let (Some(me), true) = (&self.me, self.active()) {
                ui.label(RichText::new(format!("cuenta «{}» ({})", me.name, me.role)).weak());
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if let SessionState::Active { last_activity, .. } = self.session.state() {
                    if ui
                        .button("🔒 Bloquear")
                        .on_hover_text("Bloquea la sesión (CU-08)")
                        .clicked()
                    {
                        self.on_locked("Sesión bloqueada.");
                    } else {
                        let left = logic::seconds_to_autolock(last_activity, now_unix());
                        ui.label(
                            RichText::new(format!(
                                "Bloqueo automático en {}:{:02}",
                                left / 60,
                                left % 60
                            ))
                            .weak(),
                        );
                    }
                }
            });
        });
        // SC-04: advertencia permanente de equipo no confiable.
        egui::Frame::new()
            .fill(Color32::from_rgb(0xFF, 0xF3, 0xD6))
            .inner_margin(6.0)
            .corner_radius(4.0)
            .show(ui, |ui| {
                ui.label(
                    RichText::new(
                        "⚠ Prototipo de investigación, no certificado. Úsalo solo en equipos de confianza: \
                         un equipo comprometido puede capturar tu credencial y el contenido en claro.",
                    )
                    .color(Color32::from_rgb(0x6B, 0x45, 0x00)),
                );
                if !self.platform.declared {
                    ui.label(
                        RichText::new(format!(
                            "Plataforma {} / {} no declarada: sin garantías.",
                            self.platform.os, self.platform.arch
                        ))
                        .color(ERR),
                    );
                }
            });
    }

    fn status_bar(&mut self, ui: &mut egui::Ui) {
        ui.add_space(2.0);
        if let Some(label) = self.worker.busy() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(label);
            });
        }
        for (level, msg) in self.messages.iter().rev().take(3) {
            ui.label(RichText::new(msg).color(color(*level)));
        }
        ui.add_space(2.0);
    }

    fn init_screen(&mut self, ui: &mut egui::Ui) {
        ui.heading("Crear almacén de claves");
        ui.label(format!("Directorio de datos: {}", self.home.display()));
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.label("Perfil:");
            for p in [Profile::Desktop, Profile::Portable, Profile::Minimal] {
                ui.radio_value(&mut self.init_profile, p, p.name());
            }
        });
        ui.label(
            RichText::new("El perfil fija el coste de Argon2id y el tamaño de bloque (provisional, D-09/D-10).")
                .weak(),
        );
        ui.add_space(8.0);
        password_field(
            ui,
            &mut self.cred_input,
            &format!("Nueva credencial (mínimo {MIN_CREDENTIAL_LEN} caracteres)"),
        );
        password_field(ui, &mut self.cred_confirm, "Repite la credencial");
        let long_enough = self.cred_input.chars().count() >= MIN_CREDENTIAL_LEN;
        let same = self.cred_input == self.cred_confirm;
        if !self.cred_confirm.is_empty() && !same {
            ui.colored_label(ERR, "Las credenciales no coinciden.");
        }
        ui.label(
            RichText::new("Se creará la cuenta «admin». Si pierdes su credencial y no hay otra cuenta de administrador, no hay forma de recuperar las claves.")
                .color(WARN),
        );
        let enabled = long_enough && same && self.worker.busy().is_none();
        if ui
            .add_enabled(enabled, egui::Button::new("Crear almacén"))
            .clicked()
        {
            let credential = Credential::new(std::mem::take(&mut self.cred_input));
            clear(&mut self.cred_confirm);
            let job = Job::Init {
                home: self.home.clone(),
                profile: self.init_profile,
                credential,
            };
            self.submit(ui.ctx(), job);
        }
    }

    fn unlock_screen(&mut self, ui: &mut egui::Ui) {
        ui.add_space(40.0);
        ui.vertical_centered(|ui| {
            ui.heading("🔒 Sesión bloqueada");
            ui.label(format!("Almacén: {}", self.home.display()));
            ui.add_space(12.0);
            if let SessionState::Blocked { until } = self.session.state() {
                let left = until.saturating_sub(now_unix());
                ui.colored_label(
                    ERR,
                    format!("Demasiados intentos fallidos. Espera {left} s."),
                );
                return;
            }
            // Con varias cuentas hay que elegir con cuál se entra (CU-07).
            let several = self.accounts.len() > 1;
            if several {
                let shown = self
                    .login_account
                    .clone()
                    .unwrap_or_else(|| "Elige tu cuenta".into());
                egui::ComboBox::from_id_salt("login-account")
                    .selected_text(shown)
                    .width(260.0)
                    .show_ui(ui, |ui| {
                        for a in &self.accounts {
                            ui.selectable_value(
                                &mut self.login_account,
                                Some(a.name.clone()),
                                format!("{} ({})", a.name, a.role),
                            );
                        }
                    });
            } else {
                self.login_account = None;
            }
            // Segundo factor (D-03 A): solo si la cuenta elegida lo exige.
            let chosen = match &self.login_account {
                Some(n) => self.accounts.iter().find(|a| &a.name == n),
                None if !several => self.accounts.first(),
                None => None,
            };
            let needs_key_file = chosen.is_some_and(|a| a.key_file);
            if needs_key_file {
                ui.horizontal(|ui| {
                    ui.add_space((ui.available_width() - 360.0).max(0.0) / 2.0);
                    let shown = self
                        .login_key_file
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "sin elegir".into());
                    ui.label(format!("Archivo de clave: {shown}"));
                    if ui.button("Elegir…").clicked() {
                        self.target = Some(Target::LoginKeyFile);
                        self.dialog.pick_file();
                    }
                });
            }
            let resp = ui.add(
                egui::TextEdit::singleline(&mut self.cred_input)
                    .password(true)
                    .hint_text("Credencial")
                    .desired_width(260.0),
            );
            let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let can = !self.cred_input.is_empty()
                && self.worker.busy().is_none()
                && (!several || self.login_account.is_some())
                && (!needs_key_file || self.login_key_file.is_some());
            if (ui
                .add_enabled(can, egui::Button::new("Desbloquear"))
                .clicked()
                || enter)
                && can
            {
                let credential = Credential::new(std::mem::take(&mut self.cred_input));
                let account = self.login_account.clone();
                let key_file = if needs_key_file {
                    self.login_key_file.clone()
                } else {
                    None
                };
                self.submit(
                    ui.ctx(),
                    Job::Unlock {
                        account,
                        credential,
                        key_file,
                    },
                );
            }
        });
    }

    fn encrypt_tab(&mut self, ui: &mut egui::Ui) {
        ui.heading("Cifrar un archivo");
        if let Some(w) = self.revocation_warning() {
            let reject = self
                .revocation
                .as_ref()
                .is_some_and(|r| r.on_stale == StaleAction::Reject);
            ui.colored_label(
                if reject { ERR } else { WARN },
                format!(
                    "⚠ {w}{}",
                    if reject {
                        " La política rechaza cifrar a contactos hasta entonces."
                    } else {
                        ""
                    }
                ),
            );
        }
        ui.add_space(6.0);
        if path_row(ui, "Archivo", self.enc.input.clone().as_ref(), "Elegir…") {
            self.target = Some(Target::EncryptInput);
            self.dialog.pick_file();
        }
        ui.add_space(6.0);
        ui.label(RichText::new("Destinatarios").strong());
        if self.identities.is_empty() {
            ui.label(
                "No hay identidades: crea la tuya o importa contactos en la pestaña Identidades.",
            );
        }
        egui::Grid::new("recipients")
            .striped(true)
            .num_columns(4)
            .show(ui, |ui| {
                for id in &self.identities {
                    let mut on = self.enc.selected.contains(&id.fingerprint);
                    let enabled = id.trust.is_active();
                    if ui
                        .add_enabled(enabled, egui::Checkbox::new(&mut on, &id.name))
                        .changed()
                    {
                        self.enc.confirming = false;
                        if on {
                            self.enc.selected.insert(id.fingerprint);
                        } else {
                            self.enc.selected.remove(&id.fingerprint);
                        }
                    }
                    ui.label(if id.local { "propia" } else { "contacto" });
                    ui.label(RichText::new(id.fingerprint.display_short()).monospace());
                    ui.label(trust_text(&id.trust));
                    ui.end_row();
                }
            });
        // Quitar de la selección identidades que ya no existen o fueron revocadas.
        let valid: BTreeSet<Fingerprint> = self
            .identities
            .iter()
            .filter(|i| i.trust.is_active())
            .map(|i| i.fingerprint)
            .collect();
        self.enc.selected.retain(|f| valid.contains(f));

        // Firma (CU-02): por defecto, la primera identidad propia activa.
        let signers: Vec<(Fingerprint, String)> = self
            .identities
            .iter()
            .filter(|i| i.local && i.trust.is_active())
            .map(|i| {
                (
                    i.fingerprint,
                    format!("{} ({})", i.name, i.fingerprint.display_short()),
                )
            })
            .collect();
        if !self.enc.sign_defaulted && !signers.is_empty() {
            self.enc.sign_as = Some(signers[0].0);
            self.enc.sign_defaulted = true;
        }
        if let Some(fp) = self.enc.sign_as {
            if !signers.iter().any(|(f, _)| *f == fp) {
                self.enc.sign_as = None;
            }
        }
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label("Firmar como:");
            let current = self
                .enc
                .sign_as
                .and_then(|fp| signers.iter().find(|(f, _)| *f == fp))
                .map(|(_, n)| n.clone())
                .unwrap_or_else(|| "sin firma".into());
            let before = self.enc.sign_as;
            egui::ComboBox::from_id_salt("sign-as")
                .selected_text(current)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.enc.sign_as, None, "sin firma");
                    for (fp, name) in &signers {
                        ui.selectable_value(&mut self.enc.sign_as, Some(*fp), name);
                    }
                });
            if self.enc.sign_as != before {
                self.enc.confirming = false;
            }
        });
        ui.label(
            RichText::new(if self.enc.sign_as.is_some() {
                "Los destinatarios podrán comprobar que lo enviaste tú. Solo ellos ven quién firma."
            } else {
                "Sin firma, los destinatarios no pueden saber quién creó el contenedor."
            })
            .small()
            .weak(),
        );

        ui.add_space(6.0);
        let out = self.enc.output.clone();
        if path_row(ui, "Guardar como", out.as_ref(), "Cambiar…") {
            self.target = Some(Target::EncryptOutput);
            self.dialog.save_file();
        }
        ui.checkbox(&mut self.enc.overwrite, "Sobrescribir si ya existe");

        let selected: Vec<Fingerprint> = self.enc.selected.iter().copied().collect();
        let check = logic::check_recipients(&self.identities, &selected);
        for e in &check.errors {
            ui.colored_label(ERR, e);
        }
        for w in &check.warnings {
            ui.colored_label(WARN, w);
        }

        let ready = self.enc.input.is_some()
            && self.enc.output.is_some()
            && check.can_encrypt()
            && self.worker.busy().is_none();
        ui.add_space(6.0);
        if !self.enc.confirming {
            if ui
                .add_enabled(ready, egui::Button::new("Cifrar…"))
                .clicked()
            {
                self.enc.confirming = true;
                self.enc.result = None;
            }
        } else {
            // RNF-14: resumen explícito antes de cifrar.
            let names: Vec<String> = self
                .identities
                .iter()
                .filter(|i| self.enc.selected.contains(&i.fingerprint))
                .map(|i| format!("{} ({})", i.name, i.fingerprint.display_short()))
                .collect();
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.label(RichText::new("Confirma la operación").strong());
                if let Some(i) = &self.enc.input {
                    ui.label(format!("Archivo: {}", i.display()));
                }
                ui.label(format!("Para: {}", names.join(", ")));
                let signer = self
                    .enc
                    .sign_as
                    .and_then(|fp| self.identities.iter().find(|i| i.fingerprint == fp))
                    .map(|i| format!("{} ({})", i.name, i.fingerprint.display_short()))
                    .unwrap_or_else(|| "sin firma".into());
                ui.label(format!("Firma: {signer}"));
                if let Some(o) = &self.enc.output {
                    ui.label(format!("Salida: {}", o.display()));
                }
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(ready, egui::Button::new("Confirmar y cifrar"))
                        .clicked()
                    {
                        self.enc.confirming = false;
                        if let (Some(credential), Some(input), Some(output)) = (
                            self.session_credential(),
                            self.enc.input.clone(),
                            self.enc.output.clone(),
                        ) {
                            let job = Job::Encrypt {
                                credential,
                                input,
                                output,
                                recipients: selected.clone(),
                                sign_as: self.enc.sign_as,
                                overwrite: self.enc.overwrite,
                            };
                            self.submit(ui.ctx(), job);
                        }
                    }
                    if ui.button("Cancelar").clicked() {
                        self.enc.confirming = false;
                    }
                });
            });
        }
        if let Some(r) = &self.enc.result {
            ui.add_space(6.0);
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.colored_label(OK, "✔ Contenedor creado");
                ui.add(egui::Label::new(RichText::new(r).monospace()).selectable(true));
            });
        }
    }

    fn decrypt_tab(&mut self, ui: &mut egui::Ui) {
        ui.heading("Abrir un contenedor");
        ui.add_space(6.0);
        if path_row(ui, "Contenedor", self.dec.input.clone().as_ref(), "Elegir…") {
            self.target = Some(Target::DecryptInput);
            self.dialog.pick_file();
        }

        if let Some(r) = &self.dec.inspect {
            ui.add_space(6.0);
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.label(RichText::new("Metadatos públicos").strong());
                ui.label(format!(
                    "CRP {}.{} · {} · bloque {} · {}",
                    r.info.version.0,
                    r.info.version.1,
                    r.info.suite_name.unwrap_or("suite desconocida"),
                    logic::human_bytes(r.info.block_size as u64),
                    logic::human_bytes(r.container_len),
                ));
                ui.label(if r.info.signed {
                    "Firmado: el remitente solo se muestra al descifrar o verificar."
                } else {
                    "Sin firma."
                });
                ui.label(format!("Destinatarios: {}", r.recipients.len()));
                for (key_ref, id) in &r.recipients {
                    let who = match id {
                        Some(i) => format!(
                            "{} ({}, {})",
                            i.name,
                            if i.local { "propia" } else { "contacto" },
                            i.trust
                        ),
                        None => "desconocido".into(),
                    };
                    ui.label(RichText::new(format!("  {}…  {who}", &key_ref[..16])).monospace());
                }
                match logic::openable_by_me(r) {
                    Some(me) => ui.colored_label(OK, format!("Puedes abrirlo como «{}».", me.name)),
                    None => ui.colored_label(
                        ERR,
                        "Ninguna identidad propia activa figura como destinataria.",
                    ),
                };
                ui.label(
                    RichText::new("La autenticidad solo se garantiza al verificar o descifrar.")
                        .weak(),
                );
            });
        }

        ui.add_space(6.0);
        let out = self.dec.output.clone();
        if path_row(ui, "Guardar como", out.as_ref(), "Cambiar…") {
            self.target = Some(Target::DecryptOutput);
            self.dialog.save_file();
        }
        ui.checkbox(&mut self.dec.overwrite, "Sobrescribir si ya existe");

        let idle = self.worker.busy().is_none();
        ui.horizontal(|ui| {
            let has_input = self.dec.input.is_some();
            if ui
                .add_enabled(has_input && idle, egui::Button::new("Verificar"))
                .on_hover_text("Comprueba todo el contenedor sin escribir nada (CU-04)")
                .clicked()
            {
                if let (Some(credential), Some(input)) =
                    (self.session_credential(), self.dec.input.clone())
                {
                    self.dec.result = None;
                    self.submit(ui.ctx(), Job::Verify { credential, input });
                }
            }
            if ui
                .add_enabled(
                    has_input && self.dec.output.is_some() && idle,
                    egui::Button::new("Descifrar"),
                )
                .on_hover_text("El archivo solo aparece si todo el contenedor es auténtico (CU-03)")
                .clicked()
            {
                if let (Some(credential), Some(input), Some(output)) = (
                    self.session_credential(),
                    self.dec.input.clone(),
                    self.dec.output.clone(),
                ) {
                    self.dec.result = None;
                    let job = Job::Decrypt {
                        credential,
                        input,
                        output,
                        overwrite: self.dec.overwrite,
                    };
                    self.submit(ui.ctx(), job);
                }
            }
        });
        if let Some((level, msg)) = &self.dec.result {
            ui.colored_label(color(*level), msg);
        }
    }

    fn identities_tab(&mut self, ui: &mut egui::Ui) {
        ui.heading("Identidades");
        ui.add_space(6.0);
        let admin = self.is_admin();
        if !admin {
            ui.label(
                RichText::new(
                    "Aprovisionar, revocar o rotar identidades e importar contactos es tarea del administrador.",
                )
                .weak(),
            );
        }
        ui.add_enabled_ui(admin, |ui| {
            ui.horizontal(|ui| {
                ui.label("Nueva identidad propia:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.new_identity_name)
                        .hint_text("Nombre")
                        .desired_width(200.0),
                );
                let name = self.new_identity_name.trim().to_owned();
                if ui
                    .add_enabled(
                        !name.is_empty() && self.worker.busy().is_none(),
                        egui::Button::new("Crear"),
                    )
                    .clicked()
                {
                    if let Some(credential) = self.session_credential() {
                        self.submit(ui.ctx(), Job::CreateIdentity { credential, name });
                    }
                }
            });
            if ui
                .button("Importar contacto…")
                .on_hover_text("Documento público (.cid.json) de otra persona")
                .clicked()
            {
                self.open_dialog(Target::ImportContact, false);
            }
        });
        if ui
            .button("Importar revocación…")
            .on_hover_text("Registro firmado por la identidad revocada; no exige autenticación")
            .clicked()
        {
            self.open_dialog(Target::ImportRevocation, false);
        }
        ui.add_space(8.0);

        let mut action: Option<(Target, bool)> = None;
        let mut remove: Option<Fingerprint> = None;
        let mut revoke: Option<RevokeDialog> = None;
        let mut rotate: Option<RotateDialog> = None;
        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("identities")
                .striped(true)
                .num_columns(5)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    ui.strong("Tipo");
                    ui.strong("Nombre");
                    ui.strong("Huella");
                    ui.strong("Estado");
                    ui.strong("");
                    ui.end_row();
                    for id in &self.identities {
                        ui.label(if id.local { "propia" } else { "contacto" });
                        ui.label(&id.name);
                        ui.add(
                            egui::Label::new(
                                RichText::new(id.fingerprint.to_hex()).monospace().small(),
                            )
                            .selectable(true),
                        );
                        ui.vertical(|ui| {
                            ui.label(trust_text(&id.trust));
                            if let Some(by) = &id.revoked_by {
                                ui.label(RichText::new(revoked_by_text(by)).small().weak());
                            }
                            if let Some(next) = id.successor {
                                ui.label(
                                    RichText::new(format!("→ sustituida por {}", next.display_short()))
                                        .small()
                                        .weak(),
                                );
                            }
                            if let Some(prev) = id.predecessor {
                                ui.label(
                                    RichText::new(format!("← sucesora de {} (avalada)", prev.display_short()))
                                        .small()
                                        .color(OK),
                                );
                            }
                        });
                        ui.horizontal(|ui| {
                            if ui.small_button("Exportar…").clicked() {
                                action = Some((Target::Export(id.fingerprint), true));
                            }
                            if admin
                                && id.trust.is_active()
                                && ui
                                    .small_button("Revocar…")
                                    .on_hover_text(if id.local {
                                        "Revoca tu identidad con un registro firmado"
                                    } else {
                                        "Revoca el contacto por decisión del administrador"
                                    })
                                    .clicked()
                            {
                                revoke = Some(RevokeDialog {
                                    fingerprint: id.fingerprint,
                                    name: id.name.clone(),
                                    local: id.local,
                                    reason: RevocationReason::Compromised,
                                    confirm_text: String::new(),
                                });
                            }
                            if admin && id.local && id.trust.is_active() {
                                if ui
                                    .small_button("Rotar…")
                                    .on_hover_text("Sustituirla por una identidad nueva (CU-15)")
                                    .clicked()
                                {
                                    rotate = Some(RotateDialog {
                                        fingerprint: id.fingerprint,
                                        old_name: id.name.clone(),
                                        new_name: id.name.clone(),
                                    });
                                }
                                if ui
                                    .small_button("Certificado…")
                                    .on_hover_text(
                                        "Certificado de revocación anticipado para guardar fuera del equipo",
                                    )
                                    .clicked()
                                {
                                    action = Some((Target::RevocationCert(id.fingerprint), true));
                                }
                            }
                            if admin && !id.local && ui.small_button("Eliminar").clicked() {
                                remove = Some(id.fingerprint);
                            }
                        });
                        ui.end_row();
                    }
                });
        });
        if let Some((t, save)) = action {
            self.open_dialog(t, save);
        }
        if let Some(fingerprint) = remove {
            if let Some(credential) = self.session_credential() {
                self.submit(
                    ui.ctx(),
                    Job::RemoveContact {
                        credential,
                        fingerprint,
                    },
                );
            }
        }
        if revoke.is_some() {
            self.revoke = revoke;
        }
        if rotate.is_some() {
            self.rotate = rotate;
        }
    }

    fn backup_tab(&mut self, ui: &mut egui::Ui) {
        let idle = self.worker.busy().is_none();
        ui.heading("Credencial");
        ui.label(format!(
            "Cambia la credencial de tu cuenta «{}». Las demás cuentas, tus identidades y tus datos no cambian.",
            self.me.as_ref().map(|m| m.name.as_str()).unwrap_or("?")
        ));
        password_field(ui, &mut self.keys.current, "Credencial actual");
        password_field(
            ui,
            &mut self.keys.new,
            &format!("Credencial nueva (mínimo {MIN_CREDENTIAL_LEN} caracteres)"),
        );
        password_field(ui, &mut self.keys.confirm, "Repite la credencial nueva");
        let long_enough = self.keys.new.chars().count() >= MIN_CREDENTIAL_LEN;
        let same = self.keys.new == self.keys.confirm;
        if !self.keys.confirm.is_empty() && !same {
            ui.colored_label(ERR, "Las credenciales nuevas no coinciden.");
        }
        let ready = idle && !self.keys.current.is_empty() && long_enough && same;
        if ui
            .add_enabled(ready, egui::Button::new("Cambiar credencial"))
            .clicked()
        {
            let job = Job::ChangeCredential {
                current: Credential::new(std::mem::take(&mut self.keys.current)),
                new: Credential::new(std::mem::take(&mut self.keys.new)),
            };
            clear(&mut self.keys.confirm);
            self.submit(ui.ctx(), job);
        }
        self.key_file_section(ui);
        if !self.is_admin() {
            return;
        }
        ui.add_space(16.0);
        ui.separator();
        ui.heading("Copia de seguridad");
        ui.label(
            "Guarda en un archivo el almacén completo: identidades, contactos y claves privadas. \
             Las claves siguen selladas con tu credencial, así que la copia no sirve sin ella; \
             guárdala igualmente en un lugar seguro y separado de la credencial.",
        );
        ui.add_space(8.0);
        if ui
            .add_enabled(
                self.worker.busy().is_none(),
                egui::Button::new("Guardar copia…"),
            )
            .clicked()
        {
            self.open_dialog(Target::Backup, true);
        }
        ui.add_space(8.0);
        ui.label("Comprobar una copia sin restaurarla:");
        password_field(
            ui,
            &mut self.keys.backup_credential,
            "Credencial de la copia (vacío: la actual)",
        );
        if ui
            .add_enabled(idle, egui::Button::new("Comprobar copia…"))
            .on_hover_text(
                "Verifica que la copia se abre y que todas las claves se pueden desellar",
            )
            .clicked()
        {
            self.open_dialog(Target::VerifyBackup, false);
        }
        ui.add_space(12.0);
        ui.label(
            RichText::new(
                "Para restaurar una copia usa la CLI: crypton --home <carpeta> restore <copia>",
            )
            .weak(),
        );
    }

    fn rotate_window(&mut self, ctx: &egui::Context) {
        let Some(r) = &mut self.rotate else { return };
        let mut close = false;
        let mut confirm = false;
        egui::Window::new("Rotar identidad")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label(format!(
                    "Se creará una identidad nueva y «{}» ({}) quedará sustituida.",
                    r.old_name,
                    r.fingerprint.display_short()
                ));
                ui.label(
                    "La anterior seguirá descifrando lo que ya se te cifró, pero nadie podrá \
                     cifrarle contenedores nuevos.",
                );
                ui.horizontal(|ui| {
                    ui.label("Nombre de la nueva:");
                    ui.text_edit_singleline(&mut r.new_name);
                });
                ui.label(
                    RichText::new(
                        "Después elige una carpeta: se guardarán allí el documento público nuevo y \
                         el registro de revocación firmado, para enviarlos a tus contactos.",
                    )
                    .weak(),
                );
                ui.horizontal(|ui| {
                    let ok = !r.new_name.trim().is_empty();
                    if ui
                        .add_enabled(ok, egui::Button::new("Elegir carpeta y rotar…"))
                        .clicked()
                    {
                        confirm = true;
                    }
                    if ui.button("Cancelar").clicked() {
                        close = true;
                    }
                });
            });
        if confirm {
            let fp = r.fingerprint;
            self.pending_rotate_name = r.new_name.trim().to_owned();
            self.rotate = None;
            self.target = Some(Target::RotateDir(fp));
            self.dialog.pick_directory();
        } else if close {
            self.rotate = None;
        }
    }

    fn revoke_window(&mut self, ctx: &egui::Context) {
        let Some(r) = &mut self.revoke else { return };
        let mut close = false;
        let mut confirm = false;
        let title = if r.local {
            "Revocar identidad"
        } else {
            "Revocar contacto"
        };
        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label(format!("Identidad: «{}» ({})", r.name, r.fingerprint.display_short()));
                ui.colored_label(
                    ERR,
                    if r.local {
                        "La revocación es irreversible: la identidad dejará de poder cifrar y descifrar."
                    } else {
                        "La revocación es irreversible: no podrás cifrarle ni confiar en su firma. Para que otras instalaciones la apliquen, emite después una lista de revocación."
                    },
                );
                let reasons: &[RevocationReason] = if r.local {
                    &[RevocationReason::Compromised, RevocationReason::Superseded, RevocationReason::Retired]
                } else {
                    &[RevocationReason::Compromised, RevocationReason::Retired]
                };
                egui::ComboBox::from_label("Motivo")
                    .selected_text(r.reason.to_string())
                    .show_ui(ui, |ui| {
                        for reason in reasons {
                            ui.selectable_value(&mut r.reason, *reason, reason.to_string());
                        }
                    });
                ui.label(format!("Escribe «{}» para confirmar:", r.name));
                ui.text_edit_singleline(&mut r.confirm_text);
                ui.horizontal(|ui| {
                    let ok = r.confirm_text == r.name;
                    let label = if r.local { "Revocar y guardar registro…" } else { "Revocar contacto" };
                    if ui.add_enabled(ok, egui::Button::new(label)).clicked() {
                        confirm = true;
                    }
                    if ui.button("Cancelar").clicked() {
                        close = true;
                    }
                });
            });
        if confirm {
            let (fp, reason, local) = (r.fingerprint, r.reason, r.local);
            self.revoke = None;
            if local {
                self.open_dialog(Target::RevokeRecord(fp, reason), true);
            } else if let Some(credential) = self.session_credential() {
                self.submit(
                    ctx,
                    Job::RevokeContact {
                        credential,
                        fingerprint: fp,
                        reason,
                    },
                );
            }
        } else if close {
            self.revoke = None;
        }
    }

    /// Pestaña Administración: revocación (ST-14), cuentas y diagnóstico.
    fn admin_tab(&mut self, ui: &mut egui::Ui) {
        let idle = self.worker.busy().is_none();
        let admin = self.is_admin();

        ui.heading("Revocación");
        if let Some(st) = self.revocation.clone() {
            let (level, text) = freshness_text(&st);
            ui.colored_label(color(level), text);
            ui.label(format!(
                "Antigüedad máxima: {} días{} · si se supera: {}",
                st.max_age_secs / DAY_SECS,
                if st.max_age_from_profile {
                    " (la del perfil)"
                } else {
                    ""
                },
                st.on_stale
            ));
            let mut remove: Option<Fingerprint> = None;
            egui::Grid::new("authorities")
                .striped(true)
                .num_columns(3)
                .show(ui, |ui| {
                    for a in &st.authorities {
                        let name = a
                            .identity
                            .as_ref()
                            .map(|i| format!("{} [{}]", i.name, i.trust))
                            .unwrap_or_else(|| "(desconocida)".into());
                        ui.label(format!("{name} {}", a.fingerprint.display_short()));
                        ui.label(match (a.last_sequence, a.last_issued_unix) {
                            (Some(s), Some(t)) => format!(
                                "lista n.º {s}, hace {} días",
                                now_unix().saturating_sub(t) / DAY_SECS
                            ),
                            _ => "sin listas aplicadas".into(),
                        });
                        if admin && ui.small_button("Quitar").clicked() {
                            remove = Some(a.fingerprint);
                        }
                        ui.end_row();
                    }
                });
            if let (Some(fingerprint), Some(credential)) = (remove, self.session_credential()) {
                self.submit(
                    ui.ctx(),
                    Job::RemoveAuthority {
                        credential,
                        fingerprint,
                    },
                );
            }
        }
        if ui
            .add_enabled(idle, egui::Button::new("Aplicar lista de revocación…"))
            .on_hover_text("Lista firmada por una autoridad; no exige autenticación")
            .clicked()
        {
            self.open_dialog(Target::ImportList, false);
        }

        if admin {
            ui.add_space(8.0);
            // Política.
            ui.horizontal(|ui| {
                ui.label("Antigüedad máxima (días):");
                ui.add(
                    egui::TextEdit::singleline(&mut self.admin.max_age_days)
                        .hint_text("p. ej. 7")
                        .desired_width(60.0),
                );
                let days = self.admin.max_age_days.trim().parse::<u64>().ok();
                if ui
                    .add_enabled(
                        idle && days.is_some_and(|d| d > 0),
                        egui::Button::new("Fijar"),
                    )
                    .clicked()
                {
                    if let Some(credential) = self.session_credential() {
                        self.submit(
                            ui.ctx(),
                            Job::SetRevocationPolicy {
                                credential,
                                max_age_days: Some(days),
                                on_stale: None,
                            },
                        );
                    }
                }
                if ui
                    .add_enabled(idle, egui::Button::new("Usar la del perfil"))
                    .clicked()
                {
                    if let Some(credential) = self.session_credential() {
                        self.submit(
                            ui.ctx(),
                            Job::SetRevocationPolicy {
                                credential,
                                max_age_days: Some(None),
                                on_stale: None,
                            },
                        );
                    }
                }
            });
            ui.horizontal(|ui| {
                ui.label("Si se supera:");
                let current = self.revocation.as_ref().map(|r| r.on_stale);
                for action in [StaleAction::Warn, StaleAction::Reject] {
                    if ui
                        .add_enabled(
                            idle && current != Some(action),
                            egui::Button::new(action.to_string()),
                        )
                        .clicked()
                    {
                        self.admin.on_stale = Some(action);
                    }
                }
            });
            if let Some(on_stale) = self.admin.on_stale.take() {
                if let Some(credential) = self.session_credential() {
                    self.submit(
                        ui.ctx(),
                        Job::SetRevocationPolicy {
                            credential,
                            max_age_days: None,
                            on_stale: Some(on_stale),
                        },
                    );
                }
            }

            // Autoridades: cualquier identidad activa que aún no lo sea.
            let current: Vec<Fingerprint> = self
                .revocation
                .as_ref()
                .map(|r| r.authorities.iter().map(|a| a.fingerprint).collect())
                .unwrap_or_default();
            let candidates: Vec<(Fingerprint, String)> = self
                .identities
                .iter()
                .filter(|i| i.trust.is_active() && !current.contains(&i.fingerprint))
                .map(|i| {
                    (
                        i.fingerprint,
                        format!("{} ({})", i.name, i.fingerprint.display_short()),
                    )
                })
                .collect();
            ui.horizontal(|ui| {
                ui.label("Nueva autoridad:");
                pick_identity(ui, "authority-pick", &mut self.admin.authority, &candidates);
                if ui
                    .add_enabled(
                        idle && self.admin.authority.is_some(),
                        egui::Button::new("Confiar"),
                    )
                    .clicked()
                {
                    if let (Some(fingerprint), Some(credential)) =
                        (self.admin.authority.take(), self.session_credential())
                    {
                        self.submit(
                            ui.ctx(),
                            Job::AddAuthority {
                                credential,
                                fingerprint,
                            },
                        );
                    }
                }
            });

            // Emitir la lista de esta instalación.
            let issuers: Vec<(Fingerprint, String)> = self
                .identities
                .iter()
                .filter(|i| i.local && i.trust.is_active())
                .map(|i| {
                    (
                        i.fingerprint,
                        format!("{} ({})", i.name, i.fingerprint.display_short()),
                    )
                })
                .collect();
            ui.horizontal(|ui| {
                ui.label("Emitir lista firmada por:");
                pick_identity(ui, "issuer-pick", &mut self.admin.issuer, &issuers);
                if ui
                    .add_enabled(
                        idle && self.admin.issuer.is_some(),
                        egui::Button::new("Emitir lista…"),
                    )
                    .on_hover_text(
                        "Incluye todas las identidades revocadas como compromised o retired que conoce esta instalación",
                    )
                    .clicked()
                {
                    if let Some(fp) = self.admin.issuer {
                        self.open_dialog(Target::IssueList(fp), true);
                    }
                }
            });

            ui.add_space(16.0);
            ui.separator();
            self.accounts_section(ui, idle);
        }

        ui.add_space(16.0);
        ui.separator();
        ui.heading("Diagnóstico");
        ui.label(
            RichText::new(
                "Revisa el almacén sin desellar ninguna clave: cuentas bloqueadas, revocación, temporales y eventos recientes.",
            )
            .weak(),
        );
        if ui
            .add_enabled(idle, egui::Button::new("Ejecutar diagnóstico"))
            .clicked()
        {
            if let Some(credential) = self.session_credential() {
                self.submit(ui.ctx(), Job::Diagnose { credential });
            }
        }
        if let Some(d) = &self.diagnostic {
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.label(format!(
                    "{} · perfil {} · {}",
                    d.home.display(),
                    d.profile,
                    d.keystore_format
                ));
                ui.label(format!(
                    "Identidades propias: {} ({} activas) · contactos: {} ({} activos) · cuentas: {}",
                    d.identities_total,
                    d.identities_active,
                    d.contacts_total,
                    d.contacts_active,
                    d.accounts.len()
                ));
                ui.label(format!(
                    "Registro: {} eventos · temporales sin borrar: {}",
                    d.event_log_entries, d.leftover_temp_files
                ));
                if d.findings.is_empty() {
                    ui.colored_label(OK, "✔ Sin problemas detectados.");
                }
                for f in &d.findings {
                    ui.colored_label(WARN, format!("⚠ {f}"));
                }
                if !d.recent_events.is_empty() {
                    ui.label(RichText::new("Últimos eventos").strong());
                    for e in &d.recent_events {
                        ui.label(RichText::new(e).monospace().small());
                    }
                }
            });
        }
    }

    fn accounts_section(&mut self, ui: &mut egui::Ui, idle: bool) {
        ui.heading("Cuentas");
        ui.label(
            RichText::new(
                "Cada cuenta tiene su credencial y un rol: usuario (cifra y descifra), \
                 administrador (además identidades, contactos, copias y cuentas) u \
                 operador (solo diagnóstico, sin acceso a claves).",
            )
            .weak(),
        );
        let me = self.me.as_ref().map(|m| m.name.clone()).unwrap_or_default();
        let now = now_unix();
        let mut remove: Option<String> = None;
        let mut unblock: Option<String> = None;
        egui::Grid::new("accounts")
            .striped(true)
            .num_columns(4)
            .show(ui, |ui| {
                for a in &self.accounts {
                    ui.label(&a.name);
                    ui.label(a.role.to_string());
                    match a.locked_until_unix {
                        Some(t) => {
                            ui.colored_label(ERR, format!("bloqueada {} s", t.saturating_sub(now)));
                        }
                        None => {
                            ui.label("activa");
                        }
                    }
                    ui.horizontal(|ui| {
                        if a.locked_until_unix.is_some() && ui.small_button("Desbloquear").clicked()
                        {
                            unblock = Some(a.name.clone());
                        }
                        if a.name != me && ui.small_button("Eliminar").clicked() {
                            remove = Some(a.name.clone());
                        }
                    });
                    ui.end_row();
                }
            });
        if let Some(credential) = (remove.is_some() || unblock.is_some())
            .then(|| self.session_credential())
            .flatten()
        {
            let job = match (remove, unblock) {
                (Some(name), _) => Job::RemoveAccount { credential, name },
                (None, Some(name)) => Job::UnblockAccount { credential, name },
                (None, None) => unreachable!(),
            };
            self.submit(ui.ctx(), job);
        }

        ui.add_space(6.0);
        ui.label(RichText::new("Nueva cuenta").strong());
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.admin.new_name)
                    .hint_text("nombre (letras, cifras, . _ -)")
                    .desired_width(200.0),
            );
            for r in Role::ALL {
                ui.radio_value(&mut self.admin.new_role, r, r.to_string());
            }
        });
        password_field(
            ui,
            &mut self.admin.new_credential,
            &format!("Credencial de la cuenta (mínimo {MIN_CREDENTIAL_LEN} caracteres)"),
        );
        password_field(ui, &mut self.admin.new_confirm, "Repítela");
        let same = self.admin.new_credential == self.admin.new_confirm;
        if !self.admin.new_confirm.is_empty() && !same {
            ui.colored_label(ERR, "Las credenciales no coinciden.");
        }
        let ready = idle
            && !self.admin.new_name.trim().is_empty()
            && self.admin.new_credential.chars().count() >= MIN_CREDENTIAL_LEN
            && same;
        if ui
            .add_enabled(ready, egui::Button::new("Crear cuenta"))
            .clicked()
        {
            if let Some(credential) = self.session_credential() {
                let job = Job::AddAccount {
                    credential,
                    name: self.admin.new_name.trim().to_owned(),
                    role: self.admin.new_role,
                    new: Credential::new(std::mem::take(&mut self.admin.new_credential)),
                };
                clear(&mut self.admin.new_confirm);
                self.admin.new_name.clear();
                self.submit(ui.ctx(), job);
            }
        }
    }

    /// Segundo factor de la cuenta en uso (alternativa A de D-03).
    fn key_file_section(&mut self, ui: &mut egui::Ui) {
        let idle = self.worker.busy().is_none();
        let has = self.me.as_ref().is_some_and(|m| m.key_file);
        ui.add_space(16.0);
        ui.separator();
        ui.heading("Archivo de clave (segundo factor)");
        if has {
            ui.label(
                "Tu cuenta exige un archivo de clave además de la credencial. Sin él no se abre, \
                 ni siquiera con la credencial.",
            );
        } else {
            ui.label(
                "Un archivo de clave guardado fuera de este medio (otro USB, el móvil…) hace que \
                 quien se lleve el medio y conozca tu credencial siga sin poder abrir tu cuenta. \
                 Si lo pierdes, la cuenta no se abre: guarda una copia.",
            );
        }
        password_field(ui, &mut self.keys.factor_credential, "Credencial actual");
        let ready = idle && !self.keys.factor_credential.is_empty();
        ui.horizontal(|ui| {
            let label = if has {
                "Sustituir por uno nuevo…"
            } else {
                "Crear archivo de clave…"
            };
            if ui.add_enabled(ready, egui::Button::new(label)).clicked() {
                self.open_dialog(Target::NewKeyFile, true);
            }
            if has
                && ui
                    .add_enabled(ready, egui::Button::new("Dejar de exigirlo"))
                    .clicked()
            {
                let credential = Credential::new(std::mem::take(&mut self.keys.factor_credential));
                self.submit(
                    ui.ctx(),
                    Job::SetKeyFile {
                        credential,
                        output: None,
                    },
                );
            }
        });
    }

    /// Pantalla cuando el software del medio no está íntegro (ST-04): no se
    /// opera; se ofrece reparar desde la copia firmada del medio.
    fn blocked_screen(&mut self, ui: &mut egui::Ui, r: &MediumReport) {
        ui.add_space(30.0);
        ui.heading(RichText::new("⛔ El software de este medio no es íntegro").color(ERR));
        ui.label(format!("Medio: {}", r.root.display()));
        ui.add_space(8.0);
        for p in &r.problems {
            ui.colored_label(ERR, format!("• {p}"));
        }
        for w in &r.warnings {
            ui.colored_label(WARN, format!("• {w}"));
        }
        ui.add_space(12.0);
        ui.label(
            "CRYPTON no abre tus claves con un programa que puede estar alterado. Tus datos \
             (keystore/, identities/, containers/) no se han tocado.",
        );
        let key = portable::embedded_release_key();
        let rec = portable::recovery_package(&r.root);
        match (key, rec) {
            (Some(key), Some(rec)) => {
                ui.label(format!(
                    "Se puede reinstalar el software desde la copia firmada {}.",
                    rec.display()
                ));
                if ui.button("Reparar el software").clicked() {
                    match portable::install(&rec, &r.root, &key, InstallMode::Repair) {
                        Ok(rep) => {
                            self.push(
                                Level::Ok,
                                format!(
                                    "Software reinstalado (versión {}). Cierra y vuelve a abrir CRYPTON.",
                                    rep.installed
                                ),
                            );
                            self.startup = Startup::Intact(rep.after);
                        }
                        Err(e) => self.push(Level::Error, format!("No se pudo reparar: {e}")),
                    }
                }
            }
            _ => {
                ui.label(
                    "Repáralo desde una copia de confianza de CRYPTON: \
                     crypton medium repair --root <medio> --pubkey <clave de publicación>, \
                     o instala de nuevo un paquete firmado con crypton medium install.",
                );
            }
        }
    }

    fn handle_picked(&mut self, ctx: &egui::Context, path: PathBuf) {
        let Some(target) = self.target.take() else {
            return;
        };
        match target {
            Target::LoginKeyFile => self.login_key_file = Some(path),
            Target::NewKeyFile => {
                if let Some(root) = portable::portable_root() {
                    if portable::is_inside(&root, &path) {
                        self.push(
                            Level::Error,
                            "El archivo de clave no puede guardarse dentro del medio: elige otro dispositivo.",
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
            Target::EncryptInput => {
                self.enc.output = Some(logic::default_encrypt_output(&path));
                self.enc.input = Some(path);
                self.enc.result = None;
                self.enc.confirming = false;
            }
            Target::EncryptOutput => {
                // El diálogo ya pidió confirmación si el archivo existía.
                self.enc.overwrite = path.exists();
                self.enc.output = Some(path);
            }
            Target::DecryptInput => {
                self.dec.output = Some(logic::default_decrypt_output(&path));
                self.dec.inspect = None;
                self.dec.result = None;
                self.dec.input = Some(path.clone());
                self.submit(ctx, Job::Inspect { input: path });
            }
            Target::DecryptOutput => {
                self.dec.overwrite = path.exists();
                self.dec.output = Some(path);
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
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        let now = now_unix();

        // Eventos de la máquina de estados de sesión.
        let was_active = self.active();
        if was_active && ctx.input(|i| !i.events.is_empty()) {
            let _ = self.session.use_material(now);
        }
        self.session.tick(now);
        if was_active && !self.active() {
            self.on_locked("Sesión bloqueada por inactividad.");
        }
        while let Some(done) = self.worker.poll() {
            self.handle(done);
        }
        ctx.request_repaint_after(Duration::from_secs(1));

        egui::Panel::top("top").show(ui, |ui| {
            ui.add_space(4.0);
            self.top_bar(ui);
            ui.add_space(4.0);
        });
        egui::Panel::bottom("status").show(ui, |ui| self.status_bar(ui));
        egui::CentralPanel::default().show(ui, |ui| {
            if let Startup::Blocked(r) = &self.startup {
                let r = r.clone();
                self.blocked_screen(ui, &r);
            } else if !self.has_keystore {
                self.init_screen(ui);
            } else if !self.active() {
                self.unlock_screen(ui);
            } else {
                // Pestañas según el rol de la cuenta (ADR-0013); el núcleo
                // vuelve a comprobar cada operación.
                let keys = self.has_keys();
                let admin_tab = matches!(self.role(), Some(Role::Admin | Role::Operator));
                if (!keys && matches!(self.tab, Tab::Encrypt | Tab::Decrypt | Tab::Identities))
                    || (!admin_tab && self.tab == Tab::Admin)
                {
                    self.tab = if keys { Tab::Encrypt } else { Tab::Backup };
                }
                ui.horizontal(|ui| {
                    if keys {
                        ui.selectable_value(&mut self.tab, Tab::Encrypt, "Cifrar");
                        ui.selectable_value(&mut self.tab, Tab::Decrypt, "Descifrar");
                        ui.selectable_value(&mut self.tab, Tab::Identities, "Identidades");
                    }
                    ui.selectable_value(&mut self.tab, Tab::Backup, "Claves y copias");
                    if admin_tab {
                        ui.selectable_value(&mut self.tab, Tab::Admin, "Administración");
                    }
                });
                ui.separator();
                egui::ScrollArea::vertical().show(ui, |ui| match self.tab {
                    Tab::Encrypt => self.encrypt_tab(ui),
                    Tab::Decrypt => self.decrypt_tab(ui),
                    Tab::Identities => self.identities_tab(ui),
                    Tab::Backup => self.backup_tab(ui),
                    Tab::Admin => self.admin_tab(ui),
                });
            }
        });

        if self.active() {
            self.revoke_window(&ctx);
            self.rotate_window(&ctx);
        }
        self.dialog.update(&ctx);
        if let Some(path) = self.dialog.take_picked() {
            if self.active() || self.target == Some(Target::LoginKeyFile) {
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
    warnings.iter().map(|w| format!("\n⚠ {w}")).collect()
}

fn warn_if(level: Level, warnings: &[String]) -> Level {
    if warnings.is_empty() || level == Level::Error {
        level
    } else {
        Level::Warn
    }
}

fn revoked_by_text(by: &crypton_api::RevokedBy) -> String {
    match by {
        crypton_api::RevokedBy::Authority { fingerprint } => {
            format!("por la autoridad {}…", &fingerprint[..16])
        }
        crypton_api::RevokedBy::Admin { account } => {
            format!("por el administrador «{account}»")
        }
    }
}

fn freshness_text(st: &RevocationStatus) -> (Level, String) {
    match st.freshness {
        RevocationFreshness::NotConfigured => (
            Level::Info,
            "Sin autoridades de revocación: solo cuentan los registros firmados por cada titular."
                .into(),
        ),
        RevocationFreshness::Fresh { age_secs, .. } => (
            Level::Ok,
            format!(
                "Al día: la última lista tiene {} días (máximo {}).",
                age_secs / DAY_SECS,
                st.max_age_secs / DAY_SECS
            ),
        ),
        RevocationFreshness::Stale { .. } => (
            Level::Warn,
            st.warning(now_unix()).unwrap_or_else(|| "Obsoleta.".into()),
        ),
    }
}

fn signature_level(s: &SignatureStatus) -> Level {
    match s {
        _ if s.is_trusted() => Level::Ok,
        SignatureStatus::Unsigned => Level::Info,
        _ => Level::Warn,
    }
}

fn color(level: Level) -> Color32 {
    match level {
        Level::Info => Color32::GRAY,
        Level::Ok => OK,
        Level::Warn => WARN,
        Level::Error => ERR,
    }
}

fn trust_text(t: &TrustState) -> RichText {
    match t {
        TrustState::Active => RichText::new("activa").color(OK),
        other => RichText::new(other.to_string()).color(ERR),
    }
}

fn password_field(ui: &mut egui::Ui, value: &mut String, hint: &str) {
    ui.add(
        egui::TextEdit::singleline(value)
            .password(true)
            .hint_text(hint)
            .desired_width(320.0),
    );
}

fn path_row(ui: &mut egui::Ui, label: &str, path: Option<&PathBuf>, button: &str) -> bool {
    ui.horizontal(|ui| {
        ui.label(RichText::new(format!("{label}:")).strong());
        match path {
            Some(p) => ui.add(
                egui::Label::new(RichText::new(p.display().to_string()).monospace()).truncate(),
            ),
            None => ui.label(RichText::new("(ninguno)").weak()),
        };
        ui.button(button).clicked()
    })
    .inner
}

fn spanish_labels() -> FileDialogLabels {
    FileDialogLabels {
        title_select_directory: "📁 Abrir carpeta".into(),
        title_select_file: "📂 Abrir archivo".into(),
        title_select_multiple: "🗐 Abrir varios".into(),
        title_save_file: "📥 Guardar archivo".into(),
        cancel: "Cancelar".into(),
        overwrite: "Sobrescribir".into(),
        reload: "⟲  Recargar".into(),
        working_directory: "↗  Abrir directorio de trabajo".into(),
        select_all: "🗐  Seleccionar todo".into(),
        show_hidden: " Mostrar archivos ocultos".into(),
        show_system_files: " Mostrar archivos del sistema".into(),
        heading_pinned: "Fijados".into(),
        heading_places: "Lugares".into(),
        heading_devices: "Dispositivos".into(),
        heading_removable_devices: "Extraíbles".into(),
        home_dir: "🏠  Inicio".into(),
        desktop_dir: "🖵  Escritorio".into(),
        documents_dir: "🗐  Documentos".into(),
        downloads_dir: "📥  Descargas".into(),
        audio_dir: "🎵  Música".into(),
        pictures_dir: "🖼  Imágenes".into(),
        videos_dir: "🎞  Vídeos".into(),
        pin_folder: "📌 Fijar carpeta".into(),
        unpin_folder: "✖ Quitar carpeta".into(),
        rename_pinned_folder: "✏ Renombrar carpeta".into(),
        selected_directory: "Carpeta seleccionada:".into(),
        selected_file: "Archivo seleccionado:".into(),
        selected_items: "Elementos seleccionados:".into(),
        file_name: "Nombre:".into(),
        file_filter_all_files: "Todos los archivos".into(),
        save_extension_any: "Cualquiera".into(),
        open_button: "🗀  Abrir".into(),
        save_button: "📥  Guardar".into(),
        cancel_button: "🚫 Cancelar".into(),
        overwrite_file_modal_text: "ya existe. ¿Quieres sobrescribirlo?".into(),
        err_empty_folder_name: "El nombre de la carpeta no puede estar vacío".into(),
        err_empty_file_name: "El nombre del archivo no puede estar vacío".into(),
        err_directory_exists: "Ya existe una carpeta con ese nombre".into(),
        err_file_exists: "Ya existe un archivo con ese nombre".into(),
    }
}

fn pick_identity(
    ui: &mut egui::Ui,
    id: &str,
    value: &mut Option<Fingerprint>,
    options: &[(Fingerprint, String)],
) {
    if value.is_some_and(|v| !options.iter().any(|(f, _)| *f == v)) {
        *value = None;
    }
    let shown = value
        .and_then(|v| options.iter().find(|(f, _)| *f == v))
        .map(|(_, n)| n.clone())
        .unwrap_or_else(|| "(elige)".into());
    egui::ComboBox::from_id_salt(id)
        .selected_text(shown)
        .show_ui(ui, |ui| {
            for (fp, name) in options {
                ui.selectable_value(value, Some(*fp), name);
            }
        });
}
