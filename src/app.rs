//! FerroX desktop application: session sidebar, tabs, terminal and SFTP UI.

use crate::vault::Vault;
use std::collections::{BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use eframe::egui::{
    self, Align, Align2, Color32, Context, CornerRadius, Frame, Id, Key, KeyboardShortcut, Label,
    Layout, Margin, Modal, Modifiers, RichText, Sense, Stroke, TextEdit, Ui, Vec2, ViewportCommand,
};
use tokio::sync::mpsc::{self, UnboundedSender};
use tokio::sync::oneshot;
use zeroize::{Zeroize, Zeroizing};

use crate::backend::{
    event_channel, BackendCommand, CommandSender, EventReceiver, EventSender, HostKeyCandidate,
    WorkerEvent,
};
use crate::local::spawn_local;
use crate::macros::MacroRepo;
use crate::sanitize::display_text;
use crate::session::{
    default_store_path, AuthMethod, Connection, Desktop, DesktopKind, Environment, Ftp, JumpHost,
    Profile, Serial, SessionRepo, X11Mode,
};
use crate::sessionlog::{settings_path, Settings};
use crate::sftp::SftpCommand;
use crate::sftp_ui::{SftpAction, SftpStatus, SftpUi};
use crate::ssh::{
    default_known_hosts_path, openssh_status, spawn_ssh, OpenSshVersion, SshConnectOptions,
};
use crate::terminal::{SessionStatus, SharedTerminal, TerminalBuffer};
use crate::terminal_ui::TerminalViewState;
use crate::theme;
use crate::tunnel_ui::TunnelUi;

mod desktop_ui;
mod env_ui;
mod folder_open;
mod folders_ui;
mod import_ui;
mod keepass_ui;
mod keys_ui;
mod logging_ui;
mod macros_ui;
mod menu_ui;
mod monitor_ui;
mod multicmd_ui;
mod net_ui;
mod secrets_ui;
mod serial_ui;
mod settings_ui;
mod tab_marks;
mod upkeep_ui;
mod vault_ui;
mod workspace;

struct Tab {
    id: u64,
    title: String,
    subtitle: String,
    is_ssh: bool,
    profile_id: Option<u64>,
    /// How the tab was opened (no secrets): used to duplicate and reconnect.
    origin: Profile,
    terminal: SharedTerminal,
    command_tx: Option<CommandSender>,
    sftp_tx: Option<UnboundedSender<SftpCommand>>,
    sftp: SftpUi,
    tunnels: TunnelUi,
    view: TerminalViewState,
    monitor: monitor_ui::MonitorSlot,
    /// Keyring changes that wait until the login has succeeded.
    secrets: Vec<secrets_ui::Change>,
    /// Vault entries this login uses, until it succeeds or fails.
    used_secrets: Vec<String>,
    /// The login went through; cleared once the loss is handled.
    logged_in: bool,
    /// Automatic reconnect attempts made so far, and when the next one is due.
    retries: u8,
    retry_at: Option<f64>,
    /// DTR and RTS of a serial tab, as last requested.
    lines: (bool, bool),
}

impl Tab {
    /// Whether the file browser belongs to this tab.
    fn has_files(&self) -> bool {
        self.is_ssh || matches!(self.origin.connection, Connection::Ftp(_))
    }
}

struct Toast {
    text: String,
    error: bool,
    expires_at: Option<f64>,
}

struct HostKeyPromptUi {
    tab_id: u64,
    host: String,
    port: u16,
    via: Option<String>,
    keys: Vec<HostKeyCandidate>,
    reply: oneshot::Sender<bool>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EditorMode {
    New,
    Edit(u64),
    Quick,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EditorKind {
    Local,
    Ssh,
    Rdp,
    Vnc,
    Serial,
    Telnet,
    Ftp,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AuthChoice {
    Agent,
    Password,
    Key,
}

/// Fields of the optional jump host in the session editor.
struct JumpFields {
    enabled: bool,
    host: String,
    port: String,
    username: String,
    auth: AuthChoice,
    key_path: String,
}

struct EditorState {
    /// Existing folders, offered next to the folder field.
    folders: Vec<String>,
    jump: JumpFields,
    proxy: net_ui::ProxyFields,
    x11: X11Mode,
    domain: String,
    clipboard: bool,
    /// FTPS and the pinned certificate of an FTP profile.
    tls: bool,
    fingerprint: String,
    serial: Serial,
    baud: String,
    tunnels: Vec<crate::tunnel::TunnelSpec>,
    environment: Environment,
    keepass: bool,
    mode: EditorMode,
    kind: EditorKind,
    name: String,
    group: String,
    host: String,
    port: String,
    username: String,
    auth: AuthChoice,
    key_path: String,
    shell: String,
    cwd: String,
    error: Option<String>,
}

impl EditorState {
    fn new_session() -> Self {
        let username = std::env::var("USER")
            .or_else(|_| std::env::var("USERNAME"))
            .unwrap_or_default();
        Self {
            folders: Vec::new(),
            jump: JumpFields {
                enabled: false,
                host: String::new(),
                port: "22".into(),
                username: username.clone(),
                auth: AuthChoice::Agent,
                key_path: String::new(),
            },
            proxy: Default::default(),
            x11: X11Mode::Off,
            domain: String::new(),
            clipboard: false,
            tls: true,
            fingerprint: String::new(),
            serial: Serial::default(),
            baud: "115200".into(),
            tunnels: Vec::new(),
            environment: Environment::None,
            keepass: false,
            mode: EditorMode::New,
            kind: EditorKind::Ssh,
            name: String::new(),
            group: String::new(),
            host: String::new(),
            port: "22".into(),
            username,
            auth: AuthChoice::Agent,
            key_path: "~/.ssh/id_ed25519".into(),
            shell: String::new(),
            cwd: String::new(),
            error: None,
        }
    }

    fn quick_ssh() -> Self {
        let mut state = Self::new_session();
        state.mode = EditorMode::Quick;
        state.auth = AuthChoice::Password;
        state
    }

    fn from_profile(profile: &Profile) -> Self {
        let mut state = Self::new_session();
        state.mode = EditorMode::Edit(profile.id);
        state.name = profile.name.clone();
        state.tunnels = profile.tunnels.clone();
        state.environment = profile.environment;
        state.keepass = profile.keepass;
        state.proxy = net_ui::ProxyFields::from(profile.proxy.as_ref());
        state.x11 = profile.x11;
        if let Some(jump) = &profile.jump {
            let fields = &mut state.jump;
            fields.enabled = true;
            fields.host = jump.host.clone();
            fields.port = jump.port.to_string();
            fields.username = jump.username.clone();
            (fields.auth, fields.key_path) = match &jump.auth {
                AuthMethod::Agent => (AuthChoice::Agent, String::new()),
                AuthMethod::Password => (AuthChoice::Password, String::new()),
                AuthMethod::PrivateKey { path } => (AuthChoice::Key, path.clone()),
            };
        }
        state.group = profile.group.clone().unwrap_or_default();
        state.error = None;
        match &profile.connection {
            Connection::Telnet { host, port } => {
                state.kind = EditorKind::Telnet;
                state.host = host.clone();
                state.port = port.to_string();
            }
            Connection::Ftp(ftp) => {
                state.kind = EditorKind::Ftp;
                state.host = ftp.host.clone();
                state.port = ftp.port.to_string();
                state.username = ftp.username.clone();
                state.tls = ftp.tls;
                state.fingerprint = ftp.fingerprint.clone();
            }
            Connection::Serial(serial) => {
                state.kind = EditorKind::Serial;
                state.baud = serial.baud.to_string();
                state.serial = serial.clone();
            }
            Connection::Desktop(desktop) => {
                state.kind = match desktop.kind {
                    DesktopKind::Rdp => EditorKind::Rdp,
                    DesktopKind::Vnc => EditorKind::Vnc,
                };
                state.host = desktop.host.clone();
                state.port = desktop.port.to_string();
                state.username = desktop.username.clone();
                state.domain = desktop.domain.clone();
                state.clipboard = desktop.clipboard;
            }
            Connection::Local { shell, cwd } => {
                state.kind = EditorKind::Local;
                state.shell = shell.clone().unwrap_or_default();
                state.cwd = cwd.clone().unwrap_or_default();
            }
            Connection::Ssh {
                host,
                port,
                username,
                auth,
            } => {
                state.kind = EditorKind::Ssh;
                state.host = host.clone();
                state.port = port.to_string();
                state.username = username.clone();
                match auth {
                    AuthMethod::Agent => state.auth = AuthChoice::Agent,
                    AuthMethod::Password => state.auth = AuthChoice::Password,
                    AuthMethod::PrivateKey { path } => {
                        state.auth = AuthChoice::Key;
                        state.key_path = path.clone();
                    }
                }
            }
        }
        state
    }

    fn to_profile(&self) -> Result<Profile, String> {
        // A local shell has no port; whatever is left in the field is ignored.
        let port = match self.port.trim().parse::<u16>() {
            Ok(port) if port != 0 => port,
            _ if matches!(self.kind, EditorKind::Local | EditorKind::Serial) => 22,
            _ => return Err("Порт должен быть числом от 1 до 65535.".to_owned()),
        };
        let connection = match self.kind {
            EditorKind::Telnet => Connection::Telnet {
                host: self.host.trim().to_owned(),
                port,
            },
            EditorKind::Ftp => Connection::Ftp(Ftp {
                host: self.host.trim().to_owned(),
                port,
                username: self.username.trim().to_owned(),
                tls: self.tls,
                fingerprint: if self.tls {
                    self.fingerprint.trim().to_owned()
                } else {
                    String::new()
                },
            }),
            EditorKind::Rdp | EditorKind::Vnc => {
                let rdp = self.kind == EditorKind::Rdp;
                Connection::Desktop(Desktop {
                    kind: if rdp {
                        DesktopKind::Rdp
                    } else {
                        DesktopKind::Vnc
                    },
                    host: self.host.trim().to_owned(),
                    port,
                    username: if rdp {
                        self.username.trim().to_owned()
                    } else {
                        String::new()
                    },
                    domain: if rdp {
                        self.domain.trim().to_owned()
                    } else {
                        String::new()
                    },
                    clipboard: rdp && self.clipboard,
                })
            }
            EditorKind::Serial => Connection::Serial(Serial {
                path: self.serial.path.trim().to_owned(),
                baud: self
                    .baud
                    .trim()
                    .parse()
                    .map_err(|_| "Скорость должна быть числом.".to_owned())?,
                ..self.serial.clone()
            }),
            EditorKind::Local => Connection::Local {
                shell: (!self.shell.trim().is_empty()).then(|| self.shell.trim().to_owned()),
                cwd: (!self.cwd.trim().is_empty()).then(|| self.cwd.trim().to_owned()),
            },
            EditorKind::Ssh => {
                let auth = match self.auth {
                    AuthChoice::Agent => AuthMethod::Agent,
                    AuthChoice::Password => AuthMethod::Password,
                    AuthChoice::Key => AuthMethod::PrivateKey {
                        path: self.key_path.trim().to_owned(),
                    },
                };
                Connection::Ssh {
                    host: self.host.trim().to_owned(),
                    port,
                    username: self.username.trim().to_owned(),
                    auth,
                }
            }
        };
        let mut name = self.name.trim().to_owned();
        if matches!(self.mode, EditorMode::Quick) && name.is_empty() {
            if let Connection::Ssh {
                host,
                username,
                port,
                ..
            } = &connection
            {
                name = if *port == 22 {
                    format!("{username}@{host}")
                } else {
                    format!("{username}@{host}:{port}")
                };
            }
        }
        let jump = if self.jump.enabled
            && matches!(
                self.kind,
                EditorKind::Ssh | EditorKind::Rdp | EditorKind::Vnc
            ) {
            let fields = &self.jump;
            Some(JumpHost {
                host: fields.host.trim().to_owned(),
                port: fields
                    .port
                    .trim()
                    .parse()
                    .map_err(|_| "Порт промежуточного сервера должен быть числом.".to_owned())?,
                username: fields.username.trim().to_owned(),
                auth: match fields.auth {
                    AuthChoice::Agent => AuthMethod::Agent,
                    AuthChoice::Password => AuthMethod::Password,
                    AuthChoice::Key => AuthMethod::PrivateKey {
                        path: fields.key_path.trim().to_owned(),
                    },
                },
            })
        } else {
            None
        };
        if name.is_empty() && matches!(self.mode, EditorMode::Quick) {
            if let Connection::Desktop(desktop) = &connection {
                name = format!("{} {}", desktop.kind.label(), desktop.host);
            }
        }
        let proxy = if self.kind == EditorKind::Ssh {
            self.proxy.to_config()?
        } else {
            None
        };
        let profile = Profile {
            proxy,
            jump,
            x11: if self.kind == EditorKind::Ssh {
                self.x11
            } else {
                X11Mode::Off
            },
            tunnels: self.tunnels.clone(),
            environment: self.environment,
            keepass: self.keepass,
            id: match self.mode {
                EditorMode::Edit(id) => id,
                _ => 0,
            },
            name,
            group: (!self.group.trim().is_empty()).then(|| self.group.trim().to_owned()),
            connection,
        };
        profile.validate()?;
        Ok(profile)
    }
}

struct CredentialsState {
    profile: Profile,
    password: String,
    passphrase: String,
    /// Password or key passphrase of the jump host.
    jump_secret: String,
    show_secret: bool,
    keyring: secrets_ui::Keyring,
    external: keepass_ui::External,
}

impl Drop for CredentialsState {
    fn drop(&mut self) {
        self.password.zeroize();
        self.passphrase.zeroize();
        self.jump_secret.zeroize();
    }
}

enum ModalState {
    AskLogging,
    Vault(vault_ui::VaultState),
    Folder(folders_ui::FolderDialog),
    KeySetup(keys_ui::KeyDialog),
    Settings(settings_ui::SettingsState),
    /// Asked before a protocol that sends the password unencrypted.
    Cleartext {
        profile: Profile,
        silence: bool,
    },
    About,
    Macro(macros_ui::MacroEditor),
    ConfirmRunMacro {
        id: u64,
    },
    ConfirmMultiExec {
        production: Vec<String>,
    },
    RenameTab {
        tab_id: u64,
        name: String,
    },
    MultiCommand(multicmd_ui::MultiCommand),
    ConfirmOpenFolder {
        folder: String,
        count: usize,
    },
    ConfirmDeleteMacro {
        id: u64,
        name: String,
    },
    None,
    Editor(EditorState),
    Credentials(CredentialsState),
    ConfirmClose {
        tab_id: u64,
        title: String,
    },
    ConfirmQuit,
    ConfirmDeleteProfile {
        id: u64,
        name: String,
    },
    Notice {
        title: String,
        body: String,
    },
    ConfirmPaste {
        text: Zeroizing<String>,
    },
    Import(import_ui::ImportState),
}

enum Action {
    ImportSessions,
    NewSession,
    QuickLocal,
    QuickSsh,
    OpenProfile(u64),
    EditProfile(u64),
    DeleteProfile(u64),
    RequestCloseTab(u64),
    DuplicateTab(u64),
    ReconnectTab(u64),
    ToggleGroup(String),
    NewSessionIn(String),
    ConnectAsking(u64),
    MoveToFolder(u64, Option<String>),
    Folder(folders_ui::FolderDialog),
    SetupKey(u64),
    OpenFolder(String),
    RenameTab(u64),
    ColorTab(u64, u8),
    PinTab(u64),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LeftDock {
    Macros,
    Sessions,
    Sftp,
    Tunnels,
}

enum EditorOutcome {
    Keep,
    Cancel,
    Save { profile: Profile, connect: bool },
    QuickConnect(Profile),
}

#[derive(PartialEq)]
enum CredentialOutcome {
    Unlock,
    Keep,
    Cancel,
    Submit,
    Keepass,
}

pub struct FerroxApp {
    repo: SessionRepo,
    tabs: Vec<Tab>,
    active_tab: usize,
    split: workspace::Split,
    panes: Vec<u64>,
    focused_pane: usize,
    next_tab_id: u64,
    events_tx: EventSender,
    events_rx: EventReceiver,
    host_prompts: VecDeque<HostKeyPromptUi>,
    modal: ModalState,
    toast: Option<Toast>,
    focus_terminal: bool,
    sidebar_search: String,
    collapsed_groups: BTreeSet<String>,
    left_dock: LeftDock,
    /// MobaXterm-style MultiExec: input goes to every connected terminal.
    multiexec: bool,
    /// Production servers were explicitly added to MultiExec.
    multiexec_production: bool,
    /// Sessions of a folder that still have to be opened.
    folder_queue: VecDeque<u64>,
    /// Tabs opened from that queue which may still be logging in.
    folder_launched: Vec<u64>,
    /// The home tab is shown instead of the terminals.
    home: bool,
    /// Text of the quick connect field.
    quick: String,
    /// `secret-tool` is installed.
    keyring: bool,
    /// Unlocked password vault, if any.
    vault: Option<Vault>,
    vault_path: PathBuf,
    /// Ask about the vault once the start-up dialogs are gone.
    vault_prompt: bool,
    /// Entries whose stored password did not get us in.
    ask_again: BTreeSet<String>,
    upkeep: upkeep_ui::Upkeep,
    search: workspace::SearchBar,
    macros: MacroRepo,
    settings: Settings,
    macro_state: macros_ui::MacroState,
    /// Time of the current frame.
    clock: f64,
    /// Finished tab that the next opened one takes the place of.
    replace_tab: Option<u64>,
    /// Names, colours and pins by tab id.
    tab_marks: std::collections::HashMap<u64, tab_marks::TabMark>,
    /// Mark for the tab that is about to be restored.
    pending_mark: Option<(u64, tab_marks::TabMark)>,
    openssh: Result<OpenSshVersion, String>,
    quit_allowed: bool,
}

impl FerroxApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::install(&cc.egui_ctx);
        let repo = SessionRepo::open(default_store_path());
        let load_warning = repo.load_warning.clone();
        let (events_tx, events_rx) = event_channel();
        let openssh = openssh_status();
        let mut app = Self {
            repo,
            tabs: Vec::new(),
            active_tab: 0,
            split: workspace::Split::default(),
            panes: Vec::new(),
            focused_pane: 0,
            next_tab_id: 1,
            events_tx,
            events_rx,
            host_prompts: VecDeque::new(),
            modal: ModalState::None,
            toast: None,
            focus_terminal: false,
            sidebar_search: String::new(),
            collapsed_groups: BTreeSet::new(),
            left_dock: LeftDock::Sessions,
            multiexec: false,
            multiexec_production: false,
            folder_queue: VecDeque::new(),
            folder_launched: Vec::new(),
            home: false,
            quick: String::new(),
            keyring: crate::secrets::available(),
            vault: None,
            vault_path: default_store_path().with_file_name("vault.toml"),
            vault_prompt: true,
            ask_again: BTreeSet::new(),
            upkeep: upkeep_ui::Upkeep::new(std::path::Path::new(""), false),
            search: workspace::SearchBar::default(),
            macros: MacroRepo::open(default_store_path().with_file_name("macros.toml")),
            macro_state: macros_ui::MacroState::default(),
            settings: Settings::load(&settings_path()),
            clock: 0.0,
            replace_tab: None,
            tab_marks: Default::default(),
            pending_mark: None,
            openssh,
            quit_allowed: false,
        };
        if let Some(warning) = load_warning.or_else(|| app.macros.load_warning.clone()) {
            app.toast = Some(Toast {
                text: display_text(&warning, 600),
                error: true,
                expires_at: None,
            });
        }
        app.upkeep = upkeep_ui::Upkeep::new(
            &app.vault_path.with_file_name("tabs.toml"),
            app.settings.restore_tabs != Some(false),
        );
        app.apply_appearance();
        theme::set(&cc.egui_ctx, app.settings.ui_theme.as_deref());
        if app.settings.log_sessions.is_none() {
            app.modal = ModalState::AskLogging;
        }
        #[cfg(feature = "smoke-hooks")]
        {
            // Developer-only visual smoke hooks. They are compiled out of
            // release builds and never read profiles or secrets.
            if std::env::var_os("FERROX_SMOKE_LOCAL").is_some() {
                app.open_local_tab(&cc.egui_ctx, "Локальный терминал".into(), None, None, None);
                if let Ok(script) = std::env::var("FERROX_SMOKE_INPUT") {
                    if let Some(tx) = app.tabs.last().and_then(|tab| tab.command_tx.clone()) {
                        std::thread::spawn(move || {
                            std::thread::sleep(Duration::from_millis(900));
                            let _ = tx.send(BackendCommand::Input(script.into_bytes()));
                        });
                    }
                }
            }
            if std::env::var_os("FERROX_SMOKE_EDITOR").is_some() {
                app.modal = ModalState::Editor(EditorState::new_session());
            }
            if let Ok(spec) = std::env::var("FERROX_SMOKE_SSH") {
                // Format: user@host:port — a local, disposable test account only.
                if let Some((username, rest)) = spec.rsplit_once('@') {
                    if let Some((host, port)) = rest.rsplit_once(':') {
                        if let Ok(port) = port.parse::<u16>() {
                            let (auth, secret) = match std::env::var("FERROX_SMOKE_SSH_PASSWORD") {
                                Ok(password) => {
                                    (AuthMethod::Password, Some(Zeroizing::new(password)))
                                }
                                Err(_) => (AuthMethod::Agent, None),
                            };
                            let profile = Profile::new(
                                "Smoke SSH",
                                Connection::Ssh {
                                    host: host.to_owned(),
                                    port,
                                    username: username.to_owned(),
                                    auth,
                                },
                            );
                            let mut profile = profile;
                            // Format of the hop: user@host:port, same password.
                            profile.jump =
                                std::env::var("FERROX_SMOKE_JUMP").ok().and_then(|spec| {
                                    let (username, rest) = spec.rsplit_once('@')?;
                                    let (host, port) = rest.rsplit_once(':')?;
                                    Some(JumpHost {
                                        host: host.to_owned(),
                                        port: port.parse().ok()?,
                                        username: username.to_owned(),
                                        auth: AuthMethod::Password,
                                    })
                                });
                            let hop_secret = profile.jump.as_ref().and(secret.clone());
                            app.open_ssh_tab(&cc.egui_ctx, &profile, secret, hop_secret, 0.0);
                            if let Ok(script) = std::env::var("FERROX_SMOKE_SSH_INPUT") {
                                if let Some(tx) =
                                    app.tabs.last().and_then(|tab| tab.command_tx.clone())
                                {
                                    std::thread::spawn(move || {
                                        std::thread::sleep(Duration::from_millis(2600));
                                        let _ = tx.send(BackendCommand::Input(script.into_bytes()));
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
        app
    }

    fn set_toast(&mut self, text: &str, error: bool, now: f64) {
        self.toast = Some(Toast {
            text: display_text(text, 500),
            error,
            expires_at: Some(now + 5.5),
        });
    }

    fn set_notice(&mut self, title: &str, body: &str) {
        self.modal = ModalState::Notice {
            title: display_text(title, 160),
            body: display_text(body, 1600),
        };
    }

    fn has_blocking_modal(&self) -> bool {
        !matches!(self.modal, ModalState::None)
            || !self.host_prompts.is_empty()
            || self.tabs.iter().any(|tab| tab.sftp.has_modal())
    }

    fn next_tab_id(&mut self) -> u64 {
        let id = self.next_tab_id;
        self.next_tab_id = self.next_tab_id.wrapping_add(1).max(1);
        id
    }

    fn new_terminal(&self, ctx: &Context) -> SharedTerminal {
        let terminal = TerminalBuffer::shared();
        let wake_ctx = ctx.clone();
        if let Ok(mut buffer) = terminal.lock() {
            buffer.set_wake_hook(Arc::new(move || wake_ctx.request_repaint()));
        }
        terminal
    }

    fn open_local_tab(
        &mut self,
        ctx: &Context,
        title: String,
        shell: Option<String>,
        cwd: Option<String>,
        profile_id: Option<u64>,
    ) {
        let id = self.next_tab_id();
        let terminal = self.new_terminal(ctx);
        let command_tx = match spawn_local(shell.clone(), cwd.clone(), Arc::clone(&terminal)) {
            Ok(tx) => Some(tx),
            Err(err) => {
                if let Ok(mut buffer) = terminal.lock() {
                    buffer.diagnostic(&err);
                    buffer.set_status(SessionStatus::Failed(display_text(&err, 240)));
                }
                None
            }
        };
        let launch = crate::local::resolve_launch(shell.as_deref(), cwd.as_deref());
        let subtitle = format!("Локальная оболочка • {}", display_text(&launch.program, 80));
        self.multiexec = false;
        let origin = Profile {
            id: profile_id.unwrap_or(0),
            ..Profile::new(title.clone(), Connection::Local { shell, cwd })
        };
        self.place_tab(Tab {
            origin,
            id,
            title: display_text(&title, 80),
            subtitle,
            is_ssh: false,
            profile_id,
            terminal,
            command_tx,
            sftp_tx: None,
            sftp: SftpUi::starting(),
            tunnels: TunnelUi::default(),
            view: TerminalViewState::default(),
            monitor: Default::default(),
            secrets: Vec::new(),
            used_secrets: Vec::new(),
            logged_in: false,
            retries: 0,
            retry_at: None,
            lines: (true, true),
        });
        self.start_log_if_enabled(id);
        self.left_dock = LeftDock::Sessions;
        self.focus_terminal = true;
    }

    fn open_ssh_tab(
        &mut self,
        ctx: &Context,
        profile: &Profile,
        secret: Option<Zeroizing<String>>,
        jump_secret: Option<Zeroizing<String>>,
        now: f64,
    ) {
        let Connection::Ssh {
            host,
            port,
            username,
            auth,
        } = &profile.connection
        else {
            self.set_toast("Профиль не является SSH-подключением.", true, now);
            return;
        };
        let known_hosts = match default_known_hosts_path() {
            Ok(path) => path,
            Err(err) => {
                self.set_notice("Не удалось определить known_hosts", &format!("{err:#}"));
                return;
            }
        };
        let id = self.next_tab_id();
        let terminal = self.new_terminal(ctx);
        let (sftp_tx, sftp_rx) = mpsc::unbounded_channel();
        let jump = profile.jump.as_ref().map(|hop| {
            Box::new(SshConnectOptions {
                host: hop.host.clone(),
                port: hop.port,
                username: hop.username.clone(),
                auth: hop.auth.clone(),
                secret: jump_secret,
                known_hosts: known_hosts.clone(),
                jump: None,
                x11: X11Mode::Off,
                proxy: None,
            })
        });
        let options = SshConnectOptions {
            x11: profile.x11,
            proxy: profile.proxy.clone(),
            jump,
            host: host.clone(),
            port: *port,
            username: username.clone(),
            auth: auth.clone(),
            secret,
            known_hosts,
        };
        let spawn_result = spawn_ssh(
            options,
            Arc::clone(&terminal),
            id,
            self.events_tx.clone(),
            sftp_rx,
        );
        let (command_tx, sftp_tx_option) = match spawn_result {
            Ok(tx) => (Some(tx), Some(sftp_tx)),
            Err(err) => {
                if let Ok(mut buffer) = terminal.lock() {
                    buffer.diagnostic(&err);
                    buffer.set_status(SessionStatus::Failed(display_text(&err, 240)));
                }
                (None, None)
            }
        };
        let subtitle = if *port == 22 {
            format!("{username}@{host}")
        } else {
            format!("{username}@{host}:{port}")
        };
        let subtitle = match &profile.jump {
            Some(hop) => format!("{subtitle} через {}", hop.host),
            None => subtitle,
        };
        self.multiexec = false;
        self.place_tab(Tab {
            origin: profile.clone(),
            id,
            title: display_text(&profile.name, 80),
            subtitle: display_text(&subtitle, 160),
            is_ssh: true,
            profile_id: (profile.id != 0).then_some(profile.id),
            terminal,
            command_tx,
            sftp_tx: sftp_tx_option,
            sftp: SftpUi::starting(),
            tunnels: TunnelUi::default(),
            view: TerminalViewState::default(),
            monitor: Default::default(),
            secrets: Vec::new(),
            used_secrets: Vec::new(),
            logged_in: false,
            retries: 0,
            retry_at: None,
            lines: (true, true),
        });
        self.start_log_if_enabled(id);
        // MobaXterm opens the SFTP browser beside the new SSH tab. FerroX
        // shows it in the left dock, while the profile tree stays one click
        // away on the vertical dock rail.
        self.left_dock = LeftDock::Sftp;
        self.focus_terminal = true;
    }

    fn begin_connect(&mut self, ctx: &Context, profile: &Profile, now: f64) {
        if let Err(err) = profile.validate() {
            self.set_toast(&err, true, now);
            return;
        }
        if profile.is_cleartext() && self.settings.warn_cleartext != Some(false) {
            self.modal = ModalState::Cleartext {
                profile: profile.clone(),
                silence: false,
            };
            return;
        }
        self.connect(ctx, profile, now);
    }

    fn connect(&mut self, ctx: &Context, profile: &Profile, now: f64) {
        match &profile.connection {
            Connection::Telnet { .. } => self.open_telnet_tab(ctx, profile, now),
            Connection::Ftp(_) => self.connect_ftp(ctx, profile, now),
            Connection::Local { shell, cwd } => {
                self.open_local_tab(
                    ctx,
                    profile.name.clone(),
                    shell.clone(),
                    cwd.clone(),
                    (profile.id != 0).then_some(profile.id),
                );
            }
            Connection::Desktop(_) => self.connect_desktop(ctx, profile, now),
            Connection::Serial(serial) => self.open_serial_tab(ctx, profile, serial),
            Connection::Ssh { auth, .. } => {
                if let Err(err) = &self.openssh {
                    let message = err.clone();
                    self.set_notice("SSH-подключение недоступно", &message);
                    return;
                }
                let hop_needs_secret = profile
                    .jump
                    .as_ref()
                    .is_some_and(|hop| hop.auth != AuthMethod::Agent);
                match auth {
                    AuthMethod::Agent if !hop_needs_secret => {
                        self.open_ssh_tab(ctx, profile, None, None, now)
                    }
                    _ => {
                        let keyring = self.load_secrets(ctx, profile);
                        self.ask_credentials(ctx, profile, keyring, now);
                    }
                }
            }
        }
    }

    fn submit_ssh(&mut self, ctx: &Context, mut credentials: CredentialsState, now: f64) {
        let auth = match &credentials.profile.connection {
            Connection::Ssh { auth, .. } => auth.clone(),
            _ => AuthMethod::Agent,
        };
        let secret = match auth {
            AuthMethod::Password => Some(Zeroizing::new(std::mem::take(&mut credentials.password))),
            AuthMethod::PrivateKey { .. } => {
                credentials.password.zeroize();
                (!credentials.passphrase.is_empty())
                    .then(|| Zeroizing::new(std::mem::take(&mut credentials.passphrase)))
            }
            AuthMethod::Agent => None,
        };
        let profile = credentials.profile.clone();
        let changes = credentials.keyring.changes(
            secret.as_ref().map(|s| s.as_str()),
            &credentials.jump_secret,
        );
        credentials.passphrase.zeroize();
        let typed = std::mem::take(&mut credentials.jump_secret);
        let needs_password = profile
            .jump
            .as_ref()
            .is_some_and(|hop| hop.auth == AuthMethod::Password);
        let jump_secret = (needs_password || !typed.is_empty()).then(|| Zeroizing::new(typed));
        let id = self.next_tab_id;
        self.open_ssh_tab(ctx, &profile, secret, jump_secret, now);
        if let Some(tab) = self.tabs.iter_mut().find(|tab| tab.id == id) {
            tab.secrets = changes;
        }
    }

    fn zeroize_modal_secrets(modal: &mut ModalState) {
        if let ModalState::Credentials(credentials) = modal {
            credentials.password.zeroize();
            credentials.passphrase.zeroize();
            credentials.jump_secret.zeroize();
        }
    }

    fn close_tab(&mut self, tab_id: u64) {
        let Some(position) = self.tabs.iter().position(|tab| tab.id == tab_id) else {
            return;
        };
        let mut tab = self.tabs.remove(position);
        if let Ok(mut term) = tab.terminal.lock() {
            term.log = None;
        }
        if let Some(tx) = tab.command_tx.take() {
            let _ = tx.send(BackendCommand::Close);
        }
        // Dropping the SFTP command sender makes the SFTP worker clean up.
        tab.sftp.cancel_transfer();
        tab.sftp_tx.take();
        self.host_prompts.retain(|prompt| prompt.tab_id != tab_id);
        self.tab_marks.remove(&tab_id);
        if self.tabs.is_empty() {
            self.active_tab = 0;
            self.left_dock = LeftDock::Sessions;
        } else if position <= self.active_tab {
            self.active_tab = self.active_tab.saturating_sub(1).min(self.tabs.len() - 1);
        } else {
            self.active_tab = self.active_tab.min(self.tabs.len() - 1);
        }
        if self
            .tabs
            .get(self.active_tab)
            .is_some_and(|tab| !tab.has_files())
            && self.left_dock == LeftDock::Sftp
        {
            self.left_dock = LeftDock::Sessions;
        }
        self.focus_terminal = true;
    }

    fn close_all_tabs(&mut self) {
        for mut tab in self.tabs.drain(..) {
            if let Some(tx) = tab.command_tx.take() {
                let _ = tx.send(BackendCommand::Close);
            }
            tab.sftp.cancel_transfer();
            tab.sftp_tx.take();
        }
        self.host_prompts.clear();
        self.tab_marks.clear();
        self.active_tab = 0;
        self.left_dock = LeftDock::Sessions;
    }

    fn request_close_tab(&mut self, tab_id: u64, now: f64) {
        if self.tab_mark(tab_id).pinned {
            self.set_toast("Вкладка закреплена: сначала открепите её.", false, now);
            return;
        }
        if let Some(tab) = self.tabs.iter().find(|tab| tab.id == tab_id) {
            self.modal = ModalState::ConfirmClose {
                tab_id,
                title: tab.title.clone(),
            };
        }
    }

    fn drain_worker_events(&mut self, ctx: &Context) {
        loop {
            match self.events_rx.try_recv() {
                Ok(WorkerEvent::HostKeyPrompt {
                    tab_id,
                    host,
                    port,
                    via,
                    keys,
                    reply,
                }) => {
                    self.host_prompts.push_back(HostKeyPromptUi {
                        tab_id,
                        host: display_text(&host, 200),
                        port,
                        via,
                        keys,
                        reply,
                    });
                    ctx.request_repaint();
                }
                Ok(WorkerEvent::ControlReady { tab_id, socket }) => {
                    self.tunnels_ready(ctx, tab_id, socket);
                    self.save_secrets(ctx, tab_id);
                    ctx.request_repaint();
                }
                Ok(WorkerEvent::GatewayReady { tab_id }) => self.save_secrets(ctx, tab_id),
                Ok(WorkerEvent::Tunnel {
                    tab_id,
                    id,
                    add,
                    result,
                }) => {
                    if let Some(tab) = self.tabs.iter_mut().find(|tab| tab.id == tab_id) {
                        tab.tunnels.finished(id, add, result);
                    }
                    ctx.request_repaint();
                }
                Ok(WorkerEvent::PqSupport {
                    profile_id,
                    support,
                }) => {
                    self.pq_support_found(profile_id, support);
                    ctx.request_repaint();
                }
                Ok(WorkerEvent::KeySetup {
                    profile_id,
                    path,
                    passphrase,
                    result,
                }) => {
                    let now = ctx.input(|input| input.time);
                    self.key_setup_done(profile_id, path, passphrase, result, now);
                    ctx.request_repaint();
                }
                Ok(WorkerEvent::Share {
                    tab_id,
                    ticket,
                    local_port,
                    result,
                }) => {
                    self.share_published(ctx, tab_id, ticket, local_port, result);
                    ctx.request_repaint();
                }
                Ok(WorkerEvent::Keyring(error)) => {
                    let now = ctx.input(|input| input.time);
                    self.set_toast(&error, true, now);
                }
                Ok(WorkerEvent::Monitor {
                    tab_id,
                    generation,
                    update,
                }) => self.monitor_report(tab_id, generation, update),
                Ok(WorkerEvent::Sftp { tab_id, event }) => {
                    // FTP has no separate "logged in" event: the first listing
                    // is the proof.
                    if matches!(event, crate::sftp::SftpEvent::Listed { .. })
                        && self.tabs.iter().any(|t| t.id == tab_id && !t.is_ssh)
                    {
                        self.save_secrets(ctx, tab_id);
                    }
                    let Some(index) = self.tabs.iter().position(|tab| tab.id == tab_id) else {
                        continue;
                    };
                    if matches!(event, crate::sftp::SftpEvent::Closed) {
                        self.tabs[index].tunnels.disconnect();
                    }
                    let follow_up = self.tabs[index].sftp.handle_event(event);
                    if let Some(action) = follow_up {
                        // Path is known when an operation completes; never borrow across send.
                        let _ = action;
                        let path = self.tabs[index].sftp.path.clone();
                        self.send_sftp(index, SftpCommand::List { path });
                    }
                    ctx.request_repaint();
                }
                Err(_) => break,
            }
        }
    }

    fn send_sftp(&mut self, tab_index: usize, command: SftpCommand) {
        let Some(tab) = self.tabs.get_mut(tab_index) else {
            return;
        };
        tab.sftp.begin_busy();
        let sent = tab
            .sftp_tx
            .as_ref()
            .is_some_and(|tx| tx.send(command).is_ok());
        if !sent {
            tab.sftp.send_failed();
        }
    }

    fn apply_sftp_action(&mut self, tab_index: usize, action: SftpAction) {
        if tab_index >= self.tabs.len() {
            return;
        }
        let path = self.tabs[tab_index].sftp.path.clone();
        let command = match action {
            SftpAction::Refresh => SftpCommand::List { path },
            SftpAction::Up => SftpCommand::List {
                path: crate::sftp::parent_remote(&path),
            },
            SftpAction::Enter(path) => SftpCommand::List { path },
            SftpAction::Download {
                remote,
                local,
                is_dir,
            } => SftpCommand::Download {
                remote,
                local,
                is_dir,
                cancel: self.tabs[tab_index].sftp.new_cancel_flag(),
            },
            SftpAction::Upload { locals, remote_dir } => SftpCommand::Upload {
                locals,
                remote_dir,
                cancel: self.tabs[tab_index].sftp.new_cancel_flag(),
            },
            SftpAction::CreateDir { parent, name } => SftpCommand::CreateDir { parent, name },
            SftpAction::CreateFile { parent, name } => SftpCommand::CreateFile { parent, name },
            SftpAction::DownloadMany { items, local_dir } => SftpCommand::DownloadMany {
                items,
                local_dir,
                cancel: self.tabs[tab_index].sftp.new_cancel_flag(),
            },
            SftpAction::Fetch { remote, local } => SftpCommand::Fetch {
                remote,
                local,
                cancel: self.tabs[tab_index].sftp.new_cancel_flag(),
            },
            SftpAction::SaveBack {
                local,
                remote,
                expected,
            } => SftpCommand::SaveBack {
                local,
                remote,
                expected,
                cancel: self.tabs[tab_index].sftp.new_cancel_flag(),
            },
            SftpAction::Rename { from, to } => SftpCommand::Rename { from, to },
            SftpAction::Chmod { remote, mode } => SftpCommand::Chmod { remote, mode },
            SftpAction::Delete { items } => SftpCommand::Delete {
                items,
                cancel: self.tabs[tab_index].sftp.new_cancel_flag(),
            },
        };
        // A new user-initiated action supersedes the previous inline notice.
        // Automatic post-operation refreshes call send_sftp directly and keep
        // the success message visible.
        self.tabs[tab_index].sftp.notice = None;
        self.send_sftp(tab_index, command);
    }

    fn handle_file_drop(&mut self, ctx: &Context, now: f64) {
        let locals: Vec<_> = ctx.input(|input| {
            input
                .raw
                .dropped_files
                .iter()
                .filter_map(|file| file.path.clone())
                .collect()
        });
        if locals.is_empty() {
            return;
        }
        if let [file] = locals.as_slice() {
            // An export dropped outside an SSH session is meant to be imported.
            let ssh = self.tabs.get(self.active_tab).is_some_and(Tab::has_files);
            if !ssh && import_ui::is_moba_export(file) && !self.has_blocking_modal() {
                let state = import_ui::ImportState::new(Some(file.clone()));
                self.modal = ModalState::Import(state);
                return;
            }
        }
        let index = self.active_tab;
        if self.has_blocking_modal() || !self.tabs.get(index).is_some_and(Tab::has_files) {
            self.set_toast(
                "Чтобы загрузить файлы, откройте SSH- или FTP-вкладку и закройте диалоги.",
                true,
                now,
            );
            return;
        }
        // Show the dock so that progress and errors are visible.
        self.left_dock = LeftDock::Sftp;
        if let Some(action) = self.tabs[index].sftp.drop_files(locals) {
            self.apply_sftp_action(index, action);
        }
    }

    fn follow_terminal_folder(&mut self) {
        let index = self.active_tab;
        let Some(tab) = self.tabs.get_mut(index).filter(|tab| tab.is_ssh) else {
            return;
        };
        let title = tab.terminal.lock().ok().and_then(|term| term.raw_title());
        if let Some(path) = tab.sftp.follow(title) {
            self.apply_sftp_action(index, SftpAction::Enter(path));
        }
    }

    fn watch_edited_files(&mut self, ctx: &Context) {
        let blocked = self.has_blocking_modal();
        let mut watching = false;
        for tab in &mut self.tabs {
            // One question at a time: do not stack a dialog on another one.
            if !blocked {
                watching |= tab.sftp.poll_edits();
                if tab.sftp.has_modal() {
                    break;
                }
            }
        }
        if watching {
            ctx.request_repaint_after(std::time::Duration::from_secs(1));
        }
    }

    fn drop_overlay(&self, ctx: &Context) {
        if ctx.input(|input| input.raw.hovered_files.is_empty()) {
            return;
        }
        let text = match self.tabs.get(self.active_tab) {
            Some(tab) if tab.has_files() && tab.sftp.status == SftpStatus::Ready => {
                format!(
                    "Отпустите, чтобы загрузить в {}",
                    display_text(&tab.sftp.path, 120)
                )
            }
            _ => "Для загрузки нужна SSH- или FTP-вкладка с готовым списком файлов".to_owned(),
        };
        let rect = ctx.screen_rect();
        let painter = ctx.layer_painter(egui::LayerId::new(
            egui::Order::Foreground,
            Id::new("ferrox_drop_overlay"),
        ));
        painter.rect_filled(rect, 0.0, Color32::from_black_alpha(190));
        painter.text(
            rect.center(),
            Align2::CENTER_CENTER,
            text,
            egui::FontId::proportional(20.0),
            theme::fg(),
        );
    }

    fn copy_active(&mut self, ctx: &Context, now: f64) {
        if self.home {
            return;
        }
        let Some(tab) = self.tabs.get(self.active_tab) else {
            return;
        };
        let text = tab
            .terminal
            .lock()
            .ok()
            .and_then(|term| term.selection_text());
        match text {
            Some(text) if !text.is_empty() => {
                ctx.copy_text(text);
                self.set_toast("Выделенный текст скопирован.", false, now);
            }
            _ => {}
        }
    }

    fn paste_active(&mut self, now: f64) {
        if self.home {
            return;
        }
        let text = match arboard::Clipboard::new().and_then(|mut clipboard| clipboard.get_text()) {
            Ok(text) => Zeroizing::new(text),
            Err(err) => {
                self.set_toast(&format!("Буфер обмена недоступен: {err}"), true, now);
                return;
            }
        };
        self.request_paste(text);
    }

    /// Tabs that receive keyboard input right now.
    fn input_targets(&self) -> Vec<usize> {
        self.broadcast_targets(self.active_tab)
    }

    fn bracketed_paste(&self, index: usize) -> bool {
        self.tabs.get(index).is_some_and(|tab| {
            tab.terminal.lock().is_ok_and(|term| {
                term.mode()
                    .contains(alacritty_terminal::term::TermMode::BRACKETED_PASTE)
            })
        })
    }

    /// Ask first when pasted line breaks would run commands immediately, when
    /// several servers would receive them, when the text has hidden characters
    /// or when it goes to a production server.
    fn request_paste(&mut self, text: Zeroizing<String>) {
        if text.is_empty() {
            return;
        }
        let targets = self.input_targets();
        let multiline = text.contains(['\n', '\r']);
        let runs_at_once =
            multiline && (targets.len() > 1 || targets.iter().any(|&i| !self.bracketed_paste(i)));
        if runs_at_once
            || crate::sanitize::hidden_count(&text) > 0
            || targets.iter().any(|&i| self.is_production(i))
        {
            self.modal = ModalState::ConfirmPaste { text };
        } else {
            self.send_paste(&text);
        }
    }

    fn send_paste(&mut self, text: &str) {
        let now = self.clock;
        let targets = self.input_targets();
        self.record_paste(&targets, text, now);
        for index in self.input_targets() {
            let payload = crate::terminal::prepare_paste(text, self.bracketed_paste(index));
            if let Some(tx) = self.tabs.get(index).and_then(|tab| tab.command_tx.as_ref()) {
                let _ = tx.send(BackendCommand::Input(payload));
            }
        }
    }

    fn handle_shortcuts(&mut self, ctx: &Context, now: f64) {
        let consume =
            |shortcut: &KeyboardShortcut| ctx.input_mut(|input| input.consume_shortcut(shortcut));
        for (action, shortcut) in crate::hotkeys::bindings(&self.settings.hotkeys) {
            if consume(&shortcut) {
                self.run_cmd(ctx, action.into(), now);
            }
        }
        let ctrl_shift = Modifiers::CTRL | Modifiers::SHIFT;
        if consume(&KeyboardShortcut::new(ctrl_shift, Key::C)) {
            self.copy_active(ctx, now);
        }
        if consume(&KeyboardShortcut::new(ctrl_shift, Key::V))
            || consume(&KeyboardShortcut::new(Modifiers::SHIFT, Key::Insert))
        {
            self.paste_active(now);
        }
    }

    fn apply_actions(&mut self, ctx: &Context, actions: Vec<Action>, now: f64) {
        for action in actions {
            match action {
                Action::ImportSessions => {
                    self.modal = ModalState::Import(import_ui::ImportState::new(None));
                }
                Action::NewSession => {
                    self.modal = ModalState::Editor(EditorState::new_session());
                }
                Action::QuickLocal => {
                    self.open_local_tab(ctx, "Локальный терминал".into(), None, None, None);
                }
                Action::QuickSsh => {
                    self.modal = ModalState::Editor(EditorState::quick_ssh());
                }
                Action::OpenProfile(id) => {
                    if let Some(profile) = self.repo.get(id).cloned() {
                        self.begin_connect(ctx, &profile, now);
                    }
                }
                Action::EditProfile(id) => {
                    if let Some(profile) = self.repo.get(id) {
                        self.modal = ModalState::Editor(EditorState::from_profile(profile));
                    }
                }
                Action::DeleteProfile(id) => {
                    if let Some(profile) = self.repo.get(id) {
                        self.modal = ModalState::ConfirmDeleteProfile {
                            id,
                            name: profile.name.clone(),
                        };
                    }
                }
                Action::RequestCloseTab(id) => self.request_close_tab(id, now),
                Action::RenameTab(id) => self.open_rename_tab(id),
                Action::ColorTab(id, color) => self.set_tab_color(id, color),
                Action::PinTab(id) => self.toggle_pin(id),
                Action::DuplicateTab(id) => self.duplicate_tab(ctx, id, now),
                Action::ReconnectTab(id) => self.reconnect_tab(ctx, id, now),
                Action::NewSessionIn(folder) => {
                    let mut editor = EditorState::new_session();
                    editor.group = folder;
                    self.modal = ModalState::Editor(editor);
                }
                Action::ConnectAsking(id) => {
                    if let Some(profile) = self.repo.get(id).cloned() {
                        self.ask_next_time(&profile);
                        self.begin_connect(ctx, &profile, now);
                    }
                }
                Action::MoveToFolder(id, folder) => {
                    if let Err(err) = self.repo.move_to_folder(id, folder.as_deref()) {
                        self.set_toast(&err, true, now);
                    }
                }
                Action::Folder(dialog) => {
                    self.modal = ModalState::Folder(dialog);
                }
                Action::SetupKey(id) => self.open_key_dialog(ctx, id, now),
                Action::OpenFolder(folder) => self.request_open_folder(folder, now),
                Action::ToggleGroup(group) => {
                    if !self.collapsed_groups.remove(&group) {
                        self.collapsed_groups.insert(group);
                    }
                }
            }
        }
    }

    /// Vertical rail on the far left, as MobaXterm's side tabs.
    /// Returns the dock the user selected, if any.
    fn rail_ui(&mut self, ui: &mut Ui) -> Option<LeftDock> {
        use egui_phosphor::fill as icon;
        let mut selected = None;
        ui.vertical_centered(|ui| {
            for (dock, glyph, color, hint) in [
                (LeftDock::Sessions, icon::STAR, theme::yellow(), "Сессии"),
                (
                    LeftDock::Tunnels,
                    icon::ARROWS_LEFT_RIGHT,
                    theme::red(),
                    "Туннели",
                ),
                (
                    LeftDock::Macros,
                    icon::PAPER_PLANE_TILT,
                    theme::cyan(),
                    "Макросы",
                ),
                (
                    LeftDock::Sftp,
                    icon::GLOBE,
                    theme::orange(),
                    "Проводник SFTP",
                ),
            ] {
                if rail_button(ui, self.left_dock == dock, glyph, color)
                    .on_hover_text(hint)
                    .clicked()
                {
                    selected = Some(dock);
                }
                ui.add_space(4.0);
            }
        });
        selected
    }

    /// The left SFTP explorer. It shares the active SSH tab's ControlMaster.
    fn sftp_dock_ui(&mut self, ui: &mut Ui) -> Vec<Action> {
        let active_ssh = self
            .tabs
            .get(self.active_tab)
            .filter(|tab| tab.has_files())
            .map(|tab| tab.id);
        let Some(_) = active_ssh else {
            ui.horizontal(|ui| {
                ui.label(RichText::new("SFTP").size(14.5).color(theme::fg()));
                theme::chip(ui, "нет SSH", theme::faint());
            });
            ui.add_space(22.0);
            ui.label(
                RichText::new("Файловый проводник появится здесь")
                    .size(14.0)
                    .color(theme::fg()),
            );
            ui.add_space(2.0);
            ui.add(
                Label::new(
                    RichText::new(
                        "Откройте SSH-сессию или переключитесь на SSH-вкладку — и слева появится файловый менеджер удалённого сервера.",
                    )
                    .size(12.0)
                    .color(theme::muted()),
                )
                .wrap(),
            );
            ui.add_space(10.0);
            if theme::secondary_button(ui, "К списку сессий").clicked() {
                self.left_dock = LeftDock::Sessions;
            }
            return Vec::new();
        };

        let index = self.active_tab;
        let now = self.clock;
        let monitor = self.settings.server_monitor != Some(false);
        let mut toggle = false;
        // Both buttons need a shell on the server, which FTP does not have.
        let shell = self.tabs[index].is_ssh;
        egui::TopBottomPanel::bottom("ferrox_sftp_bottom")
            .frame(Frame::new().inner_margin(Margin::symmetric(0, 6)))
            .show_animated_inside(ui, shell, |ui| {
                ui.vertical_centered(|ui| {
                    let text = theme::icon_label(
                        egui_phosphor::fill::PULSE,
                        theme::green(),
                        "Мониторинг сервера",
                    );
                    toggle = ui.selectable_label(monitor, text).clicked();
                    ui.checkbox(
                        &mut self.tabs[index].sftp.follow_terminal,
                        "Следовать за папкой терминала",
                    )
                    .on_hover_text(
                        "Берётся из заголовка окна «user@host: путь» (bash в Debian/Ubuntu задаёт его сам)",
                    );
                });
            });
        if toggle {
            self.toggle_monitor(now);
        }
        let sftp_actions = {
            let tab = &mut self.tabs[index];
            tab.sftp.render(ui)
        };
        for action in sftp_actions {
            self.apply_sftp_action(index, action);
        }
        Vec::new()
    }

    fn sidebar_ui(&mut self, ui: &mut Ui) -> Vec<Action> {
        let mut actions = Vec::new();
        ui.label(RichText::new("Сессии").size(14.5).color(theme::fg()));
        if self.openssh.is_err() {
            ui.label(RichText::new("Нужен OpenSSH 9.6 или новее").color(theme::orange()));
        }

        // Search field
        Frame::new()
            .fill(theme::bg_surface())
            .stroke(Stroke::new(1.0_f32, theme::border()))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::symmetric(10, 4))
            .show(ui, |ui| {
                ui.add(
                    TextEdit::singleline(&mut self.sidebar_search)
                        .hint_text("Поиск по сессиям…")
                        .frame(false)
                        .desired_width(f32::INFINITY)
                        .margin(Margin::symmetric(0, 4)),
                );
            });
        ui.add_space(4.0);

        self.session_tree(ui, &mut actions);
        actions
    }

    fn welcome_ui(&mut self, ui: &mut Ui) -> Vec<Action> {
        let mut actions = Vec::new();
        let height = ui.available_height();
        ui.add_space((height * 0.11).max(24.0));
        ui.vertical_centered(|ui| {
            ui.label(
                RichText::new("ЗАЩИЩЁННАЯ ОСНОВА")
                    .size(10.5)
                    .color(theme::cyan()),
            );
            ui.add_space(8.0);
            ui.label(
                RichText::new("Терминал, который не прячет ssh")
                    .size(34.0)
                    .color(theme::fg()),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(
                    "Локальные оболочки, системный OpenSSH и SFTP в одном нативном окне.",
                )
                .size(14.5)
                .color(theme::muted()),
            );
            ui.add_space(24.0);
        });

        let cards: [(&str, &str, &str, &str, Option<Action>); 2] = [
            (
                "01",
                "Локальный терминал",
                "Настоящий PTY, UTF-8, широкие символы, альтернативный экран и 10 000 строк истории. Движок — alacritty_terminal.",
                "Открыть локальный",
                Some(Action::QuickLocal),
            ),
            (
                "02",
                "SSH без самодельной криптографии",
                "Транспорт — системный OpenSSH 9.6+. StrictHostKeyChecking=yes, первый ключ — только после показа SHA256-отпечатка.",
                "Настроить SSH-сессию",
                Some(Action::NewSession),
            ),
        ];
        let card_w = 300.0;
        let gap = 16.0;
        let total = card_w * 2.0 + gap;
        ui.horizontal(|ui| {
            let pad = ((ui.available_width() - total) / 2.0).max(0.0);
            ui.add_space(pad);
            for (number, title, body, button, action) in cards {
                ui.allocate_ui_with_layout(
                    Vec2::new(card_w, 196.0),
                    Layout::top_down(Align::Min),
                    |ui| {
                        Frame::new()
                            .fill(theme::bg_surface())
                            .stroke(Stroke::new(1.0_f32, theme::border()))
                            .corner_radius(CornerRadius::same(12))
                            .inner_margin(Margin::same(18))
                            .show(ui, |ui| {
                                ui.set_min_size(Vec2::new(card_w - 36.0, 154.0));
                                ui.label(RichText::new(number).size(11.0).color(theme::faint()));
                                ui.label(RichText::new(title).size(17.0).color(theme::fg()));
                                ui.add_space(3.0);
                                ui.add(
                                    Label::new(
                                        RichText::new(body).size(12.5).color(theme::muted()),
                                    )
                                    .wrap(),
                                );
                                ui.add_space(9.0);
                                if theme::secondary_button(ui, button).clicked() {
                                    if let Some(action) = action {
                                        actions.push(action);
                                    }
                                }
                            });
                    },
                );
                ui.add_space(gap);
            }
        });
        ui.add_space(22.0);
        ui.vertical_centered(|ui| {
            ui.label(
                RichText::new("Пароли не хранятся открытым текстом · OSC 52 отключён · agent forwarding выключен · X11 — только по выбору в профиле · SFTP поверх ControlMaster")
                    .size(11.5)
                    .color(theme::faint()),
            );
        });
        actions
    }

    fn central_ui(&mut self, ui: &mut Ui, ctx: &Context, now: f64) -> Vec<Action> {
        let actions = Vec::new();
        if self.tabs.is_empty() || self.home {
            return self.welcome_ui(ui);
        }
        self.multiexec &= self.tabs.len() > 1;
        self.multiexec_production &= self.multiexec;

        if self.multiexec {
            let count = self.input_targets().len();
            let text = if !self.multiexec_production && self.is_production(self.active_tab) {
                "MultiExec: эта вкладка — production, ввод из неё идёт только в неё".to_owned()
            } else {
                format!(
                    "MultiExec: ввод (включая пароли) уходит в терминалы: {count}{}",
                    if self.multiexec_production {
                        ", включая production"
                    } else {
                        ""
                    }
                )
            };
            Frame::new()
                .fill(theme::orange())
                .inner_margin(Margin::symmetric(14, 4))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(text).size(12.0).color(theme::bg_deep()));
                });
        }

        self.production_bar(ui);
        self.macro_bar(ui, now);
        self.session_bars(ui, ctx, now);
        self.serial_bar(ui);

        self.panes_ui(ui, ctx, now);
        actions
    }

    fn render_host_prompt(&mut self, ctx: &Context) {
        let Some(prompt) = self.host_prompts.front() else {
            return;
        };
        let host = prompt.host.clone();
        let port = prompt.port;
        let via = prompt.via.clone();
        let keys = prompt.keys.clone();
        let mut decision: Option<bool> = None;
        let response = Modal::new(Id::new("ferrox_host_key_prompt"))
            .backdrop_color(Color32::from_black_alpha(165))
            .frame(dialog_frame())
            .show(ctx, |ui| {
                ui.set_width(560.0);
                ui.label(RichText::new("Неизвестный ключ хоста").size(21.0).color(theme::fg()));
                ui.add_space(3.0);
                ui.label(
                    RichText::new(format!(
                        "{}:{} ещё нет в known_hosts. Это первое подключение.",
                        host, port
                    ))
                    .size(13.0)
                    .color(theme::cyan()),
                );
                ui.add_space(8.0);
                ui.add(
                    Label::new(
                        RichText::new(
                            "Сверьте SHA256-отпечаток с администратором сервера или известным вам значением. Только после подтверждения FerroX запишет эти ключи в ~/.ssh/known_hosts и продолжит строгую проверку через системный OpenSSH. При следующем несовпадении ключа подключение будет остановлено.",
                        )
                        .size(12.5)
                        .color(theme::muted()),
                    )
                    .wrap(),
                );
                if let Some(via) = &via {
                    ui.add_space(6.0);
                    ui.add(
                        Label::new(
                            RichText::new(format!(
                                "Ключ получен через {via}. При первом подключении он мог бы подменить ключ, поэтому обязательно сверьте отпечаток."
                            ))
                            .size(12.5)
                            .color(theme::orange()),
                        )
                        .wrap(),
                    );
                }
                ui.add_space(8.0);
                for candidate in &keys {
                    Frame::new()
                        .fill(theme::bg_deep())
                        .stroke(Stroke::new(1.0_f32, theme::border()))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::symmetric(12, 9))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(&candidate.algorithm)
                                        .monospace()
                                        .size(12.0)
                                        .color(theme::cyan()),
                                );
                                ui.label(
                                    RichText::new(format!("{} бит", candidate.bits))
                                        .size(11.0)
                                        .color(theme::muted()),
                                );
                            });
                            ui.add(
                                Label::new(
                                    RichText::new(&candidate.fingerprint)
                                        .monospace()
                                        .size(13.5)
                                        .color(theme::fg()),
                                )
                                .selectable(true),
                            );
                        });
                    ui.add_space(4.0);
                }
                ui.add_space(5.0);
                ui.horizontal(|ui| {
                    if theme::primary_button(ui, "Принять и запомнить").clicked() {
                        decision = Some(true);
                    }
                    if theme::secondary_button(ui, "Отклонить").clicked() {
                        decision = Some(false);
                    }
                    ui.label(
                        RichText::new("Отклонение безопасно: соединение не установится.")
                            .size(11.0)
                            .color(theme::faint()),
                    );
                });
            });
        if decision.is_none() && response.should_close() {
            decision = Some(false);
        }
        if let Some(accept) = decision {
            if let Some(prompt) = self.host_prompts.pop_front() {
                let _ = prompt.reply.send(accept);
            }
            self.focus_terminal = true;
        }
    }

    fn render_regular_modal(&mut self, ctx: &Context, now: f64) {
        let modal = std::mem::replace(&mut self.modal, ModalState::None);
        match modal {
            ModalState::None => {}
            ModalState::Editor(mut state) => {
                state.folders = self.repo.folders().into_iter().collect();
                let outcome = render_editor_modal(ctx, &mut state);
                match outcome {
                    EditorOutcome::Keep => self.modal = ModalState::Editor(state),
                    EditorOutcome::Cancel => self.focus_terminal = true,
                    EditorOutcome::QuickConnect(profile) => {
                        self.begin_connect(ctx, &profile, now);
                    }
                    EditorOutcome::Save { profile, connect } => {
                        let result = match state.mode {
                            EditorMode::Edit(id) => {
                                let mut profile = profile;
                                profile.id = id;
                                self.repo.update(profile).map(|()| id)
                            }
                            _ => self.repo.add(profile),
                        };
                        match result {
                            Ok(id) => {
                                if let Some(saved) = self.repo.get(id).cloned() {
                                    if connect {
                                        self.begin_connect(ctx, &saved, now);
                                    } else {
                                        self.focus_terminal = true;
                                    }
                                }
                            }
                            Err(err) => {
                                state.error = Some(err);
                                self.modal = ModalState::Editor(state);
                            }
                        }
                    }
                }
            }
            ModalState::Credentials(mut credentials) => {
                let outcome = if credentials.poll_keepass() {
                    CredentialOutcome::Submit
                } else {
                    render_credentials_modal(ctx, &mut credentials)
                };
                match outcome {
                    CredentialOutcome::Keep => self.modal = ModalState::Credentials(credentials),
                    CredentialOutcome::Cancel => {
                        self.replace_tab = None;
                        // Declining one login stops a "open the folder" run.
                        self.folder_queue.clear();
                        credentials.password.zeroize();
                        credentials.passphrase.zeroize();
                        credentials.jump_secret.zeroize();
                        self.focus_terminal = true;
                    }
                    CredentialOutcome::Submit => self.submit_credentials(ctx, credentials, now),
                    CredentialOutcome::Keepass => {
                        credentials.ask_keepass(ctx, self.keepass_path());
                        self.modal = ModalState::Credentials(credentials);
                    }
                    CredentialOutcome::Unlock => {
                        self.unlock_then(Some(credentials.profile.clone()))
                    }
                }
            }
            ModalState::ConfirmClose { tab_id, title } => {
                let mut decision: Option<bool> = None;
                let index = self.tabs.iter().position(|tab| tab.id == tab_id);
                let production = self.production_titles(&index.into_iter().collect::<Vec<_>>());
                let response = Modal::new(Id::new("ferrox_confirm_close"))
                    .backdrop_color(Color32::from_black_alpha(160))
                    .frame(dialog_frame())
                    .show(ctx, |ui| {
                        ui.set_width(440.0);
                        ui.label(
                            RichText::new("Закрыть сессию?")
                                .size(20.0)
                                .color(theme::fg()),
                        );
                        env_ui::production_warning(ui, &production);
                        ui.label(
                            RichText::new(format!(
                                "«{}» будет отключена, а её вкладка закрыта.",
                                display_text(&title, 120)
                            ))
                            .size(13.0)
                            .color(theme::muted()),
                        );
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            if theme::danger_button(ui, "Закрыть сессию").clicked() {
                                decision = Some(true);
                            }
                            if theme::secondary_button(ui, "Отмена").clicked() {
                                decision = Some(false);
                            }
                        });
                    });
                if decision.is_none() && response.should_close() {
                    decision = Some(false);
                }
                if decision.is_none() {
                    self.modal = ModalState::ConfirmClose { tab_id, title };
                } else if decision == Some(true) {
                    self.close_tab(tab_id);
                } else {
                    self.focus_terminal = true;
                }
            }
            ModalState::ConfirmQuit => {
                let mut decision: Option<bool> = None;
                let count = self.tabs.len();
                let production = self.production_titles(&(0..count).collect::<Vec<_>>());
                let response = Modal::new(Id::new("ferrox_confirm_quit"))
                    .backdrop_color(Color32::from_black_alpha(160))
                    .frame(dialog_frame())
                    .show(ctx, |ui| {
                        ui.set_width(440.0);
                        ui.label(RichText::new("Выйти из FerroX?").size(20.0).color(theme::fg()));
                        env_ui::production_warning(ui, &production);
                        ui.label(
                            RichText::new(format!(
                                "Открыто вкладок: {count}. SSH-соединения ControlMaster и локальные оболочки будут закрыты."
                            ))
                            .size(13.0)
                            .color(theme::muted()),
                        );
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            if theme::danger_button(ui, "Выйти").clicked() {
                                decision = Some(true);
                            }
                            if theme::secondary_button(ui, "Остаться").clicked() {
                                decision = Some(false);
                            }
                        });
                    });
                if decision.is_none() && response.should_close() {
                    decision = Some(false);
                }
                if decision.is_none() {
                    self.modal = ModalState::ConfirmQuit;
                } else if decision == Some(true) {
                    self.close_all_tabs();
                    self.quit_allowed = true;
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                } else {
                    self.focus_terminal = true;
                }
            }
            ModalState::ConfirmDeleteProfile { id, name } => {
                let mut decision: Option<bool> = None;
                let response = Modal::new(Id::new("ferrox_confirm_delete_profile"))
                    .backdrop_color(Color32::from_black_alpha(160))
                    .frame(dialog_frame())
                    .show(ctx, |ui| {
                        ui.set_width(440.0);
                        ui.label(RichText::new("Удалить профиль?").size(20.0).color(theme::fg()));
                        ui.label(
                            RichText::new(format!(
                                "Профиль «{}» будет удалён из sessions.toml. Открытые вкладки останутся. Ключи и known_hosts не затрагиваются.",
                                display_text(&name, 120)
                            ))
                            .size(13.0)
                            .color(theme::muted()),
                        );
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            if theme::danger_button(ui, "Удалить профиль").clicked() {
                                decision = Some(true);
                            }
                            if theme::secondary_button(ui, "Отмена").clicked() {
                                decision = Some(false);
                            }
                        });
                    });
                if decision.is_none() && response.should_close() {
                    decision = Some(false);
                }
                if decision.is_none() {
                    self.modal = ModalState::ConfirmDeleteProfile { id, name };
                } else if decision == Some(true) {
                    self.forget_profile_secrets(ctx, id);
                    if let Err(err) = self.repo.remove(id) {
                        self.set_toast(&err, true, now);
                    }
                }
            }
            ModalState::ConfirmPaste { text } => {
                let mut decision: Option<bool> = None;
                let targets = self.input_targets();
                let count = targets.len();
                let production = self.production_titles(&targets);
                let hidden = crate::sanitize::hidden_count(&text);
                let lines = text.lines().count();
                let response = Modal::new(Id::new("ferrox_confirm_paste"))
                    .backdrop_color(Color32::from_black_alpha(160))
                    .frame(dialog_frame())
                    .show(ctx, |ui| {
                        ui.set_width(520.0);
                        ui.label(
                            RichText::new("Вставить в терминал?")
                                .size(20.0)
                                .color(theme::fg()),
                        );
                        env_ui::production_warning(ui, &production);
                        ui.label(
                            RichText::new(format!(
                                "Строк: {lines}. Терминалов: {count}. Команды могут выполниться сразу."
                            ))
                            .size(13.0)
                            .color(theme::orange()),
                        );
                        if hidden > 0 {
                            ui.label(
                                RichText::new(format!(
                                    "Скрытых или обманчивых символов: {hidden}. Они показаны как ⟨U+…⟩ и будут переданы как есть."
                                ))
                                .size(13.0)
                                .color(theme::red()),
                            );
                        }
                        ui.add_space(6.0);
                        for line in crate::sanitize::reveal_lines(&text, 10, 120) {
                            ui.add(Label::new(RichText::new(line).monospace().size(12.0)).truncate());
                        }
                        if lines > 10 {
                            ui.label("…");
                        }
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            if theme::primary_button(ui, "Вставить").clicked() {
                                decision = Some(true);
                            }
                            if theme::secondary_button(ui, "Отмена").clicked() {
                                decision = Some(false);
                            }
                        });
                    });
                if decision.is_none() && response.should_close() {
                    decision = Some(false);
                }
                match decision {
                    None => self.modal = ModalState::ConfirmPaste { text },
                    Some(paste) => {
                        if paste {
                            self.send_paste(&text);
                        }
                        self.focus_terminal = true;
                    }
                }
            }
            ModalState::Import(state) => self.import_modal(ctx, state, now),
            ModalState::ConfirmMultiExec { production } => self.multiexec_modal(ctx, production),
            ModalState::MultiCommand(state) => self.multi_command_modal(ctx, state),
            ModalState::RenameTab { tab_id, name } => self.rename_tab_modal(ctx, tab_id, name),
            ModalState::ConfirmOpenFolder { folder, count } => {
                self.open_folder_modal(ctx, folder, count)
            }
            ModalState::Vault(state) => self.vault_modal(ctx, state, now),
            ModalState::Folder(dialog) => self.folder_modal(ctx, dialog),
            ModalState::KeySetup(dialog) => self.key_modal(ctx, dialog),
            ModalState::AskLogging => self.logging_question_modal(ctx, now),
            ModalState::Settings(state) => self.settings_modal(ctx, state, now),
            ModalState::About => self.about_modal(ctx),
            ModalState::Cleartext { profile, silence } => {
                self.cleartext_modal(ctx, profile, silence, now)
            }
            ModalState::Macro(state) => self.macro_editor_modal(ctx, state),
            modal
            @ (ModalState::ConfirmRunMacro { .. } | ModalState::ConfirmDeleteMacro { .. }) => {
                self.macro_confirm_modal(ctx, modal, now)
            }
            ModalState::Notice { title, body } => {
                let mut close = false;
                let response = Modal::new(Id::new("ferrox_notice"))
                    .backdrop_color(Color32::from_black_alpha(160))
                    .frame(dialog_frame())
                    .show(ctx, |ui| {
                        ui.set_width(500.0);
                        ui.label(RichText::new(&title).size(20.0).color(theme::fg()));
                        ui.add_space(5.0);
                        ui.add(
                            Label::new(RichText::new(&body).size(13.0).color(theme::muted()))
                                .wrap(),
                        );
                        ui.add_space(8.0);
                        if theme::primary_button(ui, "Понятно").clicked() {
                            close = true;
                        }
                    });
                if !(close || response.should_close()) {
                    self.modal = ModalState::Notice { title, body };
                } else {
                    self.focus_terminal = true;
                }
            }
        }
    }

    fn render_modals(&mut self, ctx: &Context, now: f64) {
        if !self.host_prompts.is_empty() {
            self.render_host_prompt(ctx);
            return;
        }
        if let Some(index) = self.tabs.iter().position(|tab| tab.sftp.has_modal()) {
            let production = self.is_production(index);
            self.tabs[index].sftp.production = production;
            if let Some(action) = self.tabs[index].sftp.show_dialog(ctx) {
                self.apply_sftp_action(index, action);
            }
            return;
        }
        self.render_regular_modal(ctx, now);
    }

    fn render_toast(&mut self, ctx: &Context, now: f64) {
        let Some(toast) = &self.toast else {
            return;
        };
        let mut dismiss = false;
        let accent = if toast.error {
            theme::red()
        } else {
            theme::green()
        };
        let text = toast.text.clone();
        egui::Area::new(Id::new("ferrox_toast"))
            .anchor(Align2::RIGHT_BOTTOM, Vec2::new(-18.0, -18.0))
            .order(egui::Order::Tooltip)
            .show(ctx, |ui| {
                Frame::new()
                    .fill(theme::bg_elevated())
                    .stroke(Stroke::new(1.0_f32, accent))
                    .corner_radius(CornerRadius::same(9))
                    .inner_margin(Margin::symmetric(13, 9))
                    .show(ui, |ui| {
                        ui.set_max_width(380.0);
                        ui.horizontal(|ui| {
                            ui.add(
                                Label::new(RichText::new(&text).size(12.0).color(theme::fg()))
                                    .wrap(),
                            );
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new("×").size(15.0).color(theme::muted()),
                                    )
                                    .frame(false),
                                )
                                .clicked()
                            {
                                dismiss = true;
                            }
                        });
                    });
            });
        if dismiss {
            self.toast = None;
        } else if let Some(expires) = self.toast.as_ref().and_then(|toast| toast.expires_at) {
            if expires <= now {
                self.toast = None;
            } else {
                ctx.request_repaint_after(Duration::from_secs_f64((expires - now).max(0.02)));
            }
        }
    }
}

impl eframe::App for FerroxApp {
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.stop_logs();
    }

    fn update(&mut self, ctx: &Context, _frame: &mut eframe::Frame) {
        let now = ctx.input(|input| input.time);
        self.clock = now;

        if ctx.input(|input| input.viewport().close_requested()) && !self.quit_allowed {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            if self.tabs.is_empty() {
                self.quit_allowed = true;
                ctx.send_viewport_cmd(ViewportCommand::Close);
            } else if !matches!(self.modal, ModalState::ConfirmQuit) {
                Self::zeroize_modal_secrets(&mut self.modal);
                self.modal = ModalState::ConfirmQuit;
                // Pending host-key questions belong to connections that will
                // not be started if the user quits.
                self.host_prompts.clear();
            }
        }

        self.drain_worker_events(ctx);
        self.watch_logins();
        self.offer_vault();
        self.run_upkeep(ctx, now);
        self.handle_file_drop(ctx, now);
        self.follow_terminal_folder();
        self.watch_edited_files(ctx);
        self.tick_macros(ctx, now);
        if !self.has_blocking_modal() {
            self.handle_shortcuts(ctx, now);
        }

        self.top_panels(ctx, now);

        // Far-left icon rail + the selected dock (sessions or SFTP).
        let rail_choice = egui::SidePanel::left("ferrox_left_rail")
            .resizable(false)
            .exact_width(46.0)
            .show_separator_line(false)
            .frame(
                Frame::new()
                    .fill(theme::bg_deep())
                    .inner_margin(Margin::symmetric(0, 10)),
            )
            .show(ctx, |ui| self.rail_ui(ui))
            .inner;
        if let Some(dock) = rail_choice {
            self.left_dock = dock;
        }

        let sidebar_actions = match self.left_dock {
            LeftDock::Macros => {
                egui::SidePanel::left("ferrox_macros_dock")
                    .resizable(false)
                    .exact_width(300.0)
                    .frame(
                        Frame::new()
                            .fill(theme::bg_panel())
                            .inner_margin(Margin::symmetric(12, 12)),
                    )
                    .show(ctx, |ui| self.macros_dock_ui(ui, now));
                Vec::new()
            }
            LeftDock::Tunnels => {
                egui::SidePanel::left("ferrox_tunnels_dock")
                    .resizable(false)
                    .exact_width(300.0)
                    .frame(
                        Frame::new()
                            .fill(theme::bg_panel())
                            .inner_margin(Margin::symmetric(12, 12)),
                    )
                    .show(ctx, |ui| self.tunnels_dock_ui(ui));
                Vec::new()
            }
            LeftDock::Sessions => {
                egui::SidePanel::left("ferrox_sessions_dock")
                    .resizable(false)
                    .exact_width(280.0)
                    .show_separator_line(true)
                    .frame(
                        Frame::new()
                            .fill(theme::bg_panel())
                            .inner_margin(Margin::symmetric(13, 13)),
                    )
                    .show(ctx, |ui| self.sidebar_ui(ui))
                    .inner
            }
            LeftDock::Sftp => {
                egui::SidePanel::left("ferrox_sftp_dock")
                    .resizable(true)
                    .default_width(390.0)
                    .width_range(330.0..=620.0)
                    .show_separator_line(true)
                    .frame(
                        Frame::new()
                            .fill(theme::bg_panel())
                            .inner_margin(Margin::symmetric(12, 12)),
                    )
                    .show(ctx, |ui| self.sftp_dock_ui(ui));
                Vec::new()
            }
        };

        self.expire_shares(ctx);
        self.sync_monitors(ctx);
        self.monitor_bar(ctx);

        let central_actions = egui::CentralPanel::default()
            .frame(Frame::new().fill(theme::bg_app()))
            .show(ctx, |ui| self.central_ui(ui, ctx, now))
            .inner;

        self.apply_actions(ctx, sidebar_actions, now);
        self.apply_actions(ctx, central_actions, now);

        self.render_modals(ctx, now);
        self.render_toast(ctx, now);
        self.drop_overlay(ctx);

        // Event-driven terminal output wakes us immediately. Slow network
        // handshakes, SFTP events and expiring UI states get a modest poll.
        let poll = self.tabs.iter().any(|tab| {
            let connecting = tab
                .terminal
                .lock()
                .map(|term| matches!(term.status(), SessionStatus::Connecting))
                .unwrap_or(false);
            connecting
                || matches!(tab.sftp.status, SftpStatus::Starting)
                || tab.sftp.busy
                || tab.tunnels.busy()
        });
        if poll {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
    }
}

impl Drop for FerroxApp {
    fn drop(&mut self) {
        self.close_all_tabs();
    }
}

fn status_color(status: &SessionStatus) -> Color32 {
    match status {
        SessionStatus::Connecting => theme::orange(),
        SessionStatus::Connected => theme::green(),
        SessionStatus::Closed(_) => theme::faint(),
        SessionStatus::Failed(_) => theme::red(),
    }
}

fn profile_subtitle(profile: &Profile) -> String {
    match &profile.connection {
        Connection::Desktop(desktop) => {
            format!("{} {}:{}", desktop.kind.label(), desktop.host, desktop.port)
        }
        Connection::Serial(serial) => format!("{} {}", serial.path, serial.summary()),
        Connection::Telnet { host, port } => format!("Telnet {host}:{port}"),
        Connection::Ftp(ftp) => net_ui::ftp_subtitle(ftp),
        Connection::Local { .. } => "Локальная оболочка".into(),
        Connection::Ssh {
            username,
            host,
            port,
            ..
        } => {
            if *port == 22 {
                format!("{username}@{host}")
            } else {
                format!("{username}@{host}:{port}")
            }
        }
    }
}

fn rail_button(ui: &mut Ui, active: bool, glyph: &str, color: Color32) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::new(32.0, 36.0), Sense::click());
    let fill = if active {
        theme::bg_elevated()
    } else if response.hovered() {
        theme::bg_surface()
    } else {
        Color32::TRANSPARENT
    };
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, CornerRadius::same(4), fill);
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        glyph,
        theme::icon_font(21.0),
        color,
    );
    response
}

fn dialog_frame() -> Frame {
    Frame::new()
        .fill(theme::bg_surface())
        .stroke(Stroke::new(1.0_f32, theme::border()))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(Margin::same(22))
}

fn field_label(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).size(11.5).color(theme::muted()));
}

fn render_editor_modal(ctx: &Context, state: &mut EditorState) -> EditorOutcome {
    let title = match state.mode {
        EditorMode::New => "Новая сессия",
        EditorMode::Edit(_) => "Редактировать сессию",
        EditorMode::Quick => "Быстрое SSH-подключение",
    };
    let mut outcome = EditorOutcome::Keep;
    let mut primary_clicked = false;
    let mut save_clicked = false;
    let mut cancel_clicked = false;
    let response = Modal::new(Id::new("ferrox_session_editor"))
        .backdrop_color(Color32::from_black_alpha(160))
        .frame(dialog_frame())
        .show(ctx, |ui| {
            ui.set_width(540.0);
            ui.label(RichText::new(title).size(21.0).color(theme::fg()));
            ui.add_space(3.0);

            // Buttons stay visible in a small window; the fields scroll.
            let fields_height = (ui.ctx().screen_rect().height() - 210.0).max(200.0);
            egui::ScrollArea::vertical()
                .max_height(fields_height)
                .show(ui, |ui| {

            if !matches!(state.mode, EditorMode::Quick) {
                field_label(ui, "Имя профиля");
                ui.add(TextEdit::singleline(&mut state.name).hint_text("Например, Production").desired_width(f32::INFINITY).margin(Margin::symmetric(10, 7)));
                field_label(ui, "Папка (необязательно; вложенные — через « / »)");
                folders_ui::folder_field(ui, &mut state.group, &state.folders);
                env_ui::environment_field(ui, &mut state.environment);
                if crate::keepass::available() || state.keepass {
                    ui.checkbox(&mut state.keepass, "Брать пароль из KeePassXC")
                        .on_hover_text("Запись ищется по адресу ssh://хост:порт (или ftp://) и логину");
                }
                ui.add_space(2.0);
            }

            if !matches!(state.mode, EditorMode::Quick) {
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut state.kind, EditorKind::Ssh, "SSH");
                    ui.selectable_value(&mut state.kind, EditorKind::Local, "Локальная оболочка");
                    ui.selectable_value(&mut state.kind, EditorKind::Rdp, "RDP");
                    ui.selectable_value(&mut state.kind, EditorKind::Vnc, "VNC");
                    ui.selectable_value(&mut state.kind, EditorKind::Serial, "Serial");
                    ui.selectable_value(&mut state.kind, EditorKind::Ftp, "FTP");
                    ui.selectable_value(&mut state.kind, EditorKind::Telnet, "Telnet");
                });
                desktop_ui::default_port(state);
                ui.add_space(2.0);
            }

            if state.kind == EditorKind::Ssh {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        field_label(ui, "Сервер (hostname или IP)");
                        ui.add(
                            TextEdit::singleline(&mut state.host)
                                .hint_text("server.example.org")
                                .desired_width(390.0)
                                .margin(Margin::symmetric(10, 7)),
                        );
                    });
                    ui.vertical(|ui| {
                        field_label(ui, "Порт");
                        ui.add(
                            TextEdit::singleline(&mut state.port)
                                .desired_width(90.0)
                                .char_limit(5)
                                .margin(Margin::symmetric(10, 7)),
                        );
                    });
                });
                field_label(ui, "Пользователь");
                ui.add(
                    TextEdit::singleline(&mut state.username)
                        .hint_text("alice")
                        .desired_width(f32::INFINITY)
                        .margin(Margin::symmetric(10, 7)),
                );
                field_label(ui, "Аутентификация");
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut state.auth, AuthChoice::Agent, "SSH-агент / ssh_config");
                    ui.selectable_value(&mut state.auth, AuthChoice::Password, "Пароль");
                    ui.selectable_value(&mut state.auth, AuthChoice::Key, "Приватный ключ");
                });
                match state.auth {
                    AuthChoice::Agent => {
                        ui.label(RichText::new("Ключи выбирает системный OpenSSH из ssh-agent и ssh_config. Агент не пробрасывается на сервер.").size(11.5).color(theme::faint()));
                    }
                    AuthChoice::Password => {
                        ui.label(RichText::new("Пароль запрашивается при каждом подключении. В sessions.toml он не попадает.").size(11.5).color(theme::faint()));
                    }
                    AuthChoice::Key => {
                        field_label(ui, "Путь к приватному ключу");
                        ui.add(
                            TextEdit::singleline(&mut state.key_path)
                                .hint_text("~/.ssh/id_ed25519")
                                .font(egui::TextStyle::Monospace)
                                .desired_width(f32::INFINITY)
                                .margin(Margin::symmetric(10, 7)),
                        );
                        ui.label(RichText::new("Парольная фраза запрашивается при подключении, если ключ зашифрован. Здесь только путь; содержимое ключа FerroX не читает.").size(11.5).color(theme::faint()));
                    }
                }
                jump_fields(ui, &mut state.jump, "Подключаться через промежуточный сервер (jump host)");
                net_ui::proxy_fields(ui, &mut state.proxy, state.jump.enabled);
                desktop_ui::x11_fields(ui, &mut state.x11);
            } else if matches!(state.kind, EditorKind::Telnet | EditorKind::Ftp) {
                net_ui::fields(ui, state);
            } else if state.kind == EditorKind::Serial {
                serial_ui::fields(ui, state);
            } else if matches!(state.kind, EditorKind::Rdp | EditorKind::Vnc) {
                desktop_ui::fields(ui, state);
            } else {
                field_label(ui, "Оболочка (необязательно)");
                ui.add(
                    TextEdit::singleline(&mut state.shell)
                        .hint_text("пусто = $SHELL; или /bin/zsh")
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY)
                        .margin(Margin::symmetric(10, 7)),
                );
                field_label(ui, "Начальный каталог (необязательно)");
                ui.add(
                    TextEdit::singleline(&mut state.cwd)
                        .hint_text("~/projects")
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY)
                        .margin(Margin::symmetric(10, 7)),
                );
                ui.label(RichText::new("Программа запускается напрямую через PTY, без sh -c и без склейки аргументов.").size(11.5).color(theme::faint()));
            }

                });
            if let Some(error) = &state.error {
                ui.add_space(4.0);
                ui.label(RichText::new(error.as_str()).size(12.0).color(theme::red()));
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                let primary_label = if matches!(state.mode, EditorMode::Quick) { "Подключиться" } else { "Сохранить и подключиться" };
                if theme::primary_button(ui, primary_label).clicked() {
                    primary_clicked = true;
                }
                if !matches!(state.mode, EditorMode::Quick) && theme::secondary_button(ui, "Только сохранить").clicked() {
                    save_clicked = true;
                }
                if theme::secondary_button(ui, "Отмена").clicked() {
                    cancel_clicked = true;
                }
            });
            ui.add_space(2.0);
            ui.label(RichText::new("Пароли и парольные фразы не записываются в профиль.").size(10.5).color(theme::faint()));
        });

    if primary_clicked || save_clicked {
        match state.to_profile() {
            Ok(profile) => {
                outcome = if matches!(state.mode, EditorMode::Quick) {
                    EditorOutcome::QuickConnect(profile)
                } else {
                    EditorOutcome::Save {
                        profile,
                        connect: primary_clicked,
                    }
                };
            }
            Err(error) => state.error = Some(error),
        }
    } else if cancel_clicked || response.should_close() {
        outcome = EditorOutcome::Cancel;
    }
    outcome
}

fn jump_fields(ui: &mut Ui, jump: &mut JumpFields, label: &str) {
    ui.add_space(4.0);
    ui.checkbox(&mut jump.enabled, label);
    if !jump.enabled {
        return;
    }
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            field_label(ui, "Промежуточный сервер");
            ui.add(
                TextEdit::singleline(&mut jump.host)
                    .hint_text("bastion.example.org")
                    .desired_width(230.0)
                    .margin(Margin::symmetric(10, 7)),
            );
        });
        ui.vertical(|ui| {
            field_label(ui, "Порт");
            ui.add(
                TextEdit::singleline(&mut jump.port)
                    .desired_width(60.0)
                    .char_limit(5)
                    .margin(Margin::symmetric(10, 7)),
            );
        });
        ui.vertical(|ui| {
            field_label(ui, "Пользователь");
            ui.add(
                TextEdit::singleline(&mut jump.username)
                    .desired_width(140.0)
                    .margin(Margin::symmetric(10, 7)),
            );
        });
    });
    ui.horizontal(|ui| {
        ui.selectable_value(&mut jump.auth, AuthChoice::Agent, "SSH-агент / ssh_config");
        ui.selectable_value(&mut jump.auth, AuthChoice::Password, "Пароль");
        ui.selectable_value(&mut jump.auth, AuthChoice::Key, "Приватный ключ");
    });
    if jump.auth == AuthChoice::Key {
        ui.add(
            TextEdit::singleline(&mut jump.key_path)
                .hint_text("~/.ssh/id_ed25519")
                .font(egui::TextStyle::Monospace)
                .desired_width(f32::INFINITY)
                .margin(Margin::symmetric(10, 7)),
        );
    }
}

fn saved_hint(saved: bool, otherwise: &'static str) -> &'static str {
    if saved {
        "•••••••• сохранён"
    } else {
        otherwise
    }
}

fn render_credentials_modal(
    ctx: &Context,
    credentials: &mut CredentialsState,
) -> CredentialOutcome {
    let mut outcome = CredentialOutcome::Keep;
    let mut submit_clicked = false;
    let mut cancel_clicked = false;
    let (host, port, username, auth) = match &credentials.profile.connection {
        Connection::Ssh {
            host,
            port,
            username,
            auth,
        } => (host.clone(), *port, username.clone(), auth.clone()),
        // Only the SSH gateway may need a secret here.
        Connection::Desktop(desktop) => (
            desktop.host.clone(),
            desktop.port,
            desktop.kind.label().to_owned(),
            AuthMethod::Agent,
        ),
        Connection::Ftp(ftp) => (
            ftp.host.clone(),
            ftp.port,
            ftp.username.clone(),
            AuthMethod::Password,
        ),
        _ => return CredentialOutcome::Cancel,
    };
    let ftp_tls = match &credentials.profile.connection {
        Connection::Ftp(ftp) => Some(ftp.tls),
        _ => None,
    };
    credentials.poll_keyring();
    let response = Modal::new(Id::new("ferrox_credentials"))
        .backdrop_color(Color32::from_black_alpha(170))
        .frame(dialog_frame())
        .show(ctx, |ui| {
            ui.set_width(460.0);
            let title = match ftp_tls {
                Some(true) => "Вход на FTPS-сервер",
                Some(false) => "Вход на FTP-сервер",
                None => "Аутентификация SSH",
            };
            ui.label(RichText::new(title).size(21.0).color(theme::fg()));
            let joint = if matches!(credentials.profile.connection, Connection::Desktop(_)) { " " } else { "@" };
            ui.label(RichText::new(format!("{username}{joint}{host}:{port}")).size(12.5).color(theme::cyan()));
            ui.add_space(8.0);
            if let Some(hop) = &credentials.profile.jump {
                let label = match hop.auth {
                    AuthMethod::Password => Some("Пароль промежуточного сервера"),
                    AuthMethod::PrivateKey { .. } => {
                        Some("Парольная фраза ключа для промежуточного сервера (если есть)")
                    }
                    AuthMethod::Agent => None,
                };
                if let Some(label) = label {
                    field_label(ui, &format!("{label}: {}@{}:{}", hop.username, hop.host, hop.port));
                    let hint = saved_hint(credentials.has_saved(true), "");
                    let edit = ui.add(
                        TextEdit::singleline(&mut credentials.jump_secret)
                            .password(!credentials.show_secret)
                            .hint_text(RichText::new(hint).color(theme::faint()))
                            .desired_width(f32::INFINITY)
                            .margin(Margin::symmetric(10, 8)),
                    );
                    if edit.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter)) {
                        submit_clicked = true;
                    }
                    ui.add_space(6.0);
                }
            }
            match auth {
                AuthMethod::Password => {
                    let (text, color) = match ftp_tls {
                        Some(true) => ("Пароль уйдёт по зашифрованному соединению. Он хранится в памяти, пока открыта вкладка, и не попадает в профиль.", theme::muted()),
                        Some(false) => ("Пароль уйдёт по сети открытым текстом.", theme::orange()),
                        None => ("Введите пароль. Он будет передан системному OpenSSH через временный askpass-сокет и не попадёт в командную строку или профиль.", theme::muted()),
                    };
                    ui.add(Label::new(RichText::new(text).size(12.0).color(color)).wrap());
                    ui.add_space(4.0);
                    field_label(ui, "Пароль");
                    let hint = saved_hint(credentials.has_saved(false), "пароль");
                    let edit = ui.add(
                        TextEdit::singleline(&mut credentials.password)
                            .password(!credentials.show_secret)
                            .hint_text(RichText::new(hint).color(theme::faint()))
                            .desired_width(f32::INFINITY)
                            .margin(Margin::symmetric(10, 8)),
                    );
                    if edit.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter)) {
                        submit_clicked = true;
                    }
                }
                AuthMethod::PrivateKey { .. } => {
                    ui.add(Label::new(RichText::new("Введите парольную фразу приватного ключа. Если ключ не зашифрован или используется FIDO2-ключ без PIN — оставьте поле пустым.").size(12.0).color(theme::muted())).wrap());
                    ui.add_space(4.0);
                    field_label(ui, "Парольная фраза (необязательно)");
                    let hint = saved_hint(credentials.has_saved(false), "можно оставить пустым");
                    let edit = ui.add(
                        TextEdit::singleline(&mut credentials.passphrase)
                            .password(!credentials.show_secret)
                            .hint_text(RichText::new(hint).color(theme::faint()))
                            .desired_width(f32::INFINITY)
                            .margin(Margin::symmetric(10, 8)),
                    );
                    if edit.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter)) {
                        submit_clicked = true;
                    }
                }
                AuthMethod::Agent => {}
            }
            ui.checkbox(&mut credentials.show_secret, RichText::new("Показать ввод").size(11.5));
            secrets_ui::remember_row(ui, &mut credentials.keyring);
            if credentials.keyring.locked && theme::secondary_button(ui, "Разблокировать…").clicked()
            {
                outcome = CredentialOutcome::Unlock;
            }
            let (ask, submit) = keepass_ui::keepass_row(ui, credentials);
            if ask {
                outcome = CredentialOutcome::Keepass;
            }
            submit_clicked |= submit;
            ui.add_space(5.0);
            ui.horizontal(|ui| {
                if theme::primary_button(ui, "Подключиться").clicked() {
                    submit_clicked = true;
                }
                if theme::secondary_button(ui, "Отмена").clicked() {
                    cancel_clicked = true;
                }
            });
        });
    if submit_clicked {
        outcome = CredentialOutcome::Submit;
    } else if matches!(
        outcome,
        CredentialOutcome::Unlock | CredentialOutcome::Keepass
    ) {
    } else if cancel_clicked || response.should_close() {
        outcome = CredentialOutcome::Cancel;
    }
    outcome
}
