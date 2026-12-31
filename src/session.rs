//! TOML session profiles and their on-disk repository.
//!
//! Profiles intentionally contain *no credentials*. Passwords and private-key
//! passphrases are requested for each connection and are never serialized.
//! Authentication can be delegated to `ssh-agent`/`ssh_config` (the default),
//! to an explicit private-key file, or to a per-connection askpass prompt.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use directories::{BaseDirs, ProjectDirs};
use serde::{Deserialize, Serialize};

use crate::proxy::ProxyConfig;
use crate::tunnel::TunnelSpec;

const FILE_VERSION: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum AuthMethod {
    /// Let system OpenSSH choose identities from ssh_config and ssh-agent.
    /// Agent *forwarding* is always disabled by the transport.
    #[default]
    Agent,
    /// Ask for a password for every connection. It is never persisted.
    Password,
    /// Authenticate with a private key. An optional passphrase is requested per connection.
    PrivateKey {
        #[serde(default)]
        path: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "protocol", rename_all = "snake_case")]
pub enum Connection {
    Local {
        /// Executable name or absolute path. Arguments are never interpreted by a shell.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        shell: Option<String>,
        /// Working directory for the new process.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
    },
    Ssh {
        host: String,
        #[serde(default = "default_port")]
        port: u16,
        username: String,
        #[serde(default)]
        auth: AuthMethod,
    },
    Desktop(Desktop),
    Serial(Serial),
    /// Unencrypted remote terminal, through the system `telnet` client.
    Telnet {
        host: String,
        #[serde(default = "telnet_port")]
        port: u16,
    },
    Ftp(Ftp),
}

fn telnet_port() -> u16 {
    23
}

/// A file server reached over FTP.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ftp {
    pub host: String,
    pub port: u16,
    /// `anonymous` signs in without asking for a password.
    pub username: String,
    /// Explicit FTPS (`AUTH TLS`). Without it everything travels in clear text.
    #[serde(default = "yes")]
    pub tls: bool,
    /// SHA-256 of the one certificate to accept instead of the system's
    /// certificate authorities (self-signed servers).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fingerprint: String,
}

impl Ftp {
    pub fn is_anonymous(&self) -> bool {
        self.username == "anonymous"
    }
}

/// `AA:BB:…` or plain hex, as 32 bytes.
pub fn parse_fingerprint(text: &str) -> Option<[u8; 32]> {
    let hex: Vec<u8> = text
        .chars()
        .filter(|c| !matches!(c, ':' | ' '))
        .map(|c| c.to_digit(16).map(|d| d as u8))
        .collect::<Option<_>>()?;
    let bytes: Vec<u8> = hex
        .chunks(2)
        .map(|p| p.iter().fold(0, |a, d| a * 16 + d))
        .collect();
    (hex.len() == 64).then(|| bytes.try_into().ok()).flatten()
}

fn default_port() -> u16 {
    22
}

/// X11 forwarding of one SSH session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum X11Mode {
    #[default]
    Off,
    /// `ssh -X`: the server's programs get restricted rights on the display.
    Untrusted,
    /// `ssh -Y`: full access to the local display.
    Trusted,
}

impl X11Mode {
    fn is_off(&self) -> bool {
        *self == Self::Off
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopKind {
    Rdp,
    Vnc,
}

impl DesktopKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Rdp => "RDP",
            Self::Vnc => "VNC",
        }
    }

    pub fn default_port(self) -> u16 {
        match self {
            Self::Rdp => 3389,
            Self::Vnc => 5900,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Parity {
    #[default]
    None,
    Even,
    Odd,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowControl {
    #[default]
    None,
    /// RTS/CTS lines.
    Hardware,
    /// XON/XOFF characters.
    Software,
}

/// What the Enter key sends to the device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Newline {
    #[default]
    Cr,
    Lf,
    CrLf,
}

impl Newline {
    pub fn bytes(self) -> &'static [u8] {
        match self {
            Self::Cr => b"\r",
            Self::Lf => b"\n",
            Self::CrLf => b"\r\n",
        }
    }
}

fn yes() -> bool {
    true
}

/// A serial console (UART, USB adapter, device console cable).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Serial {
    /// Device file, e.g. `/dev/ttyUSB0` or a `/dev/serial/by-id/…` link.
    pub path: String,
    pub baud: u32,
    #[serde(default = "eight")]
    pub data_bits: u8,
    #[serde(default)]
    pub parity: Parity,
    #[serde(default = "one")]
    pub stop_bits: u8,
    #[serde(default)]
    pub flow: FlowControl,
    #[serde(default)]
    pub newline: Newline,
    #[serde(default)]
    pub local_echo: bool,
    /// Show a lone LF from the device as CR+LF.
    #[serde(default = "yes")]
    pub lf_to_crlf: bool,
}

fn eight() -> u8 {
    8
}

fn one() -> u8 {
    1
}

pub const BAUD_RANGE: std::ops::RangeInclusive<u32> = 50..=4_000_000;

impl Default for Serial {
    fn default() -> Self {
        Self {
            path: String::new(),
            baud: 115_200,
            data_bits: 8,
            parity: Parity::None,
            stop_bits: 1,
            flow: FlowControl::None,
            newline: Newline::Cr,
            local_echo: false,
            lf_to_crlf: true,
        }
    }
}

impl Serial {
    /// `115200 8N1`, the usual short form.
    pub fn summary(&self) -> String {
        let parity = match self.parity {
            Parity::None => 'N',
            Parity::Even => 'E',
            Parity::Odd => 'O',
        };
        format!("{} {}{parity}{}", self.baud, self.data_bits, self.stop_bits)
    }

    pub fn validate(&self) -> Result<(), String> {
        if !self.path.starts_with('/')
            || self.path.len() > 255
            || self.path.chars().any(char::is_control)
        {
            return Err("Укажите устройство порта, например /dev/ttyUSB0.".into());
        }
        if !BAUD_RANGE.contains(&self.baud) {
            return Err("Скорость должна быть от 50 до 4000000 бод.".into());
        }
        if !(5..=8).contains(&self.data_bits) || !(1..=2).contains(&self.stop_bits) {
            return Err("Неверное число битов данных или стоп-битов.".into());
        }
        Ok(())
    }
}

/// A remote desktop opened by an external client. With `Profile::jump` set the
/// address is the one seen from that SSH server, and the traffic is tunnelled.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Desktop {
    pub kind: DesktopKind,
    pub host: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub username: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub domain: String,
    /// Shared clipboard (RDP).
    #[serde(default)]
    pub clipboard: bool,
}

/// An intermediate server through which the SSH server is reached.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JumpHost {
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    pub username: String,
    #[serde(default)]
    pub auth: AuthMethod,
}

/// What kind of server this is; `Production` asks before risky actions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Environment {
    #[default]
    None,
    Development,
    Testing,
    Production,
}

impl Environment {
    pub const ALL: [Self; 4] = [
        Self::None,
        Self::Development,
        Self::Testing,
        Self::Production,
    ];

    pub fn is_none(&self) -> bool {
        *self == Self::None
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::None => "не задано",
            Self::Development => "разработка",
            Self::Testing => "тест",
            Self::Production => "production",
        }
    }

    /// Mark next to the session name.
    pub fn badge(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Development => Some("DEV"),
            Self::Testing => Some("TEST"),
            Self::Production => Some("PROD"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    pub id: u64,
    pub name: String,
    /// Optional free-form group shown as a collapsible branch in the sidebar.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    pub connection: Connection,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jump: Option<JumpHost>,
    #[serde(default, skip_serializing_if = "X11Mode::is_off")]
    pub x11: X11Mode,
    /// Tunnels opened automatically after an SSH connection succeeds.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tunnels: Vec<TunnelSpec>,
    #[serde(default, skip_serializing_if = "Environment::is_none")]
    pub environment: Environment,
    /// Ask KeePassXC for the password instead of showing the login dialog.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub keepass: bool,
    /// How SSH reaches the server (with a jump host: how it reaches that one).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ProxyConfig>,
}

impl Profile {
    pub fn new(name: impl Into<String>, connection: Connection) -> Self {
        Self {
            id: 0,
            name: name.into(),
            group: None,
            connection,
            jump: None,
            x11: X11Mode::Off,
            tunnels: Vec::new(),
            environment: Environment::None,
            keepass: false,
            proxy: None,
        }
    }

    pub fn with_group(mut self, group: impl Into<String>) -> Self {
        self.group = Some(group.into());
        self
    }

    /// Whether signing in sends the password over the network unencrypted.
    pub fn is_cleartext(&self) -> bool {
        match &self.connection {
            Connection::Telnet { .. } => true,
            Connection::Ftp(ftp) => !ftp.tls,
            _ => false,
        }
    }

    /// Return a user-facing validation error, if this profile is not safe to use.
    pub fn validate(&self) -> Result<(), String> {
        let name = self.name.trim();
        if name.is_empty() {
            return Err("Укажите имя сессии.".into());
        }
        if name.chars().count() > 80 {
            return Err("Имя сессии должно быть короче 80 символов.".into());
        }
        if name.chars().any(char::is_control) {
            return Err("Имя сессии содержит управляющие символы.".into());
        }
        if let Some(group) = self.group.as_deref() {
            if group.chars().count() > MAX_FOLDER_PATH || group.chars().any(char::is_control) {
                return Err(
                    "Путь папки должен быть короче 200 символов и без управляющих символов.".into(),
                );
            }
        }

        if self.tunnels.len() > 32 {
            return Err("Слишком много туннелей в профиле.".into());
        }
        for tunnel in &self.tunnels {
            tunnel.validate()?;
        }

        if let Some(proxy) = &self.proxy {
            proxy.validate()?;
        }

        if let Some(jump) = &self.jump {
            validate_endpoint(&jump.host, jump.port, &jump.username, &jump.auth)
                .map_err(|message| format!("Промежуточный сервер: {message}"))?;
        }

        match &self.connection {
            Connection::Local { shell, cwd } => {
                if let Some(shell) = shell.as_deref().filter(|s| !s.trim().is_empty()) {
                    if shell.chars().any(|c| c.is_control() || c == '\0') {
                        return Err("Путь к оболочке содержит недопустимые символы.".into());
                    }
                }
                if let Some(cwd) = cwd.as_deref().filter(|s| !s.trim().is_empty()) {
                    if cwd.chars().any(|c| c.is_control() || c == '\0') {
                        return Err("Начальный каталог содержит недопустимые символы.".into());
                    }
                }
            }
            Connection::Ssh {
                host,
                port,
                username,
                auth,
            } => {
                validate_endpoint(host, *port, username, auth)?;
            }
            Connection::Serial(serial) => serial.validate()?,
            Connection::Telnet { host, port } => {
                validate_endpoint(host, *port, "x", &AuthMethod::Agent)?;
                self.reject_jump("Telnet")?;
            }
            Connection::Ftp(ftp) => {
                validate_endpoint(&ftp.host, ftp.port, &ftp.username, &AuthMethod::Password)?;
                if !ftp.fingerprint.is_empty() && parse_fingerprint(&ftp.fingerprint).is_none() {
                    return Err("Отпечаток сертификата — это 64 шестнадцатеричных знака.".into());
                }
                self.reject_jump("FTP")?;
            }
            Connection::Desktop(desktop) => {
                validate_endpoint(&desktop.host, desktop.port, "x", &AuthMethod::Agent)?;
                for text in [&desktop.username, &desktop.domain] {
                    if text.chars().count() > 128 || text.chars().any(char::is_control) {
                        return Err(
                            "Имя пользователя или домен содержат недопустимые символы.".into()
                        );
                    }
                }
            }
        }
        Ok(())
    }
}

impl Profile {
    /// A jump host that would silently be ignored is worse than an error.
    fn reject_jump(&self, protocol: &str) -> Result<(), String> {
        match self.jump {
            Some(_) => Err(format!("{protocol} не поддерживает промежуточный сервер.")),
            None => Ok(()),
        }
    }
}

fn validate_endpoint(
    host: &str,
    port: u16,
    username: &str,
    auth: &AuthMethod,
) -> Result<(), String> {
    let host = host.trim();
    if host.is_empty() {
        return Err("Укажите адрес сервера.".into());
    }
    if host.chars().count() > 253 {
        return Err("Адрес сервера слишком длинный.".into());
    }
    if host.starts_with('-')
        || host.chars().any(|c| {
            c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\' | '[' | ']' | '@' | '\0')
        })
    {
        return Err(
            "Адрес должен быть именем хоста или IP-адресом без схемы, пробелов, скобок и ведущего дефиса."
                .into(),
        );
    }
    if port == 0 {
        return Err("Порт должен быть в диапазоне 1–65535.".into());
    }
    let username = username.trim();
    if username.is_empty() {
        return Err("Укажите имя пользователя SSH.".into());
    }
    if username.starts_with('-')
        || username.chars().count() > 128
        || username
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\0')
    {
        return Err("Имя пользователя содержит недопустимые символы.".into());
    }
    if let AuthMethod::PrivateKey { path } = auth {
        if path.trim().is_empty() {
            return Err("Укажите путь к приватному ключу.".into());
        }
        if path.chars().any(char::is_control) {
            return Err("Путь к ключу содержит управляющие символы.".into());
        }
    }
    Ok(())
}

#[derive(Debug, Serialize, Deserialize)]
struct SessionsFile {
    #[serde(default = "file_version")]
    version: u32,
    /// Folders made by the user, so that empty ones survive. Paths are
    /// written as `A / B`; folders of saved sessions need not be listed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    folders: Vec<String>,
    #[serde(default)]
    sessions: Vec<Profile>,
}

pub const FOLDER_SEPARATOR: &str = " / ";
const MAX_FOLDER_PATH: usize = 200;
const MAX_FOLDER_NAME: usize = 60;

/// The folder that contains `path`, if it is not at the top.
pub fn folder_parent(path: &str) -> Option<&str> {
    path.rsplit_once(FOLDER_SEPARATOR).map(|(parent, _)| parent)
}

pub fn folder_name(path: &str) -> &str {
    path.rsplit_once(FOLDER_SEPARATOR)
        .map_or(path, |(_, name)| name)
}

/// `path` itself or something below it.
pub fn folder_contains(folder: &str, path: &str) -> bool {
    path == folder
        || path
            .strip_prefix(folder)
            .is_some_and(|rest| rest.starts_with(FOLDER_SEPARATOR))
}

/// A name for one new folder: no separator inside.
fn folder_segment(name: &str) -> Result<&str, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("Введите имя папки.".into());
    }
    if name.chars().count() > MAX_FOLDER_NAME
        || name.chars().any(char::is_control)
        || name.contains('/')
    {
        return Err(format!(
            "Имя папки: не длиннее {MAX_FOLDER_NAME} символов, без «/»."
        ));
    }
    Ok(name)
}

fn join_folder(parent: Option<&str>, name: &str) -> Result<String, String> {
    let path = match parent {
        Some(parent) => format!("{parent}{FOLDER_SEPARATOR}{name}"),
        None => name.to_owned(),
    };
    if path.chars().count() > MAX_FOLDER_PATH {
        return Err("Слишком глубокая вложенность папок.".into());
    }
    Ok(path)
}

fn file_version() -> u32 {
    FILE_VERSION
}

/// Path used by FerroX for its session list.
///
/// `FERROX_CONFIG_DIR` is an explicit opt-in override, useful for tests and
/// portable installations. Otherwise the platform config directory is used.
pub fn default_store_path() -> PathBuf {
    if let Some(dir) = std::env::var_os("FERROX_CONFIG_DIR").filter(|s| !s.is_empty()) {
        return PathBuf::from(dir).join("sessions.toml");
    }
    ProjectDirs::from("io", "ferrox", "FerroX")
        .map(|dirs| dirs.config_dir().join("sessions.toml"))
        .unwrap_or_else(|| PathBuf::from("sessions.toml"))
}

pub fn home_dir() -> Option<PathBuf> {
    BaseDirs::new().map(|dirs| dirs.home_dir().to_path_buf())
}

/// Expand a leading `~` without invoking a shell.
pub fn expand_tilde(input: &str) -> PathBuf {
    if input == "~" {
        if let Some(home) = home_dir() {
            return home;
        }
    }
    if let Some(rest) = input
        .strip_prefix("~/")
        .or_else(|| input.strip_prefix("~\\"))
    {
        if let Some(home) = home_dir() {
            return home.join(rest);
        }
    }
    PathBuf::from(input)
}

/// In-memory session list backed by an atomically-written TOML file.
pub struct SessionRepo {
    path: PathBuf,
    sessions: Vec<Profile>,
    folders: Vec<String>,
    next_id: u64,
    /// A non-fatal warning produced while loading (for example, a corrupt file was preserved).
    pub load_warning: Option<String>,
}

impl SessionRepo {
    /// Load a repository. A corrupt file is preserved under a timestamped name
    /// instead of being silently overwritten.
    pub fn open(path: PathBuf) -> Self {
        let mut repo = Self {
            path,
            sessions: Vec::new(),
            folders: Vec::new(),
            next_id: 1,
            load_warning: None,
        };
        match fs::read_to_string(&repo.path) {
            Ok(text) => match toml::from_str::<SessionsFile>(&text) {
                Ok(file) if file.version == FILE_VERSION => {
                    repo.sessions = file.sessions;
                    repo.folders = file.folders;
                    repo.recompute_next_id();
                }
                Ok(file) => {
                    let backup = repo.preserve_broken_file();
                    repo.load_warning = Some(format!(
                        "Файл сессий имеет версию {}, ожидалась {}. Исходный файл сохранён: {}.",
                        file.version,
                        FILE_VERSION,
                        backup.display()
                    ));
                }
                Err(err) => {
                    let backup = repo.preserve_broken_file();
                    repo.load_warning = Some(format!(
                        "Файл сессий повреждён ({err}). Исходный файл сохранён: {}.",
                        backup.display()
                    ));
                }
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                repo.load_warning = Some(format!("Не удалось прочитать файл сессий: {err}"));
            }
        }
        repo
    }

    fn recompute_next_id(&mut self) {
        let candidate = self
            .sessions
            .iter()
            .map(|p| p.id)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        // Never reuse an id during this process lifetime, even after deleting
        // the highest-numbered profile.
        self.next_id = self.next_id.max(candidate);
    }

    fn preserve_broken_file(&self) -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut candidate = self.path.with_extension(format!("broken-{stamp}.toml"));
        let mut suffix = 1u32;
        while candidate.exists() {
            candidate = self
                .path
                .with_extension(format!("broken-{stamp}-{suffix}.toml"));
            suffix += 1;
        }
        match fs::rename(&self.path, &candidate) {
            Ok(()) => candidate,
            Err(_) => self.path.clone(),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn sessions(&self) -> &[Profile] {
        &self.sessions
    }

    pub fn get(&self, id: u64) -> Option<&Profile> {
        self.sessions.iter().find(|p| p.id == id)
    }

    pub fn add(&mut self, mut profile: Profile) -> Result<u64, String> {
        profile.id = 0;
        normalize_profile(&mut profile);
        profile.validate()?;
        profile.id = self.next_id;
        let allocated = profile.id;
        let mut updated = self.sessions.clone();
        updated.push(profile);
        self.commit(updated)?;
        Ok(allocated)
    }

    pub fn update(&mut self, mut profile: Profile) -> Result<(), String> {
        normalize_profile(&mut profile);
        profile.validate()?;
        if !self.sessions.iter().any(|p| p.id == profile.id) {
            return Err("Сессия не найдена.".into());
        }
        let mut updated = self.sessions.clone();
        if let Some(slot) = updated.iter_mut().find(|p| p.id == profile.id) {
            *slot = profile;
        }
        self.commit(updated)
    }

    pub fn remove(&mut self, id: u64) -> Result<(), String> {
        let mut updated = self.sessions.clone();
        let before = updated.len();
        updated.retain(|p| p.id != id);
        if updated.len() == before {
            return Err("Сессия не найдена.".into());
        }
        self.commit(updated)
    }

    /// Every folder: the made ones, those of sessions, and all their parents.
    pub fn folders(&self) -> std::collections::BTreeSet<String> {
        let mut all = std::collections::BTreeSet::new();
        let used = self.sessions.iter().filter_map(|p| p.group.as_deref());
        for path in self.folders.iter().map(String::as_str).chain(used) {
            let mut current = Some(path);
            while let Some(folder) = current.filter(|f| !f.is_empty()) {
                all.insert(folder.to_owned());
                current = folder_parent(folder);
            }
        }
        all
    }

    pub fn add_folder(&mut self, parent: Option<&str>, name: &str) -> Result<String, String> {
        let path = join_folder(parent, folder_segment(name)?)?;
        if self.folders().contains(&path) {
            return Err("Такая папка уже есть.".into());
        }
        let mut folders = self.folders.clone();
        folders.push(path.clone());
        self.commit_all(folders, self.sessions.clone())?;
        Ok(path)
    }

    pub fn rename_folder(&mut self, folder: &str, name: &str) -> Result<String, String> {
        let renamed = join_folder(folder_parent(folder), folder_segment(name)?)?;
        if renamed == folder {
            return Ok(renamed);
        }
        if self.folders().contains(&renamed) {
            return Err("Такая папка уже есть.".into());
        }
        self.move_tree(folder, Some(&renamed))?;
        Ok(renamed)
    }

    /// Remove a folder; its sessions and subfolders move one level up.
    pub fn delete_folder(&mut self, folder: &str) -> Result<(), String> {
        self.move_tree(folder, folder_parent(folder))
    }

    /// Replace the leading `folder` of every path below it with `target`.
    fn move_tree(&mut self, folder: &str, target: Option<&str>) -> Result<(), String> {
        let moved = |path: &str| -> Option<String> {
            if !folder_contains(folder, path) {
                return Some(path.to_owned());
            }
            let rest = path[folder.len()..]
                .strip_prefix(FOLDER_SEPARATOR)
                .unwrap_or("");
            match (target, rest) {
                (Some(target), "") => Some(target.to_owned()),
                (Some(target), rest) => Some(format!("{target}{FOLDER_SEPARATOR}{rest}")),
                (None, "") => None,
                (None, rest) => Some(rest.to_owned()),
            }
        };
        let mut folders: Vec<String> = self.folders.iter().filter_map(|f| moved(f)).collect();
        folders.sort();
        folders.dedup();
        let mut sessions = self.sessions.clone();
        for profile in &mut sessions {
            profile.group = profile.group.as_deref().and_then(moved);
        }
        for profile in &sessions {
            profile.validate()?;
        }
        self.commit_all(folders, sessions)
    }

    pub fn move_to_folder(&mut self, id: u64, folder: Option<&str>) -> Result<(), String> {
        let mut profile = self.get(id).cloned().ok_or("Сессия не найдена.")?;
        // The folder left behind stays, even when it becomes empty.
        if let Some(old) = profile.group.clone() {
            if !self.folders.contains(&old) {
                self.folders.push(old);
            }
        }
        profile.group = folder.map(str::to_owned);
        self.update(profile)
    }

    fn commit(&mut self, updated: Vec<Profile>) -> Result<(), String> {
        self.commit_all(self.folders.clone(), updated)
    }

    fn commit_all(&mut self, folders: Vec<String>, updated: Vec<Profile>) -> Result<(), String> {
        self.persist(&folders, &updated)?;
        self.folders = folders;
        self.sessions = updated;
        self.recompute_next_id();
        Ok(())
    }

    fn persist(&self, folders: &[String], sessions: &[Profile]) -> Result<(), String> {
        if let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Не удалось создать каталог {}: {e}", parent.display()))?;
        }
        let file = SessionsFile {
            version: FILE_VERSION,
            folders: folders.to_vec(),
            sessions: sessions.to_vec(),
        };
        let mut bytes = toml::to_string_pretty(&file)
            .map_err(|e| format!("Не удалось сериализовать сессии: {e}"))?
            .into_bytes();
        if !bytes.ends_with(b"\n") {
            bytes.push(b'\n');
        }
        let tmp = self
            .path
            .with_extension(format!("tmp-{}", std::process::id()));
        let write_result = (|| -> std::io::Result<()> {
            let mut options = OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut out = options.open(&tmp)?;
            out.write_all(&bytes)?;
            out.sync_all()?;
            drop(out);
            fs::rename(&tmp, &self.path)?;
            Ok(())
        })();
        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp);
            return Err(format!(
                "Не удалось сохранить {}: {err}",
                self.path.display()
            ));
        }
        Ok(())
    }
}

fn normalize_profile(profile: &mut Profile) {
    profile.name = profile.name.trim().to_owned();
    profile.group = profile
        .group
        .take()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    match &mut profile.connection {
        Connection::Local { shell, cwd } => {
            *shell = shell
                .take()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            *cwd = cwd
                .take()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
        }
        Connection::Ssh {
            host,
            username,
            auth,
            ..
        } => {
            *host = host.trim().to_owned();
            *username = username.trim().to_owned();
            if let AuthMethod::PrivateKey { path } = auth {
                *path = path.trim().to_owned();
            }
        }
        Connection::Serial(serial) => serial.path = serial.path.trim().to_owned(),
        Connection::Telnet { host, .. } => *host = host.trim().to_owned(),
        Connection::Ftp(ftp) => {
            ftp.host = ftp.host.trim().to_owned();
            ftp.username = ftp.username.trim().to_owned();
            ftp.fingerprint = ftp.fingerprint.trim().to_owned();
        }
        Connection::Desktop(desktop) => {
            desktop.host = desktop.host.trim().to_owned();
            desktop.username = desktop.username.trim().to_owned();
            desktop.domain = desktop.domain.trim().to_owned();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ssh_profile() -> Profile {
        Profile::new(
            "Prod",
            Connection::Ssh {
                host: "example.org".into(),
                port: 2222,
                username: "alice".into(),
                auth: AuthMethod::PrivateKey {
                    path: "~/.ssh/id_ed25519".into(),
                },
            },
        )
        .with_group("Офис")
    }

    #[test]
    fn toml_profiles_keep_groups_and_never_serialize_secret_fields() {
        let text = toml::to_string_pretty(&ssh_profile()).unwrap();
        assert!(text.contains("group = \"Офис\""));
        assert!(text.contains("protocol = \"ssh\""));
        assert!(text.contains("method = \"private_key\""));
        assert!(!text.to_lowercase().contains("password"));
        assert!(!text.contains("passphrase"));
        let parsed: Profile = toml::from_str(&text).unwrap();
        assert_eq!(parsed, ssh_profile());
        let parsed_auth: Profile = toml::from_str(
            "id = 9\nname = \"X\"\n[connection]\nprotocol = \"ssh\"\nhost = \"h\"\nusername = \"u\"",
        )
        .unwrap();
        assert!(matches!(
            parsed_auth.connection,
            Connection::Ssh { port: 22, ref auth, .. } if *auth == AuthMethod::Agent
        ));
    }

    #[test]
    fn repository_roundtrips_and_allocates_monotonic_ids() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("sessions.toml");
        let mut repo = SessionRepo::open(path.clone());
        let first = repo.add(ssh_profile()).unwrap();
        let second = repo
            .add(Profile::new(
                "Local",
                Connection::Local {
                    shell: Some("bash".into()),
                    cwd: None,
                },
            ))
            .unwrap();
        assert_eq!(first, 1);
        assert_eq!(second, 2);

        let mut reloaded = SessionRepo::open(path);
        assert!(reloaded.load_warning.is_none());
        assert_eq!(reloaded.sessions().len(), 2);
        let mut edited = reloaded.get(1).unwrap().clone();
        edited.name = "Production".into();
        edited.group = Some("  Прод  ".into());
        reloaded.update(edited).unwrap();
        assert_eq!(reloaded.get(1).unwrap().group.as_deref(), Some("Прод"));
        reloaded.remove(2).unwrap();
        assert_eq!(reloaded.sessions().len(), 1);
        assert_eq!(reloaded.sessions()[0].name, "Production");
        let third = reloaded
            .add(Profile::new(
                "Lab",
                Connection::Local {
                    shell: None,
                    cwd: None,
                },
            ))
            .unwrap();
        assert_eq!(third, 3);
    }

    #[test]
    fn validation_rejects_control_characters_and_bad_ports() {
        let mut p = ssh_profile();
        if let Connection::Ssh { host, .. } = &mut p.connection {
            *host = "example.org\nrm -rf /".into();
        }
        assert!(p.validate().is_err());

        let mut p = ssh_profile();
        if let Connection::Ssh { host, .. } = &mut p.connection {
            *host = "-oProxyCommand=evil".into();
        }
        assert!(p.validate().is_err());

        let mut p = ssh_profile();
        if let Connection::Ssh { port, .. } = &mut p.connection {
            *port = 0;
        }
        assert!(p.validate().is_err());

        let mut p = ssh_profile();
        if let Connection::Ssh { username, .. } = &mut p.connection {
            *username = "alice bob".into();
        }
        assert!(p.validate().is_err());

        let mut p = ssh_profile();
        p.group = Some("bad\ngroup".into());
        assert!(p.validate().is_err());
    }

    #[test]
    fn corrupt_file_is_backed_up_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sessions.toml");
        fs::write(&path, "this = [is not valid").unwrap();
        let mut repo = SessionRepo::open(path.clone());
        assert!(repo.load_warning.is_some());
        assert!(repo.sessions().is_empty());
        let backups = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains("broken-"))
            .count();
        assert_eq!(backups, 1);
        repo.add(Profile::new(
            "Fresh",
            Connection::Local {
                shell: None,
                cwd: None,
            },
        ))
        .unwrap();
        assert!(path.exists());
        let saved = fs::read_to_string(path).unwrap();
        assert!(saved.contains("protocol = \"local\""));
    }

    #[test]
    fn jump_host_is_stored_and_validated() {
        let connection = Connection::Ssh {
            host: "10.0.0.5".into(),
            port: 22,
            username: "alice".into(),
            auth: AuthMethod::Agent,
        };
        let mut profile = Profile::new("inner", connection);
        assert!(!toml::to_string(&profile).unwrap().contains("jump"));
        profile.jump = Some(JumpHost {
            host: "bastion".into(),
            port: 2222,
            username: "bob".into(),
            auth: AuthMethod::Password,
        });
        profile.validate().unwrap();
        let text = toml::to_string(&profile).unwrap();
        assert_eq!(toml::from_str::<Profile>(&text).unwrap(), profile);
        profile.jump.as_mut().unwrap().host = "-oProxyCommand=x".into();
        assert!(profile
            .validate()
            .unwrap_err()
            .starts_with("Промежуточный сервер"));
    }

    #[test]
    fn folders_nest_survive_empty_and_move_their_content() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sessions.toml");
        let mut repo = SessionRepo::open(path.clone());
        repo.add_folder(None, "Work").unwrap();
        repo.add_folder(Some("Work"), "Prod").unwrap();
        assert!(repo.add_folder(Some("Work"), "Prod").is_err());
        assert!(repo.add_folder(None, "a/b").is_err());
        let profile = Profile::new(
            "shell",
            Connection::Local {
                shell: None,
                cwd: None,
            },
        )
        .with_group("Work / Prod");
        let id = repo.add(profile).unwrap();
        repo.add(
            Profile::new(
                "other",
                Connection::Local {
                    shell: None,
                    cwd: None,
                },
            )
            .with_group("Workshop"),
        )
        .unwrap();

        repo.rename_folder("Work", "Job").unwrap();
        let repo2 = SessionRepo::open(path.clone());
        assert_eq!(repo2.get(id).unwrap().group.as_deref(), Some("Job / Prod"));
        assert!(repo2.folders().contains("Workshop"));
        assert!(!repo2.folders().contains("Work"));

        let mut repo = repo2;
        repo.delete_folder("Job").unwrap();
        assert_eq!(repo.get(id).unwrap().group.as_deref(), Some("Prod"));
        repo.move_to_folder(id, None).unwrap();
        assert_eq!(repo.get(id).unwrap().group, None);
        assert!(SessionRepo::open(path).folders().contains("Prod"));
    }
}
