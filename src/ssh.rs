//! SSH transport delegated to the system OpenSSH client.
//!
//! FerroX does **not** implement key exchange, ciphers, authentication or the
//! host-key trust database. The interactive shell and SFTP channel are both
//! served by the user's installed `ssh` binary. The shell is the ControlMaster;
//! SFTP is a second channel multiplexed over its socket.
//!
//! Security properties enforced here:
//! * OpenSSH >= 9.6 (strict KEX / Terrapin fix) is required.
//! * `StrictHostKeyChecking=yes` is always set. Unknown hosts are shown with a
//!   SHA256 fingerprint (computed by `ssh-keygen`) and require explicit consent.
//!   A changed key is never offered for replacement.
//! * Agent/X11 forwarding and config-file forwarding are disabled by default.
//! * Non-AEAD/CBC ciphers are excluded; AEAD suites are preferred.
//! * Passwords never touch argv or profiles. OpenSSH receives them through a
//!   temporary askpass helper backed by a private Unix socket.

mod jump;
pub mod keys;

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use futures_util::StreamExt;
use openssh_sftp_client::{Sftp, SftpOptions};

use crate::edit::RemoteStamp;
use portable_pty::CommandBuilder;
use tokio::process::Command as TokioCommand;
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

use crate::backend::{command_channel, CommandSender, EventSender, HostKeyCandidate, WorkerEvent};
use crate::proxy::ProxyConfig;
use crate::pty::{run_pty_command, PtyExit};
use crate::sanitize::display_text;
use crate::session::{expand_tilde, home_dir, AuthMethod, X11Mode};
use crate::sftp::{
    validate_new_dir_name, validate_new_file_name, RemoteEntry, SftpCommand, SftpEvent,
};
use crate::terminal::{SessionStatus, SharedTerminal};
use crate::transfer;
use crate::tunnel::{TunnelKind, TunnelSpec};

pub const MIN_OPENSSH_MAJOR: u32 = 9;
pub const MIN_OPENSSH_MINOR: u32 = 6;

/// Options for one SSH tab. `secret` is either the login password or the
/// private-key passphrase. It is not `Debug`, never serialized, and cleared on
/// drop by `Zeroizing`.
pub struct SshConnectOptions {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth: AuthMethod,
    pub secret: Option<Zeroizing<String>>,
    pub known_hosts: PathBuf,
    /// Intermediate server; its own `jump` is ignored (one hop only).
    pub jump: Option<Box<SshConnectOptions>>,
    /// Applies to the interactive session only.
    pub x11: X11Mode,
    /// For the first server FerroX itself connects to.
    pub proxy: Option<ProxyConfig>,
}

impl SshConnectOptions {
    pub fn validate(&self) -> Result<(), String> {
        let profile = crate::session::Profile::new(
            "SSH",
            crate::session::Connection::Ssh {
                host: self.host.clone(),
                port: self.port,
                username: self.username.clone(),
                auth: self.auth.clone(),
            },
        );
        profile.validate()?;
        if let Some(jump) = &self.jump {
            jump.validate()
                .map_err(|message| format!("Промежуточный сервер: {message}"))?;
        }
        if self.known_hosts.as_os_str().is_empty() {
            return Err("Не указан путь к known_hosts.".into());
        }
        if self
            .known_hosts
            .to_string_lossy()
            .chars()
            .any(char::is_control)
        {
            return Err("Путь к known_hosts содержит управляющие символы.".into());
        }
        if matches!(self.auth, AuthMethod::Password) && self.secret.is_none() {
            return Err("Для входа по паролю не передан пароль.".into());
        }
        Ok(())
    }
}

/// Standard OpenSSH user known_hosts file, or an explicit test override.
pub fn default_known_hosts_path() -> Result<PathBuf> {
    if let Some(path) = std::env::var_os("FERROX_KNOWN_HOSTS").filter(|p| !p.is_empty()) {
        return Ok(PathBuf::from(path));
    }
    let home = home_dir()
        .ok_or_else(|| anyhow!("Не удалось определить домашний каталог пользователя."))?;
    Ok(home.join(".ssh").join("known_hosts"))
}

pub(crate) fn ssh_binary() -> OsString {
    std::env::var_os("FERROX_SSH_BIN")
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| OsString::from("ssh"))
}

fn ssh_keygen_binary() -> OsString {
    OsString::from("ssh-keygen")
}

fn ssh_keyscan_binary() -> OsString {
    OsString::from("ssh-keyscan")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenSshVersion {
    pub major: u32,
    pub minor: u32,
    pub raw: String,
}

impl OpenSshVersion {
    pub fn display(&self) -> String {
        format!("{}.{}", self.major, self.minor)
    }
}

pub fn parse_openssh_version(output: &str) -> Option<OpenSshVersion> {
    let line = output.lines().find(|line| line.contains("OpenSSH"))?.trim();
    let marker = line.find("OpenSSH")? + "OpenSSH".len();
    let after = line.get(marker..)?;
    // Handle both "OpenSSH_9.6p1" and "OpenSSH_for_Windows_9.5p1".
    let after = after.trim_start_matches(|c: char| !c.is_ascii_digit());
    let mut numbers = after.split(|c: char| !c.is_ascii_digit());
    let major = numbers.next()?.parse::<u32>().ok()?;
    let minor = numbers.next()?.parse::<u32>().ok()?;
    Some(OpenSshVersion {
        major,
        minor,
        raw: display_text(line, 160),
    })
}

fn query_openssh_version() -> Result<OpenSshVersion, String> {
    let output = Command::new(ssh_binary())
        .arg("-V")
        .stdin(Stdio::null())
        .output()
        .map_err(|err| {
            format!(
                "Системный OpenSSH не найден или не запускается ({err}). Установите пакет openssh-client версии 9.6 или новее."
            )
        })?;
    let mut text = String::from_utf8_lossy(&output.stderr).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stdout));
    let version = parse_openssh_version(&text).ok_or_else(|| {
        "Не удалось определить версию системного OpenSSH. Нужен OpenSSH 9.6 или новее.".to_owned()
    })?;
    if (version.major, version.minor) < (MIN_OPENSSH_MAJOR, MIN_OPENSSH_MINOR) {
        return Err(format!(
            "OpenSSH {} не поддерживается: нужен OpenSSH {}.{} или новее (исправление Terrapin / strict KEX). Обновите пакет openssh-client.",
            version.display(),
            MIN_OPENSSH_MAJOR,
            MIN_OPENSSH_MINOR
        ));
    }
    Ok(version)
}

/// Cached startup diagnostic used by the GUI and rechecked by every SSH worker.
pub fn openssh_status() -> Result<OpenSshVersion, String> {
    static VERSION: OnceLock<Result<OpenSshVersion, String>> = OnceLock::new();
    VERSION.get_or_init(query_openssh_version).clone()
}

fn require_openssh() -> Result<OpenSshVersion> {
    openssh_status().map_err(|message| anyhow!(message))
}

// ---------------------------------------------------------------------------
// System-binary helpers for host-key trust
// ---------------------------------------------------------------------------

fn known_hosts_field(host: &str, port: u16) -> String {
    if port == 22 {
        host.to_owned()
    } else {
        format!("[{host}]:{port}")
    }
}

fn checked_output(command: &mut Command, what: &str) -> Result<std::process::Output> {
    command.env("LC_ALL", "C").stdin(Stdio::null());
    let output = command
        .output()
        .with_context(|| format!("Не удалось запустить {what} из состава OpenSSH."))?;
    Ok(output)
}

fn ssh_keygen_finds(known_hosts: &Path, lookup: &str) -> Result<bool> {
    if !known_hosts.exists() {
        return Ok(false);
    }
    let mut command = Command::new(ssh_keygen_binary());
    command.arg("-F").arg(lookup).arg("-f").arg(known_hosts);
    let output = checked_output(&mut command, "ssh-keygen")?;
    match output.status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => {
            let detail = display_text(&String::from_utf8_lossy(&output.stderr), 300);
            Err(anyhow!(
                "Не удалось проверить known_hosts через ssh-keygen: {detail}"
            ))
        }
    }
}

fn global_known_hosts_candidates() -> [&'static str; 2] {
    ["/etc/ssh/ssh_known_hosts", "/etc/ssh/ssh_known_hosts2"]
}

fn host_key_present(known_hosts: &Path, host: &str, port: u16) -> Result<bool> {
    let lookup = known_hosts_field(host, port);
    if ssh_keygen_finds(known_hosts, &lookup)? {
        return Ok(true);
    }
    for global in global_known_hosts_candidates() {
        let path = Path::new(global);
        if path.exists() && ssh_keygen_finds(path, &lookup)? {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(unix)]
fn verify_known_hosts_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(parent) = path.parent() {
        if let Ok(meta) = fs::metadata(parent) {
            if meta.permissions().mode() & 0o022 != 0 {
                bail!(
                    "Каталог {} доступен для записи группе или другим пользователям. Исправьте права (chmod 700 ~/.ssh) перед продолжением.",
                    parent.display()
                );
            }
        }
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            // A dotfiles symlink is legitimate, but inspect the target too.
            let target = fs::metadata(path)?;
            if target.permissions().mode() & 0o022 != 0 {
                bail!(
                    "Файл {} доступен для записи группе или другим пользователям. Исправьте права (chmod 600) перед продолжением.",
                    path.display()
                );
            }
        } else if meta.permissions().mode() & 0o022 != 0 {
            bail!(
                "Файл {} доступен для записи группе или другим пользователям. Исправьте права (chmod 600) перед продолжением.",
                path.display()
            );
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_known_hosts_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

fn ensure_known_hosts_file(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("У known_hosts нет родительского каталога."))?;
    if !parent.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .with_context(|| format!("Не удалось создать каталог {}", parent.display()))?;
        }
        #[cfg(not(unix))]
        fs::create_dir_all(parent)
            .with_context(|| format!("Не удалось создать каталог {}", parent.display()))?;
    }
    verify_known_hosts_permissions(path)?;
    if !path.exists() {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options
            .open(path)
            .with_context(|| format!("Не удалось создать {}", path.display()))?;
    }
    Ok(())
}

#[derive(Clone, Debug)]
struct ScannedKey {
    key_type: String,
    base64: String,
    candidate: HostKeyCandidate,
}

fn is_valid_key_type(key_type: &str) -> bool {
    !key_type.is_empty()
        && key_type.len() <= 96
        && !key_type.starts_with("ssh-dss")
        && key_type
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '@' | '.' | '_'))
}

fn is_valid_key_base64(encoded: &str) -> bool {
    !encoded.is_empty()
        && encoded.len() <= 16_384
        && encoded
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'+' | b'='))
}

fn fingerprint_of_public_key(key_type: &str, base64: &str) -> Result<HostKeyCandidate> {
    let mut temp = tempfile::NamedTempFile::new()
        .context("Не удалось создать временный файл для ssh-keygen.")?;
    writeln!(temp, "{key_type} {base64} ferrox-scan")
        .context("Не удалось записать временный публичный ключ.")?;
    temp.flush().ok();
    let path = temp.path().to_path_buf();
    let mut command = Command::new(ssh_keygen_binary());
    command.arg("-lf").arg(&path).arg("-E").arg("sha256");
    let output = checked_output(&mut command, "ssh-keygen")?;
    if !output.status.success() {
        bail!(
            "ssh-keygen не смог вычислить отпечаток ключа: {}",
            display_text(&String::from_utf8_lossy(&output.stderr), 300)
        );
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let line = stdout
        .lines()
        .next()
        .ok_or_else(|| anyhow!("ssh-keygen вернул пустой отпечаток."))?;
    let fields: Vec<&str> = line.split_whitespace().collect();
    let (bits, fingerprint) = match fields.as_slice() {
        [bits, fingerprint, ..] if fingerprint.starts_with("SHA256:") => {
            ((*bits).to_owned(), (*fingerprint).to_owned())
        }
        _ => bail!("Неожиданный формат вывода ssh-keygen."),
    };
    Ok(HostKeyCandidate {
        algorithm: key_type.to_owned(),
        fingerprint,
        bits,
    })
}

fn scan_host_keys(hostname: &str, port: u16) -> Result<Vec<ScannedKey>> {
    if hostname.is_empty()
        || hostname.starts_with('-')
        || hostname
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        bail!("ssh_config вернул недопустимое имя хоста для сканирования ключа.");
    }
    let port_text = port.to_string();
    let mut command = Command::new(ssh_keyscan_binary());
    command
        .arg("-T")
        .arg("10")
        .arg("-p")
        .arg(&port_text)
        .arg(hostname);
    let output = checked_output(&mut command, "ssh-keyscan")?;
    let stderr = display_text(&String::from_utf8_lossy(&output.stderr), 300);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut seen = HashSet::new();
    let mut keys = Vec::new();
    for line in stdout.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [_, key_type, base64] = fields.as_slice() else {
            continue;
        };
        if !is_valid_key_type(key_type) || !is_valid_key_base64(base64) {
            continue;
        }
        if !seen.insert(((*key_type).to_owned(), (*base64).to_owned())) {
            continue;
        }
        let candidate = fingerprint_of_public_key(key_type, base64)?;
        keys.push(ScannedKey {
            key_type: (*key_type).to_owned(),
            base64: (*base64).to_owned(),
            candidate,
        });
        if keys.len() >= 16 {
            break;
        }
    }
    if keys.is_empty() {
        bail!(
            "ssh-keyscan не получил ни одного ключа хоста {hostname}:{port}. {}",
            if stderr.is_empty() {
                "Проверьте доступность сервера и его SSH-порт.".into()
            } else {
                stderr
            }
        );
    }
    Ok(keys)
}

fn append_known_host_keys(path: &Path, host: &str, port: u16, keys: &[ScannedKey]) -> Result<()> {
    if keys.is_empty() {
        bail!("Нет ключей для добавления в known_hosts.");
    }
    ensure_known_hosts_file(path)?;
    let field = known_hosts_field(host, port);
    let mut data = String::new();
    for key in keys {
        if !is_valid_key_type(&key.key_type) || !is_valid_key_base64(&key.base64) {
            bail!("Попытка записать некорректный ключ хоста.");
        }
        data.push_str(&field);
        data.push(' ');
        data.push_str(&key.key_type);
        data.push(' ');
        data.push_str(&key.base64);
        data.push('\n');
    }
    let mut file = OpenOptions::new()
        .append(true)
        .open(path)
        .with_context(|| {
            format!(
                "Не удалось открыть {} для добавления ключа.",
                path.display()
            )
        })?;
    file.write_all(data.as_bytes())
        .with_context(|| format!("Не удалось записать ключ хоста в {}.", path.display()))?;
    file.flush().ok();
    Ok(())
}

#[derive(Debug)]
struct EffectiveTarget {
    hostname: String,
    port: u16,
    has_proxy: bool,
    canonicalizing: bool,
}

fn parse_ssh_g(output: &str) -> Option<EffectiveTarget> {
    let mut hostname = None;
    let mut port = None;
    let mut proxyjump = "none";
    let mut proxycommand = "none";
    let mut canonicalize = "no";
    for line in output.lines() {
        let Some((key, value)) = line.split_once(' ') else {
            continue;
        };
        let value = value.trim();
        match key {
            "hostname" => hostname = Some(value.to_owned()),
            "port" => port = value.parse::<u16>().ok(),
            "proxyjump" => proxyjump = value,
            "proxycommand" => proxycommand = value,
            "canonicalizehostname" => canonicalize = value,
            _ => {}
        }
    }
    Some(EffectiveTarget {
        hostname: hostname?,
        port: port.filter(|p| *p != 0)?,
        has_proxy: !matches!(proxyjump, "none" | "") || !matches!(proxycommand, "none" | ""),
        canonicalizing: !matches!(canonicalize, "no" | "false" | "none" | ""),
    })
}

fn resolve_effective_target(options: &SshConnectOptions) -> Result<EffectiveTarget> {
    let mut command = Command::new(ssh_binary());
    command
        .arg("-G")
        .arg("-p")
        .arg(options.port.to_string())
        .arg("-l")
        .arg(&options.username)
        .arg(&options.host);
    let output = checked_output(&mut command, "ssh")?;
    if !output.status.success() {
        bail!(
            "Не удалось разобрать ssh_config (ssh -G): {}",
            display_text(&String::from_utf8_lossy(&output.stderr), 400)
        );
    }
    parse_ssh_g(&String::from_utf8_lossy(&output.stdout))
        .ok_or_else(|| anyhow!("ssh -G не вернул пригодный адрес или порт назначения."))
}

/// Preflight trust check. Existing entries (including hashed ones, global
/// known_hosts and @cert-authority records) are left entirely to OpenSSH.
fn preflight_host_trust(
    options: &SshConnectOptions,
    events: &EventSender,
    tab_id: u64,
) -> Result<()> {
    verify_known_hosts_permissions(&options.known_hosts)?;
    if host_key_present(&options.known_hosts, &options.host, options.port)? {
        return Ok(());
    }

    if let Some(proxy) = &options.proxy {
        let command = proxy
            .proxy_command(&options.host, options.port)
            .map_err(|e| anyhow!(e))?;
        let scratch = make_session_dir()?;
        return jump::trust_target(
            options,
            &command,
            &proxy.label(),
            scratch.path(),
            events,
            tab_id,
        );
    }

    let target = resolve_effective_target(options)?;
    if target.has_proxy {
        bail!(
            "Хост {}:{} ещё не известен, а ssh_config задаёт для него ProxyJump/ProxyCommand. Автоматическое первое доверие через прыжковый хост отключено. Добавьте ключ хоста с прыжковой машины или один раз подключитесь системным ssh, затем повторите.",
            options.host,
            options.port
        );
    }
    if target.canonicalizing {
        bail!(
            "Хост {}:{} ещё не известен, а ssh_config включает CanonicalizeHostname. Автоматическое сканирование ключа в этом режиме небезопасно. Подключитесь один раз системным ssh или добавьте ключ вручную.",
            options.host,
            options.port
        );
    }

    let scanned = scan_host_keys(&target.hostname, target.port).with_context(|| {
        format!(
            "Не удалось получить ключ хоста {}:{}",
            options.host, options.port
        )
    })?;
    confirm_and_record(options, None, &scanned, events, tab_id)
}

/// Show the fingerprints and record the keys only if the user accepts them.
fn confirm_and_record(
    options: &SshConnectOptions,
    via: Option<String>,
    scanned: &[ScannedKey],
    events: &EventSender,
    tab_id: u64,
) -> Result<()> {
    let candidates: Vec<HostKeyCandidate> =
        scanned.iter().map(|key| key.candidate.clone()).collect();
    let (reply, answer) = oneshot::channel();
    events
        .send(WorkerEvent::HostKeyPrompt {
            tab_id,
            host: options.host.clone(),
            port: options.port,
            via,
            keys: candidates,
            reply,
        })
        .map_err(|_| anyhow!("Окно FerroX закрыто до подтверждения ключа хоста."))?;
    let accepted = answer.blocking_recv().unwrap_or(false);
    if !accepted {
        bail!("Ключ хоста не принят. Подключение отменено.");
    }
    // Another tab may have trusted this host while the prompt was open. Do not
    // append unverified scan data in that case; let strict ssh check the
    // existing record instead.
    if !host_key_present(&options.known_hosts, &options.host, options.port)? {
        append_known_host_keys(&options.known_hosts, &options.host, options.port, scanned)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Askpass helper
// ---------------------------------------------------------------------------

struct AskpassSocket {
    socket: PathBuf,
    token: String,
}

#[cfg(not(unix))]
struct AskpassServer;

fn random_token() -> Result<String> {
    let mut bytes = [0u8; 32];
    let mut file = fs::File::open("/dev/urandom").context("Не удалось открыть /dev/urandom.")?;
    file.read_exact(&mut bytes)
        .context("Не удалось получить случайный токен askpass.")?;
    let mut token = String::with_capacity(64);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(token, "{byte:02x}");
    }
    Ok(token)
}

#[cfg(unix)]
struct AskpassServer {
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
    socket: PathBuf,
}

#[cfg(unix)]
impl AskpassServer {
    fn start(
        socket: PathBuf,
        secret: Arc<Zeroizing<String>>,
        token: String,
    ) -> Result<(Self, AskpassSocket)> {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;
        if let Some(parent) = socket.parent() {
            fs::create_dir_all(parent).ok();
        }
        let listener = UnixListener::bind(&socket)
            .with_context(|| format!("Не удалось открыть askpass-сокет {}", socket.display()))?;
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))
            .context("Не удалось ограничить права askpass-сокета.")?;
        listener
            .set_nonblocking(true)
            .context("Не удалось перевести askpass-сокет в неблокирующий режим.")?;
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let thread_token = token.clone();
        let handle = thread::Builder::new()
            .name("ferrox-askpass".into())
            .spawn(move || {
                let expected = thread_token.as_bytes();
                let mut served = 0usize;
                while !thread_stop.load(Ordering::Relaxed) && served < 32 {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                            let mut buf = [0u8; 128];
                            let mut len = 0usize;
                            let mut valid = false;
                            while len < buf.len() {
                                match stream.read(&mut buf[len..]) {
                                    Ok(0) => break,
                                    Ok(n) => {
                                        len += n;
                                        if buf[..len].contains(&b'\n') {
                                            valid = true;
                                            break;
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                            let received = if valid {
                                let line = &buf[..len];
                                let line = line.strip_suffix(b"\n").unwrap_or(line);
                                line.strip_suffix(b"\r").unwrap_or(line)
                            } else {
                                &[]
                            };
                            if received == expected {
                                if stream.write_all(secret.as_bytes()).is_ok()
                                    && stream.write_all(b"\n").is_ok()
                                {
                                    let _ = stream.flush();
                                    let _ = stream.shutdown(std::net::Shutdown::Write);
                                    served += 1;
                                }
                            }
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            })
            .context("Не удалось запустить поток askpass.")?;
        Ok((
            Self {
                stop,
                thread: Some(handle),
                socket: socket.clone(),
            },
            AskpassSocket { socket, token },
        ))
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        let _ = fs::remove_file(&self.socket);
    }
}

#[cfg(unix)]
impl Drop for AskpassServer {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(not(unix))]
impl AskpassServer {
    fn start(
        _socket: PathBuf,
        _secret: Arc<Zeroizing<String>>,
        _token: String,
    ) -> Result<(Self, AskpassSocket)> {
        bail!("Вход по паролю и парольная фраза поддерживаются только в Unix-сборке FerroX.");
    }

    fn stop(&mut self) {}
}

/// Entry point for `ferrox --askpass`, invoked by the system ssh client.
/// Authentication data travels over a private socket; only a random capability
/// token and socket path are present in the child environment.
#[cfg(unix)]
pub fn run_askpass_helper() -> std::process::ExitCode {
    fn run() -> std::io::Result<()> {
        use std::os::unix::net::UnixStream;
        let socket = std::env::var_os("FERROX_ASKPASS_SOCKET")
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "missing socket"))?;
        let token = std::env::var("FERROX_ASKPASS_TOKEN")
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::NotFound, "missing token"))?;
        let mut stream = UnixStream::connect(socket)?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        stream.set_write_timeout(Some(Duration::from_secs(2)))?;
        stream.write_all(token.as_bytes())?;
        stream.write_all(b"\n")?;
        stream.flush()?;
        stream.shutdown(std::net::Shutdown::Write)?;
        let mut secret = Zeroizing::new(Vec::<u8>::new());
        stream.read_to_end(&mut secret)?;
        if secret.last() == Some(&b'\n') {
            secret.pop();
        }
        let stdout = std::io::stdout();
        let mut stdout = stdout.lock();
        stdout.write_all(&secret)?;
        stdout.write_all(b"\n")?;
        stdout.flush()
    }
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(_) => std::process::ExitCode::from(1),
    }
}

#[cfg(not(unix))]
pub fn run_askpass_helper() -> std::process::ExitCode {
    std::process::ExitCode::from(1)
}

// ---------------------------------------------------------------------------
// OpenSSH command construction
// ---------------------------------------------------------------------------

fn quoted_ssh_value(raw: &str) -> Result<String> {
    if raw.chars().any(char::is_control) {
        bail!("Недопустимые управляющие символы в пути параметра OpenSSH.");
    }
    let mut quoted = String::with_capacity(raw.len() + 2);
    quoted.push('"');
    for ch in raw.chars() {
        if matches!(ch, '\\' | '"') {
            quoted.push('\\');
        }
        quoted.push(ch);
    }
    quoted.push('"');
    Ok(quoted)
}

fn path_for_option(path: &Path) -> Result<String> {
    let text = path.to_str().ok_or_else(|| {
        anyhow!(
            "Путь {} не является корректной UTF-8 строкой.",
            path.display()
        )
    })?;
    quoted_ssh_value(text)
}

fn common_security_options(
    options: &SshConnectOptions,
    include_known_hosts: bool,
) -> Result<Vec<String>> {
    let mut values = vec![
        "BatchMode=no".to_owned(),
        "StrictHostKeyChecking=yes".to_owned(),
        "CheckHostIP=no".to_owned(),
        "UpdateHostKeys=no".to_owned(),
        "VerifyHostKeyDNS=no".to_owned(),
        "KnownHostsCommand=none".to_owned(),
        "ForwardAgent=no".to_owned(),
        "ForwardX11=no".to_owned(),
        "ForwardX11Trusted=no".to_owned(),
        "ClearAllForwardings=yes".to_owned(),
        "PermitLocalCommand=no".to_owned(),
        "Tunnel=no".to_owned(),
        "Compression=no".to_owned(),
        "RemoteCommand=none".to_owned(),
        "ControlPersist=no".to_owned(),
        "ConnectTimeout=15".to_owned(),
        "ConnectionAttempts=1".to_owned(),
        "ServerAliveInterval=30".to_owned(),
        "ServerAliveCountMax=3".to_owned(),
        "NumberOfPasswordPrompts=1".to_owned(),
        "Ciphers=chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr".to_owned(),
    ];
    if include_known_hosts {
        values.push(format!(
            "UserKnownHostsFile={}",
            path_for_option(&options.known_hosts)?
        ));
        values.push(
            "GlobalKnownHostsFile=/etc/ssh/ssh_known_hosts /etc/ssh/ssh_known_hosts2".to_owned(),
        );
    }
    match &options.auth {
        AuthMethod::Agent => {
            values.push("PreferredAuthentications=publickey".into());
            values.push("PasswordAuthentication=no".into());
            values.push("KbdInteractiveAuthentication=no".into());
            values.push("PubkeyAuthentication=yes".into());
        }
        AuthMethod::Password => {
            values.push("PreferredAuthentications=password,keyboard-interactive".into());
            values.push("PubkeyAuthentication=no".into());
            values.push("IdentityAgent=none".into());
            values.push("PasswordAuthentication=yes".into());
            values.push("KbdInteractiveAuthentication=yes".into());
        }
        AuthMethod::PrivateKey { .. } => {
            values.push("PreferredAuthentications=publickey".into());
            values.push("PubkeyAuthentication=yes".into());
            values.push("PasswordAuthentication=no".into());
            values.push("KbdInteractiveAuthentication=no".into());
            values.push("IdentityAgent=none".into());
            values.push("IdentitiesOnly=yes".into());
        }
    }
    Ok(values)
}

fn apply_askpass_env(cmd: &mut CommandBuilder, askpass: Option<&AskpassSocket>) -> Result<()> {
    for name in [
        "SSH_ASKPASS",
        "SSH_ASKPASS_REQUIRE",
        "FERROX_ASKPASS_SOCKET",
        "FERROX_ASKPASS_TOKEN",
    ] {
        cmd.env_remove(name);
    }
    if let Some(askpass) = askpass {
        let exe = std::env::current_exe().context("Не удалось определить путь к FerroX.")?;
        cmd.env("SSH_ASKPASS", exe);
        cmd.env("SSH_ASKPASS_REQUIRE", "force");
        cmd.env("DISPLAY", "ferrox-askpass:0");
        cmd.env("FERROX_ASKPASS_SOCKET", &askpass.socket);
        cmd.env("FERROX_ASKPASS_TOKEN", &askpass.token);
    }
    Ok(())
}

fn start_askpass(
    socket: PathBuf,
    secret: Option<Zeroizing<String>>,
) -> Result<(Option<AskpassServer>, Option<AskpassSocket>)> {
    let Some(secret) = secret else {
        return Ok((None, None));
    };
    let token = random_token()?;
    let (server, client) = AskpassServer::start(socket, Arc::new(secret), token)?;
    Ok((Some(server), Some(client)))
}

fn build_interactive_command(
    options: &SshConnectOptions,
    socket: &Path,
    askpass: Option<&AskpassSocket>,
    route: &[String],
) -> Result<CommandBuilder> {
    let mut settings = common_security_options(options, true)?;
    allow_x11(&mut settings, options.x11);
    let mut args: Vec<OsString> = Vec::new();
    // The first value wins in OpenSSH, so this also overrides ssh_config.
    for setting in route.iter().cloned().chain(settings) {
        args.push("-o".into());
        args.push(setting.into());
    }
    if let AuthMethod::PrivateKey { path } = &options.auth {
        args.push("-i".into());
        args.push(expand_tilde(path).into_os_string());
    }
    args.push("-M".into());
    args.push("-S".into());
    args.push(socket.as_os_str().to_owned());
    args.push("-t".into());
    args.push("-e".into());
    args.push("none".into());
    args.push("-p".into());
    args.push(options.port.to_string().into());
    args.push("-l".into());
    args.push(options.username.clone().into());
    args.push(options.host.clone().into());

    let mut cmd = CommandBuilder::new(ssh_binary());
    cmd.args(args);
    cmd.env("TERM", "xterm-256color");
    cmd.env("COLORTERM", "truecolor");
    apply_askpass_env(&mut cmd, askpass)?;
    // The askpass helper sets a dummy DISPLAY, but forwarding needs the real one.
    if options.x11 != X11Mode::Off {
        if let Some(display) = std::env::var_os("DISPLAY") {
            cmd.env("DISPLAY", display);
        }
    }
    Ok(cmd)
}

fn allow_x11(settings: &mut Vec<String>, mode: X11Mode) {
    if mode == X11Mode::Off {
        return;
    }
    settings.retain(|setting| !setting.starts_with("ForwardX11"));
    settings.push("ForwardX11=yes".into());
    if mode == X11Mode::Trusted {
        settings.push("ForwardX11Trusted=yes".into());
    } else {
        settings.push("ForwardX11Trusted=no".into());
        // The default would refuse new windows after twenty minutes.
        settings.push("ForwardX11Timeout=0".into());
    }
}

/// The same destination gets the same local port, so that a client which
/// remembers certificates by address (FreeRDP) recognises the server again.
fn stable_port(route: &str) -> u16 {
    // FNV-1a: must not change between builds, unlike the std hasher.
    let hash = route.bytes().fold(0x811c_9dc5_u32, |hash, byte| {
        (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193)
    });
    42000 + (hash % 18000) as u16
}

/// `preferred` if nobody listens on it, otherwise any free port. The port is
/// free at this moment only; ssh reports it if someone takes it.
fn free_local_port(preferred: u16) -> Result<u16> {
    let bind = |port| {
        std::net::TcpListener::bind(("127.0.0.1", port))
            .and_then(|listener| listener.local_addr())
            .map(|address| address.port())
    };
    bind(preferred)
        .or_else(|_| bind(0))
        .context("Не найден свободный локальный порт.")
}

/// A logged-in SSH server with one local port forwarded through it. Dropping it
/// closes the port.
pub(crate) struct Gateway {
    pub local_port: u16,
    _link: jump::JumpLink,
    _dir: tempfile::TempDir,
}

/// Blocking. Same host-key check, options and askpass as any other connection.
pub(crate) fn open_gateway(
    mut hop: SshConnectOptions,
    host: &str,
    port: u16,
    events: &EventSender,
    tab_id: u64,
) -> Result<Gateway> {
    hop.validate().map_err(|e| anyhow!(e))?;
    require_openssh()?;
    let dir = make_session_dir()?;
    let socket = dir.path().join("gate.sock");
    preflight_host_trust(&hop, events, tab_id)?;
    let (server, client) = start_askpass(dir.path().join("askpass.sock"), hop.secret.take())?;
    let link = jump::open(&hop, &socket, client.as_ref())?;
    drop(server);
    let route = format!("{}@{}:{}>{host}:{port}", hop.username, hop.host, hop.port);
    let local_port = free_local_port(stable_port(&route))?;
    let spec = TunnelSpec {
        kind: TunnelKind::Local,
        local_port,
        host: host.to_owned(),
        remote_port: port,
    };
    crate::tunnel::apply(&ssh_binary(), &socket, &spec, true)
        .map_err(|e| anyhow!("Не удалось открыть туннель: {e}"))?;
    Ok(Gateway {
        local_port,
        _link: link,
        _dir: dir,
    })
}

// ---------------------------------------------------------------------------
// SSH worker lifecycle
// ---------------------------------------------------------------------------

pub fn spawn_ssh(
    options: SshConnectOptions,
    terminal: SharedTerminal,
    tab_id: u64,
    events: EventSender,
    sftp_commands: mpsc::UnboundedReceiver<SftpCommand>,
) -> Result<CommandSender, String> {
    let (commands_tx, commands_rx) = command_channel();
    thread::Builder::new()
        .name("ferrox-ssh".into())
        .spawn(move || {
            let result = run_ssh_worker(
                options,
                Arc::clone(&terminal),
                commands_rx,
                tab_id,
                events.clone(),
                sftp_commands,
            );
            if let Err(err) = result {
                let message = format!("{err:#}");
                if let Ok(mut term) = terminal.lock() {
                    term.diagnostic(&message);
                    if !term.status().is_terminal() {
                        term.set_status(SessionStatus::Failed(display_text(&message, 240)));
                    }
                }
            }
            let _ = events.send(WorkerEvent::Sftp {
                tab_id,
                event: SftpEvent::Closed,
            });
        })
        .map_err(|err| format!("Не удалось создать поток SSH: {err}"))?;
    Ok(commands_tx)
}

fn make_session_dir() -> Result<tempfile::TempDir> {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|path| path.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    let dir = tempfile::Builder::new()
        .prefix("ferrox-ssh-")
        .tempdir_in(&base)
        .or_else(|_| tempfile::Builder::new().prefix("ferrox-ssh-").tempdir())
        .context("Не удалось создать приватный каталог для ControlMaster.")?;
    #[cfg(unix)]
    if dir.path().as_os_str().len() > 72 {
        // Unix socket paths are limited to ~108 bytes. A random private
        // directory under /tmp is shorter than a long XDG_RUNTIME_DIR.
        let short = tempfile::Builder::new()
            .prefix("ferrox-s-")
            .tempdir_in(std::env::temp_dir())
            .context("Не удалось создать короткий каталог для ControlMaster.")?;
        drop(dir);
        return Ok(short);
    }
    Ok(dir)
}

#[cfg(unix)]
fn control_socket_ready(path: &Path) -> bool {
    use std::os::unix::net::UnixStream;
    UnixStream::connect(path).is_ok()
}

#[cfg(not(unix))]
fn control_socket_ready(path: &Path) -> bool {
    path.exists()
}

struct SftpThread {
    shutdown: Option<oneshot::Sender<()>>,
    done: std::sync::mpsc::Receiver<()>,
    handle: Option<thread::JoinHandle<()>>,
}

impl SftpThread {
    fn stop(mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        let _ = self.done.recv_timeout(Duration::from_millis(1500));
        if let Some(handle) = self.handle.take() {
            // Do not block the shell worker forever on a stuck network call.
            if handle.is_finished() {
                let _ = handle.join();
            }
        }
    }
}

fn spawn_sftp_worker(
    socket: PathBuf,
    commands: mpsc::UnboundedReceiver<SftpCommand>,
    events: EventSender,
    tab_id: u64,
) -> SftpThread {
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let handle = thread::Builder::new()
        .name("ferrox-sftp".into())
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build();
            match runtime {
                Ok(runtime) => {
                    runtime.block_on(run_sftp(
                        socket,
                        commands,
                        events.clone(),
                        tab_id,
                        shutdown_rx,
                    ));
                }
                Err(err) => {
                    let _ = events.send(WorkerEvent::Sftp {
                        tab_id,
                        event: SftpEvent::Unavailable {
                            message: format!("Не удалось запустить SFTP-поток: {err}"),
                        },
                    });
                }
            }
            let _ = done_tx.send(());
        })
        .ok();
    SftpThread {
        shutdown: Some(shutdown_tx),
        done: done_rx,
        handle,
    }
}

fn run_ssh_worker(
    mut options: SshConnectOptions,
    terminal: SharedTerminal,
    commands: crate::backend::CommandReceiver,
    tab_id: u64,
    events: EventSender,
    sftp_commands: mpsc::UnboundedReceiver<SftpCommand>,
) -> Result<()> {
    options.validate().map_err(|e| anyhow!(e))?;
    require_openssh()?;
    if options.x11 != X11Mode::Off && std::env::var_os("DISPLAY").is_none() {
        options.x11 = X11Mode::Off;
        if let Ok(mut term) = terminal.lock() {
            term.diagnostic("X11 forwarding выключен: локальный DISPLAY не задан.");
        }
    }
    let session_dir = make_session_dir()?;
    let socket = session_dir.path().join("master.sock");
    let askpass_path = session_dir.path().join("askpass.sock");

    // The link to the jump host is kept until the whole session has ended.
    let mut jump_link = None;
    let mut route = Vec::new();
    if let Some(mut hop) = options.jump.take() {
        hop.proxy = options.proxy.clone();
        preflight_host_trust(&hop, &events, tab_id)?;
        let jump_socket = session_dir.path().join("jump.sock");
        let (server, client) = start_askpass(
            session_dir.path().join("jump-askpass.sock"),
            hop.secret.take(),
        )?;
        jump_link = Some(jump::open(&hop, &jump_socket, client.as_ref())?);
        drop(server);

        let command = jump::proxy_command(&jump_socket, &options.host, options.port)?;
        jump::trust_target(
            &options,
            &command,
            &format!("промежуточный сервер {}:{}", hop.host, hop.port),
            session_dir.path(),
            &events,
            tab_id,
        )?;
        // The address is the one the jump host sees. ssh_config must not
        // rewrite it, or the host key would be looked up under another name.
        route = vec![
            command,
            format!("HostName={}", options.host),
            "CanonicalizeHostname=no".into(),
        ];
    } else {
        preflight_host_trust(&options, &events, tab_id)?;
        if let Some(proxy) = &options.proxy {
            route = proxy
                .route(&options.host, options.port)
                .map_err(|e| anyhow!(e))?;
        }
    }

    let (mut askpass_server, askpass_client) = start_askpass(askpass_path, options.secret.take())?;
    let command = build_interactive_command(&options, &socket, askpass_client.as_ref(), &route)?;

    let (exit_tx, exit_rx) = std::sync::mpsc::channel::<Result<PtyExit, String>>();
    let pty_terminal = Arc::clone(&terminal);
    let pty_thread = thread::Builder::new()
        .name("ferrox-ssh-pty".into())
        .spawn(move || {
            let result = run_pty_command(command, pty_terminal, commands, false);
            let _ = exit_tx.send(result);
        })
        .context("Не удалось запустить поток PTY для SSH.")?;

    let mut sftp_thread: Option<SftpThread> = None;
    let mut sftp_commands = Some(sftp_commands);
    let mut sftp_events = Some(events.clone());
    let mut outcome: Option<Result<PtyExit, String>> = None;

    loop {
        match exit_rx.try_recv() {
            Ok(result) => {
                outcome = Some(result);
                break;
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
            Err(std::sync::mpsc::TryRecvError::Disconnected) => break,
        }
        if sftp_thread.is_none() && control_socket_ready(&socket) {
            if let Some(mut server) = askpass_server.take() {
                server.stop();
            }
            if let Ok(mut term) = terminal.lock() {
                if matches!(term.status(), SessionStatus::Connecting) {
                    term.set_status(SessionStatus::Connected);
                }
            }
            if let (Some(rx), Some(tx)) = (sftp_commands.take(), sftp_events.take()) {
                let _ = tx.send(WorkerEvent::ControlReady {
                    tab_id,
                    socket: socket.clone(),
                });
                sftp_thread = Some(spawn_sftp_worker(socket.clone(), rx, tx, tab_id));
            }
        }
        thread::sleep(Duration::from_millis(12));
    }

    if let Some(mut server) = askpass_server.take() {
        server.stop();
    }
    if outcome.is_none() {
        outcome = exit_rx.recv_timeout(Duration::from_secs(5)).ok();
    }
    let _ = pty_thread.join();
    if let Some(sftp) = sftp_thread.take() {
        sftp.stop();
    } else {
        drop(sftp_commands.take());
        let _ = events.send(WorkerEvent::Sftp {
            tab_id,
            event: SftpEvent::Unavailable {
                message: "SSH-сеанс завершился до запуска SFTP.".into(),
            },
        });
    }

    let outcome = outcome
        .ok_or_else(|| anyhow!("SSH-процесс не сообщил результат работы."))?
        .map_err(|message| anyhow!("Не удалось запустить системный ssh: {message}"))?;

    if let Ok(mut term) = terminal.lock() {
        if !term.status().is_terminal() {
            term.set_status(final_ssh_status(&outcome));
        }
    }
    drop(jump_link);
    drop(session_dir);
    Ok(())
}

fn final_ssh_status(outcome: &PtyExit) -> SessionStatus {
    if outcome.requested_close {
        return SessionStatus::Closed("Сессия закрыта.".into());
    }
    if let Some(err) = &outcome.input_error {
        return SessionStatus::Failed(format!(
            "Ввод в SSH-сеанс не удался: {}",
            display_text(err, 200)
        ));
    }
    if outcome.shell_ended {
        return SessionStatus::Closed("SSH-сеанс завершён.".into());
    }
    if let Some(signal) = &outcome.exit_signal {
        return SessionStatus::Closed(format!("SSH завершён сигналом {signal}."));
    }
    match outcome.exit_code {
        Some(0) => SessionStatus::Closed("SSH-сеанс завершён.".into()),
        Some(255) => SessionStatus::Failed(
            "SSH-соединение не установлено или прервано. Причина — в выводе терминала выше.".into(),
        ),
        Some(code) => SessionStatus::Closed(format!("Сеанс завершён (код {code}).")),
        None => SessionStatus::Closed("SSH-сеанс завершён.".into()),
    }
}

// ---------------------------------------------------------------------------
// SFTP multiplexed over the ControlMaster socket
// ---------------------------------------------------------------------------

fn sftp_command_args(socket: &Path) -> Vec<OsString> {
    vec![
        "-S".into(),
        socket.as_os_str().to_owned(),
        "-o".into(),
        "BatchMode=yes".into(),
        "-o".into(),
        "ConnectTimeout=2".into(),
        "-o".into(),
        "ConnectionAttempts=1".into(),
        "-o".into(),
        "LogLevel=ERROR".into(),
        "-o".into(),
        "ProxyJump=none".into(),
        "-o".into(),
        "ProxyCommand=none".into(),
        "-o".into(),
        "ControlMaster=no".into(),
        "-T".into(),
        "-p".into(),
        "9".into(),
        "-s".into(),
        "none".into(),
        "sftp".into(),
    ]
}

async fn run_sftp(
    socket: PathBuf,
    mut commands: mpsc::UnboundedReceiver<SftpCommand>,
    events: EventSender,
    tab_id: u64,
    mut shutdown: oneshot::Receiver<()>,
) {
    let send =
        |event: SftpEvent| -> bool { events.send(WorkerEvent::Sftp { tab_id, event }).is_ok() };

    let init = async {
        let mut child = TokioCommand::new(ssh_binary())
            .args(sftp_command_args(&socket))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|err| format!("Не удалось запустить ssh для SFTP: {err}"))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "У SFTP-процесса нет stdin.".to_owned())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "У SFTP-процесса нет stdout.".to_owned())?;
        let sftp = Sftp::new(stdin, stdout, SftpOptions::default())
            .await
            .map_err(|err| format!("SFTP-подсистема недоступна: {err}"))?;
        Ok::<_, String>((sftp, child))
    };
    let init_result = tokio::select! {
        biased;
        _ = &mut shutdown => return,
        result = tokio::time::timeout(Duration::from_secs(15), init) => match result {
            Ok(value) => value,
            Err(_) => Err("SFTP-подсистема не ответила за 15 секунд.".to_owned()),
        }
    };
    let (sftp, mut child) = match init_result {
        Ok(value) => value,
        Err(message) => {
            let _ = send(SftpEvent::Unavailable { message });
            return;
        }
    };

    let initial = list_remote(&sftp, ".").await;
    let initial = match initial {
        Ok((path, entries)) => SftpEvent::Listed { path, entries },
        Err(message) => {
            let _ = send(SftpEvent::Unavailable { message });
            let _ = sftp.close().await;
            let _ = child.start_kill();
            let _ = child.wait().await;
            return;
        }
    };
    if !send(initial) {
        let _ = sftp.close().await;
        let _ = child.start_kill();
        return;
    }

    let progress = |event: SftpEvent| {
        let _ = send(event);
    };
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            command = commands.recv() => {
                let Some(command) = command else { break; };
                let event = tokio::select! {
                    biased;
                    _ = &mut shutdown => break,
                    event = handle_sftp_command(&sftp, command, &progress) => event,
                };
                if !send(event) {
                    break;
                }
            }
        }
    }

    let close = tokio::time::timeout(Duration::from_secs(2), sftp.close()).await;
    drop(close);
    let _ = child.start_kill();
    let _ = tokio::time::timeout(Duration::from_secs(1), child.wait()).await;
    let _ = send(SftpEvent::Closed);
}

async fn handle_sftp_command(
    sftp: &Sftp,
    command: SftpCommand,
    progress: &(dyn Fn(SftpEvent) + Send + Sync),
) -> SftpEvent {
    match command {
        SftpCommand::List { path } => match list_remote(sftp, &path).await {
            Ok((path, entries)) => SftpEvent::Listed { path, entries },
            Err(message) => SftpEvent::Failed { message },
        },
        SftpCommand::Download {
            remote,
            local,
            is_dir,
            cancel,
        } => transfer::download(sftp, &remote, &local, is_dir, &cancel, progress).await,
        SftpCommand::Upload {
            locals,
            remote_dir,
            cancel,
        } => transfer::upload(sftp, &locals, &remote_dir, &cancel, progress).await,
        SftpCommand::CreateDir { parent, name } => {
            if let Err(message) = validate_new_dir_name(&name) {
                return SftpEvent::Failed { message };
            }
            let path = Path::new(&parent).join(&name);
            let mut fs = sftp.fs();
            match fs.create_dir(&path).await {
                Ok(()) => SftpEvent::OperationDone {
                    message: format!("Папка «{}» создана.", display_text(&name, 160)),
                },
                Err(err) => SftpEvent::Failed {
                    message: format!(
                        "Не удалось создать папку: {}",
                        display_text(&err.to_string(), 300)
                    ),
                },
            }
        }
        SftpCommand::CreateFile { parent, name } => {
            if let Err(message) = validate_new_file_name(&name) {
                return SftpEvent::Failed { message };
            }
            let path = Path::new(&parent).join(&name);
            // create_new(true) is important here: creating a "new file" must
            // never silently truncate an existing remote file.
            let result = sftp
                .options()
                .write(true)
                .create_new(true)
                .open(&path)
                .await;
            match result {
                Ok(file) => match file.close().await {
                    Ok(()) => SftpEvent::OperationDone {
                        message: format!("Файл «{}» создан.", display_text(&name, 160)),
                    },
                    Err(err) => SftpEvent::Failed {
                        message: format!(
                            "Не удалось закрыть новый файл: {}",
                            display_text(&err.to_string(), 300)
                        ),
                    },
                },
                Err(err) => SftpEvent::Failed {
                    message: format!(
                        "Не удалось создать файл (возможно, он уже существует): {}",
                        display_text(&err.to_string(), 300)
                    ),
                },
            }
        }
        SftpCommand::DownloadMany {
            items,
            local_dir,
            cancel,
        } => transfer::download_many(sftp, &items, &local_dir, &cancel, progress).await,
        SftpCommand::Fetch {
            remote,
            local,
            cancel,
        } => {
            // The stamp is taken first: a change made during the download is
            // then reported as a conflict instead of being overwritten.
            let stamp = match remote_stamp(sftp, &remote).await {
                Ok(stamp) => stamp,
                Err(message) => return SftpEvent::Failed { message },
            };
            match transfer::download(sftp, &remote, &local, false, &cancel, progress).await {
                SftpEvent::OperationDone { .. } => SftpEvent::Fetched {
                    remote,
                    local,
                    stamp,
                },
                other => other,
            }
        }
        SftpCommand::SaveBack {
            local,
            remote,
            expected,
            cancel,
        } => {
            if let Some(expected) = expected {
                if remote_stamp(sftp, &remote).await.ok() != Some(expected) {
                    return SftpEvent::Conflict { remote };
                }
            }
            match transfer::upload_to(sftp, &local, &remote, &cancel, progress).await {
                Ok(()) => match remote_stamp(sftp, &remote).await {
                    Ok(stamp) => SftpEvent::Saved { remote, stamp },
                    Err(message) => SftpEvent::Failed { message },
                },
                Err(message) => SftpEvent::Failed { message },
            }
        }
        SftpCommand::Rename { from, to } => match rename_remote(sftp, &from, &to).await {
            Ok(message) => SftpEvent::OperationDone { message },
            Err(message) => SftpEvent::Failed { message },
        },
        SftpCommand::Chmod { remote, mode } => {
            let mut fs = sftp.fs();
            match fs.set_permissions(Path::new(&remote), mode.into()).await {
                Ok(()) => SftpEvent::OperationDone {
                    message: format!("Права изменены: {mode:04o}."),
                },
                Err(err) => SftpEvent::Failed {
                    message: format!(
                        "Не удалось изменить права: {}",
                        display_text(&err.to_string(), 300)
                    ),
                },
            }
        }
        SftpCommand::Delete { items, cancel } => {
            let mut deleted = 0usize;
            let mut last = String::new();
            for (remote, is_dir) in &items {
                if cancel.load(std::sync::atomic::Ordering::Relaxed) {
                    return SftpEvent::Failed {
                        message: format!("Удаление отменено. Удалено объектов: {deleted}."),
                    };
                }
                match delete_remote(sftp, remote, *is_dir).await {
                    Ok(name) => {
                        deleted += 1;
                        last = name;
                    }
                    Err(message) => {
                        return SftpEvent::Failed {
                            message: format!("{message} (удалено до ошибки: {deleted})"),
                        }
                    }
                }
            }
            SftpEvent::OperationDone {
                message: if deleted == 1 {
                    format!("Удалено: «{}».", display_text(&last, 160))
                } else {
                    format!("Удалено объектов: {deleted}.")
                },
            }
        }
    }
}

async fn remote_stamp(sftp: &Sftp, path: &str) -> Result<RemoteStamp, String> {
    let meta = sftp.fs().metadata(Path::new(path)).await.map_err(|err| {
        format!(
            "Не удалось получить сведения о файле: {}",
            display_text(&err.to_string(), 300)
        )
    })?;
    Ok(RemoteStamp {
        size: meta.len(),
        modified: meta
            .modified()
            .map(|time| time.as_duration().as_secs() as u32),
    })
}

/// Rename without ever replacing something that already exists.
async fn rename_remote(sftp: &Sftp, from: &str, to: &str) -> Result<String, String> {
    let name = Path::new(to)
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| "Недопустимое новое имя.".to_owned())?;
    validate_new_file_name(name)?;
    let mut fs = sftp.fs();
    if fs.symlink_metadata(Path::new(to)).await.is_ok() {
        return Err(format!(
            "«{}» уже существует — переименование отменено.",
            display_text(name, 160)
        ));
    }
    fs.rename(Path::new(from), Path::new(to))
        .await
        .map_err(|err| {
            format!(
                "Не удалось переименовать: {}",
                display_text(&err.to_string(), 300)
            )
        })?;
    Ok(format!("Переименовано в «{}».", display_text(name, 160)))
}

/// Delete one file or empty folder and return its name.
async fn delete_remote(sftp: &Sftp, remote: &str, is_dir: bool) -> Result<String, String> {
    if remote.is_empty() || remote == "/" || remote == "." || remote == ".." {
        return Err("Удаление этого пути запрещено.".into());
    }
    let path = Path::new(remote);
    let mut fs = sftp.fs();
    let result = if is_dir {
        fs.remove_dir(path).await
    } else {
        fs.remove_file(path).await
    };
    match result {
        Ok(()) => Ok(path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| remote.to_owned())),
        Err(err) if is_dir => Err(format!(
            "Не удалось удалить папку (она должна быть пустой): {}",
            display_text(&err.to_string(), 300)
        )),
        Err(err) => Err(format!(
            "Не удалось удалить файл: {}",
            display_text(&err.to_string(), 300)
        )),
    }
}

async fn list_remote(sftp: &Sftp, path: &str) -> Result<(String, Vec<RemoteEntry>), String> {
    let mut fs = sftp.fs();
    let canonical = fs.canonicalize(Path::new(path)).await.map_err(|err| {
        format!(
            "Не удалось открыть каталог: {}",
            display_text(&err.to_string(), 300)
        )
    })?;
    let canonical_text = canonical
        .to_str()
        .ok_or_else(|| "Путь каталога на сервере не является UTF-8.".to_owned())?
        .to_owned();
    let dir = fs.open_dir(&canonical).await.map_err(|err| {
        format!(
            "Не удалось прочитать каталог: {}",
            display_text(&err.to_string(), 300)
        )
    })?;
    let mut read_dir = Box::pin(dir.read_dir());
    let mut entries = Vec::new();
    while let Some(item) = read_dir.next().await {
        let entry = item.map_err(|err| {
            format!(
                "Ошибка при чтении списка файлов: {}",
                display_text(&err.to_string(), 300)
            )
        })?;
        let Some(name) = entry.filename().to_str() else {
            continue;
        };
        if name == "." || name == ".." || name.contains('\0') {
            continue;
        }
        let metadata = entry.metadata();
        let file_type = metadata.file_type();
        entries.push(RemoteEntry {
            name: name.to_owned(),
            is_dir: file_type.is_some_and(|t| t.is_dir()),
            is_symlink: file_type.is_some_and(|t| t.is_symlink()),
            size: metadata.len(),
            permissions: metadata.permissions().map(|p| p.as_raw().bits()),
            modified: metadata.modified().map(|t| t.into_raw()),
        });
    }
    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok((canonical_text, entries))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openssh_version_parsing_and_minimum_policy() {
        let v =
            parse_openssh_version("OpenSSH_9.6p1 Ubuntu-3ubuntu13.5, OpenSSL 3.0.13 30 Jan 2024")
                .unwrap();
        assert_eq!((v.major, v.minor), (9, 6));
        assert!((v.major, v.minor) >= (MIN_OPENSSH_MAJOR, MIN_OPENSSH_MINOR));
        let old = parse_openssh_version("OpenSSH_8.9p1 Ubuntu-3ubuntu0.10, OpenSSL 3.0.2").unwrap();
        assert!((old.major, old.minor) < (MIN_OPENSSH_MAJOR, MIN_OPENSSH_MINOR));
        let future = parse_openssh_version("OpenSSH_10.2p1, OpenSSL 3.5.0").unwrap();
        assert!((future.major, future.minor) >= (MIN_OPENSSH_MAJOR, MIN_OPENSSH_MINOR));
        assert!(parse_openssh_version("not an ssh build").is_none());
    }

    #[test]
    fn security_options_are_explicit_and_never_accept_new_keys() {
        let options = SshConnectOptions {
            proxy: None,
            host: "example.org".into(),
            port: 22,
            username: "alice".into(),
            auth: AuthMethod::Agent,
            secret: None,
            known_hosts: PathBuf::from("/tmp/known_hosts"),
            jump: None,
            x11: X11Mode::Off,
        };
        let settings = common_security_options(&options, true).unwrap().join("\n");
        assert!(settings.contains("StrictHostKeyChecking=yes"));
        assert!(settings.contains("ForwardAgent=no"));
        assert!(settings.contains("ForwardX11=no"));
        assert!(settings.contains("ClearAllForwardings=yes"));
        assert!(settings.contains("PermitLocalCommand=no"));
        assert!(settings.contains("UpdateHostKeys=no"));
        assert!(settings.contains("Ciphers=chacha20-poly1305@openssh.com,aes256-gcm@openssh.com"));
        assert!(!settings.contains("aes128-cbc"));
        assert!(!settings.contains("accept-new"));
        assert!(!settings.contains("StrictHostKeyChecking=no"));
        assert!(!settings.contains("StrictHostKeyChecking=ask"));
        assert!(settings.contains("UserKnownHostsFile=\"/tmp/known_hosts\""));
    }

    #[test]
    fn a_tunnel_keeps_its_local_port() {
        let first = stable_port("a@gw:22>db:3389");
        assert_eq!(first, stable_port("a@gw:22>db:3389"));
        assert_ne!(first, stable_port("a@gw:22>db2:3389"));
        assert!((42000..60000).contains(&first));
        let _taken = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let taken = _taken.local_addr().unwrap().port();
        assert_ne!(free_local_port(taken).unwrap(), taken);
    }

    #[test]
    fn x11_is_off_unless_asked_for() {
        let base = vec![
            "ForwardX11=no".to_owned(),
            "ForwardX11Trusted=no".to_owned(),
        ];
        let mut settings = base.clone();
        allow_x11(&mut settings, X11Mode::Off);
        assert_eq!(settings, base);
        allow_x11(&mut settings, X11Mode::Untrusted);
        assert!(settings.contains(&"ForwardX11=yes".to_owned()));
        assert!(settings.contains(&"ForwardX11Trusted=no".to_owned()));
        assert!(!settings.contains(&"ForwardX11=no".to_owned()));
        allow_x11(&mut settings, X11Mode::Trusted);
        assert!(settings.contains(&"ForwardX11Trusted=yes".to_owned()));
    }

    #[test]
    fn auth_modes_do_not_fall_back_to_unintended_methods() {
        let mk = |auth| SshConnectOptions {
            proxy: None,
            host: "example.org".into(),
            port: 22,
            username: "alice".into(),
            auth,
            secret: None,
            known_hosts: PathBuf::from("/tmp/known_hosts"),
            jump: None,
            x11: X11Mode::Off,
        };
        let key = common_security_options(
            &mk(AuthMethod::PrivateKey {
                path: "~/.ssh/id_ed25519".into(),
            }),
            false,
        )
        .unwrap()
        .join("\n");
        assert!(key.contains("PreferredAuthentications=publickey"));
        assert!(key.contains("PasswordAuthentication=no"));
        assert!(key.contains("IdentityAgent=none"));
        assert!(key.contains("IdentitiesOnly=yes"));
        let password = common_security_options(&mk(AuthMethod::Password), false)
            .unwrap()
            .join("\n");
        assert!(password.contains("PubkeyAuthentication=no"));
        assert!(password.contains("PreferredAuthentications=password,keyboard-interactive"));
        assert!(password.contains("IdentityAgent=none"));
        let agent = common_security_options(&mk(AuthMethod::Agent), false)
            .unwrap()
            .join("\n");
        assert!(agent.contains("PreferredAuthentications=publickey"));
        assert!(agent.contains("PasswordAuthentication=no"));
        assert!(!agent.contains("IdentitiesOnly=yes"));
    }

    #[test]
    fn known_hosts_field_supports_nonstandard_ports() {
        assert_eq!(known_hosts_field("example.org", 22), "example.org");
        assert_eq!(known_hosts_field("192.0.2.1", 2222), "[192.0.2.1]:2222");
    }

    #[test]
    fn ssh_option_values_are_quoted_not_spliced() {
        assert_eq!(
            quoted_ssh_value("/home/a b/known_hosts").unwrap(),
            "\"/home/a b/known_hosts\""
        );
        assert_eq!(quoted_ssh_value("a\"b\\c").unwrap(), "\"a\\\"b\\\\c\"");
        assert!(quoted_ssh_value("a\nb").is_err());
    }

    #[test]
    fn hostile_key_material_cannot_be_appended_to_known_hosts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".ssh").join("known_hosts");
        let keys = vec![ScannedKey {
            key_type: "ssh-ed25519".into(),
            base64: "AAAA\n@revoked * ssh-ed25519 AAAA".into(),
            candidate: HostKeyCandidate {
                algorithm: "ssh-ed25519".into(),
                fingerprint: "SHA256:not-real".into(),
                bits: "256".into(),
            },
        }];
        assert!(append_known_host_keys(&path, "example.org", 22, &keys).is_err());
        let valid = vec![ScannedKey {
            key_type: "ssh-ed25519".into(),
            base64: "AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq454yWBdwLWbieU1ebz9/cu7/QEXn9OIeZJ".into(),
            candidate: HostKeyCandidate {
                algorithm: "ssh-ed25519".into(),
                fingerprint: "SHA256:test".into(),
                bits: "256".into(),
            },
        }];
        append_known_host_keys(&path, "example.org", 2222, &valid).unwrap();
        let saved = fs::read_to_string(&path).unwrap();
        assert_eq!(saved.lines().count(), 1);
        assert!(saved.starts_with("[example.org]:2222 ssh-ed25519 "));
        assert!(!saved.contains("@revoked"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn ssh_g_output_parser_detects_proxy_and_canonicalization() {
        let output = "hostname 192.0.2.10\nport 2222\nproxyjump none\nproxycommand none\ncanonicalizehostname no\n";
        let target = parse_ssh_g(output).unwrap();
        assert_eq!(target.hostname, "192.0.2.10");
        assert_eq!(target.port, 2222);
        assert!(!target.has_proxy);
        assert!(!target.canonicalizing);
        let proxied = parse_ssh_g(
            "hostname internal\nport 22\nproxyjump bastion\ncanonicalizehostname yes\n",
        )
        .unwrap();
        assert!(proxied.has_proxy);
        assert!(proxied.canonicalizing);
        assert!(parse_ssh_g("proxyjump none").is_none());
    }

    #[test]
    fn sftp_mux_client_cannot_fall_back_to_a_direct_connection() {
        let args = sftp_command_args(Path::new("/run/user/1000/ferrox/master.sock"));
        let joined: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let text = joined.join(" ");
        assert!(text.contains("-S /run/user/1000/ferrox/master.sock"));
        assert!(text.contains("ProxyJump=none"));
        assert!(text.contains("ProxyCommand=none"));
        assert!(text.contains("BatchMode=yes"));
        assert!(text.contains("-s none sftp"));
        assert!(text.contains("-p 9"));
    }
}
