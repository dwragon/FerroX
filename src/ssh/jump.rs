//! Connecting through a jump host.
//!
//! `ProxyJump` is not used: the ssh it starts for the jump host does not
//! inherit FerroX's strict options and cannot be given a password safely.
//! Instead FerroX opens its own ControlMaster to the jump host, with the same
//! options and host-key check as a direct connection, and the target ssh uses
//! `-W` over that socket as its `ProxyCommand`. No local port is opened.
//!
//! The jump host only forwards the encrypted stream. It could still present a
//! false key on the *first* connection to the target, which is why the
//! fingerprint is shown to the user before anything is recorded.

use std::sync::Mutex;
use std::time::Instant;

use portable_pty::{native_pty_system, Child, MasterPty, PtySize};

use super::*;

const CONNECT_LIMIT: Duration = Duration::from_secs(45);
const PROBE_LIMIT: Duration = Duration::from_secs(30);

/// The running connection to the jump host.
///
/// It lives in a PTY so that the kernel hangs it up even if FerroX is killed.
pub(super) struct JumpLink {
    child: Box<dyn Child + Send + Sync>,
    _master: Box<dyn MasterPty + Send>,
}

impl Drop for JumpLink {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn master_args(
    options: &SshConnectOptions,
    socket: &Path,
    can_answer: bool,
    route: &[String],
) -> Result<Vec<OsString>> {
    let mut settings = common_security_options(options, true)?;
    if !can_answer {
        // There is nobody to answer a prompt on this hidden terminal.
        settings.retain(|setting| setting != "BatchMode=no");
        settings.push("BatchMode=yes".into());
    }
    let mut args: Vec<OsString> = Vec::new();
    for setting in route.iter().cloned().chain(settings) {
        args.push("-o".into());
        args.push(setting.into());
    }
    if let AuthMethod::PrivateKey { path } = &options.auth {
        args.push("-i".into());
        args.push(expand_tilde(path).into_os_string());
    }
    for flag in ["-M", "-N", "-T", "-S"] {
        args.push(flag.into());
    }
    args.push(socket.as_os_str().to_owned());
    args.push("-p".into());
    args.push(options.port.to_string().into());
    args.push("-l".into());
    args.push(options.username.clone().into());
    args.push(options.host.clone().into());
    Ok(args)
}

/// Log in to the jump host and wait until its control socket accepts clients.
pub(super) fn open(
    options: &SshConnectOptions,
    socket: &Path,
    askpass: Option<&AskpassSocket>,
) -> Result<JumpLink> {
    let route = match &options.proxy {
        Some(proxy) => proxy
            .route(&options.host, options.port)
            .map_err(|e| anyhow!(e))?,
        None => Vec::new(),
    };
    open_routed(options, socket, askpass, &route)
}

/// As `open`, with `-o` settings that lead to the server another way.
pub(super) fn open_routed(
    options: &SshConnectOptions,
    socket: &Path,
    askpass: Option<&AskpassSocket>,
    route: &[String],
) -> Result<JumpLink> {
    let pair = native_pty_system()
        .openpty(PtySize {
            rows: 24,
            cols: 200,
            pixel_width: 0,
            pixel_height: 0,
        })
        .context("Не удалось открыть PTY для промежуточного сервера.")?;
    let mut command = CommandBuilder::new(ssh_binary());
    command.args(master_args(options, socket, askpass.is_some(), route)?);
    apply_askpass_env(&mut command, askpass)?;
    let mut reader = pair
        .master
        .try_clone_reader()
        .context("Не удалось читать вывод ssh.")?;
    let child = pair
        .slave
        .spawn_command(command)
        .context("Не удалось запустить ssh для промежуточного сервера.")?;
    drop(pair.slave);
    let mut link = JumpLink {
        child,
        _master: pair.master,
    };

    // The output is drained all the time; its tail explains a failure.
    let output = Arc::new(Mutex::new(Vec::<u8>::new()));
    let sink = Arc::clone(&output);
    thread::spawn(move || {
        let mut chunk = [0u8; 1024];
        while let Ok(read @ 1..) = reader.read(&mut chunk) {
            if let Ok(mut buffer) = sink.lock() {
                buffer.extend_from_slice(&chunk[..read]);
                let excess = buffer.len().saturating_sub(4096);
                buffer.drain(..excess);
            }
        }
    });

    let started = Instant::now();
    loop {
        if control_socket_ready(socket) {
            return Ok(link);
        }
        let exited = !matches!(link.child.try_wait(), Ok(None));
        if exited || started.elapsed() > CONNECT_LIMIT {
            thread::sleep(Duration::from_millis(100));
            let text = output
                .lock()
                .map(|buffer| String::from_utf8_lossy(&buffer).trim().to_owned())
                .unwrap_or_default();
            bail!(
                "Не удалось подключиться к {}:{}. {}",
                options.host,
                options.port,
                display_text(&text, 400)
            );
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// The command is run by a shell, so only plain host names are accepted.
fn is_plain_host(host: &str) -> bool {
    !host.is_empty()
        && !host.starts_with('-')
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
}

fn shell_quoted(text: &str) -> Result<String> {
    if text.chars().any(|c| c == '\'' || c.is_control()) {
        bail!("Путь «{}» содержит недопустимые символы.", text);
    }
    Ok(format!("'{text}'"))
}

/// `ProxyCommand` that sends the target connection through the jump master.
pub(super) fn proxy_command(socket: &Path, host: &str, port: u16) -> Result<String> {
    if !is_plain_host(host) {
        bail!("Адрес за промежуточным сервером содержит недопустимые символы.");
    }
    let ssh = ssh_binary();
    let ssh = ssh
        .to_str()
        .ok_or_else(|| anyhow!("Путь к ssh не является UTF-8."))?;
    let socket = socket
        .to_str()
        .ok_or_else(|| anyhow!("Путь к сокету не является UTF-8."))?;
    // `-F none` keeps ssh_config out; the destination name is never resolved
    // because the connection already exists behind the socket.
    let command = format!(
        "{} -F none -o BatchMode=yes -S {} -W {} ferrox-jump.invalid",
        shell_quoted(ssh)?,
        shell_quoted(socket)?,
        shell_quoted(&format!("[{host}]:{port}"))?,
    );
    // OpenSSH expands `%` tokens in ProxyCommand.
    Ok(format!("ProxyCommand={}", command.replace('%', "%%")))
}

fn probe_args(options: &SshConnectOptions, proxy: &str, record: &Path) -> Result<Vec<OsString>> {
    let settings = [
        proxy.to_owned(),
        format!("UserKnownHostsFile={}", path_for_option(record)?),
        "GlobalKnownHostsFile=/dev/null".into(),
        // Only this throw-away file accepts a new key.
        "StrictHostKeyChecking=accept-new".into(),
        "HashKnownHosts=no".into(),
        "CheckHostIP=no".into(),
        "UpdateHostKeys=no".into(),
        "BatchMode=yes".into(),
        "IdentityAgent=none".into(),
        "PubkeyAuthentication=no".into(),
        "PasswordAuthentication=no".into(),
        "KbdInteractiveAuthentication=no".into(),
        "GSSAPIAuthentication=no".into(),
        "HostbasedAuthentication=no".into(),
        "ConnectTimeout=15".into(),
    ];
    let mut args: Vec<OsString> = vec!["-F".into(), "none".into(), "-T".into()];
    for setting in settings {
        args.push("-o".into());
        args.push(setting.into());
    }
    args.push("-p".into());
    args.push(options.port.to_string().into());
    args.push("-l".into());
    args.push(options.username.clone().into());
    args.push(options.host.clone().into());
    args.push("true".into());
    Ok(args)
}

/// Read the host key of a server that only the jump host can reach. `ssh`
/// records the key and then fails to log in, since no method is allowed.
fn probe_host_key(
    options: &SshConnectOptions,
    proxy: &str,
    scratch: &Path,
) -> Result<Vec<ScannedKey>> {
    let record = scratch.join("probe_known_hosts");
    let mut child = Command::new(ssh_binary())
        .args(probe_args(options, proxy, &record)?)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("Не удалось запустить ssh для проверки ключа.")?;
    let started = Instant::now();
    while child.try_wait()?.is_none() {
        if started.elapsed() > PROBE_LIMIT {
            let _ = child.kill();
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let output = child.wait_with_output()?;
    let text = fs::read_to_string(&record).unwrap_or_default();
    let _ = fs::remove_file(&record);

    let mut keys = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [_, key_type, base64] = fields.as_slice() else {
            continue;
        };
        if !is_valid_key_type(key_type) || !is_valid_key_base64(base64) {
            continue;
        }
        keys.push(ScannedKey {
            key_type: (*key_type).to_owned(),
            base64: (*base64).to_owned(),
            candidate: fingerprint_of_public_key(key_type, base64)?,
        });
    }
    if keys.is_empty() {
        bail!(
            "Не удалось получить ключ {}:{} через промежуточный сервер. {}",
            options.host,
            options.port,
            display_text(String::from_utf8_lossy(&output.stderr).trim(), 300)
        );
    }
    Ok(keys)
}

/// The same consent step as for a direct connection.
pub(super) fn trust_target(
    options: &SshConnectOptions,
    proxy: &str,
    via: &str,
    scratch: &Path,
    events: &EventSender,
    tab_id: u64,
) -> Result<()> {
    verify_known_hosts_permissions(&options.known_hosts)?;
    if host_key_present(&options.known_hosts, &options.host, options.port)? {
        return Ok(());
    }
    let keys = probe_host_key(options, proxy, scratch)?;
    confirm_and_record(options, Some(via.to_owned()), &keys, events, tab_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_command_cannot_be_injected() {
        let socket = Path::new("/run/user/1000/ferrox-ssh-a/jump.sock");
        let command = proxy_command(socket, "10.0.0.5", 22).unwrap();
        assert!(command.starts_with("ProxyCommand='ssh' -F none "));
        assert!(command.contains("-S '/run/user/1000/ferrox-ssh-a/jump.sock'"));
        assert!(command.contains("-W '[10.0.0.5]:22'"));
        for hostile in ["a;reboot", "a'b", "$(id)", "-oX", "a b", "a%h", ""] {
            assert!(proxy_command(socket, hostile, 22).is_err(), "{hostile}");
        }
        assert!(proxy_command(Path::new("/tmp/a'b"), "host", 22).is_err());
        let percent = proxy_command(Path::new("/tmp/100%/s"), "host", 22).unwrap();
        assert!(percent.contains("/tmp/100%%/s"));
    }

    #[test]
    fn jump_master_is_as_strict_as_a_direct_session() {
        let options = SshConnectOptions {
            proxy: None,
            host: "bastion".into(),
            port: 22,
            username: "alice".into(),
            auth: AuthMethod::Agent,
            secret: None,
            known_hosts: PathBuf::from("/tmp/known_hosts"),
            jump: None,
            x11: X11Mode::Off,
        };
        let text = master_args(&options, Path::new("/tmp/j.sock"), false, &[])
            .unwrap()
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(" ");
        assert!(text.contains("StrictHostKeyChecking=yes"));
        assert!(text.contains("BatchMode=yes"));
        assert!(text.contains("ForwardAgent=no"));
        assert!(!text.contains("BatchMode=no"));
    }
}
