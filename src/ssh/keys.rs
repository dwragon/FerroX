//! Setting up key login: create a key, add it to the server over the running
//! connection and prove that it works before the profile starts to use it.

use super::*;

pub struct KeySetup {
    /// The server, already with `AuthMethod::PrivateKey` and the passphrase.
    pub options: SshConnectOptions,
    /// ControlMaster of the open, authenticated session.
    pub master: PathBuf,
    /// The session goes through a jump host.
    pub jumped: bool,
    /// Make a new key pair at the path of `options.auth`.
    pub create: bool,
    /// The new key is the post-quantum hybrid and not plain Ed25519.
    pub post_quantum: bool,
}

/// The hybrid ML-DSA-44 + Ed25519 signature of OpenSSH 10.6. The experimental
/// one of 10.4 carried an `@openssh.com` suffix and does not count.
const PQ_ALGORITHM: &str = "ssh-mldsa44-ed25519";

/// Which side can use a post-quantum key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqSupport {
    Both,
    NoClient,
    NoServer,
}

fn lists_pq(algorithms: &[u8]) -> bool {
    String::from_utf8_lossy(algorithms)
        .lines()
        .any(|line| line.trim() == PQ_ALGORITHM)
}

/// Blocking: asks the local OpenSSH and, over the running connection, the one
/// installed on the server. The login test after setup has the final word.
pub fn post_quantum_support(master: &Path) -> PqSupport {
    let local = Command::new(ssh_binary()).args(["-Q", "key"]).output();
    if !local.is_ok_and(|out| lists_pq(&out.stdout)) {
        return PqSupport::NoClient;
    }
    match remote_sh(master, "ssh -Q key\n") {
        Ok(out) if lists_pq(&out.stdout) => PqSupport::Both,
        _ => PqSupport::NoServer,
    }
}

/// Private keys in `~/.ssh` that have a `.pub` file next to them, as `~/…`.
pub fn existing_keys() -> Vec<String> {
    let Some(dir) = home_dir().map(|home| home.join(".ssh")) else {
        return Vec::new();
    };
    let mut keys: Vec<String> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let private = name.strip_suffix(".pub")?;
            entry
                .path()
                .with_file_name(private)
                .is_file()
                .then(|| format!("~/.ssh/{private}"))
        })
        .collect();
    keys.sort();
    keys
}

/// A name for a new key file: letters, digits, `-`, `_` and `.` only.
pub fn valid_key_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with(['.', '-'])
        && !name.ends_with(".pub")
        && !matches!(name, "config" | "authorized_keys" | "known_hosts")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Blocking: run from a worker thread.
pub fn set_up(mut setup: KeySetup) -> Result<(), String> {
    let AuthMethod::PrivateKey { path } = &setup.options.auth else {
        return Err("Не выбран ключ.".into());
    };
    let private = expand_tilde(path);
    let dir = make_session_dir().map_err(text)?;
    let secret = setup.options.secret.take().filter(|s| !s.is_empty());
    if setup.create {
        generate(
            &private,
            secret.as_deref(),
            &setup.options,
            setup.post_quantum,
            dir.path(),
        )?;
    }
    let mut public = private.clone().into_os_string();
    public.push(".pub");
    let public = fs::read_to_string(&public)
        .map_err(|err| format!("Не удалось прочитать открытый ключ: {err}"))?;
    install(&setup.master, &install_script(public.trim())?)?;
    verify(&setup, secret, dir.path())
}

fn text(err: anyhow::Error) -> String {
    format!("{err:#}")
}

fn generate(
    private: &Path,
    passphrase: Option<&String>,
    options: &SshConnectOptions,
    post_quantum: bool,
    scratch: &Path,
) -> Result<(), String> {
    if private.exists() {
        return Err("Файл с таким именем уже есть, выберите другое.".into());
    }
    if let Some(parent) = private.parent() {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|err| format!("Не удалось создать {}: {err}", parent.display()))?;
    }
    let mut command = Command::new(ssh_keygen_binary());
    command
        .args(["-q", "-t"])
        .arg(if post_quantum {
            "mldsa44-ed25519"
        } else {
            "ed25519"
        })
        .arg("-C")
        .arg(format!("ferrox {}@{}", options.username, options.host))
        .arg("-f")
        .arg(private)
        .stdin(Stdio::null());
    // The passphrase must not be visible in the process list, so ssh-keygen
    // asks for it (twice) through askpass.
    let (_server, client) = start_askpass(
        scratch.join("keygen.sock"),
        passphrase.map(|p| Zeroizing::new(p.clone())),
    )
    .map_err(text)?;
    match &client {
        Some(askpass) => {
            let exe = std::env::current_exe().map_err(|err| err.to_string())?;
            command
                .env("SSH_ASKPASS", exe)
                .env("SSH_ASKPASS_REQUIRE", "force")
                .env("DISPLAY", "ferrox-askpass:0")
                .env("FERROX_ASKPASS_SOCKET", &askpass.socket)
                .env("FERROX_ASKPASS_TOKEN", &askpass.token);
        }
        None => {
            command.args(["-N", ""]);
        }
    }
    let output = command
        .output()
        .map_err(|err| format!("Не удалось запустить ssh-keygen: {err}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "ssh-keygen: {}",
            display_text(String::from_utf8_lossy(&output.stderr).trim(), 300)
        ))
    }
}

/// Idempotent shell script that adds one line to `authorized_keys`.
fn install_script(public: &str) -> Result<String, String> {
    let known_type = ["ssh-", "ecdsa-", "sk-"]
        .iter()
        .any(|prefix| public.starts_with(prefix));
    if !known_type || public.chars().any(|c| c == '\'' || c.is_control()) {
        return Err("Открытый ключ выглядит неправильно.".into());
    }
    Ok(format!(
        "set -e\numask 077\nmkdir -p \"$HOME/.ssh\"\n\
         f=\"$HOME/.ssh/authorized_keys\"\ntouch \"$f\"\nk='{public}'\n\
         if ! grep -qxF -- \"$k\" \"$f\"; then\n\
         [ -z \"$(tail -c 1 \"$f\")\" ] || echo >> \"$f\"\n\
         printf '%s\\n' \"$k\" >> \"$f\"\nfi\n"
    ))
}

fn install(master: &Path, script: &str) -> Result<(), String> {
    let output = remote_sh(master, script)?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "Сервер не принял ключ: {}",
            display_text(String::from_utf8_lossy(&output.stderr).trim(), 300)
        ))
    }
}

/// Run a script with `sh` on the server, over the running connection.
fn remote_sh(master: &Path, script: &str) -> Result<std::process::Output, String> {
    let mut child = Command::new(ssh_binary())
        .args(["-F", "none", "-S"])
        .arg(master)
        .args(["-o", "BatchMode=yes", "-o", "ControlMaster=no"])
        // Should the master be gone, fail instead of opening a new connection.
        .args(["-o", "ProxyCommand=false", "ferrox-mux.invalid", "sh -s"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("Не удалось запустить ssh: {err}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(script.as_bytes())
            .map_err(|err| format!("Не удалось передать команду: {err}"))?;
    }
    child.wait_with_output().map_err(|err| err.to_string())
}

/// A separate connection that may use nothing but the key.
fn verify(
    setup: &KeySetup,
    secret: Option<Zeroizing<String>>,
    scratch: &Path,
) -> Result<(), String> {
    let options = &setup.options;
    let route = if setup.jumped {
        let jump = setup.master.with_file_name("jump.sock");
        vec![
            jump::proxy_command(&jump, &options.host, options.port).map_err(text)?,
            format!("HostName={}", options.host),
            "CanonicalizeHostname=no".into(),
        ]
    } else if let Some(proxy) = &options.proxy {
        proxy.route(&options.host, options.port)?
    } else {
        Vec::new()
    };
    let (_server, client) =
        start_askpass(scratch.join("verify-askpass.sock"), secret).map_err(text)?;
    jump::open_routed(
        options,
        &scratch.join("verify.sock"),
        client.as_ref(),
        &route,
    )
    .map(drop)
    .map_err(|err| format!("Ключ добавлен на сервер, но вход по нему не прошёл. {err:#}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_final_post_quantum_algorithm_counts() {
        assert!(lists_pq(b"ssh-ed25519\nssh-mldsa44-ed25519\n"));
        assert!(!lists_pq(b"ssh-ed25519\nssh-mldsa44-ed25519@openssh.com\n"));
        assert!(!lists_pq(b"ssh-mldsa44-ed25519-cert\n"));
    }

    #[test]
    fn key_names_stay_inside_the_ssh_directory() {
        assert!(valid_key_name("id_ed25519_server-1"));
        for bad in [
            "",
            "../x",
            "a/b",
            ".hidden",
            "-f",
            "a b",
            "x.pub",
            "known_hosts",
        ] {
            assert!(!valid_key_name(bad), "{bad}");
        }
    }

    #[test]
    fn install_script_refuses_hostile_keys_and_adds_once() {
        assert!(install_script("ssh-ed25519 AAAA'; reboot; '").is_err());
        assert!(install_script("ssh-ed25519 AAAA\nrm -rf x").is_err());
        assert!(install_script("rm -rf x").is_err());

        let home = tempfile::tempdir().unwrap();
        fs::create_dir(home.path().join(".ssh")).unwrap();
        let file = home.path().join(".ssh/authorized_keys");
        // A last line without a newline must not be glued to the new key.
        fs::write(&file, "ssh-rsa OLD").unwrap();
        let script = install_script("ssh-ed25519 AAAA me").unwrap();
        for _ in 0..2 {
            let status = Command::new("sh")
                .args(["-c", &script])
                .env("HOME", home.path())
                .status()
                .unwrap();
            assert!(status.success());
        }
        assert_eq!(
            fs::read_to_string(&file).unwrap(),
            "ssh-rsa OLD\nssh-ed25519 AAAA me\n"
        );
    }
}
