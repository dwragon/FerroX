//! Optional password storage in the desktop keyring (Secret Service: GNOME
//! Keyring, KWallet, KeePassXC) through libsecret's `secret-tool`.
//!
//! The secret only travels over stdin/stdout of that tool, never on a command
//! line or through a file of FerroX. An entry is tied to the exact server, so
//! editing a profile to point elsewhere never sends the old password there.

use std::ffi::OsString;
use std::io::{Read, Write};
use std::process::{Command, Stdio};

use zeroize::Zeroizing;

use crate::session::AuthMethod;

fn tool() -> OsString {
    std::env::var_os("FERROX_SECRET_TOOL")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| OsString::from("secret-tool"))
}

pub fn available() -> bool {
    let tool = tool();
    let path = std::path::Path::new(&tool);
    if path.components().count() > 1 {
        return path.is_file();
    }
    std::env::var_os("PATH")
        .is_some_and(|dirs| std::env::split_paths(&dirs).any(|d| d.join(path).is_file()))
}

/// What a stored secret belongs to. `None` for agent authentication.
pub fn target(auth: &AuthMethod, username: &str, host: &str, port: u16) -> Option<String> {
    let kind = match auth {
        AuthMethod::Password => "password".to_owned(),
        AuthMethod::PrivateKey { path } => format!("key:{path}"),
        AuthMethod::Agent => return None,
    };
    Some(format!("{kind} {username}@{host}:{port}"))
}

fn command(args: &[&str]) -> Command {
    let mut command = Command::new(tool());
    command.args(args).stderr(Stdio::piped());
    command
}

fn failure(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    let text = crate::sanitize::display_text(text.trim(), 200);
    format!("Связка ключей недоступна: {text}")
}

/// Blocking (the keyring may ask to be unlocked): call from a worker thread.
pub fn store(target: &str, secret: &str) -> Result<(), String> {
    let label = format!("--label=FerroX: {target}");
    let mut child = command(&["store", &label, "application", "ferrox", "target", target])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .map_err(|e| format!("Не удалось запустить secret-tool: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(secret.as_bytes())
            .map_err(|e| format!("Не удалось передать пароль в связку ключей: {e}"))?;
    }
    let output = child.wait_with_output().map_err(|e| e.to_string())?;
    if output.status.success() {
        Ok(())
    } else {
        Err(failure(&output.stderr))
    }
}

/// Blocking. `None` when there is no entry or the keyring cannot be read.
pub fn lookup(target: &str) -> Option<Zeroizing<String>> {
    let mut child = command(&["lookup", "application", "ferrox", "target", target])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(4096));
    child
        .stdout
        .take()?
        .take(4096)
        .read_to_end(&mut bytes)
        .ok()?;
    if !child.wait().ok()?.success() {
        return None;
    }
    let text = std::str::from_utf8(&bytes).ok()?;
    let text = text.strip_suffix('\n').unwrap_or(text);
    (!text.is_empty()).then(|| Zeroizing::new(text.to_owned()))
}

/// Blocking. Removes one entry, or every FerroX entry for `None`.
pub fn clear(target: Option<&str>) -> Result<(), String> {
    let mut args = vec!["clear", "application", "ferrox"];
    if let Some(target) = target {
        args.extend(["target", target]);
    }
    let output = command(&args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("Не удалось запустить secret-tool: {e}"))?;
    // Exit code 1 with no message only means there was nothing to remove.
    if output.status.success() || output.stderr.is_empty() {
        Ok(())
    } else {
        Err(failure(&output.stderr))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_are_tied_to_the_exact_server_and_method() {
        let password = target(&AuthMethod::Password, "root", "a", 22).unwrap();
        assert_ne!(
            password,
            target(&AuthMethod::Password, "root", "b", 22).unwrap()
        );
        assert_ne!(
            password,
            target(&AuthMethod::Password, "root", "a", 23).unwrap()
        );
        let key = AuthMethod::PrivateKey { path: "k".into() };
        assert_ne!(password, target(&key, "root", "a", 22).unwrap());
        assert_eq!(target(&AuthMethod::Agent, "root", "a", 22), None);
    }
}
