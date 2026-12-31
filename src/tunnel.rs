//! Local port forwarding added to and removed from a live SSH session.
//!
//! FerroX does not move any bytes itself: it asks the OpenSSH ControlMaster of
//! the tab (`ssh -O forward` / `-O cancel`). The listener is always bound to
//! 127.0.0.1, so a tunnel is never exposed to the local network.

use std::ffi::OsString;
use std::path::Path;
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

use crate::sanitize::display_text;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelKind {
    #[default]
    Local,
    /// SOCKS proxy (`-D`): the destination is chosen by the client program.
    Socks,
    /// Reverse forward (`-R`): the server listens, this computer connects on.
    Remote,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelSpec {
    #[serde(default)]
    pub kind: TunnelKind,
    pub local_port: u16,
    /// Destination as seen from the SSH server (unused for SOCKS).
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub remote_port: u16,
}

impl TunnelSpec {
    pub fn parse(local_port: &str, host: &str, remote_port: &str) -> Result<Self, String> {
        let port = |text: &str| {
            text.trim()
                .parse::<u16>()
                .ok()
                .filter(|port| *port != 0)
                .ok_or_else(|| "Порт — это число от 1 до 65535.".to_owned())
        };
        let host = host.trim();
        if host.is_empty()
            || host.len() > 253
            || host.starts_with('-')
            || !host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || ".-_:".contains(c))
        {
            return Err("Укажите имя или IP-адрес узла без пробелов.".into());
        }
        Ok(Self {
            kind: TunnelKind::Local,
            local_port: port(local_port)?,
            host: host.to_owned(),
            remote_port: port(remote_port)?,
        })
    }

    pub fn socks(local_port: &str) -> Result<Self, String> {
        let port = Self::parse(local_port, "localhost", "1")?.local_port;
        Ok(Self {
            kind: TunnelKind::Socks,
            local_port: port,
            host: String::new(),
            remote_port: 0,
        })
    }

    /// The server listens on `remote_port`; connections go to `host:local_port`
    /// as seen from this computer.
    pub fn remote(remote_port: &str, host: &str, local_port: &str) -> Result<Self, String> {
        Ok(Self {
            kind: TunnelKind::Remote,
            ..Self::parse(local_port, host, remote_port)?
        })
    }

    /// Two tunnels that would fight for the same listening port.
    pub fn same_listener(&self, other: &Self) -> bool {
        match (self.kind, other.kind) {
            (TunnelKind::Remote, TunnelKind::Remote) => self.remote_port == other.remote_port,
            (TunnelKind::Remote, _) | (_, TunnelKind::Remote) => false,
            _ => self.local_port == other.local_port,
        }
    }

    /// Re-check a specification that was read from disk.
    pub fn validate(&self) -> Result<(), String> {
        let local = self.local_port.to_string();
        match self.kind {
            TunnelKind::Local => {
                Self::parse(&local, &self.host, &self.remote_port.to_string()).map(drop)
            }
            TunnelKind::Socks => Self::socks(&local).map(drop),
            TunnelKind::Remote => {
                Self::remote(&self.remote_port.to_string(), &self.host, &local).map(drop)
            }
        }
    }

    pub fn destination(&self) -> String {
        match self.kind {
            TunnelKind::Local => format!("{}:{}", self.host, self.remote_port),
            TunnelKind::Remote => format!("{}:{}", self.host, self.local_port),
            TunnelKind::Socks => "SOCKS5-прокси через сервер".into(),
        }
    }

    fn forward_argument(&self) -> String {
        if self.kind == TunnelKind::Socks {
            return format!("127.0.0.1:{}", self.local_port);
        }
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let (listen, target) = match self.kind {
            TunnelKind::Remote => (self.remote_port, self.local_port),
            _ => (self.local_port, self.remote_port),
        };
        format!("127.0.0.1:{listen}:{host}:{target}")
    }
}

fn control_args(socket: &Path, spec: &TunnelSpec, add: bool) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec!["-F".into(), "none".into(), "-S".into()];
    args.push(socket.as_os_str().to_owned());
    args.extend(["-o", "BatchMode=yes", "-O"].map(OsString::from));
    args.push(if add { "forward" } else { "cancel" }.into());
    args.push(match spec.kind {
        TunnelKind::Local => "-L".into(),
        TunnelKind::Socks => "-D".into(),
        TunnelKind::Remote => "-R".into(),
    });
    args.push(spec.forward_argument().into());
    // The destination is unused with a control command but must be present.
    args.push("none".into());
    args
}

/// A reverse forward: the server listens on its own loopback and connections
/// come to `local_port` of this computer.
fn remote_args(socket: &Path, remote_port: u16, local_port: u16, add: bool) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec!["-F".into(), "none".into(), "-S".into()];
    args.push(socket.as_os_str().to_owned());
    args.extend(["-o", "BatchMode=yes", "-O"].map(OsString::from));
    args.push(if add { "forward" } else { "cancel" }.into());
    args.push("-R".into());
    args.push(format!("127.0.0.1:{remote_port}:127.0.0.1:{local_port}").into());
    args.push("none".into());
    args
}

/// Blocking: run from a worker thread.
pub fn apply(ssh: &OsString, socket: &Path, spec: &TunnelSpec, add: bool) -> Result<(), String> {
    run(ssh, control_args(socket, spec, add))
}

/// Blocking: publish `local_port` on a free port of the server and return it.
pub fn publish(ssh: &OsString, socket: &Path, local_port: u16) -> Result<u16, String> {
    let mut error = String::new();
    // The port may be taken on the server, so try a few random ones.
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |time| time.subsec_nanos());
    for attempt in 0..5u32 {
        let port = 20000 + (seed.wrapping_add(attempt * 7919) % 40000) as u16;
        match run(ssh, remote_args(socket, port, local_port, true)) {
            Ok(()) => return Ok(port),
            Err(message) => error = message,
        }
    }
    Err(error)
}

/// Blocking: close what `publish` opened.
pub fn unpublish(
    ssh: &OsString,
    socket: &Path,
    remote_port: u16,
    local_port: u16,
) -> Result<(), String> {
    run(ssh, remote_args(socket, remote_port, local_port, false))
}

fn run(ssh: &OsString, args: Vec<OsString>) -> Result<(), String> {
    let output = Command::new(ssh)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|err| format!("Не удалось запустить ssh: {err}"))?;
    if output.status.success() {
        Ok(())
    } else {
        let detail = String::from_utf8_lossy(&output.stderr);
        Err(display_text(detail.trim(), 300))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tunnels_always_listen_on_loopback_only() {
        let spec = TunnelSpec::parse("8080", "db.internal", "5432").unwrap();
        assert_eq!(spec.forward_argument(), "127.0.0.1:8080:db.internal:5432");
        let spec = TunnelSpec::parse("8080", "::1", "80").unwrap();
        assert_eq!(spec.forward_argument(), "127.0.0.1:8080:[::1]:80");
    }

    #[test]
    fn reverse_forward_stays_on_loopback_on_both_ends() {
        let args = remote_args(Path::new("/s"), 40000, 5000, true);
        assert!(args.contains(&"127.0.0.1:40000:127.0.0.1:5000".into()));
    }

    #[test]
    fn a_reverse_tunnel_listens_on_the_server_loopback() {
        let spec = TunnelSpec::remote("9000", "localhost", "3000").unwrap();
        assert_eq!(spec.forward_argument(), "127.0.0.1:9000:localhost:3000");
        let args = control_args(Path::new("/s"), &spec, true);
        assert!(args.contains(&"-R".into()));
        let local = TunnelSpec::parse("3000", "a", "1").unwrap();
        assert!(!spec.same_listener(&local));
        assert!(TunnelSpec::remote("9000", "-x", "1").is_err());
    }

    #[test]
    fn socks_listens_on_loopback_only() {
        let spec = TunnelSpec::socks("1080").unwrap();
        assert_eq!(spec.forward_argument(), "127.0.0.1:1080");
        assert!(spec.validate().is_ok());
        assert!(TunnelSpec::socks("0").is_err());
    }

    #[test]
    fn tunnel_input_is_validated() {
        for (local, host, remote) in [
            ("0", "a", "1"),
            ("70000", "a", "1"),
            ("1", "", "1"),
            ("1", "-oProxyCommand=x", "1"),
            ("1", "a b", "1"),
            ("1", "a/b", "1"),
            ("1", "a", "x"),
        ] {
            assert!(TunnelSpec::parse(local, host, remote).is_err(), "{host:?}");
        }
    }
}
