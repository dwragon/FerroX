//! How an SSH connection reaches its server: directly, through a SOCKS5 or
//! HTTP proxy, or through a command of the user's choice.
//!
//! Security properties:
//! * For SOCKS5 and HTTP the `ProxyCommand` is FerroX itself (`--proxy`), so no
//!   `nc` or `connect` has to be trusted and every argument is checked.
//! * The server name is resolved by the proxy, not by this computer.
//! * A custom command is run by the shell, exactly as OpenSSH would run it from
//!   ssh_config. Nothing imports it: it only comes from the editor.
//! * A proxy only carries bytes; the host key is still checked strictly.

use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::ExitCode;
use std::time::Duration;

use serde::{Deserialize, Serialize};

const LIMIT: Duration = Duration::from_secs(15);
const MAX_REPLY: usize = 8 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProxyConfig {
    Socks5 { host: String, port: u16 },
    Http { host: String, port: u16 },
    Command { command: String },
}

fn plain_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('-')
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-_:".contains(c))
}

fn quoted(text: &str) -> Result<String, String> {
    if text.chars().any(|c| c == '\'' || c.is_control()) {
        return Err(format!("Недопустимые символы: {text}"));
    }
    Ok(format!("'{text}'"))
}

impl ProxyConfig {
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::Socks5 { host, port } | Self::Http { host, port } => {
                if !plain_host(host) || *port == 0 {
                    return Err("Прокси: укажите адрес без пробелов и порт 1–65535.".into());
                }
            }
            Self::Command { command } => {
                if command.trim().is_empty()
                    || command.len() > 1000
                    || command.chars().any(char::is_control)
                {
                    return Err("ProxyCommand: одна непустая строка до 1000 символов.".into());
                }
            }
        }
        Ok(())
    }

    /// For the host key prompt.
    pub fn label(&self) -> String {
        match self {
            Self::Socks5 { host, port } => format!("прокси SOCKS5 {host}:{port}"),
            Self::Http { host, port } => format!("прокси HTTP {host}:{port}"),
            Self::Command { .. } => "вашу ProxyCommand".into(),
        }
    }

    /// The `-o` value that leads to `host:port` through this proxy.
    pub fn proxy_command(&self, host: &str, port: u16) -> Result<String, String> {
        self.validate()?;
        if !plain_host(host) {
            return Err("Адрес сервера содержит недопустимые символы.".into());
        }
        let (kind, proxy_host, proxy_port) = match self {
            Self::Socks5 { host, port } => ("socks5", host, port),
            Self::Http { host, port } => ("http", host, port),
            Self::Command { command } => return Ok(format!("ProxyCommand={}", command.trim())),
        };
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let exe = exe.to_str().ok_or("Путь к FerroX не является UTF-8.")?;
        let command = format!(
            "{} --proxy {kind} {} {proxy_port} {} {port}",
            quoted(exe)?,
            quoted(proxy_host)?,
            quoted(host)?,
        );
        // OpenSSH expands `%` tokens in ProxyCommand.
        Ok(format!("ProxyCommand={}", command.replace('%', "%%")))
    }

    /// All `-o` settings of a proxied connection. ssh_config must not rewrite
    /// the address, or the host key would be looked up under another name.
    pub fn route(&self, host: &str, port: u16) -> Result<Vec<String>, String> {
        Ok(vec![
            self.proxy_command(host, port)?,
            format!("HostName={host}"),
            "CanonicalizeHostname=no".into(),
        ])
    }
}

fn dial(host: &str, port: u16) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "адрес прокси не найден");
    for address in (host, port).to_socket_addrs()? {
        match TcpStream::connect_timeout(&address, LIMIT) {
            Ok(stream) => return Ok(stream),
            Err(err) => last = err,
        }
    }
    Err(last)
}

fn http_connect(proxy: &str, proxy_port: u16, host: &str, port: u16) -> io::Result<TcpStream> {
    let mut stream = dial(proxy, proxy_port)?;
    stream.set_read_timeout(Some(LIMIT))?;
    let authority = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    // One write: some proxies expect the whole request in the first packet.
    let request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    stream.write_all(request.as_bytes())?;
    // Byte by byte: what follows the headers already belongs to SSH.
    let mut reply = Vec::new();
    let mut byte = [0u8; 1];
    while !reply.ends_with(b"\r\n\r\n") {
        if reply.len() >= MAX_REPLY || stream.read(&mut byte)? == 0 {
            return Err(io::Error::other("прокси не ответил на CONNECT"));
        }
        reply.push(byte[0]);
    }
    let status = String::from_utf8_lossy(&reply);
    let status = status.lines().next().unwrap_or_default();
    if status.split_whitespace().nth(1) != Some("200") {
        let status = crate::sanitize::display_text(status, 100);
        return Err(io::Error::other(format!("прокси отказал: {status}")));
    }
    stream.set_read_timeout(None)?;
    Ok(stream)
}

fn socks_connect(proxy: &str, proxy_port: u16, host: &str, port: u16) -> io::Result<TcpStream> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let stream = runtime.block_on(async {
        tokio::time::timeout(
            LIMIT,
            tokio_socks::tcp::Socks5Stream::connect((proxy, proxy_port), (host, port)),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "прокси не отвечает"))?
        .map_err(io::Error::other)?
        .into_inner()
        .into_std()
    })?;
    stream.set_nonblocking(false)?;
    Ok(stream)
}

/// A plain loop on purpose. `io::copy` uses `splice` between sockets and pipes,
/// which can hold the pipe lock while it waits and freeze ssh on the other end.
fn pump(mut from: impl Read, mut to: impl Write) -> io::Result<()> {
    let mut chunk = [0u8; 16 * 1024];
    loop {
        match from.read(&mut chunk) {
            Ok(0) => return Ok(()),
            Ok(read) => to.write_all(&chunk[..read])?,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
}

fn relay(stream: TcpStream) -> io::Result<()> {
    use std::os::fd::AsFd;
    // Rust buffers stdio, and stdout by lines, which would stall SSH.
    let input = std::fs::File::from(io::stdin().as_fd().try_clone_to_owned()?);
    let output = std::fs::File::from(io::stdout().as_fd().try_clone_to_owned()?);
    let mut upload = stream.try_clone()?;
    std::thread::spawn(move || {
        let _ = pump(input, &mut upload);
        let _ = upload.shutdown(std::net::Shutdown::Write);
    });
    pump(stream, output)
}

/// `ferrox --proxy socks5|http <proxy> <port> <host> <port>`, run by ssh.
pub fn run_helper(args: &[String]) -> ExitCode {
    let [kind, proxy, proxy_port, host, port] = args else {
        return ExitCode::FAILURE;
    };
    let (Ok(proxy_port), Ok(port)) = (proxy_port.parse(), port.parse()) else {
        return ExitCode::FAILURE;
    };
    let connected = match kind.as_str() {
        "socks5" => socks_connect(proxy, proxy_port, host, port),
        "http" => http_connect(proxy, proxy_port, host, port),
        _ => return ExitCode::FAILURE,
    };
    match connected.and_then(relay) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("FerroX, прокси {proxy}:{proxy_port}: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn helper_command_is_quoted_and_checked() {
        let proxy = ProxyConfig::Socks5 {
            host: "127.0.0.1".into(),
            port: 1080,
        };
        let command = proxy.proxy_command("example.org", 22).unwrap();
        assert!(command.ends_with("--proxy socks5 '127.0.0.1' 1080 'example.org' 22"));
        assert!(proxy.proxy_command("a;rm -rf", 22).is_err());
        assert!(proxy.proxy_command("-oProxyCommand=x", 22).is_err());
        let bad = ProxyConfig::Http {
            host: "$(id)".into(),
            port: 1,
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn http_connect_leaves_the_server_bytes_unread_and_checks_the_status() {
        for (reply, accepted) in [
            ("HTTP/1.1 200 OK\r\n\r\nSSH-2.0-x", true),
            ("HTTP/1.1 403 Forbidden\r\n\r\n", false),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = std::thread::spawn(move || {
                let (mut peer, _) = listener.accept().unwrap();
                let mut request = [0u8; 512];
                let read = peer.read(&mut request).unwrap();
                peer.write_all(reply.as_bytes()).unwrap();
                String::from_utf8_lossy(&request[..read]).into_owned()
            });
            let result = http_connect("127.0.0.1", port, "example.org", 22);
            assert!(server
                .join()
                .unwrap()
                .starts_with("CONNECT example.org:22 HTTP/1.1"));
            assert_eq!(result.is_ok(), accepted);
            if let Ok(mut stream) = result {
                let mut banner = [0u8; 9];
                stream.read_exact(&mut banner).unwrap();
                assert_eq!(&banner, b"SSH-2.0-x");
            }
        }
    }
}
