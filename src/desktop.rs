//! RDP and VNC through the established clients (FreeRDP, TigerVNC).
//!
//! FerroX starts the client in a tab, so its messages and questions (server
//! certificate, user name, password) appear in that terminal or in the client's
//! own window. FerroX never sees or stores these passwords, and no option that
//! accepts an unknown certificate is ever passed.

use std::ffi::OsString;
use std::thread;

use portable_pty::CommandBuilder;

use crate::backend::{command_channel, CommandSender, EventSender, WorkerEvent};
use crate::pty::run_pty_command;
use crate::sanitize::display_text;
use crate::session::{Desktop, DesktopKind};
use crate::ssh::{open_gateway, SshConnectOptions};
use crate::terminal::{SessionStatus, SharedTerminal};

fn candidates(kind: DesktopKind) -> (&'static str, &'static [&'static str]) {
    match kind {
        DesktopKind::Rdp => ("FERROX_RDP_BIN", &["xfreerdp3", "xfreerdp"]),
        DesktopKind::Vnc => ("FERROX_VNC_BIN", &["vncviewer", "xtigervncviewer"]),
    }
}

pub fn find_client(kind: DesktopKind) -> Result<OsString, String> {
    let (variable, names) = candidates(kind);
    if let Some(path) = std::env::var_os(variable).filter(|v| !v.is_empty()) {
        return Ok(path);
    }
    let dirs = std::env::var_os("PATH").unwrap_or_default();
    names
        .iter()
        .find(|name| std::env::split_paths(&dirs).any(|dir| dir.join(name).is_file()))
        .map(OsString::from)
        .ok_or_else(|| match kind {
            DesktopKind::Rdp => {
                "Не найден FreeRDP. Установите: sudo apt install freerdp3-x11 (или freerdp2-x11)."
                    .to_owned()
            }
            DesktopKind::Vnc => {
                "Не найден VNC-клиент. Установите: sudo apt install tigervnc-viewer.".to_owned()
            }
        })
}

/// One argument per value: nothing here is ever read by a shell.
pub fn client_args(desktop: &Desktop, host: &str, port: u16) -> Vec<String> {
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    match desktop.kind {
        DesktopKind::Rdp => {
            let mut args = vec![format!("/v:{host}:{port}")];
            if !desktop.username.is_empty() {
                args.push(format!("/u:{}", desktop.username));
            }
            if !desktop.domain.is_empty() {
                args.push(format!("/d:{}", desktop.domain));
            }
            args.push(if desktop.clipboard {
                "+clipboard".into()
            } else {
                "-clipboard".into()
            });
            args.push("/dynamic-resolution".into());
            args
        }
        // Two colons mean a TCP port rather than a display number.
        DesktopKind::Vnc => vec![format!("{host}::{port}")],
    }
}

/// Start the client, first opening the SSH tunnel if a gateway is given.
pub fn spawn(
    desktop: Desktop,
    gateway: Option<SshConnectOptions>,
    terminal: SharedTerminal,
    tab_id: u64,
    events: EventSender,
) -> Result<CommandSender, String> {
    let client = find_client(desktop.kind)?;
    let (tx, rx) = command_channel();
    thread::Builder::new()
        .name("ferrox-desktop".into())
        .spawn(move || {
            let result = (|| -> Result<(), String> {
                let gateway = match gateway {
                    Some(hop) => {
                        note(&terminal, "Открываю SSH-туннель…");
                        let gateway =
                            open_gateway(hop, &desktop.host, desktop.port, &events, tab_id)
                                .map_err(|e| format!("{e:#}"))?;
                        let _ = events.send(WorkerEvent::GatewayReady { tab_id });
                        Some(gateway)
                    }
                    None => None,
                };
                let (host, port) = match &gateway {
                    Some(gateway) => ("127.0.0.1", gateway.local_port),
                    None => (desktop.host.as_str(), desktop.port),
                };
                let mut command = CommandBuilder::new(client);
                command.args(client_args(&desktop, host, port));
                let exit = run_pty_command(command, terminal.clone(), rx, true)?;
                let reason = match exit.exit_code {
                    _ if exit.requested_close => "Сессия закрыта.".to_owned(),
                    Some(0) | None => "Клиент завершил работу.".to_owned(),
                    Some(code) => format!("Клиент завершил работу (код {code})."),
                };
                if let Ok(mut term) = terminal.lock() {
                    if !term.status().is_terminal() {
                        term.diagnostic(&reason);
                        term.set_status(SessionStatus::Closed(reason));
                    }
                }
                Ok(())
            })();
            if let Err(message) = result {
                if let Ok(mut term) = terminal.lock() {
                    term.diagnostic(&message);
                    term.set_status(SessionStatus::Failed(display_text(&message, 240)));
                }
            }
        })
        .map_err(|e| format!("Не удалось создать поток: {e}"))?;
    Ok(tx)
}

fn note(terminal: &SharedTerminal, text: &str) {
    if let Ok(mut term) = terminal.lock() {
        term.diagnostic(text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn desktop(kind: DesktopKind) -> Desktop {
        Desktop {
            kind,
            host: "srv".into(),
            port: kind.default_port(),
            username: "ann".into(),
            domain: String::new(),
            clipboard: false,
        }
    }

    #[test]
    fn rdp_arguments_carry_no_password_and_no_certificate_bypass() {
        let args = client_args(&desktop(DesktopKind::Rdp), "srv", 3389);
        assert_eq!(args[..3], ["/v:srv:3389", "/u:ann", "-clipboard"]);
        assert!(args
            .iter()
            .all(|a| !a.starts_with("/p:") && !a.starts_with("/cert")));
    }

    #[test]
    fn vnc_uses_an_explicit_port_and_brackets_ipv6() {
        let spec = desktop(DesktopKind::Vnc);
        assert_eq!(client_args(&spec, "srv", 5901), ["srv::5901"]);
        assert_eq!(client_args(&spec, "::1", 5900), ["[::1]::5900"]);
    }
}
