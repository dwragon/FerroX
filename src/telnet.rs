//! Telnet through the system `telnet` client in a tab.
//!
//! The protocol has no encryption at all: the user is warned before connecting.
//! FerroX never asks for or stores a telnet password, it is typed straight into
//! the session.

use std::ffi::OsString;
use std::thread;

use portable_pty::CommandBuilder;

use crate::backend::{command_channel, CommandSender};
use crate::pty::run_pty_command;
use crate::sanitize::display_text;
use crate::terminal::{SessionStatus, SharedTerminal};

pub fn find_client() -> Result<OsString, String> {
    if let Some(path) = std::env::var_os("FERROX_TELNET_BIN").filter(|v| !v.is_empty()) {
        return Ok(path);
    }
    let dirs = std::env::var_os("PATH").unwrap_or_default();
    if std::env::split_paths(&dirs).any(|dir| dir.join("telnet").is_file()) {
        Ok("telnet".into())
    } else {
        Err("Не найден telnet. Установите: sudo apt install telnet.".to_owned())
    }
}

/// `-E`: no escape character, so no byte typed or pasted opens the local
/// `telnet>` prompt (from which a shell can be started). `-K`: never send the
/// local user name. `-8`: pass UTF-8 through.
fn client_args(host: &str, port: u16) -> [String; 5] {
    [
        "-E".into(),
        "-K".into(),
        "-8".into(),
        host.to_owned(),
        port.to_string(),
    ]
}

pub fn spawn(host: String, port: u16, terminal: SharedTerminal) -> Result<CommandSender, String> {
    let client = find_client()?;
    let (tx, rx) = command_channel();
    thread::Builder::new()
        .name("ferrox-telnet".into())
        .spawn(move || {
            let mut command = CommandBuilder::new(client);
            command.args(client_args(&host, port));
            // Telnet option negotiation can hand these to the server.
            for name in ["USER", "LOGNAME", "DISPLAY", "XAUTHORITY"] {
                command.env_remove(name);
            }
            let result = run_pty_command(command, terminal.clone(), rx, true);
            let Ok(mut term) = terminal.lock() else {
                return;
            };
            match result {
                Ok(_) if term.status().is_terminal() => {}
                Ok(exit) => {
                    let reason = if exit.requested_close {
                        "Сессия закрыта."
                    } else {
                        "Соединение завершено."
                    };
                    term.diagnostic(reason);
                    term.set_status(SessionStatus::Closed(reason.to_owned()));
                }
                Err(message) => {
                    term.diagnostic(&message);
                    term.set_status(SessionStatus::Failed(display_text(&message, 240)));
                }
            }
        })
        .map_err(|e| format!("Не удалось создать поток: {e}"))?;
    Ok(tx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_escape_prompt_and_auto_login_are_off() {
        assert_eq!(
            client_args("router", 23),
            ["-E", "-K", "-8", "router", "23"]
        );
    }
}
