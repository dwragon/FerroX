//! Local shell sessions backed by a real pseudo-terminal.

use std::path::Path;
use std::thread;

use portable_pty::CommandBuilder;

use crate::backend::{command_channel, CommandSender};
use crate::pty::run_pty_command;
use crate::session::expand_tilde;
use crate::terminal::{SessionStatus, SharedTerminal};

#[derive(Debug, Clone)]
pub struct LocalLaunch {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: Option<String>,
}

fn shell_basename(program: &str) -> String {
    Path::new(program)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(program)
        .to_ascii_lowercase()
}

#[cfg(unix)]
fn default_shell() -> String {
    std::env::var("SHELL")
        .ok()
        .filter(|shell| !shell.trim().is_empty())
        .unwrap_or_else(|| {
            if Path::new("/bin/bash").exists() {
                "/bin/bash".into()
            } else {
                "/bin/sh".into()
            }
        })
}

#[cfg(windows)]
fn default_shell() -> String {
    std::env::var("COMSPEC")
        .ok()
        .filter(|shell| !shell.trim().is_empty())
        .unwrap_or_else(|| "cmd.exe".into())
}

/// Resolve a local profile into a program and fixed argument vector.
///
/// The profile never supplies shell syntax: it names an executable and,
/// optionally, a working directory. No command string is passed to `sh -c`.
pub fn resolve_launch(shell: Option<&str>, cwd: Option<&str>) -> LocalLaunch {
    let explicit = shell.map(str::trim).filter(|s| !s.is_empty());
    let program = explicit.map(str::to_owned).unwrap_or_else(default_shell);
    let mut args = Vec::new();
    if explicit.is_none() {
        let base = shell_basename(&program);
        #[cfg(unix)]
        if matches!(
            base.as_str(),
            "bash" | "zsh" | "fish" | "ksh" | "mksh" | "dash" | "sh"
        ) {
            args.push("-l".to_owned());
        }
        #[cfg(windows)]
        if base == "cmd.exe" || base == "cmd" {
            args.push("/Q".to_owned());
        }
    }
    LocalLaunch {
        program,
        args,
        cwd: cwd
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
    }
}

/// Start the default local shell (or the executable named in the profile).
pub fn spawn_local(
    shell: Option<String>,
    cwd: Option<String>,
    terminal: SharedTerminal,
) -> Result<CommandSender, String> {
    let launch = resolve_launch(shell.as_deref(), cwd.as_deref());
    spawn_local_process(launch.program, launch.args, launch.cwd, terminal)
}

pub fn spawn_local_process(
    program: String,
    args: Vec<String>,
    cwd: Option<String>,
    terminal: SharedTerminal,
) -> Result<CommandSender, String> {
    let (tx, rx) = command_channel();
    thread::Builder::new()
        .name("ferrox-local".into())
        .spawn(move || {
            if let Err(err) =
                run_local_worker(&program, &args, cwd.as_deref(), terminal.clone(), rx)
            {
                let message = format!("Не удалось запустить локальную оболочку: {err}");
                if let Ok(mut term) = terminal.lock() {
                    term.diagnostic(&message);
                    term.set_status(SessionStatus::Failed(message));
                }
            }
        })
        .map_err(|err| format!("Не удалось создать поток терминала: {err}"))?;
    Ok(tx)
}

fn run_local_worker(
    program: &str,
    args: &[String],
    cwd: Option<&str>,
    terminal: SharedTerminal,
    commands: crate::backend::CommandReceiver,
) -> Result<(), String> {
    if let Some(dir) = cwd {
        let dir = expand_tilde(dir);
        if !dir.is_dir() {
            return Err(format!(
                "начальный каталог {} не существует или не является каталогом",
                dir.display()
            ));
        }
    }

    let mut cmd = CommandBuilder::new(program);
    for arg in args {
        cmd.arg(arg);
    }
    if let Some(dir) = cwd {
        cmd.cwd(expand_tilde(dir));
    }
    cmd.env("TERM", "xterm-256color");
    cmd.env("COLORTERM", "truecolor");

    let exit = run_pty_command(cmd, terminal.clone(), commands, true)?;
    if let Ok(mut term) = terminal.lock() {
        if term.status().is_terminal() {
            return Ok(());
        }
        if let Some(err) = exit.input_error {
            term.diagnostic(&format!("Ввод в терминал не удался: {err}"));
            term.set_status(SessionStatus::Closed(
                "Оболочка больше не принимает ввод.".into(),
            ));
        } else if exit.requested_close {
            term.set_status(SessionStatus::Closed("Сессия закрыта.".into()));
        } else if let Some(signal) = exit.exit_signal {
            let message = format!("Оболочка завершена сигналом {signal}.");
            term.diagnostic(&message);
            term.set_status(SessionStatus::Closed(message));
        } else {
            let reason = match exit.exit_code {
                Some(0) | None => "Оболочка завершила работу.".to_owned(),
                Some(code) => format!("Оболочка завершила работу (код {code})."),
            };
            term.diagnostic(&reason);
            term.set_status(SessionStatus::Closed(reason));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn invalid_cwd_surfaces_as_failed_status() {
        let term = crate::terminal::TerminalBuffer::shared();
        let tx = spawn_local(
            Some(if cfg!(windows) { "cmd.exe" } else { "/bin/sh" }.into()),
            Some("/definitely/not/a/real/directory".into()),
            std::sync::Arc::clone(&term),
        )
        .unwrap();
        let started = Instant::now();
        loop {
            if term.lock().unwrap().status().is_terminal() {
                break;
            }
            assert!(started.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(matches!(
            term.lock().unwrap().status(),
            SessionStatus::Failed(_)
        ));
        drop(tx);
    }

    #[test]
    fn launch_never_adds_shell_flags_to_an_explicit_program() {
        let launch = resolve_launch(Some("my-shell"), None);
        assert_eq!(launch.program, "my-shell");
        assert!(launch.args.is_empty());
    }
}
