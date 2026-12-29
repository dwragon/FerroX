//! Shared PTY runner for local shells and the system OpenSSH client.

use std::io::{Read, Write};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use portable_pty::{native_pty_system, CommandBuilder, PtySize};

use crate::backend::{BackendCommand, CommandReceiver};
use crate::terminal::{SessionStatus, SharedTerminal, INITIAL_COLS, INITIAL_ROWS};

#[derive(Debug)]
pub struct PtyExit {
    pub requested_close: bool,
    /// The remote shell ended while the SSH process stayed alive.
    pub shell_ended: bool,
    pub exit_code: Option<u32>,
    pub exit_signal: Option<String>,
    pub input_error: Option<String>,
}

/// Notices that a raw-mode terminal went back to line mode and stayed there.
#[derive(Default)]
struct ShellWatch {
    was_raw: bool,
    cooked_since: Option<Instant>,
}

impl ShellWatch {
    #[cfg(target_os = "linux")]
    fn ended(&mut self, master: &dyn portable_pty::MasterPty) -> bool {
        use nix::sys::termios::LocalFlags;

        let Some(termios) = master.get_termios() else {
            return false;
        };
        let raw = !termios.local_flags.contains(LocalFlags::ICANON);
        self.observe(raw, Instant::now())
    }

    fn observe(&mut self, raw: bool, now: Instant) -> bool {
        if raw {
            self.was_raw = true;
            self.cooked_since = None;
            return false;
        }
        // A normal exit of ssh also restores the mode; the delay lets the
        // process finish by itself and report its real exit code.
        self.was_raw
            && now.duration_since(*self.cooked_since.get_or_insert(now))
                >= Duration::from_millis(500)
    }
}

/// Run a prepared program in a real PTY. Input and resize commands are
/// serviced on this thread; a separate thread feeds output into Alacritty's
/// parser under the shared terminal lock.
///
/// `mark_connected` is true for local shells. SSH keeps the "connecting"
/// status until its worker observes an authenticated ControlMaster socket.
pub fn run_pty_command(
    command: CommandBuilder,
    terminal: SharedTerminal,
    mut commands: CommandReceiver,
    mark_connected: bool,
) -> Result<PtyExit, String> {
    let pty_system = native_pty_system();
    let pair = pty_system
        .openpty(PtySize {
            rows: INITIAL_ROWS,
            cols: INITIAL_COLS,
            pixel_width: 0,
            pixel_height: 0,
        })
        .map_err(|err| format!("не удалось открыть PTY: {err}"))?;

    let mut child = pair
        .slave
        .spawn_command(command)
        .map_err(|err| format!("не удалось запустить процесс: {err}"))?;
    drop(pair.slave);

    let master = pair.master;
    let mut reader = master
        .try_clone_reader()
        .map_err(|err| format!("не удалось читать PTY: {err}"))?;
    let mut writer = master
        .take_writer()
        .map_err(|err| format!("не удалось писать в PTY: {err}"))?;

    if mark_connected {
        if let Ok(mut term) = terminal.lock() {
            term.set_status(SessionStatus::Connected);
        }
    }

    let reader_terminal = Arc::clone(&terminal);
    let reader_thread = thread::Builder::new()
        .name("ferrox-pty-reader".into())
        .spawn(move || {
            let mut buffer = [0u8; 64 * 1024];
            loop {
                match reader.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(read) => {
                        if let Ok(mut term) = reader_terminal.lock() {
                            term.process(&buffer[..read]);
                        }
                    }
                    Err(_) => break,
                }
            }
        })
        .map_err(|err| format!("не удалось запустить поток чтения PTY: {err}"))?;

    let mut requested_close = false;
    let mut shell_watch = ShellWatch::default();
    let mut shell_ended = false;
    let mut exit_code = None;
    let mut exit_signal = None;
    let mut input_error = None;
    let mut killed = false;
    let mut exited = false;

    loop {
        // Terminal queries (DSR/DA/etc.) are answered by the VTE engine.
        // Forward those replies to whatever process is attached to this PTY:
        // local shells, full-screen programs, or the OpenSSH client itself.
        let replies = terminal
            .lock()
            .map(|mut term| term.take_replies())
            .unwrap_or_default();
        for reply in replies {
            if writer
                .write_all(&reply)
                .and_then(|_| writer.flush())
                .is_err()
            {
                break;
            }
        }

        let mut close_now = false;
        loop {
            match commands.try_recv() {
                Ok(BackendCommand::Input(data)) => {
                    if let Err(err) = writer.write_all(&data).and_then(|_| writer.flush()) {
                        input_error = Some(err.to_string());
                        close_now = true;
                        break;
                    }
                }
                Ok(BackendCommand::Resize { rows, cols }) => {
                    let _ = master.resize(PtySize {
                        rows,
                        cols,
                        pixel_width: 0,
                        pixel_height: 0,
                    });
                }
                Ok(BackendCommand::Dtr(_) | BackendCommand::Rts(_) | BackendCommand::Break) => {}
                Ok(BackendCommand::Close) => {
                    requested_close = true;
                    close_now = true;
                    break;
                }
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => break,
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                    requested_close = true;
                    close_now = true;
                    break;
                }
            }
        }

        match child.try_wait() {
            Ok(Some(status)) => {
                exit_code = Some(status.exit_code());
                exit_signal = status.signal().map(str::to_owned);
                exited = true;
                break;
            }
            Ok(None) => {}
            Err(err) => {
                input_error = Some(format!("не удалось получить статус процесса: {err}"));
                close_now = true;
            }
        }

        // Only for SSH (local shells exit on their own). The SSH process is
        // also the ControlMaster, so after `exit` it stays alive as long as
        // SFTP uses the connection; it does restore the terminal mode, though.
        #[cfg(target_os = "linux")]
        if !mark_connected && !killed && shell_watch.ended(master.as_ref()) {
            shell_ended = true;
            close_now = true;
        }

        if close_now && !killed {
            let _ = child.kill();
            killed = true;
        }
        if killed {
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                if let Ok(Some(status)) = child.try_wait() {
                    exit_code = Some(status.exit_code());
                    exit_signal = status.signal().map(str::to_owned);
                    exited = true;
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            if exited || Instant::now() >= deadline {
                break;
            }
        }

        thread::sleep(Duration::from_millis(8));
    }

    drop(writer);
    if killed && !exited {
        let _ = child.wait();
    }
    drop(master);
    let _ = reader_thread.join();

    Ok(PtyExit {
        requested_close,
        shell_ended,
        exit_code,
        exit_signal,
        input_error,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::command_channel;
    use std::time::Instant;

    #[cfg(unix)]
    fn echo_command() -> CommandBuilder {
        let mut cmd = CommandBuilder::new("/bin/sh");
        cmd.args(["-c", "printf 'FERROX_PTY_OK\\n'"]);
        cmd
    }

    #[cfg(windows)]
    fn echo_command() -> CommandBuilder {
        let mut cmd = CommandBuilder::new("cmd.exe");
        cmd.args(["/C", "echo FERROX_PTY_OK"]);
        cmd
    }

    #[test]
    fn pty_output_reaches_alacritty_and_exit_code_is_reported() {
        let term = crate::terminal::TerminalBuffer::shared();
        let (tx, rx) = command_channel();
        let handle = thread::spawn({
            let term = Arc::clone(&term);
            move || run_pty_command(echo_command(), term, rx, true)
        });
        let started = Instant::now();
        loop {
            {
                let guard = term.lock().unwrap();
                let text: String = guard
                    .renderable_content()
                    .display_iter
                    .map(|i| i.cell.c)
                    .collect();
                if text.contains("FERROX_PTY_OK") {
                    break;
                }
            }
            if started.elapsed() >= Duration::from_secs(10) {
                let guard = term.lock().unwrap();
                let text: String = guard
                    .renderable_content()
                    .display_iter
                    .map(|i| i.cell.c)
                    .collect();
                panic!("PTY probe timed out; terminal contains: {text:?}");
            }
            thread::sleep(Duration::from_millis(25));
        }
        let exit = handle.join().unwrap().unwrap();
        assert_eq!(exit.exit_code, Some(0));
        assert!(!exit.requested_close);
        drop(tx);
    }

    #[test]
    fn shell_end_is_a_lasting_return_from_raw_mode() {
        let start = Instant::now();
        let later = |ms| start + Duration::from_millis(ms);
        let mut watch = ShellWatch::default();
        // Line mode before the login is not an end.
        assert!(!watch.observe(false, later(0)));
        assert!(!watch.observe(false, later(900)));
        assert!(!watch.observe(true, later(1000)));
        assert!(!watch.observe(false, later(1100)));
        assert!(!watch.observe(false, later(1500)));
        assert!(watch.observe(false, later(1600)));
    }
}
