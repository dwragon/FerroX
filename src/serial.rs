//! Serial consoles through the `serialport` crate.
//!
//! The port is opened exclusively (the crate's default), so a second program or
//! tab cannot silently steal bytes from this one.

use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Write};
use std::thread;
use std::time::Duration;

use serialport::SerialPort;

use crate::backend::{command_channel, BackendCommand, CommandReceiver, CommandSender};
use crate::sanitize::display_text;
use crate::session::{FlowControl, Parity, Serial};
use crate::terminal::{SessionStatus, SharedTerminal};

const WAIT: Duration = Duration::from_millis(8);
const BREAK_LENGTH: Duration = Duration::from_millis(250);
/// Unsent input kept while the device holds the line (flow control).
const PENDING_LIMIT: usize = 1 << 20;

/// Ports for the editor: stable `by-id` names first, then plain devices.
pub fn list_ports() -> Vec<String> {
    let mut ports: Vec<String> = std::fs::read_dir("/dev/serial/by-id")
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path().display().to_string())
        .collect();
    ports.sort();
    let mut plain: Vec<String> = serialport::available_ports()
        .unwrap_or_default()
        .into_iter()
        // Some back ends report the sysfs entry instead of the device file.
        .map(
            |port| match port.port_name.strip_prefix("/sys/class/tty/") {
                Some(name) => format!("/dev/{name}"),
                None => port.port_name,
            },
        )
        .collect();
    plain.sort();
    ports.extend(plain);
    ports
}

fn open(spec: &Serial) -> Result<Box<dyn SerialPort>, String> {
    serialport::new(&spec.path, spec.baud)
        .data_bits(match spec.data_bits {
            5 => serialport::DataBits::Five,
            6 => serialport::DataBits::Six,
            7 => serialport::DataBits::Seven,
            _ => serialport::DataBits::Eight,
        })
        .parity(match spec.parity {
            Parity::None => serialport::Parity::None,
            Parity::Even => serialport::Parity::Even,
            Parity::Odd => serialport::Parity::Odd,
        })
        .stop_bits(if spec.stop_bits == 2 {
            serialport::StopBits::Two
        } else {
            serialport::StopBits::One
        })
        .flow_control(match spec.flow {
            FlowControl::None => serialport::FlowControl::None,
            FlowControl::Hardware => serialport::FlowControl::Hardware,
            FlowControl::Software => serialport::FlowControl::Software,
        })
        .timeout(WAIT)
        .open()
        .map_err(|error| explain(&spec.path, &error.to_string()))
}

fn explain(path: &str, error: &str) -> String {
    let lower = error.to_ascii_lowercase();
    let hint = if lower.contains("permission denied") {
        " Нет прав на порт: sudo usermod -aG dialout $USER (на Arch группа uucp), затем войдите в систему заново."
    } else if lower.contains("busy") || lower.contains("lock") {
        " Порт занят другой программой или вкладкой."
    } else {
        ""
    };
    format!("Не удалось открыть {path}: {error}.{hint}")
}

/// Enter arrives as CR; send what the device expects.
pub fn outgoing(data: &[u8], newline: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for &byte in data {
        if byte == b'\r' {
            out.extend_from_slice(newline);
        } else {
            out.push(byte);
        }
    }
    out
}

/// Add the missing CR before a lone LF. `after_cr` carries over between reads.
pub fn incoming(data: &[u8], after_cr: &mut bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 16);
    for &byte in data {
        if byte == b'\n' && !*after_cr {
            out.push(b'\r');
        }
        *after_cr = byte == b'\r';
        out.push(byte);
    }
    out
}

pub fn spawn(spec: Serial, terminal: SharedTerminal) -> Result<CommandSender, String> {
    spec.validate()?;
    let (tx, rx) = command_channel();
    thread::Builder::new()
        .name("ferrox-serial".into())
        .spawn(move || {
            let result = open(&spec).and_then(|port| run(port, &spec, &terminal, rx));
            if let Ok(mut term) = terminal.lock() {
                match result {
                    Ok(()) => term.set_status(SessionStatus::Closed("Порт закрыт.".into())),
                    Err(message) => {
                        term.diagnostic(&message);
                        term.set_status(SessionStatus::Failed(display_text(&message, 240)));
                    }
                }
            }
        })
        .map_err(|e| format!("Не удалось создать поток: {e}"))?;
    Ok(tx)
}

fn run(
    mut port: Box<dyn SerialPort>,
    spec: &Serial,
    terminal: &SharedTerminal,
    mut commands: CommandReceiver,
) -> Result<(), String> {
    if let Ok(mut term) = terminal.lock() {
        term.set_status(SessionStatus::Connected);
        term.diagnostic(&format!("{} открыт, {}.", spec.path, spec.summary()));
    }
    let mut buffer = [0u8; 16 * 1024];
    let mut pending: VecDeque<u8> = VecDeque::new();
    let mut after_cr = false;
    let note = |text: String| {
        if let Ok(mut term) = terminal.lock() {
            term.diagnostic(&text);
        }
    };
    loop {
        loop {
            match commands.try_recv() {
                Ok(BackendCommand::Input(data)) => {
                    let bytes = outgoing(&data, spec.newline.bytes());
                    if pending.len() + bytes.len() > PENDING_LIMIT {
                        note("Устройство не принимает данные, ввод отброшен.".into());
                        continue;
                    }
                    if spec.local_echo {
                        if let Ok(mut term) = terminal.lock() {
                            term.process(&outgoing(&data, b"\r\n"));
                        }
                    }
                    pending.extend(bytes);
                }
                Ok(BackendCommand::Dtr(on)) => {
                    if let Err(e) = port.write_data_terminal_ready(on) {
                        note(format!("DTR не переключён: {e}"));
                    }
                }
                Ok(BackendCommand::Rts(on)) => {
                    if let Err(e) = port.write_request_to_send(on) {
                        note(format!("RTS не переключён: {e}"));
                    }
                }
                Ok(BackendCommand::Break) => {
                    let sent = port.set_break().and_then(|()| {
                        thread::sleep(BREAK_LENGTH);
                        port.clear_break()
                    });
                    match sent {
                        Ok(()) => note("BREAK отправлен.".into()),
                        Err(e) => note(format!("BREAK не отправлен: {e}")),
                    }
                }
                Ok(BackendCommand::Resize { .. }) => {}
                Ok(BackendCommand::Close)
                | Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => return Ok(()),
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => break,
            }
        }
        // Replies to terminal queries go back to the device, as on any console.
        let replies = terminal
            .lock()
            .map(|mut term| term.take_replies())
            .unwrap_or_default();
        pending.extend(replies.into_iter().flatten());

        if !pending.is_empty() {
            // Small pieces, so that a slow line never blocks closing for long.
            let (front, _) = pending.as_slices();
            match port.write(&front[..front.len().min(256)]) {
                Ok(written) => {
                    pending.drain(..written);
                }
                Err(e) if is_wait(e.kind()) => {}
                Err(e) => return Err(format!("Ошибка записи в порт: {e}")),
            }
        }
        match port.read(&mut buffer) {
            Ok(0) => return Err("Порт отключён.".into()),
            Ok(read) => {
                if let Ok(mut term) = terminal.lock() {
                    if spec.lf_to_crlf {
                        term.process(&incoming(&buffer[..read], &mut after_cr));
                    } else {
                        term.process(&buffer[..read]);
                    }
                }
            }
            Err(e) if is_wait(e.kind()) => {}
            Err(e) => return Err(format!("Порт отключён: {e}")),
        }
    }
}

fn is_wait(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::TimedOut | ErrorKind::WouldBlock | ErrorKind::Interrupted
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enter_sends_the_chosen_line_ending() {
        assert_eq!(outgoing(b"at\r", b"\r\n"), b"at\r\n");
        assert_eq!(outgoing(b"a\rb\r", b"\n"), b"a\nb\n");
    }

    #[test]
    fn lone_line_feeds_get_a_carriage_return_once() {
        let mut after_cr = false;
        assert_eq!(incoming(b"a\nb\r", &mut after_cr), b"a\r\nb\r");
        // CR and LF split over two reads stay a single pair.
        assert_eq!(incoming(b"\nc", &mut after_cr), b"\nc");
    }

    #[test]
    fn settings_are_checked() {
        let mut spec = Serial {
            path: "/dev/ttyUSB0".into(),
            ..Serial::default()
        };
        assert!(spec.validate().is_ok());
        assert_eq!(spec.summary(), "115200 8N1");
        spec.baud = 1;
        assert!(spec.validate().is_err());
        spec.baud = 9600;
        spec.path = "ttyUSB0".into();
        assert!(spec.validate().is_err());
    }
}
