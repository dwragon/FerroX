//! Session logs: the text a terminal *shows*, one file per session.
//!
//! Only output from the session is written, never keystrokes, so input typed
//! without echo (passwords) does not reach the log. Escape sequences are
//! removed by the same parser family the terminal uses (`vte`), which keeps a
//! hostile server from planting them in a file that is later `cat`-ed.

use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use alacritty_terminal::vte::{Params, Parser, Perform};
use chrono::Local;

pub use crate::settings::{settings_path, Settings};

/// A runaway `yes` must not fill the disk.
const MAX_FILE_BYTES: u64 = 50 * 1024 * 1024;
const MAX_LINE: usize = 16 * 1024;

/// `FERROX_LOG_DIR`, else `~/.local/state/ferrox/logs`.
pub fn log_dir() -> PathBuf {
    let set = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty());
    if let Some(dir) = set("FERROX_LOG_DIR") {
        return dir.into();
    }
    if let Some(dir) = set("FERROX_CONFIG_DIR") {
        return PathBuf::from(dir).join("logs");
    }
    directories::ProjectDirs::from("io", "ferrox", "FerroX")
        .and_then(|dirs| dirs.state_dir().map(|dir| dir.join("logs")))
        .unwrap_or_else(|| PathBuf::from("ferrox-logs"))
}

fn file_stem(name: &str) -> String {
    let stem: String = name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .take(40)
        .collect();
    stem.trim_matches(['.', '_']).to_owned()
}

/// Rebuilds plain lines from the terminal byte stream.
struct Plain {
    out: BufWriter<File>,
    line: Vec<char>,
    col: usize,
    /// Where the current screen row begins inside a wrapped line.
    row_start: usize,
    width: usize,
    full_screen: bool,
    written: u64,
    failed: bool,
}

impl Plain {
    fn write(&mut self, text: &str) {
        if self.failed || self.written > MAX_FILE_BYTES {
            return;
        }
        self.written += text.len() as u64;
        let mut result = self.out.write_all(text.as_bytes());
        if self.written > MAX_FILE_BYTES {
            result = result.and_then(|()| {
                self.out
                    .write_all("[FerroX] Достигнут предел 50 МиБ, запись остановлена.\n".as_bytes())
            });
        }
        self.failed = result.is_err();
    }

    fn end_line(&mut self) {
        let text: String = self.line.drain(..).collect();
        self.col = 0;
        self.row_start = 0;
        let stamp = Local::now().format("%H:%M:%S");
        self.write(&format!("[{stamp}] {}\n", text.trim_end()));
    }

    fn move_to(&mut self, col: usize) {
        self.col = col.min(MAX_LINE);
    }
}

impl Perform for Plain {
    fn print(&mut self, c: char) {
        if self.full_screen {
            return;
        }
        if self.col >= self.row_start + self.width {
            self.row_start += self.width;
        }
        if self.col >= self.line.len() {
            self.line.resize(self.col, ' ');
            self.line.push(c);
        } else {
            self.line[self.col] = c;
        }
        self.col += 1;
        if self.col >= MAX_LINE {
            self.end_line();
        }
    }

    fn execute(&mut self, byte: u8) {
        if self.full_screen {
            return;
        }
        match byte {
            b'\n' => self.end_line(),
            b'\r' => self.col = self.row_start,
            0x08 => self.col = self.col.saturating_sub(1),
            b'\t' => self.move_to((self.col / 8 + 1) * 8),
            _ => {}
        }
    }

    fn csi_dispatch(&mut self, params: &Params, intermediates: &[u8], _ignore: bool, action: char) {
        let first = params.iter().next().map_or(0, |p| p[0]);
        if intermediates == b"?" {
            let alternate = params.iter().any(|p| matches!(p[0], 47 | 1047 | 1049));
            if alternate && matches!(action, 'h' | 'l') {
                let enter = action == 'h';
                if enter && !self.full_screen {
                    if !self.line.is_empty() {
                        self.end_line();
                    }
                    self.write("[полноэкранная программа — содержимое не записывается]\n");
                }
                self.full_screen = enter;
            }
            return;
        }
        if self.full_screen || !intermediates.is_empty() {
            return;
        }
        let count = usize::from(first.max(1));
        match action {
            'A' if self.row_start >= self.width => {
                self.row_start -= self.width;
                self.col = self.col.saturating_sub(self.width);
            }
            'C' => self.move_to(self.col + count),
            'D' => self.col = self.col.saturating_sub(count),
            'G' => self.move_to(self.row_start + count - 1),
            'K' if first == 0 => self.line.truncate(self.col),
            'K' if first == 2 => self.line.clear(),
            'P' if self.col < self.line.len() => {
                let end = (self.col + count).min(self.line.len());
                self.line.drain(self.col..end);
            }
            '@' if self.col < self.line.len() => {
                for _ in 0..count.min(MAX_LINE - self.line.len().min(MAX_LINE)) {
                    self.line.insert(self.col, ' ');
                }
            }
            _ => {}
        }
    }
}

pub struct SessionLog {
    path: PathBuf,
    parser: Parser,
    plain: Plain,
}

impl SessionLog {
    /// Create a new private file; an existing one is never reused.
    pub fn create(dir: &Path, title: &str, detail: &str) -> io::Result<Self> {
        DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        let now = Local::now();
        let base = format!("{}_{}", now.format("%Y-%m-%d_%H-%M-%S"), file_stem(title));
        let mut number = 1;
        let (path, file) = loop {
            let suffix = if number == 1 {
                String::new()
            } else {
                format!("-{number}")
            };
            let path = dir.join(format!("{base}{suffix}.log"));
            let opened = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path);
            match opened {
                Ok(file) => break (path, file),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists && number < 100 => number += 1,
                Err(e) => return Err(e),
            }
        };
        let mut plain = Plain {
            out: BufWriter::new(file),
            line: Vec::new(),
            col: 0,
            row_start: 0,
            width: 80,
            full_screen: false,
            written: 0,
            failed: false,
        };
        plain.write(&format!(
            "# FerroX: {} ({}), начало {}\n",
            crate::sanitize::display_text(title, 80),
            crate::sanitize::display_text(detail, 160),
            now.format("%Y-%m-%d %H:%M:%S %:z")
        ));
        Ok(Self {
            path,
            parser: Parser::new(),
            plain,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn failed(&self) -> bool {
        self.plain.failed
    }

    pub fn write(&mut self, bytes: &[u8], columns: u16) {
        self.plain.width = usize::from(columns.max(2));
        self.parser.advance(&mut self.plain, bytes);
        self.plain.failed |= self.plain.out.flush().is_err();
    }
}

impl Drop for SessionLog {
    fn drop(&mut self) {
        if !self.plain.line.is_empty() {
            self.plain.end_line();
        }
        let _ = self.plain.out.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    /// Log `chunks` and return the text without the header and time stamps.
    fn logged(chunks: &[&[u8]], columns: u16) -> Vec<String> {
        let dir = tempfile::tempdir().unwrap();
        let mut log = SessionLog::create(dir.path(), "t", "d").unwrap();
        let path = log.path().to_owned();
        for chunk in chunks {
            log.write(chunk, columns);
        }
        drop(log);
        fs::read_to_string(path)
            .unwrap()
            .lines()
            .skip(1)
            .map(|line| match line.split_once("] ") {
                Some((stamp, text)) if stamp.len() == 9 => text.to_owned(),
                _ => line.to_owned(),
            })
            .collect()
    }

    #[test]
    fn escape_sequences_are_removed_and_line_editing_applied() {
        // Colours and titles, also split between chunks.
        let text = logged(&[b"\x1b]0;title\x07\x1b[3", b"1mred\x1b[0m\r\n"], 80);
        assert_eq!(text, ["red"]);
        // Backspace and erase, as readline does it.
        assert_eq!(logged(&[b"lx\x08\x1b[Ks\r\n"], 80), ["ls"]);
        // A wrapped command line must not overwrite its beginning.
        assert_eq!(logged(&[b"abcdef \rgh\r\n"], 6), ["abcdefgh"]);
    }

    #[test]
    fn full_screen_programs_are_skipped() {
        let text = logged(&[b"a\r\n\x1b[?1049hsecret screen\x1b[?1049lb\r\n"], 80);
        assert_eq!(text.len(), 3);
        assert_eq!((text[0].as_str(), text[2].as_str()), ("a", "b"));
    }

    #[test]
    fn files_are_private_and_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("logs");
        let first = SessionLog::create(&logs, "../../etc/passwd", "d").unwrap();
        let second = SessionLog::create(&logs, "../../etc/passwd", "d").unwrap();
        assert_ne!(first.path(), second.path());
        assert_eq!(first.path().parent(), Some(logs.as_path()));
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(first.path()), 0o600);
        assert_eq!(mode(&logs), 0o700);
    }

    #[test]
    fn answer_is_remembered() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        assert_eq!(Settings::load(&path).log_sessions, None);
        let settings = Settings {
            log_sessions: Some(false),
            ..Settings::default()
        };
        settings.save(&path).unwrap();
        assert_eq!(Settings::load(&path).log_sessions, Some(false));
    }
}
