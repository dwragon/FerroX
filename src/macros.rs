//! Macros: saved command lines that can be replayed in a terminal.
//!
//! A macro is plain text and is stored unencrypted, so the recorder only ever
//! keeps text that the terminal has *shown*. Passwords and passphrases are
//! typed without echo and therefore cannot end up in a recording.

use std::collections::VecDeque;
use std::fs;
use std::io::Write;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

pub const MAX_MACROS: usize = 200;
pub const MAX_NAME: usize = 80;
pub const MAX_LINES: usize = 100;
pub const MAX_BYTES: usize = 8 * 1024;
pub const MAX_DELAY_MS: u64 = 10_000;
/// How long a typed line may wait for the server to echo it.
const ECHO_LIMIT: f64 = 2.0;
/// Time for Tab completion or history recall to appear on screen.
const SETTLE: f64 = 0.4;

const FILE_VERSION: u32 = 1;

fn default_delay() -> u64 {
    300
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Macro {
    #[serde(default)]
    pub id: u64,
    pub name: String,
    /// One command per line.
    pub text: String,
    #[serde(default = "default_delay")]
    pub delay_ms: u64,
}

impl Macro {
    pub fn lines(&self) -> Vec<&str> {
        self.text.lines().collect()
    }

    pub fn validate(&self) -> Result<(), String> {
        let name = self.name.trim();
        if name.is_empty() || name.chars().count() > MAX_NAME || name.chars().any(char::is_control)
        {
            return Err(format!("Имя макроса: от 1 до {MAX_NAME} обычных символов."));
        }
        if self.text.trim().is_empty() {
            return Err("Макрос пуст.".into());
        }
        if self.text.len() > MAX_BYTES || self.text.lines().count() > MAX_LINES {
            return Err(format!(
                "Макрос слишком большой: не более {MAX_LINES} строк и {} КиБ.",
                MAX_BYTES / 1024
            ));
        }
        // Control characters could hide what the macro really does.
        if self.text.chars().any(|c| c != '\n' && is_hidden(c)) {
            return Err("В макросе есть табуляции или невидимые управляющие символы.".into());
        }
        if self.delay_ms > MAX_DELAY_MS {
            return Err("Пауза между строками: не более 10 секунд.".into());
        }
        Ok(())
    }
}

/// Control and text-direction characters that make text look different.
fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

#[derive(Serialize, Deserialize)]
struct MacroFile {
    version: u32,
    #[serde(default)]
    macros: Vec<Macro>,
}

#[derive(Debug)]
pub struct MacroRepo {
    path: PathBuf,
    macros: Vec<Macro>,
    pub load_warning: Option<String>,
    /// A file that could not be read must not be overwritten.
    read_only: bool,
}

impl MacroRepo {
    pub fn open(path: PathBuf) -> Self {
        let mut repo = Self {
            path,
            macros: Vec::new(),
            load_warning: None,
            read_only: false,
        };
        match fs::read_to_string(&repo.path) {
            Ok(text) => match toml::from_str::<MacroFile>(&text) {
                Ok(file) if file.version == FILE_VERSION => {
                    let total = file.macros.len();
                    repo.macros = file.macros;
                    repo.macros.retain(|m| m.validate().is_ok());
                    if repo.macros.len() != total {
                        repo.read_only = true;
                        repo.load_warning = Some(format!(
                            "В {} есть недопустимые макросы; они пропущены, файл не будет изменяться.",
                            repo.path.display()
                        ));
                    }
                }
                _ => {
                    repo.read_only = true;
                    repo.load_warning = Some(format!(
                        "Файл макросов {} повреждён или от другой версии и не будет изменяться.",
                        repo.path.display()
                    ));
                }
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                repo.read_only = true;
                repo.load_warning = Some(format!("Не удалось прочитать макросы: {err}"));
            }
        }
        repo
    }

    pub fn all(&self) -> &[Macro] {
        &self.macros
    }

    pub fn get(&self, id: u64) -> Option<&Macro> {
        self.macros.iter().find(|m| m.id == id)
    }

    /// Add a new macro (`id == 0`) or replace an existing one.
    pub fn save(&mut self, mut item: Macro) -> Result<(), String> {
        item.name = item.name.trim().to_owned();
        item.text = item.text.replace("\r\n", "\n").trim_end().to_owned();
        item.validate()?;
        let mut updated = self.macros.clone();
        if item.id == 0 {
            if updated.len() >= MAX_MACROS {
                return Err(format!("Не более {MAX_MACROS} макросов."));
            }
            item.id = updated.iter().map(|m| m.id).max().unwrap_or(0) + 1;
            updated.push(item);
        } else {
            let slot = updated
                .iter_mut()
                .find(|m| m.id == item.id)
                .ok_or("Макрос не найден.")?;
            *slot = item;
        }
        self.commit(updated)
    }

    pub fn remove(&mut self, id: u64) -> Result<(), String> {
        let mut updated = self.macros.clone();
        updated.retain(|m| m.id != id);
        self.commit(updated)
    }

    fn commit(&mut self, updated: Vec<Macro>) -> Result<(), String> {
        if self.read_only {
            return Err("Файл макросов не изменяется: сначала исправьте его вручную.".into());
        }
        let text = toml::to_string_pretty(&MacroFile {
            version: FILE_VERSION,
            macros: updated.clone(),
        })
        .map_err(|e| format!("Не удалось сохранить макросы: {e}"))?;
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or("Неверный путь к файлу макросов.")?;
        let write = || -> std::io::Result<()> {
            fs::create_dir_all(parent)?;
            // Created with mode 0600 and renamed over the old file.
            let mut file = tempfile::NamedTempFile::new_in(parent)?;
            file.write_all(text.as_bytes())?;
            file.as_file().sync_all()?;
            file.persist(&self.path).map_err(|e| e.error)?;
            Ok(())
        };
        write().map_err(|e| format!("Не удалось сохранить макросы: {e}"))?;
        self.macros = updated;
        Ok(())
    }
}

/// True when the text in front of the cursor asks for a secret.
pub fn is_secret_prompt(prompt: &str) -> bool {
    let prompt = prompt.trim_end().to_lowercase();
    prompt.ends_with([':', '?', '：'])
        && [
            "password",
            "passphrase",
            "passcode",
            "пароль",
            "фраза",
            "verification code",
            "token",
            "pin",
        ]
        .iter()
        .any(|word| prompt.contains(word))
}

/// What the recorder needs to know about the terminal.
pub trait Screen {
    /// Row where the logical line under the cursor starts; stable on scroll.
    fn line_row(&self) -> usize;
    /// Text of that line in front of the cursor.
    fn before_cursor(&self) -> String;
    /// Whole logical line that starts at `row`.
    fn line_at(&self, row: usize) -> String;
    /// A full-screen program (editor, pager) is running.
    fn full_screen(&self) -> bool;
}

struct TypedLine {
    row: usize,
    prompt: String,
    typed: String,
    /// Tab or arrows were used: only the screen knows the final text.
    edited: bool,
    /// Started before the previous Enter was echoed, so the prompt is unknown.
    unknown: bool,
    entered: f64,
}

#[derive(Default)]
pub struct Recorder {
    current: Option<TypedLine>,
    pending: VecDeque<TypedLine>,
    lines: Vec<String>,
    pub skipped: usize,
}

impl Recorder {
    pub fn lines(&self) -> &[String] {
        &self.lines
    }

    /// Call with the keyboard bytes *before* they are sent to the session.
    pub fn input(&mut self, bytes: &[u8], screen: &dyn Screen, now: f64) {
        if screen.full_screen() {
            self.current = None;
            return;
        }
        match bytes {
            b"\r" => {
                if let Some(mut line) = self.current.take() {
                    line.entered = now;
                    self.pending.push_back(line);
                }
            }
            // Ctrl+C and Ctrl+U abandon the line.
            b"\x03" | b"\x15" => self.current = None,
            b"\x7f" => {
                if let Some(line) = &mut self.current {
                    line.typed.pop();
                }
            }
            _ => {
                let text = std::str::from_utf8(bytes)
                    .ok()
                    .filter(|t| !t.chars().any(is_hidden));
                let echo_due = self.pending.back().map(|line| line.row);
                let line = self.current.get_or_insert_with(|| TypedLine {
                    row: screen.line_row(),
                    prompt: screen.before_cursor(),
                    typed: String::new(),
                    edited: false,
                    unknown: echo_due == Some(screen.line_row()),
                    entered: 0.0,
                });
                match text {
                    Some(text) => line.typed.push_str(text),
                    None => line.edited = true,
                }
            }
        }
    }

    /// Pasted text. Several lines at once are not recorded.
    pub fn paste(&mut self, text: &str, screen: &dyn Screen, now: f64) {
        if text.contains(['\n', '\r']) {
            self.current = None;
            self.skipped += 1;
        } else {
            self.input(text.as_bytes(), screen, now);
        }
    }

    /// Keep the entered lines that the terminal really shows.
    pub fn poll(&mut self, screen: &dyn Screen, now: f64) {
        while let Some(line) = self.pending.front() {
            let shown = screen.line_at(line.row);
            let shown = shown.trim_end();
            let expired = now - line.entered > ECHO_LIMIT;
            let found = if line.unknown || is_secret_prompt(&line.prompt) {
                None
            } else if !line.edited {
                let expected = format!("{}{}", line.prompt, line.typed);
                if line.typed.trim().is_empty() {
                    Some(String::new())
                } else if shown == expected.trim_end() {
                    Some(line.typed.trim().to_owned())
                } else if !expired {
                    break;
                } else {
                    None
                }
            } else if now - line.entered < SETTLE {
                break;
            } else {
                shown
                    .strip_prefix(line.prompt.as_str())
                    .filter(|_| !line.prompt.trim().is_empty())
                    .map(|rest| rest.trim().to_owned())
            };
            match found {
                Some(command) if command.is_empty() => {}
                Some(command) if self.lines.len() < MAX_LINES => self.lines.push(command),
                _ => self.skipped += 1,
            }
            self.pending.pop_front();
        }
    }

    pub fn waiting(&self) -> bool {
        !self.pending.is_empty()
    }

    /// End the recording; lines still waiting get one last check.
    pub fn finish(mut self, screen: &dyn Screen, now: f64) -> (String, usize) {
        self.poll(screen, now + ECHO_LIMIT + 1.0);
        (self.lines.join("\n"), self.skipped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake {
        rows: Vec<String>,
    }

    impl Screen for Fake {
        fn line_row(&self) -> usize {
            self.rows.len() - 1
        }
        fn before_cursor(&self) -> String {
            self.rows.last().cloned().unwrap_or_default()
        }
        fn line_at(&self, row: usize) -> String {
            self.rows.get(row).cloned().unwrap_or_default()
        }
        fn full_screen(&self) -> bool {
            false
        }
    }

    /// Type one line; `shown` is what the terminal displays afterwards.
    fn type_line(recorder: &mut Recorder, prompt: &str, keys: &[&[u8]], shown: &str) {
        let mut screen = Fake {
            rows: vec![String::new(); 3],
        };
        screen.rows[2] = prompt.into();
        for key in keys {
            recorder.input(key, &screen, 1.0);
        }
        screen.rows[2] = format!("{prompt}{shown}");
        recorder.input(b"\r", &screen, 1.0);
        recorder.poll(&screen, 10.0);
    }

    #[test]
    fn only_echoed_text_is_recorded() {
        let mut recorder = Recorder::default();
        type_line(&mut recorder, "$ ", &[b"l", b"x", b"\x7f", b"s"], "ls");
        // No echo: a secret, whatever the prompt says.
        type_line(&mut recorder, "> ", &[b"hunter2"], "");
        type_line(&mut recorder, "Password: ", &[b"hunter2"], "*******");
        // Tab completion is read back from the screen.
        type_line(&mut recorder, "$ ", &[b"cd /et", b"\t"], "cd /etc/");
        // An arrow at a hidden prompt records nothing.
        type_line(&mut recorder, "Password: ", &[b"abc", b"\x1b[D"], "");
        assert_eq!(recorder.lines(), ["ls", "cd /etc/"]);
        assert_eq!(recorder.skipped, 3);
    }

    #[test]
    fn repository_is_private_and_keeps_broken_files() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("macros.toml");
        let mut repo = MacroRepo::open(path.clone());
        let item = Macro {
            id: 0,
            name: " disk ".into(),
            text: "df -h\r\ndu -sh .\n".into(),
            delay_ms: 100,
        };
        repo.save(item.clone()).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let mut again = MacroRepo::open(path.clone());
        assert_eq!(again.all()[0].lines(), ["df -h", "du -sh ."]);
        again.remove(1).unwrap();
        assert!(again.all().is_empty());
        for bad in ["a\tb", "a\x1b[2J", "echo \u{202E}x"] {
            let bad = Macro {
                text: bad.into(),
                ..item.clone()
            };
            assert!(bad.validate().is_err());
        }
        fs::write(&path, "not [toml").unwrap();
        let mut broken = MacroRepo::open(path.clone());
        assert!(broken.save(item).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "not [toml");
    }

    #[test]
    fn secret_prompts_are_recognised() {
        assert!(is_secret_prompt("[sudo] password for alice: "));
        assert!(is_secret_prompt("Введите пароль: "));
        assert!(!is_secret_prompt("alice@host:~/passwords$ "));
    }
}
