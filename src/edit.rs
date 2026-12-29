//! Editing a remote file in a local text editor.
//!
//! The file is downloaded into a private directory and opened in a known text
//! editor. It is deliberately *not* passed to `xdg-open`: the server controls
//! the name and the contents, and a `.desktop` file or a script opened by its
//! file type could end up being executed.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::SystemTime;

use tempfile::TempDir;

/// Larger files are not meant to be edited through a round trip.
pub const MAX_EDIT_SIZE: u64 = 20 * 1024 * 1024;

const EDITORS: [&str; 10] = [
    "kate",
    "gnome-text-editor",
    "gedit",
    "xed",
    "mousepad",
    "pluma",
    "kwrite",
    "featherpad",
    "geany",
    "leafpad",
];

/// Size and modification time of the remote file, used to notice that somebody
/// else changed it while it was being edited.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RemoteStamp {
    pub size: Option<u64>,
    pub modified: Option<u32>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LocalStamp {
    len: u64,
    modified: SystemTime,
}

impl LocalStamp {
    pub fn read(path: &Path) -> Option<Self> {
        let meta = std::fs::metadata(path).ok()?;
        Some(Self {
            len: meta.len(),
            modified: meta.modified().ok()?,
        })
    }
}

/// A private directory for one edited file. It is removed together with the
/// session, unless the local copy holds changes that never reached the server.
pub struct EditSession {
    pub remote: String,
    pub local: PathBuf,
    dir: Option<TempDir>,
    pub remote_stamp: RemoteStamp,
    /// Local state that matches the server.
    pub synced: Option<LocalStamp>,
    /// Local state the user was already asked about.
    pub offered: Option<LocalStamp>,
}

impl EditSession {
    pub fn new(remote: String, local: PathBuf, dir: TempDir, remote_stamp: RemoteStamp) -> Self {
        let synced = LocalStamp::read(&local);
        Self {
            remote,
            local,
            dir: Some(dir),
            remote_stamp,
            synced,
            offered: None,
        }
    }

    /// A change that has neither been uploaded nor declined yet.
    pub fn pending_change(&self) -> Option<LocalStamp> {
        let now = LocalStamp::read(&self.local)?;
        (Some(now) != self.synced && Some(now) != self.offered).then_some(now)
    }
}

impl Drop for EditSession {
    fn drop(&mut self) {
        if LocalStamp::read(&self.local) != self.synced {
            if let Some(dir) = self.dir.take() {
                let kept = dir.keep();
                tracing::warn!("unsaved remote edit kept in {}", kept.display());
            }
        }
    }
}

/// A fresh directory that only the current user can read.
pub fn private_dir() -> std::io::Result<TempDir> {
    use std::os::unix::fs::PermissionsExt;

    let mut builder = tempfile::Builder::new();
    builder
        .prefix("ferrox-edit-")
        .permissions(std::fs::Permissions::from_mode(0o700));
    // The runtime directory lives in memory and is private to the user.
    match std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from) {
        Some(root) if root.is_dir() => builder.tempdir_in(root),
        _ => builder.tempdir(),
    }
}

fn in_path(program: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|paths| std::env::split_paths(&paths).any(|dir| dir.join(program).is_file()))
}

/// Program and leading arguments of the editor to use.
fn editor_command() -> Option<Vec<String>> {
    if let Ok(custom) = std::env::var("FERROX_EDITOR") {
        let words: Vec<String> = custom.split_whitespace().map(str::to_owned).collect();
        if !words.is_empty() {
            return Some(words);
        }
    }
    if let Some(found) = EDITORS.iter().find(|name| in_path(name)) {
        return Some(vec![(*found).to_owned()]);
    }
    // Last resort: whatever the desktop uses for plain text.
    let output = Command::new("xdg-mime")
        .args(["query", "default", "text/plain"])
        .output()
        .ok()?;
    let id = String::from_utf8(output.stdout).ok()?.trim().to_owned();
    (!id.is_empty() && in_path("gtk-launch")).then(|| vec!["gtk-launch".to_owned(), id])
}

/// Start the editor without a shell; the path is a single argument.
pub fn open_editor(path: &Path) -> Result<(), String> {
    let words = editor_command().ok_or_else(|| {
        "Не найден текстовый редактор. Задайте переменную FERROX_EDITOR.".to_owned()
    })?;
    let mut child = Command::new(&words[0])
        .args(&words[1..])
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|err| format!("Не удалось запустить редактор «{}»: {err}", words[0]))?;
    // Reap the process so that closed editors do not stay as zombies.
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const STAMP: RemoteStamp = RemoteStamp {
        size: Some(1),
        modified: Some(1),
    };

    fn session() -> (EditSession, PathBuf) {
        let dir = private_dir().unwrap();
        let local = dir.path().join("a.txt");
        std::fs::write(&local, "a").unwrap();
        let root = dir.path().to_path_buf();
        (EditSession::new("/a.txt".into(), local, dir, STAMP), root)
    }

    #[test]
    fn private_dir_is_removed_only_when_nothing_would_be_lost() {
        use std::os::unix::fs::PermissionsExt;

        let (clean, root) = session();
        let mode = std::fs::metadata(&root).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        assert!(clean.pending_change().is_none());
        drop(clean);
        assert!(!root.exists());

        let (dirty, root) = session();
        std::fs::write(&dirty.local, "changed").unwrap();
        assert!(dirty.pending_change().is_some());
        drop(dirty);
        assert!(root.join("a.txt").exists());
        std::fs::remove_dir_all(root).unwrap();
    }
}
