//! SFTP message types and small, testable path/formatting helpers.

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use crate::edit::RemoteStamp;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteEntry {
    pub name: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub size: Option<u64>,
    pub permissions: Option<u32>,
    pub modified: Option<u32>,
}

#[derive(Clone, Debug)]
pub enum SftpCommand {
    List {
        path: String,
    },
    Download {
        remote: String,
        local: PathBuf,
        is_dir: bool,
        cancel: Arc<AtomicBool>,
    },
    /// Several files and folders into one local directory.
    DownloadMany {
        items: Vec<(String, bool)>,
        local_dir: PathBuf,
        cancel: Arc<AtomicBool>,
    },
    /// Download a file in order to edit it.
    Fetch {
        remote: String,
        local: PathBuf,
        cancel: Arc<AtomicBool>,
    },
    /// Upload an edited file. With `expected` set, nothing is overwritten if
    /// the remote file is no longer the one that was fetched.
    SaveBack {
        local: PathBuf,
        remote: String,
        expected: Option<RemoteStamp>,
        cancel: Arc<AtomicBool>,
    },
    Rename {
        from: String,
        to: String,
    },
    Chmod {
        remote: String,
        mode: u16,
    },
    Upload {
        locals: Vec<PathBuf>,
        remote_dir: String,
        cancel: Arc<AtomicBool>,
    },
    CreateDir {
        parent: String,
        name: String,
    },
    CreateFile {
        parent: String,
        name: String,
    },
    Delete {
        items: Vec<(String, bool)>,
        cancel: Arc<AtomicBool>,
    },
}

#[derive(Debug)]
pub enum SftpEvent {
    /// The subsystem is up and the first directory listing is ready.
    Listed {
        path: String,
        entries: Vec<RemoteEntry>,
    },
    /// Byte counters of the running transfer.
    Progress {
        label: String,
        index: usize,
        count: usize,
        done: u64,
        total: u64,
    },
    /// The file requested with `Fetch` is on disk.
    Fetched {
        remote: String,
        local: PathBuf,
        stamp: RemoteStamp,
    },
    /// The edited file reached the server.
    Saved { remote: String, stamp: RemoteStamp },
    /// The remote file changed while it was being edited.
    Conflict { remote: String },
    /// A mutating operation finished. The UI should refresh the listing.
    OperationDone { message: String },
    /// An operation failed. The connection itself may still be alive.
    Failed { message: String },
    /// SFTP could not be started for this SSH connection.
    Unavailable { message: String },
    /// The SSH transport is gone.
    Closed,
}

pub fn join_remote(dir: &str, name: &str) -> String {
    if dir == "/" {
        format!("/{name}")
    } else {
        format!("{}/{}", dir.trim_end_matches('/'), name)
    }
}

pub fn parent_remote(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return "/".into();
    }
    match trimmed.rsplit_once('/') {
        Some(("", _)) => "/".into(),
        Some((parent, _)) => parent.to_owned(),
        None => ".".into(),
    }
}

/// Working directory from a shell window title of the common
/// `user@host: ~/dir` form (the default in Debian/Ubuntu `.bashrc`).
/// `home` is the remote home directory used to expand `~`.
pub fn cwd_from_title(title: &str, home: &str) -> Option<String> {
    if title.len() > 1024 || title.chars().any(char::is_control) {
        return None;
    }
    let (who, path) = title.split_once(':')?;
    if !who.contains('@') || who.contains(' ') {
        return None;
    }
    let path = path.trim_start();
    if path == "~" {
        return Some(home.to_owned());
    }
    if let Some(rest) = path.strip_prefix("~/") {
        return Some(join_remote(home, rest));
    }
    path.starts_with('/').then(|| path.to_owned())
}

pub fn validate_new_dir_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name == "." || name == ".." {
        return Err("Введите имя новой папки.".into());
    }
    if name.chars().count() > 255
        || name
            .chars()
            .any(|c| c == '/' || c == '\\' || c == '\0' || c.is_control())
    {
        return Err("Имя папки не должно содержать /, \\ и управляющие символы.".into());
    }
    Ok(())
}

pub fn validate_new_file_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name == "." || name == ".." {
        return Err("Введите имя нового файла.".into());
    }
    if name.chars().count() > 255
        || name
            .chars()
            .any(|c| c == '/' || c == '\\' || c == '\0' || c.is_control())
    {
        return Err("Имя файла не должно содержать /, \\ и управляющие символы.".into());
    }
    Ok(())
}

pub fn remote_file_name(local: &Path) -> Result<String, String> {
    let name = local
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "Не удалось определить имя локального файла.".to_owned())?;
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\\', '\0']) {
        return Err("Недопустимое имя локального файла.".into());
    }
    Ok(name.to_owned())
}

pub fn format_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["Б", "КиБ", "МиБ", "ГиБ", "ТиБ"];
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} Б")
    } else if value >= 100.0 {
        format!("{value:.0} {}", UNITS[unit])
    } else if value >= 10.0 {
        format!("{value:.1} {}", UNITS[unit])
    } else {
        format!("{value:.2} {}", UNITS[unit])
    }
}

/// Format a remote modification time as UTC `YYYY-MM-DD HH:MM`.
pub fn format_remote_time(timestamp: Option<u32>) -> String {
    let Some(timestamp) = timestamp else {
        return "—".into();
    };
    let seconds = i64::from(timestamp);
    let days = seconds.div_euclid(86_400);
    let time = seconds.rem_euclid(86_400);
    let hour = time / 3_600;
    let minute = (time % 3_600) / 60;

    // Howard Hinnant's civil-from-days algorithm (public domain).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    year += i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_paths_stay_normalized() {
        assert_eq!(join_remote("/", "etc"), "/etc");
        assert_eq!(
            join_remote("/home/alice/", "notes.txt"),
            "/home/alice/notes.txt"
        );
        assert_eq!(parent_remote("/home/alice"), "/home");
        assert_eq!(parent_remote("/home/"), "/");
        assert_eq!(parent_remote("/"), "/");
        assert_eq!(parent_remote("relative"), ".");
    }

    #[test]
    fn shell_titles_give_the_working_directory() {
        let home = "/home/docker";
        assert_eq!(cwd_from_title("docker@docker: ~", home).unwrap(), home);
        assert_eq!(
            cwd_from_title("docker@docker: ~/data", home).unwrap(),
            "/home/docker/data"
        );
        assert_eq!(cwd_from_title("root@nas: /etc", home).unwrap(), "/etc");
        for other in ["vim notes.txt", "htop", "a@b: relative", "error: /x"] {
            assert_eq!(cwd_from_title(other, home), None, "{other:?}");
        }
    }

    #[test]
    fn new_folder_names_cannot_contain_paths() {
        assert!(validate_new_dir_name("backups").is_ok());
        for bad in ["", ".", "..", "../x", "a/b", "a\\b", "bad\nname"] {
            assert!(validate_new_dir_name(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn new_file_names_are_single_safe_components() {
        assert!(validate_new_file_name("notes.txt").is_ok());
        assert!(validate_new_file_name(".env").is_ok());
        for bad in ["", ".", "..", "../x", "a/b", "a\\b", "bad\nname"] {
            assert!(validate_new_file_name(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn upload_name_is_a_single_component() {
        assert_eq!(
            remote_file_name(Path::new("/tmp/hello.txt")).unwrap(),
            "hello.txt"
        );
        assert!(remote_file_name(Path::new("/")).is_err());
    }

    #[test]
    fn sizes_are_human_readable() {
        assert_eq!(format_size(0), "0 Б");
        assert_eq!(format_size(1023), "1023 Б");
        assert_eq!(format_size(1024), "1.00 КиБ");
        assert_eq!(format_size(10 * 1024 * 1024), "10.0 МиБ");
    }

    #[test]
    fn remote_timestamps_render_as_utc() {
        assert_eq!(format_remote_time(None), "—");
        assert_eq!(format_remote_time(Some(0)), "1970-01-01 00:00");
        assert_eq!(format_remote_time(Some(1_700_000_000)), "2023-11-14 22:13");
        assert_eq!(format_remote_time(Some(1_735_689_060)), "2024-12-31 23:51");
    }
}
