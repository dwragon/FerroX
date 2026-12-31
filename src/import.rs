//! Import of SSH sessions from a MobaXterm `.mxtsessions` export (or the
//! `[Bookmarks]` sections of `MobaXterm.ini`).
//!
//! Only the address, port, user name and folder are read. Passwords are never
//! looked at: every other section of the file is skipped.

use std::path::Path;

use crate::session::{AuthMethod, Connection, Profile};

pub const MAX_FILE_SIZE: u64 = 5 * 1024 * 1024;
const MAX_SESSIONS: usize = 2000;

#[derive(Debug, Default)]
pub struct Imported {
    pub profiles: Vec<Profile>,
    /// RDP, VNC, telnet, serial and other non-SSH bookmarks.
    pub other_protocols: usize,
    /// SSH bookmarks that do not pass FerroX validation.
    pub invalid: usize,
    /// Sessions without a user name that got the default one.
    pub without_user: usize,
    /// Sessions that used a key file, which has to be chosen again.
    pub with_key: usize,
    /// ssh_config: hosts behind a `ProxyCommand` or a chain of jumps.
    pub unsupported_proxy: usize,
    /// ssh_config: `Match` blocks, which are not evaluated.
    pub match_blocks: usize,
    /// ssh_config: key paths with tokens that cannot be expanded.
    pub lost_keys: usize,
}

/// MobaXterm writes these files in the Windows code page.
fn decode(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text) => text.trim_start_matches('\u{feff}').to_owned(),
        Err(_) => encoding_rs::WINDOWS_1251.decode(bytes).0.into_owned(),
    }
}

fn unescape(value: &str) -> String {
    value
        .replace("__PERCENT__", "%")
        .replace("__DIEZE__", "#")
        .replace("__PTVIRG__", ";")
        .replace("__DBLQUO__", "\"")
        .replace("__PIPE__", "|")
}

/// `A\B` in MobaXterm becomes the group `A / B`.
fn group_name(folder: &str) -> Option<String> {
    let joined = folder
        .split('\\')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" / ");
    let short: String = joined
        .chars()
        .filter(|c| !c.is_control())
        .take(60)
        .collect();
    (!short.is_empty()).then(|| short.trim().to_owned())
}

pub fn parse(bytes: &[u8], default_user: &str) -> Imported {
    let mut result = Imported::default();
    let mut in_bookmarks = false;
    let mut group = None;

    for line in decode(bytes).lines() {
        let line = line.trim();
        if let Some(section) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            in_bookmarks = section.starts_with("Bookmarks");
            group = None;
            continue;
        }
        if !in_bookmarks {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if key == "SubRep" {
            group = group_name(&unescape(value));
            continue;
        }
        // `name=#109#0%host%port%user%…#terminal settings…`
        let mut parts = value.split('#');
        if parts.next() != Some("") || key == "ImgNum" {
            continue;
        }
        let (Some(_icon), Some(data)) = (parts.next(), parts.next()) else {
            continue;
        };
        let fields: Vec<&str> = data.split('%').collect();
        // 0 is SSH and 7 is SFTP; both describe an SSH server.
        if !matches!(fields.first(), Some(&"0") | Some(&"7")) {
            result.other_protocols += 1;
            continue;
        }
        if result.profiles.len() >= MAX_SESSIONS {
            result.invalid += 1;
            continue;
        }
        let field = |index: usize| fields.get(index).map_or("", |f| f.trim());
        let host = field(1).to_owned();
        let port = match field(2) {
            "" => Some(22),
            text => text.parse::<u16>().ok(),
        };
        let mut username = unescape(field(3));
        let no_user = username.is_empty() || username == "<default>";
        if no_user {
            username = default_user.trim().to_owned();
        }
        let Some(port) = port else {
            result.invalid += 1;
            continue;
        };
        let name: String = unescape(key).trim().chars().take(80).collect();
        let mut profile = Profile::new(
            name,
            Connection::Ssh {
                host,
                port,
                username,
                auth: AuthMethod::Agent,
            },
        );
        profile.group = group.clone();
        if profile.validate().is_err() {
            result.invalid += 1;
            continue;
        }
        result.without_user += usize::from(no_user);
        // Field 14 holds the private key path (a Windows path).
        result.with_key += usize::from(fields.first() == Some(&"0") && field(14).contains('\\'));
        result.profiles.push(profile);
    }
    result
}

pub fn read(path: &Path, default_user: &str) -> Result<Imported, String> {
    let meta = std::fs::metadata(path).map_err(|err| format!("Не удалось открыть файл: {err}"))?;
    if !meta.is_file() {
        return Err("Это не обычный файл.".into());
    }
    if meta.len() > MAX_FILE_SIZE {
        return Err("Файл слишком большой для списка сессий.".into());
    }
    let bytes = std::fs::read(path).map_err(|err| format!("Не удалось прочитать файл: {err}"))?;
    Ok(parse(&bytes, default_user))
}

/// Whether the same server is already saved in the same group.
pub fn is_duplicate(existing: &[Profile], candidate: &Profile) -> bool {
    existing.iter().any(|other| {
        other.name == candidate.name
            && other.group == candidate.group
            && match (&other.connection, &candidate.connection) {
                (
                    Connection::Ssh {
                        host: a,
                        port: b,
                        username: c,
                        ..
                    },
                    Connection::Ssh {
                        host: d,
                        port: e,
                        username: f,
                        ..
                    },
                ) => a == d && b == e && c == f,
                _ => false,
            }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "[Bookmarks]\r\nSubRep=\r\nImgNum=42\r\n\
web=#109#0%example.org%2222%admin%%-1%-1%%%%%0%0%0%%%-1%0%0%0%%1080%%0%0%1#MobaFont%10#0# #-1\r\n\
desktop=#91#4%10.0.0.5%3389%user%0#MobaFont#0\r\n\
[Bookmarks_1]\r\nSubRep=Дом\\Серверы\r\nImgNum=41\r\n\
nas=#109#0%192.168.1.2%22%%%-1%-1%%%%%0%0%0%_ProfileDir_\\.ssh\\id_rsa%%-1#MobaFont\r\n\
bad=#109#0%-oProxyCommand=x%22%root#\r\n\
[Passwords]\r\nssh22:admin@example.org=secret\r\n";

    #[test]
    fn imports_only_ssh_bookmarks() {
        let result = parse(SAMPLE.as_bytes(), "me");
        assert_eq!(result.profiles.len(), 2);
        assert_eq!(result.other_protocols, 1);
        assert_eq!(result.invalid, 1);
        assert_eq!(result.without_user, 1);
        assert_eq!(result.with_key, 1);
        let nas = &result.profiles[1];
        assert_eq!(nas.group.as_deref(), Some("Дом / Серверы"));
        assert!(matches!(
            &nas.connection,
            Connection::Ssh { username, port: 22, .. } if username == "me"
        ));
        assert!(is_duplicate(&result.profiles, nas));
    }

    #[test]
    fn windows_code_page_is_decoded() {
        let (bytes, _, _) = encoding_rs::WINDOWS_1251.encode(SAMPLE);
        let result = parse(&bytes, "me");
        assert_eq!(result.profiles[1].group.as_deref(), Some("Дом / Серверы"));
    }
}
