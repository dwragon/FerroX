//! `settings.toml`, next to the sessions file.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::session::default_store_path;

/// Application settings (`settings.toml` next to the sessions file).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Settings {
    /// `None` until the user has answered the first-start question.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_sessions: Option<bool>,
    /// The server monitor is on unless switched off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_monitor: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color_scheme: Option<String>,
    /// Theme of the window itself, apart from the terminal colours.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_theme: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub font_size: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub toolbar: Option<bool>,
    /// Colouring of addresses and error words in the terminal (on by default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub highlight: Option<bool>,
    /// The warning before protocols that send passwords unencrypted (on by
    /// default).
    /// Lock the vault after this many idle minutes; 0 is never.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_minutes: Option<u32>,
    /// Lock it with the screen and after sleep (on by default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_with_screen: Option<bool>,
    /// Reconnect a dropped SSH session (off by default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_reconnect: Option<bool>,
    /// Reopen the tabs of the last run (on by default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_tabs: Option<bool>,
    /// The user chose not to have a password vault.
    #[serde(default)]
    pub no_vault: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warn_cleartext: Option<bool>,
    /// Kept last: TOML tables follow plain values.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub hotkeys: BTreeMap<String, String>,
}

pub fn settings_path() -> PathBuf {
    default_store_path().with_file_name("settings.toml")
}

impl Settings {
    /// A missing or unreadable file means the question is asked again.
    pub fn load(path: &Path) -> Self {
        fs::read_to_string(path)
            .ok()
            .and_then(|text| toml::from_str(&text).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let write = || -> io::Result<()> {
            let parent = path.parent().unwrap_or(Path::new("."));
            fs::create_dir_all(parent)?;
            let mut file = tempfile::NamedTempFile::new_in(parent)?;
            let text = toml::to_string(self).map_err(io::Error::other)?;
            file.write_all(text.as_bytes())?;
            file.persist(path).map_err(|e| e.error)?;
            Ok(())
        };
        write().map_err(|e| format!("Не удалось сохранить настройки: {e}"))
    }
}
