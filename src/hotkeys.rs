//! Rebindable application shortcuts. Everything else goes to the terminal, so
//! a binding has to be a combination the shell does not normally receive.

use std::collections::BTreeMap;

use eframe::egui::{Key, KeyboardShortcut, Modifiers};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HotAction {
    NewLocal,
    CloseTab,
    NextTab,
    PrevTab,
    Find,
    Duplicate,
    Reconnect,
    Settings,
}

impl HotAction {
    pub const ALL: [HotAction; 8] = [
        Self::NewLocal,
        Self::CloseTab,
        Self::NextTab,
        Self::PrevTab,
        Self::Find,
        Self::Duplicate,
        Self::Reconnect,
        Self::Settings,
    ];

    pub fn id(self) -> &'static str {
        match self {
            Self::NewLocal => "new_local",
            Self::CloseTab => "close_tab",
            Self::NextTab => "next_tab",
            Self::PrevTab => "prev_tab",
            Self::Find => "find",
            Self::Duplicate => "duplicate",
            Self::Reconnect => "reconnect",
            Self::Settings => "settings",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::NewLocal => "Новый локальный терминал",
            Self::CloseTab => "Закрыть вкладку",
            Self::NextTab => "Следующая вкладка",
            Self::PrevTab => "Предыдущая вкладка",
            Self::Find => "Поиск в выводе",
            Self::Duplicate => "Дублировать вкладку",
            Self::Reconnect => "Переподключить",
            Self::Settings => "Настройки",
        }
    }

    fn default_shortcut(self) -> KeyboardShortcut {
        let both = Modifiers::CTRL | Modifiers::SHIFT;
        let (modifiers, key) = match self {
            Self::NewLocal => (both, Key::T),
            Self::CloseTab => (both, Key::W),
            Self::NextTab => (Modifiers::CTRL, Key::Tab),
            Self::PrevTab => (both, Key::Tab),
            Self::Find => (both, Key::F),
            Self::Duplicate => (both, Key::D),
            Self::Reconnect => (both, Key::R),
            Self::Settings => (both, Key::S),
        };
        KeyboardShortcut::new(modifiers, key)
    }
}

/// Two modifiers, a function key with one, or Ctrl+Tab. C, V and X are taken
/// by the clipboard.
pub fn allowed(modifiers: Modifiers, key: Key) -> bool {
    let count = [modifiers.ctrl, modifiers.shift, modifiers.alt]
        .iter()
        .filter(|held| **held)
        .count();
    let function = key.name().len() > 1 && key.name().starts_with('F');
    !matches!(key, Key::C | Key::V | Key::X | Key::Escape)
        && (count >= 2 || (count == 1 && (function || (modifiers.ctrl && key == Key::Tab))))
}

pub fn format(shortcut: KeyboardShortcut) -> String {
    let m = shortcut.modifiers;
    let mut text = String::new();
    for (held, name) in [(m.ctrl, "Ctrl+"), (m.alt, "Alt+"), (m.shift, "Shift+")] {
        if held {
            text.push_str(name);
        }
    }
    text.push_str(shortcut.logical_key.name());
    text
}

pub fn parse(text: &str) -> Option<KeyboardShortcut> {
    let mut parts: Vec<&str> = text.split('+').collect();
    let key = Key::from_name(parts.pop()?)?;
    let mut modifiers = Modifiers::NONE;
    for part in parts {
        modifiers |= match part {
            "Ctrl" => Modifiers::CTRL,
            "Alt" => Modifiers::ALT,
            "Shift" => Modifiers::SHIFT,
            _ => return None,
        };
    }
    allowed(modifiers, key).then(|| KeyboardShortcut::new(modifiers, key))
}

/// The binding in force: the saved one if it is valid, else the default.
pub fn binding(saved: &BTreeMap<String, String>, action: HotAction) -> KeyboardShortcut {
    saved
        .get(action.id())
        .and_then(|text| parse(text))
        .unwrap_or_else(|| action.default_shortcut())
}

/// All bindings, those with more modifiers first: egui lets `Ctrl+Tab` also
/// match `Ctrl+Shift+Tab`.
pub fn bindings(saved: &BTreeMap<String, String>) -> Vec<(HotAction, KeyboardShortcut)> {
    let mut all: Vec<_> = HotAction::ALL
        .iter()
        .map(|action| (*action, binding(saved, *action)))
        .collect();
    all.sort_by_key(|(_, s)| {
        let m = s.modifiers;
        std::cmp::Reverse(u8::from(m.ctrl) + u8::from(m.alt) + u8::from(m.shift))
    });
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid_unique_and_survive_a_round_trip() {
        let mut seen = Vec::new();
        for action in HotAction::ALL {
            let shortcut = action.default_shortcut();
            assert_eq!(parse(&format(shortcut)), Some(shortcut), "{action:?}");
            assert!(!seen.contains(&shortcut));
            seen.push(shortcut);
        }
    }

    #[test]
    fn keys_the_shell_needs_cannot_be_taken() {
        for text in [
            "Ctrl+R",
            "A",
            "Shift+A",
            "Alt+B",
            "Ctrl+Shift+V",
            "Ctrl+Nope",
        ] {
            assert_eq!(parse(text), None, "{text}");
        }
        assert!(parse("Ctrl+F5").is_some());
        assert!(parse("Ctrl+Alt+R").is_some());
    }
}
