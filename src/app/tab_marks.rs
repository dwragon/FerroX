//! What the user did to a tab: its own name, a colour, a pin.

use eframe::egui::{Color32, Context, Id, Key, Modal, RichText, TextEdit, Ui};
use serde::{Deserialize, Serialize};

use super::{dialog_frame, FerroxApp, ModalState, Tab};
use crate::session::Connection;
use crate::theme;

/// Stands for a local shell that has no saved profile.
pub(super) const LOCAL_SHELL: u64 = 0;
const MAX_NAME: usize = 60;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct TabMark {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Index into [`COLORS`] plus one; 0 is no colour.
    #[serde(default)]
    pub color: u8,
    #[serde(default)]
    pub pinned: bool,
    /// The title to return to when the own name is removed.
    #[serde(skip)]
    pub original: String,
}

const COLORS: [&str; 4] = ["красный", "оранжевый", "зелёный", "голубой"];

pub(super) fn color(index: u8) -> Option<Color32> {
    match index {
        1 => Some(theme::red()),
        2 => Some(theme::orange()),
        3 => Some(theme::green()),
        4 => Some(theme::cyan()),
        _ => None,
    }
}

/// What a tab is remembered by between starts.
pub(super) fn restore_key(tab: &Tab) -> Option<u64> {
    tab.profile_id.or_else(|| {
        matches!(tab.origin.connection, Connection::Local { .. }).then_some(LOCAL_SHELL)
    })
}

/// The colour entries of a tab's context menu; returns the picked one.
pub(super) fn color_menu(ui: &mut Ui, current: u8) -> Option<u8> {
    let mut picked = None;
    ui.menu_button("Цвет вкладки", |ui| {
        for index in 0..=COLORS.len() as u8 {
            let (label, tint) = match color(index) {
                Some(tint) => (COLORS[usize::from(index) - 1], tint),
                None => ("без цвета", theme::fg()),
            };
            let text = RichText::new(label).color(tint);
            if ui.selectable_label(current == index, text).clicked() {
                picked = Some(index);
                ui.close_menu();
            }
        }
    });
    picked
}

impl FerroxApp {
    pub(super) fn tab_mark(&self, id: u64) -> TabMark {
        self.tab_marks.get(&id).cloned().unwrap_or_default()
    }

    /// Called for every new tab: carry the mark over from the tab it
    /// replaces, or apply the one remembered for it.
    pub(super) fn adopt_mark(&mut self, tab: &mut Tab, replaced: Option<u64>) {
        let mark = replaced
            .and_then(|old| self.tab_marks.remove(&old))
            .or_else(|| {
                let key = restore_key(tab)?;
                self.pending_mark
                    .take_if(|(wanted, _)| *wanted == key)
                    .map(|(_, mark)| mark)
            });
        let Some(mut mark) = mark else {
            return;
        };
        mark.original = tab.title.clone();
        if let Some(name) = &mark.name {
            tab.title = name.clone();
        }
        self.tab_marks.insert(tab.id, mark);
    }

    pub(super) fn set_tab_color(&mut self, id: u64, color: u8) {
        self.tab_marks.entry(id).or_default().color = color;
    }

    /// Pinned tabs stay on the left, in the order they were pinned.
    pub(super) fn toggle_pin(&mut self, id: u64) {
        let mark = self.tab_marks.entry(id).or_default();
        mark.pinned = !mark.pinned;
        let active = self.tabs.get(self.active_tab).map(|tab| tab.id);
        let marks = &self.tab_marks;
        self.tabs
            .sort_by_key(|tab| !marks.get(&tab.id).is_some_and(|m| m.pinned));
        if let Some(position) = self.tabs.iter().position(|tab| Some(tab.id) == active) {
            self.active_tab = position;
        }
    }

    pub(super) fn open_rename_tab(&mut self, id: u64) {
        if let Some(tab) = self.tabs.iter().find(|tab| tab.id == id) {
            self.modal = ModalState::RenameTab {
                tab_id: id,
                name: tab.title.clone(),
            };
        }
    }

    fn rename_tab(&mut self, id: u64, name: &str) {
        let Some(tab) = self.tabs.iter_mut().find(|tab| tab.id == id) else {
            return;
        };
        let mark = self.tab_marks.entry(id).or_default();
        if mark.name.is_none() {
            mark.original = tab.title.clone();
        }
        let name: String = name.trim().chars().take(MAX_NAME).collect();
        if name.is_empty() {
            mark.name = None;
            tab.title = mark.original.clone();
        } else {
            mark.name = Some(name.clone());
            tab.title = name;
        }
    }

    pub(super) fn rename_tab_modal(&mut self, ctx: &Context, tab_id: u64, mut name: String) {
        let mut decision: Option<bool> = None;
        let response = Modal::new(Id::new("ferrox_rename_tab"))
            .backdrop_color(Color32::from_black_alpha(160))
            .frame(dialog_frame())
            .show(ctx, |ui| {
                ui.set_width(380.0);
                ui.label(RichText::new("Имя вкладки").size(20.0).color(theme::fg()));
                let field = ui.add(
                    TextEdit::singleline(&mut name)
                        .char_limit(MAX_NAME)
                        .desired_width(f32::INFINITY),
                );
                if ui.input(|i| i.key_pressed(Key::Enter)) {
                    decision = Some(true);
                } else {
                    field.request_focus();
                }
                ui.label(
                    RichText::new("Пустое имя вернёт исходное.")
                        .size(11.5)
                        .color(theme::muted()),
                );
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if theme::primary_button(ui, "Сохранить").clicked() {
                        decision = Some(true);
                    }
                    if theme::secondary_button(ui, "Отмена").clicked() {
                        decision = Some(false);
                    }
                });
            });
        if decision.is_none() && response.should_close() {
            decision = Some(false);
        }
        match decision {
            None => self.modal = ModalState::RenameTab { tab_id, name },
            Some(save) => {
                if save {
                    self.rename_tab(tab_id, &name);
                }
                self.focus_terminal = true;
            }
        }
    }
}
