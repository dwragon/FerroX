//! "Open every session of a folder": a few connections at a time.

use eframe::egui::{Color32, Context, Id, Modal, RichText};

use super::env_ui::production_warning;
use super::{dialog_frame, FerroxApp, ModalState};
use crate::sanitize::display_text;
use crate::session::{folder_contains, Environment};
use crate::terminal::SessionStatus;
use crate::theme;

/// SSH connections that may be logging in at once.
const PARALLEL: usize = 4;
/// Larger folders are confirmed first.
const ASK_ABOVE: usize = 8;

impl FerroxApp {
    /// Sessions of the folder and its subfolders, by name.
    fn folder_sessions(&self, folder: &str) -> Vec<u64> {
        let mut found: Vec<_> = self
            .repo
            .sessions()
            .iter()
            .filter(|p| {
                p.group
                    .as_deref()
                    .is_some_and(|g| folder_contains(folder, g))
            })
            .collect();
        found.sort_by_key(|p| p.name.to_lowercase());
        found.iter().map(|p| p.id).collect()
    }

    /// Whether the profile has a tab that is connected or still trying.
    fn has_live_tab(&self, id: u64) -> bool {
        self.tabs.iter().any(|tab| {
            tab.profile_id == Some(id)
                && tab
                    .terminal
                    .lock()
                    .is_ok_and(|term| !term.status().is_terminal())
        })
    }

    pub(super) fn request_open_folder(&mut self, folder: String, now: f64) {
        let ids = self.folder_sessions(&folder);
        let waiting = ids.iter().filter(|&&id| !self.has_live_tab(id)).count();
        if waiting == 0 {
            self.set_toast("Все сессии этой папки уже открыты.", false, now);
        } else if waiting > ASK_ABOVE {
            self.modal = ModalState::ConfirmOpenFolder {
                folder,
                count: waiting,
            };
        } else {
            self.folder_queue = ids.into();
        }
    }

    /// Start the next queued session when nothing waits for the user.
    pub(super) fn open_queued(&mut self, ctx: &Context, now: f64) {
        if self.folder_queue.is_empty()
            || self.vault_prompt
            || !matches!(self.modal, ModalState::None)
            || !self.host_prompts.is_empty()
        {
            return;
        }
        let tabs = &self.tabs;
        self.folder_launched.retain(|id| {
            tabs.iter().any(|tab| {
                tab.id == *id
                    && tab.is_ssh
                    && tab
                        .terminal
                        .lock()
                        .is_ok_and(|term| matches!(term.status(), SessionStatus::Connecting))
            })
        });
        if self.folder_launched.len() >= PARALLEL {
            ctx.request_repaint_after(std::time::Duration::from_millis(300));
            return;
        }
        let Some(id) = self.folder_queue.pop_front() else {
            return;
        };
        ctx.request_repaint();
        let Some(profile) = self.repo.get(id).cloned() else {
            return;
        };
        if self.has_live_tab(id) {
            return;
        }
        // A tab that lost its connection is replaced rather than doubled.
        let dead: Vec<u64> = self
            .tabs
            .iter()
            .filter(|tab| tab.profile_id == Some(id))
            .map(|tab| tab.id)
            .collect();
        for tab in dead {
            if let Some(mark) = self.tab_marks.get(&tab) {
                self.pending_mark = Some((id, mark.clone()));
            }
            self.close_tab(tab);
        }
        self.folder_launched.push(self.next_tab_id);
        self.replace_tab = None;
        self.begin_connect(ctx, &profile, now);
    }

    pub(super) fn open_folder_modal(&mut self, ctx: &Context, folder: String, count: usize) {
        let ids = self.folder_sessions(&folder);
        let production: Vec<String> = ids
            .iter()
            .filter_map(|&id| self.repo.get(id))
            .filter(|p| p.environment == Environment::Production)
            .map(|p| p.name.clone())
            .collect();
        let mut decision: Option<bool> = None;
        let response = Modal::new(Id::new("ferrox_confirm_open_folder"))
            .backdrop_color(Color32::from_black_alpha(160))
            .frame(dialog_frame())
            .show(ctx, |ui| {
                ui.set_width(440.0);
                ui.label(
                    RichText::new("Открыть все сессии?")
                        .size(20.0)
                        .color(theme::fg()),
                );
                ui.label(
                    RichText::new(format!(
                        "Папка «{}»: будет открыто вкладок — {count}.",
                        display_text(&folder, 80)
                    ))
                    .size(13.0)
                    .color(theme::muted()),
                );
                production_warning(ui, &production);
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if theme::primary_button(ui, "Открыть").clicked() {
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
            None => self.modal = ModalState::ConfirmOpenFolder { folder, count },
            Some(true) => self.folder_queue = ids.into(),
            Some(false) => {}
        }
    }
}
