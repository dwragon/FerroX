//! The "import from MobaXterm" dialog.

use std::path::PathBuf;

use eframe::egui::{Color32, Context, Id, Margin, Modal, RichText, TextEdit};

use super::{dialog_frame, FerroxApp, ModalState};
use crate::import::{self, Imported};
use crate::session::expand_tilde;
use crate::theme;

pub(super) struct ImportState {
    path: String,
    user: String,
    preview: Option<Result<Imported, String>>,
}

impl ImportState {
    pub(super) fn new(file: Option<PathBuf>) -> Self {
        let mut state = Self {
            path: file
                .map(|path| path.to_string_lossy().into_owned())
                .unwrap_or_default(),
            user: std::env::var("USER").unwrap_or_default(),
            preview: None,
        };
        if !state.path.is_empty() {
            state.load();
        }
        state
    }

    fn load(&mut self) {
        let path = expand_tilde(self.path.trim());
        self.preview = Some(import::read(&path, &self.user));
    }
}

pub(super) fn is_moba_export(path: &std::path::Path) -> bool {
    path.extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("mxtsessions"))
}

impl FerroxApp {
    pub(super) fn import_modal(&mut self, ctx: &Context, mut state: ImportState, now: f64) {
        let mut close = false;
        let mut confirm = false;
        let response = Modal::new(Id::new("ferrox_import"))
            .backdrop_color(Color32::from_black_alpha(160))
            .frame(dialog_frame())
            .show(ctx, |ui| {
                ui.set_width(520.0);
                ui.label(
                    RichText::new("Импорт из MobaXterm")
                        .size(20.0)
                        .color(theme::fg()),
                );
                ui.label(
                    RichText::new(
                        "Файл .mxtsessions можно перетащить в окно. Берутся только SSH-сессии: адрес, порт, пользователь и папка. Пароли не читаются.",
                    )
                    .size(12.5)
                    .color(theme::muted()),
                );
                ui.add_space(6.0);
                ui.label(RichText::new("Файл").size(12.0).color(theme::muted()));
                let mut changed = ui
                    .add(
                        TextEdit::singleline(&mut state.path)
                            .hint_text("~/Downloads/MobaXterm Sessions.mxtsessions")
                            .desired_width(f32::INFINITY)
                            .margin(Margin::symmetric(10, 7)),
                    )
                    .changed();
                ui.label(
                    RichText::new("Пользователь для сессий, где он не указан")
                        .size(12.0)
                        .color(theme::muted()),
                );
                changed |= ui
                    .add(
                        TextEdit::singleline(&mut state.user)
                            .desired_width(f32::INFINITY)
                            .margin(Margin::symmetric(10, 7)),
                    )
                    .changed();
                if changed {
                    state.preview = None;
                }
                let mut new_count = 0;
                match &state.preview {
                    Some(Ok(found)) => {
                        new_count = found
                            .profiles
                            .iter()
                            .filter(|p| !import::is_duplicate(self.repo.sessions(), p))
                            .count();
                        let mut lines = vec![format!(
                            "SSH-сессий: {}, из них новых: {new_count}.",
                            found.profiles.len()
                        )];
                        for (count, what) in [
                            (found.other_protocols, "Других протоколов пропущено"),
                            (found.invalid, "С недопустимыми данными пропущено"),
                            (found.without_user, "Получат пользователя по умолчанию"),
                            (found.with_key, "С ключом (путь нужно указать заново)"),
                        ] {
                            if count > 0 {
                                lines.push(format!("{what}: {count}."));
                            }
                        }
                        for line in lines {
                            ui.label(RichText::new(line).size(12.5).color(theme::cyan()));
                        }
                    }
                    Some(Err(message)) => {
                        ui.label(RichText::new(message).size(12.5).color(theme::red()));
                    }
                    None => {}
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if new_count > 0 {
                        confirm = theme::primary_button(ui, "Импортировать").clicked();
                    } else if theme::primary_button(ui, "Прочитать файл").clicked() {
                        state.load();
                    }
                    close = theme::secondary_button(ui, "Отмена").clicked();
                });
            });
        if confirm {
            self.import_sessions(&state, now);
        } else if !close && !response.should_close() {
            self.modal = ModalState::Import(state);
        }
    }

    fn import_sessions(&mut self, state: &ImportState, now: f64) {
        let Some(Ok(found)) = &state.preview else {
            return;
        };
        let mut added = 0;
        for profile in &found.profiles {
            if import::is_duplicate(self.repo.sessions(), profile) {
                continue;
            }
            if let Err(message) = self.repo.add(profile.clone()) {
                self.set_toast(&format!("Импорт прерван: {message}"), true, now);
                return;
            }
            added += 1;
        }
        self.set_toast(&format!("Импортировано сессий: {added}."), false, now);
    }
}
