//! Session logging: the first-start question, the switches and the files.

use std::process::{Command, Stdio};

use eframe::egui::{Color32, Context, Id, Label, Modal, RichText, Ui};

use super::{dialog_frame, FerroxApp, ModalState};
use crate::sessionlog::{log_dir, settings_path, SessionLog};
use crate::theme;

impl FerroxApp {
    fn logging_enabled(&self) -> bool {
        // Nothing is written before the user has seen the question.
        self.settings.log_sessions == Some(true)
    }

    /// Start a log for the tab unless it already has one.
    pub(super) fn start_log(&mut self, index: usize, now: f64) {
        let Some(tab) = self.tabs.get(index) else {
            return;
        };
        let Ok(mut term) = tab.terminal.lock() else {
            return;
        };
        if term.log.is_some() {
            return;
        }
        match SessionLog::create(&log_dir(), &tab.title, &tab.subtitle) {
            Ok(log) => term.log = Some(log),
            Err(err) => {
                drop(term);
                self.set_toast(&format!("Лог сессии не создан: {err}"), true, now);
            }
        }
    }

    pub(super) fn start_log_if_enabled(&mut self, tab_id: u64) {
        if self.logging_enabled() {
            if let Some(index) = self.tabs.iter().position(|tab| tab.id == tab_id) {
                self.start_log(index, self.clock);
            }
        }
    }

    /// Flush and close the logs, e.g. before the window goes away.
    pub(super) fn stop_logs(&mut self) {
        for tab in &self.tabs {
            if let Ok(mut term) = tab.terminal.lock() {
                term.log = None;
            }
        }
    }

    fn set_logging(&mut self, enabled: bool, now: f64) {
        self.settings.log_sessions = Some(enabled);
        if let Err(err) = self.settings.save(&settings_path()) {
            self.set_toast(&err, true, now);
        }
        if enabled {
            for index in 0..self.tabs.len() {
                self.start_log(index, now);
            }
        } else {
            self.stop_logs();
        }
    }

    /// Start or stop the log of the current tab only.
    pub(super) fn toggle_tab_log(&mut self, now: f64) {
        let Some(tab) = self.tabs.get(self.active_tab) else {
            return;
        };
        let running = tab.terminal.lock().is_ok_and(|term| term.log.is_some());
        if running {
            if let Ok(mut term) = tab.terminal.lock() {
                term.log = None;
            }
            self.set_toast("Запись этой вкладки остановлена.", false, now);
        } else {
            self.start_log(self.active_tab, now);
            self.set_toast("Эта вкладка записывается в лог.", false, now);
        }
    }

    /// Global switch in the settings window.
    pub(super) fn logging_settings(&mut self, ui: &mut Ui) {
        let now = self.clock;
        let mut enabled = self.logging_enabled();
        if ui
            .checkbox(&mut enabled, "Писать сессии в файл")
            .on_hover_text(log_dir().display().to_string())
            .changed()
        {
            self.set_logging(enabled, now);
        }
        ui.horizontal(|ui| {
            if ui.small_button("Папка логов").clicked() {
                self.open_log_folder(now);
            }
            if ui.small_button("Копировать путь").clicked() {
                ui.ctx().copy_text(log_dir().display().to_string());
            }
        });
    }

    pub(super) fn open_log_folder(&mut self, now: f64) {
        use std::os::unix::fs::DirBuilderExt;
        let dir = log_dir();
        // Only our own directory is handed over, as a single argument.
        let opened = std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .and_then(|()| {
                Command::new("xdg-open")
                    .arg(std::path::absolute(&dir)?)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
            });
        match opened {
            Ok(mut child) => {
                std::thread::spawn(move || child.wait());
            }
            Err(err) => self.set_toast(&format!("Не удалось открыть папку: {err}"), true, now),
        }
    }

    pub(super) fn logging_question_modal(&mut self, ctx: &Context, now: f64) {
        let mut answer = None;
        Modal::new(Id::new("ferrox_ask_logging"))
            .backdrop_color(Color32::from_black_alpha(160))
            .frame(dialog_frame())
            .show(ctx, |ui| {
                ui.set_width(500.0);
                ui.label(
                    RichText::new("Записывать сессии в файл?")
                        .size(20.0)
                        .color(theme::fg()),
                );
                ui.add_space(6.0);
                ui.add(
                    Label::new(
                        "FerroX по умолчанию сохраняет всё, что показано в терминале, \
                         в отдельный файл на каждую сессию. Нажатия клавиш не пишутся, \
                         поэтому скрытый ввод паролей в лог не попадает.",
                    )
                    .wrap(),
                );
                ui.add(
                    Label::new(
                        RichText::new(
                            "Всё выведенное на экран, включая токены и содержимое файлов \
                             с секретами, останется на диске незашифрованным.",
                        )
                        .color(theme::orange()),
                    )
                    .wrap(),
                );
                ui.add(
                    Label::new(
                        RichText::new(log_dir().display().to_string())
                            .monospace()
                            .size(11.5)
                            .color(theme::cyan()),
                    )
                    .wrap(),
                );
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if theme::primary_button(ui, "Оставить запись").clicked() {
                        answer = Some(true);
                    }
                    if theme::secondary_button(ui, "Не записывать").clicked() {
                        answer = Some(false);
                    }
                });
                ui.label(
                    RichText::new("Изменить выбор можно в настройках.")
                        .size(11.0)
                        .color(theme::faint()),
                );
            });
        match answer {
            Some(enabled) => self.set_logging(enabled, now),
            None => self.modal = ModalState::AskLogging,
        }
    }
}
