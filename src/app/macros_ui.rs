//! The macro dock, the recording bar and the playback of macros.

use std::collections::VecDeque;

use eframe::egui::{
    self, Color32, Context, CornerRadius, Frame, Id, Label, Margin, Modal, RichText, ScrollArea,
    Stroke, TextEdit, Ui,
};

use super::{dialog_frame, field_label, FerroxApp, ModalState};
use crate::backend::BackendCommand;
use crate::macros::{is_secret_prompt, Macro, Recorder, Screen, MAX_DELAY_MS};
use crate::sanitize::display_text;
use crate::terminal::SessionStatus;
use crate::theme;

#[derive(Default)]
pub(super) struct MacroState {
    /// Recorder and the tab it listens to.
    pub recording: Option<(u64, Recorder)>,
    pub playing: Option<Playback>,
}

pub(super) struct Playback {
    name: String,
    lines: VecDeque<String>,
    targets: Vec<u64>,
    delay: f64,
    next: f64,
}

pub(super) struct MacroEditor {
    id: u64,
    name: String,
    text: String,
    delay: u64,
    note: Option<String>,
    error: Option<String>,
}

impl MacroEditor {
    fn new() -> Self {
        Self {
            id: 0,
            name: String::new(),
            text: String::new(),
            delay: 300,
            note: None,
            error: None,
        }
    }

    fn edit(item: &Macro) -> Self {
        Self {
            id: item.id,
            name: item.name.clone(),
            text: item.text.clone(),
            delay: item.delay_ms,
            ..Self::new()
        }
    }
}

impl FerroxApp {
    fn tab_index(&self, id: u64) -> Option<usize> {
        self.tabs.iter().position(|tab| tab.id == id)
    }

    fn tab_connected(&self, index: usize) -> bool {
        self.tabs[index]
            .terminal
            .lock()
            .is_ok_and(|term| matches!(term.status(), SessionStatus::Connected))
    }

    /// Show keyboard input to the recorder before it is sent.
    pub(super) fn record_input(&mut self, index: usize, inputs: &[Vec<u8>], now: f64) {
        let Some(tab) = self.tabs.get(index) else {
            return;
        };
        let Some((id, recorder)) = &mut self.macro_state.recording else {
            return;
        };
        if *id != tab.id {
            return;
        }
        if let Ok(term) = tab.terminal.lock() {
            for bytes in inputs {
                recorder.input(bytes, &*term, now);
            }
        }
    }

    pub(super) fn record_paste(&mut self, targets: &[usize], text: &str, now: f64) {
        let Some((id, recorder)) = &mut self.macro_state.recording else {
            return;
        };
        for &index in targets {
            if let Some(tab) = self.tabs.get(index).filter(|tab| tab.id == *id) {
                if let Ok(term) = tab.terminal.lock() {
                    recorder.paste(text, &*term, now);
                }
            }
        }
    }

    fn start_recording(&mut self) {
        if let Some(tab) = self.tabs.get(self.active_tab) {
            self.macro_state.recording = Some((tab.id, Recorder::default()));
            self.focus_terminal = true;
        }
    }

    /// Stop and let the user review the text before anything is saved.
    fn stop_recording(&mut self, now: f64) {
        let Some((id, recorder)) = self.macro_state.recording.take() else {
            return;
        };
        let (text, skipped) = match self.tab_index(id) {
            Some(index) => match self.tabs[index].terminal.lock() {
                Ok(term) => recorder.finish(&*term, now),
                Err(_) => (recorder.lines().join("\n"), recorder.skipped),
            },
            None => (recorder.lines().join("\n"), recorder.skipped),
        };
        let mut editor = MacroEditor::new();
        editor.text = text;
        let mut note = String::from(
            "Проверьте запись перед сохранением: макросы хранятся открытым текстом, \
             пароли и токены в командах оставлять нельзя.",
        );
        if skipped > 0 {
            note.push_str(&format!(
                " Не записано строк: {skipped} (ввод не отображался на экране или это была \
                 многострочная вставка)."
            ));
        }
        editor.note = Some(note);
        self.modal = ModalState::Macro(editor);
    }

    fn start_playback(&mut self, id: u64, now: f64) {
        let Some(item) = self.macros.get(id).cloned() else {
            return;
        };
        let targets: Vec<u64> = self
            .input_targets()
            .into_iter()
            .filter(|&index| index < self.tabs.len() && self.tab_connected(index))
            .map(|index| self.tabs[index].id)
            .collect();
        if targets.is_empty() {
            self.set_toast("Нет подключённого терминала для макроса.", true, now);
            return;
        }
        self.macro_state.playing = Some(Playback {
            name: item.name.clone(),
            lines: item.text.lines().map(str::to_owned).collect(),
            targets,
            delay: item.delay_ms as f64 / 1000.0,
            next: now,
        });
        self.focus_terminal = true;
    }

    /// Ask before sending to several servers at once or to production.
    fn request_playback(&mut self, id: u64, now: f64) {
        let targets = self.input_targets();
        if targets.len() > 1 || targets.iter().any(|&i| self.is_production(i)) {
            self.modal = ModalState::ConfirmRunMacro { id };
        } else {
            self.start_playback(id, now);
        }
    }

    /// Why the next line must not be sent to this tab, if anything.
    fn playback_obstacle(&self, id: u64) -> Option<&'static str> {
        let Some(index) = self.tab_index(id) else {
            return Some("вкладка закрыта");
        };
        if !self.tab_connected(index) {
            return Some("сессия отключилась");
        }
        let Ok(term) = self.tabs[index].terminal.lock() else {
            return Some("терминал недоступен");
        };
        if term.full_screen() {
            return Some("открыта полноэкранная программа");
        }
        is_secret_prompt(&term.before_cursor()).then_some("сервер спрашивает пароль")
    }

    /// Advance the recorder and the running macro.
    pub(super) fn tick_macros(&mut self, ctx: &Context, now: f64) {
        if let Some((id, _)) = self.macro_state.recording {
            match self.tab_index(id) {
                Some(index) => {
                    if let (Some((_, recorder)), Ok(term)) = (
                        &mut self.macro_state.recording,
                        self.tabs[index].terminal.lock(),
                    ) {
                        recorder.poll(&*term, now);
                        if recorder.waiting() {
                            ctx.request_repaint_after(std::time::Duration::from_millis(100));
                        }
                    }
                }
                None if !self.has_blocking_modal() => self.stop_recording(now),
                None => {}
            }
        }

        let Some(playing) = &self.macro_state.playing else {
            return;
        };
        if now < playing.next {
            ctx.request_repaint_after(std::time::Duration::from_secs_f64(playing.next - now));
            return;
        }
        let obstacle = playing
            .targets
            .iter()
            .find_map(|&id| self.playback_obstacle(id));
        if let Some(reason) = obstacle {
            let text = format!("Макрос «{}» остановлен: {reason}.", playing.name);
            self.macro_state.playing = None;
            self.set_toast(&text, true, now);
            return;
        }
        let Some(playing) = &mut self.macro_state.playing else {
            return;
        };
        if let Some(line) = playing.lines.pop_front() {
            let mut bytes = line.into_bytes();
            bytes.push(b'\r');
            for tab in self
                .tabs
                .iter()
                .filter(|tab| playing.targets.contains(&tab.id))
            {
                if let Some(tx) = &tab.command_tx {
                    let _ = tx.send(BackendCommand::Input(bytes.clone()));
                }
            }
            playing.next = now + playing.delay;
        }
        if playing.lines.is_empty() {
            self.macro_state.playing = None;
        }
        ctx.request_repaint();
    }

    /// Bar above the terminal while something is being recorded or played.
    pub(super) fn macro_bar(&mut self, ui: &mut Ui, now: f64) {
        if let Some((id, recorder)) = &self.macro_state.recording {
            let title = self
                .tab_index(*id)
                .map(|index| self.tabs[index].title.clone())
                .unwrap_or_default();
            let text = format!(
                "● Запись макроса: {} · строк: {}",
                display_text(&title, 40),
                recorder.lines().len()
            );
            let (mut stop, mut cancel) = (false, false);
            strip(theme::red()).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(RichText::new(text).size(12.0).color(theme::bg_deep()));
                    stop = ui.button("Остановить и проверить").clicked();
                    cancel = ui.button("Отменить").clicked();
                });
            });
            if stop {
                self.stop_recording(now);
            } else if cancel {
                self.macro_state.recording = None;
                self.focus_terminal = true;
            }
        }
        if let Some(playing) = &self.macro_state.playing {
            let text = format!(
                "▶ Макрос «{}»: осталось строк {}",
                display_text(&playing.name, 40),
                playing.lines.len()
            );
            let mut stop = false;
            strip(theme::cyan()).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(RichText::new(text).size(12.0).color(theme::bg_deep()));
                    stop = ui.button("Остановить").clicked();
                });
            });
            if stop {
                self.macro_state.playing = None;
                self.focus_terminal = true;
            }
        }
    }

    pub(super) fn macros_dock_ui(&mut self, ui: &mut Ui, now: f64) {
        ui.label(RichText::new("Макросы").size(14.5).color(theme::fg()));
        ui.label(
            RichText::new("Наборы команд для активного терминала")
                .size(11.5)
                .color(theme::muted()),
        );
        ui.add_space(8.0);
        let connected = self.active_tab < self.tabs.len() && self.tab_connected(self.active_tab);
        let busy = self.macro_state.recording.is_some() || self.macro_state.playing.is_some();
        ui.horizontal(|ui| {
            ui.add_enabled_ui(connected && !busy, |ui| {
                if theme::primary_button(ui, "● Записать").clicked() {
                    self.start_recording();
                }
            });
            if theme::secondary_button(ui, "+ Новый").clicked() {
                self.modal = ModalState::Macro(MacroEditor::new());
            }
        });
        ui.add_space(8.0);
        if self.macros.all().is_empty() {
            ui.label(
                RichText::new("Пока пусто. Запишите команды из терминала или добавьте вручную.")
                    .size(12.0)
                    .color(theme::faint()),
            );
        }
        let (mut run, mut edit, mut delete) = (None, None, None);
        ScrollArea::vertical().show(ui, |ui| {
            for item in self.macros.all() {
                Frame::new()
                    .fill(theme::bg_surface())
                    .stroke(Stroke::new(1.0_f32, theme::border()))
                    .corner_radius(CornerRadius::same(9))
                    .inner_margin(Margin::same(10))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.add(Label::new(RichText::new(&item.name).color(theme::fg())).truncate());
                        for line in item.lines().iter().take(3) {
                            ui.add(
                                Label::new(
                                    RichText::new(display_text(line, 80))
                                        .monospace()
                                        .size(11.5)
                                        .color(theme::cyan()),
                                )
                                .truncate(),
                            );
                        }
                        if item.lines().len() > 3 {
                            ui.label(
                                RichText::new(format!("… всего строк: {}", item.lines().len()))
                                    .size(11.0)
                                    .color(theme::faint()),
                            );
                        }
                        ui.horizontal(|ui| {
                            if ui
                                .add_enabled(connected && !busy, egui::Button::new("▶ Запустить"))
                                .clicked()
                            {
                                run = Some(item.id);
                            }
                            if ui.button("✏").on_hover_text("Изменить").clicked() {
                                edit = Some(MacroEditor::edit(item));
                            }
                            if ui.button("×").on_hover_text("Удалить").clicked() {
                                delete = Some((item.id, item.name.clone()));
                            }
                        });
                    });
            }
        });
        if let Some(id) = run {
            self.request_playback(id, now);
        }
        if let Some(editor) = edit {
            self.modal = ModalState::Macro(editor);
        }
        if let Some((id, name)) = delete {
            self.modal = ModalState::ConfirmDeleteMacro { id, name };
        }
    }

    pub(super) fn macro_editor_modal(&mut self, ctx: &Context, mut state: MacroEditor) {
        let (mut save, mut close) = (false, false);
        Modal::new(Id::new("ferrox_macro_editor"))
            .backdrop_color(Color32::from_black_alpha(160))
            .frame(dialog_frame())
            .show(ctx, |ui| {
                ui.set_width(540.0);
                let title = if state.id == 0 {
                    "Новый макрос"
                } else {
                    "Изменить макрос"
                };
                ui.label(RichText::new(title).size(20.0).color(theme::fg()));
                if let Some(note) = &state.note {
                    ui.add(
                        Label::new(RichText::new(note).size(12.0).color(theme::orange())).wrap(),
                    );
                }
                field_label(ui, "Название");
                ui.add(
                    TextEdit::singleline(&mut state.name)
                        .desired_width(f32::INFINITY)
                        .margin(Margin::symmetric(10, 7)),
                );
                field_label(ui, "Команды, по одной в строке");
                let height = (ui.ctx().screen_rect().height() - 360.0).clamp(100.0, 260.0);
                ScrollArea::vertical().max_height(height).show(ui, |ui| {
                    ui.add(
                        TextEdit::multiline(&mut state.text)
                            .code_editor()
                            .desired_rows(8)
                            .desired_width(f32::INFINITY),
                    );
                });
                field_label(ui, "Пауза между строками");
                ui.add(
                    egui::Slider::new(&mut state.delay, 0..=MAX_DELAY_MS)
                        .logarithmic(true)
                        .suffix(" мс"),
                );
                if let Some(error) = &state.error {
                    ui.label(RichText::new(error).size(12.0).color(theme::red()));
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    save = theme::primary_button(ui, "Сохранить").clicked();
                    close = theme::secondary_button(ui, "Отмена").clicked();
                });
            });
        // A click outside must not throw the text away, so only buttons close.
        if save {
            let item = Macro {
                id: state.id,
                name: state.name.clone(),
                text: state.text.clone(),
                delay_ms: state.delay,
            };
            match self.macros.save(item) {
                Ok(()) => {
                    self.focus_terminal = true;
                    return;
                }
                Err(error) => state.error = Some(error),
            }
        }
        if close {
            self.focus_terminal = true;
        } else {
            self.modal = ModalState::Macro(state);
        }
    }

    /// Returns through `self.modal` while the question is still open.
    pub(super) fn macro_confirm_modal(&mut self, ctx: &Context, modal: ModalState, now: f64) {
        let production = match &modal {
            ModalState::ConfirmRunMacro { .. } => self.production_titles(&self.input_targets()),
            _ => Vec::new(),
        };
        let (title, detail, action) = match &modal {
            ModalState::ConfirmRunMacro { id } => (
                "Запустить макрос?".to_owned(),
                format!(
                    "Команды уйдут в терминалы: {}.\n{}",
                    self.input_targets().len(),
                    self.macros
                        .get(*id)
                        .map(|m| display_text(&m.name, 80))
                        .unwrap_or_default()
                ),
                "Запустить",
            ),
            ModalState::ConfirmDeleteMacro { name, .. } => (
                "Удалить макрос?".to_owned(),
                display_text(name, 80),
                "Удалить",
            ),
            _ => return,
        };
        let mut decision = None;
        let response = Modal::new(Id::new("ferrox_macro_confirm"))
            .backdrop_color(Color32::from_black_alpha(160))
            .frame(dialog_frame())
            .show(ctx, |ui| {
                ui.set_width(440.0);
                ui.label(RichText::new(title).size(18.0).color(theme::fg()));
                super::env_ui::production_warning(ui, &production);
                ui.label(RichText::new(detail).color(theme::muted()));
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if theme::primary_button(ui, action).clicked() {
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
        match (decision, modal) {
            (None, modal) => self.modal = modal,
            (Some(true), ModalState::ConfirmRunMacro { id }) => self.start_playback(id, now),
            (Some(true), ModalState::ConfirmDeleteMacro { id, .. }) => {
                if let Err(error) = self.macros.remove(id) {
                    self.set_toast(&error, true, now);
                }
            }
            (Some(false), _) => self.focus_terminal = true,
            _ => {}
        }
    }
}

fn strip(color: Color32) -> Frame {
    Frame::new()
        .fill(color)
        .inner_margin(Margin::symmetric(14, 4))
}
