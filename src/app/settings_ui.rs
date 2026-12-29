//! The settings window and the "about" dialog.

use eframe::egui::{
    self, Color32, Context, Event, Id, Key, Label, Modal, Modifiers, RichText, ScrollArea, Sense,
    Ui, Vec2,
};

use super::{dialog_frame, FerroxApp, ModalState};
use crate::hotkeys::{self, HotAction};
use crate::schemes::{self, SCHEMES};
use crate::terminal::rgb;
use crate::theme;

#[derive(Default)]
pub(super) struct SettingsState {
    capturing: Option<HotAction>,
    error: Option<String>,
}

impl FerroxApp {
    pub(super) fn open_settings(&mut self) {
        self.modal = ModalState::Settings(SettingsState::default());
    }

    pub(super) fn apply_appearance(&self) {
        schemes::apply(
            self.settings.color_scheme.as_deref(),
            self.settings.font_size,
        );
        schemes::set_highlight(self.settings.highlight != Some(false));
    }

    /// Read the pressed combination while a binding is being changed.
    fn capture_hotkey(&mut self, ctx: &Context, state: &mut SettingsState, now: f64) {
        let Some(action) = state.capturing else {
            return;
        };
        let pressed = ctx.input(|input| {
            input.events.iter().find_map(|event| match event {
                Event::Key {
                    key,
                    pressed: true,
                    modifiers,
                    ..
                } => Some(Some((*key, *modifiers))),
                Event::Copy | Event::Cut | Event::Paste(_) => Some(None),
                _ => None,
            })
        });
        let Some(pressed) = pressed else {
            return;
        };
        let Some((key, held)) = pressed else {
            state.error = Some("C, V и X заняты буфером обмена.".into());
            return;
        };
        if key == Key::Escape {
            state.capturing = None;
            state.error = None;
            return;
        }
        let mut modifiers = Modifiers::NONE;
        modifiers.ctrl = held.ctrl;
        modifiers.alt = held.alt;
        modifiers.shift = held.shift;
        if !hotkeys::allowed(modifiers, key) {
            state.error = Some(
                "Нужны два модификатора (например Ctrl+Shift), F-клавиша с модификатором или Ctrl+Tab."
                    .into(),
            );
            return;
        }
        let shortcut = egui::KeyboardShortcut::new(modifiers, key);
        let taken = HotAction::ALL.into_iter().find(|other| {
            *other != action && hotkeys::binding(&self.settings.hotkeys, *other) == shortcut
        });
        if let Some(other) = taken {
            state.error = Some(format!("Уже занято: «{}».", other.label()));
            return;
        }
        self.settings
            .hotkeys
            .insert(action.id().to_owned(), hotkeys::format(shortcut));
        self.save_settings(now);
        state.capturing = None;
        state.error = None;
    }

    pub(super) fn settings_modal(&mut self, ctx: &Context, mut state: SettingsState, now: f64) {
        let capturing = state.capturing.is_some();
        self.capture_hotkey(ctx, &mut state, now);
        let mut close = false;
        let height = (ctx.screen_rect().height() - 150.0).clamp(200.0, 640.0);
        let response = Modal::new(Id::new("ferrox_settings"))
            .backdrop_color(Color32::from_black_alpha(160))
            .frame(dialog_frame())
            .show(ctx, |ui| {
                ui.set_width(560.0);
                ui.label(RichText::new("Настройки").size(20.0).color(theme::fg()));
                ScrollArea::vertical().max_height(height).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    self.appearance_settings(ui, now);
                    self.behaviour_settings(ui, now);
                    self.password_settings(ui, ctx);
                    self.hotkey_settings(ui, &mut state, now);
                });
                ui.add_space(6.0);
                close = theme::primary_button(ui, "Готово").clicked();
            });
        // Esc first ends the capture, only then closes the window.
        if close || (!capturing && response.should_close()) {
            self.focus_terminal = true;
        } else {
            self.modal = ModalState::Settings(state);
        }
    }

    fn appearance_settings(&mut self, ui: &mut Ui, now: f64) {
        heading(ui, "Оформление окна");
        let window = theme::palette().id;
        ui.horizontal_wrapped(|ui| {
            for palette in &theme::PALETTES {
                if ui.radio(window == palette.id, palette.name).clicked() {
                    self.settings.ui_theme = Some(palette.id.to_owned());
                    theme::set(ui.ctx(), Some(palette.id));
                    self.save_settings(now);
                }
            }
        });
        heading(ui, "Цвета терминала");
        let current = schemes::scheme().id;
        ui.horizontal_wrapped(|ui| {
            for scheme in &SCHEMES {
                if ui.radio(current == scheme.id, scheme.name).clicked() {
                    self.settings.color_scheme = Some(scheme.id.to_owned());
                    self.apply_appearance();
                    self.save_settings(now);
                }
            }
        });
        let mut size = schemes::font_size();
        let slider = egui::Slider::new(&mut size, schemes::FONT_SIZES)
            .step_by(0.5)
            .text("размер шрифта");
        let slider = ui.add(slider);
        if slider.changed() {
            self.settings.font_size = Some(size);
            self.apply_appearance();
        }
        if slider.drag_stopped() || (slider.changed() && !slider.dragged()) {
            self.save_settings(now);
        }
        preview(ui);
        let mut highlight = schemes::highlight();
        if ui
            .checkbox(
                &mut highlight,
                "Подсвечивать адреса, MAC и слова об ошибках",
            )
            .changed()
        {
            self.settings.highlight = Some(highlight);
            self.apply_appearance();
            self.save_settings(now);
        }
    }

    fn behaviour_settings(&mut self, ui: &mut Ui, now: f64) {
        heading(ui, "Поведение");
        let mut toolbar = self.toolbar_shown();
        if ui.checkbox(&mut toolbar, "Панель кнопок сверху").changed() {
            self.settings.toolbar = Some(toolbar);
            self.save_settings(now);
        }
        let mut monitor = self.settings.server_monitor != Some(false);
        if ui
            .checkbox(&mut monitor, "Мониторинг сервера в SSH-вкладках")
            .changed()
        {
            self.toggle_monitor(now);
        }
        let mut warn = self.settings.warn_cleartext != Some(false);
        if ui
            .checkbox(
                &mut warn,
                "Предупреждать о паролях без шифрования (Telnet, FTP)",
            )
            .changed()
        {
            self.settings.warn_cleartext = Some(warn);
            self.save_settings(now);
        }
        self.upkeep_settings(ui, now);
        self.logging_settings(ui);
    }

    fn password_settings(&mut self, ui: &mut Ui, ctx: &Context) {
        heading(ui, "Пароли");
        self.vault_settings(ui);
        if self.vault_path.exists() && self.vault.is_none() {
            return;
        }
        if self.vault.is_none() {
            if !self.keyring {
                note(ui, "Без хранилища пароли не запоминаются.");
                return;
            }
            note(
                ui,
                "Без хранилища отмеченные пароли держит связка ключей системы.",
            );
        }
        if theme::secondary_button(ui, "Забыть все сохранённые пароли").clicked()
        {
            self.forget_secrets(ctx, vec![None]);
        }
    }

    fn hotkey_settings(&mut self, ui: &mut Ui, state: &mut SettingsState, now: f64) {
        heading(ui, "Горячие клавиши");
        egui::Grid::new("ferrox_hotkeys")
            .num_columns(2)
            .spacing(Vec2::new(24.0, 4.0))
            .show(ui, |ui| {
                for action in HotAction::ALL {
                    ui.label(action.label());
                    let text = if state.capturing == Some(action) {
                        "нажмите сочетание… (Esc — отмена)".to_owned()
                    } else {
                        hotkeys::format(hotkeys::binding(&self.settings.hotkeys, action))
                    };
                    if ui.button(text).clicked() {
                        state.capturing = Some(action);
                        state.error = None;
                    }
                    ui.end_row();
                }
            });
        if let Some(error) = &state.error {
            ui.label(RichText::new(error).color(theme::orange()));
        }
        if ui.button("Вернуть по умолчанию").clicked() {
            self.settings.hotkeys.clear();
            self.save_settings(now);
        }
        note(
            ui,
            "Копирование и вставка: Ctrl+Shift+C / Ctrl+Shift+V, Shift+Insert.",
        );
    }

    pub(super) fn about_modal(&mut self, ctx: &Context) {
        let mut close = false;
        let response = Modal::new(Id::new("ferrox_about"))
            .backdrop_color(Color32::from_black_alpha(160))
            .frame(dialog_frame())
            .show(ctx, |ui| {
                ui.set_width(500.0);
                ui.label(
                    RichText::new(concat!("FerroX ", env!("CARGO_PKG_VERSION")))
                        .size(20.0)
                        .color(theme::fg()),
                );
                ui.add_space(4.0);
                for line in [
                    "SSH-транспорт и ключи: системный OpenSSH 9.6 или новее.",
                    "known_hosts проверяется строго.",
                    "Пароли не хранятся в FerroX; по желанию в связке ключей системы.",
                    "OSC 52, agent и X11 forwarding отключены.",
                    "Значки: Phosphor Icons (MIT).",
                ] {
                    note(ui, line);
                }
                match &self.openssh {
                    Ok(version) => ui.label(
                        RichText::new(format!("OpenSSH {} доступен", version.display()))
                            .color(theme::green()),
                    ),
                    Err(err) => ui.label(RichText::new(err).color(theme::orange())),
                };
                ui.add_space(8.0);
                close = theme::primary_button(ui, "Закрыть").clicked();
            });
        if close || response.should_close() {
            self.focus_terminal = true;
        } else {
            self.modal = ModalState::About;
        }
    }
}

fn heading(ui: &mut Ui, text: &str) {
    ui.add_space(8.0);
    ui.label(RichText::new(text).size(14.5).color(theme::accent()));
    ui.separator();
}

fn note(ui: &mut Ui, text: &str) {
    ui.add(Label::new(RichText::new(text).size(12.0).color(theme::muted())).wrap());
}

fn preview(ui: &mut Ui) {
    let scheme = schemes::scheme();
    let font = egui::FontId::monospace(schemes::font_size());
    let (rect, _) = ui.allocate_exact_size(
        Vec2::new(ui.available_width(), font.size * 3.6),
        Sense::hover(),
    );
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, 4.0, rgb(scheme.bg));
    let at = rect.min + Vec2::new(10.0, 6.0);
    painter.text(
        at,
        egui::Align2::LEFT_TOP,
        "user@server:~$ ls -la  Привет 0123",
        font.clone(),
        rgb(scheme.fg),
    );
    for (index, color) in scheme.ansi.iter().enumerate() {
        let cell = egui::Rect::from_min_size(
            at + Vec2::new(index as f32 * 18.0, font.size * 1.8),
            Vec2::new(15.0, 12.0),
        );
        painter.rect_filled(cell, 2.0, rgb(*color));
    }
}
