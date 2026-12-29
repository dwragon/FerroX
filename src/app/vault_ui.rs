//! Dialogs of the password vault: create, unlock, change the master password.

use eframe::egui::{Color32, Context, Id, Key, Label, Margin, Modal, RichText, TextEdit, Ui};
use zeroize::Zeroize;

use super::{dialog_frame, field_label, FerroxApp, ModalState};
use crate::session::Profile;
use crate::theme;
use crate::vault::{Vault, MIN_MASTER_LENGTH};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Create,
    Unlock,
    Change,
    /// The master password is lost: confirm removing the vault.
    Remove,
}

pub(super) struct VaultState {
    mode: Mode,
    current: String,
    master: String,
    repeat: String,
    error: Option<String>,
    /// Connection to continue with after unlocking.
    then: Option<Profile>,
    focus: bool,
}

impl Drop for VaultState {
    fn drop(&mut self) {
        self.current.zeroize();
        self.master.zeroize();
        self.repeat.zeroize();
    }
}

impl VaultState {
    fn new(mode: Mode, then: Option<Profile>) -> Self {
        Self {
            mode,
            current: String::new(),
            master: String::new(),
            repeat: String::new(),
            error: None,
            then,
            focus: true,
        }
    }
}

fn secret_field(ui: &mut Ui, label: &str, value: &mut String, focus: bool) -> bool {
    field_label(ui, label);
    let edit = ui.add(
        TextEdit::singleline(value)
            .password(true)
            .desired_width(f32::INFINITY)
            .margin(Margin::symmetric(10, 8)),
    );
    if focus {
        edit.request_focus();
    }
    ui.add_space(4.0);
    edit.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter))
}

impl FerroxApp {
    /// At start-up: unlock the vault, or offer to make one.
    pub(super) fn offer_vault(&mut self) {
        if !self.vault_prompt || !matches!(self.modal, ModalState::None) {
            return;
        }
        self.vault_prompt = false;
        if self.vault_path.exists() {
            self.unlock_then(None);
        } else if !self.settings.no_vault {
            self.modal = ModalState::Vault(VaultState::new(Mode::Create, None));
        }
    }

    pub(super) fn unlock_then(&mut self, then: Option<Profile>) {
        self.modal = ModalState::Vault(VaultState::new(Mode::Unlock, then));
    }

    pub(super) fn vault_settings(&mut self, ui: &mut Ui) {
        let exists = self.vault_path.exists();
        let status = match &self.vault {
            Some(vault) => format!(
                "Хранилище открыто, сохранённых паролей: {}. Посмотреть их нельзя — только заменить или удалить.",
                vault.len()
            ),
            None if exists => "Хранилище заблокировано.".to_owned(),
            None => "Хранилище с мастер-паролем: пароли шифруются, подключение идёт без вопросов.".to_owned(),
        };
        ui.add(Label::new(RichText::new(status).size(12.0).color(theme::muted())).wrap());
        ui.horizontal(|ui| {
            if self.vault.is_some() {
                if theme::secondary_button(ui, "Заблокировать").clicked() {
                    self.lock_vault();
                }
                if theme::secondary_button(ui, "Сменить мастер-пароль…").clicked()
                {
                    self.modal = ModalState::Vault(VaultState::new(Mode::Change, None));
                }
            } else if exists {
                if theme::secondary_button(ui, "Разблокировать…").clicked() {
                    self.unlock_then(None);
                }
            } else if theme::secondary_button(ui, "Создать хранилище…").clicked()
            {
                self.modal = ModalState::Vault(VaultState::new(Mode::Create, None));
            }
        });
        if exists {
            self.lock_settings(ui);
        }
    }

    fn vault_submit(&mut self, state: &mut VaultState, now: f64) -> Result<(), String> {
        let repeated = state.master == state.repeat;
        match state.mode {
            Mode::Create => {
                if !repeated {
                    return Err("Пароли не совпадают.".into());
                }
                // Never write over a vault made in another window.
                if self.vault_path.exists() {
                    return Err("Хранилище уже существует.".into());
                }
                self.vault = Some(Vault::create(&self.vault_path, &state.master)?);
                self.settings.no_vault = false;
                self.save_settings(now);
            }
            Mode::Unlock => {
                self.vault = Some(Vault::open(&self.vault_path, &state.master)?);
            }
            Mode::Change => {
                if !repeated {
                    return Err("Пароли не совпадают.".into());
                }
                let vault = self.vault.as_mut().ok_or("Хранилище заблокировано.")?;
                vault.change_master(&state.current, &state.master)?;
            }
            Mode::Remove => {
                std::fs::remove_file(&self.vault_path)
                    .map_err(|e| format!("Не удалось удалить хранилище: {e}"))?;
                self.vault = None;
            }
        }
        Ok(())
    }

    pub(super) fn vault_modal(&mut self, ctx: &Context, mut state: VaultState, now: f64) {
        let mut submit = false;
        let mut cancel = false;
        let mut forgot = false;
        let response = Modal::new(Id::new("ferrox_vault"))
            .backdrop_color(Color32::from_black_alpha(190))
            .frame(dialog_frame())
            .show(ctx, |ui| {
                ui.set_width(440.0);
                let (title, note, action, later) = match state.mode {
                    Mode::Create => (
                        "Хранилище паролей",
                        "Придумайте мастер-пароль. Пароли серверов будут лежать зашифрованными, а подключение — проходить без вопросов. Мастер-пароль нигде не записывается: восстановить его нельзя.",
                        "Создать",
                        "Не сейчас",
                    ),
                    Mode::Unlock => (
                        "Мастер-пароль",
                        "Введите мастер-пароль, чтобы открыть хранилище паролей.",
                        "Открыть",
                        "Без хранилища",
                    ),
                    Mode::Change => (
                        "Смена мастер-пароля",
                        "Хранилище будет зашифровано заново.",
                        "Сменить",
                        "Отмена",
                    ),
                    Mode::Remove => (
                        "Удалить хранилище?",
                        "Все сохранённые в нём пароли будут потеряны. Профили сессий останутся.",
                        "Удалить",
                        "Отмена",
                    ),
                };
                ui.label(RichText::new(title).size(21.0).color(theme::fg()));
                ui.add(Label::new(RichText::new(note).size(12.0).color(theme::muted())).wrap());
                ui.add_space(8.0);
                let focus = std::mem::take(&mut state.focus);
                match state.mode {
                    Mode::Unlock => {
                        submit |= secret_field(ui, "Мастер-пароль", &mut state.master, focus);
                    }
                    Mode::Create | Mode::Change => {
                        let change = state.mode == Mode::Change;
                        if change {
                            secret_field(ui, "Текущий мастер-пароль", &mut state.current, focus);
                        }
                        let label = format!("Новый мастер-пароль (от {MIN_MASTER_LENGTH} знаков)");
                        secret_field(ui, &label, &mut state.master, focus && !change);
                        submit |= secret_field(ui, "Ещё раз", &mut state.repeat, false);
                    }
                    Mode::Remove => {}
                }
                if let Some(error) = &state.error {
                    ui.add(Label::new(RichText::new(error).size(12.0).color(theme::red())).wrap());
                }
                ui.add_space(5.0);
                ui.horizontal(|ui| {
                    let clicked = if state.mode == Mode::Remove {
                        theme::danger_button(ui, action).clicked()
                    } else {
                        theme::primary_button(ui, action).clicked()
                    };
                    submit |= clicked;
                    cancel = theme::secondary_button(ui, later).clicked();
                    if state.mode == Mode::Unlock {
                        forgot = theme::flat_button(ui, "Забыл пароль…", theme::muted()).clicked();
                    }
                });
            });
        if forgot {
            self.modal = ModalState::Vault(VaultState::new(Mode::Remove, None));
        } else if submit {
            match self.vault_submit(&mut state, now) {
                Ok(()) => {
                    if let Some(profile) = state.then.take() {
                        self.connect(ctx, &profile, now);
                    }
                }
                Err(err) => {
                    state.error = Some(err);
                    state.current.zeroize();
                    state.master.zeroize();
                    state.repeat.zeroize();
                    state.focus = true;
                    self.modal = ModalState::Vault(state);
                }
            }
        } else if cancel || response.should_close() {
            if state.mode == Mode::Create {
                self.settings.no_vault = true;
                self.save_settings(now);
            }
            // Declined while connecting: go on to the password dialog.
            if let Some(profile) = state.then.take() {
                self.connect(ctx, &profile, now);
            }
        } else {
            self.modal = ModalState::Vault(state);
        }
    }
}
