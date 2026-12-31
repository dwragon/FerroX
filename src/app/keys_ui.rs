//! "Set up key login" for a saved SSH session with an open tab.

use std::thread;

use eframe::egui::{self, Context, Label, RichText, TextEdit, Ui};
use zeroize::Zeroizing;

use super::{FerroxApp, ModalState};
use crate::backend::WorkerEvent;
use crate::sanitize::display_text;
use crate::session::{AuthMethod, Connection};
use crate::ssh::keys::{self, KeySetup, PqSupport};
use crate::ssh::SshConnectOptions;
use crate::theme;

pub(super) struct KeyDialog {
    profile_id: u64,
    title: String,
    existing: Vec<String>,
    /// `None` creates a new key.
    selected: Option<usize>,
    name: String,
    passphrase: Zeroizing<String>,
    repeat: Zeroizing<String>,
    busy: bool,
    error: Option<String>,
    /// `None` while the server is being asked.
    pq: Option<PqSupport>,
    post_quantum: bool,
}

impl KeyDialog {
    fn path(&self) -> String {
        match self.selected.and_then(|i| self.existing.get(i)) {
            Some(path) => path.clone(),
            None => format!("~/.ssh/{}", self.name.trim()),
        }
    }

    fn check(&self) -> Result<(), String> {
        if self.selected.is_some() {
            return Ok(());
        }
        if !keys::valid_key_name(self.name.trim()) {
            return Err("Имя файла: латинские буквы, цифры, «-», «_», «.».".into());
        }
        if *self.passphrase != *self.repeat {
            return Err("Passphrase не совпадают.".into());
        }
        if !self.passphrase.is_empty() && self.passphrase.chars().count() < 5 {
            return Err("Passphrase должна быть не короче 5 символов.".into());
        }
        Ok(())
    }
}

impl FerroxApp {
    /// The open, logged-in tab of a profile.
    fn connected_tab(&self, profile_id: u64) -> Option<usize> {
        self.tabs
            .iter()
            .position(|tab| tab.profile_id == Some(profile_id) && tab.tunnels.socket.is_some())
    }

    pub(super) fn open_key_dialog(&mut self, ctx: &Context, profile_id: u64, now: f64) {
        let Some(profile) = self.repo.get(profile_id) else {
            return;
        };
        let title = display_text(&profile.name, 80);
        let Some(master) = self
            .connected_tab(profile_id)
            .and_then(|index| self.tabs[index].tunnels.socket.clone())
        else {
            self.set_toast(
                "Сначала подключитесь к этой сессии, потом настройте ключ.",
                true,
                now,
            );
            return;
        };
        let events = self.events_tx.clone();
        let repaint = ctx.clone();
        thread::spawn(move || {
            let support = keys::post_quantum_support(&master);
            let _ = events.send(WorkerEvent::PqSupport {
                profile_id,
                support,
            });
            repaint.request_repaint();
        });
        let name: String = title
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ' '))
            .collect::<String>()
            .trim()
            .replace(' ', "_")
            .to_lowercase();
        let name = if name.is_empty() {
            format!("ferrox_{profile_id}")
        } else {
            format!("ferrox_{name}")
        };
        self.modal = ModalState::KeySetup(KeyDialog {
            profile_id,
            title,
            existing: keys::existing_keys(),
            selected: None,
            name: name.chars().take(64).collect(),
            passphrase: Zeroizing::new(String::new()),
            repeat: Zeroizing::new(String::new()),
            busy: false,
            error: None,
            pq: None,
            post_quantum: false,
        });
    }

    fn start_key_setup(&mut self, ctx: &Context, dialog: &KeyDialog) -> Result<(), String> {
        dialog.check()?;
        let index = self
            .connected_tab(dialog.profile_id)
            .ok_or("Соединение с сервером закрылось.")?;
        let profile = self
            .repo
            .get(dialog.profile_id)
            .ok_or("Сессия уже удалена.")?;
        let Connection::Ssh {
            host,
            port,
            username,
            ..
        } = &profile.connection
        else {
            return Err("Это не SSH-сессия.".into());
        };
        let path = dialog.path();
        let setup = KeySetup {
            options: SshConnectOptions {
                host: host.clone(),
                port: *port,
                username: username.clone(),
                auth: AuthMethod::PrivateKey { path: path.clone() },
                secret: Some(dialog.passphrase.clone()),
                known_hosts: crate::ssh::default_known_hosts_path()
                    .map_err(|err| format!("{err:#}"))?,
                jump: None,
                proxy: profile.proxy.clone(),
                x11: crate::session::X11Mode::Off,
            },
            master: self.tabs[index]
                .tunnels
                .socket
                .clone()
                .ok_or("Нет соединения.")?,
            jumped: profile.jump.is_some(),
            create: dialog.selected.is_none(),
            post_quantum: dialog.post_quantum,
        };
        let profile_id = dialog.profile_id;
        let passphrase = dialog.passphrase.clone();
        let events = self.events_tx.clone();
        let ctx = ctx.clone();
        thread::spawn(move || {
            let result = keys::set_up(setup);
            let _ = events.send(WorkerEvent::KeySetup {
                profile_id,
                path,
                passphrase,
                result,
            });
            ctx.request_repaint();
        });
        Ok(())
    }

    /// The post-quantum key is the default wherever both sides know it.
    pub(super) fn pq_support_found(&mut self, profile_id: u64, support: PqSupport) {
        if let ModalState::KeySetup(dialog) = &mut self.modal {
            if dialog.profile_id == profile_id && dialog.pq.is_none() {
                dialog.pq = Some(support);
                dialog.post_quantum = support == PqSupport::Both;
            }
        }
    }

    /// Switch the profile to the key only after the key has logged in.
    pub(super) fn key_setup_done(
        &mut self,
        profile_id: u64,
        path: String,
        passphrase: Zeroizing<String>,
        result: Result<(), String>,
        now: f64,
    ) {
        let result = result.and_then(|()| {
            let mut profile = self
                .repo
                .get(profile_id)
                .cloned()
                .ok_or("Сессия уже удалена.")?;
            let Connection::Ssh {
                host,
                port,
                username,
                auth,
            } = &mut profile.connection
            else {
                return Err("Это не SSH-сессия.".to_owned());
            };
            *auth = AuthMethod::PrivateKey { path: path.clone() };
            let target = crate::secrets::target(auth, username, host, *port);
            self.repo.update(profile)?;
            // With an open vault the next connection needs no typing.
            if let (Some(store), Some(target)) = (&mut self.vault, target) {
                store.set(&target, Some(passphrase.as_str()))?;
                self.ask_again.remove(&target);
            }
            Ok(())
        });
        let mine = matches!(&self.modal, ModalState::KeySetup(d) if d.profile_id == profile_id);
        match result {
            Ok(()) => {
                if mine {
                    self.modal = ModalState::None;
                    self.focus_terminal = true;
                }
                self.set_toast(&format!("Готово: вход по ключу {path}"), false, now);
            }
            Err(message) => match &mut self.modal {
                ModalState::KeySetup(dialog) if dialog.profile_id == profile_id => {
                    dialog.busy = false;
                    // The key may exist now, so offer it instead of failing on
                    // the same file name again.
                    dialog.existing = keys::existing_keys();
                    dialog.selected = dialog.existing.iter().position(|key| *key == path);
                    dialog.error = Some(message);
                }
                _ => self.set_toast(&message, true, now),
            },
        }
    }

    pub(super) fn key_modal(&mut self, ctx: &Context, mut dialog: KeyDialog) {
        let mut submit = false;
        let mut cancel = false;
        let response = egui::Modal::new(egui::Id::new("ferrox_key_setup")).show(ctx, |ui| {
            ui.set_width(440.0);
            ui.label(
                RichText::new("Вход по SSH-ключу")
                    .size(19.0)
                    .color(theme::fg()),
            );
            ui.add(
                Label::new(
                    RichText::new(format!(
                        "«{}»: ключ добавится в authorized_keys на сервере. Сессия перейдёт \
                         на ключ только после проверки входа.",
                        dialog.title
                    ))
                    .color(theme::muted()),
                )
                .wrap(),
            );
            ui.add_space(6.0);
            ui.add_enabled_ui(!dialog.busy, |ui| key_form(ui, &mut dialog));
            if let Some(error) = &dialog.error {
                ui.add(Label::new(RichText::new(error).color(theme::red())).wrap());
            }
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if dialog.busy || (dialog.selected.is_none() && dialog.pq.is_none()) {
                    ui.spinner();
                } else {
                    submit = theme::primary_button(ui, "Настроить").clicked();
                }
                cancel = theme::secondary_button(ui, "Закрыть").clicked();
            });
        });
        if submit {
            match self.start_key_setup(ctx, &dialog) {
                Ok(()) => {
                    dialog.busy = true;
                    dialog.error = None;
                }
                Err(message) => dialog.error = Some(message),
            }
        }
        if !(cancel || (!dialog.busy && response.should_close())) {
            self.modal = ModalState::KeySetup(dialog);
        }
    }
}

fn key_form(ui: &mut Ui, dialog: &mut KeyDialog) {
    let current = match dialog.selected.and_then(|i| dialog.existing.get(i)) {
        Some(path) => display_text(path, 60),
        None => "Создать новый".to_owned(),
    };
    egui::ComboBox::from_id_salt("key_choice")
        .selected_text(current)
        .width(300.0)
        .show_ui(ui, |ui| {
            ui.selectable_value(&mut dialog.selected, None, "Создать новый");
            for (index, path) in dialog.existing.iter().enumerate() {
                ui.selectable_value(&mut dialog.selected, Some(index), display_text(path, 60));
            }
        });
    let field = |ui: &mut Ui, title: &str, value: &mut String, secret: bool| {
        ui.label(RichText::new(title).size(11.0).color(theme::muted()));
        ui.add(
            TextEdit::singleline(value)
                .password(secret)
                .desired_width(f32::INFINITY),
        );
    };
    if dialog.selected.is_none() {
        key_kind(ui, dialog);
        field(ui, "Имя файла в ~/.ssh", &mut dialog.name, false);
        field(
            ui,
            "Passphrase (можно пустую, но с ней надёжнее)",
            &mut dialog.passphrase,
            true,
        );
        field(ui, "Passphrase ещё раз", &mut dialog.repeat, true);
    } else {
        field(
            ui,
            "Passphrase этого ключа (пусто, если её нет)",
            &mut dialog.passphrase,
            true,
        );
    }
}

fn key_kind(ui: &mut Ui, dialog: &mut KeyDialog) {
    let note = match dialog.pq {
        None => "Проверяю, умеет ли сервер постквантовые ключи…",
        Some(PqSupport::Both) => {
            "Гибрид ML-DSA-44 + Ed25519. Такой ключ поймут только OpenSSH 10.6 и новее."
        }
        Some(PqSupport::NoClient) => {
            "Постквантовый ключ недоступен: на этом компьютере нужен OpenSSH 10.6 или новее."
        }
        Some(PqSupport::NoServer) => {
            "Постквантовый ключ недоступен: на сервере не найден OpenSSH 10.6 или новее."
        }
    };
    ui.add_enabled_ui(dialog.pq == Some(PqSupport::Both), |ui| {
        ui.horizontal(|ui| {
            ui.radio_value(&mut dialog.post_quantum, true, "Постквантовый");
            ui.radio_value(&mut dialog.post_quantum, false, "Ed25519");
        });
    });
    ui.add(Label::new(RichText::new(note).size(11.0).color(theme::muted())).wrap());
}
