//! Telnet and FTP: editor fields, tabs and the warning about clear text.

use crate::proxy::ProxyConfig;
use eframe::egui::{Color32, Context, Id, Margin, Modal, RichText, TextEdit, Ui};
use tokio::sync::mpsc;
use zeroize::{Zeroize, Zeroizing};

use super::{
    dialog_frame, field_label, CredentialsState, EditorKind, EditorState, FerroxApp, LeftDock,
    ModalState, Tab,
};
use crate::sanitize::display_text;
use crate::session::{Connection, Ftp, Profile};
use crate::sftp_ui::SftpUi;
use crate::terminal::SessionStatus;
use crate::{ftp, telnet, theme};

pub(super) fn ftp_subtitle(ftp: &Ftp) -> String {
    let scheme = if ftp.tls { "FTPS" } else { "FTP" };
    let port = if ftp.port == 21 {
        String::new()
    } else {
        format!(":{}", ftp.port)
    };
    format!("{scheme} {}@{}{port}", ftp.username, ftp.host)
}

fn note(ui: &mut Ui, text: &str, color: Color32) {
    ui.label(RichText::new(text).size(11.5).color(color));
}

pub(super) fn fields(ui: &mut Ui, state: &mut EditorState) {
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            field_label(ui, "Сервер (hostname или IP)");
            ui.add(
                TextEdit::singleline(&mut state.host)
                    .desired_width(390.0)
                    .margin(Margin::symmetric(10, 7)),
            );
        });
        ui.vertical(|ui| {
            field_label(ui, "Порт");
            ui.add(
                TextEdit::singleline(&mut state.port)
                    .desired_width(90.0)
                    .char_limit(5)
                    .margin(Margin::symmetric(10, 7)),
            );
        });
    });
    if state.kind == EditorKind::Telnet {
        note(
            ui,
            "Telnet ничего не шифрует: имя, пароль и весь сеанс видны в сети. Если устройство умеет SSH, выбирайте SSH.",
            theme::orange(),
        );
        return;
    }
    field_label(ui, "Пользователь (anonymous — без пароля)");
    ui.add(
        TextEdit::singleline(&mut state.username)
            .desired_width(f32::INFINITY)
            .margin(Margin::symmetric(10, 7)),
    );
    ui.checkbox(&mut state.tls, "Шифровать соединение (FTPS, AUTH TLS)");
    if state.tls {
        field_label(
            ui,
            "Отпечаток сертификата SHA-256 (только для самоподписанного)",
        );
        ui.add(
            TextEdit::singleline(&mut state.fingerprint)
                .hint_text("пусто = проверять по центрам сертификации системы")
                .font(eframe::egui::TextStyle::Monospace)
                .desired_width(f32::INFINITY)
                .margin(Margin::symmetric(10, 7)),
        );
    } else {
        note(
            ui,
            "Без шифрования пароль и файлы передаются открытым текстом.",
            theme::orange(),
        );
    }
}

impl FerroxApp {
    /// A tab without a ControlMaster: telnet and FTP.
    fn net_tab(&mut self, profile: &Profile, id: u64, subtitle: &str) -> Tab {
        Tab {
            origin: profile.clone(),
            id,
            title: display_text(&profile.name, 80),
            subtitle: display_text(subtitle, 160),
            is_ssh: false,
            profile_id: (profile.id != 0).then_some(profile.id),
            terminal: Default::default(),
            command_tx: None,
            sftp_tx: None,
            sftp: SftpUi::starting(),
            tunnels: Default::default(),
            view: Default::default(),
            monitor: Default::default(),
            secrets: Vec::new(),
            used_secrets: Vec::new(),
            logged_in: false,
            retries: 0,
            retry_at: None,
            lines: (true, true),
        }
    }

    pub(super) fn open_telnet_tab(&mut self, ctx: &Context, profile: &Profile, now: f64) {
        let Connection::Telnet { host, port } = &profile.connection else {
            return;
        };
        // Check before a tab appears, so that the hint is easy to read.
        if let Err(err) = telnet::find_client() {
            self.set_toast(&err, true, now);
            self.set_notice("Нет программы для подключения", &err);
            return;
        }
        let id = self.next_tab_id();
        let terminal = self.new_terminal(ctx);
        let command_tx = match telnet::spawn(host.clone(), *port, terminal.clone()) {
            Ok(tx) => Some(tx),
            Err(err) => {
                if let Ok(mut buffer) = terminal.lock() {
                    buffer.diagnostic(&err);
                    buffer.set_status(SessionStatus::Failed(display_text(&err, 240)));
                }
                None
            }
        };
        let tab = Tab {
            terminal,
            command_tx,
            ..self.net_tab(profile, id, &format!("Telnet {host}:{port}"))
        };
        self.multiexec = false;
        self.place_tab(tab);
        self.start_log_if_enabled(id);
        self.left_dock = LeftDock::Sessions;
        self.focus_terminal = true;
    }

    pub(super) fn connect_ftp(&mut self, ctx: &Context, profile: &Profile, now: f64) {
        let Connection::Ftp(server) = &profile.connection else {
            return;
        };
        if server.is_anonymous() {
            let password = Zeroizing::new("anonymous@".to_owned());
            self.open_ftp_tab(ctx, profile, password, now);
            return;
        }
        let keyring = self.load_secrets(ctx, profile);
        self.ask_credentials(ctx, profile, keyring, now);
    }

    pub(super) fn submit_ftp(
        &mut self,
        ctx: &Context,
        mut credentials: CredentialsState,
        now: f64,
    ) {
        let profile = credentials.profile.clone();
        let password = Zeroizing::new(std::mem::take(&mut credentials.password));
        let changes = credentials.keyring.changes(Some(&password), "");
        credentials.passphrase.zeroize();
        credentials.jump_secret.zeroize();
        let id = self.next_tab_id;
        self.open_ftp_tab(ctx, &profile, password, now);
        if let Some(tab) = self.tabs.iter_mut().find(|tab| tab.id == id) {
            tab.secrets = changes;
        }
    }

    fn open_ftp_tab(
        &mut self,
        ctx: &Context,
        profile: &Profile,
        password: Zeroizing<String>,
        now: f64,
    ) {
        let Connection::Ftp(server) = &profile.connection else {
            return;
        };
        let id = self.next_tab_id();
        let terminal = self.new_terminal(ctx);
        let (tx, rx) = mpsc::unbounded_channel();
        let options = ftp::Options {
            server: server.clone(),
            password,
        };
        let spawned = ftp::spawn(options, terminal.clone(), id, self.events_tx.clone(), rx);
        if let Err(err) = &spawned {
            self.set_toast(err, true, now);
        }
        let mut tab = Tab {
            terminal,
            sftp_tx: spawned.is_ok().then_some(tx),
            ..self.net_tab(profile, id, &ftp_subtitle(server))
        };
        tab.sftp.protocol = if server.tls { "FTPS" } else { "FTP" };
        self.multiexec = false;
        self.place_tab(tab);
        self.start_log_if_enabled(id);
        self.left_dock = LeftDock::Sftp;
        self.focus_terminal = true;
    }

    pub(super) fn cleartext_modal(
        &mut self,
        ctx: &Context,
        profile: Profile,
        mut silence: bool,
        now: f64,
    ) {
        let (protocol, safer) = match &profile.connection {
            Connection::Telnet { .. } => (
                "Telnet",
                "Если сервер умеет SSH, лучше подключиться по SSH.",
            ),
            _ => (
                "FTP",
                "Если сервер умеет FTPS или SFTP, лучше включить шифрование.",
            ),
        };
        let mut decision: Option<bool> = None;
        let response = Modal::new(Id::new("ferrox_cleartext"))
            .backdrop_color(Color32::from_black_alpha(170))
            .frame(dialog_frame())
            .show(ctx, |ui| {
                ui.set_width(460.0);
                ui.label(
                    RichText::new("Пароль пойдёт открытым текстом")
                        .size(20.0)
                        .color(theme::orange()),
                );
                ui.add_space(4.0);
                ui.label(
                    RichText::new(format!(
                        "{protocol} не шифрует соединение. Имя, пароль и данные может прочитать любой, кто видит трафик: в той же сети Wi-Fi, у провайдера, на промежуточном оборудовании.\n\n{safer}"
                    ))
                    .size(13.0)
                    .color(theme::fg()),
                );
                ui.add_space(8.0);
                ui.checkbox(&mut silence, "Больше не предупреждать");
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if theme::secondary_button(ui, "Всё равно подключиться").clicked() {
                        decision = Some(true);
                    }
                    if theme::primary_button(ui, "Отмена").clicked() {
                        decision = Some(false);
                    }
                });
            });
        match decision {
            Some(true) => {
                if silence {
                    self.settings.warn_cleartext = Some(false);
                    self.save_settings(now);
                }
                self.connect(ctx, &profile, now);
            }
            None if !response.should_close() => {
                self.modal = ModalState::Cleartext { profile, silence };
            }
            _ => {
                self.replace_tab = None;
                self.folder_queue.clear();
                self.focus_terminal = true;
            }
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum ProxyChoice {
    #[default]
    Direct,
    Socks5,
    Http,
    Command,
}

#[derive(Default)]
pub(super) struct ProxyFields {
    choice: ProxyChoice,
    host: String,
    port: String,
    command: String,
}

impl ProxyFields {
    pub(super) fn from(proxy: Option<&ProxyConfig>) -> Self {
        let mut fields = Self::default();
        match proxy {
            None => {}
            Some(ProxyConfig::Socks5 { host, port }) => {
                fields.choice = ProxyChoice::Socks5;
                (fields.host, fields.port) = (host.clone(), port.to_string());
            }
            Some(ProxyConfig::Http { host, port }) => {
                fields.choice = ProxyChoice::Http;
                (fields.host, fields.port) = (host.clone(), port.to_string());
            }
            Some(ProxyConfig::Command { command }) => {
                fields.choice = ProxyChoice::Command;
                fields.command = command.clone();
            }
        }
        fields
    }

    pub(super) fn to_config(&self) -> Result<Option<ProxyConfig>, String> {
        let host = self.host.trim().to_owned();
        let port = || {
            self.port
                .trim()
                .parse::<u16>()
                .map_err(|_| "Порт прокси должен быть числом.".to_owned())
        };
        Ok(match self.choice {
            ProxyChoice::Direct => None,
            ProxyChoice::Socks5 => Some(ProxyConfig::Socks5 {
                host,
                port: port()?,
            }),
            ProxyChoice::Http => Some(ProxyConfig::Http {
                host,
                port: port()?,
            }),
            ProxyChoice::Command => Some(ProxyConfig::Command {
                command: self.command.trim().to_owned(),
            }),
        })
    }
}

pub(super) fn proxy_fields(ui: &mut Ui, fields: &mut ProxyFields, jumped: bool) {
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label(if jumped {
            "Связь с промежуточным сервером:"
        } else {
            "Связь с сервером:"
        });
        for (choice, title) in [
            (ProxyChoice::Direct, "напрямую"),
            (ProxyChoice::Socks5, "SOCKS5"),
            (ProxyChoice::Http, "HTTP"),
            (ProxyChoice::Command, "ProxyCommand"),
        ] {
            ui.selectable_value(&mut fields.choice, choice, title);
        }
    });
    match fields.choice {
        ProxyChoice::Direct => {}
        ProxyChoice::Socks5 | ProxyChoice::Http => {
            ui.horizontal(|ui| {
                ui.add(
                    TextEdit::singleline(&mut fields.host)
                        .hint_text("адрес прокси, например 127.0.0.1")
                        .desired_width(230.0),
                );
                ui.add(
                    TextEdit::singleline(&mut fields.port)
                        .hint_text("порт")
                        .desired_width(70.0),
                );
            });
        }
        ProxyChoice::Command => {
            ui.add(
                TextEdit::singleline(&mut fields.command)
                    .hint_text("команда; %h и %p заменит OpenSSH")
                    .font(eframe::egui::TextStyle::Monospace)
                    .desired_width(f32::INFINITY),
            );
            ui.label(
                RichText::new("Команда выполняется на этом компьютере при каждом подключении.")
                    .size(11.5)
                    .color(crate::theme::orange()),
            );
        }
    }
}
