//! The "Internet through my PC" card at the top of the tunnels dock.

use std::sync::atomic::Ordering;
use std::time::Duration;

use eframe::egui::{self, Label, RichText, TextEdit, Ui};

use crate::share::Proxy;
use crate::theme;

const MINUTES: [u32; 4] = [15, 30, 60, 120];
const SUDO: &str = "sudo --preserve-env=http_proxy,https_proxy,no_proxy ";

pub enum ShareAction {
    /// Publish the local proxy port on the server.
    Publish { ticket: u64, local_port: u16 },
    /// Remove the listener from the server.
    Unpublish { remote_port: u16, local_port: u16 },
    /// Put text on the command line of the terminal without running it.
    Type(String),
}

enum State {
    Off,
    Starting { ticket: u64, proxy: Proxy },
    On { remote_port: u16, proxy: Proxy },
}

pub struct ShareUi {
    state: State,
    /// SOCKS port of a VPN client on this computer; empty means direct.
    socks_port: String,
    minutes: u32,
    next_ticket: u64,
    message: Option<String>,
}

impl Default for ShareUi {
    fn default() -> Self {
        Self {
            state: State::Off,
            socks_port: String::new(),
            minutes: 30,
            next_ticket: 1,
            message: None,
        }
    }
}

impl ShareUi {
    pub fn active(&self) -> bool {
        !matches!(self.state, State::Off)
    }

    pub fn starting(&self) -> bool {
        matches!(self.state, State::Starting { .. })
    }

    /// The SSH session ended; the listener on the server went away with it.
    pub fn disconnect(&mut self) {
        self.state = State::Off;
    }

    fn start(&mut self) -> Option<ShareAction> {
        let upstream = match self.socks_port.trim() {
            "" => None,
            text => match text.parse::<u16>() {
                Ok(port) if port > 0 => Some(format!("127.0.0.1:{port}")),
                _ => {
                    self.message = Some("Порт SOCKS — это число от 1 до 65535.".into());
                    return None;
                }
            },
        };
        let lifetime = Duration::from_secs(u64::from(self.minutes) * 60);
        match Proxy::start(upstream, lifetime) {
            Ok(proxy) => {
                let ticket = self.next_ticket;
                self.next_ticket += 1;
                let local_port = proxy.port;
                self.message = None;
                self.state = State::Starting { ticket, proxy };
                Some(ShareAction::Publish { ticket, local_port })
            }
            Err(message) => {
                self.message = Some(message);
                None
            }
        }
    }

    fn stop(&mut self) -> Option<ShareAction> {
        match std::mem::replace(&mut self.state, State::Off) {
            State::On { remote_port, proxy } => Some(ShareAction::Unpublish {
                remote_port,
                local_port: proxy.port,
            }),
            _ => None,
        }
    }

    /// Switch off when the timer has run out.
    pub fn expire(&mut self) -> Option<ShareAction> {
        match &self.state {
            State::On { proxy, .. } if proxy.remaining().is_zero() => {
                self.message = Some("Время вышло: доступ через этот компьютер закрыт.".into());
                self.stop()
            }
            _ => None,
        }
    }

    pub fn published(
        &mut self,
        ticket: u64,
        local_port: u16,
        result: Result<u16, String>,
    ) -> Option<ShareAction> {
        match std::mem::replace(&mut self.state, State::Off) {
            State::Starting {
                ticket: expected,
                proxy,
            } if expected == ticket => {
                match result {
                    Ok(remote_port) => self.state = State::On { remote_port, proxy },
                    Err(message) => {
                        self.message = Some(format!(
                            "Сервер не разрешил открыть порт (проверьте AllowTcpForwarding). {message}"
                        ));
                    }
                }
                None
            }
            other => {
                // Cancelled while ssh was still working: take the port back.
                self.state = other;
                result.ok().map(|remote_port| ShareAction::Unpublish {
                    remote_port,
                    local_port,
                })
            }
        }
    }

    pub fn render(&mut self, ui: &mut Ui, connected: bool) -> Option<ShareAction> {
        let mut action = None;
        ui.label(
            RichText::new("Интернет через мой ПК")
                .size(13.0)
                .color(theme::fg()),
        );
        ui.add(
            Label::new(
                RichText::new(
                    "Сервер качает пакеты через этот компьютер и его VPN. \
                     На сервер ничего не ставится.",
                )
                .size(11.5)
                .color(theme::muted()),
            )
            .wrap(),
        );
        ui.add_space(4.0);
        match &self.state {
            State::Off => {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Выключить через")
                            .size(11.5)
                            .color(theme::muted()),
                    );
                    egui::ComboBox::from_id_salt("share_minutes")
                        .selected_text(format!("{} мин", self.minutes))
                        .width(80.0)
                        .show_ui(ui, |ui| {
                            for minutes in MINUTES {
                                ui.selectable_value(
                                    &mut self.minutes,
                                    minutes,
                                    format!("{minutes} мин"),
                                );
                            }
                        });
                });
                ui.label(
                    RichText::new("SOCKS-порт VPN (только без режима TUN)")
                        .size(11.0)
                        .color(theme::muted()),
                );
                ui.add(
                    TextEdit::singleline(&mut self.socks_port)
                        .hint_text(RichText::new("пусто — напрямую").color(theme::faint()))
                        .desired_width(f32::INFINITY),
                );
                ui.add_space(4.0);
                ui.add_enabled_ui(connected, |ui| {
                    if theme::primary_button(ui, "Включить").clicked() {
                        action = self.start();
                    }
                });
            }
            State::Starting { .. } => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    if ui.button("Отмена").clicked() {
                        action = self.stop();
                    }
                });
            }
            State::On { remote_port, proxy } => {
                let url = proxy.url(*remote_port);
                let left = proxy.remaining().as_secs();
                theme::chip(
                    ui,
                    &format!("работает ещё {}:{:02}", left / 60, left % 60),
                    theme::green(),
                );
                ui.label(
                    RichText::new(format!(
                        "на сервере 127.0.0.1:{remote_port}, пароль в команде"
                    ))
                    .size(11.5)
                    .color(theme::muted()),
                );
                let export = format!(
                    " export http_proxy={url} https_proxy={url} HTTP_PROXY={url} \
                     HTTPS_PROXY={url} no_proxy=localhost,127.0.0.1"
                );
                ui.add_space(4.0);
                ui.label(RichText::new("1. В терминале сервера:").size(11.5));
                ui.horizontal(|ui| {
                    if ui.button("Вставить настройку").clicked() {
                        action = Some(ShareAction::Type(export.clone()));
                    }
                    if ui.button("Копировать").clicked() {
                        ui.ctx().copy_text(export.trim_start().to_owned());
                    }
                });
                ui.label(RichText::new("2. Команды с sudo начинайте так:").size(11.5));
                if ui.button("Вставить sudo …").clicked() {
                    action = Some(ShareAction::Type(SUDO.into()));
                }
                ui.label(RichText::new("3. Когда закончите:").size(11.5));
                ui.horizontal(|ui| {
                    if ui.button("Вставить сброс").clicked() {
                        action = Some(ShareAction::Type(
                            " unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY no_proxy".into(),
                        ));
                    }
                });
                ui.add_space(4.0);
                ui.label(
                    RichText::new(format!(
                        "запросов: {}, отклонено: {}",
                        proxy.stats.requests.load(Ordering::Relaxed),
                        proxy.stats.refused.load(Ordering::Relaxed),
                    ))
                    .size(11.0)
                    .color(theme::muted()),
                );
                for host in proxy.stats.recent() {
                    ui.label(
                        RichText::new(host)
                            .monospace()
                            .size(11.0)
                            .color(theme::cyan()),
                    );
                }
                ui.add_space(4.0);
                if ui.button("Выключить").clicked() {
                    action = self.stop();
                }
            }
        }
        if let Some(message) = &self.message {
            ui.add(Label::new(RichText::new(message).size(11.5).color(theme::orange())).wrap());
        }
        action
    }
}
