//! "Tunnels" dock: add and remove local port forwards of the active SSH tab.

use std::path::PathBuf;

use eframe::egui::{
    self, CornerRadius, Frame, Label, Margin, RichText, ScrollArea, Stroke, TextEdit, Ui,
};

use crate::share_ui::{ShareAction, ShareUi};
use crate::theme;
use crate::tunnel::{TunnelKind, TunnelSpec};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TunnelState {
    Opening,
    Active,
    Closing,
}

pub struct Tunnel {
    pub id: u64,
    pub spec: TunnelSpec,
    pub state: TunnelState,
}

pub enum TunnelAction {
    /// Ask OpenSSH to open (`add`) or close a forward.
    Apply {
        id: u64,
        spec: TunnelSpec,
        add: bool,
    },
    /// Start this tunnel automatically with the saved profile, or stop doing so.
    Remember {
        spec: TunnelSpec,
        remember: bool,
    },
    Share(ShareAction),
}

pub struct TunnelUi {
    /// ControlMaster socket, known once the session is authenticated.
    pub socket: Option<PathBuf>,
    tunnels: Vec<Tunnel>,
    next_id: u64,
    local_port: String,
    host: String,
    remote_port: String,
    error: Option<String>,
    /// What the form below creates.
    kind: TunnelKind,
    pub share: ShareUi,
}

impl Default for TunnelUi {
    fn default() -> Self {
        Self {
            socket: None,
            tunnels: Vec::new(),
            next_id: 1,
            local_port: String::new(),
            host: "localhost".into(),
            remote_port: String::new(),
            error: None,
            kind: TunnelKind::Local,
            share: ShareUi::default(),
        }
    }
}

impl TunnelUi {
    fn open(&mut self, spec: TunnelSpec) -> Option<TunnelAction> {
        if self.tunnels.iter().any(|t| t.spec.same_listener(&spec)) {
            self.error = Some("Этот порт уже занят туннелем.".into());
            return None;
        }
        self.error = None;
        let id = self.next_id;
        self.next_id += 1;
        self.tunnels.push(Tunnel {
            id,
            spec: spec.clone(),
            state: TunnelState::Opening,
        });
        Some(TunnelAction::Apply {
            id,
            spec,
            add: true,
        })
    }

    /// Open the tunnels saved in the profile once the session is ready.
    pub fn autostart(&mut self, saved: Vec<TunnelSpec>) -> Vec<TunnelAction> {
        saved
            .into_iter()
            .filter_map(|spec| self.open(spec))
            .collect()
    }

    pub fn finished(&mut self, id: u64, add: bool, result: Result<(), String>) {
        match result {
            Ok(()) if add => self.set_state(id, TunnelState::Active),
            Ok(()) => self.tunnels.retain(|tunnel| tunnel.id != id),
            Err(message) => {
                if add {
                    self.tunnels.retain(|tunnel| tunnel.id != id);
                } else {
                    self.set_state(id, TunnelState::Active);
                }
                self.error = Some(if message.is_empty() {
                    "OpenSSH отклонил запрос (возможно, порт уже занят).".into()
                } else {
                    message
                });
            }
        }
    }

    /// The SSH session ended, and its listeners went away with it.
    pub fn disconnect(&mut self) {
        self.socket = None;
        self.tunnels.clear();
        self.share.disconnect();
    }

    pub fn busy(&self) -> bool {
        self.share.starting() || self.tunnels.iter().any(|t| t.state != TunnelState::Active)
    }

    fn set_state(&mut self, id: u64, state: TunnelState) {
        if let Some(tunnel) = self.tunnels.iter_mut().find(|t| t.id == id) {
            tunnel.state = state;
        }
    }

    /// `saved` is the tunnel list of the profile, or `None` for unsaved sessions.
    pub fn render(&mut self, ui: &mut Ui, saved: Option<&[TunnelSpec]>) -> Vec<TunnelAction> {
        let mut actions = Vec::new();
        let connected = self.socket.is_some();
        ui.horizontal(|ui| {
            ui.label(RichText::new("Туннели").size(14.5).color(theme::fg()));
            if connected {
                theme::chip(ui, "готово", theme::green());
            } else {
                theme::chip(ui, "нет соединения", theme::orange());
            }
        });
        ui.label(
            RichText::new("Порты открываются только на 127.0.0.1 (localhost)")
                .size(11.5)
                .color(theme::muted()),
        );
        ui.add_space(8.0);

        // One scroll for the whole dock: the share card can be tall.
        ScrollArea::vertical().show(ui, |ui| {
            card().show(ui, |ui| {
                ui.set_width(ui.available_width());
                actions.extend(self.share.render(ui, connected).map(TunnelAction::Share));
            });
            ui.add_space(8.0);

            card().show(ui, |ui| {
                ui.set_width(ui.available_width());
                let field = |ui: &mut Ui, title: &str, value: &mut String, hint: &str| {
                    ui.label(RichText::new(title).size(11.0).color(theme::muted()));
                    ui.add(
                        TextEdit::singleline(value)
                            .hint_text(hint)
                            .desired_width(f32::INFINITY),
                    );
                };
                ui.horizontal_wrapped(|ui| {
                    ui.selectable_value(&mut self.kind, TunnelKind::Local, "Порт → узел");
                    ui.selectable_value(&mut self.kind, TunnelKind::Remote, "Сервер → ко мне");
                    ui.selectable_value(&mut self.kind, TunnelKind::Socks, "SOCKS");
                });
                match self.kind {
                    TunnelKind::Local => {
                        field(ui, "Локальный порт", &mut self.local_port, "8080");
                        field(
                            ui,
                            "Узел назначения (с сервера)",
                            &mut self.host,
                            "localhost",
                        );
                        field(ui, "Порт назначения", &mut self.remote_port, "80");
                    }
                    TunnelKind::Remote => {
                        field(ui, "Порт на сервере", &mut self.remote_port, "9000");
                        field(ui, "Узел назначения (отсюда)", &mut self.host, "localhost");
                        field(ui, "Порт назначения", &mut self.local_port, "3000");
                        ui.label(
                            RichText::new("Программы на сервере получат доступ к этому адресу.")
                                .size(11.0)
                                .color(theme::orange()),
                        );
                    }
                    TunnelKind::Socks => {
                        field(ui, "Локальный порт", &mut self.local_port, "1080");
                    }
                }
                ui.add_space(4.0);
                ui.add_enabled_ui(connected, |ui| {
                    if theme::primary_button(ui, "Открыть туннель").clicked() {
                        let spec = match self.kind {
                            TunnelKind::Local => {
                                TunnelSpec::parse(&self.local_port, &self.host, &self.remote_port)
                            }
                            TunnelKind::Remote => {
                                TunnelSpec::remote(&self.remote_port, &self.host, &self.local_port)
                            }
                            TunnelKind::Socks => TunnelSpec::socks(&self.local_port),
                        };
                        match spec {
                            Ok(spec) => actions.extend(self.open(spec)),
                            Err(message) => self.error = Some(message),
                        }
                    }
                });
            });
            if let Some(message) = &self.error {
                ui.add(Label::new(RichText::new(message).size(11.5).color(theme::red())).wrap());
            }
            ui.add_space(8.0);

            for tunnel in &mut self.tunnels {
                card().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    let remote = tunnel.spec.kind == TunnelKind::Remote;
                    let local = if remote {
                        format!("127.0.0.1:{}", tunnel.spec.remote_port)
                    } else {
                        format!("127.0.0.1:{}", tunnel.spec.local_port)
                    };
                    if remote {
                        ui.label(RichText::new("на сервере").size(11.0).color(theme::muted()));
                    }
                    ui.label(RichText::new(&local).monospace().color(theme::fg()));
                    ui.label(
                        RichText::new(format!("→ {}", tunnel.spec.destination()))
                            .monospace()
                            .size(11.5)
                            .color(theme::cyan()),
                    );
                    ui.horizontal(|ui| {
                        if tunnel.state != TunnelState::Active {
                            ui.spinner();
                            return;
                        }
                        if ui.button("Копировать адрес").clicked() {
                            ui.ctx().copy_text(match tunnel.spec.kind {
                                TunnelKind::Local | TunnelKind::Remote => local.clone(),
                                TunnelKind::Socks => format!("socks5h://{local}"),
                            });
                        }
                        if ui.button("Закрыть").clicked() {
                            tunnel.state = TunnelState::Closing;
                            actions.push(TunnelAction::Apply {
                                id: tunnel.id,
                                spec: tunnel.spec.clone(),
                                add: false,
                            });
                        }
                    });
                    let mut remember = saved.is_some_and(|list| list.contains(&tunnel.spec));
                    let check = ui
                        .add_enabled(
                            saved.is_some(),
                            egui::Checkbox::new(
                                &mut remember,
                                RichText::new("Открывать при подключении").size(11.5),
                            ),
                        )
                        .on_disabled_hover_text("Сначала сохраните сессию как профиль");
                    if check.changed() {
                        actions.push(TunnelAction::Remember {
                            spec: tunnel.spec.clone(),
                            remember,
                        });
                    }
                });
            }
        });
        actions
    }
}

fn card() -> Frame {
    Frame::new()
        .fill(theme::bg_surface())
        .stroke(Stroke::new(1.0_f32, theme::border()))
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::same(10))
}
