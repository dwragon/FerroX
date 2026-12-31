//! RDP/VNC tabs and the editor fields of X11, RDP and VNC.

use eframe::egui::{Context, Margin, RichText, TextEdit, Ui};
use zeroize::{Zeroize, Zeroizing};

use super::{
    field_label, jump_fields, CredentialsState, EditorKind, EditorState, FerroxApp, LeftDock, Tab,
};
use crate::desktop;
use crate::sanitize::display_text;
use crate::session::{AuthMethod, Connection, DesktopKind, Profile, X11Mode};
use crate::sftp_ui::SftpUi;
use crate::ssh::{default_known_hosts_path, SshConnectOptions};
use crate::terminal::SessionStatus;
use crate::theme;

/// A port that was only the default of another protocol follows the choice.
pub(super) fn default_port(state: &mut EditorState) {
    if ["21", "22", "23", "3389", "5900"].contains(&state.port.as_str()) {
        state.port = match state.kind {
            EditorKind::Rdp => "3389",
            EditorKind::Vnc => "5900",
            EditorKind::Telnet => "23",
            EditorKind::Ftp => "21",
            EditorKind::Ssh | EditorKind::Local | EditorKind::Serial => "22",
        }
        .into();
    }
}

fn note(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).size(11.5).color(theme::faint()));
}

fn warning(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).size(11.5).color(theme::orange()));
}

fn line(ui: &mut Ui, label: &str, value: &mut String, hint: &str) {
    field_label(ui, label);
    ui.add(
        TextEdit::singleline(value)
            .hint_text(hint)
            .desired_width(f32::INFINITY)
            .margin(Margin::symmetric(10, 7)),
    );
}

pub(super) fn x11_fields(ui: &mut Ui, mode: &mut X11Mode) {
    field_label(ui, "X11: окна программ с сервера на этом компьютере");
    ui.horizontal(|ui| {
        ui.selectable_value(mode, X11Mode::Off, "Выключено");
        ui.selectable_value(mode, X11Mode::Untrusted, "Ограниченный (-X)");
        ui.selectable_value(mode, X11Mode::Trusted, "Полный доступ (-Y)");
    });
    match mode {
        X11Mode::Off => {}
        X11Mode::Untrusted => note(
            ui,
            "Программам сервера урезаны права на экране. Некоторые из них так не работают.",
        ),
        X11Mode::Trusted => warning(
            ui,
            "Сервер сможет читать клавиатуру и экран всего рабочего стола. Только для своих серверов.",
        ),
    }
}

pub(super) fn fields(ui: &mut Ui, state: &mut EditorState) {
    let rdp = state.kind == EditorKind::Rdp;
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            field_label(ui, "Компьютер (hostname или IP)");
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
    if rdp {
        line(
            ui,
            "Пользователь (необязательно)",
            &mut state.username,
            "спросит клиент",
        );
        line(ui, "Домен (необязательно)", &mut state.domain, "");
        ui.checkbox(&mut state.clipboard, "Общий буфер обмена");
        note(
            ui,
            "Пароль и проверку сертификата спрашивает FreeRDP во вкладке. FerroX пароль не видит.",
        );
    } else {
        note(
            ui,
            "Пароль спрашивает окно VNC-клиента. FerroX его не видит.",
        );
    }
    jump_fields(
        ui,
        &mut state.jump,
        "Через SSH-сервер (зашифрованный туннель)",
    );
    if state.jump.enabled {
        note(
            ui,
            "Адрес компьютера указывается так, как его видит SSH-сервер (сам сервер — localhost).",
        );
        note(
            ui,
            "Пока вкладка открыта, порт туннеля доступен и другим пользователям этого компьютера.",
        );
    } else if !rdp {
        warning(
            ui,
            "VNC без туннеля обычно не шифрует трафик. Вне домашней сети включите SSH-сервер.",
        );
    }
}

impl FerroxApp {
    pub(super) fn connect_desktop(&mut self, ctx: &Context, profile: &Profile, now: f64) {
        let needs_secret = profile
            .jump
            .as_ref()
            .is_some_and(|hop| hop.auth != AuthMethod::Agent);
        if !needs_secret {
            self.open_desktop_tab(ctx, profile, None, now);
            return;
        }
        let keyring = self.load_secrets(ctx, profile);
        self.ask_credentials(ctx, profile, keyring, now);
    }

    pub(super) fn submit_desktop(
        &mut self,
        ctx: &Context,
        mut credentials: CredentialsState,
        now: f64,
    ) {
        let profile = credentials.profile.clone();
        let changes = credentials.keyring.changes(None, &credentials.jump_secret);
        let typed = std::mem::take(&mut credentials.jump_secret);
        credentials.password.zeroize();
        credentials.passphrase.zeroize();
        let needs_password = profile
            .jump
            .as_ref()
            .is_some_and(|hop| hop.auth == AuthMethod::Password);
        let secret = (needs_password || !typed.is_empty()).then(|| Zeroizing::new(typed));
        let id = self.next_tab_id;
        self.open_desktop_tab(ctx, &profile, secret, now);
        if let Some(tab) = self.tabs.iter_mut().find(|tab| tab.id == id) {
            tab.secrets = changes;
        }
    }

    fn open_desktop_tab(
        &mut self,
        ctx: &Context,
        profile: &Profile,
        gateway_secret: Option<Zeroizing<String>>,
        now: f64,
    ) {
        let Connection::Desktop(spec) = &profile.connection else {
            return;
        };
        let gateway = match &profile.jump {
            Some(hop) => match default_known_hosts_path() {
                Ok(known_hosts) => Some(SshConnectOptions {
                    host: hop.host.clone(),
                    port: hop.port,
                    username: hop.username.clone(),
                    auth: hop.auth.clone(),
                    secret: gateway_secret,
                    known_hosts,
                    jump: None,
                    proxy: None,
                    x11: X11Mode::Off,
                }),
                Err(err) => {
                    self.set_notice("Не удалось определить known_hosts", &format!("{err:#}"));
                    return;
                }
            },
            None => None,
        };
        // Check before a tab appears, so that the hint is easy to read.
        if let Err(err) = desktop::find_client(spec.kind) {
            self.set_toast(&err, true, now);
            self.set_notice("Нет программы для подключения", &err);
            return;
        }
        let id = self.next_tab_id();
        let terminal = self.new_terminal(ctx);
        let command_tx = match desktop::spawn(
            spec.clone(),
            gateway,
            terminal.clone(),
            id,
            self.events_tx.clone(),
        ) {
            Ok(tx) => Some(tx),
            Err(err) => {
                if let Ok(mut buffer) = terminal.lock() {
                    buffer.diagnostic(&err);
                    buffer.set_status(SessionStatus::Failed(display_text(&err, 240)));
                }
                None
            }
        };
        let kind = match spec.kind {
            DesktopKind::Rdp => "RDP",
            DesktopKind::Vnc => "VNC",
        };
        let mut subtitle = format!("{kind} {}:{}", spec.host, spec.port);
        if let Some(hop) = &profile.jump {
            subtitle.push_str(&format!(" через {}", hop.host));
        }
        self.multiexec = false;
        self.place_tab(Tab {
            origin: profile.clone(),
            id,
            title: display_text(&profile.name, 80),
            subtitle: display_text(&subtitle, 160),
            is_ssh: false,
            profile_id: (profile.id != 0).then_some(profile.id),
            terminal,
            command_tx,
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
        });
        self.left_dock = LeftDock::Sessions;
        self.focus_terminal = true;
    }
}
