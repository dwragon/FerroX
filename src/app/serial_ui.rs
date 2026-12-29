//! Serial tabs: editor fields, opening, and the control-line bar.

use eframe::egui::{self, Context, Frame, Margin, RichText, TextEdit, Ui};

use super::{field_label, EditorState, FerroxApp, LeftDock, Tab};
use crate::backend::BackendCommand;
use crate::sanitize::display_text;
use crate::serial;
use crate::session::{Connection, FlowControl, Newline, Parity, Profile, Serial};
use crate::sftp_ui::SftpUi;
use crate::terminal::SessionStatus;
use crate::theme;

const COMMON_BAUDS: [u32; 8] = [
    9600, 19200, 38400, 57600, 115_200, 230_400, 460_800, 921_600,
];

pub(super) fn fields(ui: &mut Ui, state: &mut EditorState) {
    field_label(ui, "Устройство");
    ui.horizontal(|ui| {
        ui.add(
            TextEdit::singleline(&mut state.serial.path)
                .hint_text("/dev/ttyUSB0")
                .font(egui::TextStyle::Monospace)
                .desired_width(390.0)
                .margin(Margin::symmetric(10, 7)),
        );
        // The list is read only while it is open, so a plugged adapter appears.
        ui.menu_button("Порты ▾", |ui| {
            let ports = serial::list_ports();
            if ports.is_empty() {
                ui.label("Порты не найдены");
            }
            for port in ports {
                if ui.button(display_text(&port, 90)).clicked() {
                    state.serial.path = port;
                    ui.close_menu();
                }
            }
        });
    });
    field_label(ui, "Скорость, бод");
    ui.horizontal_wrapped(|ui| {
        ui.add(
            TextEdit::singleline(&mut state.baud)
                .desired_width(90.0)
                .char_limit(7),
        );
        for baud in COMMON_BAUDS {
            if ui
                .selectable_label(state.baud == baud.to_string(), baud.to_string())
                .clicked()
            {
                state.baud = baud.to_string();
            }
        }
    });
    let spec: &mut Serial = &mut state.serial;
    egui::Grid::new("ferrox_serial_fields")
        .num_columns(2)
        .show(ui, |ui| {
            ui.label("Биты данных");
            ui.horizontal(|ui| {
                for bits in [5, 6, 7, 8] {
                    ui.selectable_value(&mut spec.data_bits, bits, bits.to_string());
                }
            });
            ui.end_row();
            ui.label("Чётность");
            ui.horizontal(|ui| {
                ui.selectable_value(&mut spec.parity, Parity::None, "Нет");
                ui.selectable_value(&mut spec.parity, Parity::Even, "Чётная");
                ui.selectable_value(&mut spec.parity, Parity::Odd, "Нечётная");
            });
            ui.end_row();
            ui.label("Стоп-биты");
            ui.horizontal(|ui| {
                ui.selectable_value(&mut spec.stop_bits, 1, "1");
                ui.selectable_value(&mut spec.stop_bits, 2, "2");
            });
            ui.end_row();
            ui.label("Управление потоком");
            ui.horizontal(|ui| {
                ui.selectable_value(&mut spec.flow, FlowControl::None, "Нет");
                ui.selectable_value(&mut spec.flow, FlowControl::Hardware, "RTS/CTS");
                ui.selectable_value(&mut spec.flow, FlowControl::Software, "XON/XOFF");
            });
            ui.end_row();
            ui.label("Enter отправляет");
            ui.horizontal(|ui| {
                ui.selectable_value(&mut spec.newline, Newline::Cr, "CR");
                ui.selectable_value(&mut spec.newline, Newline::Lf, "LF");
                ui.selectable_value(&mut spec.newline, Newline::CrLf, "CR+LF");
            });
            ui.end_row();
        });
    ui.checkbox(
        &mut spec.local_echo,
        "Локальное эхо (показывать то, что печатаю)",
    );
    ui.checkbox(
        &mut spec.lf_to_crlf,
        "Одиночный LF от устройства — с новой строки",
    );
    ui.label(
        RichText::new("При открытии порта Linux поднимает DTR и RTS: некоторые платы от этого перезагружаются.")
            .size(11.5)
            .color(theme::faint()),
    );
}

impl FerroxApp {
    pub(super) fn open_serial_tab(&mut self, ctx: &Context, profile: &Profile, spec: &Serial) {
        let id = self.next_tab_id();
        let terminal = self.new_terminal(ctx);
        let command_tx = match serial::spawn(spec.clone(), terminal.clone()) {
            Ok(tx) => Some(tx),
            Err(err) => {
                if let Ok(mut buffer) = terminal.lock() {
                    buffer.diagnostic(&err);
                    buffer.set_status(SessionStatus::Failed(display_text(&err, 240)));
                }
                None
            }
        };
        self.multiexec = false;
        self.place_tab(Tab {
            origin: profile.clone(),
            id,
            title: display_text(&profile.name, 80),
            subtitle: display_text(&format!("{} {}", spec.path, spec.summary()), 160),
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
        self.start_log_if_enabled(id);
        self.left_dock = LeftDock::Sessions;
        self.focus_terminal = true;
    }

    pub(super) fn serial_bar(&mut self, ui: &mut Ui) {
        let Some(tab) = self.tabs.get_mut(self.active_tab) else {
            return;
        };
        if !matches!(tab.origin.connection, Connection::Serial(_)) {
            return;
        }
        let open = tab
            .terminal
            .lock()
            .is_ok_and(|term| matches!(term.status(), SessionStatus::Connected));
        let mut send = None;
        Frame::new()
            .fill(theme::bg_panel())
            .inner_margin(Margin::symmetric(14, 5))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(&tab.subtitle)
                            .size(12.0)
                            .color(theme::muted()),
                    );
                    ui.add_enabled_ui(open, |ui| {
                        if ui.selectable_label(tab.lines.0, "DTR").clicked() {
                            tab.lines.0 = !tab.lines.0;
                            send = Some(BackendCommand::Dtr(tab.lines.0));
                        }
                        if ui.selectable_label(tab.lines.1, "RTS").clicked() {
                            tab.lines.1 = !tab.lines.1;
                            send = Some(BackendCommand::Rts(tab.lines.1));
                        }
                        if ui.button("BREAK").clicked() {
                            send = Some(BackendCommand::Break);
                        }
                    });
                });
            });
        if let (Some(command), Some(tx)) = (send, &tab.command_tx) {
            let _ = tx.send(command);
            self.focus_terminal = true;
        }
    }
}
