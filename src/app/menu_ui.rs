//! Menu bar, toolbar, quick connect and tabs, laid out as in MobaXterm.

use eframe::egui::{
    self, Color32, Context, CornerRadius, FontId, Frame, Key, Margin, RichText, ScrollArea, Sense,
    Stroke, TextEdit, Ui, Vec2, ViewportCommand,
};
use egui_phosphor::fill as icon;

use super::workspace::Split;
use super::{status_color, Action, EditorMode, EditorState, FerroxApp, LeftDock, ModalState};
use crate::hotkeys::{self, HotAction};
use crate::sanitize::display_text;
use crate::settings::settings_path;
use crate::theme;

/// Everything the menu, the toolbar and the hotkeys can ask for.
#[derive(Clone, Copy)]
pub(super) enum Cmd {
    NewSession,
    QuickSsh,
    NewLocal,
    Import,
    Copy,
    Paste,
    Find,
    ToggleLog,
    CloseTab,
    Duplicate,
    Reconnect,
    NextTab,
    PrevTab,
    ToggleToolbar,
    ToggleMonitor,
    Dock(LeftDock),
    Split(Split),
    MultiExec,
    MultiCommand,
    Settings,
    About,
    LogFolder,
    Quit,
}

impl From<HotAction> for Cmd {
    fn from(action: HotAction) -> Self {
        match action {
            HotAction::NewLocal => Cmd::NewLocal,
            HotAction::CloseTab => Cmd::CloseTab,
            HotAction::NextTab => Cmd::NextTab,
            HotAction::PrevTab => Cmd::PrevTab,
            HotAction::Find => Cmd::Find,
            HotAction::Duplicate => Cmd::Duplicate,
            HotAction::Reconnect => Cmd::Reconnect,
            HotAction::Settings => Cmd::Settings,
        }
    }
}

/// `user@host` or `user@host:port`; IPv6 as `user@[::1]:22`.
fn parse_target(text: &str, default_user: &str) -> Option<(String, String, u16)> {
    let text = text.trim();
    let (user, rest) = text.rsplit_once('@').unwrap_or((default_user, text));
    let (host, port) = if let Some(bracketed) = rest.strip_prefix('[') {
        let (host, tail) = bracketed.split_once(']')?;
        match tail.strip_prefix(':') {
            Some(port) => (host, port.parse().ok()?),
            None if tail.is_empty() => (host, 22),
            None => return None,
        }
    } else {
        match rest.split_once(':') {
            Some((host, port)) if !port.contains(':') => (host, port.parse().ok()?),
            _ => (rest, 22),
        }
    };
    (!user.is_empty() && !host.is_empty() && port != 0)
        .then(|| (user.to_owned(), host.to_owned(), port))
}

impl FerroxApp {
    pub(super) fn toolbar_shown(&self) -> bool {
        self.settings.toolbar != Some(false)
    }

    pub(super) fn run_cmd(&mut self, ctx: &Context, cmd: Cmd, now: f64) {
        let on_terminal = !self.home && !self.tabs.is_empty();
        let current = self.tabs.get(self.active_tab).map(|tab| tab.id);
        let simple = match cmd {
            Cmd::NewSession => Some(Action::NewSession),
            Cmd::QuickSsh => Some(Action::QuickSsh),
            Cmd::NewLocal => Some(Action::QuickLocal),
            Cmd::Import => Some(Action::ImportSessions),
            _ => None,
        };
        if let Some(action) = simple {
            return self.apply_actions(ctx, vec![action], now);
        }
        match cmd {
            Cmd::Copy => self.copy_active(ctx, now),
            Cmd::Paste => self.paste_active(now),
            Cmd::Find if on_terminal => self.open_search(),
            Cmd::ToggleLog if on_terminal => self.toggle_tab_log(now),
            Cmd::CloseTab if on_terminal => {
                if let Some(id) = current {
                    self.request_close_tab(id, now);
                }
            }
            Cmd::Duplicate if on_terminal => {
                if let Some(id) = current {
                    self.duplicate_tab(ctx, id, now);
                }
            }
            Cmd::Reconnect if on_terminal => {
                if let Some(id) = current {
                    self.reconnect_tab(ctx, id, now);
                }
            }
            Cmd::NextTab | Cmd::PrevTab if !self.tabs.is_empty() => {
                let count = self.tabs.len();
                let step = if matches!(cmd, Cmd::NextTab) {
                    1
                } else {
                    count - 1
                };
                self.select_tab((self.active_tab + step) % count);
            }
            Cmd::ToggleToolbar => {
                self.settings.toolbar = Some(!self.toolbar_shown());
                self.save_settings(now);
            }
            Cmd::ToggleMonitor => self.toggle_monitor(now),
            Cmd::Dock(dock) => self.left_dock = dock,
            Cmd::Split(split) => {
                self.split = split;
                self.home = false;
                self.focus_terminal = true;
            }
            Cmd::MultiExec => self.toggle_multiexec(now),
            Cmd::Settings => self.open_settings(),
            Cmd::About => self.modal = ModalState::About,
            Cmd::LogFolder => self.open_log_folder(now),
            Cmd::MultiCommand => self.open_multi_command(now),
            Cmd::Quit => ctx.send_viewport_cmd(ViewportCommand::Close),
            _ => {}
        }
    }

    pub(super) fn save_settings(&mut self, now: f64) {
        if let Err(err) = self.settings.save(&settings_path()) {
            self.set_toast(&err, true, now);
        }
    }

    pub(super) fn select_tab(&mut self, index: usize) {
        let Some(tab) = self.tabs.get(index) else {
            return;
        };
        let has_files = tab.has_files();
        self.active_tab = index;
        self.home = false;
        self.left_dock = if has_files {
            LeftDock::Sftp
        } else {
            LeftDock::Sessions
        };
        self.focus_terminal = true;
    }

    fn hint(&self, action: HotAction) -> String {
        hotkeys::format(hotkeys::binding(&self.settings.hotkeys, action))
    }

    /// Menu bar, toolbar and the quick connect / tab row.
    pub(super) fn top_panels(&mut self, ctx: &Context, now: f64) {
        let mut cmd = None;
        egui::TopBottomPanel::top("ferrox_menu")
            .frame(bar(theme::bg_deep(), 8, 2))
            .show(ctx, |ui| self.menu_bar(ui, &mut cmd));
        if self.toolbar_shown() {
            egui::TopBottomPanel::top("ferrox_toolbar")
                .frame(bar(theme::bg_panel(), 6, 3))
                .show(ctx, |ui| self.toolbar(ui, &mut cmd));
        }
        egui::TopBottomPanel::top("ferrox_tabbar")
            .frame(bar(theme::bg_deep(), 6, 3))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    self.quick_connect(ui, ctx, now);
                    self.tab_bar(ui, ctx, &mut cmd, now);
                });
            });
        if let Some(cmd) = cmd {
            self.run_cmd(ctx, cmd, now);
        }
    }

    fn menu_bar(&mut self, ui: &mut Ui, cmd: &mut Option<Cmd>) {
        let is_ssh = self.tabs.get(self.active_tab).is_some_and(|tab| tab.is_ssh);
        egui::menu::bar(ui, |ui| {
            let mut item = |ui: &mut Ui, text: &str, shortcut: String, value: Cmd| {
                if ui
                    .add(egui::Button::new(text).shortcut_text(shortcut))
                    .clicked()
                {
                    *cmd = Some(value);
                    ui.close_menu();
                }
            };
            let none = String::new;
            ui.menu_button("Терминал", |ui| {
                ui.set_min_width(300.0);
                item(
                    ui,
                    "Новый локальный",
                    self.hint(HotAction::NewLocal),
                    Cmd::NewLocal,
                );
                item(ui, "Копировать", "Ctrl+Shift+C".into(), Cmd::Copy);
                item(ui, "Вставить", "Ctrl+Shift+V".into(), Cmd::Paste);
                item(ui, "Найти в выводе", self.hint(HotAction::Find), Cmd::Find);
                ui.separator();
                item(ui, "Лог этой вкладки вкл/выкл", none(), Cmd::ToggleLog);
                item(
                    ui,
                    "Закрыть вкладку",
                    self.hint(HotAction::CloseTab),
                    Cmd::CloseTab,
                );
            });
            ui.menu_button("Сессии", |ui| {
                ui.set_min_width(300.0);
                item(ui, "Новая сессия…", none(), Cmd::NewSession);
                item(ui, "Быстрый SSH…", none(), Cmd::QuickSsh);
                item(ui, "Импорт сессий…", none(), Cmd::Import);
                ui.separator();
                item(
                    ui,
                    "Дублировать",
                    self.hint(HotAction::Duplicate),
                    Cmd::Duplicate,
                );
                item(
                    ui,
                    "Переподключить",
                    self.hint(HotAction::Reconnect),
                    Cmd::Reconnect,
                );
            });
            ui.menu_button("Вид", |ui| {
                ui.set_min_width(260.0);
                let toolbar = self.toolbar_shown();
                item(
                    ui,
                    &mark(toolbar, "Панель кнопок"),
                    none(),
                    Cmd::ToggleToolbar,
                );
                if is_ssh {
                    let on = self.settings.server_monitor != Some(false);
                    item(
                        ui,
                        &mark(on, "Мониторинг сервера"),
                        none(),
                        Cmd::ToggleMonitor,
                    );
                }
                ui.separator();
                for (mode, label) in Split::ALL {
                    item(
                        ui,
                        &mark(self.split == mode, label),
                        none(),
                        Cmd::Split(mode),
                    );
                }
            });
            ui.menu_button("Инструменты", |ui| {
                ui.set_min_width(240.0);
                item(ui, "Туннели", none(), Cmd::Dock(LeftDock::Tunnels));
                item(
                    ui,
                    "Интернет через мой ПК",
                    none(),
                    Cmd::Dock(LeftDock::Tunnels),
                );
                item(ui, "Проводник SFTP", none(), Cmd::Dock(LeftDock::Sftp));
                item(
                    ui,
                    "Команда на нескольких серверах…",
                    none(),
                    Cmd::MultiCommand,
                );
                item(ui, "Папка логов", none(), Cmd::LogFolder);
            });
            ui.menu_button("Настройки", |ui| {
                ui.set_min_width(260.0);
                item(
                    ui,
                    "Настройки…",
                    self.hint(HotAction::Settings),
                    Cmd::Settings,
                );
            });
            ui.menu_button("Макросы", |ui| {
                ui.set_min_width(200.0);
                item(
                    ui,
                    "Открыть панель макросов",
                    none(),
                    Cmd::Dock(LeftDock::Macros),
                );
            });
            ui.menu_button("Справка", |ui| {
                ui.set_min_width(200.0);
                item(ui, "О программе и безопасности", none(), Cmd::About);
                item(ui, "Горячие клавиши", none(), Cmd::Settings);
            });
        });
    }

    fn toolbar(&mut self, ui: &mut Ui, cmd: &mut Option<Cmd>) {
        ScrollArea::horizontal()
            .id_salt("ferrox_toolbar_scroll")
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 2.0;
                    let mut button =
                        |ui: &mut Ui, glyph: &str, color: Color32, label: &str, value: Cmd, on| {
                            if tool_button(ui, glyph, color, label, on).clicked() {
                                *cmd = Some(value);
                            }
                        };
                    let dock = self.left_dock;
                    button(
                        ui,
                        icon::MONITOR,
                        theme::cyan(),
                        "Сессия",
                        Cmd::NewSession,
                        false,
                    );
                    button(
                        ui,
                        icon::LIGHTNING,
                        theme::yellow(),
                        "Быстрый",
                        Cmd::QuickSsh,
                        false,
                    );
                    button(
                        ui,
                        icon::TERMINAL_WINDOW,
                        theme::green(),
                        "Локальный",
                        Cmd::NewLocal,
                        false,
                    );
                    button(
                        ui,
                        icon::STAR,
                        theme::yellow(),
                        "Сессии",
                        Cmd::Dock(LeftDock::Sessions),
                        dock == LeftDock::Sessions,
                    );
                    let next = match self.split {
                        Split::Single => Split::Columns,
                        Split::Columns => Split::Rows,
                        Split::Rows => Split::Grid,
                        Split::Grid => Split::Single,
                    };
                    button(
                        ui,
                        icon::SQUARES_FOUR,
                        theme::accent(),
                        "Окна",
                        Cmd::Split(next),
                        self.split != Split::Single,
                    );
                    button(
                        ui,
                        icon::ARROWS_SPLIT,
                        theme::pink(),
                        "MultiExec",
                        Cmd::MultiExec,
                        self.multiexec,
                    );
                    button(
                        ui,
                        icon::ARROWS_LEFT_RIGHT,
                        theme::orange(),
                        "Туннели",
                        Cmd::Dock(LeftDock::Tunnels),
                        dock == LeftDock::Tunnels,
                    );
                    button(
                        ui,
                        icon::PAPER_PLANE_TILT,
                        theme::cyan(),
                        "Макросы",
                        Cmd::Dock(LeftDock::Macros),
                        dock == LeftDock::Macros,
                    );
                    button(
                        ui,
                        icon::GEAR,
                        theme::accent(),
                        "Настройки",
                        Cmd::Settings,
                        false,
                    );
                    button(
                        ui,
                        icon::QUESTION,
                        theme::cyan(),
                        "Справка",
                        Cmd::About,
                        false,
                    );
                    button(ui, icon::POWER, theme::red(), "Выход", Cmd::Quit, false);
                });
            });
    }

    /// A saved session by name, or `user@host[:port]` through the quick
    /// connect dialog where the way to sign in is chosen.
    fn quick_connect(&mut self, ui: &mut Ui, ctx: &Context, now: f64) {
        let field = ui.add(
            TextEdit::singleline(&mut self.quick)
                .hint_text("Quick connect: user@host:port или имя сессии")
                .desired_width(320.0)
                .margin(Margin::symmetric(8, 5)),
        );
        if !(field.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter))) {
            return;
        }
        let text = self.quick.trim().to_owned();
        if text.is_empty() {
            return;
        }
        let saved = self
            .repo
            .sessions()
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(&text))
            .cloned();
        if let Some(profile) = saved {
            self.quick.clear();
            self.begin_connect(ctx, &profile, now);
            return;
        }
        let user = std::env::var("USER").unwrap_or_default();
        let Some((username, host, port)) = parse_target(&text, &user) else {
            self.set_toast("Формат: user@host или user@host:port", true, now);
            return;
        };
        let mut state = EditorState::quick_ssh();
        debug_assert!(matches!(state.mode, EditorMode::Quick));
        (state.username, state.host, state.port) = (username, host, port.to_string());
        self.quick.clear();
        self.modal = ModalState::Editor(state);
    }

    fn tab_bar(&mut self, ui: &mut Ui, ctx: &Context, cmd: &mut Option<Cmd>, now: f64) {
        let mut select = None;
        let mut actions = Vec::new();
        ScrollArea::horizontal()
            .id_salt("ferrox_tabs")
            .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysHidden)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 3.0;
                    let at_home = self.home || self.tabs.is_empty();
                    tab_frame(at_home).show(ui, |ui| {
                        let house = theme::icon(icon::HOUSE, 15.0, theme::orange());
                        if ui
                            .add(egui::Button::new(house).frame(false))
                            .on_hover_text("Домашняя вкладка")
                            .clicked()
                        {
                            self.home = true;
                        }
                    });
                    for (index, tab) in self.tabs.iter().enumerate() {
                        let active = !self.home && index == self.active_tab;
                        let (color, state) = tab
                            .terminal
                            .lock()
                            .map(|term| {
                                let log = term.log.as_ref().map(|log| log.failed());
                                (
                                    status_color(term.status()),
                                    (term.status().short_label(), log),
                                )
                            })
                            .unwrap_or((theme::faint(), ("", None)));
                        let title = display_text(&tab.title, 28);
                        let tip = format!(
                            "{}\n{}{}",
                            display_text(&tab.subtitle, 160),
                            state.0,
                            match state.1 {
                                Some(false) => "\nПишется в лог",
                                Some(true) => "\nОшибка записи лога",
                                None => "",
                            }
                        );
                        let environment = self.tab_environment(index);
                        let mark = self.tab_mark(tab.id);
                        let frame = tab_frame(active).show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 5.0;
                                let (dot, _) =
                                    ui.allocate_exact_size(Vec2::splat(9.0), Sense::hover());
                                ui.painter().circle_filled(dot.center(), 3.5, color);
                                let text = RichText::new(format!("{}. {title}", index + 1))
                                    .size(12.5)
                                    .color(if active { theme::fg() } else { theme::muted() });
                                let label = ui
                                    .add(egui::Button::new(text).frame(false))
                                    .on_hover_text(tip);
                                if label.clicked() {
                                    select = Some(index);
                                }
                                if let Some(badge) = environment.badge() {
                                    ui.label(
                                        RichText::new(badge)
                                            .strong()
                                            .size(9.5)
                                            .color(super::env_ui::color(environment)),
                                    );
                                }
                                label.context_menu(|ui| {
                                    if ui.button("Переименовать…").clicked() {
                                        actions.push(Action::RenameTab(tab.id));
                                        ui.close_menu();
                                    }
                                    if let Some(color) =
                                        super::tab_marks::color_menu(ui, mark.color)
                                    {
                                        actions.push(Action::ColorTab(tab.id, color));
                                    }
                                    let pin = if mark.pinned {
                                        "Открепить"
                                    } else {
                                        "Закрепить"
                                    };
                                    if ui.button(pin).clicked() {
                                        actions.push(Action::PinTab(tab.id));
                                        ui.close_menu();
                                    }
                                    if ui.button("Дублировать").clicked() {
                                        actions.push(Action::DuplicateTab(tab.id));
                                        ui.close_menu();
                                    }
                                    if ui.button("Переподключить").clicked() {
                                        actions.push(Action::ReconnectTab(tab.id));
                                        ui.close_menu();
                                    }
                                });
                                let (glyph, tip, action) = if mark.pinned {
                                    (icon::PUSH_PIN, "Открепить", Action::PinTab(tab.id))
                                } else {
                                    (icon::X, "Закрыть вкладку", Action::RequestCloseTab(tab.id))
                                };
                                let button = theme::icon(glyph, 11.0, theme::faint());
                                if ui
                                    .add(egui::Button::new(button).frame(false))
                                    .on_hover_text(tip)
                                    .clicked()
                                {
                                    actions.push(action);
                                }
                            });
                        });
                        if let Some(tint) = super::tab_marks::color(mark.color) {
                            let rect = frame.response.rect;
                            let line = egui::Rect::from_min_max(
                                egui::pos2(rect.left() + 4.0, rect.bottom() - 3.0),
                                egui::pos2(rect.right() - 4.0, rect.bottom()),
                            );
                            ui.painter().rect_filled(line, 1.0, tint);
                        }
                    }
                    let plus = theme::icon(icon::PLUS, 14.0, theme::muted());
                    if ui
                        .add(egui::Button::new(plus).frame(false))
                        .on_hover_text("Новая сессия")
                        .clicked()
                    {
                        *cmd = Some(Cmd::NewSession);
                    }
                });
            });
        if let Some(index) = select {
            self.select_tab(index);
        }
        self.apply_actions(ctx, actions, now);
    }
}

/// Menu entry that is on or off.
fn mark(on: bool, text: &str) -> String {
    format!("{}  {text}", if on { "●" } else { "○" })
}

fn bar(fill: Color32, x: i8, y: i8) -> Frame {
    Frame::new()
        .fill(fill)
        .inner_margin(Margin::symmetric(x, y))
}

fn tab_frame(active: bool) -> Frame {
    Frame::new()
        .fill(if active {
            theme::bg_elevated()
        } else {
            theme::bg_panel()
        })
        .corner_radius(CornerRadius {
            nw: 6,
            ne: 6,
            sw: 0,
            se: 0,
        })
        .inner_margin(Margin::symmetric(9, 3))
}

/// Large icon over a small caption.
fn tool_button(ui: &mut Ui, glyph: &str, color: Color32, label: &str, on: bool) -> egui::Response {
    let font = FontId::proportional(11.0);
    let width = ui.fonts(|f| {
        f.layout_no_wrap(label.to_owned(), font.clone(), theme::fg())
            .size()
            .x
    });
    let (rect, response) =
        ui.allocate_exact_size(Vec2::new(width.max(40.0) + 14.0, 46.0), Sense::click());
    let painter = ui.painter_at(rect);
    if on || response.hovered() {
        let fill = if on {
            theme::accent_soft()
        } else {
            theme::bg_elevated()
        };
        painter.rect(
            rect,
            CornerRadius::same(4),
            fill,
            Stroke::new(1.0_f32, theme::border()),
            egui::StrokeKind::Inside,
        );
    }
    painter.text(
        egui::pos2(rect.center().x, rect.top() + 16.0),
        egui::Align2::CENTER_CENTER,
        glyph,
        theme::icon_font(22.0),
        color,
    );
    painter.text(
        egui::pos2(rect.center().x, rect.bottom() - 9.0),
        egui::Align2::CENTER_CENTER,
        label,
        font,
        theme::fg(),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quick_connect_targets() {
        let t = |s| parse_target(s, "me");
        let ok = |u: &str, h: &str, p| Some((u.to_owned(), h.to_owned(), p));
        assert_eq!(t("root@10.0.0.1"), ok("root", "10.0.0.1", 22));
        assert_eq!(t("host:2222"), ok("me", "host", 2222));
        assert_eq!(t("a@[::1]:23"), ok("a", "::1", 23));
        assert_eq!(t("a@fe80::1"), ok("a", "fe80::1", 22));
        assert_eq!(t("a@host:0"), None);
        assert_eq!(t("a@host:x"), None);
        assert_eq!(t("@host"), None);
    }
}
