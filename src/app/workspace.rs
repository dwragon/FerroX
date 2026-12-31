//! Workspace features layered over the tabs: search, duplicate/reconnect and
//! the tunnel dock.

use crate::share_ui::ShareAction;
use std::path::PathBuf;

use zeroize::Zeroizing;

use eframe::egui::{self, Context, Frame, Key, Margin, RichText, TextEdit, Ui};

use super::{FerroxApp, Tab};
use crate::backend::{BackendCommand, WorkerEvent};
use crate::hotkeys::{self, HotAction};
use crate::terminal::SearchOutcome;
use crate::terminal_ui;
use crate::theme;
use crate::tunnel_ui::TunnelAction;

#[derive(Default)]
pub(super) struct SearchBar {
    open: bool,
    query: String,
    regex: bool,
    result: Option<SearchOutcome>,
    focus: bool,
}

impl FerroxApp {
    pub(super) fn open_search(&mut self) {
        self.search.open = true;
        self.search.focus = true;
    }

    /// Put a freshly opened tab in place of the one it reconnects.
    pub(super) fn place_tab(&mut self, mut tab: Tab) {
        self.home = false;
        let replaced = self.replace_tab.and_then(|old| {
            self.tabs
                .iter()
                .position(|t| t.id == old && t.is_ssh == tab.is_ssh)
        });
        let old = replaced.map(|position| self.tabs[position].id);
        self.adopt_mark(&mut tab, old);
        match replaced {
            Some(position) => {
                // Dropping the old senders ends its workers.
                if let Some(tx) = &self.tabs[position].command_tx {
                    let _ = tx.send(BackendCommand::Close);
                }
                self.tabs[position] = tab;
                self.active_tab = position;
                self.replace_tab = None;
            }
            None => {
                self.tabs.push(tab);
                self.active_tab = self.tabs.len() - 1;
            }
        }
    }

    fn origin_of(&self, id: u64) -> Option<crate::session::Profile> {
        let tab = self.tabs.iter().find(|tab| tab.id == id)?;
        // Prefer the current saved version of the profile.
        Some(
            tab.profile_id
                .and_then(|profile| self.repo.get(profile).cloned())
                .unwrap_or_else(|| tab.origin.clone()),
        )
    }

    pub(super) fn duplicate_tab(&mut self, ctx: &Context, id: u64, now: f64) {
        if let Some(profile) = self.origin_of(id) {
            self.replace_tab = None;
            self.begin_connect(ctx, &profile, now);
        }
    }

    pub(super) fn reconnect_tab(&mut self, ctx: &Context, id: u64, now: f64) {
        let finished = self.tabs.iter().any(|tab| {
            tab.id == id
                && tab
                    .terminal
                    .lock()
                    .is_ok_and(|term| term.status().is_terminal())
        });
        if !finished {
            self.set_toast("Переподключить можно только завершённую сессию.", true, now);
            return;
        }
        if let Some(profile) = self.origin_of(id) {
            self.replace_tab = Some(id);
            self.begin_connect(ctx, &profile, now);
        }
    }

    /// Search bar and the "session ended" strip above the terminal.
    pub(super) fn session_bars(&mut self, ui: &mut Ui, ctx: &Context, now: f64) {
        let Some(tab) = self.tabs.get(self.active_tab) else {
            return;
        };
        let id = tab.id;
        let terminal = tab.terminal.clone();
        let finished = terminal
            .lock()
            .is_ok_and(|term| term.status().is_terminal());
        if finished {
            let mut reconnect = false;
            bar().show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Сессия завершена.").color(theme::orange()));
                    let keys = hotkeys::binding(&self.settings.hotkeys, HotAction::Reconnect);
                    let text = format!("Переподключить ({})", hotkeys::format(keys));
                    reconnect = ui.button(text).clicked();
                    self.retry_row(ui, id, now);
                });
            });
            if reconnect {
                self.reconnect_tab(ctx, id, now);
            }
        }
        if !self.search.open {
            return;
        }
        let search = &mut self.search;
        let mut step = None;
        let mut close = false;
        bar().show(ui, |ui| {
            ui.horizontal(|ui| {
                let field = ui.add(
                    TextEdit::singleline(&mut search.query)
                        .hint_text("Найти в выводе")
                        .desired_width(260.0),
                );
                if std::mem::take(&mut search.focus) {
                    field.request_focus();
                }
                if field.changed() {
                    search.result = None;
                }
                if field.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                    step = Some(!ui.input(|i| i.modifiers.shift));
                    field.request_focus();
                }
                close = field.lost_focus() && ui.input(|i| i.key_pressed(Key::Escape));
                if ui.button("↑ раньше").clicked() {
                    step = Some(true);
                }
                if ui.button("↓ позже").clicked() {
                    step = Some(false);
                }
                if ui
                    .toggle_value(&mut search.regex, ".*")
                    .on_hover_text("Регулярное выражение")
                    .changed()
                {
                    search.result = None;
                }
                close |= ui.button("Закрыть").clicked();
                match search.result {
                    Some(SearchOutcome::NotFound) => {
                        ui.label(RichText::new("не найдено").color(theme::red()));
                    }
                    Some(SearchOutcome::BadPattern) => {
                        ui.label(RichText::new("ошибка в выражении").color(theme::red()));
                    }
                    Some(SearchOutcome::Found { index, total, more }) => {
                        let index = if index == 0 {
                            "?".to_owned()
                        } else {
                            index.to_string()
                        };
                        let more = if more { "+" } else { "" };
                        ui.label(
                            RichText::new(format!("{index} из {total}{more}"))
                                .color(theme::muted()),
                        );
                    }
                    None => {}
                }
            });
        });
        if let Some(older) = step {
            if let Ok(mut term) = terminal.lock() {
                search.result = Some(term.find(&search.query, older, search.regex));
            }
        }
        if close {
            search.open = false;
            self.focus_terminal = true;
        }
    }

    fn apply_tunnel_actions(&mut self, ctx: &Context, index: usize, actions: Vec<TunnelAction>) {
        let tab_id = self.tabs[index].id;
        let profile_id = self.tabs[index].profile_id;
        let socket = self.tabs[index].tunnels.socket.clone();
        for action in actions {
            match action {
                TunnelAction::Apply { id, spec, add } => {
                    let Some(socket) = socket.clone() else {
                        continue;
                    };
                    let events = self.events_tx.clone();
                    let ctx = ctx.clone();
                    std::thread::spawn(move || {
                        let result =
                            crate::tunnel::apply(&crate::ssh::ssh_binary(), &socket, &spec, add);
                        let _ = events.send(WorkerEvent::Tunnel {
                            tab_id,
                            id,
                            add,
                            result,
                        });
                        ctx.request_repaint();
                    });
                }
                TunnelAction::Share(ShareAction::Publish { ticket, local_port }) => {
                    let Some(socket) = socket.clone() else {
                        continue;
                    };
                    let events = self.events_tx.clone();
                    let ctx = ctx.clone();
                    std::thread::spawn(move || {
                        let result =
                            crate::tunnel::publish(&crate::ssh::ssh_binary(), &socket, local_port);
                        let _ = events.send(WorkerEvent::Share {
                            tab_id,
                            ticket,
                            local_port,
                            result,
                        });
                        ctx.request_repaint();
                    });
                }
                TunnelAction::Share(ShareAction::Unpublish {
                    remote_port,
                    local_port,
                }) => {
                    let Some(socket) = socket.clone() else {
                        continue;
                    };
                    std::thread::spawn(move || {
                        // The local proxy is already gone; nothing to report.
                        let _ = crate::tunnel::unpublish(
                            &crate::ssh::ssh_binary(),
                            &socket,
                            remote_port,
                            local_port,
                        );
                    });
                }
                TunnelAction::Share(ShareAction::Type(text)) => {
                    if let Some(tx) = &self.tabs[index].command_tx {
                        let _ = tx.send(BackendCommand::Input(text.into_bytes()));
                        self.focus_terminal = true;
                    }
                }
                TunnelAction::Remember { spec, remember } => {
                    let Some(mut profile) = profile_id.and_then(|id| self.repo.get(id).cloned())
                    else {
                        continue;
                    };
                    profile.tunnels.retain(|saved| saved != &spec);
                    if remember {
                        profile.tunnels.push(spec);
                    }
                    if let Err(err) = self.repo.update(profile) {
                        let now = ctx.input(|input| input.time);
                        self.set_toast(&err, true, now);
                    }
                }
            }
        }
    }

    pub(super) fn share_published(
        &mut self,
        ctx: &Context,
        tab_id: u64,
        ticket: u64,
        local_port: u16,
        result: Result<u16, String>,
    ) {
        let Some(index) = self.tabs.iter().position(|tab| tab.id == tab_id) else {
            return;
        };
        let follow_up = self.tabs[index]
            .tunnels
            .share
            .published(ticket, local_port, result);
        if let Some(action) = follow_up {
            self.apply_tunnel_actions(ctx, index, vec![TunnelAction::Share(action)]);
        }
    }

    /// Run the auto-off timers, also for tabs whose dock is not on screen.
    pub(super) fn expire_shares(&mut self, ctx: &Context) {
        for index in 0..self.tabs.len() {
            if let Some(action) = self.tabs[index].tunnels.share.expire() {
                self.apply_tunnel_actions(ctx, index, vec![TunnelAction::Share(action)]);
            }
        }
        if self.tabs.iter().any(|tab| tab.tunnels.share.active()) {
            ctx.request_repaint_after(std::time::Duration::from_secs(1));
        }
    }

    pub(super) fn tunnels_ready(&mut self, ctx: &Context, tab_id: u64, socket: PathBuf) {
        let Some(index) = self.tabs.iter().position(|tab| tab.id == tab_id) else {
            return;
        };
        let saved = self
            .origin_of(tab_id)
            .map(|profile| profile.tunnels)
            .unwrap_or_default();
        let tunnels = &mut self.tabs[index].tunnels;
        tunnels.socket = Some(socket);
        let actions = tunnels.autostart(saved);
        self.apply_tunnel_actions(ctx, index, actions);
    }

    pub(super) fn tunnels_dock_ui(&mut self, ui: &mut Ui) {
        let index = self.active_tab;
        let Some(tab) = self.tabs.get_mut(index).filter(|tab| tab.is_ssh) else {
            ui.label(RichText::new("Туннели").size(14.5).color(theme::fg()));
            ui.add_space(16.0);
            ui.label(
                RichText::new("Откройте SSH-вкладку, чтобы пробросить порт.")
                    .size(12.0)
                    .color(theme::muted()),
            );
            return;
        };
        let saved = tab
            .profile_id
            .and_then(|id| self.repo.get(id))
            .map(|profile| profile.tunnels.as_slice());
        let actions = tab.tunnels.render(ui, saved);
        let ctx = ui.ctx().clone();
        self.apply_tunnel_actions(&ctx, index, actions);
    }
}

fn bar() -> Frame {
    Frame::new()
        .fill(theme::bg_panel())
        .inner_margin(Margin::symmetric(14, 5))
}

/// How many terminals are visible at once.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub(super) enum Split {
    #[default]
    Single,
    Columns,
    Rows,
    Grid,
}

impl Split {
    pub(super) const ALL: [(Split, &'static str); 4] = [
        (Split::Single, "Одно окно"),
        (Split::Columns, "Два рядом"),
        (Split::Rows, "Два друг под другом"),
        (Split::Grid, "Четыре"),
    ];

    fn grid(self) -> (usize, usize) {
        match self {
            Split::Single => (1, 1),
            Split::Columns => (2, 1),
            Split::Rows => (1, 2),
            Split::Grid => (2, 2),
        }
    }
}

/// Keep the panes pointing at open tabs. The active tab is always visible: if
/// it is not, it takes the place of the pane that had the focus.
fn arrange(panes: &mut Vec<u64>, focused: &mut usize, tabs: &[u64], active: u64, count: usize) {
    let mut slots: Vec<Option<u64>> = panes
        .iter()
        .map(|id| tabs.contains(id).then_some(*id))
        .collect();
    slots.resize(count, None);
    *focused = (*focused).min(count - 1);
    match slots.iter().position(|slot| *slot == Some(active)) {
        Some(position) => *focused = position,
        None => slots[*focused] = Some(active),
    }
    for index in 0..count {
        if slots[index].is_none() {
            slots[index] = tabs.iter().copied().find(|id| !slots.contains(&Some(*id)));
        }
    }
    *panes = slots.into_iter().flatten().collect();
    *focused = panes.iter().position(|id| *id == active).unwrap_or(0);
}

impl FerroxApp {
    /// Draw the visible terminals and route their input.
    pub(super) fn panes_ui(&mut self, ui: &mut Ui, ctx: &Context, now: f64) {
        let ids: Vec<u64> = self.tabs.iter().map(|tab| tab.id).collect();
        let (columns, rows) = self.split.grid();
        arrange(
            &mut self.panes,
            &mut self.focused_pane,
            &ids,
            ids[self.active_tab],
            columns * rows,
        );
        let area = ui.available_rect_before_wrap();
        let columns = columns.min(self.panes.len()).max(1);
        let rows = self.panes.len().div_ceil(columns).min(rows);
        let size = egui::vec2(area.width() / columns as f32, area.height() / rows as f32);
        let allow_input = !self.has_blocking_modal();
        let mut wants_focus = std::mem::take(&mut self.focus_terminal);
        let split = self.panes.len() > 1;
        let pressed = ui.input(|input| {
            input
                .pointer
                .any_pressed()
                .then(|| input.pointer.interact_pos())
                .flatten()
        });

        let visible: Vec<(egui::Rect, usize)> = self
            .panes
            .iter()
            .enumerate()
            .filter_map(|(slot, id)| {
                let index = ids.iter().position(|other| other == id)?;
                let min = area.min
                    + egui::vec2(
                        (slot % columns) as f32 * size.x,
                        (slot / columns) as f32 * size.y,
                    );
                Some((egui::Rect::from_min_size(min, size), index))
            })
            .collect();

        // A click selects the pane before any input of this frame is routed.
        if allow_input {
            if let Some(&(_, index)) = pressed.and_then(|pos| {
                visible
                    .iter()
                    .find(|(rect, _)| rect.contains(pos) && ui.rect_contains_pointer(*rect))
            }) {
                self.active_tab = index;
            }
        }

        for (rect, index) in visible {
            let active = index == self.active_tab;
            let inner = if split { rect.shrink(1.5) } else { rect };
            let tab = &mut self.tabs[index];
            let mut child = ui.new_child(
                egui::UiBuilder::new()
                    .id_salt(("ferrox_pane", tab.id))
                    .max_rect(inner),
            );
            let mut no_focus = false;
            let focus = if active {
                &mut wants_focus
            } else {
                &mut no_focus
            };
            let result =
                terminal_ui::show(&mut child, &tab.terminal, &mut tab.view, allow_input, focus);
            if split {
                let color = if active {
                    theme::cyan()
                } else {
                    theme::border()
                };
                ui.painter().rect_stroke(
                    rect.shrink(0.5),
                    0.0,
                    egui::Stroke::new(1.0_f32, color),
                    egui::StrokeKind::Inside,
                );
            }
            if let (Some(tx), Some((rows, cols))) = (&tab.command_tx, result.resize) {
                let _ = tx.send(BackendCommand::Resize { rows, cols });
            }
            if !result.inputs.is_empty() {
                self.record_input(index, &result.inputs, now);
                let targets = self.broadcast_targets(index);
                for target in targets {
                    if let Some(tx) = &self.tabs[target].command_tx {
                        for bytes in &result.inputs {
                            let _ = tx.send(BackendCommand::Input(bytes.clone()));
                        }
                    }
                }
            }
            for text in result.pasted {
                self.request_paste(Zeroizing::new(text));
            }
            if result.paste_requested {
                self.paste_active(now);
            }
            if result.copy_requested {
                self.copy_active(ctx, now);
            }
        }
        self.focus_terminal = wants_focus;
        ui.allocate_rect(area, egui::Sense::hover());
    }
}

#[cfg(test)]
mod tests {
    use super::arrange;

    #[test]
    fn panes_follow_the_active_tab() {
        let (mut panes, mut focused) = (Vec::new(), 0);
        arrange(&mut panes, &mut focused, &[1, 2, 3], 1, 2);
        assert_eq!((panes.clone(), focused), (vec![1, 2], 0));
        // A click in the other pane only moves the focus.
        arrange(&mut panes, &mut focused, &[1, 2, 3], 2, 2);
        assert_eq!((panes.clone(), focused), (vec![1, 2], 1));
        // A hidden tab chosen in the tab bar replaces the focused pane.
        arrange(&mut panes, &mut focused, &[1, 2, 3], 3, 2);
        assert_eq!((panes.clone(), focused), (vec![1, 3], 1));
        // A reconnected tab keeps its place.
        arrange(&mut panes, &mut focused, &[1, 2, 4], 4, 2);
        assert_eq!((panes.clone(), focused), (vec![1, 4], 1));
        arrange(&mut panes, &mut focused, &[4], 4, 2);
        assert_eq!((panes, focused), (vec![4], 0));
    }
}
