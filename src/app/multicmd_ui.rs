//! Window "command on several servers": pick open SSH tabs, run, compare.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};
use std::thread;

use eframe::egui::{self, Color32, Context, Id, Label, Modal, RichText, ScrollArea, TextEdit};

use super::{dialog_frame, env_ui, FerroxApp, ModalState};
use crate::multicmd::{self, Reply, Status};
use crate::sanitize::{display_text, reveal_lines};
use crate::session::Connection;
use crate::terminal::SessionStatus;
use crate::theme;

const PARALLEL: usize = 8;

struct Target {
    title: String,
    socket: PathBuf,
    production: bool,
    chosen: bool,
}

pub(super) struct MultiCommand {
    targets: Vec<Target>,
    command: String,
    /// Waiting for the second click because production is among the chosen.
    confirming: bool,
    incoming: Option<Receiver<(String, Reply)>>,
    expected: usize,
    replies: Vec<(String, Reply)>,
    ran: String,
}

impl MultiCommand {
    fn start(&mut self, ctx: &Context) {
        let queue: VecDeque<(String, PathBuf)> = self
            .targets
            .iter()
            .filter(|target| target.chosen)
            .map(|target| (target.title.clone(), target.socket.clone()))
            .collect();
        self.expected = queue.len();
        self.replies.clear();
        self.ran = self.command.trim().to_owned();
        self.confirming = false;
        let (sender, receiver) = channel();
        self.incoming = Some(receiver);
        let workers = queue.len().min(PARALLEL);
        let queue = Arc::new(Mutex::new(queue));
        let ssh = crate::ssh::ssh_binary();
        for _ in 0..workers {
            let (queue, sender, ctx) = (Arc::clone(&queue), sender.clone(), ctx.clone());
            let (ssh, command) = (ssh.clone(), self.ran.clone());
            thread::spawn(move || loop {
                let next = queue.lock().ok().and_then(|mut queue| queue.pop_front());
                let Some((title, socket)) = next else {
                    break;
                };
                let reply = multicmd::run(&ssh, &socket, &command);
                // The window was closed: nothing else needs to start.
                if sender.send((title, reply)).is_err() {
                    break;
                }
                ctx.request_repaint();
            });
        }
    }

    fn receive(&mut self) {
        if let Some(incoming) = &self.incoming {
            self.replies.extend(incoming.try_iter());
            // Answers come in any order; names are listed like the tabs.
            let targets = &self.targets;
            self.replies
                .sort_by_key(|(name, _)| targets.iter().position(|t| &t.title == name));
            if self.replies.len() >= self.expected {
                self.incoming = None;
            }
        }
    }

    fn report(&self) -> String {
        let mut text = format!("$ {}\n", self.ran);
        for (names, reply) in multicmd::group(&self.replies) {
            text.push_str(&format!(
                "\n== {} ({})\n{}\n",
                names.join(", "),
                status_text(&reply.status),
                reply.output
            ));
        }
        text
    }
}

fn status_text(status: &Status) -> String {
    match status {
        Status::Exit(0) => "успешно".into(),
        Status::Exit(code) => format!("код {code}"),
        Status::TimedOut => "прервано по времени; на сервере может ещё выполняться".into(),
        Status::Failed => "не выполнено".into(),
    }
}

impl FerroxApp {
    pub(super) fn open_multi_command(&mut self, now: f64) {
        let targets: Vec<Target> = (0..self.tabs.len())
            .filter_map(|index| {
                let tab = &self.tabs[index];
                if !matches!(tab.origin.connection, Connection::Ssh { .. }) {
                    return None;
                }
                let connected = tab
                    .terminal
                    .lock()
                    .is_ok_and(|term| matches!(term.status(), SessionStatus::Connected));
                let production = self.is_production(index);
                Some(Target {
                    title: format!("{}. {}", index + 1, display_text(&tab.title, 60)),
                    socket: tab.tunnels.socket.clone().filter(|_| connected)?,
                    production,
                    chosen: !production,
                })
            })
            .collect();
        if targets.is_empty() {
            self.set_toast(
                "Сначала подключитесь хотя бы к одному SSH-серверу.",
                false,
                now,
            );
            return;
        }
        self.modal = ModalState::MultiCommand(MultiCommand {
            targets,
            command: String::new(),
            confirming: false,
            incoming: None,
            expected: 0,
            replies: Vec::new(),
            ran: String::new(),
        });
    }

    pub(super) fn multi_command_modal(&mut self, ctx: &Context, mut state: MultiCommand) {
        state.receive();
        let mut close = false;
        let mut start = false;
        let response = Modal::new(Id::new("ferrox_multi_command"))
            .backdrop_color(Color32::from_black_alpha(160))
            .frame(dialog_frame())
            .show(ctx, |ui| {
                ui.set_width(760.0);
                ui.label(
                    RichText::new("Команда на нескольких серверах")
                        .size(20.0)
                        .color(theme::fg()),
                );
                let running = state.incoming.is_some();
                ui.add_enabled_ui(!running, |ui| {
                    ScrollArea::vertical()
                        .id_salt("multi_targets")
                        .max_height(110.0)
                        .show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                for target in &mut state.targets {
                                    let mut title = RichText::new(&target.title);
                                    if target.production {
                                        title = title.color(theme::red()).strong();
                                    }
                                    if ui.checkbox(&mut target.chosen, title).changed() {
                                        state.confirming = false;
                                    }
                                }
                            });
                        });
                    let field = ui.add(
                        TextEdit::singleline(&mut state.command)
                            .hint_text("uname -r")
                            .font(egui::TextStyle::Monospace)
                            .desired_width(f32::INFINITY),
                    );
                    if field.changed() {
                        state.confirming = false;
                    }
                });
                ui.label(
                    RichText::new(
                        "Без терминала и ввода, не дольше 30 секунд. Только открытые вкладки.",
                    )
                    .size(11.5)
                    .color(theme::muted()),
                );
                let chosen = state.targets.iter().filter(|t| t.chosen).count();
                let production: Vec<String> = state
                    .targets
                    .iter()
                    .filter(|t| t.chosen && t.production)
                    .map(|t| t.title.clone())
                    .collect();
                if state.confirming {
                    env_ui::production_warning(ui, &production);
                }
                ui.horizontal(|ui| {
                    let ready = !running && chosen > 0 && !state.command.trim().is_empty();
                    ui.add_enabled_ui(ready, |ui| {
                        if state.confirming {
                            if theme::danger_button(ui, "Да, выполнить на production").clicked()
                            {
                                start = true;
                            }
                        } else if theme::primary_button(ui, &format!("Выполнить на {chosen}"))
                            .clicked()
                        {
                            if production.is_empty() {
                                start = true;
                            } else {
                                state.confirming = true;
                            }
                        }
                    });
                    if running {
                        ui.spinner();
                        ui.label(format!("{} из {}", state.replies.len(), state.expected));
                    }
                    if !running && !state.replies.is_empty() && ui.button("Копировать").clicked()
                    {
                        ui.ctx().copy_text(state.report());
                    }
                    if theme::secondary_button(ui, "Закрыть").clicked() {
                        close = true;
                    }
                });
                if !state.replies.is_empty() {
                    ui.separator();
                    ui.label(
                        RichText::new(format!("$ {}", display_text(&state.ran, 200)))
                            .monospace()
                            .color(theme::cyan()),
                    );
                    let height = (ctx.screen_rect().height() - 420.0).max(150.0);
                    ScrollArea::vertical()
                        .id_salt("multi_replies")
                        .max_height(height)
                        // Without this the modal keeps the area a few lines high.
                        .min_scrolled_height(height)
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            for (names, reply) in multicmd::group(&state.replies) {
                                let good = reply.status == Status::Exit(0);
                                ui.label(
                                    RichText::new(format!(
                                        "{} — {}",
                                        names.join(", "),
                                        status_text(&reply.status)
                                    ))
                                    .strong()
                                    .color(if good {
                                        theme::green()
                                    } else {
                                        theme::orange()
                                    }),
                                );
                                let mut lines = reveal_lines(&reply.output, 200, 400);
                                if reply.truncated || reply.output.lines().count() > lines.len() {
                                    lines.push("… вывод обрезан".into());
                                }
                                ui.add(
                                    Label::new(RichText::new(lines.join("\n")).monospace()).wrap(),
                                );
                                ui.add_space(8.0);
                            }
                        });
                }
            });
        if start {
            state.start(ctx);
        }
        // A click outside must not throw away the results or a typed command.
        let escape = response.should_close() && state.command.is_empty();
        if !close && !escape {
            self.modal = ModalState::MultiCommand(state);
        } else {
            self.focus_terminal = true;
        }
    }
}
