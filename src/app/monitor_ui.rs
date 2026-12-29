//! The monitor strip under an SSH terminal.

use eframe::egui::{self, Color32, Context, Frame, Margin, RichText, Sense, Ui, Vec2};

use super::FerroxApp;
use crate::backend::WorkerEvent;
use crate::monitor::{Monitor, Stats};
use crate::theme;

#[derive(Default)]
pub(super) struct MonitorSlot {
    handle: Option<Monitor>,
    /// Reports from an earlier channel of this tab are ignored.
    generation: u64,
    stats: Option<Stats>,
    error: Option<String>,
}

impl FerroxApp {
    fn monitor_enabled(&self) -> bool {
        self.settings.server_monitor != Some(false)
    }

    /// Start and stop channels to match the tabs and the switch.
    pub(super) fn sync_monitors(&mut self, ctx: &Context) {
        let enabled = self.monitor_enabled();
        for tab in &mut self.tabs {
            let finished = tab
                .terminal
                .lock()
                .is_ok_and(|term| term.status().is_terminal());
            let socket = tab
                .tunnels
                .socket
                .as_ref()
                .filter(|_| enabled && tab.is_ssh && !finished);
            let slot = &mut tab.monitor;
            let Some(socket) = socket else {
                slot.handle = None;
                slot.stats = None;
                slot.error = None;
                continue;
            };
            if slot.handle.is_some() || slot.error.is_some() {
                continue;
            }
            slot.generation += 1;
            let (tab_id, generation) = (tab.id, slot.generation);
            let events = self.events_tx.clone();
            let ctx = ctx.clone();
            let started = Monitor::start(&crate::ssh::ssh_binary(), socket, move |update| {
                let _ = events.send(WorkerEvent::Monitor {
                    tab_id,
                    generation,
                    update,
                });
                ctx.request_repaint();
            });
            match started {
                Ok(handle) => slot.handle = Some(handle),
                Err(err) => slot.error = Some(err),
            }
        }
    }

    pub(super) fn monitor_report(
        &mut self,
        tab_id: u64,
        generation: u64,
        update: Result<Stats, String>,
    ) {
        let Some(tab) = self.tabs.iter_mut().find(|tab| tab.id == tab_id) else {
            return;
        };
        let slot = &mut tab.monitor;
        if slot.generation != generation || slot.handle.is_none() {
            return;
        }
        match update {
            Ok(stats) => slot.stats = Some(stats),
            Err(err) => {
                slot.handle = None;
                slot.stats = None;
                slot.error = Some(err);
            }
        }
    }

    /// One switch for all SSH tabs, remembered between starts.
    pub(super) fn toggle_monitor(&mut self, now: f64) {
        self.settings.server_monitor = Some(!self.monitor_enabled());
        self.save_settings(now);
        self.focus_terminal = true;
    }

    pub(super) fn monitor_bar(&mut self, ctx: &Context) {
        if !self.monitor_enabled() || self.home {
            return;
        }
        let Some(tab) = self.tabs.get_mut(self.active_tab) else {
            return;
        };
        if !tab.is_ssh || (tab.monitor.handle.is_none() && tab.monitor.error.is_none()) {
            return;
        }
        let mut retry = false;
        egui::TopBottomPanel::bottom("ferrox_monitor")
            .resizable(false)
            .frame(
                Frame::new()
                    .fill(theme::bg_deep())
                    .inner_margin(Margin::symmetric(12, 5)),
            )
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    match (&tab.monitor.stats, &tab.monitor.error) {
                        (Some(stats), _) => stats_row(ui, stats),
                        (None, Some(error)) => {
                            note(ui, &format!("Монитор: {error}"), theme::orange());
                            retry = ui.small_button("Повторить").clicked();
                        }
                        (None, None) => note(ui, "Монитор: получаю данные…", theme::muted()),
                    }
                });
            });
        if retry {
            tab.monitor.error = None;
        }
    }
}

fn note(ui: &mut Ui, text: &str, color: Color32) {
    ui.label(RichText::new(text).size(11.5).color(color));
}

fn gap(ui: &mut Ui) {
    ui.add_space(2.0);
    note(ui, "│", theme::border());
    ui.add_space(2.0);
}

/// Small load bar; turns orange and red as the resource runs out.
fn meter(ui: &mut Ui, percent: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(46.0, 7.0), Sense::hover());
    let color = match percent {
        p if p >= 90.0 => theme::red(),
        p if p >= 70.0 => theme::orange(),
        _ => theme::green(),
    };
    ui.painter().rect_filled(rect, 3.0, theme::bg_elevated());
    let mut filled = rect;
    filled.set_width(rect.width() * (percent / 100.0).clamp(0.0, 1.0));
    ui.painter().rect_filled(filled, 3.0, color);
}

fn percent(used: u64, total: u64) -> f32 {
    if total == 0 {
        0.0
    } else {
        (used as f64 / total as f64 * 100.0) as f32
    }
}

fn size(kib: u64) -> String {
    let gib = kib as f64 / 1_048_576.0;
    if gib >= 100.0 {
        format!("{gib:.0} ГБ")
    } else if gib >= 1.0 {
        format!("{gib:.1} ГБ")
    } else {
        format!("{:.0} МБ", kib as f64 / 1024.0)
    }
}

fn rate(bytes: f64) -> String {
    if bytes >= 1_048_576.0 {
        format!("{:.1} МБ/с", bytes / 1_048_576.0)
    } else {
        format!("{:.0} КБ/с", bytes / 1024.0)
    }
}

fn uptime(seconds: f64) -> String {
    let minutes = seconds as u64 / 60;
    let (days, hours, minutes) = (minutes / 1440, minutes / 60 % 24, minutes % 60);
    if days > 0 {
        format!("{days} д {hours} ч")
    } else {
        format!("{hours} ч {minutes} мин")
    }
}

fn stats_row(ui: &mut Ui, stats: &Stats) {
    note(ui, &stats.host, theme::cyan());
    gap(ui);
    note(ui, "CPU", theme::muted());
    meter(ui, stats.cpu.unwrap_or(0.0));
    let cpu = stats
        .cpu
        .map_or_else(|| "…".to_owned(), |cpu| format!("{cpu:.0}%"));
    let [one, five, fifteen] = stats.load;
    ui.label(RichText::new(cpu).size(11.5).color(theme::fg()))
        .on_hover_text(format!("Средняя нагрузка: {one:.2} {five:.2} {fifteen:.2}"));
    gap(ui);
    note(ui, "RAM", theme::muted());
    meter(ui, percent(stats.mem_used_kib, stats.mem_total_kib));
    let ram = format!(
        "{} / {}",
        size(stats.mem_used_kib),
        size(stats.mem_total_kib)
    );
    let swap = if stats.swap_total_kib == 0 {
        "Swap не настроен".to_owned()
    } else {
        format!(
            "Swap: {} / {}",
            size(stats.swap_used_kib),
            size(stats.swap_total_kib)
        )
    };
    ui.label(RichText::new(ram).size(11.5).color(theme::fg()))
        .on_hover_text(swap);
    if stats.disk_total_kib > 0 {
        gap(ui);
        note(ui, "Диск /", theme::muted());
        let used = percent(stats.disk_used_kib, stats.disk_total_kib);
        meter(ui, used);
        let free = stats.disk_total_kib.saturating_sub(stats.disk_used_kib);
        ui.label(
            RichText::new(format!("{used:.0}%"))
                .size(11.5)
                .color(theme::fg()),
        )
        .on_hover_text(format!("Свободно {}", size(free)));
    }
    if let Some((rx, tx)) = stats.net {
        gap(ui);
        note(ui, &format!("↓ {}", rate(rx)), theme::fg());
        note(ui, &format!("↑ {}", rate(tx)), theme::fg());
    }
    gap(ui);
    note(
        ui,
        &format!("аптайм {}", uptime(stats.uptime_secs)),
        theme::muted(),
    );
    // Zero means the server does not keep the login records at all.
    if stats.users > 0 {
        gap(ui);
        note(ui, &format!("сессий: {}", stats.users), theme::muted());
    }
}
