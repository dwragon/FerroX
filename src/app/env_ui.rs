//! Environment labels and the extra care around production servers.

use eframe::egui::{self, Color32, ComboBox, Context, Frame, Id, Margin, Modal, RichText, Ui};

use super::{dialog_frame, FerroxApp, ModalState};
use crate::sanitize::display_text;
use crate::session::{Connection, Environment};
use crate::terminal::SessionStatus;
use crate::theme;

pub(super) fn color(environment: Environment) -> Color32 {
    match environment {
        Environment::None => theme::muted(),
        Environment::Development => theme::green(),
        Environment::Testing => theme::orange(),
        Environment::Production => theme::red(),
    }
}

/// The editor's environment selector.
pub(super) fn environment_field(ui: &mut Ui, value: &mut Environment) {
    ui.horizontal(|ui| {
        ui.label(RichText::new("Окружение").size(12.0).color(theme::muted()));
        ComboBox::from_id_salt("ferrox_environment")
            .selected_text(RichText::new(value.label()).color(color(*value)))
            .show_ui(ui, |ui| {
                for choice in Environment::ALL {
                    ui.selectable_value(value, choice, choice.label());
                }
            });
    });
    if *value == Environment::Production {
        ui.label(
            RichText::new("Вставка, макросы и MultiExec для этой сессии требуют подтверждения.")
                .size(11.5)
                .color(theme::orange()),
        );
    }
}

/// A line for dialogs about an action that reaches a production server.
pub(super) fn production_warning(ui: &mut Ui, titles: &[String]) {
    if titles.is_empty() {
        return;
    }
    let mut names: Vec<String> = titles.iter().take(5).map(|t| display_text(t, 40)).collect();
    if titles.len() > 5 {
        names.push("…".into());
    }
    ui.label(
        RichText::new(format!("PRODUCTION: {}", names.join(", ")))
            .strong()
            .size(13.0)
            .color(theme::red()),
    );
}

impl FerroxApp {
    /// The saved profile is read first, so a changed label applies at once.
    pub(super) fn tab_environment(&self, index: usize) -> Environment {
        let Some(tab) = self.tabs.get(index) else {
            return Environment::None;
        };
        tab.profile_id
            .and_then(|id| self.repo.get(id))
            .map_or(tab.origin.environment, |profile| profile.environment)
    }

    pub(super) fn is_production(&self, index: usize) -> bool {
        self.tab_environment(index) == Environment::Production
    }

    pub(super) fn production_titles(&self, indices: &[usize]) -> Vec<String> {
        indices
            .iter()
            .filter(|&&index| self.is_production(index))
            .map(|&index| self.tabs[index].title.clone())
            .collect()
    }

    /// Connected terminals, the only ones MultiExec can reach.
    fn connected_terminals(&self) -> Vec<usize> {
        (0..self.tabs.len())
            .filter(|&index| {
                !matches!(
                    self.tabs[index].origin.connection,
                    Connection::Desktop(_) | Connection::Ftp(_)
                )
            })
            .filter(|&index| {
                self.tabs[index]
                    .terminal
                    .lock()
                    .is_ok_and(|term| matches!(term.status(), SessionStatus::Connected))
            })
            .collect()
    }

    /// Tabs that receive what is typed into tab `origin`. A production server
    /// takes part in MultiExec only after an explicit confirmation, also when
    /// it connects later.
    pub(super) fn broadcast_targets(&self, origin: usize) -> Vec<usize> {
        let allowed = self.multiexec_production;
        if !self.multiexec || (!allowed && self.is_production(origin)) {
            return vec![origin];
        }
        self.connected_terminals()
            .into_iter()
            .filter(|&index| allowed || !self.is_production(index))
            .collect()
    }

    pub(super) fn toggle_multiexec(&mut self, now: f64) {
        self.multiexec_production = false;
        if self.multiexec {
            self.multiexec = false;
            return;
        }
        if self.tabs.len() < 2 {
            self.set_toast("Для MultiExec откройте хотя бы две вкладки.", false, now);
            return;
        }
        let production = self.production_titles(&self.connected_terminals());
        if production.is_empty() {
            self.multiexec = true;
        } else {
            self.modal = ModalState::ConfirmMultiExec { production };
        }
    }

    pub(super) fn multiexec_modal(&mut self, ctx: &Context, production: Vec<String>) {
        // Some(true) includes production servers.
        let mut decision: Option<Option<bool>> = None;
        let response = Modal::new(Id::new("ferrox_confirm_multiexec"))
            .backdrop_color(Color32::from_black_alpha(160))
            .frame(dialog_frame())
            .show(ctx, |ui| {
                ui.set_width(520.0);
                ui.label(
                    RichText::new("MultiExec на production?")
                        .size(20.0)
                        .color(theme::fg()),
                );
                production_warning(ui, &production);
                ui.label(
                    RichText::new(
                        "Всё набранное будет выполняться сразу на всех выбранных серверах.",
                    )
                    .size(13.0)
                    .color(theme::muted()),
                );
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if theme::primary_button(ui, "Без production").clicked() {
                        decision = Some(Some(false));
                    }
                    if theme::danger_button(ui, "Включая production").clicked() {
                        decision = Some(Some(true));
                    }
                    if theme::secondary_button(ui, "Отмена").clicked() {
                        decision = Some(None);
                    }
                });
            });
        if decision.is_none() && response.should_close() {
            decision = Some(None);
        }
        match decision {
            None => self.modal = ModalState::ConfirmMultiExec { production },
            Some(choice) => {
                if let Some(include) = choice {
                    self.multiexec = true;
                    self.multiexec_production = include;
                }
                self.focus_terminal = true;
            }
        }
    }

    /// Red strip above a production terminal.
    pub(super) fn production_bar(&mut self, ui: &mut Ui) {
        if !self.is_production(self.active_tab) {
            return;
        }
        let title = self
            .tabs
            .get(self.active_tab)
            .map(|tab| display_text(&tab.title, 80))
            .unwrap_or_default();
        Frame::new()
            .fill(theme::red())
            .inner_margin(Margin::symmetric(14, 2))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.add(egui::Label::new(
                    RichText::new(format!("PRODUCTION: {title}"))
                        .strong()
                        .size(12.0)
                        .color(theme::bg_deep()),
                ));
            });
    }
}
