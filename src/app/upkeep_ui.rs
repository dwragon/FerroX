//! Things that happen by themselves: reconnecting a dropped SSH session,
//! locking the password vault and bringing back the tabs of the last run.

use std::collections::VecDeque;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::time::{Duration, SystemTime};

use eframe::egui::{Context, RichText, Ui};
use serde::{Deserialize, Serialize};

use super::tab_marks::{restore_key, TabMark, LOCAL_SHELL};
use super::{FerroxApp, ModalState};
use crate::lockwatch::LockWatch;
use crate::session::{AuthMethod, Connection, Profile};
use crate::theme;

/// Pauses before the attempts to reconnect, in seconds.
const RETRY_AFTER: [u64; 5] = [3, 10, 30, 60, 120];
const DEFAULT_LOCK_MINUTES: u32 = 15;
const LOCK_CHOICES: [(u32, &str); 4] = [
    (5, "через 5 минут"),
    (15, "через 15 минут"),
    (60, "через час"),
    (0, "никогда"),
];
#[derive(Default, Serialize, Deserialize)]
struct OpenTabs {
    #[serde(default)]
    ids: Vec<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    marks: Vec<SavedMark>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct SavedMark {
    /// Index into `ids`.
    tab: usize,
    #[serde(flatten)]
    mark: TabMark,
}

type Restored = Vec<(u64, Option<TabMark>)>;

fn load_tabs(path: &Path) -> Restored {
    let tabs = fs::read_to_string(path)
        .ok()
        .and_then(|text| toml::from_str::<OpenTabs>(&text).ok())
        .unwrap_or_default();
    tabs.ids
        .iter()
        .take(32)
        .enumerate()
        .map(|(index, &id)| {
            let mark = tabs.marks.iter().find(|m| m.tab == index);
            (id, mark.map(|m| m.mark.clone()))
        })
        .collect()
}

fn save_tabs(path: &Path, tabs: &Restored) -> std::io::Result<()> {
    let open = OpenTabs {
        ids: tabs.iter().map(|(id, _)| *id).collect(),
        marks: tabs
            .iter()
            .enumerate()
            .filter_map(|(tab, (_, mark))| mark.clone().map(|mark| SavedMark { tab, mark }))
            .collect(),
    };
    let text = toml::to_string(&open).map_err(std::io::Error::other)?;
    let parent = path.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(text.as_bytes())?;
    temp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

pub(super) struct Upkeep {
    /// Tabs of the last run that are still to be opened.
    restore: VecDeque<(u64, Option<TabMark>)>,
    /// What is in the tabs file now.
    saved: Restored,
    watch: Option<LockWatch>,
    last_input: SystemTime,
}

impl Upkeep {
    pub(super) fn new(path: &Path, restore: bool) -> Self {
        let saved = load_tabs(path);
        Self {
            restore: if restore {
                saved.iter().cloned().collect()
            } else {
                VecDeque::new()
            },
            saved,
            watch: None,
            last_input: SystemTime::now(),
        }
    }
}

impl FerroxApp {
    fn tabs_path(&self) -> std::path::PathBuf {
        self.vault_path.with_file_name("tabs.toml")
    }

    pub(super) fn run_upkeep(&mut self, ctx: &Context, now: f64) {
        self.auto_lock(ctx, now);
        self.restore_next(ctx, now);
        self.open_queued(ctx, now);
        self.remember_tabs();
        self.auto_reconnect(ctx, now);
    }

    // --- Vault ------------------------------------------------------------

    fn lock_minutes(&self) -> u32 {
        self.settings.lock_minutes.unwrap_or(DEFAULT_LOCK_MINUTES)
    }

    fn auto_lock(&mut self, ctx: &Context, now: f64) {
        let input = ctx.input(|i| !i.events.is_empty());
        if self.vault.is_none() {
            self.upkeep.watch = None;
            self.upkeep.last_input = SystemTime::now();
            return;
        }
        let wake = ctx.clone();
        let watch = self
            .upkeep
            .watch
            .get_or_insert_with(|| LockWatch::start(move || wake.request_repaint()));
        let screen = watch.take() && self.settings.lock_with_screen != Some(false);
        let minutes = u64::from(self.lock_minutes());
        // Looked at before this frame's input counts: moving the mouse after
        // a long absence must not keep the vault open.
        let idle = minutes > 0
            && self
                .upkeep
                .last_input
                .elapsed()
                .is_ok_and(|away| away >= Duration::from_secs(minutes * 60));
        if input {
            self.upkeep.last_input = SystemTime::now();
        }
        if screen || idle {
            self.lock_vault();
            self.set_toast("Хранилище паролей заблокировано.", false, now);
        }
    }

    pub(super) fn lock_vault(&mut self) {
        self.vault = None;
        // A dialog that already holds saved passwords goes with the vault.
        if matches!(&self.modal, ModalState::Credentials(c) if c.keyring.vault) {
            Self::zeroize_modal_secrets(&mut self.modal);
            self.modal = ModalState::None;
        }
    }

    // --- Tabs of the last run --------------------------------------------

    fn restore_next(&mut self, ctx: &Context, now: f64) {
        if self.upkeep.restore.is_empty()
            || self.vault_prompt
            || !matches!(self.modal, ModalState::None)
            || !self.host_prompts.is_empty()
        {
            return;
        }
        let Some((id, mark)) = self.upkeep.restore.pop_front() else {
            return;
        };
        self.pending_mark = mark.map(|mark| (id, mark));
        if let Some(profile) = self.repo.get(id).cloned() {
            self.replace_tab = None;
            self.begin_connect(ctx, &profile, now);
        } else if id == LOCAL_SHELL {
            self.open_local_tab(ctx, "Локальный терминал".into(), None, None, None);
        }
        ctx.request_repaint();
    }

    fn remember_tabs(&mut self) {
        // While restoring or quitting, the open tabs are not the whole list.
        if !self.upkeep.restore.is_empty() || self.quit_allowed {
            return;
        }
        let open: Restored = self
            .tabs
            .iter()
            .filter_map(|tab| {
                let key = restore_key(tab)?;
                if key != LOCAL_SHELL {
                    self.repo.get(key)?;
                }
                let mut mark = self.tab_marks.get(&tab.id).cloned();
                if let Some(mark) = &mut mark {
                    mark.original.clear();
                }
                Some((key, mark.filter(|m| *m != TabMark::default())))
            })
            .collect();
        if open != self.upkeep.saved {
            // Losing this list is harmless, so a failure is not reported.
            let _ = save_tabs(&self.tabs_path(), &open);
            self.upkeep.saved = open;
        }
    }

    // --- Reconnect ---------------------------------------------------------

    /// Whether this session can log in without asking anything.
    fn connects_silently(&self, profile: &Profile) -> bool {
        let Connection::Ssh {
            host,
            port,
            username,
            auth,
        } = &profile.connection
        else {
            return false;
        };
        let ready = |target: Option<String>| match target {
            // Agent authentication needs no secret of ours.
            None => true,
            Some(target) => {
                !self.ask_again.contains(&target)
                    && self.vault.as_ref().is_some_and(|v| v.contains(&target))
            }
        };
        let target = |auth: &AuthMethod, user: &str, host: &str, port| {
            crate::secrets::target(auth, user, host, port)
        };
        ready(target(auth, username, host, *port))
            && profile
                .jump
                .as_ref()
                .is_none_or(|hop| ready(target(&hop.auth, &hop.username, &hop.host, hop.port)))
    }

    fn auto_reconnect(&mut self, ctx: &Context, now: f64) {
        let enabled = self.settings.auto_reconnect == Some(true);
        let mut due = None;
        for tab in self.tabs.iter_mut().filter(|tab| tab.is_ssh) {
            if !enabled {
                tab.retry_at = None;
                continue;
            }
            if let Some(at) = tab.retry_at {
                if now >= at {
                    due = Some(tab.id);
                } else {
                    ctx.request_repaint_after(Duration::from_millis(500));
                }
                continue;
            }
            // Only a session that was up (or a retry of one) and then lost the
            // connection; `exit` ends as "closed", not as "failed".
            if !(tab.logged_in || tab.retries > 0) {
                continue;
            }
            let Ok(term) = tab.terminal.lock() else {
                continue;
            };
            if !term.status().is_terminal() {
                continue;
            }
            let lost = matches!(term.status(), crate::terminal::SessionStatus::Failed(_))
                // A refused password must not be tried again and again.
                && (tab.logged_in || !term.visible_text().contains("Permission denied"));
            drop(term);
            tab.logged_in = false;
            match RETRY_AFTER.get(usize::from(tab.retries)) {
                Some(pause) if lost => {
                    tab.retry_at = Some(now + *pause as f64);
                    ctx.request_repaint_after(Duration::from_millis(500));
                }
                _ => tab.retries = 0,
            }
        }
        if let Some(id) = due {
            if matches!(self.modal, ModalState::None) {
                self.retry(ctx, id, now);
            }
        }
    }

    fn retry(&mut self, ctx: &Context, id: u64, now: f64) {
        let Some(tab) = self.tabs.iter_mut().find(|tab| tab.id == id) else {
            return;
        };
        tab.retry_at = None;
        let retries = tab.retries + 1;
        let profile = tab
            .profile_id
            .and_then(|p| self.repo.get(p).cloned())
            .unwrap_or_else(|| tab.origin.clone());
        if !self.connects_silently(&profile) {
            self.set_toast("Автопереподключение остановлено: нужен пароль.", true, now);
            return;
        }
        // The new tab takes the old one's place without stealing the screen.
        let view = (self.active_tab, self.home, self.left_dock, self.multiexec);
        let was_active = self.tabs.get(self.active_tab).is_some_and(|t| t.id == id);
        let fresh = self.next_tab_id;
        self.replace_tab = Some(id);
        self.connect(ctx, &profile, now);
        self.replace_tab = None;
        if let Some(tab) = self.tabs.iter_mut().find(|tab| tab.id == fresh) {
            tab.retries = retries;
        }
        if !was_active {
            (self.active_tab, self.home, self.left_dock, self.multiexec) = view;
        }
    }

    /// Countdown in the "session ended" strip.
    pub(super) fn retry_row(&mut self, ui: &mut Ui, id: u64, now: f64) {
        let Some(tab) = self.tabs.iter_mut().find(|tab| tab.id == id) else {
            return;
        };
        let Some(at) = tab.retry_at else {
            return;
        };
        let text = format!(
            "Переподключение через {} с (попытка {} из {}).",
            (at - now).ceil().max(0.0),
            tab.retries + 1,
            RETRY_AFTER.len()
        );
        ui.label(RichText::new(text).color(theme::muted()));
        if ui.button("Отменить").clicked() {
            tab.retry_at = None;
            tab.retries = 0;
            tab.logged_in = false;
        }
    }

    // --- Settings ------------------------------------------------------------

    pub(super) fn upkeep_settings(&mut self, ui: &mut Ui, now: f64) {
        let mut restore = self.settings.restore_tabs != Some(false);
        if ui
            .checkbox(&mut restore, "Открывать вкладки прошлого запуска")
            .changed()
        {
            self.settings.restore_tabs = Some(restore);
            self.save_settings(now);
        }
        let mut reconnect = self.settings.auto_reconnect == Some(true);
        if ui
            .checkbox(&mut reconnect, "Переподключать SSH после обрыва связи")
            .on_hover_text("Только если вход проходит без вопросов: агент или хранилище паролей.")
            .changed()
        {
            self.settings.auto_reconnect = Some(reconnect);
            self.save_settings(now);
        }
    }

    pub(super) fn lock_settings(&mut self, ui: &mut Ui) {
        let now = self.clock;
        let current = self.lock_minutes();
        let label = LOCK_CHOICES
            .iter()
            .find(|(m, _)| *m == current)
            .map_or_else(|| format!("через {current} мин"), |(_, l)| (*l).to_owned());
        ui.horizontal(|ui| {
            ui.label("Блокировать без действий в FerroX");
            eframe::egui::ComboBox::from_id_salt("ferrox_lock_after")
                .selected_text(label)
                .show_ui(ui, |ui| {
                    for (minutes, text) in LOCK_CHOICES {
                        if ui.selectable_label(minutes == current, text).clicked() {
                            self.settings.lock_minutes = Some(minutes);
                            self.save_settings(now);
                        }
                    }
                });
        });
        let mut screen = self.settings.lock_with_screen != Some(false);
        if ui
            .checkbox(&mut screen, "Блокировать вместе с экраном и после сна")
            .changed()
        {
            self.settings.lock_with_screen = Some(screen);
            self.save_settings(now);
        }
    }
}
