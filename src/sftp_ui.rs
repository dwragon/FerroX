//! SFTP file browser rendered in the left dock (MobaXterm-style) and modal dialogs.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use eframe::egui::{
    self, Align2, Color32, Context, CornerRadius, FontId, Frame, Id, Key, Label, Margin, Modal,
    Order, Pos2, Rect, RichText, ScrollArea, Sense, Stroke, TextEdit, Ui, Vec2,
};

use tempfile::TempDir;

use crate::edit::{self, EditSession, RemoteStamp};
use crate::sanitize::display_text;
use crate::session::{expand_tilde, home_dir};
use crate::sftp::{
    cwd_from_title, format_remote_time, format_size, parent_remote, remote_file_name,
    validate_new_dir_name, validate_new_file_name, RemoteEntry, SftpEvent,
};
use crate::theme;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SftpStatus {
    Starting,
    Ready,
    Unavailable(String),
}

#[derive(Clone, Debug)]
pub enum SftpNotice {
    Ok(String),
    Error(String),
}

#[derive(Clone, Debug)]
pub enum SftpDialog {
    Download {
        remote: String,
        is_dir: bool,
        name: String,
        path: String,
        error: Option<String>,
    },
    Upload {
        remote_dir: String,
        path: String,
        error: Option<String>,
    },
    /// Dropped items would replace something that already exists.
    Overwrite {
        locals: Vec<PathBuf>,
        remote_dir: String,
        conflicts: Vec<String>,
    },
    NewFolder {
        parent: String,
        name: String,
        error: Option<String>,
    },
    NewFile {
        parent: String,
        name: String,
        error: Option<String>,
    },
    Delete {
        items: Vec<(String, bool)>,
        name: String,
        error: Option<String>,
    },
    DownloadMany {
        items: Vec<(String, bool)>,
        path: String,
        error: Option<String>,
    },
    Rename {
        from: String,
        parent: String,
        name: String,
        error: Option<String>,
    },
    Permissions {
        remote: String,
        name: String,
        mode: u16,
        octal: String,
    },
    SaveEdit {
        remote: String,
        conflict: bool,
    },
}

#[derive(Debug)]
pub enum SftpAction {
    Refresh,
    Up,
    Enter(String),
    Download {
        remote: String,
        local: PathBuf,
        is_dir: bool,
    },
    DownloadMany {
        items: Vec<(String, bool)>,
        local_dir: PathBuf,
    },
    Fetch {
        remote: String,
        local: PathBuf,
    },
    SaveBack {
        local: PathBuf,
        remote: String,
        expected: Option<RemoteStamp>,
    },
    Rename {
        from: String,
        to: String,
    },
    Chmod {
        remote: String,
        mode: u16,
    },
    Upload {
        locals: Vec<PathBuf>,
        remote_dir: String,
    },
    CreateDir {
        parent: String,
        name: String,
    },
    CreateFile {
        parent: String,
        name: String,
    },
    Delete {
        items: Vec<(String, bool)>,
    },
}

#[derive(Clone)]
struct ContextTarget {
    name: String,
    pos: Pos2,
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum SortKey {
    #[default]
    Name,
    Size,
    Modified,
}

struct Progress {
    label: String,
    index: usize,
    count: usize,
    done: u64,
    total: u64,
}

#[derive(Clone, Copy)]
enum ContextChoice {
    Open,
    Edit,
    Rename,
    Permissions,
    Download,
    Delete,
    NewFile,
    NewFolder,
    Upload,
    Refresh,
}

pub struct SftpUi {
    pub status: SftpStatus,
    pub path: String,
    pub entries: Vec<RemoteEntry>,
    pub selected: BTreeSet<String>,
    /// The session is marked as production; destructive dialogs say so.
    pub production: bool,
    /// Start of a Shift range selection.
    anchor: Option<String>,
    edits: Vec<EditSession>,
    /// Directory of a file that is being fetched for editing.
    fetching: Option<TempDir>,
    pub busy: bool,
    pub notice: Option<SftpNotice>,
    pub dialog: Option<SftpDialog>,
    context_menu: Option<ContextTarget>,
    progress: Option<Progress>,
    cancel: Option<Arc<AtomicBool>>,
    sort: SortKey,
    descending: bool,
    pub follow_terminal: bool,
    /// Remote home directory (the first listing), used to expand `~`.
    home: String,
    followed_title: Option<String>,
    /// Shown in the header: the browser also serves FTP tabs.
    pub protocol: &'static str,
}

impl SftpUi {
    pub fn starting() -> Self {
        Self {
            status: SftpStatus::Starting,
            path: String::new(),
            entries: Vec::new(),
            selected: BTreeSet::new(),
            production: false,
            anchor: None,
            edits: Vec::new(),
            fetching: None,
            busy: false,
            notice: None,
            dialog: None,
            context_menu: None,
            progress: None,
            cancel: None,
            sort: SortKey::Name,
            descending: false,
            follow_terminal: true,
            home: String::new(),
            followed_title: None,
            protocol: "SFTP",
        }
    }

    pub fn has_modal(&self) -> bool {
        self.dialog.is_some()
    }

    /// Update state from a worker event. Returns a follow-up action when the
    /// listing must be refreshed after a successful mutation.
    pub fn handle_event(&mut self, event: SftpEvent) -> Option<SftpAction> {
        match event {
            SftpEvent::Progress {
                label,
                index,
                count,
                done,
                total,
            } => {
                self.progress = Some(Progress {
                    label,
                    index,
                    count,
                    done,
                    total,
                });
                None
            }
            SftpEvent::Listed { path, entries } => {
                if self.home.is_empty() {
                    self.home = path.clone();
                }
                self.progress = None;
                self.status = SftpStatus::Ready;
                self.path = path;
                self.entries = entries;
                self.sort_entries();
                self.selected.clear();
                self.busy = false;
                self.context_menu = None;
                None
            }
            SftpEvent::Fetched {
                remote,
                local,
                stamp,
            } => {
                self.finish_transfer();
                let dir = self.fetching.take()?;
                let session = EditSession::new(remote, local.clone(), dir, stamp);
                match edit::open_editor(&local) {
                    Ok(()) => {
                        self.notice = Some(SftpNotice::Ok(
                            "Файл открыт в редакторе. После сохранения FerroX предложит загрузить его на сервер.".into(),
                        ));
                        self.edits.retain(|other| other.remote != session.remote);
                        self.edits.push(session);
                    }
                    Err(message) => {
                        self.notice = Some(SftpNotice::Error(display_text(&message, 400)));
                    }
                }
                None
            }
            SftpEvent::Saved { remote, stamp } => {
                self.finish_transfer();
                if let Some(session) = self.edits.iter_mut().find(|s| s.remote == remote) {
                    session.remote_stamp = stamp;
                    session.synced = session.offered;
                }
                self.notice = Some(SftpNotice::Ok("Изменения загружены на сервер.".into()));
                Some(SftpAction::Refresh)
            }
            SftpEvent::Conflict { remote } => {
                self.finish_transfer();
                self.dialog = Some(SftpDialog::SaveEdit {
                    remote,
                    conflict: true,
                });
                None
            }
            SftpEvent::OperationDone { message } => {
                self.progress = None;
                self.cancel = None;
                self.busy = false;
                self.notice = Some(SftpNotice::Ok(display_text(&message, 360)));
                Some(SftpAction::Refresh)
            }
            SftpEvent::Failed { message } => {
                self.progress = None;
                // A cancelled or partly finished transfer may have changed the
                // directory, so it has to be read again.
                let was_transfer = self.cancel.take().is_some();
                self.fetching = None;
                self.busy = false;
                self.context_menu = None;
                let message = display_text(&message, 500);
                if self.status == SftpStatus::Starting {
                    self.status = SftpStatus::Unavailable(message.clone());
                }
                self.notice = Some(SftpNotice::Error(message));
                was_transfer.then_some(SftpAction::Refresh)
            }
            SftpEvent::Unavailable { message } => {
                self.busy = false;
                self.status = SftpStatus::Unavailable(display_text(&message, 500));
                self.entries.clear();
                self.selected.clear();
                self.path.clear();
                self.context_menu = None;
                None
            }
            SftpEvent::Closed => {
                self.busy = false;
                if !matches!(self.status, SftpStatus::Unavailable(_)) {
                    self.status = SftpStatus::Unavailable("SFTP-сеанс закрыт.".into());
                }
                self.entries.clear();
                self.selected.clear();
                self.context_menu = None;
                if self.notice.is_none() {
                    self.notice = None;
                }
                None
            }
        }
    }

    fn finish_transfer(&mut self) {
        self.progress = None;
        self.cancel = None;
        self.busy = false;
    }

    /// Ask to upload a file that was saved in the editor. Returns true while
    /// files are being edited and have to be watched.
    pub fn poll_edits(&mut self) -> bool {
        if self.status == SftpStatus::Ready && !self.busy && self.dialog.is_none() {
            let changed = self.edits.iter_mut().find_map(|session| {
                let stamp = session.pending_change()?;
                session.offered = Some(stamp);
                Some(session.remote.clone())
            });
            if let Some(remote) = changed {
                self.dialog = Some(SftpDialog::SaveEdit {
                    remote,
                    conflict: false,
                });
            }
        }
        !self.edits.is_empty()
    }

    fn start_edit(&mut self, entry: &RemoteEntry) -> Option<SftpAction> {
        let refuse = if entry.is_dir || entry.is_symlink {
            Some("Редактировать можно только обычные файлы (не папки и не ссылки).")
        } else if entry.size.unwrap_or(0) > edit::MAX_EDIT_SIZE {
            Some("Файл больше 20 МиБ — скачайте его и откройте вручную.")
        } else if !is_safe_local_name(&entry.name) {
            Some("Недопустимое имя файла.")
        } else {
            None
        };
        if let Some(message) = refuse {
            self.notice = Some(SftpNotice::Error(message.into()));
            return None;
        }
        let remote = join_path(&self.path, &entry.name);
        // An already open copy is reused so that unsaved work is not replaced.
        if let Some(session) = self.edits.iter().find(|s| s.remote == remote) {
            if let Err(message) = edit::open_editor(&session.local) {
                self.notice = Some(SftpNotice::Error(message));
            }
            return None;
        }
        match edit::private_dir() {
            Ok(dir) => {
                let local = dir.path().join(&entry.name);
                self.fetching = Some(dir);
                Some(SftpAction::Fetch { remote, local })
            }
            Err(err) => {
                self.notice = Some(SftpNotice::Error(format!(
                    "Не удалось создать временную папку: {err}"
                )));
                None
            }
        }
    }

    fn selected_entries(&self) -> Vec<RemoteEntry> {
        self.entries
            .iter()
            .filter(|entry| self.selected.contains(&entry.name))
            .cloned()
            .collect()
    }

    fn click_select(&mut self, name: String, toggle: bool, range: bool) {
        if range {
            let position = |wanted: &str| self.entries.iter().position(|e| e.name == wanted);
            if let (Some(from), Some(to)) =
                (self.anchor.as_deref().and_then(position), position(&name))
            {
                if !toggle {
                    self.selected.clear();
                }
                for entry in &self.entries[from.min(to)..=from.max(to)] {
                    self.selected.insert(entry.name.clone());
                }
                return;
            }
        }
        if toggle {
            if !self.selected.remove(&name) {
                self.selected.insert(name.clone());
            }
        } else {
            self.selected = BTreeSet::from([name.clone()]);
        }
        self.anchor = Some(name);
    }

    fn open_delete_dialog(&mut self, entries: &[RemoteEntry]) {
        let Some(first) = entries.first() else {
            return;
        };
        let name = if entries.len() == 1 {
            format!("«{}»", display_text(&first.name, 100))
        } else {
            format!("Выбрано объектов: {}", entries.len())
        };
        self.dialog = Some(SftpDialog::Delete {
            items: entries
                .iter()
                .map(|entry| (join_path(&self.path, &entry.name), entry.is_dir))
                .collect(),
            name,
            error: None,
        });
    }

    fn open_download(&mut self, entries: &[RemoteEntry]) {
        match entries {
            [] => {}
            [entry] => self.open_download_dialog(entry),
            many => {
                let mut default = home_dir().unwrap_or_else(|| PathBuf::from("."));
                if default.join("Downloads").is_dir() {
                    default.push("Downloads");
                }
                self.dialog = Some(SftpDialog::DownloadMany {
                    items: many
                        .iter()
                        .map(|entry| (join_path(&self.path, &entry.name), entry.is_dir))
                        .collect(),
                    path: default.to_string_lossy().into_owned(),
                    error: None,
                });
            }
        }
    }

    /// Stop the running transfer, if any.
    pub fn cancel_transfer(&self) {
        if let Some(cancel) = &self.cancel {
            cancel.store(true, Ordering::Relaxed);
        }
    }

    /// Register a new transfer and return its cancellation flag.
    pub fn new_cancel_flag(&mut self) -> Arc<AtomicBool> {
        let flag = Arc::new(AtomicBool::new(false));
        self.cancel = Some(flag.clone());
        flag
    }

    /// Returns a directory to list when the shell has moved somewhere else.
    pub fn follow(&mut self, title: Option<String>) -> Option<String> {
        if !self.follow_terminal
            || self.status != SftpStatus::Ready
            || self.busy
            || self.dialog.is_some()
            || title == self.followed_title
        {
            return None;
        }
        self.followed_title = title;
        let path = cwd_from_title(self.followed_title.as_deref()?, &self.home)?;
        (path != self.path).then_some(path)
    }

    /// Handle files and folders dropped onto the window: they go into the
    /// current remote directory. Existing names require confirmation.
    pub fn drop_files(&mut self, locals: Vec<PathBuf>) -> Option<SftpAction> {
        let refusal = if self.status != SftpStatus::Ready {
            Some("SFTP ещё не готов — перетащите файлы чуть позже.")
        } else if self.busy || self.dialog.is_some() {
            Some("Дождитесь окончания текущей операции.")
        } else {
            None
        };
        if let Some(message) = refusal {
            // The inline notice does not interrupt a running transfer.
            self.notice = Some(SftpNotice::Error(message.into()));
            return None;
        }
        let conflicts: Vec<String> = locals
            .iter()
            .filter_map(|local| remote_file_name(local).ok())
            .filter(|name| self.entries.iter().any(|entry| &entry.name == name))
            .map(|name| display_text(&name, 80))
            .collect();
        let remote_dir = self.path.clone();
        self.context_menu = None;
        if conflicts.is_empty() {
            return Some(SftpAction::Upload { locals, remote_dir });
        }
        self.dialog = Some(SftpDialog::Overwrite {
            locals,
            remote_dir,
            conflicts,
        });
        None
    }

    fn sort_entries(&mut self) {
        let (key, descending) = (self.sort, self.descending);
        self.entries.sort_by(|a, b| {
            let order = match key {
                SortKey::Name => std::cmp::Ordering::Equal,
                SortKey::Size => a.size.cmp(&b.size),
                SortKey::Modified => a.modified.cmp(&b.modified),
            }
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.name.cmp(&b.name));
            // Directories always stay on top, like in MobaXterm.
            b.is_dir
                .cmp(&a.is_dir)
                .then(if descending { order.reverse() } else { order })
        });
    }

    pub fn begin_busy(&mut self) {
        self.busy = true;
    }

    pub fn send_failed(&mut self) {
        self.busy = false;
        self.status = SftpStatus::Unavailable("SFTP-канал недоступен.".into());
    }

    pub fn render(&mut self, ui: &mut Ui) -> Vec<SftpAction> {
        let mut actions = Vec::new();
        let enabled = self.status == SftpStatus::Ready && !self.busy;
        let selection = self.selected_entries();

        ui.horizontal(|ui| {
            ui.label(RichText::new(self.protocol).size(14.5).color(theme::fg()));
            match &self.status {
                SftpStatus::Starting => theme::chip(ui, "подключение", theme::orange()),
                SftpStatus::Ready => theme::chip(ui, "готово", theme::green()),
                SftpStatus::Unavailable(_) => theme::chip(ui, "недоступно", theme::red()),
            };
        });

        // Icon toolbar in the order MobaXterm uses.
        ui.horizontal_wrapped(|ui| {
            use egui_phosphor::fill as icon;
            ui.spacing_mut().item_spacing = Vec2::new(2.0, 2.0);
            let picked = enabled && !selection.is_empty();
            let editable = enabled && selection.len() == 1 && !selection[0].is_dir;
            if tool(
                ui,
                enabled,
                icon::ARROW_BEND_LEFT_UP,
                theme::yellow(),
                "Родительский каталог",
            ) {
                actions.push(SftpAction::Up);
            }
            if tool(
                ui,
                picked,
                icon::DOWNLOAD_SIMPLE,
                theme::cyan(),
                "Скачать выбранное",
            ) {
                self.context_menu = None;
                self.open_download(&selection);
            }
            if tool(
                ui,
                enabled,
                icon::UPLOAD_SIMPLE,
                theme::green(),
                "Загрузить файл сюда",
            ) {
                self.context_menu = None;
                self.dialog = Some(SftpDialog::Upload {
                    remote_dir: self.path.clone(),
                    path: String::new(),
                    error: None,
                });
            }
            if tool(
                ui,
                enabled,
                icon::ARROWS_CLOCKWISE,
                theme::green(),
                "Обновить",
            ) {
                actions.push(SftpAction::Refresh);
            }
            if tool(
                ui,
                enabled,
                icon::FOLDER_PLUS,
                theme::yellow(),
                "Новая папка",
            ) {
                self.context_menu = None;
                self.dialog = Some(SftpDialog::NewFolder {
                    parent: self.path.clone(),
                    name: String::new(),
                    error: None,
                });
            }
            if tool(ui, enabled, icon::FILE_PLUS, theme::cyan(), "Новый файл") {
                self.context_menu = None;
                self.dialog = Some(SftpDialog::NewFile {
                    parent: self.path.clone(),
                    name: String::new(),
                    error: None,
                });
            }
            if tool(
                ui,
                editable,
                icon::PENCIL_SIMPLE,
                theme::accent(),
                "Открыть в редакторе",
            ) {
                self.context_menu = None;
                actions.extend(self.start_edit(&selection[0]));
            }
            if tool(ui, picked, icon::TRASH, theme::red(), "Удалить выбранное") {
                self.context_menu = None;
                self.open_delete_dialog(&selection);
            }
        });
        ui.add_space(2.0);

        // MobaXterm-like location strip: parent button followed by the path.
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 5.0;
            Frame::new()
                .fill(theme::bg_deep())
                .stroke(Stroke::new(1.0_f32, theme::border()))
                .corner_radius(CornerRadius::same(6))
                .inner_margin(Margin::symmetric(8, 5))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    let path_display = if self.path.is_empty() {
                        "—".to_owned()
                    } else {
                        display_text(&self.path, 180)
                    };
                    let label = ui.add(
                        Label::new(RichText::new(path_display).monospace().size(11.5).color(
                            if self.path.is_empty() {
                                theme::faint()
                            } else {
                                theme::fg()
                            },
                        ))
                        .truncate(),
                    );
                    if !self.path.is_empty() {
                        label.on_hover_text(display_text(&self.path, 500));
                    }
                });
        });
        ui.add_space(3.0);

        if let Some(progress) = &self.progress {
            let fraction = if progress.total == 0 {
                0.0
            } else {
                progress.done as f32 / progress.total as f32
            };
            ui.add(
                Label::new(
                    RichText::new(format!(
                        "{} / {} · {}",
                        progress.index, progress.count, progress.label
                    ))
                    .size(11.5)
                    .color(theme::muted()),
                )
                .truncate(),
            );
            ui.add(
                egui::ProgressBar::new(fraction).text(
                    RichText::new(format!(
                        "{} из {}",
                        format_size(progress.done),
                        format_size(progress.total)
                    ))
                    .size(11.0),
                ),
            );
            if small_action_button(ui, true, "Отменить").clicked() {
                if let Some(cancel) = &self.cancel {
                    cancel.store(true, Ordering::Relaxed);
                }
            }
        } else if self.busy {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(
                    RichText::new("Выполняется операция…")
                        .size(11.5)
                        .color(theme::muted()),
                );
            });
        }
        if let Some(notice) = &self.notice {
            let (message, color) = match notice {
                SftpNotice::Ok(message) => (message.as_str(), theme::green()),
                SftpNotice::Error(message) => (message.as_str(), theme::red()),
            };
            Frame::new()
                .fill(Color32::from_rgba_unmultiplied(
                    color.r(),
                    color.g(),
                    color.b(),
                    18,
                ))
                .stroke(Stroke::new(
                    1.0_f32,
                    Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 70),
                ))
                .corner_radius(CornerRadius::same(7))
                .inner_margin(Margin::symmetric(8, 5))
                .show(ui, |ui| {
                    ui.add(Label::new(RichText::new(message).size(11.5).color(color)).wrap());
                });
        }

        match &self.status {
            SftpStatus::Starting => {
                ui.add_space(18.0);
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(
                        RichText::new(if self.protocol == "SFTP" {
                            "Открываю SFTP-канал поверх ControlMaster…"
                        } else {
                            "Подключаюсь к FTP-серверу…"
                        })
                        .size(12.5)
                        .color(theme::muted()),
                    );
                });
                return actions;
            }
            SftpStatus::Unavailable(message) => {
                ui.add_space(14.0);
                ui.label(
                    RichText::new(format!("{} недоступен для этой сессии", self.protocol))
                        .size(13.0)
                        .color(theme::orange()),
                );
                ui.add(
                    Label::new(
                        RichText::new(message.clone())
                            .size(12.0)
                            .color(theme::muted()),
                    )
                    .wrap(),
                );
                if self.protocol == "SFTP" && message.as_str() != "SFTP-сеанс закрыт." {
                    ui.label(
                    RichText::new("Терминал продолжает работать. Для SFTP сервер должен разрешать подсистему sftp.")
                        .size(11.5)
                        .color(theme::faint()),
                );
                }
                return actions;
            }
            SftpStatus::Ready => {}
        }

        ui.label(
            RichText::new("Файлы и папки можно перетащить в окно мышью")
                .size(11.0)
                .color(theme::faint()),
        );
        ui.add_space(3.0);
        if let Some(key) = draw_list_header(ui, self.sort, self.descending) {
            self.descending = self.sort == key && !self.descending;
            self.sort = key;
            self.sort_entries();
        }
        ui.add_space(2.0);

        let mut context_clicked: Option<(String, Pos2)> = None;
        ScrollArea::vertical()
            .id_salt("ferrox_sftp_listing")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if !self.path.is_empty() && self.path != "/" {
                    let (rect, response) = ui
                        .allocate_exact_size(Vec2::new(ui.available_width(), 25.0), Sense::click());
                    if response.hovered() {
                        ui.painter()
                            .rect_filled(rect, CornerRadius::same(5), theme::bg_elevated());
                    }
                    ui.painter().text(
                        Pos2::new(FileColumns::from_rect(rect).name_x, rect.center().y),
                        Align2::LEFT_CENTER,
                        "..",
                        FontId::proportional(12.0),
                        theme::yellow(),
                    );
                    if response.double_clicked() && enabled {
                        actions.push(SftpAction::Enter(parent_remote(&self.path)));
                    }
                }
                if self.entries.is_empty() {
                    ui.add_space(18.0);
                    ui.add(
                        Label::new(
                            RichText::new(
                                "Каталог пуст. Создайте или загрузите файл кнопками сверху.",
                            )
                            .size(12.0)
                            .color(theme::muted()),
                        )
                        .wrap(),
                    );
                    return;
                }
                let selected_now = self.selected.clone();
                let mut new_selection: Option<String> = None;
                let mut context_selection: Option<String> = None;
                let modifiers = ui.input(|input| input.modifiers);
                let mut enter: Option<String> = None;
                let mut download_entry: Option<RemoteEntry> = None;
                let row_width = ui.available_width();
                for entry in &self.entries {
                    let selected = selected_now.contains(&entry.name);
                    let (rect, response) =
                        ui.allocate_exact_size(Vec2::new(row_width, 25.0), Sense::click());
                    let response = response.on_hover_text(format!(
                        "{}\n{}\nПравый клик — меню действий",
                        display_text(&entry.name, 240),
                        if entry.is_dir {
                            "Каталог · двойной щелчок — открыть".to_owned()
                        } else if entry.is_symlink {
                            "Символическая ссылка · двойной щелчок — скачать".to_owned()
                        } else {
                            "Файл · двойной щелчок — скачать".to_owned()
                        }
                    ));
                    let fill = if selected {
                        theme::accent_soft()
                    } else if response.hovered() {
                        theme::bg_elevated()
                    } else {
                        Color32::TRANSPARENT
                    };
                    let painter = ui.painter();
                    painter.rect_filled(rect, CornerRadius::same(5), fill);
                    paint_entry_icon(
                        painter,
                        Pos2::new(rect.min.x + 15.0, rect.center().y),
                        entry,
                    );
                    let columns = FileColumns::from_rect(rect);
                    let name_color = if selected {
                        theme::fg()
                    } else if entry.is_dir {
                        theme::yellow()
                    } else {
                        theme::fg()
                    };
                    painter.text(
                        Pos2::new(columns.name_x, rect.center().y),
                        Align2::LEFT_CENTER,
                        display_text(&entry.name, columns.name_chars()),
                        FontId::proportional(12.0),
                        name_color,
                    );
                    let size = if entry.is_dir {
                        "—".to_owned()
                    } else {
                        format_size(entry.size.unwrap_or(0))
                    };
                    painter.text(
                        Pos2::new(columns.size_right, rect.center().y),
                        Align2::RIGHT_CENTER,
                        size,
                        FontId::proportional(10.5),
                        theme::muted(),
                    );
                    painter.text(
                        Pos2::new(columns.time_right, rect.center().y),
                        Align2::RIGHT_CENTER,
                        format_remote_time(entry.modified),
                        FontId::proportional(10.5),
                        theme::muted(),
                    );
                    if response.clicked() {
                        new_selection = Some(entry.name.clone());
                    }
                    if response.double_clicked() {
                        if entry.is_dir {
                            enter = Some(join_path(&self.path, &entry.name));
                        } else {
                            download_entry = Some(entry.clone());
                        }
                    }
                    if response.secondary_clicked() {
                        context_selection = Some(entry.name.clone());
                        context_clicked = Some((
                            entry.name.clone(),
                            response
                                .interact_pointer_pos()
                                .unwrap_or_else(|| rect.left_top()),
                        ));
                    }
                }
                if let Some(name) = new_selection {
                    self.click_select(name, modifiers.command, modifiers.shift);
                }
                // A right click on a selected row acts on the whole selection.
                if let Some(name) = context_selection {
                    if !self.selected.contains(&name) {
                        self.click_select(name, false, false);
                    }
                }
                if let Some(path) = enter {
                    actions.push(SftpAction::Enter(path));
                }
                if let Some(entry) = download_entry {
                    self.selected = BTreeSet::from([entry.name.clone()]);
                    self.open_download_dialog(&entry);
                }
            });

        if let Some((name, pos)) = context_clicked {
            self.context_menu = Some(ContextTarget { name, pos });
        }
        self.render_context_menu(ui.ctx(), &mut actions);
        actions
    }

    fn render_context_menu(&mut self, ctx: &Context, actions: &mut Vec<SftpAction>) {
        let Some(target) = self.context_menu.take() else {
            return;
        };
        let Some(entry) = self
            .entries
            .iter()
            .find(|entry| entry.name == target.name)
            .cloned()
        else {
            return;
        };
        let enabled = self.status == SftpStatus::Ready && !self.busy;
        let mut choice: Option<ContextChoice> = None;
        let selection = self.selected_entries();
        let single = selection.len() <= 1;
        let suffix = if single {
            String::new()
        } else {
            format!(" ({})", selection.len())
        };
        let area_response = egui::Area::new(Id::new("ferrox_sftp_context_menu"))
            .order(Order::Foreground)
            .fixed_pos(target.pos)
            .show(ctx, |ui| {
                Frame::new()
                    .fill(theme::bg_elevated())
                    .stroke(Stroke::new(1.0_f32, theme::border()))
                    .corner_radius(CornerRadius::same(7))
                    .inner_margin(Margin::same(4))
                    .show(ui, |ui| {
                        ui.set_min_width(208.0);
                        ui.spacing_mut().item_spacing = Vec2::new(4.0, 2.0);
                        if single
                            && entry.is_dir
                            && context_button(ui, enabled, "Открыть").clicked()
                        {
                            choice = Some(ContextChoice::Open);
                        }
                        if single
                            && !entry.is_dir
                            && !entry.is_symlink
                            && context_button(ui, enabled, "Редактировать").clicked()
                        {
                            choice = Some(ContextChoice::Edit);
                        }
                        if context_button(ui, enabled, &format!("Скачать{suffix}")).clicked()
                        {
                            choice = Some(ContextChoice::Download);
                        }
                        if single && context_button(ui, enabled, "Переименовать…").clicked()
                        {
                            choice = Some(ContextChoice::Rename);
                        }
                        if single
                            && !entry.is_symlink
                            && context_button(ui, enabled, "Права доступа…").clicked()
                        {
                            choice = Some(ContextChoice::Permissions);
                        }
                        if context_button(ui, enabled, &format!("Удалить{suffix}")).clicked()
                        {
                            choice = Some(ContextChoice::Delete);
                        }
                        ui.separator();
                        if context_button(ui, enabled, "Новый файл").clicked() {
                            choice = Some(ContextChoice::NewFile);
                        }
                        if context_button(ui, enabled, "Новая папка").clicked() {
                            choice = Some(ContextChoice::NewFolder);
                        }
                        if context_button(ui, enabled, "Загрузить сюда…").clicked() {
                            choice = Some(ContextChoice::Upload);
                        }
                        if context_button(ui, enabled, "Обновить").clicked() {
                            choice = Some(ContextChoice::Refresh);
                        }
                    });
            });
        if let Some(choice) = choice {
            match choice {
                ContextChoice::Open => {
                    actions.push(SftpAction::Enter(join_path(&self.path, &entry.name)));
                }
                ContextChoice::Edit => actions.extend(self.start_edit(&entry)),
                ContextChoice::Rename => {
                    self.dialog = Some(SftpDialog::Rename {
                        from: join_path(&self.path, &entry.name),
                        parent: self.path.clone(),
                        name: entry.name.clone(),
                        error: None,
                    });
                }
                ContextChoice::Permissions => {
                    let mode = (entry.permissions.unwrap_or(0) & 0o7777) as u16;
                    self.dialog = Some(SftpDialog::Permissions {
                        remote: join_path(&self.path, &entry.name),
                        name: display_text(&entry.name, 100),
                        mode,
                        octal: format!("{mode:o}"),
                    });
                }
                ContextChoice::Download => self.open_download(&selection),
                ContextChoice::Delete => self.open_delete_dialog(&selection),
                ContextChoice::NewFile => {
                    self.dialog = Some(SftpDialog::NewFile {
                        parent: self.path.clone(),
                        name: String::new(),
                        error: None,
                    });
                }
                ContextChoice::NewFolder => {
                    self.dialog = Some(SftpDialog::NewFolder {
                        parent: self.path.clone(),
                        name: String::new(),
                        error: None,
                    });
                }
                ContextChoice::Upload => {
                    self.dialog = Some(SftpDialog::Upload {
                        remote_dir: self.path.clone(),
                        path: String::new(),
                        error: None,
                    });
                }
                ContextChoice::Refresh => actions.push(SftpAction::Refresh),
            }
            return;
        }
        // Compare with the drawn rectangle: near the bottom of the window the
        // menu is moved up, and `contains_pointer` lags behind that move.
        let primary_outside = ctx.input(|input| {
            input.pointer.button_pressed(egui::PointerButton::Primary)
                && input
                    .pointer
                    .interact_pos()
                    .is_none_or(|pos| !area_response.response.rect.contains(pos))
        });
        let escape = ctx.input(|input| input.key_pressed(Key::Escape));
        if !primary_outside && !escape {
            self.context_menu = Some(target);
        }
    }

    fn open_download_dialog(&mut self, entry: &RemoteEntry) {
        let local_name = display_text(&entry.name, 180).replace('…', "");
        let mut default = home_dir().unwrap_or_else(|| PathBuf::from("."));
        let downloads = default.join("Downloads");
        if downloads.is_dir() {
            default = downloads;
        }
        let target = default.join(local_name).to_string_lossy().into_owned();
        self.dialog = Some(SftpDialog::Download {
            remote: join_path(&self.path, &entry.name),
            is_dir: entry.is_dir,
            name: display_text(&entry.name, 160),
            path: target,
            error: None,
        });
    }

    /// Draw the active SFTP dialog in a real egui modal. Returns a validated
    /// command action when the user confirms it.
    pub fn show_dialog(&mut self, ctx: &Context) -> Option<SftpAction> {
        let self_edits = &self.edits;
        let production = self.production;
        let dialog = self.dialog.as_mut()?;
        let mut close = false;
        let mut action: Option<SftpAction> = None;
        let modal_response = Modal::new(Id::new("ferrox_sftp_dialog"))
            .backdrop_color(Color32::from_black_alpha(150))
            .frame(dialog_frame())
            .show(ctx, |ui| {
                ui.set_width(470.0);
                if production
                    && matches!(dialog, SftpDialog::Delete { .. } | SftpDialog::Overwrite { .. })
                {
                    ui.label(
                        RichText::new("PRODUCTION-сервер")
                            .strong()
                            .size(13.0)
                            .color(theme::red()),
                    );
                }
                match dialog {
                    SftpDialog::Download { remote, is_dir, name, path, error } => {
                        let title = if *is_dir { "Скачать папку" } else { "Скачать файл" };
                        dialog_title(ui, title, &format!("«{name}» → локальный диск"));
                        ui.label(RichText::new("Локальный путь назначения").size(12.0).color(theme::muted()));
                        let edit = ui.add(
                            TextEdit::singleline(path)
                                .hint_text("~/Downloads/файл.txt")
                                .font(egui::TextStyle::Monospace)
                                .desired_width(f32::INFINITY)
                                .margin(Margin::symmetric(10, 8)),
                        );
                        let enter = ui.input(|input| input.key_pressed(egui::Key::Enter));
                        let expanded = expand_tilde(path.trim());
                        let exists_file = expanded.is_file();
                        if *is_dir && expanded.is_dir() {
                            ui.label(
                                RichText::new("Папка уже существует. Содержимое будет объединено, одноимённые файлы — заменены.")
                                    .size(11.5)
                                    .color(theme::orange()),
                            );
                        }
                        if exists_file {
                            ui.label(
                                RichText::new("Файл уже существует. Подтверждение заменит его; загрузка идёт во временный файл и становится видимой только после успешного завершения.")
                                    .size(11.5)
                                    .color(theme::orange()),
                            );
                        }
                        if let Some(message) = error {
                            ui.label(RichText::new(message.as_str()).size(12.0).color(theme::red()));
                        }
                        ui.horizontal(|ui| {
                            let label = if exists_file { "Заменить и скачать" } else { "Скачать" };
                            if theme::primary_button(ui, label).clicked() || enter {
                                match validate_local_destination(&expanded, *is_dir) {
                                    Ok(()) => {
                                        action = Some(SftpAction::Download {
                                            remote: remote.clone(),
                                            local: expanded,
                                            is_dir: *is_dir,
                                        });
                                        close = true;
                                    }
                                    Err(message) => *error = Some(message),
                                }
                            }
                            if theme::secondary_button(ui, "Отмена").clicked() {
                                close = true;
                            }
                        });
                        let _ = edit;
                    }
                    SftpDialog::Upload { remote_dir, path, error } => {
                        dialog_title(ui, "Загрузить файл или папку", "Будет записано в текущий удалённый каталог");
                        ui.label(RichText::new("Локальный файл или папка").size(12.0).color(theme::muted()));
                        ui.add(
                            TextEdit::singleline(path)
                                .hint_text("/home/user/Documents/report.pdf")
                                .font(egui::TextStyle::Monospace)
                                .desired_width(f32::INFINITY)
                                .margin(Margin::symmetric(10, 8)),
                        );
                        ui.label(
                            RichText::new(format!("Назначение: {}", display_text(remote_dir, 160)))
                                .size(11.5)
                                .color(theme::muted()),
                        );
                        ui.label(
                            RichText::new("Если файл с таким именем уже есть, он будет атомарно заменён (при поддержке posix-rename).")
                                .size(11.5)
                                .color(theme::faint()),
                        );
                        if let Some(message) = error {
                            ui.label(RichText::new(message.as_str()).size(12.0).color(theme::red()));
                        }
                        let enter = ui.input(|input| input.key_pressed(egui::Key::Enter));
                        ui.horizontal(|ui| {
                            if theme::primary_button(ui, "Загрузить").clicked() || enter {
                                let local = expand_tilde(path.trim());
                                match validate_local_source(&local) {
                                    Ok(()) => {
                                        action = Some(SftpAction::Upload { locals: vec![local], remote_dir: remote_dir.clone() });
                                        close = true;
                                    }
                                    Err(message) => *error = Some(message),
                                }
                            }
                            if theme::secondary_button(ui, "Отмена").clicked() {
                                close = true;
                            }
                        });
                    }
                    SftpDialog::Overwrite { locals, remote_dir, conflicts } => {
                        dialog_title(ui, "Заменить существующие?", &format!("Уже есть в {}", display_text(remote_dir, 160)));
                        for name in conflicts.iter().take(8) {
                            ui.label(RichText::new(name.as_str()).monospace().size(12.0));
                        }
                        if conflicts.len() > 8 {
                            ui.label(format!("…и ещё {}", conflicts.len() - 8));
                        }
                        ui.label(
                            RichText::new("Файлы будут заменены, папки — объединены.")
                                .size(11.5)
                                .color(theme::orange()),
                        );
                        ui.horizontal(|ui| {
                            if theme::danger_button(ui, "Заменить").clicked() {
                                action = Some(SftpAction::Upload {
                                    locals: locals.clone(),
                                    remote_dir: remote_dir.clone(),
                                });
                                close = true;
                            }
                            if theme::secondary_button(ui, "Отмена").clicked() {
                                close = true;
                            }
                        });
                    }
                    SftpDialog::NewFolder { parent, name, error } => {
                        dialog_title(ui, "Новая папка", "Только один уровень; существующие файлы не изменяются");
                        ui.label(RichText::new("Имя папки").size(12.0).color(theme::muted()));
                        ui.add(
                            TextEdit::singleline(name)
                                .hint_text("backups")
                                .desired_width(f32::INFINITY)
                                .margin(Margin::symmetric(10, 8)),
                        );
                        if let Some(message) = error {
                            ui.label(RichText::new(message.as_str()).size(12.0).color(theme::red()));
                        }
                        let enter = ui.input(|input| input.key_pressed(egui::Key::Enter));
                        ui.horizontal(|ui| {
                            if theme::primary_button(ui, "Создать").clicked() || enter {
                                match validate_new_dir_name(name) {
                                    Ok(()) => {
                                        action = Some(SftpAction::CreateDir { parent: parent.clone(), name: name.clone() });
                                        close = true;
                                    }
                                    Err(message) => *error = Some(message),
                                }
                            }
                            if theme::secondary_button(ui, "Отмена").clicked() {
                                close = true;
                            }
                        });
                    }
                    SftpDialog::NewFile { parent, name, error } => {
                        dialog_title(
                            ui,
                            "Новый файл",
                            "Пустой файл в текущем удалённом каталоге",
                        );
                        ui.label(RichText::new("Имя файла").size(12.0).color(theme::muted()));
                        ui.add(
                            TextEdit::singleline(name)
                                .hint_text("notes.txt")
                                .desired_width(f32::INFINITY)
                                .margin(Margin::symmetric(10, 8)),
                        );
                        ui.label(
                            RichText::new("Если файл с таким именем уже существует, операция будет отклонена: существующий файл не перезаписывается.")
                                .size(11.5)
                                .color(theme::faint()),
                        );
                        if let Some(message) = error {
                            ui.label(RichText::new(message.as_str()).size(12.0).color(theme::red()));
                        }
                        let enter = ui.input(|input| input.key_pressed(egui::Key::Enter));
                        ui.horizontal(|ui| {
                            if theme::primary_button(ui, "Создать файл").clicked() || enter {
                                match validate_new_file_name(name) {
                                    Ok(()) => {
                                        action = Some(SftpAction::CreateFile {
                                            parent: parent.clone(),
                                            name: name.clone(),
                                        });
                                        close = true;
                                    }
                                    Err(message) => *error = Some(message),
                                }
                            }
                            if theme::secondary_button(ui, "Отмена").clicked() {
                                close = true;
                            }
                        });
                    }
                    SftpDialog::Delete { items, name, error } => {
                        dialog_title(ui, "Удалить безвозвратно?", &format!("{name} на удалённом сервере"));
                        ui.label(
                            RichText::new("Восстановить удалённое средствами FerroX нельзя. Папки удаляются только пустыми: рекурсивное удаление не выполняется.")
                            .size(12.5)
                            .color(theme::orange()),
                        );
                        if let Some(message) = error {
                            ui.label(RichText::new(message.as_str()).size(12.0).color(theme::red()));
                        }
                        ui.horizontal(|ui| {
                            if theme::danger_button(ui, "Удалить").clicked() {
                                action = Some(SftpAction::Delete { items: items.clone() });
                                close = true;
                            }
                            if theme::secondary_button(ui, "Отмена").clicked() {
                                close = true;
                            }
                        });
                    }
                    SftpDialog::DownloadMany { items, path, error } => {
                        dialog_title(ui, "Скачать выбранное", &format!("Объектов: {} → локальная папка", items.len()));
                        ui.add(
                            TextEdit::singleline(path)
                                .font(egui::TextStyle::Monospace)
                                .desired_width(f32::INFINITY)
                                .margin(Margin::symmetric(10, 8)),
                        );
                        let folder = expand_tilde(path.trim());
                        let existing = items
                            .iter()
                            .filter_map(|(remote, _)| remote.rsplit('/').next())
                            .filter(|name| folder.join(name).exists())
                            .count();
                        if existing > 0 {
                            ui.label(
                                RichText::new(format!("Уже есть в папке: {existing}. Одноимённые файлы будут заменены."))
                                    .size(11.5)
                                    .color(theme::orange()),
                            );
                        }
                        if let Some(message) = error {
                            ui.label(RichText::new(message.as_str()).size(12.0).color(theme::red()));
                        }
                        ui.horizontal(|ui| {
                            let label = if existing > 0 { "Заменить и скачать" } else { "Скачать" };
                            if theme::primary_button(ui, label).clicked() {
                                if folder.is_dir() {
                                    action = Some(SftpAction::DownloadMany {
                                        items: items.clone(),
                                        local_dir: folder.clone(),
                                    });
                                    close = true;
                                } else {
                                    *error = Some("Такой локальной папки нет.".into());
                                }
                            }
                            if theme::secondary_button(ui, "Отмена").clicked() {
                                close = true;
                            }
                        });
                    }
                    SftpDialog::Rename { from, parent, name, error } => {
                        dialog_title(ui, "Переименовать", &display_text(from, 200));
                        let edit = ui.add(
                            TextEdit::singleline(name)
                                .desired_width(f32::INFINITY)
                                .margin(Margin::symmetric(10, 8)),
                        );
                        let enter = edit.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
                        if !enter && ui.memory(|memory| memory.focused().is_none()) {
                            edit.request_focus();
                        }
                        if let Some(message) = error {
                            ui.label(RichText::new(message.as_str()).size(12.0).color(theme::red()));
                        }
                        ui.horizontal(|ui| {
                            if theme::primary_button(ui, "Переименовать").clicked() || enter {
                                match validate_new_file_name(name) {
                                    Ok(()) => {
                                        let to = join_path(parent, name);
                                        if to != *from {
                                            action = Some(SftpAction::Rename { from: from.clone(), to });
                                        }
                                        close = true;
                                    }
                                    Err(message) => *error = Some(message),
                                }
                            }
                            if theme::secondary_button(ui, "Отмена").clicked() {
                                close = true;
                            }
                        });
                    }
                    SftpDialog::Permissions { remote, name, mode, octal } => {
                        dialog_title(ui, "Права доступа", &format!("«{name}»"));
                        egui::Grid::new("ferrox_chmod").spacing([18.0, 6.0]).show(ui, |ui| {
                            ui.label("");
                            for title in ["Чтение", "Запись", "Выполнение"] {
                                ui.label(RichText::new(title).size(12.0).color(theme::muted()));
                            }
                            ui.end_row();
                            for (who, shift) in [("Владелец", 6), ("Группа", 3), ("Остальные", 0)] {
                                ui.label(who);
                                for bit in [4u16, 2, 1] {
                                    let flag = bit << shift;
                                    let mut on = *mode & flag != 0;
                                    if ui.checkbox(&mut on, "").changed() {
                                        *mode ^= flag;
                                        *octal = format!("{mode:o}");
                                    }
                                }
                                ui.end_row();
                            }
                        });
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Восьмеричная запись").size(12.0).color(theme::muted()));
                            let edit = ui.add(TextEdit::singleline(octal).desired_width(60.0));
                            if edit.changed() {
                                if let Some(value) = parse_mode(octal) {
                                    *mode = value;
                                }
                            }
                        });
                        let valid = parse_mode(octal).is_some();
                        if !valid {
                            ui.label(RichText::new("Нужно число от 0 до 7777.").size(12.0).color(theme::red()));
                        }
                        ui.horizontal(|ui| {
                            if ui.add_enabled_ui(valid, |ui| theme::primary_button(ui, "Применить")).inner.clicked() {
                                action = Some(SftpAction::Chmod { remote: remote.clone(), mode: *mode });
                                close = true;
                            }
                            if theme::secondary_button(ui, "Отмена").clicked() {
                                close = true;
                            }
                        });
                    }
                    SftpDialog::SaveEdit { remote, conflict } => {
                        let title = if *conflict {
                            "Файл на сервере изменился"
                        } else {
                            "Загрузить изменения?"
                        };
                        dialog_title(ui, title, &display_text(remote, 200));
                        let text = if *conflict {
                            "Пока вы редактировали, файл на сервере изменил кто-то другой. Перезапись уничтожит те изменения."
                        } else {
                            "Локальная копия сохранена в редакторе."
                        };
                        ui.label(RichText::new(text).size(12.5).color(theme::orange()));
                        let session = self_edits.iter().find(|session| &session.remote == remote);
                        if let Some(session) = session {
                            ui.label(
                                RichText::new(session.local.to_string_lossy())
                                    .monospace()
                                    .size(10.5)
                                    .color(theme::muted()),
                            );
                        }
                        ui.horizontal(|ui| {
                            let clicked = if *conflict {
                                theme::danger_button(ui, "Перезаписать").clicked()
                            } else {
                                theme::primary_button(ui, "Загрузить").clicked()
                            };
                            if let (true, Some(session)) = (clicked, session) {
                                action = Some(SftpAction::SaveBack {
                                    local: session.local.clone(),
                                    remote: remote.clone(),
                                    expected: (!*conflict).then_some(session.remote_stamp),
                                });
                                close = true;
                            }
                            if theme::secondary_button(ui, "Не сейчас").clicked() {
                                close = true;
                            }
                        });
                    }
                }
            });
        if action.is_some() || close || modal_response.should_close() {
            self.dialog = None;
        }
        action
    }
}

fn parse_mode(text: &str) -> Option<u16> {
    let text = text.trim();
    if text.is_empty() || text.len() > 4 {
        return None;
    }
    u16::from_str_radix(text, 8)
        .ok()
        .filter(|mode| *mode <= 0o7777)
}

fn is_safe_local_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\\', '\0'])
}

struct FileColumns {
    name_x: f32,
    size_right: f32,
    time_right: f32,
}

impl FileColumns {
    fn from_rect(rect: Rect) -> Self {
        let time_right = rect.max.x - 6.0;
        // Reserve a stable date column and right-align both numeric columns.
        let size_right = (time_right - 106.0).max(rect.min.x + 178.0);
        Self {
            name_x: rect.min.x + 29.0,
            size_right,
            time_right,
        }
    }

    fn name_chars(&self) -> usize {
        let width = (self.size_right - self.name_x - 60.0).max(42.0);
        ((width / 6.7).floor() as usize).clamp(12, 72)
    }
}

fn draw_list_header(ui: &mut Ui, sort: SortKey, descending: bool) -> Option<SortKey> {
    let (rect, response) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), 24.0), Sense::click());
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(5), theme::bg_deep());
    let columns = FileColumns::from_rect(rect);
    let font = FontId::proportional(10.5);
    for (key, title, x, align) in [
        (SortKey::Name, "Имя", columns.name_x, Align2::LEFT_CENTER),
        (
            SortKey::Size,
            "Размер",
            columns.size_right,
            Align2::RIGHT_CENTER,
        ),
        (
            SortKey::Modified,
            "Изменён (UTC)",
            columns.time_right,
            Align2::RIGHT_CENTER,
        ),
    ] {
        let text = match (key == sort, descending) {
            (false, _) => title.to_owned(),
            (true, false) => format!("{title} ↑"),
            (true, true) => format!("{title} ↓"),
        };
        painter.text(
            Pos2::new(x, rect.center().y),
            align,
            text,
            font.clone(),
            theme::muted(),
        );
    }
    let x = response.interact_pointer_pos()?.x;
    response
        .clicked()
        .then_some(if x > columns.size_right + 8.0 {
            SortKey::Modified
        } else if x > columns.size_right - 60.0 {
            SortKey::Size
        } else {
            SortKey::Name
        })
}

fn paint_entry_icon(painter: &egui::Painter, center: Pos2, entry: &RemoteEntry) {
    let left = center.x - 8.0;
    let top = center.y - 6.0;
    if entry.is_dir {
        // Small folder with a tab, similar in spirit to a classic file manager.
        painter.rect_filled(
            Rect::from_min_size(Pos2::new(left, top + 1.0), Vec2::new(8.0, 5.0)),
            CornerRadius::same(1),
            theme::yellow(),
        );
        painter.rect_filled(
            Rect::from_min_size(Pos2::new(left, top + 4.5), Vec2::new(16.0, 8.5)),
            CornerRadius::same(2),
            theme::yellow(),
        );
        painter.rect_filled(
            Rect::from_min_size(Pos2::new(left + 1.0, top + 5.5), Vec2::new(14.0, 1.5)),
            CornerRadius::same(1),
            Color32::from_rgb(0xff, 0xe8, 0x9d),
        );
    } else {
        let color = if entry.is_symlink {
            theme::cyan()
        } else {
            Color32::from_rgb(0x8e, 0x98, 0xb8)
        };
        let page = Rect::from_min_size(Pos2::new(left + 2.0, top), Vec2::new(11.0, 13.0));
        painter.rect_filled(page, CornerRadius::same(1), theme::bg_panel());
        painter.rect_stroke(
            page,
            CornerRadius::same(1),
            Stroke::new(1.0_f32, color),
            egui::StrokeKind::Inside,
        );
        // Folded top-right corner.
        painter.line_segment(
            [
                Pos2::new(page.max.x - 3.0, page.min.y),
                Pos2::new(page.max.x, page.min.y + 3.0),
            ],
            Stroke::new(1.0_f32, color),
        );
        painter.line_segment(
            [
                Pos2::new(left + 5.0, top + 6.0),
                Pos2::new(left + 10.0, top + 6.0),
            ],
            Stroke::new(1.0_f32, color),
        );
        painter.line_segment(
            [
                Pos2::new(left + 5.0, top + 9.0),
                Pos2::new(left + 10.0, top + 9.0),
            ],
            Stroke::new(1.0_f32, color),
        );
    }
}

fn context_button(ui: &mut Ui, enabled: bool, label: &str) -> egui::Response {
    ui.add_enabled(
        enabled,
        egui::Button::new(RichText::new(label).size(12.0).color(theme::fg()))
            .frame(false)
            .min_size(Vec2::new(200.0, 24.0)),
    )
}

fn join_path(parent: &str, name: &str) -> String {
    if parent == "/" {
        format!("/{name}")
    } else if parent.ends_with('/') {
        format!("{parent}{name}")
    } else {
        format!("{parent}/{name}")
    }
}

fn validate_local_destination(path: &Path, is_dir: bool) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err("Укажите локальный путь.".into());
    }
    if !path.is_absolute() {
        return Err("Укажите абсолютный локальный путь (можно начать с ~/).".into());
    }
    if path.is_dir() && !is_dir {
        return Err("Путь назначения является каталогом. Укажите имя файла.".into());
    }
    let Some(parent) = path.parent() else {
        return Err("У пути нет родительского каталога.".into());
    };
    if !parent.is_dir() {
        return Err("Каталог назначения не существует.".into());
    }
    if path.file_name().is_none() {
        return Err("Укажите имя файла.".into());
    }
    // The GUI can only replace regular files or symlinks, never directories.
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        if metadata.is_dir() != is_dir {
            return Err(if is_dir {
                "По этому пути уже есть файл или ссылка.".into()
            } else {
                "Путь назначения является каталогом.".into()
            });
        }
    }
    Ok(())
}

fn validate_local_source(path: &Path) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err("Укажите путь к локальному файлу.".into());
    }
    if !path.is_absolute() {
        return Err("Укажите абсолютный локальный путь (можно начать с ~/).".into());
    }
    let metadata =
        std::fs::metadata(path).map_err(|_| "Файл не найден или недоступен.".to_owned())?;
    if !metadata.is_file() && !metadata.is_dir() {
        return Err("Можно загрузить только файл или папку.".into());
    }
    Ok(())
}

fn dialog_frame() -> Frame {
    Frame::new()
        .fill(theme::bg_surface())
        .stroke(Stroke::new(1.0_f32, theme::border()))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(Margin::same(22))
}

fn dialog_title(ui: &mut Ui, title: &str, subtitle: &str) {
    ui.label(RichText::new(title).size(19.0).color(theme::fg()));
    ui.label(RichText::new(subtitle).size(12.5).color(theme::muted()));
    ui.add_space(8.0);
}

fn small_action_button(ui: &mut Ui, enabled: bool, label: &str) -> egui::Response {
    ui.add_enabled(
        enabled,
        egui::Button::new(RichText::new(label).size(11.0).color(theme::fg()))
            .fill(theme::bg_elevated())
            .stroke(Stroke::new(1.0_f32, theme::border()))
            .corner_radius(CornerRadius::same(6))
            .min_size(Vec2::new(0.0, 25.0)),
    )
}

fn tool(ui: &mut Ui, enabled: bool, glyph: &str, color: Color32, hint: &str) -> bool {
    let color = if enabled { color } else { theme::faint() };
    let button = egui::Button::new(theme::icon(glyph, 18.0, color))
        .frame(false)
        .min_size(Vec2::new(30.0, 28.0));
    ui.add_enabled(enabled, button)
        .on_hover_text(hint)
        .on_disabled_hover_text(hint)
        .clicked()
}
