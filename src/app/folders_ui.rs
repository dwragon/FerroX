//! The session tree: folders as in MobaXterm, with drag and drop.

use std::collections::BTreeSet;

use eframe::egui::{
    self, Align2, Color32, ComboBox, Context, CornerRadius, FontId, Id, Key, Label, Margin, Modal,
    Pos2, Rect, Response, RichText, ScrollArea, Sense, Stroke, StrokeKind, TextEdit, Ui, Vec2,
};
use egui_phosphor::fill as icons;

use super::{dialog_frame, field_label, profile_subtitle, Action, FerroxApp, ModalState};
use crate::sanitize::display_text;
use crate::session::{folder_contains, folder_name, folder_parent, Connection, Profile};
use crate::theme;

const ROW: f32 = 26.0;
const INDENT: f32 = 14.0;

#[derive(Clone)]
enum DialogKind {
    New { parent: Option<String> },
    Rename { folder: String },
    Delete { folder: String },
}

#[derive(Clone)]
pub(super) struct FolderDialog {
    kind: DialogKind,
    name: String,
    error: Option<String>,
    focus: bool,
}

impl FolderDialog {
    fn new(kind: DialogKind, name: &str) -> Self {
        Self {
            kind,
            name: name.to_owned(),
            error: None,
            focus: true,
        }
    }
}

struct Tree<'a> {
    folders: BTreeSet<String>,
    profiles: Vec<&'a Profile>,
    collapsed: &'a BTreeSet<String>,
    searching: bool,
    active: Option<u64>,
}

/// One row with an icon and a name, indented by `depth`.
fn row(
    ui: &mut Ui,
    id: Id,
    depth: usize,
    icon: &str,
    tint: Color32,
    text: &str,
    selected: bool,
) -> (Response, Rect) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), ROW), Sense::hover());
    let response = ui.interact(rect, id, Sense::click_and_drag());
    let fill = if selected {
        theme::accent_soft()
    } else if response.hovered() {
        theme::bg_elevated()
    } else {
        Color32::TRANSPARENT
    };
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, CornerRadius::same(6), fill);
    let x = rect.min.x + 4.0 + depth as f32 * INDENT;
    painter.text(
        Pos2::new(x, rect.center().y),
        Align2::LEFT_CENTER,
        icon,
        theme::icon_font(14.0),
        tint,
    );
    painter.text(
        Pos2::new(x + 20.0, rect.center().y),
        Align2::LEFT_CENTER,
        display_text(text, 40),
        FontId::proportional(12.5),
        theme::fg(),
    );
    (response, rect)
}

/// Accept a session dragged onto this folder (`None` is the top level).
fn drop_target(
    ui: &Ui,
    response: &Response,
    rect: Rect,
    folder: Option<&str>,
    actions: &mut Vec<Action>,
) {
    if response.dnd_hover_payload::<u64>().is_some() {
        ui.painter().rect_stroke(
            rect,
            CornerRadius::same(6),
            Stroke::new(1.5_f32, theme::accent()),
            StrokeKind::Inside,
        );
    }
    if let Some(id) = response.dnd_release_payload::<u64>() {
        actions.push(Action::MoveToFolder(*id, folder.map(str::to_owned)));
    }
}

fn level(
    ui: &mut Ui,
    tree: &Tree<'_>,
    parent: Option<&str>,
    depth: usize,
    actions: &mut Vec<Action>,
) {
    let mut folders: Vec<&String> = tree
        .folders
        .iter()
        .filter(|f| folder_parent(f) == parent)
        .collect();
    folders.sort_by_key(|f| f.to_lowercase());
    for folder in folders {
        // A search hides the folders without a match.
        if tree.searching
            && !tree.profiles.iter().any(|p| {
                p.group
                    .as_deref()
                    .is_some_and(|g| folder_contains(folder, g))
            })
        {
            continue;
        }
        let open = tree.searching || !tree.collapsed.contains(folder);
        let icon = if open {
            icons::FOLDER_OPEN
        } else {
            icons::FOLDER
        };
        let id = Id::new(("ferrox_folder", folder));
        let name = folder_name(folder);
        let (response, rect) = row(ui, id, depth, icon, theme::yellow(), name, false);
        drop_target(ui, &response, rect, Some(folder), actions);
        if response.clicked() {
            actions.push(Action::ToggleGroup(folder.clone()));
        }
        response.context_menu(|ui| {
            if ui
                .button("Открыть все сессии")
                .on_hover_text("Уже открытые пропускаются, оборвавшиеся переподключаются")
                .clicked()
            {
                actions.push(Action::OpenFolder(folder.clone()));
                ui.close_menu();
            }
            if ui.button("Новая сессия здесь").clicked() {
                actions.push(Action::NewSessionIn(folder.clone()));
                ui.close_menu();
            }
            let choices = [
                (
                    "Новая папка внутри…",
                    DialogKind::New {
                        parent: Some(folder.clone()),
                    },
                    "",
                ),
                (
                    "Переименовать…",
                    DialogKind::Rename {
                        folder: folder.clone(),
                    },
                    name,
                ),
                (
                    "Удалить папку…",
                    DialogKind::Delete {
                        folder: folder.clone(),
                    },
                    "",
                ),
            ];
            for (label, kind, initial) in choices {
                if ui.button(label).clicked() {
                    actions.push(Action::Folder(FolderDialog::new(kind, initial)));
                    ui.close_menu();
                }
            }
        });
        if open {
            level(ui, tree, Some(folder), depth + 1, actions);
        }
    }
    let mut profiles: Vec<&&Profile> = tree
        .profiles
        .iter()
        .filter(|p| p.group.as_deref() == parent)
        .collect();
    profiles.sort_by_key(|p| p.name.to_lowercase());
    for profile in profiles {
        profile_row(ui, tree, profile, depth, actions);
    }
}

fn profile_row(
    ui: &mut Ui,
    tree: &Tree<'_>,
    profile: &Profile,
    depth: usize,
    actions: &mut Vec<Action>,
) {
    let (icon, tint) = match &profile.connection {
        Connection::Ssh { .. } => (icons::TERMINAL_WINDOW, theme::cyan()),
        Connection::Local { .. } => (icons::TERMINAL, theme::green()),
        Connection::Desktop(_) => (icons::DESKTOP, theme::orange()),
        Connection::Serial(_) => (icons::PLUGS, theme::pink()),
        Connection::Telnet { .. } => (icons::GLOBE, theme::red()),
        Connection::Ftp(_) => (icons::FILES, theme::yellow()),
    };
    let id = Id::new(("ferrox_profile", profile.id));
    let selected = tree.active == Some(profile.id);
    let (response, rect) = row(ui, id, depth, icon, tint, &profile.name, selected);
    response.dnd_set_drag_payload(profile.id);
    if let Some(badge) = profile.environment.badge() {
        ui.painter().text(
            rect.right_center() - Vec2::new(8.0, 0.0),
            Align2::RIGHT_CENTER,
            badge,
            FontId::proportional(9.5),
            super::env_ui::color(profile.environment),
        );
    }
    // Dropping onto a session means "into its folder".
    drop_target(ui, &response, rect, profile.group.as_deref(), actions);
    if response.dragged() {
        if let Some(pointer) = ui.ctx().pointer_interact_pos() {
            ui.ctx()
                .layer_painter(egui::LayerId::new(egui::Order::Tooltip, id))
                .text(
                    pointer + Vec2::new(14.0, 8.0),
                    Align2::LEFT_TOP,
                    display_text(&profile.name, 40),
                    FontId::proportional(12.5),
                    theme::fg(),
                );
        }
    }
    if response.clicked() {
        actions.push(Action::OpenProfile(profile.id));
    }
    response.context_menu(|ui| {
        if ui.button("Подключиться").clicked() {
            actions.push(Action::OpenProfile(profile.id));
            ui.close_menu();
        }
        if ui.button("Подключиться с другим паролем").clicked() {
            actions.push(Action::ConnectAsking(profile.id));
            ui.close_menu();
        }
        if ui.button("Изменить…").clicked() {
            actions.push(Action::EditProfile(profile.id));
            ui.close_menu();
        }
        if matches!(profile.connection, Connection::Ssh { .. })
            && ui.button("Настроить вход по ключу…").clicked()
        {
            actions.push(Action::SetupKey(profile.id));
            ui.close_menu();
        }
        ui.menu_button("Переместить в", |ui| {
            let targets = std::iter::once(None).chain(tree.folders.iter().map(Some));
            for target in targets {
                let label = target.map_or("(в корень)".to_owned(), |f| display_text(f, 60));
                let here = profile.group.as_ref() == target;
                if ui.add_enabled(!here, egui::Button::new(label)).clicked() {
                    actions.push(Action::MoveToFolder(profile.id, target.cloned()));
                    ui.close_menu();
                }
            }
        });
        if ui.button("Удалить…").clicked() {
            actions.push(Action::DeleteProfile(profile.id));
            ui.close_menu();
        }
    });
    response.on_hover_text(format!(
        "{}\n{}",
        display_text(&profile.name, 160),
        display_text(&profile_subtitle(profile), 160)
    ));
}

/// The editor's folder field with the list of existing folders.
pub(super) fn folder_field(ui: &mut Ui, value: &mut String, folders: &[String]) {
    ui.horizontal(|ui| {
        ui.add(
            TextEdit::singleline(value)
                .hint_text("Серверы / Дом")
                .desired_width(ui.available_width() - 110.0)
                .margin(Margin::symmetric(10, 7)),
        );
        ComboBox::from_id_salt("ferrox_folder_pick")
            .selected_text("Выбрать")
            .width(90.0)
            .show_ui(ui, |ui| {
                if ui
                    .selectable_label(value.is_empty(), "(без папки)")
                    .clicked()
                {
                    value.clear();
                }
                for folder in folders {
                    if ui
                        .selectable_label(value == folder, display_text(folder, 60))
                        .clicked()
                    {
                        value.clone_from(folder);
                    }
                }
            });
    });
}

impl FerroxApp {
    pub(super) fn session_tree(&mut self, ui: &mut Ui, actions: &mut Vec<Action>) {
        let query = self.sidebar_search.trim().to_lowercase();
        let tree = Tree {
            folders: self.repo.folders(),
            profiles: self
                .repo
                .sessions()
                .iter()
                .filter(|p| {
                    query.is_empty()
                        || format!(
                            "{} {} {}",
                            p.name,
                            p.group.as_deref().unwrap_or(""),
                            profile_subtitle(p)
                        )
                        .to_lowercase()
                        .contains(&query)
                })
                .collect(),
            collapsed: &self.collapsed_groups,
            searching: !query.is_empty(),
            active: self.tabs.get(self.active_tab).and_then(|t| t.profile_id),
        };
        ui.horizontal(|ui| {
            let session = theme::icon_label(icons::PLUS, theme::accent(), "Сессия");
            if ui.button(session).clicked() {
                actions.push(Action::NewSession);
            }
            let folder = theme::icon_label(icons::FOLDER_PLUS, theme::yellow(), "Папка");
            if ui.button(folder).clicked() {
                let kind = DialogKind::New { parent: None };
                actions.push(Action::Folder(FolderDialog::new(kind, "")));
            }
        });
        ui.add_space(3.0);
        ScrollArea::vertical()
            .id_salt("ferrox_profiles")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 1.0;
                let (root, rect) = row(
                    ui,
                    Id::new("ferrox_folder_root"),
                    0,
                    icons::HARD_DRIVES,
                    theme::accent(),
                    "Мои сессии",
                    false,
                );
                drop_target(ui, &root, rect, None, actions);
                level(ui, &tree, None, 1, actions);
                if tree.profiles.is_empty() {
                    ui.add_space(12.0);
                    let text = if tree.searching {
                        "По вашему запросу ничего не найдено."
                    } else {
                        "Сохранённых сессий пока нет."
                    };
                    ui.add(Label::new(RichText::new(text).size(12.0).color(theme::muted())).wrap());
                }
            });
    }

    fn folder_apply(&mut self, dialog: &FolderDialog) -> Result<(), String> {
        match &dialog.kind {
            DialogKind::New { parent } => {
                self.repo.add_folder(parent.as_deref(), &dialog.name)?;
                if let Some(parent) = parent {
                    self.collapsed_groups.remove(parent);
                }
            }
            DialogKind::Rename { folder } => {
                self.repo.rename_folder(folder, &dialog.name)?;
            }
            DialogKind::Delete { folder } => self.repo.delete_folder(folder)?,
        }
        Ok(())
    }

    pub(super) fn folder_modal(&mut self, ctx: &Context, mut dialog: FolderDialog) {
        let mut submit = false;
        let mut cancel = false;
        let response = Modal::new(Id::new("ferrox_folder_dialog"))
            .backdrop_color(Color32::from_black_alpha(160))
            .frame(dialog_frame())
            .show(ctx, |ui| {
                ui.set_width(400.0);
                let (title, action) = match dialog.kind {
                    DialogKind::New { .. } => ("Новая папка", "Создать"),
                    DialogKind::Rename { .. } => ("Переименовать папку", "Переименовать"),
                    DialogKind::Delete { .. } => ("Удалить папку?", "Удалить"),
                };
                ui.label(RichText::new(title).size(19.0).color(theme::fg()));
                let delete = matches!(dialog.kind, DialogKind::Delete { .. });
                if let DialogKind::Delete { folder } = &dialog.kind {
                    let note = format!(
                        "«{}»: сессии и вложенные папки переместятся на уровень выше, ничего не пропадёт.",
                        display_text(folder, 80)
                    );
                    ui.add(Label::new(RichText::new(note).color(theme::muted())).wrap());
                } else {
                    field_label(ui, "Имя папки");
                    let edit = ui.add(
                        TextEdit::singleline(&mut dialog.name)
                            .desired_width(f32::INFINITY)
                            .margin(Margin::symmetric(10, 7)),
                    );
                    submit |= edit.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                    if std::mem::take(&mut dialog.focus) {
                        edit.request_focus();
                    }
                }
                if let Some(error) = &dialog.error {
                    ui.add(Label::new(RichText::new(error).color(theme::red())).wrap());
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    let clicked = if delete {
                        theme::danger_button(ui, action).clicked()
                    } else {
                        theme::primary_button(ui, action).clicked()
                    };
                    submit |= clicked;
                    cancel = theme::secondary_button(ui, "Отмена").clicked();
                });
            });
        if submit {
            if let Err(err) = self.folder_apply(&dialog) {
                dialog.error = Some(err);
                dialog.focus = true;
                self.modal = ModalState::Folder(dialog);
            }
        } else if !(cancel || response.should_close()) {
            self.modal = ModalState::Folder(dialog);
        }
    }
}
