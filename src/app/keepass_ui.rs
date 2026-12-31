//! "Take the password from KeePassXC" in the login dialog.

use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::thread;

use eframe::egui::{Context, RichText, Ui};
use zeroize::Zeroizing;

use super::{secrets_ui, CredentialsState};
use crate::keepass::{self, Entry};
use crate::sanitize::display_text;
use crate::session::{AuthMethod, Connection, Profile};
use crate::theme;

/// `(url, login)` of one server.
type Lookup = Option<(String, String)>;
type Found = Option<Result<Vec<Entry>, String>>;

/// What KeePassXC has been asked for and what it returned. Secrets kept here
/// are never put into a text field, so "show input" cannot reveal them.
#[derive(Default)]
pub(super) struct External {
    main: Option<Zeroizing<String>>,
    jump: Option<Zeroizing<String>>,
    waiting: Option<Receiver<(Found, Found)>>,
    error: Option<String>,
    /// Several entries fit; the user picks one.
    choices: Vec<Entry>,
    /// Ask KeePassXC without a click next time.
    pub(super) always: bool,
}

impl External {
    pub(super) fn new(always: bool) -> Self {
        Self {
            always,
            ..Self::default()
        }
    }
}

fn url(scheme: &str, host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("{scheme}://[{host}]:{port}")
    } else {
        format!("{scheme}://{host}:{port}")
    }
}

/// `(url, login)` of the server and of the jump host, where a secret is used.
fn wanted(profile: &Profile) -> (Lookup, Lookup) {
    let main = match &profile.connection {
        Connection::Ssh {
            host,
            port,
            username,
            auth,
        } if *auth != AuthMethod::Agent => Some((url("ssh", host, *port), username.clone())),
        Connection::Ftp(ftp) if !ftp.is_anonymous() => {
            Some((url("ftp", &ftp.host, ftp.port), ftp.username.clone()))
        }
        _ => None,
    };
    let jump = profile
        .jump
        .as_ref()
        .filter(|hop| hop.auth != AuthMethod::Agent)
        .map(|hop| (url("ssh", &hop.host, hop.port), hop.username.clone()));
    (main, jump)
}

impl CredentialsState {
    pub(super) fn keepass_applies(&self) -> bool {
        let (main, jump) = wanted(&self.profile);
        main.is_some() || jump.is_some()
    }

    pub(super) fn ask_keepass(&mut self, ctx: &Context, store: std::path::PathBuf) {
        let (main, jump) = wanted(&self.profile);
        let (tx, rx) = channel();
        let ctx = ctx.clone();
        thread::spawn(move || {
            let ask =
                |wanted: Lookup| wanted.map(|(url, login)| keepass::logins(&store, &url, &login));
            let main = ask(main);
            // One refusal is enough; do not open a second dialog after it.
            let jump = if matches!(main, Some(Err(_))) {
                None
            } else {
                ask(jump)
            };
            let _ = tx.send((main, jump));
            ctx.request_repaint();
        });
        self.external.waiting = Some(rx);
        self.external.error = None;
        self.external.choices.clear();
    }

    /// Returns `true` when everything arrived and the login can start.
    pub(super) fn poll_keepass(&mut self) -> bool {
        let Some(rx) = &self.external.waiting else {
            return false;
        };
        let (main, jump) = match rx.try_recv() {
            Ok(found) => found,
            Err(TryRecvError::Empty) => return false,
            Err(TryRecvError::Disconnected) => {
                self.external.waiting = None;
                return false;
            }
        };
        self.external.waiting = None;
        match jump {
            Some(Ok(mut entries)) => {
                if entries.len() == 1 {
                    self.external.jump = entries.pop().map(|e| e.password);
                } else {
                    self.external.error = Some(
                        "Для промежуточного сервера несколько записей: введите пароль вручную."
                            .into(),
                    );
                }
            }
            Some(Err(error)) => self.external.error = Some(error),
            None => {}
        }
        match main {
            Some(Ok(mut entries)) => {
                if entries.len() == 1 {
                    self.external.main = entries.pop().map(|e| e.password);
                } else {
                    self.external.choices = entries;
                }
            }
            Some(Err(error)) => self.external.error = Some(error),
            None => {}
        }
        self.external.error.is_none() && self.external.choices.is_empty()
    }

    /// Put the fetched secrets where the login reads them. They already live
    /// in KeePassXC, so they are not copied into the FerroX vault. Returns
    /// whether any was used.
    pub(super) fn apply_keepass(&mut self) -> bool {
        let mut used = false;
        if let Some(secret) = self.external.main.take() {
            let field = match &self.profile.connection {
                Connection::Ssh {
                    auth: AuthMethod::Password,
                    ..
                }
                | Connection::Ftp(_) => &mut self.password,
                _ => &mut self.passphrase,
            };
            if field.is_empty() {
                field.push_str(&secret);
                self.keyring.forget_target(false);
                used = true;
            }
        }
        if let Some(secret) = self.external.jump.take() {
            if self.jump_secret.is_empty() {
                self.jump_secret.push_str(&secret);
                self.keyring.forget_target(true);
                used = true;
            }
        }
        used
    }
}

pub(super) fn secret_targets(profile: &Profile) -> Vec<String> {
    let (main, jump) = secrets_ui::targets(profile);
    main.into_iter().chain(jump).collect()
}

/// The KeePassXC controls of the login dialog. Returns `(ask, submit)`.
pub(super) fn keepass_row(ui: &mut Ui, credentials: &mut CredentialsState) -> (bool, bool) {
    let (mut ask, mut submit) = (false, false);
    if !credentials.keepass_applies() || !keepass::available() {
        return (ask, submit);
    }
    ui.add_space(4.0);
    if credentials.external.waiting.is_some() {
        ui.horizontal(|ui| {
            ui.spinner();
            ui.label(
                RichText::new("Жду KeePassXC: разрешите доступ в его окне.")
                    .size(12.0)
                    .color(theme::muted()),
            );
        });
        return (ask, submit);
    }
    ui.horizontal(|ui| {
        ask = theme::secondary_button(ui, "Взять из KeePassXC").clicked();
        ui.checkbox(
            &mut credentials.external.always,
            RichText::new("всегда для этой сессии").size(11.5),
        );
    });
    if let Some(error) = &credentials.external.error {
        ui.label(RichText::new(error).size(12.0).color(theme::orange()));
    }
    let mut chosen = None;
    if !credentials.external.choices.is_empty() {
        ui.label(
            RichText::new("Подходит несколько записей:")
                .size(12.0)
                .color(theme::muted()),
        );
        for (index, entry) in credentials.external.choices.iter().take(8).enumerate() {
            let text = format!(
                "{} — {}",
                display_text(&entry.name, 40),
                display_text(&entry.login, 40)
            );
            if theme::secondary_button(ui, &text).clicked() {
                chosen = Some(index);
            }
        }
    }
    if let Some(index) = chosen {
        credentials.external.main = Some(credentials.external.choices.swap_remove(index).password);
        credentials.external.choices.clear();
        submit = true;
    }
    (ask, submit)
}
