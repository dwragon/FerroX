//! "Remember password" in the sign-in dialog. Passwords go to the FerroX vault,
//! or to the system keyring while there is no vault. A saved password is never
//! put into a text field: it is added when the dialog is submitted.
//! All keyring calls run on their own threads: it may ask to be unlocked.

use std::sync::mpsc::{channel, Receiver};
use std::thread;

use eframe::egui::{Context, RichText, Ui};
use zeroize::Zeroizing;

use super::{keepass_ui, CredentialsState, FerroxApp, ModalState};
use crate::backend::WorkerEvent;
use crate::secrets;
use crate::session::{AuthMethod, Connection, Profile};
use crate::theme;

type Saved = Option<Zeroizing<String>>;

/// Store `secret`, or forget the entry when it is `None`.
pub(super) struct Change {
    target: String,
    secret: Saved,
    /// Goes to the FerroX vault and not to the system keyring.
    vault: bool,
}

/// Keyring side of the sign-in dialog.
#[derive(Default)]
pub(super) struct Keyring {
    /// Keyring entries of the server and of the jump host.
    target: Option<String>,
    jump_target: Option<String>,
    loading: Option<Receiver<(Saved, Saved)>>,
    found: Option<(Saved, Saved)>,
    available: bool,
    /// The unlocked vault is the store of this dialog.
    pub(super) vault: bool,
    /// The vault exists but its master password was not entered.
    pub(super) locked: bool,
    remember: bool,
    had_saved: (bool, bool),
}

pub(super) fn targets(profile: &Profile) -> (Option<String>, Option<String>) {
    let main = match &profile.connection {
        Connection::Ssh {
            host,
            port,
            username,
            auth,
        } => secrets::target(auth, username, host, *port),
        Connection::Ftp(ftp) if !ftp.is_anonymous() => {
            secrets::target(&AuthMethod::Password, &ftp.username, &ftp.host, ftp.port)
        }
        Connection::Local { .. }
        | Connection::Desktop(_)
        | Connection::Serial(_)
        | Connection::Telnet { .. }
        | Connection::Ftp(_) => None,
    };
    let jump = profile
        .jump
        .as_ref()
        .and_then(|hop| secrets::target(&hop.auth, &hop.username, &hop.host, hop.port));
    (main, jump)
}

impl Keyring {
    /// Leave this secret out of what is saved after the login.
    pub(super) fn forget_target(&mut self, jump: bool) {
        if jump {
            self.jump_target = None;
        } else {
            self.target = None;
        }
    }

    /// What to do once the login with these secrets has succeeded.
    pub(super) fn changes(&self, secret: Option<&str>, jump_secret: &str) -> Vec<Change> {
        let mut changes = Vec::new();
        for (target, value, had) in [
            (&self.target, secret.unwrap_or(""), self.had_saved.0),
            (&self.jump_target, jump_secret, self.had_saved.1),
        ] {
            let Some(target) = target.clone().filter(|_| self.available) else {
                continue;
            };
            // The vault also remembers that a key needs no passphrase.
            let keep = !value.is_empty() || (self.vault && target.starts_with("key:"));
            let secret = (self.remember && keep).then(|| Zeroizing::new(value.to_owned()));
            if secret.is_some() || (had && !self.remember) {
                changes.push(Change {
                    target,
                    secret,
                    vault: self.vault,
                });
            }
        }
        changes
    }
}

impl CredentialsState {
    /// Collect what the keyring thread has found.
    pub(super) fn poll_keyring(&mut self) {
        let Some(receiver) = &self.keyring.loading else {
            return;
        };
        let Ok((main, jump)) = receiver.try_recv() else {
            return;
        };
        self.keyring.loading = None;
        self.keyring.had_saved = (main.is_some(), jump.is_some());
        self.keyring.remember |= main.is_some() || jump.is_some();
        self.keyring.found = Some((main, jump));
    }

    /// Whether a saved secret stands in for the empty server (or jump) field.
    pub(super) fn has_saved(&self, jump: bool) -> bool {
        self.keyring
            .found
            .as_ref()
            .is_some_and(|(a, b)| if jump { b.is_some() } else { a.is_some() })
    }

    /// On submit: use the saved secrets where nothing was typed.
    pub(super) fn apply_saved(&mut self) {
        let Some((main, jump)) = &self.keyring.found else {
            return;
        };
        if let Some(secret) = main {
            let field = match &self.profile.connection {
                Connection::Ssh {
                    auth: AuthMethod::Password,
                    ..
                }
                | Connection::Ftp(_) => &mut self.password,
                _ => &mut self.passphrase,
            };
            if field.is_empty() {
                field.push_str(secret);
            }
        }
        if let Some(secret) = jump {
            if self.jump_secret.is_empty() {
                self.jump_secret.push_str(secret);
            }
        }
    }

    /// Every secret this connection needs is in the unlocked vault.
    fn complete(&self) -> bool {
        let keyring = &self.keyring;
        keyring.vault
            && (keyring.target.is_some() || keyring.jump_target.is_some())
            && (keyring.target.is_none() || self.has_saved(false))
            && (keyring.jump_target.is_none() || self.has_saved(true))
    }

    fn vault_targets(&self) -> Vec<String> {
        if !self.keyring.vault {
            return Vec::new();
        }
        let keyring = &self.keyring;
        keyring
            .target
            .iter()
            .chain(&keyring.jump_target)
            .cloned()
            .collect()
    }
}

pub(super) fn remember_row(ui: &mut Ui, keyring: &mut Keyring) {
    if keyring.locked {
        ui.label(
            RichText::new("Хранилище паролей заблокировано.")
                .size(11.0)
                .color(theme::orange()),
        );
    }
    if !keyring.available {
        return;
    }
    let label = if keyring.vault {
        "Запомнить в хранилище FerroX"
    } else {
        "Запомнить в связке ключей системы"
    };
    ui.checkbox(&mut keyring.remember, RichText::new(label).size(11.5))
        .on_hover_text("Сохраняется после успешного входа. Снятая галочка удаляет сохранённое.");
    if keyring.loading.is_some() {
        ui.label(
            RichText::new("Читаю связку ключей…")
                .size(11.0)
                .color(theme::faint()),
        );
    } else if keyring
        .found
        .as_ref()
        .is_some_and(|(a, b)| a.is_some() || b.is_some())
    {
        ui.label(
            RichText::new("Пароль сохранён: пустое поле — войти с ним, новый ввод заменит его.")
                .size(11.0)
                .color(theme::green()),
        );
    }
}

impl FerroxApp {
    pub(super) fn load_secrets(&mut self, ctx: &Context, profile: &Profile) -> Keyring {
        let (target, jump_target) = targets(profile);
        let wanted = target.is_some() || jump_target.is_some();
        let locked = self.vault.is_none() && self.vault_path.exists();
        let vault = self.vault.is_some() && wanted;
        let mut keyring = Keyring {
            available: vault || (!locked && self.keyring && wanted),
            vault,
            locked: locked && wanted,
            target,
            jump_target,
            ..Keyring::default()
        };
        if let Some(store) = self.vault.as_ref().filter(|_| vault) {
            let find = |t: &Option<String>| t.as_ref().and_then(|t| store.get(t));
            let (main, jump) = (find(&keyring.target), find(&keyring.jump_target));
            keyring.had_saved = (main.is_some(), jump.is_some());
            keyring.remember = true;
            keyring.found = Some((main, jump));
        } else if keyring.available {
            let (tx, rx) = channel();
            let wanted = (keyring.target.clone(), keyring.jump_target.clone());
            let ctx = ctx.clone();
            thread::spawn(move || {
                let find = |t: Option<String>| t.and_then(|t| secrets::lookup(&t));
                let _ = tx.send((find(wanted.0), find(wanted.1)));
                ctx.request_repaint();
            });
            keyring.loading = Some(rx);
        }
        keyring
    }

    /// Connect at once when the vault has everything, otherwise ask.
    pub(super) fn ask_credentials(
        &mut self,
        ctx: &Context,
        profile: &Profile,
        keyring: Keyring,
        now: f64,
    ) {
        let mut credentials = CredentialsState {
            external: keepass_ui::External::new(profile.keepass),
            keyring,
            profile: profile.clone(),
            password: String::new(),
            passphrase: String::new(),
            jump_secret: String::new(),
            show_secret: false,
        };
        let rejected = credentials
            .vault_targets()
            .iter()
            .any(|t| self.ask_again.contains(t));
        let failed_before = keepass_ui::secret_targets(profile)
            .iter()
            .any(|t| self.ask_again.contains(t));
        if profile.keepass && !failed_before && crate::keepass::available() {
            credentials.ask_keepass(ctx, self.keepass_path());
            self.modal = ModalState::Credentials(credentials);
        } else if credentials.complete() && !rejected {
            self.submit_credentials(ctx, credentials, now);
        } else {
            self.modal = ModalState::Credentials(credentials);
        }
    }

    pub(super) fn keepass_path(&self) -> std::path::PathBuf {
        self.vault_path.with_file_name("keepass.toml")
    }

    fn remember_keepass_choice(&mut self, credentials: &CredentialsState) {
        let always = credentials.external.always;
        let Some(mut saved) = self.repo.get(credentials.profile.id).cloned() else {
            return;
        };
        if saved.keepass != always {
            saved.keepass = always;
            if let Err(error) = self.repo.update(saved) {
                tracing::warn!(%error, "cannot save the KeePassXC choice");
            }
        }
    }

    /// Ask for the password next time, even though one is saved.
    pub(super) fn ask_next_time(&mut self, profile: &Profile) {
        let (a, b) = targets(profile);
        self.ask_again.extend(a.into_iter().chain(b));
    }

    pub(super) fn submit_credentials(
        &mut self,
        ctx: &Context,
        mut credentials: CredentialsState,
        now: f64,
    ) {
        let from_keepass = credentials.apply_keepass();
        self.remember_keepass_choice(&credentials);
        credentials.apply_saved();
        let mut used = credentials.vault_targets();
        if from_keepass {
            used.extend(keepass_ui::secret_targets(&credentials.profile));
        }
        let id = self.next_tab_id;
        match credentials.profile.connection {
            Connection::Desktop(_) => self.submit_desktop(ctx, credentials, now),
            Connection::Ftp(_) => self.submit_ftp(ctx, credentials, now),
            _ => self.submit_ssh(ctx, credentials, now),
        }
        if let Some(tab) = self.tabs.iter_mut().find(|tab| tab.id == id) {
            tab.used_secrets = used;
        }
    }

    /// A login with stored passwords that failed must ask next time, or the
    /// same wrong password would be sent again and again.
    pub(super) fn watch_logins(&mut self) {
        for tab in &mut self.tabs {
            if tab.used_secrets.is_empty() {
                continue;
            }
            let Ok(term) = tab.terminal.lock() else {
                continue;
            };
            if !term.status().is_terminal() {
                continue;
            }
            // A retry that found the network still down says nothing about
            // the password.
            let refused = tab.retries == 0 || term.visible_text().contains("Permission denied");
            drop(term);
            let used = std::mem::take(&mut tab.used_secrets);
            if refused {
                self.ask_again.extend(used);
            }
        }
    }

    /// The login of this tab succeeded: apply what the dialog asked for.
    pub(super) fn save_secrets(&mut self, ctx: &Context, tab_id: u64) {
        let Some(tab) = self.tabs.iter_mut().find(|tab| tab.id == tab_id) else {
            return;
        };
        tab.logged_in = true;
        tab.retries = 0;
        for target in std::mem::take(&mut tab.used_secrets) {
            self.ask_again.remove(&target);
        }
        let (vault, changes): (Vec<Change>, Vec<Change>) = std::mem::take(&mut tab.secrets)
            .into_iter()
            .partition(|change| change.vault);
        let mut failure = None;
        if let Some(store) = &mut self.vault {
            for change in vault {
                let secret = change.secret.as_ref().map(|s| s.as_str());
                // A login that worked is the proof that the entry is good.
                self.ask_again.remove(&change.target);
                if let Err(err) = store.set(&change.target, secret) {
                    failure = Some(err);
                }
            }
        }
        if let Some(err) = failure {
            let _ = self.events_tx.send(WorkerEvent::Keyring(err));
        }
        if changes.is_empty() {
            return;
        }
        let events = self.events_tx.clone();
        let ctx = ctx.clone();
        thread::spawn(move || {
            for change in changes {
                let result = match &change.secret {
                    Some(secret) => secrets::store(&change.target, secret),
                    None => secrets::clear(Some(&change.target)),
                };
                if let Err(err) = result {
                    let _ = events.send(WorkerEvent::Keyring(err));
                    ctx.request_repaint();
                }
            }
        });
    }

    /// `None` in the list forgets every FerroX entry.
    pub(super) fn forget_secrets(&mut self, ctx: &Context, targets: Vec<Option<String>>) {
        if let Some(store) = &mut self.vault {
            let result = targets.iter().try_for_each(|target| match target {
                Some(target) if store.contains(target) => store.set(target, None),
                Some(_) => Ok(()),
                None => store.clear(),
            });
            if let Err(err) = result {
                let _ = self.events_tx.send(WorkerEvent::Keyring(err));
            }
        }
        if !self.keyring || targets.is_empty() {
            return;
        }
        let events = self.events_tx.clone();
        let ctx = ctx.clone();
        thread::spawn(move || {
            for target in targets {
                if let Err(err) = secrets::clear(target.as_deref()) {
                    let _ = events.send(WorkerEvent::Keyring(err));
                    ctx.request_repaint();
                }
            }
        });
    }

    /// Before a profile is deleted: drop its secrets unless another one uses
    /// the same server.
    pub(super) fn forget_profile_secrets(&mut self, ctx: &Context, id: u64) {
        let Some(profile) = self.repo.get(id) else {
            return;
        };
        let used: Vec<String> = self
            .repo
            .sessions()
            .iter()
            .filter(|other| other.id != id)
            .flat_map(|other| {
                let (a, b) = targets(other);
                a.into_iter().chain(b)
            })
            .collect();
        let (a, b) = targets(profile);
        let unused = a
            .into_iter()
            .chain(b)
            .filter(|target| !used.contains(target))
            .map(Some)
            .collect();
        self.forget_secrets(ctx, unused);
    }
}
