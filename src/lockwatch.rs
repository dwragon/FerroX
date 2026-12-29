//! Watches for the screen being locked and for the computer having slept, so
//! that the password vault can close itself. The lock state is asked from
//! systemd-logind through `loginctl`; GNOME and KDE report it there.

use std::ffi::OsString;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::thread;
use std::time::{Duration, SystemTime};

const TICK: Duration = Duration::from_secs(5);
/// A tick that took this much longer than it should means the machine slept.
const SLEPT: Duration = Duration::from_secs(60);

fn tool() -> OsString {
    std::env::var_os("FERROX_LOGINCTL")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| OsString::from("loginctl"))
}

fn loginctl(args: &[&str]) -> Option<String> {
    let output = Command::new(tool())
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn session_id() -> Option<String> {
    let own = std::env::var("XDG_SESSION_ID").ok();
    own.or_else(|| {
        // Started by a user service: ask for the graphical session instead.
        use std::os::unix::fs::MetadataExt;
        let uid = std::fs::metadata("/proc/self").ok()?.uid().to_string();
        loginctl(&["show-user", &uid, "--property=Display", "--value"])
    })
    .filter(|id| !id.is_empty() && id.chars().all(|c| c.is_ascii_alphanumeric()))
}

fn screen_locked(session: &str) -> bool {
    loginctl(&["show-session", session, "--property=LockedHint", "--value"])
        .is_some_and(|answer| answer == "yes")
}

/// Keeps the watcher thread alive; dropping it ends the thread.
pub struct LockWatch {
    locked: Arc<AtomicBool>,
}

impl LockWatch {
    /// `wake` runs every tick, so that idle time is noticed as well.
    pub fn start(wake: impl Fn() + Send + 'static) -> Self {
        let locked = Arc::new(AtomicBool::new(false));
        let flag: Weak<AtomicBool> = Arc::downgrade(&locked);
        thread::spawn(move || {
            let session = session_id();
            loop {
                let before = SystemTime::now();
                thread::sleep(TICK);
                let slept = before.elapsed().is_ok_and(|took| took > TICK + SLEPT);
                let screen = session.as_deref().is_some_and(screen_locked);
                let Some(flag) = flag.upgrade() else {
                    break;
                };
                if slept || screen {
                    flag.store(true, Ordering::Relaxed);
                }
                drop(flag);
                wake();
            }
        });
        Self { locked }
    }

    /// Whether the screen was locked or the machine slept since the last call.
    pub fn take(&self) -> bool {
        self.locked.swap(false, Ordering::Relaxed)
    }
}
