//! Messages shared by the GUI thread and session workers.

use tokio::sync::{mpsc, oneshot};

use crate::monitor::Stats;
use crate::sftp::SftpEvent;

#[derive(Debug)]
pub enum BackendCommand {
    Input(Vec<u8>),
    Resize {
        rows: u16,
        cols: u16,
    },
    Close,
    /// Control lines of a serial port; other sessions ignore them.
    Dtr(bool),
    Rts(bool),
    Break,
}

pub type CommandSender = mpsc::UnboundedSender<BackendCommand>;
pub type CommandReceiver = mpsc::UnboundedReceiver<BackendCommand>;
pub type EventSender = mpsc::UnboundedSender<WorkerEvent>;
pub type EventReceiver = mpsc::UnboundedReceiver<WorkerEvent>;

#[derive(Debug)]
pub enum WorkerEvent {
    /// The ControlMaster socket accepts commands (used for tunnels).
    ControlReady {
        tab_id: u64,
        socket: std::path::PathBuf,
    },
    /// The SSH gateway of a remote desktop accepted the login.
    GatewayReady {
        tab_id: u64,
    },
    /// A tunnel was added or removed, or the attempt failed.
    Tunnel {
        tab_id: u64,
        id: u64,
        add: bool,
        result: Result<(), String>,
    },
    /// Whether a post-quantum key can be offered for a profile.
    PqSupport {
        profile_id: u64,
        support: crate::ssh::keys::PqSupport,
    },
    /// Key login was set up for a profile, or not.
    KeySetup {
        profile_id: u64,
        path: String,
        passphrase: zeroize::Zeroizing<String>,
        result: Result<(), String>,
    },
    /// The "internet through my PC" port was published on the server, or not.
    Share {
        tab_id: u64,
        ticket: u64,
        local_port: u16,
        result: Result<u16, String>,
    },
    /// First contact with an unknown host. The SSH handshake pauses until the
    /// GUI sends a decision through `reply`.
    HostKeyPrompt {
        tab_id: u64,
        host: String,
        port: u16,
        /// Jump host through which the key was obtained.
        via: Option<String>,
        keys: Vec<HostKeyCandidate>,
        reply: oneshot::Sender<bool>,
    },
    /// The keyring could not store or remove a password.
    Keyring(String),
    /// A sample from the server monitor, or why it stopped.
    Monitor {
        tab_id: u64,
        generation: u64,
        update: Result<Stats, String>,
    },
    Sftp {
        tab_id: u64,
        event: SftpEvent,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostKeyCandidate {
    pub algorithm: String,
    pub fingerprint: String,
    pub bits: String,
}

pub fn command_channel() -> (CommandSender, CommandReceiver) {
    mpsc::unbounded_channel()
}

pub fn event_channel() -> (EventSender, EventReceiver) {
    mpsc::unbounded_channel()
}
