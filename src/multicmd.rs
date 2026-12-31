//! One command on several servers, over the ControlMaster of their open tabs.
//!
//! Security properties:
//! * No new authentication, and no fallback to a direct connection.
//! * No terminal and no stdin: a command that asks for something fails.
//! * Output is size-limited and the run is time-limited.
//! * The answer is untrusted; the window draws it with hidden characters
//!   written out.

use std::ffi::OsString;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

pub const TIMEOUT: Duration = Duration::from_secs(30);
const MAX_OUTPUT: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Exit(i32),
    TimedOut,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    pub status: Status,
    /// stdout, then stderr.
    pub output: String,
    pub truncated: bool,
}

fn args(socket: &Path, command: &str) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec!["-F".into(), "none".into(), "-S".into()];
    args.push(socket.as_os_str().to_owned());
    for option in [
        "BatchMode=yes",
        "ControlMaster=no",
        "ProxyCommand=false",
        "LogLevel=ERROR",
    ] {
        args.push("-o".into());
        args.push(option.into());
    }
    // The destination is not used while the master lives; `--` keeps a command
    // that starts with a dash from being read as an option.
    args.extend(["-T", "ferrox-mux.invalid", "--"].map(OsString::from));
    args.push(command.into());
    args
}

/// Keeps the first `MAX_OUTPUT` bytes and drains the rest.
fn collect(mut source: impl Read + Send + 'static) -> thread::JoinHandle<(Vec<u8>, bool)> {
    thread::spawn(move || {
        let (mut kept, mut truncated) = (Vec::new(), false);
        let mut chunk = [0u8; 4096];
        while let Ok(read @ 1..) = source.read(&mut chunk) {
            let room = MAX_OUTPUT - kept.len();
            truncated |= read > room;
            kept.extend_from_slice(&chunk[..read.min(room)]);
        }
        (kept, truncated)
    })
}

/// Blocking: run from a worker thread.
pub fn run(ssh: &OsString, socket: &Path, command: &str) -> Reply {
    execute(Command::new(ssh).args(args(socket, command)), TIMEOUT)
}

fn execute(command: &mut Command, limit: Duration) -> Reply {
    let spawned = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match spawned {
        Ok(child) => child,
        Err(err) => {
            return Reply {
                status: Status::Failed,
                output: format!("Не удалось запустить ssh: {err}"),
                truncated: false,
            }
        }
    };
    let stdout = child.stdout.take().map(collect);
    let stderr = child.stderr.take().map(collect);
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code().map_or(Status::Failed, Status::Exit),
            Ok(None) if started.elapsed() < limit => thread::sleep(Duration::from_millis(30)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break Status::TimedOut;
            }
        }
    };
    let (mut bytes, mut truncated) = (Vec::new(), false);
    for reader in [stdout, stderr].into_iter().flatten() {
        if let Ok((part, cut)) = reader.join() {
            bytes.extend(part);
            truncated |= cut;
        }
    }
    Reply {
        status,
        output: String::from_utf8_lossy(&bytes).trim_end().to_owned(),
        truncated,
    }
}

/// Servers that answered the same, largest group first.
pub fn group(replies: &[(String, Reply)]) -> Vec<(Vec<&str>, &Reply)> {
    let mut groups: Vec<(Vec<&str>, &Reply)> = Vec::new();
    for (name, reply) in replies {
        match groups.iter_mut().find(|(_, other)| *other == reply) {
            Some((names, _)) => names.push(name),
            None => groups.push((vec![name], reply)),
        }
    }
    groups.sort_by_key(|(names, _)| std::cmp::Reverse(names.len()));
    groups
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shell(script: &str, limit: Duration) -> Reply {
        execute(Command::new("sh").args(["-c", script]), limit)
    }

    #[test]
    fn output_is_limited_and_the_exit_code_is_kept() {
        let reply = shell("head -c 200000 /dev/zero; exit 3", TIMEOUT);
        assert_eq!(reply.status, Status::Exit(3));
        assert!(reply.truncated);
        assert_eq!(reply.output.len(), MAX_OUTPUT);
    }

    #[test]
    fn a_hanging_command_is_stopped() {
        let reply = shell("exec sleep 30", Duration::from_millis(100));
        assert_eq!(reply.status, Status::TimedOut);
    }

    #[test]
    fn a_dead_socket_never_becomes_a_direct_connection() {
        let args = args(Path::new("/s"), "-V");
        assert!(args.contains(&"ProxyCommand=false".into()));
        assert_eq!(args[args.len() - 2], "--");
    }

    #[test]
    fn equal_answers_are_grouped() {
        let reply = |text: &str, code| Reply {
            status: Status::Exit(code),
            output: text.into(),
            truncated: false,
        };
        let replies = vec![
            ("a".to_owned(), reply("x", 0)),
            ("b".to_owned(), reply("y", 0)),
            ("c".to_owned(), reply("y", 0)),
            ("d".to_owned(), reply("y", 1)),
        ];
        let groups = group(&replies);
        assert_eq!(groups.len(), 3);
        assert_eq!(groups[0].0, ["b", "c"]);
    }
}
