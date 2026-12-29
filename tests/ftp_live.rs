//! File operations against a real FTP server. Skipped unless asked for:
//! `FERROX_FTP_TEST=host:port:user:password[:tls[:fingerprint]] cargo test
//! --test ftp_live -- --ignored`. It works inside `ferrox-test` in the home
//! directory and removes it afterwards.

use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use ferrox::backend::{EventReceiver, WorkerEvent};
use ferrox::ftp::{spawn, Options};
use ferrox::session::Ftp;
use ferrox::sftp::{join_remote, SftpCommand, SftpEvent};
use ferrox::terminal::TerminalBuffer;
use tokio::sync::mpsc;

fn next(events: &mut EventReceiver) -> SftpEvent {
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        match events.try_recv() {
            Ok(WorkerEvent::Sftp { event, .. }) => {
                if !matches!(event, SftpEvent::Progress { .. }) {
                    return event;
                }
            }
            _ => std::thread::sleep(Duration::from_millis(5)),
        }
        assert!(std::time::Instant::now() < deadline, "no answer");
    }
}

fn ok(events: &mut EventReceiver) -> String {
    match next(events) {
        SftpEvent::OperationDone { message } => message,
        other => panic!("{other:?}"),
    }
}

fn flag() -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(false))
}

#[test]
#[ignore = "needs an FTP server"]
fn file_operations() {
    let spec = std::env::var("FERROX_FTP_TEST").expect("FERROX_FTP_TEST");
    let mut parts = spec.splitn(6, ':');
    let mut part = || parts.next().unwrap_or_default().to_owned();
    let (host, port, username, password, tls, fingerprint) =
        (part(), part(), part(), part(), part(), part());
    let server = Ftp {
        host,
        port: port.parse().unwrap(),
        username,
        tls: tls == "tls",
        fingerprint,
    };
    let (tx, rx) = mpsc::unbounded_channel();
    let (events_tx, mut events) = mpsc::unbounded_channel();
    let options = Options {
        server,
        password: password.into(),
    };
    spawn(options, TerminalBuffer::shared(), 1, events_tx, rx).unwrap();

    let home = match next(&mut events) {
        SftpEvent::Listed { path, .. } => path,
        other => panic!("{other:?}"),
    };
    let send = |command| tx.send(command).unwrap();
    let list = |events: &mut EventReceiver, path: &str| {
        send(SftpCommand::List { path: path.into() });
        match next(events) {
            SftpEvent::Listed { entries, .. } => entries,
            other => panic!("{other:?}"),
        }
    };
    let root = join_remote(&home, "ferrox-test");
    send(SftpCommand::CreateDir {
        parent: home.clone(),
        name: "ferrox-test".into(),
    });
    ok(&mut events);

    // Upload a folder with a space, Cyrillic and a hidden file.
    let local = tempfile::tempdir().unwrap();
    let source = local.path().join("папка один");
    std::fs::create_dir_all(source.join("deep")).unwrap();
    let big: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(source.join("big.bin"), &big).unwrap();
    std::fs::write(source.join(".hidden"), b"h").unwrap();
    std::fs::write(source.join("deep/файл с пробелом.txt"), "привет\n").unwrap();
    std::fs::write(source.join("deep/empty"), b"").unwrap();
    send(SftpCommand::Upload {
        locals: vec![source],
        remote_dir: root.clone(),
        cancel: flag(),
    });
    println!("{}", ok(&mut events));
    let folder = join_remote(&root, "папка один");
    let entries = list(&mut events, &folder);
    let mut names: Vec<_> = entries.iter().map(|e| e.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [".hidden", "big.bin", "deep"],
        "no .part left behind"
    );

    // Download it back and compare.
    let back = local.path().join("back");
    send(SftpCommand::Download {
        remote: folder.clone(),
        local: back.clone(),
        is_dir: true,
        cancel: flag(),
    });
    println!("{}", ok(&mut events));
    assert_eq!(std::fs::read(back.join("big.bin")).unwrap(), big);
    assert_eq!(
        std::fs::read_to_string(back.join("deep/файл с пробелом.txt")).unwrap(),
        "привет\n"
    );
    assert_eq!(std::fs::read(back.join("deep/empty")).unwrap(), b"");

    // Edit: fetch, save, then detect a change made meanwhile.
    send(SftpCommand::CreateFile {
        parent: root.clone(),
        name: "note.txt".into(),
    });
    ok(&mut events);
    let note = join_remote(&root, "note.txt");
    send(SftpCommand::Chmod {
        remote: note.clone(),
        mode: 0o600,
    });
    ok(&mut events);
    let copy = local.path().join("note.txt");
    send(SftpCommand::Fetch {
        remote: note.clone(),
        local: copy.clone(),
        cancel: flag(),
    });
    let stamp = match next(&mut events) {
        SftpEvent::Fetched { stamp, .. } => stamp,
        other => panic!("{other:?}"),
    };
    std::fs::write(&copy, "changed here").unwrap();
    let save = |expected| SftpCommand::SaveBack {
        local: copy.clone(),
        remote: note.clone(),
        expected,
        cancel: flag(),
    };
    send(save(Some(stamp)));
    assert!(matches!(next(&mut events), SftpEvent::Saved { .. }));
    let entries = list(&mut events, &root);
    let saved = entries.iter().find(|e| e.name == "note.txt").unwrap();
    assert_eq!(saved.size, Some(12));
    assert_eq!(saved.permissions, Some(0o600), "private mode survives");
    send(save(Some(stamp)));
    assert!(matches!(next(&mut events), SftpEvent::Conflict { .. }));

    // Rename never replaces; a cancelled transfer leaves nothing and the
    // session stays usable.
    send(SftpCommand::Rename {
        from: note.clone(),
        to: folder.clone(),
    });
    assert!(matches!(next(&mut events), SftpEvent::Failed { .. }));
    let renamed = join_remote(&root, "new name.txt");
    send(SftpCommand::Rename {
        from: note,
        to: renamed.clone(),
    });
    ok(&mut events);
    send(SftpCommand::Upload {
        locals: vec![back.join("big.bin")],
        remote_dir: root.clone(),
        cancel: Arc::new(AtomicBool::new(true)),
    });
    assert!(matches!(next(&mut events), SftpEvent::Failed { .. }));
    assert!(!list(&mut events, &root)
        .iter()
        .any(|e| e.name.contains("big")));

    // Delete from the leaves up.
    let deep = join_remote(&folder, "deep");
    send(SftpCommand::Delete {
        items: vec![
            (join_remote(&deep, "empty"), false),
            (join_remote(&deep, "файл с пробелом.txt"), false),
            (deep, true),
            (join_remote(&folder, "big.bin"), false),
            (join_remote(&folder, ".hidden"), false),
            (folder, true),
            (renamed, false),
            (root, true),
        ],
        cancel: flag(),
    });
    println!("{}", ok(&mut events));
    assert!(!list(&mut events, &home)
        .iter()
        .any(|e| e.name == "ferrox-test"));
}
