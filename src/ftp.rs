//! FTP and FTPS behind the same file browser as SFTP (protocol: `suppaftp`,
//! TLS: `rustls`).
//!
//! * With TLS asked for, both the control and the data connections are
//!   encrypted, and there is no fallback to clear text.
//! * The certificate is checked against the system's authorities, or against
//!   the one fingerprint written in the profile. It is never just accepted.
//! * Paths with control characters are refused, since a line break would start
//!   a second FTP command. Names sent by the server must be single components.
//! * The address in a passive-mode reply is ignored: data connections go to the
//!   server we are already talking to.

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, UNIX_EPOCH};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use suppaftp::list::ListParser;
use suppaftp::types::FileType;
use suppaftp::{FtpError, Mode, RustlsConnector, RustlsFtpStream, Status};
use tokio::sync::mpsc::UnboundedReceiver;
use zeroize::Zeroizing;

use crate::backend::{EventSender, WorkerEvent};
use crate::edit::{RemoteStamp, MAX_EDIT_SIZE};
use crate::sanitize::display_text;
use crate::session::{parse_fingerprint, Ftp};
use crate::sftp::{
    join_remote, parent_remote, validate_new_dir_name, validate_new_file_name, RemoteEntry,
    SftpCommand, SftpEvent,
};
use crate::terminal::{SessionStatus, SharedTerminal};
use crate::transfer::{
    is_safe_component, name_of, plan_upload, summary, temp_transfer_id, transfer_temp_name, Plan,
    CANCELLED, MAX_ITEMS,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const IO_TIMEOUT: Duration = Duration::from_secs(60);
const KEEPALIVE: Duration = Duration::from_secs(60);
const CHUNK: usize = 64 * 1024;
const MAX_LISTING: u64 = 16 * 1024 * 1024;

fn clean(err: impl std::fmt::Display) -> String {
    display_text(&err.to_string(), 300)
}

/// A path that may be put into an FTP command.
fn check_path(path: &str) -> Result<&str, String> {
    if path.starts_with('/') && !path.chars().any(char::is_control) {
        Ok(path)
    } else {
        Err("Путь содержит недопустимые символы.".into())
    }
}

fn hex_fingerprint(cert: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, cert);
    let parts: Vec<String> = digest.as_ref().iter().map(|b| format!("{b:02X}")).collect();
    parts.join(":")
}

#[derive(Debug)]
struct Verifier {
    /// `None` when a fingerprint is pinned.
    authorities: Option<Arc<WebPkiServerVerifier>>,
    pinned: Option<[u8; 32]>,
    /// Fingerprint of the certificate the server presented, for messages.
    seen: Mutex<String>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if let Ok(mut seen) = self.seen.lock() {
            *seen = hex_fingerprint(end_entity);
        }
        if let Some(pinned) = &self.pinned {
            let digest = ring::digest::digest(&ring::digest::SHA256, end_entity);
            return if digest.as_ref() == pinned {
                Ok(ServerCertVerified::assertion())
            } else {
                Err(rustls::Error::General(
                    "сертификат сервера не совпадает с отпечатком из профиля".into(),
                ))
            };
        }
        match &self.authorities {
            Some(inner) => {
                inner.verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
            }
            None => Err(rustls::Error::General(
                "в системе нет корневых сертификатов".into(),
            )),
        }
    }

    // The signatures prove that the server holds the key of that certificate,
    // so they are checked with a pinned certificate too.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// TLS 1.2 is offered first: many servers (vsftpd by default) require data
/// connections to resume the control session, and TLS 1.3 tickets are used up
/// after a few transfers.
fn tls_config(
    fingerprint: &str,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<(Arc<ClientConfig>, Arc<Verifier>), String> {
    // ring is what the FTP library is built with; the post-quantum alternative
    // would add a C toolchain to the build.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let pinned = parse_fingerprint(fingerprint);
    let authorities = if pinned.is_none() {
        let mut roots = RootCertStore::empty();
        roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
            .build()
            .ok()
    } else {
        None
    };
    let verifier = Arc::new(Verifier {
        authorities,
        pinned,
        seen: Mutex::new(String::new()),
        provider: provider.clone(),
    });
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(clean)?
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    Ok((Arc::new(config), verifier))
}

pub struct Options {
    pub server: Ftp,
    pub password: Zeroizing<String>,
}

struct Session {
    stream: RustlsFtpStream,
    /// The server lists directories in the machine-readable form.
    mlsd: bool,
}

fn open_socket(address: &SocketAddr) -> std::io::Result<TcpStream> {
    let socket = TcpStream::connect_timeout(address, CONNECT_TIMEOUT)?;
    socket.set_read_timeout(Some(IO_TIMEOUT))?;
    socket.set_write_timeout(Some(IO_TIMEOUT))?;
    Ok(socket)
}

fn connect(options: &Options) -> Result<Session, String> {
    match connect_with(options, &[&rustls::version::TLS12]) {
        // A server that accepts nothing older than TLS 1.3.
        Err(message) if message.contains("ProtocolVersion") => {
            connect_with(options, &[&rustls::version::TLS13])
        }
        result => result,
    }
}

fn connect_with(
    options: &Options,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<Session, String> {
    let server = &options.server;
    let addresses = (server.host.as_str(), server.port)
        .to_socket_addrs()
        .map_err(|e| format!("Не удалось найти сервер: {}", clean(e)))?;
    let mut failure = "Не удалось найти сервер.".to_owned();
    let mut socket = None;
    for address in addresses {
        match open_socket(&address) {
            Ok(found) => {
                socket = Some((found, address.ip()));
                break;
            }
            Err(err) => failure = format!("Не удалось подключиться: {}", clean(err)),
        }
    }
    let Some((socket, ip)) = socket else {
        return Err(failure);
    };
    let mut stream = RustlsFtpStream::connect_with_stream(socket)
        .map_err(|e| format!("Сервер не ответил как FTP: {}", clean(e)))?
        .passive_stream_builder(|address| open_socket(&address).map_err(FtpError::ConnectionError));
    if matches!(ip, IpAddr::V6(_)) {
        stream.set_mode(Mode::ExtendedPassive);
    } else {
        stream.set_passive_nat_workaround(true);
    }
    if server.tls {
        let (config, verifier) = tls_config(&server.fingerprint, versions)?;
        stream = stream
            .into_secure(RustlsConnector::from(config), &server.host)
            .map_err(|e| {
                let seen = verifier.seen.lock().map(|s| s.clone()).unwrap_or_default();
                tls_failure(&e, &seen)
            })?;
    }
    stream
        .login(server.username.as_str(), options.password.as_str())
        .map_err(|e| format!("Вход не выполнен: {}", clean(e)))?;
    stream
        .transfer_type(FileType::Binary)
        .map_err(|e| format!("Сервер не принял двоичный режим: {}", clean(e)))?;
    let features = stream.feat().unwrap_or_default();
    let has = |name: &str| features.keys().any(|key| key.eq_ignore_ascii_case(name));
    if has("UTF8") {
        let _ = stream.opts("UTF8", Some("ON"));
    }
    let mlsd = has("MLST") || has("MLSD");
    if mlsd {
        // Permissions are often not sent unless asked for.
        let _ = stream.opts("MLST", Some("type;size;modify;unix.mode;"));
    }
    Ok(Session { mlsd, stream })
}

fn tls_failure(err: &FtpError, fingerprint: &str) -> String {
    let text = clean(err);
    if fingerprint.is_empty() {
        format!("Не удалось включить TLS: {text}")
    } else {
        format!(
            "Сертификат сервера не принят: {text}. Если это ваш сервер с самоподписанным \
             сертификатом, сверьте отпечаток и впишите его в профиль: {fingerprint}"
        )
    }
}

struct Listed {
    entries: Vec<RemoteEntry>,
}

impl Listed {
    fn find(&self, name: &str) -> Option<&RemoteEntry> {
        self.entries.iter().find(|entry| entry.name == name)
    }
}

/// `rwxr-xr-x` from a Unix `LIST` line.
fn list_mode(line: &str) -> Option<u32> {
    let bytes = line.as_bytes();
    if bytes.len() < 10 || !matches!(bytes[0], b'-' | b'd' | b'l') {
        return None;
    }
    let mut mode = 0;
    for &flag in &bytes[1..10] {
        mode = mode << 1 | u32::from(!matches!(flag, b'-' | b'S' | b'T'));
    }
    Some(mode)
}

/// The permissions of an `MLSD` line, and the line without that fact: the
/// library drops the whole entry over forms such as `0o600` (pyftpdlib).
fn take_mlsd_mode(line: &str) -> (Option<u32>, String) {
    let Some((facts, name)) = line.split_once("; ") else {
        return (None, line.to_owned());
    };
    let mut mode = None;
    let mut rest = String::new();
    for fact in facts.split(';') {
        match fact.split_once('=') {
            Some((key, value)) if key.eq_ignore_ascii_case("unix.mode") => {
                let value = value.trim_start_matches("0o");
                mode = u32::from_str_radix(value, 8).ok().map(|m| m & 0o777);
            }
            _ => {
                rest.push_str(fact);
                rest.push(';');
            }
        }
    }
    (mode, format!("{rest} {name}"))
}

fn parse_entry(line: &str, mlsd: bool) -> Option<RemoteEntry> {
    let (file, permissions) = if mlsd {
        let kind = line.to_ascii_lowercase();
        if kind.starts_with("type=cdir") || kind.starts_with("type=pdir") {
            return None;
        }
        let (mode, rest) = take_mlsd_mode(line);
        (ListParser::parse_mlsd(&rest).ok()?, mode)
    } else {
        let file = ListParser::parse_posix(line)
            .or_else(|_| ListParser::parse_dos(line))
            .ok()?;
        (file, list_mode(line))
    };
    let name = file.name();
    if !is_safe_component(name) || name.chars().any(char::is_control) {
        return None;
    }
    Some(RemoteEntry {
        name: name.to_owned(),
        is_dir: file.is_directory(),
        is_symlink: file.is_symlink(),
        size: (!file.is_directory()).then_some(file.size() as u64),
        permissions,
        modified: file
            .modified()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|d| d.as_secs() as u32)
            .filter(|&seconds| seconds != 0),
    })
}

/// Whole lines of a listing. A cut-off last line is dropped.
fn whole_lines(bytes: &[u8]) -> Vec<String> {
    let end = bytes
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |at| at + 1);
    String::from_utf8_lossy(&bytes[..end])
        .lines()
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect()
}

impl Session {
    fn listing(&mut self, command: &str) -> Result<Vec<String>, FtpError> {
        let (_, mut data) = self
            .stream
            .custom_data_command(command, &[Status::AboutToSend, Status::AlreadyOpen])?;
        let mut bytes = Vec::new();
        match (&mut data).take(MAX_LISTING).read_to_end(&mut bytes) {
            Ok(_) => {}
            // Many servers (vsftpd by default) close the data connection
            // without the TLS goodbye. The server's reply on the control
            // connection, checked by `finish`, tells whether it sent it all.
            Err(err) if err.kind() == ErrorKind::UnexpectedEof => {}
            Err(err) => return Err(FtpError::ConnectionError(err)),
        }
        data.finish()?;
        Ok(whole_lines(&bytes))
    }

    /// Entries of `path` and the path as the server names it.
    fn list(&mut self, path: &str) -> Result<(String, Listed), String> {
        let failed = |e: FtpError| format!("Не удалось прочитать каталог: {}", clean(e));
        self.stream.cwd(check_path(path)?).map_err(failed)?;
        let path = self.stream.pwd().map_err(failed)?;
        check_path(&path)?;
        let lines = if self.mlsd {
            self.listing("MLSD")
        } else {
            self.listing("LIST -a").or_else(|_| self.listing("LIST"))
        }
        .map_err(failed)?;
        if lines.len() > MAX_ITEMS {
            return Err(format!("Слишком много объектов (больше {MAX_ITEMS})."));
        }
        let entries = lines
            .iter()
            .filter_map(|line| parse_entry(line, self.mlsd))
            .collect();
        Ok((path, Listed { entries }))
    }

    fn entry(&mut self, path: &str) -> Result<Option<RemoteEntry>, String> {
        let name = path.rsplit('/').next().unwrap_or_default().to_owned();
        let (_, listed) = self.list(&parent_remote(path))?;
        Ok(listed.find(&name).cloned())
    }

    fn stamp(&mut self, path: &str) -> Result<RemoteStamp, String> {
        let entry = self
            .entry(path)?
            .ok_or_else(|| "Файла на сервере больше нет.".to_owned())?;
        Ok(RemoteStamp {
            size: entry.size,
            modified: entry.modified,
        })
    }
}

struct Meter<'a> {
    report: &'a dyn Fn(SftpEvent),
    cancel: &'a AtomicBool,
    done: u64,
    total: u64,
    index: usize,
    count: usize,
    label: String,
    last: Option<Instant>,
}

impl<'a> Meter<'a> {
    fn new(
        report: &'a dyn Fn(SftpEvent),
        cancel: &'a AtomicBool,
        total: u64,
        count: usize,
    ) -> Self {
        Self {
            report,
            cancel,
            done: 0,
            total,
            index: 0,
            count,
            label: String::new(),
            last: None,
        }
    }

    fn check(&self) -> Result<(), String> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(CANCELLED.into());
        }
        Ok(())
    }

    fn start_file(&mut self, name: String) {
        self.index += 1;
        self.label = name;
        self.last = None;
    }

    /// Returns whether the source ended without the TLS goodbye, so the
    /// caller has to make sure nothing is missing.
    fn copy(&mut self, reader: &mut impl Read, writer: &mut impl Write) -> Result<bool, String> {
        let failed = |e: std::io::Error| format!("Передача прервана: {}", clean(e));
        let mut buffer = vec![0u8; CHUNK];
        loop {
            self.check()?;
            let read = match reader.read(&mut buffer) {
                Ok(read) => read,
                Err(err) if err.kind() == ErrorKind::UnexpectedEof => {
                    writer.flush().map_err(failed)?;
                    return Ok(true);
                }
                Err(err) => return Err(failed(err)),
            };
            if read == 0 {
                writer.flush().map_err(failed)?;
                return Ok(false);
            }
            writer.write_all(&buffer[..read]).map_err(failed)?;
            self.done += read as u64;
            if self
                .last
                .is_none_or(|last| last.elapsed() >= Duration::from_millis(100))
            {
                self.last = Some(Instant::now());
                (self.report)(SftpEvent::Progress {
                    label: display_text(&self.label, 80),
                    index: self.index,
                    count: self.count,
                    done: self.done,
                    total: self.total.max(self.done),
                });
            }
        }
    }
}

fn download_file(
    session: &mut Session,
    remote: &str,
    local: &Path,
    meter: &mut Meter,
) -> Result<(), String> {
    let parent = local
        .parent()
        .filter(|parent| parent.is_dir())
        .ok_or_else(|| "Локальный каталог назначения не существует.".to_owned())?;
    if fs::symlink_metadata(local).is_ok_and(|meta| meta.is_dir()) {
        return Err("Локальный путь назначения является каталогом.".into());
    }
    let temp = parent.join(transfer_temp_name(&name_of(local), temp_transfer_id()));
    let failed = |e: std::io::Error| format!("Не удалось сохранить локальный файл: {}", clean(e));
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)
        .map_err(failed)?;
    let result = (|| {
        let mut data = session
            .stream
            .retr_as_stream(check_path(remote)?)
            .map_err(|e| format!("Не удалось открыть удалённый файл: {}", clean(e)))?;
        let before = meter.done;
        let unclean = meter.copy(&mut data, &mut output)?;
        data.finish()
            .map_err(|e| format!("Сервер не подтвердил передачу: {}", clean(e)))?;
        if unclean {
            // Somebody on the network can cut a TCP connection, but cannot
            // forge the size sent over the encrypted control connection.
            let size = session
                .stream
                .size(remote)
                .map_err(|e| format!("Нельзя убедиться, что файл получен целиком: {}", clean(e)))?;
            if size as u64 != meter.done - before {
                return Err("Файл получен не полностью.".into());
            }
        }
        output.sync_all().map_err(failed)?;
        fs::rename(&temp, local).map_err(failed)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

/// Upload over `target` through a temporary file next to it.
fn upload_file(
    session: &mut Session,
    local: &Path,
    target: &str,
    meter: &mut Meter,
) -> Result<(), String> {
    check_path(target)?;
    let mut input =
        fs::File::open(local).map_err(|e| format!("Не удалось открыть файл: {}", clean(e)))?;
    let old = session.entry(target)?;
    if old.as_ref().is_some_and(|entry| entry.is_dir) {
        return Err("На сервере по этому пути каталог.".into());
    }
    let name = target.rsplit('/').next().unwrap_or_default();
    let temp = join_remote(
        &parent_remote(target),
        &transfer_temp_name(name, temp_transfer_id()),
    );
    let result = (|| {
        let mut data = session
            .stream
            .put_with_stream(&temp)
            .map_err(|e| format!("Не удалось создать файл на сервере: {}", clean(e)))?;
        meter.copy(&mut input, &mut data)?;
        data.finish()
            .map_err(|e| format!("Сервер не подтвердил передачу: {}", clean(e)))?;
        // Keep the permissions of the file being replaced.
        if let Some(mode) = old.as_ref().and_then(|entry| entry.permissions) {
            let changed = session.stream.site(format!("CHMOD {mode:o} {temp}"));
            if changed.is_err() && mode & 0o077 == 0 {
                return Err(
                    "Сервер не даёт сохранить закрытые права файла, замена отменена.".into(),
                );
            }
        }
        if session.stream.rename(temp.as_str(), target).is_ok() {
            return Ok(());
        }
        // Some servers do not rename onto an existing file.
        if old.is_some() {
            session
                .stream
                .rm(target)
                .map_err(|e| format!("Не удалось заменить файл: {}", clean(e)))?;
        }
        session
            .stream
            .rename(temp.as_str(), target)
            .map_err(|e| format!("Не удалось переименовать загруженный файл: {}", clean(e)))
    })();
    if result.is_err() {
        let _ = session.stream.rm(&temp);
    }
    result
}

#[derive(Default)]
struct Downloads {
    dirs: Vec<PathBuf>,
    files: Vec<(String, PathBuf)>,
    total: u64,
    skipped: usize,
}

impl Downloads {
    /// Symbolic links met inside a folder are skipped, never followed.
    fn add(
        &mut self,
        session: &mut Session,
        remote: &str,
        local: PathBuf,
        is_dir: bool,
        cancel: &AtomicBool,
    ) -> Result<(), String> {
        if !is_dir {
            self.total += session.entry(remote)?.and_then(|e| e.size).unwrap_or(0);
            self.files.push((remote.to_owned(), local));
            return Ok(());
        }
        let mut stack = vec![(remote.to_owned(), local)];
        while let Some((source, target)) = stack.pop() {
            if cancel.load(Ordering::Relaxed) {
                return Err(CANCELLED.into());
            }
            self.dirs.push(target.clone());
            let (_, listed) = session.list(&source)?;
            for entry in listed.entries {
                let from = join_remote(&source, &entry.name);
                let to = target.join(&entry.name);
                if entry.is_symlink {
                    self.skipped += 1;
                } else if entry.is_dir {
                    stack.push((from, to));
                } else {
                    self.total += entry.size.unwrap_or(0);
                    self.files.push((from, to));
                }
                if self.dirs.len() + self.files.len() + stack.len() > MAX_ITEMS {
                    return Err(format!("Слишком много объектов (больше {MAX_ITEMS})."));
                }
            }
        }
        Ok(())
    }

    fn run(
        self,
        session: &mut Session,
        name: &str,
        cancel: &AtomicBool,
        report: &dyn Fn(SftpEvent),
    ) -> Result<SftpEvent, String> {
        let mut meter = Meter::new(report, cancel, self.total, self.files.len());
        for dir in &self.dirs {
            meter.check()?;
            match fs::symlink_metadata(dir) {
                Ok(meta) if meta.is_dir() => {}
                Ok(_) => {
                    return Err(format!(
                        "«{}» уже существует и не является каталогом.",
                        display_text(&name_of(dir), 120)
                    ))
                }
                Err(_) => fs::create_dir(dir)
                    .map_err(|e| format!("Не удалось создать локальную папку: {}", clean(e)))?,
            }
        }
        for (remote, local) in &self.files {
            meter.check()?;
            meter.start_file(name_of(local));
            download_file(session, remote, local, &mut meter)?;
        }
        let count = if self.files.is_empty() && !self.dirs.is_empty() {
            1
        } else {
            self.files.len()
        };
        Ok(summary("Скачано", count, meter.done, self.skipped, name))
    }
}

fn utf8(path: &Path) -> Result<&str, String> {
    path.to_str()
        .ok_or_else(|| "Имя файла не является UTF-8.".to_owned())
}

fn upload_all(
    session: &mut Session,
    plan: &Plan,
    cancel: &AtomicBool,
    report: &dyn Fn(SftpEvent),
) -> Result<SftpEvent, String> {
    let mut meter = Meter::new(report, cancel, plan.total, plan.files.len());
    for dir in &plan.dirs {
        meter.check()?;
        let path = check_path(utf8(dir)?)?;
        if let Err(err) = session.stream.mkdir(path) {
            // Merging into an existing directory is fine.
            if !session.entry(path)?.is_some_and(|entry| entry.is_dir) {
                return Err(format!(
                    "Не удалось создать папку «{}»: {}",
                    display_text(&name_of(dir), 120),
                    clean(err)
                ));
            }
        }
    }
    for item in &plan.files {
        meter.check()?;
        meter.start_file(name_of(&item.source));
        upload_file(session, &item.source, utf8(&item.target)?, &mut meter)?;
    }
    let single = plan
        .files
        .first()
        .map(|item| name_of(&item.target))
        .or_else(|| plan.dirs.first().map(|dir| name_of(dir)))
        .unwrap_or_default();
    let count = if plan.files.is_empty() && !plan.dirs.is_empty() {
        1
    } else {
        plan.files.len()
    };
    Ok(summary(
        "Загружено",
        count,
        meter.done,
        plan.skipped,
        &single,
    ))
}

fn done(message: String) -> SftpEvent {
    SftpEvent::OperationDone { message }
}

fn run(
    session: &mut Session,
    runtime: &tokio::runtime::Runtime,
    command: SftpCommand,
    report: &dyn Fn(SftpEvent),
) -> Result<SftpEvent, String> {
    match command {
        SftpCommand::List { path } => {
            let (path, listed) = session.list(&path)?;
            Ok(SftpEvent::Listed {
                path,
                entries: listed.entries,
            })
        }
        SftpCommand::Download {
            remote,
            local,
            is_dir,
            cancel,
        } => {
            let name = name_of(&local);
            let mut plan = Downloads::default();
            plan.add(session, &remote, local, is_dir, &cancel)?;
            plan.run(session, &name, &cancel, report)
        }
        SftpCommand::DownloadMany {
            items,
            local_dir,
            cancel,
        } => {
            let mut plan = Downloads::default();
            for (remote, is_dir) in &items {
                let name = remote
                    .rsplit('/')
                    .next()
                    .filter(|name| is_safe_component(name))
                    .ok_or_else(|| "Недопустимое имя файла на сервере.".to_owned())?;
                plan.add(session, remote, local_dir.join(name), *is_dir, &cancel)?;
            }
            plan.run(session, &name_of(&local_dir), &cancel, report)
        }
        SftpCommand::Fetch {
            remote,
            local,
            cancel,
        } => {
            let stamp = session.stamp(&remote)?;
            if stamp.size.is_some_and(|size| size > MAX_EDIT_SIZE) {
                return Err("Файл слишком большой для редактирования.".into());
            }
            let mut meter = Meter::new(report, &cancel, stamp.size.unwrap_or(0), 1);
            meter.start_file(name_of(&local));
            download_file(session, &remote, &local, &mut meter)?;
            Ok(SftpEvent::Fetched {
                remote,
                local,
                stamp,
            })
        }
        SftpCommand::SaveBack {
            local,
            remote,
            expected,
            cancel,
        } => {
            if expected.is_some_and(|expected| session.stamp(&remote).ok() != Some(expected)) {
                return Ok(SftpEvent::Conflict { remote });
            }
            let total = fs::metadata(&local)
                .map_err(|_| "Локальная копия не найдена.".to_owned())?
                .len();
            let mut meter = Meter::new(report, &cancel, total, 1);
            meter.start_file(name_of(&local));
            upload_file(session, &local, &remote, &mut meter)?;
            let stamp = session.stamp(&remote)?;
            Ok(SftpEvent::Saved { remote, stamp })
        }
        SftpCommand::Upload {
            locals,
            remote_dir,
            cancel,
        } => {
            check_path(&remote_dir)?;
            let plan = runtime.block_on(plan_upload(&locals, &remote_dir))?;
            upload_all(session, &plan, &cancel, report)
        }
        SftpCommand::CreateDir { parent, name } => {
            validate_new_dir_name(&name)?;
            let path = join_remote(&parent, &name);
            session
                .stream
                .mkdir(check_path(&path)?)
                .map_err(|e| format!("Не удалось создать папку: {}", clean(e)))?;
            Ok(done(format!(
                "Папка «{}» создана.",
                display_text(&name, 160)
            )))
        }
        SftpCommand::CreateFile { parent, name } => {
            validate_new_file_name(&name)?;
            let path = join_remote(&parent, &name);
            if session.entry(&path)?.is_some() {
                return Err("Файл с таким именем уже есть.".into());
            }
            session
                .stream
                .put_file(check_path(&path)?, &mut std::io::empty())
                .map_err(|e| format!("Не удалось создать файл: {}", clean(e)))?;
            Ok(done(format!("Файл «{}» создан.", display_text(&name, 160))))
        }
        SftpCommand::Rename { from, to } => {
            let name = to.rsplit('/').next().unwrap_or_default().to_owned();
            validate_new_file_name(&name)?;
            if session.entry(&to)?.is_some() {
                return Err(format!(
                    "«{}» уже существует — переименование отменено.",
                    display_text(&name, 160)
                ));
            }
            session
                .stream
                .rename(check_path(&from)?, check_path(&to)?)
                .map_err(|e| format!("Не удалось переименовать: {}", clean(e)))?;
            Ok(done(format!(
                "Переименовано в «{}».",
                display_text(&name, 160)
            )))
        }
        SftpCommand::Chmod { remote, mode } => {
            check_path(&remote)?;
            session
                .stream
                .site(format!("CHMOD {mode:o} {remote}"))
                .map_err(|e| format!("Не удалось изменить права: {}", clean(e)))?;
            Ok(done(format!("Права изменены: {mode:04o}.")))
        }
        SftpCommand::Delete { items, cancel } => {
            let mut deleted = 0usize;
            let mut last = String::new();
            for (remote, is_dir) in &items {
                if cancel.load(Ordering::Relaxed) {
                    return Err(format!("Удаление отменено. Удалено объектов: {deleted}."));
                }
                let path = check_path(remote)?;
                if path == "/" {
                    return Err("Удаление этого пути запрещено.".into());
                }
                if *is_dir {
                    session.stream.rmdir(path).map_err(|e| {
                        format!(
                            "Не удалось удалить папку (она должна быть пустой): {}",
                            clean(e)
                        )
                    })?;
                } else {
                    session
                        .stream
                        .rm(path)
                        .map_err(|e| format!("Не удалось удалить файл: {}", clean(e)))?;
                }
                deleted += 1;
                last = path.rsplit('/').next().unwrap_or_default().to_owned();
            }
            Ok(done(if deleted == 1 {
                format!("Удалено: «{}».", display_text(&last, 160))
            } else {
                format!("Удалено объектов: {deleted}.")
            }))
        }
    }
}

fn transfers_data(command: &SftpCommand) -> bool {
    matches!(
        command,
        SftpCommand::Download { .. }
            | SftpCommand::DownloadMany { .. }
            | SftpCommand::Fetch { .. }
            | SftpCommand::SaveBack { .. }
            | SftpCommand::Upload { .. }
    )
}

fn say(terminal: &SharedTerminal, text: &str) {
    if let Ok(mut term) = terminal.lock() {
        let line = format!("{}\r\n", display_text(text, 600));
        term.process(line.as_bytes());
    }
}

fn set_status(terminal: &SharedTerminal, status: SessionStatus) {
    if let Ok(mut term) = terminal.lock() {
        term.set_status(status);
    }
}

fn describe(command: &SftpCommand) -> Option<String> {
    Some(match command {
        SftpCommand::Download { remote, .. } => format!("Скачиваю {remote}"),
        SftpCommand::DownloadMany { items, .. } => format!("Скачиваю объектов: {}", items.len()),
        SftpCommand::Upload {
            locals, remote_dir, ..
        } => format!("Загружаю объектов: {} в {remote_dir}", locals.len()),
        SftpCommand::SaveBack { remote, .. } => format!("Сохраняю {remote}"),
        SftpCommand::Rename { from, to } => format!("Переименовываю {from} в {to}"),
        SftpCommand::Delete { items, .. } => format!("Удаляю объектов: {}", items.len()),
        SftpCommand::CreateDir { parent, name } | SftpCommand::CreateFile { parent, name } => {
            format!("Создаю {}", join_remote(parent, name))
        }
        SftpCommand::Chmod { remote, mode } => format!("Права {mode:o} для {remote}"),
        SftpCommand::List { .. } | SftpCommand::Fetch { .. } => return None,
    })
}

fn serve(
    options: &Options,
    terminal: &SharedTerminal,
    mut commands: UnboundedReceiver<SftpCommand>,
    report: &dyn Fn(SftpEvent),
) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(clean)?;
    let server = &options.server;
    say(
        terminal,
        &format!("Подключаюсь к {}:{}…", server.host, server.port),
    );
    let mut session = connect(options)?;
    say(
        terminal,
        if server.tls {
            "Вход выполнен. Соединение зашифровано (FTPS)."
        } else {
            "Вход выполнен. ВНИМАНИЕ: соединение не зашифровано."
        },
    );
    set_status(terminal, SessionStatus::Connected);
    let home = session
        .stream
        .pwd()
        .map_err(|e| format!("Сервер не назвал каталог: {}", clean(e)))?;
    let (path, listed) = session.list(&home)?;
    report(SftpEvent::Listed {
        path,
        entries: listed.entries,
    });
    loop {
        let next =
            runtime.block_on(async { tokio::time::timeout(KEEPALIVE, commands.recv()).await });
        let command = match next {
            Ok(Some(command)) => command,
            // The tab is closed.
            Ok(None) => break,
            Err(_) => {
                if session.stream.noop().is_err() {
                    session = connect(options)?;
                    say(terminal, "Соединение восстановлено.");
                }
                continue;
            }
        };
        // Servers drop idle connections; sign in again before the command.
        if session.stream.noop().is_err() {
            session = connect(options)?;
            say(terminal, "Соединение восстановлено.");
        }
        if let Some(text) = describe(&command) {
            say(terminal, &text);
        }
        let data = transfers_data(&command);
        match run(&mut session, &runtime, command, report) {
            Ok(event) => {
                if let SftpEvent::OperationDone { message } = &event {
                    say(terminal, message);
                }
                report(event);
            }
            Err(message) => {
                say(terminal, &message);
                // An interrupted transfer can leave replies unread.
                if data {
                    session = connect(options)?;
                }
                report(SftpEvent::Failed { message });
            }
        }
    }
    let _ = session.stream.quit();
    Ok(())
}

pub fn spawn(
    options: Options,
    terminal: SharedTerminal,
    tab_id: u64,
    events: EventSender,
    commands: UnboundedReceiver<SftpCommand>,
) -> Result<(), String> {
    thread::Builder::new()
        .name("ferrox-ftp".into())
        .spawn(move || {
            let report = |event| {
                let _ = events.send(WorkerEvent::Sftp { tab_id, event });
                // Waking the terminal repaints the window.
                if let Ok(mut term) = terminal.lock() {
                    term.process(b"");
                }
            };
            match serve(&options, &terminal, commands, &report) {
                Ok(()) => set_status(&terminal, SessionStatus::Closed("Сессия закрыта.".into())),
                Err(message) => {
                    say(&terminal, &message);
                    set_status(
                        &terminal,
                        SessionStatus::Failed(display_text(&message, 240)),
                    );
                    report(SftpEvent::Unavailable { message });
                }
            }
        })
        .map(|_| ())
        .map_err(|e| format!("Не удалось создать поток: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_cannot_start_a_second_command() {
        assert!(check_path("/home/a b").is_ok());
        for bad in ["/x\r\nDELE y", "/x\ny", "relative", "", "/\0"] {
            assert!(check_path(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn listings_keep_only_single_component_names() {
        let line = "-rw-r----- 1 ftp ftp 12 Jan 05 2024 notes.txt";
        let entry = parse_entry(line, false).unwrap();
        assert_eq!((entry.name.as_str(), entry.size), ("notes.txt", Some(12)));
        assert_eq!(entry.permissions, Some(0o640));
        let evil = "-rw-r--r-- 1 ftp ftp 1 Jan 05 2024 ../../etc/passwd";
        assert!(parse_entry(evil, false).is_none());
        assert!(parse_entry("total 12", false).is_none());
        assert!(parse_entry("type=cdir; .", true).is_none());
        let entry = parse_entry("type=file;size=3;UNIX.mode=0600; a b", true).unwrap();
        assert_eq!(
            (entry.name.as_str(), entry.permissions),
            ("a b", Some(0o600))
        );
    }

    #[test]
    fn python_style_modes_do_not_hide_entries() {
        let entry = parse_entry("size=3;type=file;unix.mode=0o640; x; y", true).unwrap();
        assert_eq!(
            (entry.name.as_str(), entry.permissions),
            ("x; y", Some(0o640))
        );
    }

    #[test]
    fn a_cut_listing_loses_only_the_unfinished_line() {
        assert_eq!(whole_lines(b"a\r\nb\r\nhalf"), ["a", "b"]);
        assert!(whole_lines(b"half").is_empty());
    }

    #[test]
    fn fingerprints_are_read_with_or_without_colons() {
        let text = hex_fingerprint(b"certificate");
        let plain = text.replace(':', "").to_lowercase();
        assert!(parse_fingerprint(&text).is_some());
        assert_eq!(parse_fingerprint(&text), parse_fingerprint(&plain));
        assert!(parse_fingerprint("AB:CD").is_none());
        assert!(parse_fingerprint(&"zz".repeat(32)).is_none());
    }
}
