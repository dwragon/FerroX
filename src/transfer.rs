//! Recursive, cancellable SFTP uploads and downloads with progress reporting.
//!
//! Every file is written to a temporary `.part` file first and renamed over the
//! destination only after it has been transferred completely. Symbolic links
//! found while walking a directory are skipped, never followed.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use openssh_sftp_client::file::TokioCompatFile;
use openssh_sftp_client::Sftp;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::sanitize::display_text;
use crate::sftp::{format_size, remote_file_name, SftpEvent};

type Report<'a> = &'a (dyn Fn(SftpEvent) + Send + Sync);

const CHUNK: usize = 64 * 1024;
pub(crate) const MAX_ITEMS: usize = 50_000;
pub(crate) const CANCELLED: &str = "Передача отменена.";

pub(crate) struct Item {
    pub(crate) source: PathBuf,
    pub(crate) target: PathBuf,
}

#[derive(Default)]
pub(crate) struct Plan {
    /// Destination directories, parents before children.
    pub(crate) dirs: Vec<PathBuf>,
    pub(crate) files: Vec<Item>,
    pub(crate) total: u64,
    pub(crate) skipped: usize,
}

impl Plan {
    pub(crate) fn check_limit(&self) -> Result<(), String> {
        if self.dirs.len() + self.files.len() > MAX_ITEMS {
            return Err(format!("Слишком много объектов (больше {MAX_ITEMS})."));
        }
        Ok(())
    }

    pub(crate) fn push_file(&mut self, source: PathBuf, target: PathBuf, size: u64) {
        self.total += size;
        self.files.push(Item { source, target });
    }
}

struct Meter<'a> {
    report: Report<'a>,
    cancel: &'a AtomicBool,
    done: u64,
    total: u64,
    index: usize,
    count: usize,
    label: String,
    last: Option<Instant>,
}

impl Meter<'_> {
    fn check(&self) -> Result<(), String> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(CANCELLED.into());
        }
        Ok(())
    }

    fn start_file(&mut self, path: &Path) {
        self.index += 1;
        self.label = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        self.emit(false);
    }

    fn emit(&mut self, force: bool) {
        if !force
            && self
                .last
                .is_some_and(|last| last.elapsed() < Duration::from_millis(100))
        {
            return;
        }
        self.last = Some(Instant::now());
        (self.report)(SftpEvent::Progress {
            label: display_text(&self.label, 80),
            index: self.index,
            count: self.count,
            done: self.done,
            total: self.total.max(self.done),
        });
    }

    async fn copy<R, W>(&mut self, reader: &mut R, writer: &mut W) -> Result<(), String>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let failed = |err: std::io::Error| {
            format!("Передача прервана: {}", display_text(&err.to_string(), 200))
        };
        let mut buffer = vec![0u8; CHUNK];
        loop {
            self.check()?;
            let read = reader.read(&mut buffer).await.map_err(failed)?;
            if read == 0 {
                break;
            }
            writer.write_all(&buffer[..read]).await.map_err(failed)?;
            self.done += read as u64;
            self.emit(false);
        }
        writer.flush().await.map_err(failed)
    }
}

pub(crate) fn summary(
    verb: &str,
    plan_files: usize,
    bytes: u64,
    skipped: usize,
    single: &str,
) -> SftpEvent {
    let mut message = if plan_files == 1 {
        format!(
            "{verb}: «{}» ({}).",
            display_text(single, 160),
            format_size(bytes)
        )
    } else {
        format!("{verb}: файлов {plan_files} ({}).", format_size(bytes))
    };
    if skipped > 0 {
        message.push_str(&format!(" Пропущено ссылок и спецфайлов: {skipped}."));
    }
    SftpEvent::OperationDone { message }
}

pub(crate) fn name_of(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Upload
// ---------------------------------------------------------------------------

pub(crate) async fn plan_upload(locals: &[PathBuf], remote_dir: &str) -> Result<Plan, String> {
    let io = |path: &Path, err: std::io::Error| {
        format!(
            "Не удалось прочитать «{}»: {}",
            display_text(&name_of(path), 120),
            display_text(&err.to_string(), 200)
        )
    };
    let mut plan = Plan::default();
    for local in locals {
        // The item the user picked may itself be a symlink: follow that one.
        let meta = tokio::fs::metadata(local)
            .await
            .map_err(|err| io(local, err))?;
        let target = Path::new(remote_dir).join(remote_file_name(local)?);
        if meta.is_file() {
            plan.push_file(local.clone(), target, meta.len());
            continue;
        }
        if !meta.is_dir() {
            plan.skipped += 1;
            continue;
        }
        let mut stack = vec![(local.clone(), target)];
        while let Some((source, target)) = stack.pop() {
            plan.dirs.push(target.clone());
            let mut reader = tokio::fs::read_dir(&source)
                .await
                .map_err(|err| io(&source, err))?;
            while let Some(entry) = reader.next_entry().await.map_err(|err| io(&source, err))? {
                let path = entry.path();
                let Ok(name) = entry.file_name().into_string() else {
                    plan.skipped += 1;
                    continue;
                };
                let kind = entry.file_type().await.map_err(|err| io(&path, err))?;
                if kind.is_dir() {
                    stack.push((path, target.join(name)));
                } else if kind.is_file() {
                    let size = entry.metadata().await.map_err(|err| io(&path, err))?.len();
                    plan.push_file(path, target.join(name), size);
                } else {
                    plan.skipped += 1;
                }
                plan.check_limit()?;
            }
        }
    }
    plan.check_limit()?;
    Ok(plan)
}

pub async fn upload(
    sftp: &Sftp,
    locals: &[PathBuf],
    remote_dir: &str,
    cancel: &AtomicBool,
    report: Report<'_>,
) -> SftpEvent {
    let result = async {
        let plan = plan_upload(locals, remote_dir).await?;
        let mut meter = Meter {
            report,
            cancel,
            done: 0,
            total: plan.total,
            index: 0,
            count: plan.files.len(),
            label: String::new(),
            last: None,
        };
        for dir in &plan.dirs {
            meter.check()?;
            let mut fs = sftp.fs();
            if let Err(err) = fs.create_dir(dir).await {
                // Merging into an existing directory is fine.
                if !fs
                    .metadata(dir)
                    .await
                    .is_ok_and(|m| m.file_type().is_some_and(|kind| kind.is_dir()))
                {
                    return Err(format!(
                        "Не удалось создать папку «{}»: {}",
                        display_text(&name_of(dir), 120),
                        display_text(&err.to_string(), 300)
                    ));
                }
            }
        }
        for item in &plan.files {
            meter.check()?;
            meter.start_file(&item.source);
            upload_file(sftp, &item.source, &item.target, &mut meter).await?;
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
        Ok::<_, String>(summary(
            "Загружено",
            count,
            meter.done,
            plan.skipped,
            &single,
        ))
    }
    .await;
    result.unwrap_or_else(|message| SftpEvent::Failed { message })
}

/// Upload one local file over the remote file `target`.
pub async fn upload_to(
    sftp: &Sftp,
    local: &Path,
    target: &str,
    cancel: &AtomicBool,
    report: Report<'_>,
) -> Result<(), String> {
    let total = tokio::fs::metadata(local)
        .await
        .map_err(|_| "Локальная копия не найдена.".to_owned())?
        .len();
    let mut meter = Meter {
        report,
        cancel,
        done: 0,
        total,
        index: 0,
        count: 1,
        label: String::new(),
        last: None,
    };
    meter.start_file(local);
    upload_file(sftp, local, Path::new(target), &mut meter).await
}

async fn upload_file(
    sftp: &Sftp,
    local: &Path,
    target: &Path,
    meter: &mut Meter<'_>,
) -> Result<(), String> {
    let name = name_of(target);
    let temp = target.with_file_name(transfer_temp_name(&name, temp_transfer_id()));
    let mut input = tokio::fs::File::open(local).await.map_err(|err| {
        format!(
            "Не удалось открыть локальный файл: {}",
            display_text(&err.to_string(), 200)
        )
    })?;
    // Overwriting keeps the permissions of the old file. They are applied
    // before any data is written, so a private file is never exposed.
    let old_mode = sftp
        .fs()
        .symlink_metadata(target)
        .await
        .ok()
        .filter(|meta| meta.file_type().is_some_and(|kind| kind.is_file()))
        .and_then(|meta| meta.permissions());
    let mut remote_file = sftp.create(&temp).await.map_err(|err| {
        format!(
            "Не удалось создать временный файл на сервере: {}",
            display_text(&err.to_string(), 300)
        )
    })?;
    if let Some(mode) = old_mode {
        if let Err(err) = remote_file.set_permissions(mode).await {
            drop(remote_file);
            let _ = sftp.fs().remove_file(&temp).await;
            return Err(format!(
                "Не удалось сохранить права файла: {}",
                display_text(&err.to_string(), 300)
            ));
        }
    }
    let mut writer = Box::pin(TokioCompatFile::new(remote_file));
    let mut result = meter.copy(&mut input, &mut writer).await;
    drop(writer);
    if result.is_ok() {
        result = replace_remote_file(sftp, &temp, target).await;
    }
    if result.is_err() {
        let _ = sftp.fs().remove_file(&temp).await;
    }
    result
}

// ---------------------------------------------------------------------------
// Download
// ---------------------------------------------------------------------------

/// A server-supplied name must be exactly one path component, otherwise a
/// hostile server could write outside the chosen local directory.
pub(crate) fn is_safe_component(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\\', '\0'])
}

async fn plan_download(sftp: &Sftp, remote: &str, local: &Path) -> Result<Plan, String> {
    let failed = |err: openssh_sftp_client::Error| {
        format!(
            "Не удалось прочитать каталог на сервере: {}",
            display_text(&err.to_string(), 300)
        )
    };
    let mut plan = Plan::default();
    let mut stack = vec![(PathBuf::from(remote), local.to_path_buf())];
    while let Some((source, target)) = stack.pop() {
        plan.dirs.push(target.clone());
        let mut fs = sftp.fs();
        let dir = fs.open_dir(&source).await.map_err(failed)?;
        let mut entries = Box::pin(dir.read_dir());
        while let Some(entry) = entries.next().await {
            let entry = entry.map_err(failed)?;
            let name = entry.filename().to_str();
            if matches!(name, Some(".") | Some("..")) {
                continue;
            }
            let Some(name) = name.filter(|name| is_safe_component(name)) else {
                plan.skipped += 1;
                continue;
            };
            let metadata = entry.metadata();
            match metadata.file_type() {
                Some(kind) if kind.is_dir() => stack.push((source.join(name), target.join(name))),
                Some(kind) if kind.is_file() => plan.push_file(
                    source.join(name),
                    target.join(name),
                    metadata.len().unwrap_or(0),
                ),
                _ => plan.skipped += 1,
            }
            plan.check_limit()?;
        }
    }
    Ok(plan)
}

/// Create `dir` unless it is already a real directory. A symlink in its place
/// is rejected so that a recursive download cannot be redirected elsewhere.
async fn ensure_local_dir(dir: &Path) -> Result<(), String> {
    match tokio::fs::symlink_metadata(dir).await {
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => Err(format!(
            "«{}» уже существует и не является каталогом.",
            display_text(&name_of(dir), 120)
        )),
        Err(_) => tokio::fs::create_dir(dir).await.map_err(|err| {
            format!(
                "Не удалось создать локальную папку: {}",
                display_text(&err.to_string(), 200)
            )
        }),
    }
}

pub async fn download(
    sftp: &Sftp,
    remote: &str,
    local: &Path,
    is_dir: bool,
    cancel: &AtomicBool,
    report: Report<'_>,
) -> SftpEvent {
    let result = async {
        let mut plan = Plan::default();
        plan_item(sftp, &mut plan, remote, local, is_dir).await?;
        run_download(sftp, plan, is_dir, &name_of(local), cancel, report).await
    }
    .await;
    result.unwrap_or_else(|message| SftpEvent::Failed { message })
}

/// Download several remote files and folders into `local_dir`.
pub async fn download_many(
    sftp: &Sftp,
    items: &[(String, bool)],
    local_dir: &Path,
    cancel: &AtomicBool,
    report: Report<'_>,
) -> SftpEvent {
    let result = async {
        let mut plan = Plan::default();
        for (remote, is_dir) in items {
            let name = Path::new(remote)
                .file_name()
                .and_then(|name| name.to_str())
                .filter(|name| is_safe_component(name))
                .ok_or_else(|| "Недопустимое имя файла на сервере.".to_owned())?;
            plan_item(sftp, &mut plan, remote, &local_dir.join(name), *is_dir).await?;
        }
        run_download(sftp, plan, false, &name_of(local_dir), cancel, report).await
    }
    .await;
    result.unwrap_or_else(|message| SftpEvent::Failed { message })
}

async fn plan_item(
    sftp: &Sftp,
    plan: &mut Plan,
    remote: &str,
    local: &Path,
    is_dir: bool,
) -> Result<(), String> {
    if is_dir {
        let folder = plan_download(sftp, remote, local).await?;
        plan.dirs.extend(folder.dirs);
        plan.files.extend(folder.files);
        plan.total += folder.total;
        plan.skipped += folder.skipped;
    } else {
        let size = sftp
            .fs()
            .metadata(remote)
            .await
            .ok()
            .and_then(|meta| meta.len())
            .unwrap_or(0);
        plan.push_file(PathBuf::from(remote), local.to_path_buf(), size);
    }
    plan.check_limit()
}

async fn run_download(
    sftp: &Sftp,
    plan: Plan,
    folder_only: bool,
    name: &str,
    cancel: &AtomicBool,
    report: Report<'_>,
) -> Result<SftpEvent, String> {
    let mut meter = Meter {
        report,
        cancel,
        done: 0,
        total: plan.total,
        index: 0,
        count: plan.files.len(),
        label: String::new(),
        last: None,
    };
    for dir in &plan.dirs {
        meter.check()?;
        ensure_local_dir(dir).await?;
    }
    for item in &plan.files {
        meter.check()?;
        meter.start_file(&item.source);
        download_file(sftp, &item.source, &item.target, &mut meter).await?;
    }
    let count = if folder_only && plan.files.is_empty() {
        1
    } else {
        plan.files.len()
    };
    Ok(summary("Скачано", count, meter.done, plan.skipped, name))
}

async fn download_file(
    sftp: &Sftp,
    remote: &Path,
    local: &Path,
    meter: &mut Meter<'_>,
) -> Result<(), String> {
    let parent = local
        .parent()
        .filter(|parent| parent.is_dir())
        .ok_or_else(|| "Локальный каталог назначения не существует.".to_owned())?;
    let temp = parent.join(transfer_temp_name(&name_of(local), temp_transfer_id()));
    let remote_file = sftp.open(remote).await.map_err(|err| {
        format!(
            "Не удалось открыть удалённый файл: {}",
            display_text(&err.to_string(), 300)
        )
    })?;
    let mut reader = Box::pin(TokioCompatFile::new(remote_file));
    let failed = |err: std::io::Error| {
        format!(
            "Не удалось сохранить локальный файл: {}",
            display_text(&err.to_string(), 200)
        )
    };
    let mut output = tokio::fs::File::create(&temp).await.map_err(failed)?;
    let mut result = meter.copy(&mut reader, &mut output).await;
    if result.is_ok() {
        result = output.sync_all().await.map_err(failed);
    }
    drop(output);
    drop(reader);
    match result {
        Ok(()) => replace_local_file(&temp, local).await,
        Err(message) => {
            let _ = tokio::fs::remove_file(&temp).await;
            Err(message)
        }
    }
}

// ---------------------------------------------------------------------------
// Temporary files and atomic replacement
// ---------------------------------------------------------------------------

pub(crate) fn temp_transfer_id() -> u64 {
    use std::sync::atomic::AtomicU64;
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

pub(crate) fn transfer_temp_name(name: &str, id: u64) -> String {
    format!(".{name}.ferrox-{}-{id}.part", std::process::id())
}

async fn replace_local_file(temp: &Path, target: &Path) -> Result<(), String> {
    if let Ok(meta) = tokio::fs::symlink_metadata(target).await {
        if meta.is_dir() {
            let _ = tokio::fs::remove_file(temp).await;
            return Err("Локальный путь назначения является каталогом.".into());
        }
    }
    if tokio::fs::rename(temp, target).await.is_ok() {
        return Ok(());
    }
    match tokio::fs::remove_file(target).await {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {
            let _ = tokio::fs::remove_file(temp).await;
            return Err("Не удалось заменить существующий локальный файл.".into());
        }
    }
    tokio::fs::rename(temp, target).await.map_err(|_| {
        let _ = std::fs::remove_file(temp);
        "Не удалось переместить скачанный файл в место назначения.".to_owned()
    })
}

async fn replace_remote_file(sftp: &Sftp, temp: &Path, target: &Path) -> Result<(), String> {
    let mut fs = sftp.fs();
    if sftp.support_posix_rename() {
        return fs.rename(temp, target).await.map_err(|err| {
            format!(
                "Не удалось атомарно заменить удалённый файл: {}",
                display_text(&err.to_string(), 300)
            )
        });
    }
    if fs.symlink_metadata(target).await.is_ok() {
        fs.remove_file(target).await.map_err(|err| {
            format!(
                "Не удалось заменить существующий удалённый файл: {}",
                display_text(&err.to_string(), 300)
            )
        })?;
    }
    fs.rename(temp, target).await.map_err(|err| {
        format!(
            "Не удалось переименовать загруженный файл: {}",
            display_text(&err.to_string(), 300)
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_names_cannot_escape_the_download_directory() {
        assert!(is_safe_component("..hidden"));
        for bad in ["", ".", "..", "../x", "a/b", "a\\b"] {
            assert!(!is_safe_component(bad), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn upload_plan_walks_folders_and_skips_symlinks() {
        let root = tempfile::tempdir().unwrap();
        let folder = root.path().join("project");
        std::fs::create_dir_all(folder.join("src")).unwrap();
        std::fs::write(folder.join("src/main.rs"), b"12345").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc", folder.join("link")).unwrap();
        let plan = plan_upload(&[folder], "/srv").await.unwrap();
        assert_eq!(plan.dirs[0], Path::new("/srv/project"));
        assert_eq!(plan.files.len(), 1);
        assert_eq!(plan.files[0].target, Path::new("/srv/project/src/main.rs"));
        assert_eq!(plan.total, 5);
        #[cfg(unix)]
        assert_eq!(plan.skipped, 1);
    }
}
