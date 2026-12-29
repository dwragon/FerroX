//! Saved passwords in one encrypted file, unlocked by a master password.
//!
//! The key is derived with Argon2id and the entries are sealed with
//! XChaCha20-Poly1305 (both from RustCrypto). The header is authenticated too,
//! so its parameters cannot be changed unnoticed. Nothing here, or in the
//! interface, shows a stored password: it only goes to the server it belongs
//! to.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::rand_core::RngCore;
use chacha20poly1305::aead::{Aead, KeyInit, OsRng, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

pub const MIN_MASTER_LENGTH: usize = 8;

/// 64 MiB, 3 passes: about a quarter of a second on a desktop.
const MEMORY_KIB: u32 = 64 * 1024;
const PASSES: u32 = 3;

#[derive(Serialize, Deserialize)]
struct File {
    version: u32,
    memory_kib: u32,
    passes: u32,
    salt: String,
    nonce: String,
    data: String,
}

#[derive(Default, Serialize, Deserialize)]
struct Entries {
    #[serde(default)]
    secrets: BTreeMap<String, String>,
}

impl Drop for Entries {
    fn drop(&mut self) {
        self.secrets.values_mut().for_each(|value| value.zeroize());
    }
}

/// An unlocked vault. The key and the passwords stay in memory until it is
/// dropped.
pub struct Vault {
    path: PathBuf,
    key: Zeroizing<[u8; 32]>,
    salt: Vec<u8>,
    memory_kib: u32,
    passes: u32,
    entries: Entries,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Result<Vec<u8>, String> {
    let digits: Option<Vec<u8>> = text
        .chars()
        .map(|c| c.to_digit(16).map(|d| d as u8))
        .collect();
    match digits {
        Some(d) if d.len() % 2 == 0 => Ok(d.chunks(2).map(|p| p[0] * 16 + p[1]).collect()),
        _ => Err("Файл хранилища повреждён.".into()),
    }
}

fn derive(
    master: &str,
    salt: &[u8],
    memory_kib: u32,
    passes: u32,
) -> Result<Zeroizing<[u8; 32]>, String> {
    // A tampered file must not make the program allocate without limit.
    if !(8 * 1024..=1024 * 1024).contains(&memory_kib) || !(1..=10).contains(&passes) {
        return Err("Файл хранилища повреждён.".into());
    }
    let params = Params::new(memory_kib, passes, 1, Some(32)).map_err(|e| e.to_string())?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(master.as_bytes(), salt, key.as_mut())
        .map_err(|e| e.to_string())?;
    Ok(key)
}

fn header(memory_kib: u32, passes: u32, salt: &[u8]) -> Vec<u8> {
    format!("ferrox-vault 1 {memory_kib} {passes} {}", hex(salt)).into_bytes()
}

fn read(path: &Path) -> Result<File, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("Не прочитать хранилище: {e}"))?;
    let file: File = toml::from_str(&text).map_err(|_| "Файл хранилища повреждён.".to_owned())?;
    if file.version != 1 {
        return Err("Хранилище создано более новой версией FerroX.".into());
    }
    Ok(file)
}

fn unseal(file: &File, key: &[u8; 32], salt: &[u8]) -> Result<Entries, String> {
    let nonce = unhex(&file.nonce)?;
    if nonce.len() != 24 {
        return Err("Файл хранилища повреждён.".into());
    }
    let data = unhex(&file.data)?;
    let plain = XChaCha20Poly1305::new(key.into())
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &data,
                aad: &header(file.memory_kib, file.passes, salt),
            },
        )
        .map_err(|_| "Неверный мастер-пароль (или файл повреждён).".to_owned())?;
    let plain = Zeroizing::new(plain);
    std::str::from_utf8(&plain)
        .ok()
        .and_then(|text| toml::from_str(text).ok())
        .ok_or_else(|| "Файл хранилища повреждён.".into())
}

pub fn check_master(master: &str) -> Result<(), String> {
    if master.chars().count() < MIN_MASTER_LENGTH {
        return Err(format!(
            "Мастер-пароль должен быть не короче {MIN_MASTER_LENGTH} знаков."
        ));
    }
    Ok(())
}

impl Vault {
    pub fn create(path: &Path, master: &str) -> Result<Self, String> {
        check_master(master)?;
        let mut salt = vec![0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let vault = Self {
            path: path.to_owned(),
            key: derive(master, &salt, MEMORY_KIB, PASSES)?,
            salt,
            memory_kib: MEMORY_KIB,
            passes: PASSES,
            entries: Entries::default(),
        };
        vault.save()?;
        Ok(vault)
    }

    pub fn open(path: &Path, master: &str) -> Result<Self, String> {
        let file = read(path)?;
        let salt = unhex(&file.salt)?;
        let key = derive(master, &salt, file.memory_kib, file.passes)?;
        let entries = unseal(&file, &key, &salt)?;
        Ok(Self {
            path: path.to_owned(),
            key,
            salt,
            memory_kib: file.memory_kib,
            passes: file.passes,
            entries,
        })
    }

    pub fn get(&self, target: &str) -> Option<Zeroizing<String>> {
        self.entries
            .secrets
            .get(target)
            .cloned()
            .map(Zeroizing::new)
    }

    pub fn contains(&self, target: &str) -> bool {
        self.entries.secrets.contains_key(target)
    }

    pub fn len(&self) -> usize {
        self.entries.secrets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.secrets.is_empty()
    }

    /// Store a password, or forget it with `None`.
    pub fn set(&mut self, target: &str, secret: Option<&str>) -> Result<(), String> {
        self.reload();
        match secret {
            Some(secret) => {
                self.entries
                    .secrets
                    .insert(target.to_owned(), secret.to_owned());
            }
            None => {
                self.entries.secrets.remove(target);
            }
        }
        self.save()
    }

    pub fn clear(&mut self) -> Result<(), String> {
        self.entries = Entries::default();
        self.save()
    }

    /// Re-encrypt everything under a new master password.
    pub fn change_master(&mut self, old: &str, new: &str) -> Result<(), String> {
        check_master(new)?;
        if derive(old, &self.salt, self.memory_kib, self.passes)?.as_ref() != self.key.as_ref() {
            return Err("Текущий мастер-пароль неверен.".into());
        }
        self.reload();
        let mut salt = vec![0u8; 16];
        OsRng.fill_bytes(&mut salt);
        self.key = derive(new, &salt, MEMORY_KIB, PASSES)?;
        self.salt = salt;
        (self.memory_kib, self.passes) = (MEMORY_KIB, PASSES);
        self.save()
    }

    /// Pick up what another FerroX window has saved since.
    fn reload(&mut self) {
        if let Ok(entries) = read(&self.path).and_then(|file| unseal(&file, &self.key, &self.salt))
        {
            self.entries = entries;
        }
    }

    fn save(&self) -> Result<(), String> {
        let plain =
            Zeroizing::new(toml::to_string(&self.entries).map_err(|e| format!("Хранилище: {e}"))?);
        let mut nonce = [0u8; 24];
        OsRng.fill_bytes(&mut nonce);
        let data = XChaCha20Poly1305::new(self.key.as_ref().into())
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plain.as_bytes(),
                    aad: &header(self.memory_kib, self.passes, &self.salt),
                },
            )
            .map_err(|_| "Не удалось зашифровать хранилище.".to_owned())?;
        let file = File {
            version: 1,
            memory_kib: self.memory_kib,
            passes: self.passes,
            salt: hex(&self.salt),
            nonce: hex(&nonce),
            data: hex(&data),
        };
        let text = toml::to_string(&file).map_err(|e| format!("Хранилище: {e}"))?;
        let write = || -> std::io::Result<()> {
            let parent = self.path.parent().unwrap_or(Path::new("."));
            fs::create_dir_all(parent)?;
            // Created with mode 0600, then renamed over the old file.
            let mut temp = tempfile::NamedTempFile::new_in(parent)?;
            temp.write_all(text.as_bytes())?;
            temp.as_file().sync_all()?;
            temp.persist(&self.path).map_err(|e| e.error)?;
            Ok(())
        };
        write().map_err(|e| format!("Не удалось сохранить хранилище: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords_survive_reopening_and_are_not_readable_in_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.toml");
        let mut vault = Vault::create(&path, "correct horse").unwrap();
        vault
            .set("password ann@srv:22", Some("s3cret-value"))
            .unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert!(!text.contains("s3cret") && !text.contains("ann@srv"));
        assert!(!text.contains(&hex(b"s3cret-value")));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        assert!(Vault::open(&path, "wrong horse!").is_err());
        let mut vault = Vault::open(&path, "correct horse").unwrap();
        assert_eq!(
            vault.get("password ann@srv:22").unwrap().as_str(),
            "s3cret-value"
        );

        assert!(vault.change_master("nope nope", "another one").is_err());
        vault.change_master("correct horse", "another one").unwrap();
        assert!(Vault::open(&path, "correct horse").is_err());
        assert_eq!(Vault::open(&path, "another one").unwrap().len(), 1);
    }

    #[test]
    fn changed_files_and_short_master_passwords_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.toml");
        assert!(Vault::create(&path, "short").is_err());
        Vault::create(&path, "long enough").unwrap();
        let text = fs::read_to_string(&path).unwrap();
        fs::write(&path, text.replace("passes = 3", "passes = 2")).unwrap();
        assert!(Vault::open(&path, "long enough").is_err());
        fs::write(
            &path,
            text.replace("memory_kib = 65536", "memory_kib = 4000000000"),
        )
        .unwrap();
        assert!(Vault::open(&path, "long enough").is_err());
    }
}
