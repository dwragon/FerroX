//! Passwords from a running KeePassXC, over the protocol its own browser
//! extension speaks (`keepassxc-protocol.md`).
//!
//! The database password never comes near FerroX: KeePassXC unlocks itself,
//! asks the user to allow the connection and returns only the entries whose
//! URL matches. Messages on the local socket are sealed with NaCl `box`.

use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use crypto_box::aead::{Aead, AeadCore, OsRng};
use crypto_box::{PublicKey, SalsaBox, SecretKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroizing;

const SOCKET_NAME: &str = "org.keepassxc.KeePassXC.BrowserServer";
/// The user may be reading a KeePassXC dialog.
const WAIT: Duration = Duration::from_secs(90);
const MAX_REPLY: u64 = 1024 * 1024;

/// One database that allowed this computer's FerroX.
#[derive(Clone, Serialize, Deserialize)]
pub struct Association {
    /// The name the user typed in KeePassXC.
    pub id: String,
    /// Public identification key, as stored in the database.
    pub key: String,
    pub database: String,
}

#[derive(Default, Serialize, Deserialize)]
struct Store {
    #[serde(default)]
    databases: Vec<Association>,
}

pub struct Entry {
    pub login: String,
    pub name: String,
    pub password: Zeroizing<String>,
}

fn candidates() -> Vec<PathBuf> {
    if let Some(path) = std::env::var_os("FERROX_KEEPASS_SOCKET") {
        return vec![path.into()];
    }
    let mut found = Vec::new();
    if let Some(run) = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from) {
        found.push(run.join("app/org.keepassxc.KeePassXC").join(SOCKET_NAME));
        found.push(run.join(SOCKET_NAME));
    }
    found.push(Path::new("/tmp").join(SOCKET_NAME));
    found
}

/// The socket of a KeePassXC run by this user. A socket in `/tmp` could be
/// planted by someone else, so the owner is checked.
fn socket() -> Option<PathBuf> {
    let own = std::fs::metadata("/proc/self").ok()?.uid();
    candidates()
        .into_iter()
        .find(|path| std::fs::metadata(path).is_ok_and(|meta| meta.uid() == own))
}

pub fn available() -> bool {
    socket().is_some()
}

/// libsodium's `sodium_increment`: little-endian plus one.
fn increment(nonce: &mut [u8]) {
    for byte in nonce {
        let (next, carry) = byte.overflowing_add(1);
        *byte = next;
        if !carry {
            break;
        }
    }
}

struct Session {
    stream: UnixStream,
    cipher: SalsaBox,
    client_id: String,
    public: String,
}

fn read_reply(stream: &UnixStream, action: &str) -> Result<Value, String> {
    let mut replies =
        serde_json::Deserializer::from_reader(stream.take(MAX_REPLY)).into_iter::<Value>();
    // Signals such as "database-unlocked" may arrive in between.
    for reply in replies.by_ref().take(8) {
        let reply = reply.map_err(|_| "KeePassXC не ответил.".to_owned())?;
        if reply["action"] == action {
            return Ok(reply);
        }
    }
    Err("KeePassXC не ответил.".into())
}

fn explain(reply: &Value) -> String {
    let code = reply["errorCode"]
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| reply["errorCode"].to_string());
    match code.as_str() {
        "1" => "База KeePassXC заблокирована: разблокируйте её и повторите.".into(),
        "6" => "Доступ отклонён в KeePassXC.".into(),
        "8" => "KeePassXC не связан с FerroX.".into(),
        "15" => "В базе нет записей для этого адреса.".into(),
        _ => format!(
            "KeePassXC: {}",
            crate::sanitize::display_text(reply["error"].as_str().unwrap_or("ошибка"), 120)
        ),
    }
}

impl Session {
    fn open() -> Result<Self, String> {
        let path = socket().ok_or(
            "KeePassXC не найден. Запустите его и включите «Настройки → Интеграция с браузерами».",
        )?;
        let fail = |err: std::io::Error| format!("Нет связи с KeePassXC: {err}");
        let mut stream = UnixStream::connect(path).map_err(fail)?;
        stream.set_read_timeout(Some(WAIT)).map_err(fail)?;
        stream.set_write_timeout(Some(WAIT)).map_err(fail)?;
        let secret = SecretKey::generate(&mut OsRng);
        let public = BASE64.encode(secret.public_key().as_bytes());
        let client_id = BASE64.encode(SalsaBox::generate_nonce(&mut OsRng));
        let nonce = BASE64.encode(SalsaBox::generate_nonce(&mut OsRng));
        let hello = json!({
            "action": "change-public-keys",
            "publicKey": public,
            "nonce": nonce,
            "clientID": client_id,
        });
        stream
            .write_all(hello.to_string().as_bytes())
            .map_err(fail)?;
        let reply = read_reply(&stream, "change-public-keys")?;
        let host: [u8; 32] = reply["publicKey"]
            .as_str()
            .and_then(|key| BASE64.decode(key).ok())
            .and_then(|key| key.try_into().ok())
            .ok_or_else(|| explain(&reply))?;
        Ok(Self {
            stream,
            cipher: SalsaBox::new(&PublicKey::from(host), &secret),
            client_id,
            public,
        })
    }

    fn request(&mut self, message: Value) -> Result<Value, String> {
        let action = message["action"].as_str().unwrap_or_default().to_owned();
        let mut nonce = SalsaBox::generate_nonce(&mut OsRng);
        let text = Zeroizing::new(message.to_string());
        let sealed = self
            .cipher
            .encrypt(&nonce, text.as_bytes())
            .map_err(|_| "Не удалось зашифровать запрос.".to_owned())?;
        let envelope = json!({
            "action": action,
            "message": BASE64.encode(sealed),
            "nonce": BASE64.encode(nonce),
            "clientID": self.client_id,
            "triggerUnlock": "true",
        });
        self.stream
            .write_all(envelope.to_string().as_bytes())
            .map_err(|err| format!("Нет связи с KeePassXC: {err}"))?;
        let reply = read_reply(&self.stream, &action)?;
        let Some(sealed) = reply["message"]
            .as_str()
            .and_then(|m| BASE64.decode(m).ok())
        else {
            return Err(explain(&reply));
        };
        // The answer is sealed with our nonce plus one, so an old answer
        // cannot be replayed.
        increment(&mut nonce);
        let open = Zeroizing::new(
            self.cipher
                .decrypt(&nonce, sealed.as_slice())
                .map_err(|_| "Ответ KeePassXC не прошёл проверку.".to_owned())?,
        );
        let answer: Value =
            serde_json::from_slice(&open).map_err(|_| "Непонятный ответ KeePassXC.".to_owned())?;
        if answer["success"] != "true" {
            return Err(explain(&answer));
        }
        Ok(answer)
    }

    /// The saved association of the open database, or a new one, which the
    /// user confirms in KeePassXC.
    fn associate(&mut self, path: &Path) -> Result<Association, String> {
        let database = self.request(json!({"action": "get-databasehash"}))?["hash"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let mut store: Store = std::fs::read_to_string(path)
            .ok()
            .and_then(|text| toml::from_str(&text).ok())
            .unwrap_or_default();
        if let Some(known) = store.databases.iter().find(|a| a.database == database) {
            let check = json!({"action": "test-associate", "id": known.id, "key": known.key});
            if self.request(check).is_ok() {
                return Ok(known.clone());
            }
        }
        let identity = BASE64.encode(SecretKey::generate(&mut OsRng).public_key().as_bytes());
        let answer = self.request(json!({
            "action": "associate",
            "key": self.public,
            "idKey": identity,
        }))?;
        let id = answer["id"]
            .as_str()
            .ok_or_else(|| "KeePassXC не подтвердил связь.".to_owned())?;
        let association = Association {
            id: id.to_owned(),
            key: identity,
            database: database.clone(),
        };
        store.databases.retain(|a| a.database != database);
        store.databases.push(association.clone());
        save(path, &store).map_err(|err| format!("Не удалось сохранить связь: {err}"))?;
        Ok(association)
    }
}

/// Written with owner-only permissions: the key lets a program ask for
/// entries without a new confirmation.
fn save(path: &Path, store: &Store) -> std::io::Result<()> {
    let text = toml::to_string(store).map_err(std::io::Error::other)?;
    let parent = path.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent)?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(text.as_bytes())?;
    temp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

/// Entries for `url`. When `login` matches some of them, only those are
/// returned.
pub fn logins(store: &Path, url: &str, login: &str) -> Result<Vec<Entry>, String> {
    let mut session = Session::open()?;
    let association = session.associate(store)?;
    let mut answer = session.request(json!({
        "action": "get-logins",
        "url": url,
        "keys": [{"id": association.id, "key": association.key}],
    }))?;
    let mut entries = Vec::new();
    if let Some(list) = answer["entries"].as_array_mut() {
        for item in list {
            let text = |v: &Value| v.as_str().unwrap_or_default().to_owned();
            let password = match item["password"].take() {
                Value::String(password) => Zeroizing::new(password),
                _ => continue,
            };
            entries.push(Entry {
                login: text(&item["login"]),
                name: text(&item["name"]),
                password,
            });
        }
    }
    if entries.iter().any(|e| e.login == login) {
        entries.retain(|e| e.login == login);
    }
    if entries.is_empty() {
        return Err("В базе нет записей для этого адреса.".into());
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonce_increment_carries() {
        let mut nonce = [255, 255, 0, 7];
        increment(&mut nonce);
        assert_eq!(nonce, [0, 0, 1, 7]);
    }
}
