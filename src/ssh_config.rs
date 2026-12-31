//! Import from OpenSSH client configuration (`~/.ssh/config`).
//!
//! The file is only read. Nothing in it is executed: `Match exec`,
//! `ProxyCommand` and the like are recognised and left alone, which is why
//! `ssh -G` (it runs `Match exec`) is not used here.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::import::Imported;
use crate::session::{expand_tilde, AuthMethod, Connection, JumpHost, Profile};

const MAX_FILE_SIZE: u64 = 1024 * 1024;
const MAX_FILES: usize = 64;
const MAX_DEPTH: usize = 8;
const MAX_SESSIONS: usize = 500;
const FOLDER: &str = "SSH config";

/// Every `Host` line that must match (nested includes add more).
type Condition = Vec<Vec<String>>;

struct Entry {
    condition: Condition,
    key: String,
    value: String,
}

#[derive(Default)]
struct Config {
    entries: Vec<Entry>,
    aliases: Vec<String>,
    seen: BTreeSet<String>,
    files: usize,
    match_blocks: usize,
}

/// Split a line into the keyword and its arguments.
fn tokens(line: &str) -> Option<(String, Vec<String>)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let end = line
        .find(|c: char| c.is_whitespace() || c == '=')
        .unwrap_or(line.len());
    let key = line[..end].to_ascii_lowercase();
    let rest = line[end..].trim_start();
    let rest = rest.strip_prefix('=').unwrap_or(rest);
    let mut args = Vec::new();
    let mut word = String::new();
    let mut quoted = false;
    let mut started = false;
    for c in rest.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                started = true;
            }
            '#' if !quoted && !started => break,
            c if c.is_whitespace() && !quoted => {
                if started {
                    args.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            c => {
                word.push(c);
                started = true;
            }
        }
    }
    if started {
        args.push(word);
    }
    Some((key, args))
}

/// `*` and `?` wildcards, as in ssh_config(5).
fn glob(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    let (mut p, mut t) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        if p < pattern.len() && (pattern[p] == '?' || pattern[p] == text[t]) {
            p += 1;
            t += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some((p, t));
            p += 1;
        } else if let Some((at, from)) = star {
            p = at + 1;
            t = from + 1;
            star = Some((at, from + 1));
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|&c| c == '*')
}

fn host_line_matches(patterns: &[String], alias: &str) -> bool {
    let mut positive = false;
    for pattern in patterns {
        match pattern.strip_prefix('!') {
            Some(negated) if glob(negated, alias) => return false,
            Some(_) => {}
            None => positive |= glob(pattern, alias),
        }
    }
    positive
}

/// Files named by one `Include` argument; relative ones live in `base`.
fn included(argument: &str, base: &Path) -> Vec<PathBuf> {
    let mut path = expand_tilde(argument);
    if path.is_relative() {
        path = base.join(path);
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_owned();
    if !name.contains(['*', '?']) {
        return vec![path];
    }
    let Some(dir) = path.parent() else {
        return Vec::new();
    };
    let Ok(listing) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut found: Vec<PathBuf> = listing
        .filter_map(|entry| entry.ok())
        .filter(|entry| {
            let file = entry.file_name().to_string_lossy().into_owned();
            (!file.starts_with('.') || name.starts_with('.')) && glob(&name, &file)
        })
        .map(|entry| entry.path())
        .collect();
    found.sort();
    found
}

impl Config {
    fn load(
        &mut self,
        path: &Path,
        base: &Path,
        outer: &Condition,
        depth: usize,
    ) -> Result<(), String> {
        if self.files >= MAX_FILES || depth > MAX_DEPTH {
            return Err("Слишком много вложенных Include.".into());
        }
        self.files += 1;
        let meta =
            std::fs::metadata(path).map_err(|err| format!("Не удалось открыть файл: {err}"))?;
        if !meta.is_file() {
            return Err("Это не обычный файл.".into());
        }
        if meta.len() > MAX_FILE_SIZE {
            return Err("Файл слишком большой для конфигурации SSH.".into());
        }
        let bytes =
            std::fs::read(path).map_err(|err| format!("Не удалось прочитать файл: {err}"))?;
        self.parse(&String::from_utf8_lossy(&bytes), base, outer, depth)
    }

    fn parse(
        &mut self,
        text: &str,
        base: &Path,
        outer: &Condition,
        depth: usize,
    ) -> Result<(), String> {
        let mut condition = outer.clone();
        for line in text.lines() {
            let Some((key, args)) = tokens(line) else {
                continue;
            };
            match key.as_str() {
                "host" => {
                    for alias in &args {
                        if !alias.contains(['*', '?', '!']) && self.seen.insert(alias.clone()) {
                            self.aliases.push(alias.clone());
                        }
                    }
                    condition = outer.clone();
                    condition.push(args);
                }
                "match" => {
                    condition = outer.clone();
                    if !(args.len() == 1 && args[0].eq_ignore_ascii_case("all")) {
                        self.match_blocks += 1;
                        // A line without patterns matches no host.
                        condition.push(Vec::new());
                    }
                }
                "include" => {
                    for argument in &args {
                        for file in included(argument, base) {
                            // ssh ignores an Include that names nothing.
                            if file.is_file() {
                                self.load(&file, base, &condition, depth + 1)?;
                            }
                        }
                    }
                }
                _ => {
                    if let Some(value) = args.first() {
                        self.entries.push(Entry {
                            condition: condition.clone(),
                            value: if key == "proxycommand" {
                                args.join(" ")
                            } else {
                                value.clone()
                            },
                            key,
                        });
                    }
                }
            }
        }
        Ok(())
    }

    fn values<'a>(&'a self, alias: &'a str) -> impl Iterator<Item = (&'a str, &'a str)> + 'a {
        self.entries
            .iter()
            .filter(move |e| {
                e.condition
                    .iter()
                    .all(|line| host_line_matches(line, alias))
            })
            .map(|e| (e.key.as_str(), e.value.as_str()))
    }

    /// As in ssh, the first value found for a keyword wins.
    fn first<'a>(&'a self, alias: &'a str, key: &str) -> Option<&'a str> {
        self.values(alias).find(|(k, _)| *k == key).map(|(_, v)| v)
    }
}

struct Target {
    host: String,
    port: Option<u16>,
    username: Option<String>,
    auth: AuthMethod,
    /// The identity file uses a token we cannot expand.
    lost_key: bool,
}

fn expand_tokens(text: &str, values: &[(char, &str)]) -> Option<String> {
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.next()? {
            '%' => out.push('%'),
            token => out.push_str(values.iter().find(|(t, _)| *t == token)?.1),
        }
    }
    (!out.contains("${")).then_some(out)
}

fn resolve(config: &Config, alias: &str) -> Option<Target> {
    let host = match config.first(alias, "hostname") {
        Some(name) => expand_tokens(name, &[('h', alias)])?,
        None => alias.to_owned(),
    };
    let port = match config.first(alias, "port") {
        Some(text) => Some(text.parse::<u16>().ok().filter(|p| *p != 0)?),
        None => None,
    };
    let username = config.first(alias, "user").map(str::to_owned);
    let mut auth = AuthMethod::Agent;
    let mut lost_key = false;
    if let Some(path) = config
        .first(alias, "identityfile")
        .filter(|p| !p.eq_ignore_ascii_case("none"))
    {
        let local = std::env::var("USER").unwrap_or_default();
        let remote = username.clone().unwrap_or_else(|| local.clone());
        let values = [
            ('h', host.as_str()),
            ('r', remote.as_str()),
            ('u', local.as_str()),
            ('d', "~"),
        ];
        match expand_tokens(path, &values) {
            Some(path) => auth = AuthMethod::PrivateKey { path },
            None => lost_key = true,
        }
    }
    Some(Target {
        host,
        port,
        username,
        auth,
        lost_key,
    })
}

enum Proxy {
    Direct,
    Jump(JumpHost),
    Unsupported,
}

fn proxy(config: &Config, alias: &str, default_user: &str) -> Proxy {
    let Some((key, value)) = config
        .values(alias)
        .find(|(k, _)| matches!(*k, "proxyjump" | "proxycommand"))
    else {
        return Proxy::Direct;
    };
    if value.eq_ignore_ascii_case("none") {
        return Proxy::Direct;
    }
    if key == "proxycommand" || value.contains(',') {
        return Proxy::Unsupported;
    }
    let value = value.strip_prefix("ssh://").unwrap_or(value);
    let value = value.trim_end_matches('/');
    let (user, rest) = match value.rsplit_once('@') {
        Some((user, rest)) => (Some(user.to_owned()), rest),
        None => (None, value),
    };
    let (name, port) = if let Some(inner) = rest.strip_prefix('[') {
        let Some((name, tail)) = inner.split_once(']') else {
            return Proxy::Unsupported;
        };
        (name, tail.strip_prefix(':'))
    } else {
        match rest.split_once(':') {
            // A bare IPv6 address has more than one colon.
            Some((name, port)) if !port.contains(':') => (name, Some(port)),
            _ => (rest, None),
        }
    };
    let port = match port {
        Some(text) => match text.parse::<u16>() {
            Ok(port) if port != 0 => Some(port),
            _ => return Proxy::Unsupported,
        },
        None => None,
    };
    // A chain of two hops cannot be saved in one profile.
    // A `Host *` line also matches the jump host itself; ssh does not loop there.
    if config
        .first(name, "proxyjump")
        .is_some_and(|next| !next.eq_ignore_ascii_case("none") && next != value)
    {
        return Proxy::Unsupported;
    }
    let Some(target) = resolve(config, name) else {
        return Proxy::Unsupported;
    };
    Proxy::Jump(JumpHost {
        host: target.host,
        port: port.or(target.port).unwrap_or(22),
        username: user
            .or(target.username)
            .unwrap_or_else(|| default_user.to_owned()),
        auth: target.auth,
    })
}

fn build(config: &Config, default_user: &str) -> Imported {
    let default_user = default_user.trim();
    let mut result = Imported {
        match_blocks: config.match_blocks,
        ..Imported::default()
    };
    for alias in &config.aliases {
        if result.profiles.len() >= MAX_SESSIONS {
            result.invalid += 1;
            continue;
        }
        let Some(target) = resolve(config, alias) else {
            result.invalid += 1;
            continue;
        };
        let jump = match proxy(config, alias, default_user) {
            Proxy::Direct => None,
            // `Host * / ProxyJump gate` also covers the gate itself.
            Proxy::Jump(hop)
                if hop.host == target.host && hop.port == target.port.unwrap_or(22) =>
            {
                None
            }
            Proxy::Jump(hop) => Some(hop),
            Proxy::Unsupported => {
                // Without its proxy the session would go the wrong way.
                result.unsupported_proxy += 1;
                continue;
            }
        };
        let no_user = target.username.is_none();
        let name: String = alias.chars().take(80).collect();
        let mut profile = Profile::new(
            name,
            Connection::Ssh {
                host: target.host,
                port: target.port.unwrap_or(22),
                username: target.username.unwrap_or_else(|| default_user.to_owned()),
                auth: target.auth,
            },
        );
        profile.group = Some(FOLDER.to_owned());
        profile.jump = jump;
        if profile.validate().is_err() {
            result.invalid += 1;
            continue;
        }
        result.without_user += usize::from(no_user);
        result.lost_keys += usize::from(target.lost_key);
        result.profiles.push(profile);
    }
    result
}

pub fn read(path: &Path, default_user: &str) -> Result<Imported, String> {
    let base = expand_tilde("~/.ssh");
    let mut config = Config::default();
    config.load(path, &base, &Vec::new(), 0)?;
    Ok(build(&config, default_user))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Imported {
        let mut config = Config::default();
        config
            .parse(text, Path::new("/nonexistent"), &Vec::new(), 0)
            .unwrap();
        build(&config, "me")
    }

    fn ssh(profile: &Profile) -> (&str, u16, &str, &AuthMethod) {
        match &profile.connection {
            Connection::Ssh {
                host,
                port,
                username,
                auth,
            } => (host, *port, username, auth),
            _ => panic!("not ssh"),
        }
    }

    #[test]
    fn first_value_wins_and_wildcards_fill_the_rest() {
        let found = parse(
            "Host web\n  HostName=10.0.0.1\n  User admin\n  IdentityFile \"~/.ssh/my key\"\n\
             Host db db2 # two names\n  Port 2222\n\
             Host * !db2\n  User common\n",
        );
        assert_eq!(found.profiles.len(), 3);
        let (host, port, user, auth) = ssh(&found.profiles[0]);
        assert_eq!((host, port, user), ("10.0.0.1", 22, "admin"));
        assert_eq!(
            auth,
            &AuthMethod::PrivateKey {
                path: "~/.ssh/my key".into()
            }
        );
        assert_eq!(ssh(&found.profiles[1]).2, "common");
        assert_eq!(ssh(&found.profiles[2]).2, "me");
        assert_eq!(found.without_user, 1);
    }

    #[test]
    fn jump_hosts_resolve_and_commands_are_never_taken() {
        let found = parse(
            "Host gate\n HostName gate.example.org\n User hop\n Port 2200\n\
             Host inner\n ProxyJump gate\n\
             Host evil\n ProxyCommand sh -c 'id'\n\
             Host chain\n ProxyJump a,b\n\
             Match exec \"touch /tmp/x\"\n User nobody\n",
        );
        let names: Vec<&str> = found.profiles.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["gate", "inner"]);
        let jump = found.profiles[1].jump.as_ref().unwrap();
        assert_eq!(
            (jump.host.as_str(), jump.port, jump.username.as_str()),
            ("gate.example.org", 2200, "hop")
        );
        assert_eq!(found.unsupported_proxy, 2);
        assert_eq!(found.match_blocks, 1);
        assert_eq!(ssh(&found.profiles[1]).2, "me");
    }

    #[test]
    fn dangerous_values_are_rejected() {
        let found = parse("Host x\n HostName -oProxyCommand=id\n");
        assert!(found.profiles.is_empty());
        assert_eq!(found.invalid, 1);
    }

    #[test]
    fn globs() {
        assert!(glob("*.example.org", "a.example.org"));
        assert!(glob("web?", "web1"));
        assert!(!glob("web?", "web"));
        assert!(glob("*a*b", "xxaxxb"));
    }
}
