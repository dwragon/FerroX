//! Server monitor: CPU, memory, disk and network of the machine behind an SSH
//! tab, read from `/proc` over the tab's existing ControlMaster connection.
//!
//! Security properties:
//! * The remote command is a constant; nothing from the profile or from the
//!   server is ever put into it. It only reads.
//! * No new authentication and no fallback to a direct connection.
//! * The answer is untrusted: reads are size-limited, only numbers are parsed
//!   and the host name is sanitized before it is drawn.
//! * The script waits for a line on stdin before every sample, so it ends by
//!   itself when FerroX closes the channel.

use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use crate::sanitize::display_text;

const INTERVAL: Duration = Duration::from_secs(3);
const MAX_LINE: u64 = 1024;
const MAX_LINES: usize = 600;

/// Must not contain a single quote: it is wrapped in one.
const SCRIPT: &str = r#"LC_ALL=C; export LC_ALL
while read -r _; do
echo @begin
echo @host; cat /proc/sys/kernel/hostname
echo @stat; head -n 1 /proc/stat
echo @mem; cat /proc/meminfo
echo @up; cat /proc/uptime
echo @load; cat /proc/loadavg
echo @net; cat /proc/net/dev
echo @disk; df -P -k /
echo @users; who | wc -l
echo @end
done"#;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Stats {
    pub host: String,
    /// `None` until there are two samples to compare.
    pub cpu: Option<f32>,
    pub mem_used_kib: u64,
    pub mem_total_kib: u64,
    pub swap_used_kib: u64,
    pub swap_total_kib: u64,
    pub disk_used_kib: u64,
    pub disk_total_kib: u64,
    /// Bytes per second, received and sent.
    pub net: Option<(f64, f64)>,
    pub uptime_secs: f64,
    pub load: [f32; 3],
    pub users: u32,
}

/// Counters of one sample, kept to compute rates from the next one.
#[derive(Clone, Copy, Debug, Default)]
struct Counters {
    cpu_total: u64,
    cpu_idle: u64,
    rx: u64,
    tx: u64,
    uptime: f64,
}

/// Loopback, bridges and tunnels would count the same bytes twice.
fn counts_as_traffic(name: &str) -> bool {
    !["lo", "veth", "docker", "br-", "virbr", "tun", "tap", "wg"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

fn parse(lines: &[String], previous: Option<Counters>) -> Option<(Stats, Counters)> {
    let mut stats = Stats::default();
    let mut now = Counters::default();
    let mut section = "";
    let (mut available, mut swap_free) = (None, 0);
    let number = |text: Option<&str>| text.and_then(|t| t.parse::<u64>().ok());
    for line in lines {
        if let Some(name) = line.strip_prefix('@') {
            section = name;
            continue;
        }
        let mut fields = line.split_whitespace();
        match section {
            "host" => stats.host = display_text(line.trim(), 40),
            "stat" if fields.next() == Some("cpu") => {
                // user nice system idle iowait irq softirq steal
                let values: Vec<u64> = fields.take(8).filter_map(|f| f.parse().ok()).collect();
                if values.len() >= 4 {
                    now.cpu_total = values.iter().fold(0, |a, b| a.saturating_add(*b));
                    now.cpu_idle =
                        values[3].saturating_add(values.get(4).copied().unwrap_or_default());
                }
            }
            "mem" => match (fields.next(), number(fields.next())) {
                (Some("MemTotal:"), Some(v)) => stats.mem_total_kib = v,
                (Some("MemAvailable:"), Some(v)) => available = Some(v),
                (Some("SwapTotal:"), Some(v)) => stats.swap_total_kib = v,
                (Some("SwapFree:"), Some(v)) => swap_free = v,
                _ => {}
            },
            "up" => now.uptime = fields.next()?.parse().ok()?,
            "load" => {
                for slot in &mut stats.load {
                    *slot = fields.next()?.parse().ok()?;
                }
            }
            "net" => {
                let Some((name, rest)) = line.split_once(':') else {
                    continue;
                };
                if counts_as_traffic(name.trim()) {
                    let values: Vec<&str> = rest.split_whitespace().collect();
                    now.rx = now
                        .rx
                        .saturating_add(number(values.first().copied()).unwrap_or(0));
                    now.tx = now
                        .tx
                        .saturating_add(number(values.get(8).copied()).unwrap_or(0));
                }
            }
            "disk" => {
                let values: Vec<&str> = line.split_whitespace().collect();
                let n = values.len();
                // ... blocks used available capacity mountpoint
                if n >= 6 && values[n - 1] == "/" {
                    let used = number(Some(values[n - 4]))?;
                    let free = number(Some(values[n - 3]))?;
                    stats.disk_used_kib = used;
                    stats.disk_total_kib = used.saturating_add(free);
                }
            }
            "users" => stats.users = fields.next().and_then(|f| f.parse().ok()).unwrap_or(0),
            _ => {}
        }
    }
    if stats.mem_total_kib == 0 || now.cpu_total == 0 {
        return None;
    }
    stats.mem_used_kib = stats.mem_total_kib.saturating_sub(available?);
    stats.swap_used_kib = stats.swap_total_kib.saturating_sub(swap_free);
    stats.uptime_secs = now.uptime;
    if let Some(before) = previous {
        let total = now.cpu_total.saturating_sub(before.cpu_total);
        let idle = now.cpu_idle.saturating_sub(before.cpu_idle);
        if total > 0 {
            stats.cpu = Some((total.saturating_sub(idle)) as f32 / total as f32 * 100.0);
        }
        let seconds = now.uptime - before.uptime;
        if seconds > 0.0 {
            stats.net = Some((
                now.rx.saturating_sub(before.rx) as f64 / seconds,
                now.tx.saturating_sub(before.tx) as f64 / seconds,
            ));
        }
    }
    Some((stats, now))
}

/// One `@begin` … `@end` block. Anything before it (login scripts may print)
/// is skipped; an endless or oversized answer is an error.
fn read_block(reader: &mut impl BufRead) -> Option<Vec<String>> {
    let mut block = Vec::new();
    let mut inside = false;
    for _ in 0..MAX_LINES {
        let mut raw = Vec::new();
        if reader
            .by_ref()
            .take(MAX_LINE)
            .read_until(b'\n', &mut raw)
            .ok()?
            == 0
        {
            return None;
        }
        let line = String::from_utf8_lossy(&raw).trim_end().to_owned();
        match line.as_str() {
            "@begin" => {
                inside = true;
                block.clear();
            }
            "@end" if inside => return Some(block),
            _ if inside => block.push(line),
            _ => {}
        }
    }
    None
}

fn channel_args(socket: &Path) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec!["-F".into(), "none".into(), "-S".into()];
    args.push(socket.as_os_str().to_owned());
    for option in [
        "BatchMode=yes",
        "ConnectTimeout=2",
        "ConnectionAttempts=1",
        "LogLevel=ERROR",
        "ProxyJump=none",
        "ProxyCommand=none",
        "ControlMaster=no",
    ] {
        args.push("-o".into());
        args.push(option.into());
    }
    // Port and host are only used if the socket is gone, and lead nowhere.
    args.extend(["-T", "-p", "9", "none"].map(OsString::from));
    args.push(format!("exec sh -c '{SCRIPT}'").into());
    args
}

/// A running monitor. Dropping it ends the channel.
pub struct Monitor {
    child: Child,
}

impl Monitor {
    pub fn start(
        ssh: &OsString,
        socket: &Path,
        report: impl Fn(Result<Stats, String>) + Send + 'static,
    ) -> Result<Self, String> {
        let mut child = Command::new(ssh)
            .args(channel_args(socket))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|err| format!("Не удалось запустить ssh: {err}"))?;
        let (Some(mut stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            return Err("Нет связи с процессом ssh.".into());
        };
        let mut monitor = Self { child };
        let spawned = std::thread::Builder::new()
            .name("ferrox-monitor".into())
            .spawn(move || {
                let mut reader = BufReader::new(stdout);
                let mut previous = None;
                // The first pause is short so that CPU and network appear soon.
                let mut pause = Duration::from_secs(1);
                while stdin.write_all(b"\n").and_then(|_| stdin.flush()).is_ok() {
                    let Some((stats, counters)) =
                        read_block(&mut reader).and_then(|block| parse(&block, previous))
                    else {
                        break;
                    };
                    previous = Some(counters);
                    report(Ok(stats));
                    std::thread::sleep(pause);
                    pause = INTERVAL;
                }
                report(Err(
                    "нет данных: нужен Linux с /proc и свободный SSH-канал".into()
                ));
            });
        match spawned {
            Ok(_) => Ok(monitor),
            Err(err) => {
                let _ = monitor.child.kill();
                Err(format!("Не удалось запустить поток монитора: {err}"))
            }
        }
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(cpu: &str, rx: u64, uptime: &str) -> Vec<String> {
        format!(
            "@host\nbox\n@stat\ncpu  {cpu}\n@mem\nMemTotal: 1000 kB\nMemAvailable: 250 kB\n\
             SwapTotal: 100 kB\nSwapFree: 40 kB\n@up\n{uptime} 1.0\n@load\n0.5 0.4 0.3 1/2 3\n\
             @net\nInter-| Receive\n    lo: 999 0 0 0 0 0 0 0 999 0\n  eth0:{rx} 0 0 0 0 0 0 0 {rx} 0\n\
             @disk\nFilesystem 1024-blocks Used Available Capacity Mounted on\n\
             /dev/sda1 500 300 100 75% /\n@users\n2"
        )
        .lines()
        .map(str::to_owned)
        .collect()
    }

    #[test]
    fn values_and_rates_are_computed_from_two_samples() {
        let (first, counters) = parse(&sample("100 0 100 800 0", 1000, "10.0"), None).unwrap();
        assert_eq!((first.cpu, first.net), (None, None));
        assert_eq!((first.mem_used_kib, first.swap_used_kib), (750, 60));
        assert_eq!((first.disk_used_kib, first.disk_total_kib), (300, 400));
        assert_eq!((first.users, first.host.as_str()), (2, "box"));
        let next = sample("150 0 150 900 0", 7000, "13.0");
        let (second, _) = parse(&next, Some(counters)).unwrap();
        assert_eq!(second.cpu, Some(50.0));
        assert_eq!(second.net, Some((2000.0, 2000.0)));
    }

    #[test]
    fn garbage_and_oversized_answers_are_rejected() {
        assert!(parse(&["hello".into()], None).is_none());
        let noisy = "motd\n@begin\n@host\na\n@end\n";
        assert_eq!(read_block(&mut noisy.as_bytes()).unwrap().len(), 2);
        let endless = "x".repeat(2_000_000);
        assert!(read_block(&mut endless.as_bytes()).is_none());
        assert!(!SCRIPT.contains('\''));
    }
}
