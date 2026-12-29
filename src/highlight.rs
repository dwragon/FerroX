//! Finds addresses and status words in a terminal line, to colour them as
//! MobaXterm does. Only the painting changes, never the text.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Address,
    Mac,
    Error,
    Warning,
    Ok,
}

const ERRORS: [&str; 7] = [
    "error", "errors", "failed", "failure", "fatal", "denied", "critical",
];
const WARNINGS: [&str; 3] = ["warning", "warn", "timeout"];
const GOOD: [&str; 4] = ["ok", "success", "successful", "active"];

fn is_ipv4(token: &str) -> bool {
    // A trailing port or prefix length belongs to the address.
    let address = token
        .split_once([':', '/'])
        .map_or(token, |(address, rest)| {
            if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
                address
            } else {
                token
            }
        });
    address.parse::<std::net::Ipv4Addr>().is_ok()
}

fn is_mac(token: &str) -> bool {
    token.len() == 17
        && token.bytes().enumerate().all(|(i, b)| {
            if i % 3 == 2 {
                b == b':' || b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

fn classify(token: &str) -> Option<Kind> {
    if is_mac(token) {
        return Some(Kind::Mac);
    }
    if is_ipv4(token) || (token.contains(':') && token.parse::<std::net::Ipv6Addr>().is_ok()) {
        // "::" alone is punctuation far more often than an address.
        return (token.len() > 2).then_some(Kind::Address);
    }
    let word = token.to_ascii_lowercase();
    let word = word.trim_end_matches(':');
    if ERRORS.contains(&word) {
        Some(Kind::Error)
    } else if WARNINGS.contains(&word) {
        Some(Kind::Warning)
    } else if GOOD.contains(&word) {
        Some(Kind::Ok)
    } else {
        None
    }
}

/// One entry per cell of the line.
pub fn scan(line: &[char]) -> Vec<Option<Kind>> {
    let part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-' | '/' | '_');
    let mut marks = vec![None; line.len()];
    let mut start = 0;
    while start < line.len() {
        if !part(line[start]) {
            start += 1;
            continue;
        }
        let mut end = start;
        while end < line.len() && part(line[end]) {
            end += 1;
        }
        // Punctuation that only closes a sentence or a label stays plain.
        let mut last = end;
        while last > start && matches!(line[last - 1], '.' | '-') {
            last -= 1;
        }
        if last > start && line[last - 1] == ':' && !(last >= start + 2 && line[last - 2] == ':') {
            last -= 1;
        }
        let token: String = line[start..last].iter().collect();
        if let Some(kind) = classify(&token) {
            marks[start..last].fill(Some(kind));
        }
        start = end;
    }
    marks
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(text: &str) -> Vec<(String, Kind)> {
        let line: Vec<char> = text.chars().collect();
        let marks = scan(&line);
        let mut out: Vec<(String, Kind)> = Vec::new();
        for (i, mark) in marks.iter().enumerate() {
            let Some(kind) = *mark else { continue };
            if i > 0 && marks[i - 1] == Some(kind) {
                out.last_mut().unwrap().0.push(line[i]);
            } else {
                out.push((line[i].to_string(), kind));
            }
        }
        out
    }

    #[test]
    fn addresses_from_ip_neigh_output() {
        assert_eq!(
            found("192.168.1.207 dev vmbr0 lladdr bc:24:11:0f:90:3a STALE"),
            [
                ("192.168.1.207".to_owned(), Kind::Address),
                ("bc:24:11:0f:90:3a".to_owned(), Kind::Mac),
            ]
        );
    }

    #[test]
    fn words_ports_and_punctuation() {
        assert_eq!(
            found("Error: connect to 10.0.0.1:22 failed."),
            [
                ("Error".to_owned(), Kind::Error),
                ("10.0.0.1:22".to_owned(), Kind::Address),
                ("failed".to_owned(), Kind::Error),
            ]
        );
        assert_eq!(found("fe80::1/64")[..].len(), 0);
        assert_eq!(found("addr fe80::1 ok")[0].1, Kind::Address);
    }

    #[test]
    fn ordinary_text_stays_plain() {
        assert!(found("version 1.2.3, time 12:30:05, std::fs :: terrorist").is_empty());
    }
}
