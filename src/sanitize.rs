//! Sanitizers for untrusted text that is rendered in the GUI chrome.
//!
//! Remote banners, window titles, SFTP names and error strings never reach a
//! widget verbatim. Terminal *content* is different: it is interpreted only by
//! the VTE engine and never used as an egui label.

/// Convert untrusted text into a short, single-line label.
///
/// Control characters (including ESC), bidirectional overrides/isolates,
/// zero-width characters and line separators are replaced with `�`. All
/// remaining characters are drawn as ordinary glyphs by egui, which never
/// interprets ANSI or terminal escape syntax.
pub fn display_text(input: &str, max_chars: usize) -> String {
    let mut output = String::with_capacity(input.len().min(max_chars * 4));
    let mut truncated = false;
    for (written, ch) in input.chars().enumerate() {
        if written >= max_chars {
            truncated = true;
            break;
        }
        let safe = if is_untrusted_control(ch) { '�' } else { ch };
        output.push(safe);
    }
    if truncated {
        output.push('…');
    }
    output
}

fn is_untrusted_control(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{200B}'
                | '\u{200C}'
                | '\u{200D}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

/// Whether pasted text holds a character that the reader cannot see (or
/// takes for an ordinary space) but the shell receives.
fn is_hidden(ch: char) -> bool {
    !matches!(ch, '\n' | '\t')
        && (is_untrusted_control(ch)
            || matches!(
                ch,
                '\u{00A0}'
                    | '\u{115F}'
                    | '\u{1160}'
                    | '\u{180E}'
                    | '\u{2000}'..='\u{200A}'
                    | '\u{202F}'
                    | '\u{205F}'
                    | '\u{3000}'
                    | '\u{3164}'
                    | '\u{E0000}'..='\u{E007F}'
            ))
}

/// Number of hidden characters; a Windows line ending does not count.
pub fn hidden_count(text: &str) -> usize {
    text.replace("\r\n", "\n")
        .chars()
        .filter(|&c| is_hidden(c))
        .count()
}

/// The lines of a paste with every hidden character written out as `⟨U+XXXX⟩`.
pub fn reveal_lines(text: &str, max_lines: usize, max_chars: usize) -> Vec<String> {
    text.replace("\r\n", "\n")
        .split_terminator('\n')
        .take(max_lines)
        .map(|line| {
            let mut out = String::new();
            for (index, ch) in line.chars().enumerate() {
                if index >= max_chars {
                    out.push('…');
                    break;
                }
                if is_hidden(ch) {
                    out.push_str(&format!("⟨U+{:04X}⟩", u32::from(ch)));
                } else if ch == '\t' {
                    out.push_str("    ");
                } else {
                    out.push(ch);
                }
            }
            out
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_escapes_are_neutralized() {
        let evil = "ok\x1b]0;pwned\x07\x1b[31mred";
        let out = display_text(evil, 120);
        assert!(!out.contains('\x1b'));
        assert!(!out.contains('\x07'));
        assert!(out.contains("ok"));
        assert!(out.contains("pwned"));
    }

    #[test]
    fn newlines_and_bidi_overrides_cannot_change_layout_or_spoof() {
        let out = display_text("a\nb\u{202E}txt.exe\u{2066}c", 120);
        assert!(!out.contains('\n'));
        assert!(!out.contains('\u{202E}'));
        assert!(!out.contains('\u{2066}'));
        assert!(out.contains('a'));
        assert!(out.contains("txt.exe"));
    }

    #[test]
    fn hidden_characters_in_a_paste_are_counted_and_shown() {
        assert_eq!(hidden_count("ls -la\r\ncd /tmp\n\techo ok"), 0);
        let evil = "rm\u{00A0}x\u{202E}\x1b\rboo";
        assert_eq!(hidden_count(evil), 4);
        assert_eq!(
            reveal_lines(evil, 10, 100),
            ["rm⟨U+00A0⟩x⟨U+202E⟩⟨U+001B⟩⟨U+000D⟩boo"]
        );
    }

    #[test]
    fn truncation_is_visible_and_counted_in_characters_not_bytes() {
        assert_eq!(display_text("abcdef", 3), "abc…");
        assert_eq!(display_text("абвгд", 4), "абвг…");
        assert_eq!(display_text("abc", 3), "abc");
    }
}
