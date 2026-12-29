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
    fn truncation_is_visible_and_counted_in_characters_not_bytes() {
        assert_eq!(display_text("abcdef", 3), "abc…");
        assert_eq!(display_text("абвгд", 4), "абвг…");
        assert_eq!(display_text("abc", 3), "abc");
    }
}
