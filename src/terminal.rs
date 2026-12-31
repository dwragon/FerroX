//! Terminal model built on `alacritty_terminal`'s VTE/grid implementation.
//!
//! FerroX owns only the renderer and keyboard mapping. Escape sequences, UTF-8
//! decoding, grapheme composition, wide cells, reflow, the alternate screen,
//! scrollback and terminal modes are handled by Alacritty's mature engine.

use crate::schemes::scheme;
use alacritty_terminal::event::{Event, EventListener, WindowSize};
use alacritty_terminal::grid::{Dimensions, Scroll};
use alacritty_terminal::index::{Boundary, Direction};
use alacritty_terminal::index::{Column, Line, Point, Side};
use alacritty_terminal::selection::{Selection, SelectionType};
use alacritty_terminal::term::cell::{Cell, Flags};
use alacritty_terminal::term::color::Colors;
use alacritty_terminal::term::search::{RegexIter, RegexSearch};
use alacritty_terminal::term::{Config, Osc52, RenderableContent, Term, TermMode};
use alacritty_terminal::vte::ansi::{
    Color as VteColor, CursorShape, CursorStyle, NamedColor, Processor, Rgb,
};
use eframe::egui::{Color32, Key, Modifiers};
use std::sync::{Arc, Mutex};

use crate::sanitize::display_text;

pub const INITIAL_ROWS: u16 = 30;
pub const INITIAL_COLS: u16 = 100;
pub const SCROLLBACK_LINES: usize = 10_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionStatus {
    Connecting,
    Connected,
    Closed(String),
    Failed(String),
}

impl SessionStatus {
    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Closed(_) | Self::Failed(_))
    }

    pub fn short_label(&self) -> &'static str {
        match self {
            Self::Connecting => "подключение…",
            Self::Connected => "на связи",
            Self::Closed(_) => "завершено",
            Self::Failed(_) => "ошибка",
        }
    }

    pub fn detail(&self) -> Option<&str> {
        match self {
            Self::Closed(reason) | Self::Failed(reason) if !reason.is_empty() => Some(reason),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct TermDimensions {
    rows: usize,
    cols: usize,
}

impl Dimensions for TermDimensions {
    fn total_lines(&self) -> usize {
        self.rows
    }

    fn screen_lines(&self) -> usize {
        self.rows
    }

    fn columns(&self) -> usize {
        self.cols
    }
}

struct UiSignals {
    replies: Vec<Vec<u8>>,
    title: Option<String>,
    /// Unmodified copy of the latest title, used to follow the shell folder.
    raw_title: Option<String>,
    bell: bool,
    size: WindowSize,
}

/// Event sink for engine events that need host involvement.
///
/// Clipboard requests are intentionally ignored in both directions. Combined
/// with `Osc52::Disabled`, terminal output can never read or overwrite the
/// desktop clipboard. Titles are sanitized before they are stored.
#[derive(Clone)]
pub struct UiEventListener {
    signals: Arc<Mutex<UiSignals>>,
}

impl EventListener for UiEventListener {
    fn send_event(&self, event: Event) {
        match event {
            Event::Title(title) => {
                if let Ok(mut signals) = self.signals.lock() {
                    signals.title = Some(display_text(&title, 160));
                    signals.raw_title = (title.len() <= 1024).then_some(title);
                }
            }
            Event::ResetTitle => {
                if let Ok(mut signals) = self.signals.lock() {
                    signals.title = None;
                }
            }
            Event::PtyWrite(text) => {
                if let Ok(mut signals) = self.signals.lock() {
                    signals.replies.push(text.into_bytes());
                }
            }
            Event::Bell => {
                if let Ok(mut signals) = self.signals.lock() {
                    signals.bell = true;
                }
            }
            Event::ColorRequest(index, formatter) => {
                let rgb = color_for_request(index);
                if let Ok(mut signals) = self.signals.lock() {
                    signals.replies.push(formatter(rgb).into_bytes());
                }
            }
            Event::TextAreaSizeRequest(formatter) => {
                if let Ok(mut signals) = self.signals.lock() {
                    let reply = formatter(signals.size);
                    signals.replies.push(reply.into_bytes());
                }
            }
            // ClipboardStore / ClipboardLoad are deliberately not handled.
            // The engine is configured with Osc52::Disabled as a second layer.
            _ => {}
        }
    }
}

/// Counting stops here; a longer scrollback shows "N+".
const MAX_COUNTED_MATCHES: usize = 10_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SearchOutcome {
    NotFound,
    BadPattern,
    /// `index` is 1-based; 0 when the match lies beyond the counted ones.
    Found {
        index: usize,
        total: usize,
        more: bool,
    },
}

pub struct TerminalBuffer {
    term: Term<UiEventListener>,
    processor: Processor,
    signals: Arc<Mutex<UiSignals>>,
    rows: u16,
    cols: u16,
    status: SessionStatus,
    generation: u64,
    wake: Option<Arc<dyn Fn() + Send + Sync>>,
    /// Receives a plain-text copy of everything processed.
    pub log: Option<crate::sessionlog::SessionLog>,
}

pub type SharedTerminal = Arc<Mutex<TerminalBuffer>>;

impl TerminalBuffer {
    pub fn new() -> Self {
        let signals = Arc::new(Mutex::new(UiSignals {
            size: WindowSize {
                num_lines: INITIAL_ROWS,
                num_cols: INITIAL_COLS,
                cell_width: 8,
                cell_height: 16,
            },
            replies: Vec::new(),
            title: None,
            raw_title: None,
            bell: false,
        }));
        let listener = UiEventListener {
            signals: Arc::clone(&signals),
        };
        let config = Config {
            scrolling_history: SCROLLBACK_LINES,
            osc52: Osc52::Disabled,
            kitty_keyboard: false,
            default_cursor_style: CursorStyle {
                shape: CursorShape::Block,
                blinking: false,
            },
            ..Config::default()
        };
        let term = Term::new(
            config,
            &TermDimensions {
                rows: INITIAL_ROWS as usize,
                cols: INITIAL_COLS as usize,
            },
            listener,
        );
        Self {
            term,
            processor: Processor::new(),
            signals,
            rows: INITIAL_ROWS,
            cols: INITIAL_COLS,
            status: SessionStatus::Connecting,
            generation: 0,
            wake: None,
            log: None,
        }
    }

    pub fn shared() -> SharedTerminal {
        Arc::new(Mutex::new(Self::new()))
    }

    pub fn process(&mut self, bytes: &[u8]) {
        self.processor.advance(&mut self.term, bytes);
        if let Some(log) = &mut self.log {
            log.write(bytes, self.cols);
        }
        self.generation = self.generation.wrapping_add(1);
        self.wake_ui();
    }

    /// Append a local diagnostic line. The text is sanitized before being
    /// embedded in an ANSI-coloured line, so an error message containing a
    /// remote filename cannot inject escape sequences of its own.
    pub fn diagnostic(&mut self, text: &str) {
        let safe = display_text(text, 1000);
        let seq = format!("\r\n\x1b[0m\x1b[38;5;203m[FerroX] {safe}\x1b[0m\r\n");
        self.process(seq.as_bytes());
    }

    pub fn resize(&mut self, rows: u16, cols: u16) {
        let rows = rows.clamp(2, 500);
        let cols = cols.clamp(2, 1000);
        if rows == self.rows && cols == self.cols {
            return;
        }
        let size = TermDimensions {
            rows: rows as usize,
            cols: cols as usize,
        };
        self.term.resize(size);
        self.rows = rows;
        self.cols = cols;
        if let Ok(mut signals) = self.signals.lock() {
            signals.size.num_lines = rows;
            signals.size.num_cols = cols;
        }
        self.generation = self.generation.wrapping_add(1);
        self.wake_ui();
    }

    /// Install a cheap "wake the GUI" callback (for example
    /// `egui::Context::request_repaint`). Workers call it when output or a
    /// status change arrives so the UI does not need to poll at 60 Hz.
    pub fn set_wake_hook(&mut self, hook: Arc<dyn Fn() + Send + Sync>) {
        self.wake = Some(hook);
    }

    fn wake_ui(&self) {
        if let Some(hook) = &self.wake {
            hook();
        }
    }

    pub fn rows(&self) -> u16 {
        self.rows
    }

    pub fn cols(&self) -> u16 {
        self.cols
    }

    /// The text on screen, rows run together.
    pub fn visible_text(&self) -> String {
        self.term
            .renderable_content()
            .display_iter
            .map(|cell| cell.c)
            .collect()
    }

    pub fn status(&self) -> &SessionStatus {
        &self.status
    }

    pub fn set_status(&mut self, status: SessionStatus) {
        self.status = status;
        self.generation = self.generation.wrapping_add(1);
        self.wake_ui();
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn term(&self) -> &Term<UiEventListener> {
        &self.term
    }

    pub fn renderable_content(&self) -> RenderableContent<'_> {
        self.term.renderable_content()
    }

    pub fn mode(&self) -> TermMode {
        *self.term.mode()
    }

    pub fn display_offset(&self) -> usize {
        self.term.grid().display_offset()
    }

    pub fn history_size(&self) -> usize {
        self.term.grid().history_size()
    }

    /// Positive values scroll towards older output. Alacritty clamps at the
    /// beginning and end of its scrollback.
    pub fn scroll_up(&mut self, lines: i32) {
        self.term.scroll_display(Scroll::Delta(lines));
        self.generation = self.generation.wrapping_add(1);
        self.wake_ui();
    }

    pub fn scroll_to_bottom(&mut self) {
        self.term.scroll_display(Scroll::Bottom);
        self.generation = self.generation.wrapping_add(1);
        self.wake_ui();
    }

    pub fn take_replies(&mut self) -> Vec<Vec<u8>> {
        self.signals
            .lock()
            .map(|mut signals| std::mem::take(&mut signals.replies))
            .unwrap_or_default()
    }

    pub fn take_title(&mut self) -> Option<String> {
        self.signals
            .lock()
            .ok()
            .and_then(|mut signals| signals.title.take())
    }

    pub fn raw_title(&self) -> Option<String> {
        self.signals
            .lock()
            .ok()
            .and_then(|signals| signals.raw_title.clone())
    }

    pub fn take_bell(&mut self) -> bool {
        self.signals
            .lock()
            .map(|mut signals| std::mem::replace(&mut signals.bell, false))
            .unwrap_or(false)
    }

    pub fn update_metrics(&mut self, cell_width: u16, cell_height: u16) {
        if let Ok(mut signals) = self.signals.lock() {
            if signals.size.cell_width != cell_width || signals.size.cell_height != cell_height {
                signals.size.cell_width = cell_width;
                signals.size.cell_height = cell_height;
            }
        }
    }

    pub fn set_focused(&mut self, focused: bool) {
        if self.term.is_focused != focused {
            self.term.is_focused = focused;
        }
    }

    pub fn start_selection(&mut self, row: u16, col: u16) {
        let offset = self.term.grid().display_offset() as i32;
        let point = Point::new(
            Line(row as i32 - offset),
            Column((col as usize).min(self.cols as usize - 1)),
        );
        self.term.selection = Some(Selection::new(SelectionType::Simple, point, Side::Left));
    }

    pub fn update_selection(&mut self, row: u16, col: u16) {
        let offset = self.term.grid().display_offset() as i32;
        let point = Point::new(
            Line(row as i32 - offset),
            Column((col as usize).min(self.cols as usize - 1)),
        );
        if let Some(selection) = self.term.selection.as_mut() {
            selection.update(point, Side::Right);
        }
    }

    pub fn clear_selection(&mut self) {
        self.term.selection = None;
    }

    pub fn has_selection(&self) -> bool {
        self.term
            .selection
            .as_ref()
            .is_some_and(|selection| !selection.is_empty())
    }

    /// Grid line where the wrapped line that contains `line` starts.
    fn wrapped_start(&self, mut line: Line) -> Line {
        let grid = self.term.grid();
        let last = self.term.last_column();
        while line > self.term.topmost_line()
            && grid[line - 1i32][last].flags.contains(Flags::WRAPLINE)
        {
            line -= 1i32;
        }
        line
    }

    /// Text from the start of `line` up to `end`, following wrapped rows.
    fn wrapped_text(&self, mut line: Line, end: Option<Point>) -> String {
        let grid = self.term.grid();
        let last = self.term.last_column();
        let mut text = String::new();
        loop {
            for column in 0..=last.0 {
                if end.is_some_and(|end| end == Point::new(line, Column(column))) {
                    return text;
                }
                let cell = &grid[line][Column(column)];
                if !cell_is_spacer(cell.flags) {
                    text.push_str(&cell_text(cell));
                }
            }
            if !grid[line][last].flags.contains(Flags::WRAPLINE)
                || line >= self.term.bottommost_line()
            {
                return text;
            }
            line += 1i32;
        }
    }

    pub fn selection_text(&self) -> Option<String> {
        self.term.selection_to_string()
    }

    /// Select the next occurrence of `query`, older or newer than the current
    /// selection, and scroll to it. Upper case makes the search exact; without
    /// `regex` every character stands for itself.
    pub fn find(&mut self, query: &str, older: bool, regex: bool) -> SearchOutcome {
        let pattern = if regex {
            query.to_owned()
        } else {
            let mut pattern = String::with_capacity(query.len());
            for c in query.chars() {
                if r"\.+*?()|[]{}^$#&-~".contains(c) {
                    pattern.push('\\');
                }
                pattern.push(c);
            }
            pattern
        };
        if pattern.is_empty() {
            return SearchOutcome::NotFound;
        }
        let Ok(mut regex) = RegexSearch::new(&pattern) else {
            return SearchOutcome::BadPattern;
        };
        let selected = self
            .term
            .selection
            .as_ref()
            .and_then(|selection| selection.to_range(&self.term));
        let (origin, direction) = match (selected, older) {
            (Some(range), true) => (
                range.start.sub(&self.term, Boundary::None, 1),
                Direction::Left,
            ),
            (Some(range), false) => (
                range.end.add(&self.term, Boundary::None, 1),
                Direction::Right,
            ),
            (None, true) => (
                Point::new(self.term.bottommost_line(), self.term.last_column()),
                Direction::Left,
            ),
            (None, false) => (
                Point::new(self.term.topmost_line(), Column(0)),
                Direction::Right,
            ),
        };
        let Some(found) = self
            .term
            .search_next(&mut regex, origin, direction, Side::Left, None)
        else {
            return SearchOutcome::NotFound;
        };
        // Where this match stands among all of them, oldest first.
        let top = Point::new(self.term.topmost_line(), Column(0));
        let bottom = Point::new(self.term.bottommost_line(), self.term.last_column());
        let (mut index, mut total) = (0, 0);
        for one in RegexIter::new(top, bottom, Direction::Right, &self.term, &mut regex)
            .take(MAX_COUNTED_MATCHES)
        {
            total += 1;
            if one.start() == found.start() {
                index = total;
            }
        }
        let mut selection = Selection::new(SelectionType::Simple, *found.start(), Side::Left);
        selection.update(*found.end(), Side::Right);
        self.term.selection = Some(selection);
        self.term.scroll_to_point(*found.start());
        self.generation = self.generation.wrapping_add(1);
        self.wake_ui();
        SearchOutcome::Found {
            index,
            total,
            more: total >= MAX_COUNTED_MATCHES,
        }
    }

    pub fn set_selection(&mut self, row_a: u16, col_a: u16, row_b: u16, col_b: u16) {
        let offset = self.term.grid().display_offset() as i32;
        let clamp_col = |c: u16| Column((c as usize).min(self.cols as usize - 1));
        let a = Point::new(Line(row_a as i32 - offset), clamp_col(col_a));
        let b = Point::new(Line(row_b as i32 - offset), clamp_col(col_b));
        let (first, second) = if a <= b { (a, b) } else { (b, a) };
        let mut selection = Selection::new(SelectionType::Simple, first, Side::Left);
        selection.update(second, Side::Right);
        self.term.selection = Some(selection);
    }
}

impl Default for TerminalBuffer {
    fn default() -> Self {
        Self::new()
    }
}

fn ctrl_letter(key: Key) -> Option<u8> {
    use Key::*;
    let name = match key {
        A => 'a',
        B => 'b',
        C => 'c',
        D => 'd',
        E => 'e',
        F => 'f',
        G => 'g',
        H => 'h',
        I => 'i',
        J => 'j',
        K => 'k',
        L => 'l',
        M => 'm',
        N => 'n',
        O => 'o',
        P => 'p',
        Q => 'q',
        R => 'r',
        S => 's',
        T => 't',
        U => 'u',
        V => 'v',
        W => 'w',
        X => 'x',
        Y => 'y',
        Z => 'z',
        _ => return None,
    };
    Some((name as u8) & 0x1f)
}

fn plain_letter(key: Key) -> Option<u8> {
    use Key::*;
    Some(match key {
        A => b'a',
        B => b'b',
        C => b'c',
        D => b'd',
        E => b'e',
        F => b'f',
        G => b'g',
        H => b'h',
        I => b'i',
        J => b'j',
        K => b'k',
        L => b'l',
        M => b'm',
        N => b'n',
        O => b'o',
        P => b'p',
        Q => b'q',
        R => b'r',
        S => b's',
        T => b't',
        U => b'u',
        V => b'v',
        W => b'w',
        X => b'x',
        Y => b'y',
        Z => b'z',
        _ => return None,
    })
}

fn modifier_parameter(modifiers: Modifiers, include_shift: bool) -> u8 {
    let shift = u8::from(include_shift && modifiers.shift);
    1 + shift + u8::from(modifiers.alt) * 2 + u8::from(modifiers.ctrl) * 4
}

fn modified_csi(final_byte: char, modifiers: Modifiers) -> Vec<u8> {
    format!(
        "\x1b[1;{}{}",
        modifier_parameter(modifiers, true),
        final_byte
    )
    .into_bytes()
}

impl crate::macros::Screen for TerminalBuffer {
    fn line_row(&self) -> usize {
        let start = self.wrapped_start(self.term.grid().cursor.point.line);
        (self.term.history_size() as i32 + start.0).max(0) as usize
    }

    fn before_cursor(&self) -> String {
        let cursor = self.term.grid().cursor.point;
        self.wrapped_text(self.wrapped_start(cursor.line), Some(cursor))
    }

    fn line_at(&self, row: usize) -> String {
        let line = Line(row as i32 - self.term.history_size() as i32);
        if line < self.term.topmost_line() || line > self.term.bottommost_line() {
            return String::new();
        }
        self.wrapped_text(line, None)
    }

    fn full_screen(&self) -> bool {
        self.term.mode().contains(TermMode::ALT_SCREEN)
    }
}

/// Encode keys which must not be delivered as plain `Event::Text`.
///
/// Returns `None` for ordinary printable keys: the caller forwards `Event::Text`
/// for those instead, which preserves the user's keyboard layout and Unicode input.
pub fn encode_key(key: Key, modifiers: Modifiers, application_cursor: bool) -> Option<Vec<u8>> {
    use Key::*;

    // AltGr is reported as Ctrl+Alt by several windowing backends. For a letter
    // that combination is text input, not an emacs-style chord.
    if modifiers.ctrl && modifiers.alt && plain_letter(key).is_some() {
        return None;
    }

    let special = matches!(
        key,
        Enter
            | Backspace
            | Tab
            | Escape
            | ArrowUp
            | ArrowDown
            | ArrowLeft
            | ArrowRight
            | Home
            | End
            | PageUp
            | PageDown
            | Insert
            | Delete
            | F1
            | F2
            | F3
            | F4
            | F5
            | F6
            | F7
            | F8
            | F9
            | F10
            | F11
            | F12
    );

    if special {
        let bytes = match key {
            Enter => b"\r".to_vec(),
            Backspace => {
                if modifiers.ctrl {
                    vec![0x08]
                } else {
                    vec![0x7f]
                }
            }
            Tab => {
                if modifiers.shift {
                    b"\x1b[Z".to_vec()
                } else {
                    b"\t".to_vec()
                }
            }
            Escape => vec![0x1b],
            ArrowUp | ArrowDown | ArrowRight | ArrowLeft | Home | End => {
                let letter = match key {
                    ArrowUp => 'A',
                    ArrowDown => 'B',
                    ArrowRight => 'C',
                    ArrowLeft => 'D',
                    Home => 'H',
                    End => 'F',
                    _ => unreachable!(),
                };
                if modifiers.shift || modifiers.alt || modifiers.ctrl {
                    modified_csi(letter, modifiers)
                } else if application_cursor {
                    format!("\x1bO{letter}").into_bytes()
                } else {
                    format!("\x1b[{letter}").into_bytes()
                }
            }
            PageUp | PageDown | Insert | Delete => {
                let number = match key {
                    Insert => 2,
                    Delete => 3,
                    PageUp => 5,
                    PageDown => 6,
                    _ => unreachable!(),
                };
                if modifiers.shift || modifiers.alt || modifiers.ctrl {
                    format!("\x1b[{number};{}~", modifier_parameter(modifiers, true)).into_bytes()
                } else {
                    format!("\x1b[{number}~").into_bytes()
                }
            }
            F1 | F2 | F3 | F4 => {
                let letter = match key {
                    F1 => 'P',
                    F2 => 'Q',
                    F3 => 'R',
                    F4 => 'S',
                    _ => unreachable!(),
                };
                if modifiers.shift || modifiers.alt || modifiers.ctrl {
                    modified_csi(letter, modifiers)
                } else {
                    format!("\x1bO{letter}").into_bytes()
                }
            }
            F5 | F6 | F7 | F8 | F9 | F10 | F11 | F12 => {
                let number = match key {
                    F5 => 15,
                    F6 => 17,
                    F7 => 18,
                    F8 => 19,
                    F9 => 20,
                    F10 => 21,
                    F11 => 23,
                    F12 => 24,
                    _ => unreachable!(),
                };
                if modifiers.shift || modifiers.alt || modifiers.ctrl {
                    format!("\x1b[{number};{}~", modifier_parameter(modifiers, true)).into_bytes()
                } else {
                    format!("\x1b[{number}~").into_bytes()
                }
            }
            _ => unreachable!(),
        };
        if modifiers.alt && matches!(key, Enter | Backspace | Tab | Escape) {
            let mut prefixed = vec![0x1b];
            prefixed.extend(bytes);
            return Some(prefixed);
        }
        return Some(bytes);
    }

    if modifiers.ctrl {
        if let Some(byte) = ctrl_letter(key) {
            return Some(vec![byte]);
        }
        let byte = match key {
            Space | Num2 => 0x00,
            OpenBracket => 0x1b,
            Backslash => 0x1c,
            CloseBracket => 0x1d,
            Backtick => 0x1e,
            Minus | Slash => 0x1f,
            _ => return None,
        };
        return Some(vec![byte]);
    }

    if modifiers.alt {
        if let Some(byte) = plain_letter(key) {
            return Some(vec![0x1b, byte]);
        }
    }

    None
}

/// Prepare clipboard text for a terminal paste.
///
/// In bracketed-paste mode an embedded end marker could break out of the
/// bracket and let an application interpret the rest as typed commands. Such
/// markers are removed; the remaining data stays inside one bracketed paste.
pub fn prepare_paste(text: &str, bracketed: bool) -> Vec<u8> {
    let normalized = text.replace("\r\n", "\r").replace('\n', "\r");
    let mut clean = normalized.replace('\0', "");
    if bracketed {
        while clean.contains("\x1b[201~") {
            clean = clean.replace("\x1b[201~", "");
        }
        let mut out = Vec::with_capacity(clean.len() + 12);
        out.extend_from_slice(b"\x1b[200~");
        out.extend_from_slice(clean.as_bytes());
        out.extend_from_slice(b"\x1b[201~");
        out
    } else {
        clean.into_bytes()
    }
}

pub fn rgb(value: u32) -> Color32 {
    Color32::from_rgb(
        ((value >> 16) & 0xff) as u8,
        ((value >> 8) & 0xff) as u8,
        (value & 0xff) as u8,
    )
}

fn rgb32(rgb: Rgb) -> Color32 {
    Color32::from_rgb(rgb.r, rgb.g, rgb.b)
}

fn indexed_rgb(index: u8) -> Color32 {
    let index = index as usize;
    if index < 16 {
        return rgb(scheme().ansi[index]);
    }
    if index < 232 {
        const LEVELS: [u8; 6] = [0, 95, 135, 175, 215, 255];
        let n = index - 16;
        return Color32::from_rgb(LEVELS[(n / 36) % 6], LEVELS[(n / 6) % 6], LEVELS[n % 6]);
    }
    let level = 8 + 10 * (index as u8 - 232);
    Color32::from_rgb(level, level, level)
}

fn named_rgb(name: NamedColor, bold: bool) -> Color32 {
    use NamedColor::*;
    match name {
        Foreground | BrightForeground => rgb(scheme().fg),
        DimForeground => mix(rgb(scheme().fg), rgb(scheme().bg), 0.4),
        Background => rgb(scheme().bg),
        Cursor => rgb(scheme().cursor),
        _ => {
            let number = name as usize;
            if number <= BrightWhite as usize {
                let mut index = number;
                if bold && index < 8 {
                    index += 8;
                }
                rgb(scheme().ansi[index])
            } else if (DimBlack as usize..=DimWhite as usize).contains(&number) {
                let base = number - DimBlack as usize;
                mix(rgb(scheme().ansi[base]), rgb(scheme().bg), 0.35)
            } else {
                rgb(scheme().fg)
            }
        }
    }
}

/// Resolve an Alacritty VTE colour, including OSC 4 overrides in `colors`.
pub fn resolve_color(
    color: &VteColor,
    colors: &Colors,
    default: Color32,
    bold: bool,
    is_foreground: bool,
) -> Color32 {
    match color {
        VteColor::Named(name) => {
            if let Some(custom) = colors[*name] {
                return rgb32(custom);
            }
            match name {
                NamedColor::Foreground
                | NamedColor::BrightForeground
                | NamedColor::DimForeground => default,
                NamedColor::Background => rgb(scheme().bg),
                _ => named_rgb(*name, is_foreground && bold),
            }
        }
        VteColor::Spec(rgb) => rgb32(*rgb),
        VteColor::Indexed(index) => {
            if let Some(custom) = colors[*index as usize] {
                return rgb32(custom);
            }
            let index = if is_foreground && bold && *index < 8 {
                *index + 8
            } else {
                *index
            };
            indexed_rgb(index)
        }
    }
}

fn color_for_request(index: usize) -> Rgb {
    let value = match index {
        0..=255 => indexed_rgb(index as u8),
        258 => rgb(scheme().cursor),
        259..=266 => {
            let base = index - 259;
            mix(rgb(scheme().ansi[base]), rgb(scheme().bg), 0.35)
        }
        267 => rgb(scheme().fg),
        _ => rgb(scheme().bg),
    };
    Rgb {
        r: value.r(),
        g: value.g(),
        b: value.b(),
    }
}

pub fn mix(a: Color32, b: Color32, amount: f32) -> Color32 {
    let amount = amount.clamp(0.0, 1.0);
    let c = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * amount).round() as u8;
    Color32::from_rgb(c(a.r(), b.r()), c(a.g(), b.g()), c(a.b(), b.b()))
}

/// Paint a single cell's glyph on top of the background pass.
pub fn cell_text(cell: &Cell) -> String {
    let mut text = String::new();
    text.push(cell.c);
    if let Some(extra) = cell.zerowidth() {
        text.extend(extra.iter().copied());
    }
    text
}

pub fn cell_is_spacer(flags: Flags) -> bool {
    flags.intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_walks_through_matches_and_counts_them() {
        let mut term = TerminalBuffer::new();
        term.process(b"one a.b\r\nabb two\r\nthree a.b");
        let found = |index, total| SearchOutcome::Found {
            index,
            total,
            more: false,
        };
        assert_eq!(term.find("a.b", true, false), found(2, 2));
        let newest = term.term.selection.as_ref().unwrap().to_range(&term.term);
        assert_eq!(term.find("a.b", true, false), found(1, 2));
        let older = term.term.selection.as_ref().unwrap().to_range(&term.term);
        assert!(older.unwrap().start < newest.unwrap().start);
        assert_eq!(term.find("absent", true, false), SearchOutcome::NotFound);
        term.term.selection = None;
        assert_eq!(term.find("a.b", false, true), found(1, 3));
        assert_eq!(term.find("a(", false, true), SearchOutcome::BadPattern);
    }

    fn mods(ctrl: bool, shift: bool, alt: bool) -> Modifiers {
        Modifiers {
            alt,
            ctrl,
            shift,
            mac_cmd: false,
            command: ctrl,
        }
    }

    #[test]
    fn characters_are_left_to_text_events_so_layouts_work() {
        assert_eq!(encode_key(Key::A, mods(false, false, false), false), None);
        assert_eq!(encode_key(Key::A, mods(false, true, false), false), None);
        assert_eq!(
            encode_key(Key::A, mods(true, false, false), false),
            Some(vec![0x01])
        );
        assert_eq!(
            encode_key(Key::C, mods(true, false, false), false),
            Some(vec![0x03])
        );
        assert_eq!(
            encode_key(Key::Space, mods(true, false, false), false),
            Some(vec![0])
        );
    }

    #[test]
    fn editable_keys_and_cursor_modes() {
        assert_eq!(
            encode_key(Key::Enter, mods(false, false, false), false),
            Some(b"\r".to_vec())
        );
        assert_eq!(
            encode_key(Key::Backspace, mods(false, false, false), false),
            Some(vec![0x7f])
        );
        assert_eq!(
            encode_key(Key::Tab, mods(false, true, false), false),
            Some(b"\x1b[Z".to_vec())
        );
        assert_eq!(
            encode_key(Key::ArrowUp, mods(false, false, false), false),
            Some(b"\x1b[A".to_vec())
        );
        assert_eq!(
            encode_key(Key::ArrowUp, mods(false, false, false), true),
            Some(b"\x1bOA".to_vec())
        );
        assert_eq!(
            encode_key(Key::ArrowLeft, mods(true, true, false), false),
            Some(b"\x1b[1;6D".to_vec())
        );
    }

    #[test]
    fn function_and_navigation_keys_match_xterm() {
        assert_eq!(
            encode_key(Key::Home, mods(false, false, false), false),
            Some(b"\x1b[H".to_vec())
        );
        assert_eq!(
            encode_key(Key::End, mods(false, false, false), true),
            Some(b"\x1bOF".to_vec())
        );
        assert_eq!(
            encode_key(Key::PageUp, mods(false, false, false), false),
            Some(b"\x1b[5~".to_vec())
        );
        assert_eq!(
            encode_key(Key::F1, mods(false, false, false), false),
            Some(b"\x1bOP".to_vec())
        );
        assert_eq!(
            encode_key(Key::F5, mods(false, false, false), false),
            Some(b"\x1b[15~".to_vec())
        );
        assert_eq!(
            encode_key(Key::F12, mods(true, false, false), false),
            Some(b"\x1b[24;5~".to_vec())
        );
    }

    #[test]
    fn alt_gr_is_text_but_alt_is_an_escape_prefix() {
        assert_eq!(encode_key(Key::Q, mods(true, false, true), false), None);
        assert_eq!(
            encode_key(Key::B, mods(false, false, true), false),
            Some(vec![0x1b, b'b'])
        );
        assert_eq!(
            encode_key(Key::Enter, mods(false, false, true), false),
            Some(b"\x1b\r".to_vec())
        );
    }

    #[test]
    fn paste_normalizes_newlines_and_cannot_escape_brackets() {
        assert_eq!(prepare_paste("a\r\nb\nc", false), b"a\rb\rc".to_vec());
        assert_eq!(prepare_paste("a\0b", false), b"ab".to_vec());
        let bracketed = prepare_paste("ok\x1b[201~rm -rf /", true);
        assert!(bracketed.starts_with(b"\x1b[200~"));
        assert!(bracketed.ends_with(b"\x1b[201~"));
        assert_eq!(
            bracketed.windows(6).filter(|w| *w == b"\x1b[201~").count(),
            1,
            "only the final closing bracket may remain"
        );
        assert_eq!(
            bracketed.windows(2).filter(|w| *w == b"\x1b[").count(),
            2,
            "only the opening and closing wrappers may contain ESC["
        );
    }

    #[test]
    fn alacritty_engine_handles_sgr_cursor_and_scrollback() {
        let mut term = TerminalBuffer::new();
        term.process(b"hello\x1b[31m red\x1b[0m\r\n");
        {
            let content = term.renderable_content();
            let cells: Vec<_> = content.display_iter.collect();
            let text: String = cells.iter().map(|indexed| indexed.cell.c).collect();
            assert!(text.starts_with("hello red"));
            let red_cell = cells
                .iter()
                .find(|indexed| indexed.point == Point::new(Line(0), Column(6)))
                .unwrap();
            assert!(matches!(red_cell.cell.fg, VteColor::Named(NamedColor::Red)));
        }
        assert_eq!(color_for_request(1).r, 0xff);
        assert_eq!(
            resolve_color(
                &VteColor::Named(NamedColor::Red),
                &Colors::default(),
                rgb(scheme().fg),
                false,
                true
            ),
            rgb(scheme().ansi[1])
        );
    }

    #[test]
    fn resize_reflows_and_alternate_screen_is_engine_driven() {
        let mut term = TerminalBuffer::new();
        term.resize(12, 20);
        term.process(b"abcdefghijklmnopqrstuvwxyz\r\n");
        assert_eq!(term.cols(), 20);
        assert_eq!(term.renderable_content().display_iter.count(), 12 * 20);
        let visible: String = term
            .renderable_content()
            .display_iter
            .map(|i| i.cell.c)
            .collect();
        assert!(visible.contains("abc"), "visible text was: {visible:?}");
        term.process(b"\x1b[?1049hALT");
        assert!(term.mode().contains(TermMode::ALT_SCREEN));
        let text: String = term
            .renderable_content()
            .display_iter
            .map(|i| i.cell.c)
            .collect();
        assert!(text.contains("ALT"));
        term.process(b"\x1b[?1049l");
        assert!(!term.mode().contains(TermMode::ALT_SCREEN));
        let text: String = term
            .renderable_content()
            .display_iter
            .map(|i| i.cell.c)
            .collect();
        assert!(text.contains("abc"), "restored primary text was: {text:?}");
    }

    #[test]
    fn scrollback_and_selection_work() {
        let mut term = TerminalBuffer::new();
        term.resize(3, 20);
        for i in 0..8 {
            term.process(format!("line-{i}\r\n").as_bytes());
        }
        assert!(term.history_size() >= 5);
        term.scroll_up(2);
        assert_eq!(term.display_offset(), 2);
        term.set_selection(0, 0, 0, 5);
        let selected = term.selection_text().unwrap();
        assert!(selected.starts_with("line-"), "{selected:?}");
        term.clear_selection();
        assert!(!term.has_selection());
        term.scroll_to_bottom();
        assert_eq!(term.display_offset(), 0);
    }

    #[test]
    fn osc52_cannot_touch_the_clipboard_and_titles_are_sanitized() {
        let mut term = TerminalBuffer::new();
        term.process(b"\x1b]52;c;SGVsbG8=\x07\x1b]0;evil\x1b[31mtitle\x07");
        assert!(term.take_replies().is_empty());
        let title = term.take_title().unwrap();
        assert!(!title.contains('\x1b'));
        assert!(title.contains("evil"));
    }

    #[test]
    fn device_queries_get_engine_responses() {
        let mut term = TerminalBuffer::new();
        term.process(b"\x1b[c");
        let replies = term.take_replies();
        assert!(!replies.is_empty());
        let response = String::from_utf8_lossy(&replies.concat()).to_string();
        assert!(
            response.starts_with("\x1b[?"),
            "DA response was {response:?}"
        );
    }

    #[test]
    fn diag_text_is_sanitized_before_embedding_ansi() {
        let mut term = TerminalBuffer::new();
        term.diagnostic("bad\x1b[2Jfile\nname");
        let text: String = term
            .renderable_content()
            .display_iter
            .map(|i| i.cell.c)
            .collect();
        assert!(!text.contains('\x1b'));
        assert!(text.contains("[FerroX]"));
        assert!(text.contains('�'));
    }
}
