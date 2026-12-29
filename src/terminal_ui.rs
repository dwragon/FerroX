//! Egui renderer and keyboard/mouse bridge for Alacritty's terminal engine.

use alacritty_terminal::grid::GridCell;
use alacritty_terminal::term::cell::{Cell, Flags};
use alacritty_terminal::term::TermMode;
use alacritty_terminal::vte::ansi::{Color as AnsiColor, CursorShape, NamedColor};
use eframe::egui::{
    self, Align2, Color32, CornerRadius, Event, FontId, PointerButton, Pos2, Rect, Sense, Stroke,
    StrokeKind, Ui, Vec2,
};
use unicode_width::UnicodeWidthChar;

use crate::highlight::{self, Kind};
use crate::schemes::{font_size, highlight as highlight_on, scheme};
use crate::terminal::{cell_is_spacer, cell_text, encode_key, mix, resolve_color, SharedTerminal};

const PAD_X: f32 = 12.0;
const PAD_Y: f32 = 10.0;

#[derive(Default)]
pub struct TerminalViewState {
    drag_active: bool,
    scroll_remainder: f32,
}

#[derive(Default)]
pub struct TerminalUiResult {
    pub inputs: Vec<Vec<u8>>,
    pub resize: Option<(u16, u16)>,
    pub copy_requested: bool,
    /// Text pasted by the system shortcut; the application decides where it goes.
    pub pasted: Vec<String>,
    /// Right click: paste the clipboard, as in MobaXterm and PuTTY.
    pub paste_requested: bool,
}

/// Paint the terminal into all remaining UI space, process terminal-local input
/// and return bytes that the caller should send to the session worker.
pub fn show(
    ui: &mut Ui,
    terminal: &SharedTerminal,
    view: &mut TerminalViewState,
    allow_input: bool,
    focus_requested: &mut bool,
) -> TerminalUiResult {
    let mut result = TerminalUiResult::default();
    let rect = ui.available_rect_before_wrap();
    if rect.width() < 8.0 || rect.height() < 8.0 {
        return result;
    }
    let response = ui.allocate_rect(rect, Sense::click_and_drag());
    if *focus_requested {
        response.request_focus();
        *focus_requested = false;
    }
    if allow_input && response.is_pointer_button_down_on() {
        response.request_focus();
    }
    if allow_input && response.secondary_clicked() {
        response.request_focus();
        result.paste_requested = true;
    }
    let focused = allow_input && response.has_focus();
    if focused {
        // Tab, arrows and Esc belong to the shell, not to egui's focus moves.
        ui.memory_mut(|memory| {
            memory.set_focus_lock_filter(
                response.id,
                egui::EventFilter {
                    tab: true,
                    horizontal_arrows: true,
                    vertical_arrows: true,
                    escape: true,
                },
            );
        });
    }

    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, CornerRadius::ZERO, rgb_const(scheme().bg));

    let font = FontId::monospace(font_size());
    let measured =
        ui.fonts(|fonts| fonts.layout_no_wrap("M".repeat(32), font.clone(), Color32::WHITE));
    let cell_w = (measured.size().x / 32.0).max(1.0);
    let cell_h = measured.size().y.max(1.0);
    let cols = (((rect.width() - 2.0 * PAD_X) / cell_w).floor() as i64).clamp(2, 1000) as u16;
    let rows = (((rect.height() - 2.0 * PAD_Y) / cell_h).floor() as i64).clamp(2, 500) as u16;
    let origin = Pos2::new(rect.min.x + PAD_X, rect.min.y + PAD_Y);
    let grid_rect = Rect::from_min_size(
        origin,
        Vec2::new(cols as f32 * cell_w, rows as f32 * cell_h),
    );
    let painter = painter.with_clip_rect(grid_rect.intersect(rect));

    let mode;
    let display_offset;
    let history_size;
    {
        let mut term = match terminal.lock() {
            Ok(term) => term,
            Err(poisoned) => poisoned.into_inner(),
        };
        if term.rows() != rows || term.cols() != cols {
            term.resize(rows, cols);
            result.resize = Some((rows, cols));
        }
        term.update_metrics(
            cell_w.round().max(1.0) as u16,
            cell_h.round().max(1.0) as u16,
        );
        term.set_focused(focused);
        mode = term.mode();
        display_offset = term.display_offset();
        history_size = term.history_size();

        // Mouse selection. A simple click clears the selection; dragging picks
        // cells and the selected text is copied by the application's shortcut.
        if response.drag_started_by(PointerButton::Primary) {
            if let Some(pos) = response.interact_pointer_pos() {
                let (row, col) = cell_at(pos, origin, cell_w, cell_h, rows, cols);
                term.start_selection(row, col);
                view.drag_active = true;
            }
        }
        if view.drag_active && response.dragged_by(PointerButton::Primary) {
            if let Some(pos) = response.interact_pointer_pos() {
                let (row, col) = cell_at(pos, origin, cell_w, cell_h, rows, cols);
                term.update_selection(row, col);
            }
        }
        if response.drag_stopped_by(PointerButton::Primary) {
            view.drag_active = false;
        }
        if response.clicked_by(PointerButton::Primary) && !view.drag_active {
            term.clear_selection();
        }

        let content = term.renderable_content();
        let colors = *content.colors;
        let selection = content.selection;
        let cursor_shape = content.cursor.shape;
        let cursor_point = content.cursor.point;

        // Pass 1: cell backgrounds, underline and strikeout decoration.
        for indexed in term.renderable_content().display_iter {
            let point = indexed.point;
            let cell = indexed.cell;
            let flags = *cell.flags();
            let row = point.line.0 + display_offset as i32;
            if row < 0 || row >= rows as i32 || point.column.0 >= cols as usize {
                continue;
            }
            let pos = cell_pos(origin, row as u16, point.column.0 as u16, cell_w, cell_h);
            let (fg, bg) = cell_colors(cell, &colors);
            let selected = selection.is_some_and(|range| range.contains(point));
            if selected {
                painter.rect_filled(
                    Rect::from_min_size(pos, Vec2::new(cell_w, cell_h)),
                    0.0,
                    mix(bg, rgb_const(0x6272a4), 0.6),
                );
            } else if bg != rgb_const(scheme().bg) {
                painter.rect_filled(Rect::from_min_size(pos, Vec2::new(cell_w, cell_h)), 0.0, bg);
            }
            if flags.intersects(Flags::ALL_UNDERLINES) {
                let underline_color = fg;
                painter.hline(
                    pos.x..=pos.x + cell_w,
                    pos.y + cell_h - 1.5,
                    Stroke::new(1.0_f32, underline_color),
                );
                if flags.contains(Flags::DOUBLE_UNDERLINE) {
                    painter.hline(
                        pos.x..=pos.x + cell_w,
                        pos.y + cell_h - 3.0,
                        Stroke::new(1.0_f32, underline_color),
                    );
                }
            }
            if flags.contains(Flags::STRIKEOUT) {
                painter.hline(
                    pos.x..=pos.x + cell_w,
                    pos.y + cell_h * 0.55,
                    Stroke::new(1.0_f32, fg),
                );
            }
        }

        // Pass 2: glyphs. Contiguous single-width cells with one foreground
        // colour become one layout call; wide, combining and non-Latin glyphs
        // are drawn cell-by-cell at their exact grid coordinate.
        let mut current_run = String::new();
        let mut run_fg: Option<Color32> = None;
        let mut run_start_col = 0usize;
        let mut run_row = 0i32;
        let flush_run = |run: &mut String,
                         fg: &mut Option<Color32>,
                         start_col: usize,
                         row: i32,
                         painter: &egui::Painter| {
            if let Some(color) = fg.take() {
                if !run.is_empty() {
                    let pos = Pos2::new(
                        origin.x + start_col as f32 * cell_w,
                        origin.y + row as f32 * cell_h,
                    );
                    painter.text(
                        pos,
                        Align2::LEFT_TOP,
                        run.as_str(),
                        FontId::monospace(font_size()),
                        color,
                    );
                }
                run.clear();
            }
        };
        let _ = run_start_col;
        // Full-screen programs colour their own output.
        let marks = if highlight_on() && !mode.contains(TermMode::ALT_SCREEN) {
            let mut lines = vec![vec![' '; cols as usize]; rows as usize];
            for indexed in term.renderable_content().display_iter {
                let row = indexed.point.line.0 + display_offset as i32;
                let col = indexed.point.column.0;
                if row >= 0 && row < rows as i32 && col < cols as usize {
                    lines[row as usize][col] = indexed.cell.c;
                }
            }
            lines.iter().map(|line| highlight::scan(line)).collect()
        } else {
            Vec::new()
        };
        for indexed in term.renderable_content().display_iter {
            let point = indexed.point;
            let cell = indexed.cell;
            let flags = *cell.flags();
            let row = point.line.0 + display_offset as i32;
            if row < 0 || row >= rows as i32 || point.column.0 >= cols as usize {
                continue;
            }
            if cell_is_spacer(flags) {
                flush_run(
                    &mut current_run,
                    &mut run_fg,
                    run_start_col,
                    run_row,
                    &painter,
                );
                continue;
            }
            let (mut fg, bg) = cell_colors(cell, &colors);
            // Only text the program left in the default colour is recoloured.
            let default_colour = matches!(cell.fg, AnsiColor::Named(NamedColor::Foreground))
                && !flags.intersects(Flags::INVERSE | Flags::HIDDEN);
            if let Some(Some(kind)) = marks
                .get(row as usize)
                .and_then(|line: &Vec<Option<Kind>>| line.get(point.column.0))
            {
                if default_colour {
                    fg = mark_color(*kind);
                }
            }
            let text = cell_text(cell);
            let plain = flags.is_empty()
                || flags
                    .difference(Flags::BOLD | Flags::ITALIC | Flags::DIM)
                    .is_empty();
            let single_width = cell.zerowidth().is_none() && cell.c.width().is_some_and(|w| w == 1);
            if plain && single_width && !text.is_empty() {
                if run_fg == Some(fg) && run_row == row {
                    current_run.push_str(&text);
                } else {
                    flush_run(
                        &mut current_run,
                        &mut run_fg,
                        run_start_col,
                        run_row,
                        &painter,
                    );
                    run_fg = Some(fg);
                    run_row = row;
                    run_start_col = point.column.0;
                    current_run.push_str(&text);
                }
            } else {
                flush_run(
                    &mut current_run,
                    &mut run_fg,
                    run_start_col,
                    run_row,
                    &painter,
                );
                if !(text == " " && cell.zerowidth().is_none()) && !flags.contains(Flags::HIDDEN) {
                    let pos = Pos2::new(
                        origin.x + point.column.0 as f32 * cell_w,
                        origin.y + row as f32 * cell_h,
                    );
                    painter.text(
                        pos,
                        Align2::LEFT_TOP,
                        &text,
                        FontId::monospace(font_size()),
                        fg,
                    );
                }
                let _ = bg;
            }
        }
        flush_run(
            &mut current_run,
            &mut run_fg,
            run_start_col,
            run_row,
            &painter,
        );

        // Cursor: solid when focused, hollow when unfocused, never when hidden
        // or scrolled out of view.
        let cursor_row = cursor_point.line.0 + display_offset as i32;
        if cursor_shape != CursorShape::Hidden
            && cursor_row >= 0
            && cursor_row < rows as i32
            && cursor_point.column.0 < cols as usize
        {
            let pos = cell_pos(
                origin,
                cursor_row as u16,
                cursor_point.column.0 as u16,
                cell_w,
                cell_h,
            );
            let cursor_color = rgb_const(scheme().cursor);
            if focused {
                match cursor_shape {
                    CursorShape::Block => {
                        painter.rect_filled(
                            Rect::from_min_size(pos, Vec2::new(cell_w, cell_h)),
                            0.0,
                            cursor_color,
                        );
                        let cell = &term.term().grid()[cursor_point];
                        let text = cell_text(cell);
                        if text != " " {
                            painter.text(
                                pos,
                                Align2::LEFT_TOP,
                                &text,
                                FontId::monospace(font_size()),
                                rgb_const(scheme().bg),
                            );
                        }
                    }
                    CursorShape::Underline => {
                        painter.rect_filled(
                            Rect::from_min_size(
                                Pos2::new(pos.x, pos.y + cell_h - 2.0),
                                Vec2::new(cell_w, 2.0),
                            ),
                            0.0,
                            cursor_color,
                        );
                    }
                    CursorShape::Beam => {
                        painter.rect_filled(
                            Rect::from_min_size(pos, Vec2::new(1.5, cell_h)),
                            0.0,
                            cursor_color,
                        );
                    }
                    CursorShape::HollowBlock => {
                        painter.rect_stroke(
                            Rect::from_min_size(pos, Vec2::new(cell_w, cell_h)),
                            0.0,
                            Stroke::new(1.0_f32, rgb_const(scheme().fg)),
                            StrokeKind::Inside,
                        );
                    }
                    CursorShape::Hidden => {}
                }
            } else if matches!(cursor_shape, CursorShape::Block | CursorShape::HollowBlock) {
                painter.rect_stroke(
                    Rect::from_min_size(pos, Vec2::new(cell_w, cell_h)),
                    0.0,
                    Stroke::new(1.0_f32, mix(cursor_color, rgb_const(scheme().bg), 0.4)),
                    StrokeKind::Inside,
                );
            }
        }
        // Mouse wheel: scrollback on the primary screen; arrows for full-screen
        // programs without mouse reporting, matching common terminal behaviour.
        if response.hovered() && allow_input {
            let delta = ui.input(|input| input.smooth_scroll_delta.y);
            if delta.abs() > 0.01 {
                view.scroll_remainder += delta;
                let lines = (view.scroll_remainder.abs() / cell_h).floor() as i32;
                if lines > 0 {
                    let direction = if view.scroll_remainder > 0.0 { 1 } else { -1 };
                    view.scroll_remainder = 0.0;
                    let mouse_tracking = mode.intersects(
                        TermMode::MOUSE_REPORT_CLICK
                            | TermMode::MOUSE_DRAG
                            | TermMode::MOUSE_MOTION,
                    );
                    if mode.contains(TermMode::ALT_SCREEN) && !mouse_tracking {
                        let app_cursor = mode.contains(TermMode::APP_CURSOR);
                        let seq = if direction > 0 {
                            if app_cursor {
                                b"\x1bOA".to_vec()
                            } else {
                                b"\x1b[A".to_vec()
                            }
                        } else if app_cursor {
                            b"\x1bOB".to_vec()
                        } else {
                            b"\x1b[B".to_vec()
                        };
                        for _ in 0..(lines * 3) {
                            result.inputs.push(seq.clone());
                        }
                    } else {
                        term.scroll_up(direction * lines);
                    }
                }
            }
        }
    }

    if focused {
        let app_cursor = mode.contains(TermMode::APP_CURSOR);
        let modifiers = ui.input(|input| input.modifiers);
        let events = ui.input(|input| input.events.clone());
        for event in events {
            match event {
                Event::Key {
                    key,
                    pressed: true,
                    modifiers: event_modifiers,
                    ..
                } => {
                    if let Some(bytes) = encode_key(key, event_modifiers, app_cursor) {
                        result.inputs.push(bytes);
                    }
                }
                Event::Text(text) => {
                    // Ctrl+letter and Alt+letter are already encoded as control
                    // sequences above. Ctrl+Alt (AltGr) text is preserved.
                    if (modifiers.ctrl || modifiers.alt) && !(modifiers.ctrl && modifiers.alt) {
                        continue;
                    }
                    if !text.is_empty() {
                        result.inputs.push(text.into_bytes());
                    }
                }
                Event::Paste(text) => {
                    result.pasted.push(text);
                }
                // egui reports Ctrl+C and Ctrl+X as clipboard commands. In a
                // terminal they are control characters unless Shift is held.
                Event::Copy if modifiers.shift => result.copy_requested = true,
                Event::Copy => result.inputs.push(vec![0x03]),
                Event::Cut if !modifiers.shift => result.inputs.push(vec![0x18]),
                _ => {}
            }
        }
    }

    // A slim scrollback indicator, drawn only while viewing history.
    if history_size > 0 && display_offset > 0 {
        let label = format!("↑ {display_offset} / {history_size}");
        let font = FontId::proportional(11.0);
        let galley = painter.layout_no_wrap(label, font, Color32::from_rgb(0xf8, 0xf8, 0xf2));
        let badge = Rect::from_min_size(
            Pos2::new(
                grid_rect.max.x - galley.size().x - 20.0,
                grid_rect.min.y + 8.0,
            ),
            galley.size() + Vec2::new(14.0, 8.0),
        );
        painter.rect_filled(
            badge,
            CornerRadius::same(6),
            Color32::from_rgba_unmultiplied(0x34, 0x37, 0x47, 235),
        );
        painter.galley(
            badge.min + Vec2::new(7.0, 4.0),
            galley,
            Color32::from_rgb(0xf8, 0xf8, 0xf2),
        );
    }

    result
}

/// Colours of the current scheme, so they stay readable on its background.
fn mark_color(kind: Kind) -> Color32 {
    rgb_const(
        scheme().ansi[match kind {
            Kind::Address => 13,
            Kind::Mac => 5,
            Kind::Error => 9,
            Kind::Warning => 3,
            Kind::Ok => 2,
        }],
    )
}

fn cell_colors(
    cell: &Cell,
    colors: &alacritty_terminal::term::color::Colors,
) -> (Color32, Color32) {
    let flags = *cell.flags();
    let mut fg = resolve_color(
        &cell.fg,
        colors,
        rgb_const(scheme().fg),
        flags.contains(Flags::BOLD),
        true,
    );
    let mut bg = resolve_color(&cell.bg, colors, rgb_const(scheme().bg), false, false);
    if flags.contains(Flags::INVERSE) {
        std::mem::swap(&mut fg, &mut bg);
    }
    if flags.contains(Flags::DIM) {
        fg = mix(fg, bg, 0.35);
    }
    if flags.contains(Flags::HIDDEN) {
        fg = bg;
    }
    (fg, bg)
}

fn rgb_const(value: u32) -> Color32 {
    crate::terminal::rgb(value)
}

fn cell_at(pos: Pos2, origin: Pos2, cell_w: f32, cell_h: f32, rows: u16, cols: u16) -> (u16, u16) {
    let col = ((pos.x - origin.x) / cell_w).floor().max(0.0) as u16;
    let row = ((pos.y - origin.y) / cell_h).floor().max(0.0) as u16;
    (row.min(rows - 1), col.min(cols - 1))
}

fn cell_pos(origin: Pos2, row: u16, col: u16, cell_w: f32, cell_h: f32) -> Pos2 {
    Pos2::new(
        origin.x + col as f32 * cell_w,
        origin.y + row as f32 * cell_h,
    )
}
