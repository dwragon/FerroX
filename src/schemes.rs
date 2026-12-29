//! Terminal colour schemes and font size. Process-wide, because the terminal
//! engine also needs them to answer colour queries from programs.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

pub struct Scheme {
    /// Stable key in settings.toml.
    pub id: &'static str,
    pub name: &'static str,
    pub fg: u32,
    pub bg: u32,
    pub cursor: u32,
    pub ansi: [u32; 16],
}

/// The first one is the default.
pub const SCHEMES: [Scheme; 4] = [
    Scheme {
        id: "moba",
        name: "Тёмная (как в Moba)",
        fg: 0xececec,
        bg: 0x1e1e1e,
        cursor: 0xb4b4c0,
        ansi: [
            0x2e2e2e, 0xff6060, 0x5fde5f, 0xffd93d, 0x6c9ef8, 0xff66ff, 0x4fe0e0, 0xdcdcdc,
            0x7f7f7f, 0xff8787, 0x8cf08c, 0xffea8a, 0x97bbff, 0xff99ff, 0x8ff5f5, 0xffffff,
        ],
    },
    Scheme {
        id: "dracula",
        name: "Dracula",
        fg: 0xf8f8f2,
        bg: 0x282a36,
        cursor: 0x8be9fd,
        ansi: [
            0x21222c, 0xff5555, 0x50fa7b, 0xf1fa8c, 0xbd93f9, 0xff79c6, 0x8be9fd, 0xf8f8f2,
            0x6272a4, 0xff6e6e, 0x69ff94, 0xffffa5, 0xd6acff, 0xff92df, 0xa4ffff, 0xffffff,
        ],
    },
    Scheme {
        id: "black",
        name: "Чёрная (контрастная)",
        fg: 0xffffff,
        bg: 0x000000,
        cursor: 0x00ff00,
        ansi: [
            0x000000, 0xff5f5f, 0x5fff5f, 0xffff5f, 0x5f87ff, 0xff5fff, 0x5fffff, 0xe4e4e4,
            0x808080, 0xff8787, 0x87ff87, 0xffff87, 0x87afff, 0xff87ff, 0x87ffff, 0xffffff,
        ],
    },
    Scheme {
        id: "light",
        name: "Светлая",
        fg: 0x1f1f1f,
        bg: 0xfafafa,
        cursor: 0x333333,
        ansi: [
            0x1f1f1f, 0xc42b1c, 0x10701a, 0x8a5a00, 0x0b5cad, 0x8e2a8e, 0x006c75, 0x6e6e6e,
            0x555555, 0xa4160a, 0x0b5a13, 0x6d4700, 0x084a8c, 0x731f73, 0x00545b, 0x3a3a3a,
        ],
    },
];

pub const FONT_SIZES: std::ops::RangeInclusive<f32> = 9.0..=24.0;
pub const DEFAULT_FONT_SIZE: f32 = 12.0;

static SCHEME: AtomicUsize = AtomicUsize::new(0);
static FONT_TENTHS: AtomicU32 = AtomicU32::new(120);

static HIGHLIGHT: AtomicBool = AtomicBool::new(true);

pub fn highlight() -> bool {
    HIGHLIGHT.load(Ordering::Relaxed)
}

pub fn set_highlight(on: bool) {
    HIGHLIGHT.store(on, Ordering::Relaxed);
}

pub fn scheme() -> &'static Scheme {
    &SCHEMES[SCHEME.load(Ordering::Relaxed) % SCHEMES.len()]
}

pub fn font_size() -> f32 {
    FONT_TENTHS.load(Ordering::Relaxed) as f32 / 10.0
}

/// Apply saved values; anything unknown falls back to the default.
pub fn apply(id: Option<&str>, size: Option<f32>) {
    let index = SCHEMES.iter().position(|s| Some(s.id) == id).unwrap_or(0);
    SCHEME.store(index, Ordering::Relaxed);
    let size = size
        .filter(|s| s.is_finite())
        .unwrap_or(DEFAULT_FONT_SIZE)
        .clamp(*FONT_SIZES.start(), *FONT_SIZES.end());
    FONT_TENTHS.store((size * 10.0) as u32, Ordering::Relaxed);
}
