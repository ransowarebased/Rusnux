//! Framebuffer text console using the built-in 8x8 bitmap ASCII font.
//!
//! Renders early boot logs directly onto a linear framebuffer (e.g. `cont_splash_region`)
//! and manages the optional global buffered console instance.

use core::fmt;

use rusnux_arch_aarch64::IrqSafeSpinLock;
use rusnux_drv_display::{glyph_8x8, Color, Framebuffer, FONT_HEIGHT, FONT_WIDTH};

use crate::simplefb::{clean_fb_band, paint_status_indicator, SimpleFb};

const FBCON_LINE_BUF_CAP: usize = 256;

/// Pairs [`FbConsole<SimpleFb>`] with a line buffer under one lock so `fmt::Write`
/// fragments clean D-cache once per newline (or buffer full).
struct BufferedFbCon {
    con: FbConsole<SimpleFb>,
    line: [u8; FBCON_LINE_BUF_CAP],
    len: usize,
}

impl BufferedFbCon {
    fn new(con: FbConsole<SimpleFb>) -> Self {
        Self {
            con,
            line: [0u8; FBCON_LINE_BUF_CAP],
            len: 0,
        }
    }

    fn flush_line(&mut self) {
        if self.len == 0 {
            return;
        }
        let dirty = self.con.write_bytes_dirty(&self.line[..self.len]);
        self.len = 0;
        flush_dirty_fb_band(self.con.inner(), dirty);
    }

    fn push_str(&mut self, s: &str) {
        for &b in s.as_bytes() {
            if self.len >= FBCON_LINE_BUF_CAP {
                self.flush_line();
            }
            self.line[self.len] = b;
            self.len += 1;
            if b == b'\n' {
                self.flush_line();
            }
        }
    }
}

static FBCON: IrqSafeSpinLock<Option<BufferedFbCon>> = IrqSafeSpinLock::new(None);

#[inline]
fn flush_dirty_fb_band(fb: &SimpleFb, dirty: DirtyBand) {
    if dirty.is_empty() {
        return;
    }
    if dirty.scrolled {
        let h = fb.height().saturating_sub(dirty.y_start);
        clean_fb_band(fb, dirty.y_start, h);
    } else {
        clean_fb_band(fb, dirty.y_start, dirty.height);
    }
}

/// Installs the global early framebuffer console on `fb` and writes the ready banner.
pub fn init_early(fb: SimpleFb, scale: usize, margin_x: usize, margin_y: usize, ready_msg: &[u8]) {
    let mut fbcon =
        FbConsole::with_style(fb, scale, margin_x, margin_y, Color::WHITE, Color::SLATE_BG);
    fbcon.set_wrap_rows(true);
    let dirty = fbcon.write_bytes_dirty(ready_msg);
    flush_dirty_fb_band(fbcon.inner(), dirty);
    *FBCON.lock() = Some(BufferedFbCon::new(fbcon));
}

/// Writes `s` into the global buffered framebuffer console (no-op if not initialized).
pub fn write_str(s: &str) {
    if let Some(ref mut fbcon) = *FBCON.lock() {
        fbcon.push_str(s);
    }
}

/// Flushes any buffered partial line in the global framebuffer console.
pub fn flush() {
    if let Some(ref mut fbcon) = *FBCON.lock() {
        fbcon.flush_line();
    }
}

/// Updates a right-aligned status indicator bar on the global framebuffer console.
pub fn set_status_indicator(row_y: usize, color: Color) {
    if let Some(ref mut fbcon) = *FBCON.lock() {
        paint_status_indicator(fbcon.con.inner_mut(), row_y, color);
    }
}

/// Vertical pixel row span modified by a [`FbConsole::write_bytes_dirty`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirtyBand {
    /// First modified scanline (inclusive).
    pub y_start: usize,
    /// Number of modified scanlines.
    pub height: usize,
    /// `true` if a scroll occurred and the full visible band was updated.
    pub scrolled: bool,
}

impl DirtyBand {
    /// Empty dirty region with no modified scanlines.
    pub const EMPTY: Self = Self {
        y_start: 0,
        height: 0,
        scrolled: false,
    };

    /// Returns `true` when no scanlines were modified.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.height == 0
    }

    fn merge(&mut self, other: Self) {
        if other.is_empty() {
            return;
        }
        if self.is_empty() {
            *self = other;
            return;
        }
        let end_self = self.y_start.saturating_add(self.height);
        let end_other = other.y_start.saturating_add(other.height);
        let new_start = self.y_start.min(other.y_start);
        let new_end = end_self.max(end_other);
        self.y_start = new_start;
        self.height = new_end.saturating_sub(new_start);
        self.scrolled |= other.scrolled;
    }
}

/// Text console rendering ASCII bytes onto any [`Framebuffer`] using the 8x8 bitmap font.
pub struct FbConsole<F: Framebuffer> {
    fb: F,
    col: usize,
    row: usize,
    wrap_rows: bool,
    scale: usize,
    margin_x: usize,
    margin_y: usize,
    fg: Color,
    bg: Color,
}

impl<F: Framebuffer> FbConsole<F> {
    /// Creates a console with default 2x scaling, margins, and slate-on-white theme.
    pub fn new(fb: F) -> Self {
        Self {
            fb,
            col: 0,
            row: 0,
            wrap_rows: false,
            // 2x scale gives ~67x146 crisp cells on 1080x2340.
            scale: 2,
            margin_x: 16,
            margin_y: 24,
            fg: Color::WHITE,
            bg: Color::SLATE_BG,
        }
    }

    /// Creates a console with explicit integer `scale` (clamped to at least 1), margins, and colors.
    pub fn with_style(
        fb: F,
        scale: usize,
        margin_x: usize,
        margin_y: usize,
        fg: Color,
        bg: Color,
    ) -> Self {
        Self {
            fb,
            col: 0,
            row: 0,
            wrap_rows: false,
            scale: scale.max(1),
            margin_x,
            margin_y,
            fg,
            bg,
        }
    }

    /// Reuse rows in place, preserving the banner and avoiding framebuffer
    /// reads on displays backed by uncached memory.
    pub fn set_wrap_rows(&mut self, enabled: bool) {
        self.wrap_rows = enabled;
    }

    /// Returns a shared reference to the underlying framebuffer.
    pub fn inner(&self) -> &F {
        &self.fb
    }

    /// Returns a mutable reference to the underlying framebuffer.
    pub fn inner_mut(&mut self) -> &mut F {
        &mut self.fb
    }

    /// Updates the foreground and background colors used for subsequent glyphs.
    pub fn set_colors(&mut self, fg: Color, bg: Color) {
        self.fg = fg;
        self.bg = bg;
    }

    /// Updates the integer glyph scale factor (clamped to at least 1).
    pub fn set_scale(&mut self, scale: usize) {
        self.scale = scale.max(1);
    }

    /// Clears the framebuffer to the background color, resets the cursor to `(0, 0)`, and flushes.
    pub fn clear(&mut self) {
        self.fb.clear(self.bg);
        self.col = 0;
        self.row = 0;
        self.fb.flush();
    }

    /// Returns the width of one character cell in pixels at the current scale.
    pub fn cell_width(&self) -> usize {
        FONT_WIDTH * self.scale
    }

    /// Returns the height of one character cell (including line spacing) in pixels.
    pub fn cell_height(&self) -> usize {
        (FONT_HEIGHT + 2) * self.scale
    }

    /// Returns the number of character columns that fit within the horizontal margins (at least 1).
    pub fn max_cols(&self) -> usize {
        let usable = self.fb.width().saturating_sub(self.margin_x * 2);
        (usable / self.cell_width()).max(1)
    }

    /// Returns the number of character rows that fit within the vertical margins (at least 1).
    pub fn max_rows(&self) -> usize {
        let usable = self.fb.height().saturating_sub(self.margin_y * 2);
        (usable / self.cell_height()).max(1)
    }

    fn newline_dirty(&mut self) -> DirtyBand {
        self.col = 0;
        self.row += 1;
        if self.wrap_rows {
            self.row %= self.max_rows();
            let height = self.cell_height();
            let y = self.margin_y + self.row * height;
            self.fb.fill_rect(0, y, self.fb.width(), height, self.bg);
            return DirtyBand {
                y_start: y,
                height: self.fb.height().saturating_sub(y).min(height),
                scrolled: false,
            };
        }
        if self.row >= self.max_rows() {
            let line_px = self.cell_height();
            self.fb.scroll_up(line_px, self.bg);
            self.row = self.max_rows() - 1;
            return DirtyBand {
                y_start: self.margin_y,
                height: self.fb.height().saturating_sub(self.margin_y),
                scrolled: true,
            };
        }
        DirtyBand::EMPTY
    }

    fn put_byte_dirty(&mut self, b: u8) -> DirtyBand {
        match b {
            b'\n' => self.newline_dirty(),
            b'\r' => {
                self.col = 0;
                DirtyBand::EMPTY
            }
            b'\t' => {
                let mut dirty = DirtyBand::EMPTY;
                // A line wrap resets col, so a target beyond the right
                // edge could never be reached by a cursor-based loop.
                for _ in 0..(4 - self.col % 4) {
                    dirty.merge(self.put_byte_dirty(b' '));
                }
                dirty
            }
            0x08 => {
                if self.col > 0 {
                    self.col -= 1;
                    let px = self.margin_x + self.col * self.cell_width();
                    let py = self.margin_y + self.row * self.cell_height();
                    let ch = self.cell_height();
                    self.fb.fill_rect(px, py, self.cell_width(), ch, self.bg);
                    return DirtyBand {
                        y_start: py,
                        height: self.fb.height().saturating_sub(py).min(ch),
                        scrolled: false,
                    };
                }
                DirtyBand::EMPTY
            }
            ch => {
                let mut dirty = DirtyBand::EMPTY;
                if self.col >= self.max_cols() {
                    dirty.merge(self.newline_dirty());
                }
                let px = self.margin_x + self.col * self.cell_width();
                let py = self.margin_y + self.row * self.cell_height();
                let glyph = glyph_8x8(ch);
                let s = self.scale;
                for (r, &bits) in glyph.iter().enumerate() {
                    let row_y = py + r * s;
                    let mut c = 0usize;
                    while c < FONT_WIDTH {
                        let is_fg = (bits & (0x80 >> c)) != 0;
                        let run_start = c;
                        c += 1;
                        while c < FONT_WIDTH && ((bits & (0x80 >> c)) != 0) == is_fg {
                            c += 1;
                        }
                        let color = if is_fg { self.fg } else { self.bg };
                        self.fb
                            .fill_rect(px + run_start * s, row_y, (c - run_start) * s, s, color);
                    }
                }
                let cell_h = self.cell_height();
                // Extra line spacing rows in background color.
                self.fb.fill_rect(
                    px,
                    py + FONT_HEIGHT * s,
                    FONT_WIDTH * s,
                    cell_h - FONT_HEIGHT * s,
                    self.bg,
                );
                self.col += 1;
                dirty.merge(DirtyBand {
                    y_start: py,
                    height: self.fb.height().saturating_sub(py).min(cell_h),
                    scrolled: false,
                });
                dirty
            }
        }
    }

    /// Renders a single byte, handling `\n`, `\r`, `\t`, and backspace (`0x08`).
    pub fn put_byte(&mut self, b: u8) {
        let _ = self.put_byte_dirty(b);
    }

    /// Renders every byte in `bytes`, flushes the framebuffer if modified, and
    /// returns the merged [`DirtyBand`] of affected scanlines.
    pub fn write_bytes_dirty(&mut self, bytes: &[u8]) -> DirtyBand {
        let mut dirty = DirtyBand::EMPTY;
        for &b in bytes {
            dirty.merge(self.put_byte_dirty(b));
        }
        if !dirty.is_empty() {
            self.fb.flush();
        }
        dirty
    }

    /// Renders every byte in `bytes` and flushes the framebuffer once at the end.
    pub fn write_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            let _ = self.put_byte_dirty(b);
        }
        self.fb.flush();
    }
}

impl<F: Framebuffer> fmt::Write for FbConsole<F> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.write_bytes(s.as_bytes());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::simplefb::SimpleFb;
    use rusnux_drv_display::{FbInfo, PixelFormat};

    #[test]
    fn tab_crosses_right_edge_and_wrapped_rows_preserve_banner() {
        let mut pixels = [0x12345678u32; 24 * 24];
        let info = FbInfo {
            base: pixels.as_mut_ptr() as usize,
            width: 24,
            height: 24,
            stride_bytes: 96,
            format: PixelFormat::Xrgb8888,
        };
        // SAFETY: The aligned pixel buffer covers every row and outlives the console.
        let fb = unsafe { SimpleFb::new(info) };
        let mut con = FbConsole::with_style(fb, 1, 0, 2, Color::WHITE, Color::SLATE_BG);
        con.set_wrap_rows(true);
        con.write_bytes(b"AB\t");
        assert_eq!((con.row, con.col), (1, 1));
        let dirty = con.write_bytes_dirty(b"\n");
        assert_eq!((con.row, con.col), (0, 0));
        assert_eq!(
            (dirty.y_start, dirty.height, dirty.scrolled),
            (2, 10, false)
        );
        assert!(pixels[..48].iter().all(|&p| p == 0x12345678));
    }
}
