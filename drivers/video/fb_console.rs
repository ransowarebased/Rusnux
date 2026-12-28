//! Framebuffer text console using the built-in 8x8 bitmap ASCII font.
//!
//! Designed to print early boot logs directly onto Redmi Note 8 `cont_splash_region`
//! before full MDSS/SDE bring-up.

use core::fmt;

use crate::font8x8::{glyph_8x8, FONT_HEIGHT, FONT_WIDTH};
use crate::{Color, Framebuffer};

/// Text console rendering ASCII bytes onto any [`Framebuffer`] using the 8x8 bitmap font.
pub struct FbConsole<F: Framebuffer> {
    fb: F,
    col: usize,
    row: usize,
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
            scale: scale.max(1),
            margin_x,
            margin_y,
            fg,
            bg,
        }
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

    fn newline(&mut self) {
        self.col = 0;
        self.row += 1;
        if self.row >= self.max_rows() {
            let line_px = self.cell_height();
            self.fb.scroll_up(line_px, self.bg);
            self.row = self.max_rows() - 1;
        }
    }

    /// Renders a single byte, handling `\n`, `\r`, `\t`, and backspace (`0x08`).
    pub fn put_byte(&mut self, b: u8) {
        match b {
            b'\n' => self.newline(),
            b'\r' => self.col = 0,
            b'\t' => {
                let next = (self.col + 4) & !3;
                while self.col < next {
                    self.put_byte(b' ');
                }
            }
            0x08 => {
                if self.col > 0 {
                    self.col -= 1;
                    let px = self.margin_x + self.col * self.cell_width();
                    let py = self.margin_y + self.row * self.cell_height();
                    self.fb
                        .fill_rect(px, py, self.cell_width(), self.cell_height(), self.bg);
                }
            }
            ch => {
                if self.col >= self.max_cols() {
                    self.newline();
                }
                let px = self.margin_x + self.col * self.cell_width();
                let py = self.margin_y + self.row * self.cell_height();
                let glyph = glyph_8x8(ch);
                let s = self.scale;
                for (r, &bits) in glyph.iter().enumerate() {
                    for c in 0..FONT_WIDTH {
                        let color = if (bits & (0x80 >> c)) != 0 {
                            self.fg
                        } else {
                            self.bg
                        };
                        self.fb.fill_rect(px + c * s, py + r * s, s, s, color);
                    }
                }
                // Extra line spacing rows in background color.
                self.fb.fill_rect(
                    px,
                    py + FONT_HEIGHT * s,
                    FONT_WIDTH * s,
                    self.cell_height() - FONT_HEIGHT * s,
                    self.bg,
                );
                self.col += 1;
            }
        }
    }

    /// Renders every byte in `bytes` and flushes the framebuffer once at the end.
    pub fn write_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.put_byte(b);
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
