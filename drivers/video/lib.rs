#![no_std]
//! Display controllers, framebuffer console and backlight support.

#[cfg(test)]
extern crate std;

#[path = "backlight/backlight.rs"]
pub mod backlight;
#[path = "backlight/qcom_wled.rs"]
pub mod qcom_wled;
pub use rusnux_drm_msm::dsi;
pub use rusnux_lib::fonts::font_8x8 as font8x8;
pub use rusnux_drm_msm::mdss_sde;
pub use rusnux_lib::regio;

pub use backlight::{
    selftest_backlight, Backlight, BacklightBackend, BacklightBackendKind, WledProfile,
};

pub use font8x8::{glyph_8x8, FONT_8X8, FONT_HEIGHT, FONT_WIDTH};
pub use dsi::{DmaBuffer, DsiError, DsiHost, PanelCommand, PanelCommands};
pub use mdss_sde::{
    probe_splash_takeover, ActivePipeline, BlockList, DpuCatalog, PipeClass, Scanout, SdeError,
    MAX_BLOCKS,
};
pub use regio::{Mmio, RegisterIo};

/// Pixel encoding format of a linear framebuffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PixelFormat {
    /// 32-bit `0xAARRGGBB` pixel layout with an alpha channel.
    Argb8888,
    /// 32-bit `0xFFRRGGBB` pixel layout with an ignored/opaque upper byte.
    Xrgb8888,
    /// 16-bit packed 5-6-5 RGB pixel layout.
    Rgb565,
}

impl PixelFormat {
    /// Returns the storage size of a single pixel in bytes.
    pub const fn bytes_per_pixel(self) -> usize {
        match self {
            Self::Argb8888 | Self::Xrgb8888 => 4,
            Self::Rgb565 => 2,
        }
    }

    /// Pack `(r, g, b, a)` into the wire integer value for this pixel format.
    pub const fn pack(self, r: u8, g: u8, b: u8, a: u8) -> u32 {
        match self {
            Self::Argb8888 => {
                ((a as u32) << 24) | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32)
            }
            Self::Xrgb8888 => {
                0xFF00_0000 | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32)
            }
            Self::Rgb565 => {
                (((r as u32) & 0xF8) << 8)
                    | (((g as u32) & 0xFC) << 3)
                    | (((b as u32) & 0xF8) >> 3)
            }
        }
    }

    /// Unpack a raw pixel value into `(r, g, b, a)`.
    pub const fn unpack(self, raw: u32) -> (u8, u8, u8, u8) {
        match self {
            Self::Argb8888 => (
                ((raw >> 16) & 0xFF) as u8,
                ((raw >> 8) & 0xFF) as u8,
                (raw & 0xFF) as u8,
                ((raw >> 24) & 0xFF) as u8,
            ),
            Self::Xrgb8888 => (
                ((raw >> 16) & 0xFF) as u8,
                ((raw >> 8) & 0xFF) as u8,
                (raw & 0xFF) as u8,
                0xFF,
            ),
            Self::Rgb565 => (
                (((raw >> 11) & 0x1F) * 255 / 31) as u8,
                (((raw >> 5) & 0x3F) * 255 / 63) as u8,
                ((raw & 0x1F) * 255 / 31) as u8,
                0xFF,
            ),
        }
    }
}

/// Format-independent 8-bit-per-channel RGBA color.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Color {
    /// Red channel intensity (`0..=255`).
    pub r: u8,
    /// Green channel intensity (`0..=255`).
    pub g: u8,
    /// Blue channel intensity (`0..=255`).
    pub b: u8,
    /// Alpha channel opacity (`0..=255`, where `255` is opaque).
    pub a: u8,
}

impl Color {
    /// Opaque black (`#000000`).
    pub const BLACK: Self = Self::rgb(0x00, 0x00, 0x00);
    /// Opaque white (`#FFFFFF`).
    pub const WHITE: Self = Self::rgb(0xFF, 0xFF, 0xFF);
    /// Opaque red accent (`#EF4444`).
    pub const RED: Self = Self::rgb(0xEF, 0x44, 0x44);
    /// Opaque green accent (`#22C55E`).
    pub const GREEN: Self = Self::rgb(0x22, 0xC5, 0x5E);
    /// Opaque blue accent (`#3B82F6`).
    pub const BLUE: Self = Self::rgb(0x3B, 0x82, 0xF6);
    /// Opaque amber accent (`#F59E0B`).
    pub const AMBER: Self = Self::rgb(0xF5, 0x9E, 0x0B);
    /// Opaque cyan accent (`#06B6D4`).
    pub const CYAN: Self = Self::rgb(0x06, 0xB6, 0xD4);
    /// Default dark slate console background (`#0F172A`).
    pub const SLATE_BG: Self = Self::rgb(0x0F, 0x17, 0x2A);

    /// Creates an opaque color from red, green, and blue channels.
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b, a: 0xFF }
    }

    /// Creates a color from red, green, blue, and alpha channels.
    pub const fn rgba(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }

    /// Encodes this color in the wire representation of `fmt`.
    pub const fn pack(self, fmt: PixelFormat) -> u32 {
        fmt.pack(self.r, self.g, self.b, self.a)
    }
}

/// Active display scanout geometry, refresh rate, and pixel format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplayMode {
    /// Horizontal active resolution in pixels.
    pub width: u32,
    /// Vertical active resolution in pixels.
    pub height: u32,
    /// Vertical refresh rate in hertz.
    pub refresh_hz: u32,
    /// Scanout pixel format.
    pub format: PixelFormat,
}

/// Linear framebuffer backing address, geometry, stride, and pixel format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FbInfo {
    /// Virtual base address of the mapped linear framebuffer.
    pub base: usize,
    /// Visible width in pixels.
    pub width: usize,
    /// Visible height in pixels.
    pub height: usize,
    /// Byte stride between consecutive scanlines.
    pub stride_bytes: usize,
    /// Pixel encoding format.
    pub format: PixelFormat,
}

impl FbInfo {
    /// Creates a linear framebuffer descriptor from explicit geometry and format parameters.
    pub const fn from_params(
        base: usize,
        width: usize,
        height: usize,
        stride_bytes: usize,
        format: PixelFormat,
    ) -> Self {
        Self {
            base,
            width,
            height,
            stride_bytes,
            format,
        }
    }

    /// Returns the total framebuffer footprint in bytes (`stride_bytes * height`).
    pub const fn size_bytes(&self) -> usize {
        self.stride_bytes * self.height
    }
}

/// Linear pixel framebuffer interface.
pub trait Framebuffer {
    /// Returns geometry and backing-buffer metadata for this framebuffer.
    fn info(&self) -> FbInfo;
    /// Returns the horizontal resolution in pixels.
    fn width(&self) -> usize {
        self.info().width
    }
    /// Returns the vertical resolution in pixels.
    fn height(&self) -> usize {
        self.info().height
    }
    /// Returns the byte stride between consecutive scanlines.
    fn stride_bytes(&self) -> usize {
        self.info().stride_bytes
    }
    /// Returns the pixel encoding format.
    fn format(&self) -> PixelFormat {
        self.info().format
    }
    /// Writes `color` to pixel coordinate `(x, y)` if within bounds.
    fn put_pixel(&mut self, x: usize, y: usize, color: Color);
    /// Reads the color at pixel coordinate `(x, y)`, or returns `None` if out of bounds.
    fn get_pixel(&self, x: usize, y: usize) -> Option<Color>;
    /// Fills the clipped rectangle at `(x, y)` of size `w` by `h` with `color`.
    fn fill_rect(&mut self, x: usize, y: usize, w: usize, h: usize, color: Color) {
        let max_x = x.saturating_add(w).min(self.width());
        let max_y = y.saturating_add(h).min(self.height());
        for py in y..max_y {
            for px in x..max_x {
                self.put_pixel(px, py, color);
            }
        }
    }
    /// Fills the entire framebuffer with `color`.
    fn clear(&mut self, color: Color) {
        self.fill_rect(0, 0, self.width(), self.height(), color);
    }
    /// Scrolls the framebuffer contents upward by `rows` scanlines, filling exposed rows with `bg`.
    fn scroll_up(&mut self, rows: usize, bg: Color);
    /// Issues any ordering barrier or cache flush needed to make writes visible.
    fn flush(&mut self);
}
