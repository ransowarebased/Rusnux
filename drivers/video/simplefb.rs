//! Continuous splash / linear framebuffer driver (`cont_splash_region@5c000000`).

use core::ptr::{read_volatile, write_volatile};

use crate::{Color, Framebuffer, PixelFormat};

/// Verified reserved-memory node base on Redmi Note 8 (`ginkgo`).
pub const CONT_SPLASH_BASE_SM6125: usize = 0x5C00_0000;

/// Verified splash buffer size (`0xf00000` = 15 MiB) from SM6125 / `ginkgo` stock DTB index 8.
// TODO(re): verify on SM6125 — confirm ABL pixel format and stride inside cont_splash_region.
pub const CONT_SPLASH_DEFAULT_SIZE: usize = 0x00F0_0000;

/// Redmi Note 8 (`ginkgo`) IPS LCD panel width in pixels.
pub const GINKGO_WIDTH: usize = 1080;
/// Redmi Note 8 (`ginkgo`) IPS LCD panel height in pixels.
pub const GINKGO_HEIGHT: usize = 2340;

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
    /// Returns the provisional continuous-splash descriptor for Redmi Note 8 (`ginkgo`).
    pub const fn ginkgo_splash() -> Self {
        Self {
            base: CONT_SPLASH_BASE_SM6125,
            width: GINKGO_WIDTH,
            height: GINKGO_HEIGHT,
            // TODO(re): verify on SM6125 — confirm ABL uses XRGB8888/ARGB8888 (vs RGB888/BGR).
            stride_bytes: GINKGO_WIDTH * 4,
            format: PixelFormat::Xrgb8888,
        }
    }

    /// Returns the total framebuffer footprint in bytes (`stride_bytes * height`).
    pub const fn size_bytes(&self) -> usize {
        self.stride_bytes * self.height
    }
}

/// Software-rendered linear framebuffer backed by a mapped pixel buffer.
pub struct SimpleFb {
    info: FbInfo,
}

impl SimpleFb {
    /// Creates a linear framebuffer handle from `info`.
    ///
    /// # Safety
    ///
    /// When `info.base` is non-zero:
    /// - `info.base` must point to a valid, mapped, readable and writable linear framebuffer
    ///   covering at least `info.size_bytes()` bytes (without `stride_bytes * height` overflow)
    ///   for the lifetime of the returned `SimpleFb`.
    /// - `info.base` and `info.stride_bytes` must be aligned to the pixel width of `info.format`
    ///   (4 bytes for `Argb8888`/`Xrgb8888`, 2 bytes for `Rgb565`).
    /// - The region must not be aliased by unsynchronized concurrent CPU accesses.
    pub const unsafe fn new(info: FbInfo) -> Self {
        Self { info }
    }

    /// Creates a framebuffer handle targeting SM6125 `cont_splash_region@5c000000`.
    ///
    /// # Safety
    ///
    /// - [`CONT_SPLASH_BASE_SM6125`] must be mapped readable and writable for at least
    ///   `FbInfo::ginkgo_splash().size_bytes()` bytes for the lifetime of the returned `SimpleFb`.
    /// - The mapped region must be 4-byte aligned and exclusively accessed by this handle (no
    ///   unsynchronized concurrent CPU accesses).
    pub const unsafe fn ginkgo_cont_splash() -> Self {
        // SAFETY: Caller guarantees the SM6125 `cont_splash_region` invariants match `SimpleFb::new`.
        unsafe { Self::new(FbInfo::ginkgo_splash()) }
    }

    #[inline]
    fn pixel_addr(&self, x: usize, y: usize) -> Option<usize> {
        if x >= self.info.width || y >= self.info.height || self.info.base == 0 {
            return None;
        }
        let bpp = self.info.format.bytes_per_pixel();
        let row = y.checked_mul(self.info.stride_bytes)?;
        let col = x.checked_mul(bpp)?;
        if col + bpp > self.info.stride_bytes {
            return None;
        }
        self.info.base.checked_add(row + col)
    }

    /// Draw an 8x8 glyph scaled by `scale` at pixel coordinate `(x, y)`.
    pub fn draw_glyph_8x8(
        &mut self,
        x: usize,
        y: usize,
        glyph: &[u8; 8],
        fg: Color,
        bg: Color,
        scale: usize,
    ) {
        let s = scale.max(1);
        for (row_idx, &bits) in glyph.iter().enumerate() {
            for col_idx in 0..8 {
                let on = (bits & (0x80 >> col_idx)) != 0;
                let color = if on { fg } else { bg };
                self.fill_rect(x + col_idx * s, y + row_idx * s, s, s, color);
            }
        }
    }
}

impl Framebuffer for SimpleFb {
    fn info(&self) -> FbInfo {
        self.info
    }

    fn put_pixel(&mut self, x: usize, y: usize, color: Color) {
        let Some(addr) = self.pixel_addr(x, y) else {
            return;
        };
        let packed = color.pack(self.info.format);
        match self.info.format {
            PixelFormat::Argb8888 | PixelFormat::Xrgb8888 => {
                // SAFETY: `pixel_addr` checked bounds within `info.stride_bytes * info.height`
                // and non-zero `info.base` without overflow. Constructor `# Safety` guarantees
                // `info.base` is mapped writable, 4-byte aligned (with aligned stride), and not
                // concurrently aliased.
                unsafe { write_volatile(addr as *mut u32, packed) };
            }
            PixelFormat::Rgb565 => {
                // SAFETY: `pixel_addr` checked bounds within `info.stride_bytes * info.height`
                // and non-zero `info.base` without overflow. Constructor `# Safety` guarantees
                // `info.base` is mapped writable, 2-byte aligned (with aligned stride), and not
                // concurrently aliased.
                unsafe { write_volatile(addr as *mut u16, packed as u16) };
            }
        }
    }

    fn get_pixel(&self, x: usize, y: usize) -> Option<Color> {
        let addr = self.pixel_addr(x, y)?;
        let raw = match self.info.format {
            PixelFormat::Argb8888 | PixelFormat::Xrgb8888 => {
                // SAFETY: `pixel_addr` verified bounds and non-zero `info.base` without overflow.
                // Constructor `# Safety` guarantees `info.base` is mapped readable and 4-byte
                // aligned (with aligned stride).
                unsafe { read_volatile(addr as *const u32) }
            }
            PixelFormat::Rgb565 => {
                // SAFETY: `pixel_addr` verified bounds and non-zero `info.base` without overflow.
                // Constructor `# Safety` guarantees `info.base` is mapped readable and 2-byte
                // aligned (with aligned stride).
                u32::from(unsafe { read_volatile(addr as *const u16) })
            }
        };
        let (r, g, b, a) = self.info.format.unpack(raw);
        Some(Color::rgba(r, g, b, a))
    }

    fn fill_rect(&mut self, x: usize, y: usize, w: usize, h: usize, color: Color) {
        if self.info.base == 0 {
            return;
        }
        let bpp = self.info.format.bytes_per_pixel();
        let max_x = x
            .saturating_add(w)
            .min(self.info.width)
            .min(self.info.stride_bytes / bpp);
        let max_y = y.saturating_add(h).min(self.info.height);
        let packed = color.pack(self.info.format);

        for py in y..max_y {
            let Some(row_off) = py.checked_mul(self.info.stride_bytes) else {
                return;
            };
            let Some(row_addr) = self.info.base.checked_add(row_off) else {
                return;
            };
            for px in x..max_x {
                let Some(addr) = row_addr.checked_add(px * bpp) else {
                    return;
                };
                match self.info.format {
                    PixelFormat::Argb8888 | PixelFormat::Xrgb8888 => {
                        // SAFETY: `px < max_x` (bounded by `width` and `stride_bytes / bpp`) and
                        // `py < max_y` (bounded by `height`), with overflow-checked address math.
                        // Constructor `# Safety` guarantees `info.base` is mapped writable, 4-byte
                        // aligned (with aligned stride), and not concurrently aliased.
                        unsafe { write_volatile(addr as *mut u32, packed) };
                    }
                    PixelFormat::Rgb565 => {
                        // SAFETY: `px < max_x` (bounded by `width` and `stride_bytes / bpp`) and
                        // `py < max_y` (bounded by `height`), with overflow-checked address math.
                        // Constructor `# Safety` guarantees `info.base` is mapped writable, 2-byte
                        // aligned (with aligned stride), and not concurrently aliased.
                        unsafe { write_volatile(addr as *mut u16, packed as u16) };
                    }
                }
            }
        }
    }

    fn scroll_up(&mut self, rows: usize, bg: Color) {
        if self.info.base == 0 || rows == 0 {
            return;
        }
        if rows >= self.info.height {
            self.clear(bg);
            return;
        }
        let Some(keep_bytes) = (self.info.height - rows).checked_mul(self.info.stride_bytes) else {
            return;
        };
        let Some(src_off) = rows.checked_mul(self.info.stride_bytes) else {
            return;
        };
        let Some(src_addr) = self.info.base.checked_add(src_off) else {
            return;
        };
        let src = src_addr as *const u8;
        let dst = self.info.base as *mut u8;
        // SAFETY: `src` and `dst` are overflow-checked offsets within `info.size_bytes()` bytes
        // starting at non-zero `info.base`, and `core::ptr::copy` allows overlapping regions.
        // Constructor `# Safety` guarantees `info.base` maps `info.size_bytes()` readable and
        // writable bytes with no unsynchronized concurrent accesses.
        unsafe {
            core::ptr::copy(src, dst, keep_bytes);
        }
        self.fill_rect(0, self.info.height - rows, self.info.width, rows, bg);
    }

    fn flush(&mut self) {
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    }
}
