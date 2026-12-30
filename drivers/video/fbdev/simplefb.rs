//! Generic linear framebuffer driver and early splash/banner helpers.

use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use rusnux_arch_aarch64::{barrier, cacheflush};
use rusnux_drv_display::{glyph_8x8, Color, FbInfo, Framebuffer, PixelFormat, FONT_WIDTH};
use rusnux_kernel_core::fdt::address::Device;

use crate::platform::checked_mmio;

/// Height in pixels of horizontal boot-progress status bars.
pub const BANNER_BAR_HEIGHT: usize = 28;

static SPLASH_BASE: AtomicUsize = AtomicUsize::new(0);
static SPLASH_SIZE: AtomicUsize = AtomicUsize::new(0);
static FB_MAPPED_NC: AtomicBool = AtomicBool::new(false);

/// Probes a `/reserved-memory/cont_splash_region` node without accessing memory.
pub fn dt_probe_reserved(dev: Device<'_, '_>) -> bool {
    let n = dev.node;
    let name = n.name.split('@').next().unwrap_or("");
    if n.depth != 2 || dev.parent().name != "reserved-memory" || name != "cont_splash_region" {
        return false;
    }
    let Some(range) = dev.reg(0).and_then(|r| checked_mmio(r, 4096)) else {
        return false;
    };
    SPLASH_BASE.store(range.base as usize, Ordering::Release);
    SPLASH_SIZE.store(range.size as usize, Ordering::Release);
    true
}

/// Returns the DT-probed splash reservation `(base, size)`, if present.
pub fn splash_region() -> Option<(usize, usize)> {
    let base = SPLASH_BASE.load(Ordering::Acquire);
    let size = SPLASH_SIZE.load(Ordering::Acquire);
    (base != 0 && size != 0).then_some((base, size))
}

/// Informs the framebuffer flushing helpers whether the splash region is mapped `NormalNc`.
#[inline]
pub fn set_fb_mapped_nc(mapped_nc: bool) {
    FB_MAPPED_NC.store(mapped_nc, Ordering::Release);
}

/// Returns `true` if the splash region has been marked non-cacheable.
#[inline]
pub fn is_fb_mapped_nc() -> bool {
    FB_MAPPED_NC.load(Ordering::Acquire)
}

/// Cleans D-cache lines covering rows `[y, y + h)` of `fb` (or issues `dsb sy` when `NormalNc`).
#[inline]
pub fn clean_fb_band(fb: &SimpleFb, y: usize, h: usize) {
    let info = fb.info();
    if info.base == 0 || y >= info.height || h == 0 {
        return;
    }
    if FB_MAPPED_NC.load(Ordering::Acquire) {
        barrier::dsb_sy();
        return;
    }
    let rows = h.min(info.height - y);
    let offset = y.saturating_mul(info.stride_bytes);
    let len = rows.saturating_mul(info.stride_bytes);
    let max_len = info.size_bytes().saturating_sub(offset);
    if max_len == 0 {
        return;
    }
    cacheflush::clean_dcache_range(info.base + offset, len.min(max_len));
}

/// Draws an ASCII string directly onto `fb` without heap allocation.
pub fn draw_banner_text(
    fb: &mut SimpleFb,
    x: usize,
    y: usize,
    text: &str,
    fg: Color,
    bg: Color,
    scale: usize,
) {
    let s = scale.max(1);
    let step = FONT_WIDTH * s;
    let mut cx = x;
    for b in text.bytes() {
        if cx + step > fb.width() {
            break;
        }
        let glyph = glyph_8x8(b);
        fb.draw_glyph_8x8(cx, y, glyph, fg, bg, s);
        cx += step;
    }
}

/// Centers an ASCII string horizontally on `fb`.
pub fn draw_banner_text_centered(
    fb: &mut SimpleFb,
    y: usize,
    text: &str,
    fg: Color,
    bg: Color,
    scale: usize,
) {
    let s = scale.max(1);
    let width_px = text.len().saturating_mul(FONT_WIDTH * s);
    let x = fb.width().saturating_sub(width_px) / 2;
    draw_banner_text(fb, x, y, text, fg, bg, s);
}

/// Paints the stage-1 visual proof banner on `fb` and flushes it to DRAM.
pub fn paint_boot_banner(fb: &mut SimpleFb, title: &str, subtitle: &str, detail: &str) {
    fb.clear(Color::SLATE_BG);
    fb.fill_rect(0, 0, fb.width(), BANNER_BAR_HEIGHT, Color::GREEN);
    draw_banner_text_centered(fb, 112, title, Color::WHITE, Color::SLATE_BG, 4);
    draw_banner_text_centered(fb, 172, subtitle, Color::GREEN, Color::SLATE_BG, 3);
    draw_banner_text_centered(fb, 224, detail, Color::AMBER, Color::SLATE_BG, 2);
    fb.fill_rect(24, 284, fb.width().saturating_sub(48), 8, Color::CYAN);
    fb.flush();
    clean_fb_band(fb, 0, fb.height());
}

/// Draws a full-width horizontal status bar at `row_y` and flushes only those cache lines.
pub fn paint_status_bar(fb: &mut SimpleFb, row_y: usize, color: Color) {
    fb.fill_rect(0, row_y, fb.width(), BANNER_BAR_HEIGHT, color);
    fb.flush();
    clean_fb_band(fb, row_y, BANNER_BAR_HEIGHT);
}

/// Draws a right-aligned status indicator pill inside a horizontal bar and flushes it.
pub fn paint_status_indicator(fb: &mut SimpleFb, row_y: usize, color: Color) {
    let ind_w = 96;
    let ind_x = fb.width().saturating_sub(ind_w + 16);
    fb.fill_rect(ind_x, row_y, ind_w, BANNER_BAR_HEIGHT, color);
    fb.flush();
    clean_fb_band(fb, row_y, BANNER_BAR_HEIGHT);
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
