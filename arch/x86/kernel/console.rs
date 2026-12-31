//! EFI framebuffer, polled COM1/PS/2 input, and `rusnux_linux::console::Console` adapter.

use crate::serial;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ptr;
use rusnux_arch_x86::io::inb;
use rusnux_arch_x86::mmu::USER_WINDOW_BASE;
use rusnux_arch_x86::IrqSafeSpinLock;
use rusnux_fonts as font;
use rusnux_linux::console::Console;

#[repr(C)]
struct Info {
    version: u32,
    width: u32,
    height: u32,
    format: u32,
    masks: [u32; 4],
    stride: u32,
}
#[repr(C)]
struct Mode {
    max: u32,
    current: u32,
    info: *const Info,
    size: usize,
    base: usize,
    len: usize,
}
#[repr(C)]
struct Gop {
    functions: [usize; 3],
    mode: *const Mode,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct Screen {
    base: usize,
    len: usize,
    stride: usize,
    cols: usize,
    rows: usize,
    x: usize,
    y: usize,
}

const W: usize = font::FONT_WIDTH * 2;
const H: usize = font::FONT_HEIGHT * 2 + 4;

/// Queries the UEFI Graphics Output Protocol before `ExitBootServices`.
///
/// # Safety
/// `locate` must be the active UEFI `LocateProtocol` boot service callback.
pub(crate) unsafe fn locate(
    locate: unsafe extern "efiapi" fn(*const u32, usize, *mut usize) -> usize,
) -> Screen {
    let guid = [0x9042a9de, 0x4a3823dc, 0xde7afb96, 0x6a5180d0];
    let mut p = 0;
    // SAFETY: the locate callback is used while the firmware owns the GOP tables.
    unsafe {
        if locate(guid.as_ptr(), 0, &mut p) == 0 && p != 0 {
            let m = &*(*(p as *const Gop)).mode;
            let i = &*m.info;
            if i.format < 2
                && i.stride >= i.width
                && i.width >= 640
                && i.height >= 400
                && m.base != 0
                && m.len > 0
                && m.base.saturating_add(m.len) <= USER_WINDOW_BASE
                && i.stride as usize * i.height as usize * 4 <= m.len
            {
                return Screen {
                    base: m.base,
                    len: m.len,
                    stride: i.stride as usize,
                    cols: i.width as usize / W - 2,
                    rows: (i.height as usize - 16) / H,
                    x: 0,
                    y: 0,
                };
            }
        }
    }
    Screen::default()
}

impl Screen {
    pub(crate) fn range(&self) -> Option<(usize, usize)> {
        (self.base != 0 && self.len != 0).then_some((self.base, self.len))
    }

    pub(crate) fn winsize(&self) -> (u16, u16) {
        if self.base == 0 {
            (24, 80)
        } else {
            (self.rows as u16, self.cols as u16)
        }
    }

    fn pixel(&self, i: usize, c: u32) {
        // SAFETY: the geometry and stride were checked against the GOP aperture.
        unsafe { ptr::write_volatile((self.base as *mut u32).add(i), c) }
    }

    pub(crate) fn clear(&mut self) {
        if self.base == 0 {
            return;
        }
        for i in 0..(self.rows * H + 16) * self.stride {
            self.pixel(i, 0x101820);
        }
        self.x = 0;
        self.y = 0;
    }

    fn glyph(&self, ch: u8) {
        for (row, &bits) in font::glyph_8x8(ch).iter().enumerate() {
            for dy in 0..2 {
                for dx in 0..W {
                    let i = (8 + self.y * H + row * 2 + dy) * self.stride + (self.x + 1) * W + dx;
                    self.pixel(
                        i,
                        if bits & (128 >> (dx / 2)) != 0 {
                            0xdcf5e6
                        } else {
                            0x101820
                        },
                    );
                }
            }
        }
    }

    pub(crate) fn print(&mut self, bytes: &[u8]) {
        serial(bytes);
        if self.base == 0 {
            return;
        }
        self.glyph(b' ');
        for &ch in bytes {
            match ch {
                b'\r' => self.x = 0,
                b'\n' => {
                    self.y += 1;
                    self.x = 0;
                }
                8 => {
                    self.x = self.x.saturating_sub(1);
                    self.glyph(b' ');
                }
                b'\t' => self.x = (self.x + 8) & !7,
                32..=126 => {
                    self.glyph(ch);
                    self.x += 1;
                }
                _ => {}
            }
            if self.x >= self.cols {
                self.x = 0;
                self.y += 1;
            }
            if self.y >= self.rows {
                self.y -= 1;
                let line = H * self.stride;
                // SAFETY: rows fit the mapped framebuffer and ptr::copy permits overlap.
                unsafe {
                    let fb = (self.base as *mut u32).add(8 * self.stride);
                    ptr::copy(fb.add(line), fb, self.y * line);
                }
                for i in 8 * self.stride + self.y * line..8 * self.stride + self.rows * line {
                    self.pixel(i, 0x101820);
                }
            }
        }
        self.glyph(b'_');
    }
}

fn input(port: u16) -> u8 {
    // SAFETY: port reads run only at ring 0 on the CPU owning the console.
    unsafe { inb(port) }
}

#[derive(Default)]
struct Keyboard {
    shift: bool,
    ctrl: bool,
}

impl Keyboard {
    fn poll(&mut self) -> Option<u8> {
        if input(0x3fd) & 1 != 0 {
            return Some(input(0x3f8));
        }
        let status = input(0x64);
        if status & 1 == 0 {
            return None;
        }
        let code = input(0x60);
        if status & 32 != 0 {
            return None;
        }
        match code {
            42 | 54 => self.shift = true,
            170 | 182 => self.shift = false,
            29 => self.ctrl = true,
            157 => self.ctrl = false,
            57 => return Some(b' '),
            2..=53 => {
                let normal = b"1234567890-=\x08\tqwertyuiop[]\n\0asdfghjkl;'\x60\0\\zxcvbnm,./";
                let shifted = b"!@#$%^&*()_+\x08\tQWERTYUIOP{}\n\0ASDFGHJKL:\"~\0|ZXCVBNM<>?";
                let ch = if self.shift { shifted } else { normal }[(code - 2) as usize];
                return Some(if self.ctrl { ch & 31 } else { ch });
            }
            _ => {}
        }
        None
    }
}

struct CaptureBuf {
    active: bool,
    bytes: Vec<u8>,
}

static CAPTURE: IrqSafeSpinLock<CaptureBuf> = IrqSafeSpinLock::new(CaptureBuf {
    active: false,
    bytes: Vec::new(),
});

#[cfg(not(feature = "disk-root"))]
pub(crate) fn begin_capture() {
    let mut cap = CAPTURE.lock();
    cap.bytes.clear();
    cap.active = true;
}

#[cfg(not(feature = "disk-root"))]
pub(crate) fn end_capture() -> Vec<u8> {
    let mut cap = CAPTURE.lock();
    cap.active = false;
    core::mem::take(&mut cap.bytes)
}

/// Global console device implementing [`rusnux_linux::console::Console`].
pub(crate) struct X86Console {
    screen: Screen,
    keyboard: Keyboard,
}

impl Console for X86Console {
    fn write_byte(&mut self, byte: u8) {
        let mut cap = CAPTURE.lock();
        if cap.active {
            if cap.bytes.len() < 16384 {
                cap.bytes.push(byte);
            }
            return;
        }
        drop(cap);
        self.screen.print(&[byte]);
    }

    fn write_str(&mut self, s: &str) {
        let mut cap = CAPTURE.lock();
        if cap.active {
            let room = 16384usize.saturating_sub(cap.bytes.len());
            let take = s.len().min(room);
            cap.bytes.extend_from_slice(&s.as_bytes()[..take]);
            return;
        }
        drop(cap);
        self.screen.print(s.as_bytes());
    }

    fn read_byte(&mut self) -> Option<u8> {
        self.keyboard.poll()
    }
}

struct ConsoleSlot(UnsafeCell<X86Console>);
// SAFETY: Registered once into `rusnux_linux::console`, which serializes all access.
unsafe impl Sync for ConsoleSlot {}

static CONSOLE_DEV: ConsoleSlot = ConsoleSlot(UnsafeCell::new(X86Console {
    screen: Screen {
        base: 0,
        len: 0,
        stride: 0,
        cols: 0,
        rows: 0,
        x: 0,
        y: 0,
    },
    keyboard: Keyboard {
        shift: false,
        ctrl: false,
    },
}));

/// Installs the COM1 + GOP + PS/2 keyboard console into `rusnux_linux::console`.
///
/// # Safety
/// Must be called once on the boot CPU before any user process runs.
pub(crate) unsafe fn install(screen: Screen) {
    // SAFETY: Single boot CPU before registration.
    let dev = unsafe { &mut *CONSOLE_DEV.0.get() };
    dev.screen = screen;
    dev.screen.clear();
    // SAFETY: `CONSOLE_DEV` is `'static` and exclusively owned by `rusnux_linux::console`.
    let dev_ref: &'static mut dyn Console = unsafe { &mut *CONSOLE_DEV.0.get() };
    rusnux_linux::console::register(dev_ref);
}
