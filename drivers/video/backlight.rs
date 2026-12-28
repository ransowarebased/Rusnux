//! Generic display backlight controller with Android/Linux sysfs attribute formatting.

use core::fmt::Write;

/// Transport mechanism used by a [`BacklightBackend`] implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BacklightBackendKind {
    /// Pulse-width modulation (PWM) duty-cycle controller.
    Pwm,
    /// PMIC WLED string driver accessed over SPMI.
    SpmiWled,
    /// External LED driver IC accessed over I2C.
    I2c,
}

/// Hardware-agnostic backlight output sink (PWM duty, SPMI WLED, I2C driver IC, or mock).
pub trait BacklightBackend {
    /// Returns the hardware transport kind backing this sink.
    fn kind(&self) -> BacklightBackendKind;
    /// Returns the maximum raw hardware brightness value.
    fn max_raw(&self) -> u32;
    /// Programs the raw hardware brightness level.
    fn set_raw(&mut self, level: u32);
}

/// Typed SPMI WLED register profile (keeps generic `Backlight<B>` SoC-agnostic).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WledProfile {
    /// Human-readable PMIC WLED block name.
    pub name: &'static str,
    /// SPMI slave identifier (SID) hosting the WLED peripheral.
    pub sid: u8,
    /// Base register address of the WLED sink peripheral on the SPMI bus.
    pub sink_base_addr: u16,
    /// Maximum raw brightness code accepted by the hardware.
    pub max_brightness: u32,
    /// Register offset of the module enable register relative to `sink_base_addr`.
    pub mod_en_offset: u8,
    /// Register offset of the brightness least-significant byte register.
    pub brightness_lsb_offset: u8,
    /// Register offset of the brightness most-significant byte register.
    pub brightness_msb_offset: u8,
}

impl WledProfile {
    /// Placeholder PMI632 WLED profile for SM6125 (`ginkgo`).
    // TODO(re): verify on SM6125 — confirm PMI632 WLED SID, sink base address,
    // and register offsets from stock_boot/dtb and pmi632-wled driver.
    pub const fn pmi632_stub() -> Self {
        Self {
            name: "pmi632-wled",
            sid: 3,
            sink_base_addr: 0xD800,
            max_brightness: 4095,
            mod_en_offset: 0x46,
            brightness_lsb_offset: 0x4E,
            brightness_msb_offset: 0x4F,
        }
    }
}

/// Generic brightness controller supporting clamping, blank/unblank save-restore,
/// percentage conversion, and `/sys/class/backlight/*` attribute formatting.
pub struct Backlight<B: BacklightBackend> {
    backend: B,
    brightness: u32,
    saved_brightness: u32,
    blank: bool,
}

impl<B: BacklightBackend> Backlight<B> {
    /// Creates a new backlight controller and applies `initial_brightness`, clamped to `max_raw`.
    pub fn new(backend: B, initial_brightness: u32) -> Self {
        let clamped = initial_brightness.min(backend.max_raw());
        let mut bl = Self {
            backend,
            brightness: clamped,
            saved_brightness: clamped,
            blank: false,
        };
        bl.backend.set_raw(clamped);
        bl
    }

    /// Returns a shared reference to the underlying hardware backend.
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// Returns a mutable reference to the underlying hardware backend.
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// Returns the maximum raw brightness supported by the backend.
    pub fn max_brightness(&self) -> u32 {
        self.backend.max_raw()
    }

    /// Returns the currently applied brightness level (`0` while blanked).
    pub fn brightness(&self) -> u32 {
        self.brightness
    }

    /// Returns `true` when the backlight is blanked (`bl_power = 4`).
    pub fn is_blank(&self) -> bool {
        self.blank
    }

    /// Set brightness, clamped to `0..=max_brightness`. If currently blanked,
    /// remembers the requested level for the next `set_blank(false)`.
    pub fn set_brightness(&mut self, level: u32) {
        let clamped = level.min(self.backend.max_raw());
        self.saved_brightness = clamped;
        if self.blank {
            self.brightness = 0;
        } else {
            self.brightness = clamped;
            self.backend.set_raw(clamped);
        }
    }

    /// Blank (`true`, power off / `bl_power = 4`) or unblank (`false`, `bl_power = 0`),
    /// saving and restoring the previous brightness level.
    pub fn set_blank(&mut self, blank: bool) {
        if self.blank == blank {
            return;
        }
        self.blank = blank;
        if blank {
            self.saved_brightness = self.brightness;
            self.brightness = 0;
            self.backend.set_raw(0);
        } else {
            self.brightness = self.saved_brightness;
            self.backend.set_raw(self.brightness);
        }
    }

    /// Return current brightness as integer percentage `0..=100`.
    pub fn percent(&self) -> u8 {
        let max = self.backend.max_raw();
        if max == 0 {
            return 0;
        }
        ((u64::from(self.brightness) * 100 + (u64::from(max) / 2)) / u64::from(max)).min(100) as u8
    }

    /// Format Linux/Android `/sys/class/backlight/*/{brightness,max_brightness,bl_power}`
    /// key-value lines into `buf`. Returns the slice written or `None` if `buf` is too small.
    pub fn format_sysfs_attrs<'a>(&self, buf: &'a mut [u8]) -> Option<&'a str> {
        struct SliceWriter<'b> {
            buf: &'b mut [u8],
            pos: usize,
        }
        impl Write for SliceWriter<'_> {
            fn write_str(&mut self, s: &str) -> core::fmt::Result {
                let bytes = s.as_bytes();
                if self.pos + bytes.len() > self.buf.len() {
                    return Err(core::fmt::Error);
                }
                self.buf[self.pos..self.pos + bytes.len()].copy_from_slice(bytes);
                self.pos += bytes.len();
                Ok(())
            }
        }
        let mut w = SliceWriter { buf, pos: 0 };
        let bl_power = if self.blank { 4u32 } else { 0u32 };
        write!(
            w,
            "brightness={}\nmax_brightness={}\nbl_power={}\n",
            self.brightness,
            self.max_brightness(),
            bl_power
        )
        .ok()?;
        let len = w.pos;
        core::str::from_utf8(&buf[..len]).ok()
    }
}

/// Pure in-memory self-test verifying clamping, blank/unblank restore, percent, and sysfs format.
pub fn selftest_backlight() -> bool {
    struct MockBl {
        raw: u32,
        max: u32,
    }
    impl BacklightBackend for MockBl {
        fn kind(&self) -> BacklightBackendKind {
            BacklightBackendKind::SpmiWled
        }
        fn max_raw(&self) -> u32 {
            self.max
        }
        fn set_raw(&mut self, level: u32) {
            self.raw = level;
        }
    }

    let profile = WledProfile::pmi632_stub();
    let mut bl = Backlight::new(
        MockBl {
            raw: 0,
            max: profile.max_brightness,
        },
        99_999,
    );
    if bl.brightness() != 4095 || bl.backend().raw != 4095 || bl.percent() != 100 {
        return false;
    }

    bl.set_brightness(2048);
    if bl.brightness() != 2048 || bl.percent() != 50 {
        return false;
    }

    bl.set_blank(true);
    if !bl.is_blank() || bl.brightness() != 0 || bl.backend().raw != 0 {
        return false;
    }

    let mut tmp = [0u8; 96];
    let Some(s_blank) = bl.format_sysfs_attrs(&mut tmp) else {
        return false;
    };
    if s_blank != "brightness=0\nmax_brightness=4095\nbl_power=4\n" {
        return false;
    }

    bl.set_blank(false);
    if bl.is_blank() || bl.brightness() != 2048 || bl.backend().raw != 2048 {
        return false;
    }
    let Some(s_on) = bl.format_sysfs_attrs(&mut tmp) else {
        return false;
    };
    s_on == "brightness=2048\nmax_brightness=4095\nbl_power=0\n"
}
