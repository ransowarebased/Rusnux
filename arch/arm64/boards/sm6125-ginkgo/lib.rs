#![no_std]

//! Redmi Note 8 (`ginkgo` / Qualcomm `SM6125` / Snapdragon 665 / `trinket`) BSP.
//!
//! The boot CPU publishes validated resources before the first device access.

extern crate alloc;
pub mod boot;
pub mod peripherals;
pub mod resources;

use alloc::boxed::Box;
use core::sync::atomic::AtomicPtr;
use resources::Resources;
use rusnux_kernel_core::fdt;

use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU16, Ordering};

use rusnux_arch_aarch64::gic::{GicV3, InterruptController};
use rusnux_arch_aarch64::psci::{Conduit, PsciClient};
use rusnux_arch_aarch64::smp::{self, CpuCluster};
use rusnux_arch_aarch64::sysregs::{self, MidrInfo};
use rusnux_arch_aarch64::timer;
use rusnux_arch_aarch64::IrqSafeSpinLock;
use rusnux_drv_console::{ConsoleDriver, QcomGeniUart};
use rusnux_drv_display::{
    glyph_8x8, Color, DirtyBand, FbConsole, Framebuffer, SimpleFb, FONT_WIDTH,
};
use rusnux_drv_usb::{
    init_qusb2_phy, DmaCacheOps, Dwc3Controller, Dwc3Diag, Dwc3Profile, QscratchProfile,
    Qusb2PhyProfile, UsbDeviceController,
};
use rusnux_fs::ramoops::{RamoopsConsole, RamoopsHeader};
use rusnux_kernel_core::console;

/// Qualcomm `MIDR_EL1` implementer code.
pub const QCOM_IMPLEMENTER: u8 = 0x51;
/// Qualcomm Kryo 260 Silver (little) primary part number (`0x51:0x801`).
pub const SM6125_KRYO260_LITTLE_PART: u16 = 0x801;
/// Qualcomm Kryo 260 Gold (big) primary part number (`0x51:0x800`).
pub const SM6125_KRYO260_BIG_PART: u16 = 0x800;

fn classify_kryo260(info: MidrInfo) -> CpuCluster {
    if info.implementer == QCOM_IMPLEMENTER && info.part_num == SM6125_KRYO260_LITTLE_PART {
        CpuCluster::Little
    } else if info.implementer == QCOM_IMPLEMENTER && info.part_num == SM6125_KRYO260_BIG_PART {
        CpuCluster::Big
    } else {
        CpuCluster::Unknown
    }
}

static HARDWARE: AtomicPtr<Resources> = AtomicPtr::new(core::ptr::null_mut());

/// Publish the immutable boot snapshot for the lifetime of the kernel.
///
/// # Safety
/// The trusted firmware must describe real, accessible device windows.
/// Only the boot CPU may install this snapshot, before the first MMIO operation.
pub unsafe fn bind(resources: Box<Resources>) {
    let ptr = Box::into_raw(resources);
    assert!(HARDWARE
        .compare_exchange(
            core::ptr::null_mut(),
            ptr,
            Ordering::Release,
            Ordering::Relaxed
        )
        .is_ok());
    smp::register_cluster_classifier(classify_kryo260);
}

fn hardware() -> &'static Resources {
    let ptr = HARDWARE.load(Ordering::Acquire);
    assert!(!ptr.is_null());
    // SAFETY: bind publishes one immutable allocation which is never reclaimed.
    unsafe { &*ptr }
}

// Register offsets, masks and PMIC peripheral IDs relative to the discovered devices.
const WDT_CLK_HZ: u32 = 32_765;
/// Verified SM6125 `APSS WDT` bark/bite counter width (20-bit, max ~31.99s @ 32,765 Hz).
const WDT_MAX_TICKS: u32 = 0x000F_FFFF;
const WDT_MAX_SECS: u32 = WDT_MAX_TICKS / WDT_CLK_HZ;
const WDT_RST_OFF: usize = 0x04;
const WDT_CTL_OFF: usize = 0x08;
const WDT_STS_OFF: usize = 0x0C;
const WDT_BARK_TIME_OFF: usize = 0x10;
const WDT_BITE_TIME_OFF: usize = 0x14;
const WDT_CTL_ENABLE: u32 = 1 << 0;
const WDT_CTL_WAKEUP_ENABLE: u32 = 1 << 1;
const GCC_SDCC1_CBCR_OFFSETS: &[usize] = &[
    0x38004, // gcc_sdcc1_apps_clk
    0x38008, // gcc_sdcc1_ahb_clk
    0x3800C, // gcc_sdcc1_ice_core_clk
];
const PM6125_PON_PPID: u16 = 0x0008;
const PM6125_PON_INT_RT_STS_OFF: u8 = 0x10;
const PM6125_PON_KPDPWR_MASK: u8 = 0x01;
const PM6125_PON_RESIN_MASK: u8 = 0x02;
const PM6125_VOL_UP_GPIO_PPID: u16 = 0x00C4;
const PM6125_GPIO_STATUS_OFF: u8 = 0x10;
const PM6125_GPIO_STATUS_VAL_MASK: u8 = 0x01;
const SPMI_CORE_APID_MAP_OFF: usize = 0x0900;
const SPMI_MAX_APIDS: usize = 512;
const GCC_CBCR_CLK_ENABLE: u32 = 1 << 0;
const GCC_USB30_PRIM_GDSC_OFFSET: usize = 0x1A004;
const GCC_QUSB2PHY_PRIM_BCR_OFFSET: usize = 0x1C000;
const GDSC_SW_COLLAPSE: u32 = 1 << 0;
const GDSC_PWR_ON: u32 = 1 << 31;
const GCC_USB30_CBCR_OFFSETS: &[usize] = &[
    0x1A010, // gcc_usb30_prim_master_clk
    0x1A014, // gcc_usb30_prim_sleep_clk
    0x1A018, // gcc_usb30_prim_mock_utmi_clk
    0x1A054, // gcc_usb3_prim_phy_com_aux_clk
    0x1A080, // gcc_sys_noc_usb3_prim_axi_clk
    0x1A084, // gcc_cfg_noc_usb3_prim_axi_clk
    0x1D008, // gcc_ahb2phy_usb_clk
];

/// Short identifier for this board support package.
pub const BOARD_NAME: &str = "sm6125-ginkgo";
/// Normal USB drain after the diagnostic workload has finished.
pub const AUTO_POWEROFF_AFTER_SELFTEST: bool = false;
/// Countdown duration in seconds before automatically triggering a warm reset to MIUI.
pub const AUTO_RESET_AFTER_SECONDS: Option<u64> = Some(8);

/// Persistent ASCII marker written into `ramoops` on early EL1 entry.
pub const BOOT_MARKER: &str = "\n=== RUSNUX_BOOT_MARKER SM6125/GINKGO EL1 ===\n";

/// Top pixel band reserved for the large visual boot proof banner on 1080x2340 LCD.
const BAR_HEIGHT: usize = 28;
const FBCON_MARGIN_X: usize = 16;
const FBCON_MARGIN_Y: usize = 320;
const FBCON_SCALE: usize = 2;

/// Line-buffer capacity accumulated under the `FBCON` lock before rendering a row.
const FBCON_LINE_BUF_CAP: usize = 256;

/// Pairs `FbConsole<SimpleFb>` with a small line buffer under one `IrqSafeSpinLock`
/// so `fmt::Write` fragments render once per newline (or buffer full) instead of
/// cleaning D-cache on every single fragment.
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

static GENI_UART: IrqSafeSpinLock<Option<QcomGeniUart>> = IrqSafeSpinLock::new(None);
static GENI_UART_READY: AtomicBool = AtomicBool::new(false);
static RAMOOPS: IrqSafeSpinLock<Option<RamoopsConsole>> = IrqSafeSpinLock::new(None);
static FBCON: IrqSafeSpinLock<Option<BufferedFbCon>> = IrqSafeSpinLock::new(None);
/// Set by the board boot hook once `cont_splash_region` is mapped `NormalNc` under MMU.
static FB_MAPPED_NC: AtomicBool = AtomicBool::new(false);
static USB_DBG: IrqSafeSpinLock<Dwc3Controller> = IrqSafeSpinLock::new(
    // SAFETY: The disabled profile cannot access MMIO. The controller remains
    // in static storage when the boot CPU binds its resources before DMA.
    unsafe { Dwc3Controller::new(Dwc3Profile::UNBOUND) },
);
static USB_DBG_READY: AtomicBool = AtomicBool::new(false);

/// Sentinel meaning an SPMI APID slot has not been discovered yet.
const APID_UNSET: u16 = u16::MAX;
/// Discovered PM6125 PON (`sid=0`, `pid=0x08`) SPMI observer APID (lock-free).
static PON_APID: AtomicU16 = AtomicU16::new(APID_UNSET);
/// Discovered PM6125 GPIO5 (`sid=0`, `pid=0xC4`, `vol_up`) SPMI observer APID (lock-free).
static VOL_UP_APID: AtomicU16 = AtomicU16::new(APID_UNSET);
/// Bounded poll limit for lock-free SPMI observer reads inside IRQ / emergency paths.
const SPMI_BTN_POLL_ITERS: u32 = 2_000;

/// Snapshot of physical button states on Redmi Note 8 (`ginkgo`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ButtonSnapshot {
    /// Volume Up key state (PM6125 GPIO5, active-low).
    pub volume_up: bool,
    /// Volume Down key state (PM6125 PON `RESIN_N`, `0x0810` bit 1).
    pub volume_down: bool,
    /// Power key state (PM6125 PON `KPDPWR_N`, `0x0810` bit 0).
    pub power: bool,
}

impl ButtonSnapshot {
    /// Returns `true` if any of `volume_up`, `volume_down`, or `power` is pressed.
    #[inline]
    pub const fn any_pressed(&self) -> bool {
        self.volume_up || self.volume_down || self.power
    }
}

/// Discovers the verified PM6125 PON (`ppid=0x0008`) and Volume Up GPIO5 (`ppid=0x00C4`)
/// SPMI observer APIDs from `core + 0x0900 + apid * 4` (strictly read-only, lock-free).
///
/// Returns `(pon_apid, vol_up_apid)`.
pub fn init_button_poll() -> (Option<u16>, Option<u16>) {
    // First check core version >= 5 so we never scan v5 offsets on incompatible hardware.
    // SAFETY: Discovery checked the v5 core window through the final APID slot.
    let ver = unsafe { sysregs::mmio_read32(hardware().spmi.core.base as usize) };
    if (ver >> 28) < 5 {
        return (None, None);
    }

    let mut pon = None;
    let mut vol_up = None;
    for apid in 0..SPMI_MAX_APIDS {
        let addr = hardware().spmi.core.base as usize + SPMI_CORE_APID_MAP_OFF + apid * 4;
        // SAFETY: The loop stays within the APID table in the validated core window.
        let entry = unsafe { sysregs::mmio_read32(addr) };
        if entry == 0 {
            continue;
        }
        let ppid = ((entry >> 8) & 0x0FFF) as u16;
        if ppid == PM6125_PON_PPID && pon.is_none() {
            pon = Some(apid as u16);
        } else if ppid == PM6125_VOL_UP_GPIO_PPID && vol_up.is_none() {
            vol_up = Some(apid as u16);
        }
        if pon.is_some() && vol_up.is_some() {
            break;
        }
    }

    if let Some(a) = pon {
        PON_APID.store(a, Ordering::Release);
    }
    if let Some(a) = vol_up {
        VOL_UP_APID.store(a, Ordering::Release);
    }
    (pon, vol_up)
}

/// Strictly read-only, lock-free single-byte SPMI observer `EXT_READL` (EE 0).
#[inline]
fn spmi_observer_read_byte_lockfree(apid: u16, reg_off: u8) -> Option<u8> {
    if usize::from(apid) >= SPMI_MAX_APIDS {
        return None;
    }
    // Verified v5 observer offset for EE 0: `obsrvr_base + apid * 0x80`.
    let base = hardware().spmi.observer.base as usize + (apid as usize) * 0x80;
    // Verified `pmic_arb_fmt_cmd_v2`: EXT_READL (1 << 27) | (reg_off << 4) | (len - 1).
    let cmd = (1u32 << 27) | (u32::from(reg_off) << 4);
    // SAFETY: Each APID fits in the enabled observer window for EE 0.
    unsafe { sysregs::mmio_write32(base, cmd) };
    for _ in 0..SPMI_BTN_POLL_ITERS {
        // SAFETY: `base + 0x08` is the verified `PMIC_ARB_STATUS` register.
        let st = unsafe { sysregs::mmio_read32(base + 0x08) };
        if (st & 1) != 0 {
            if (st & 0x0E) != 0 {
                return None;
            }
            // SAFETY: `base + 0x18` is the verified `PMIC_ARB_RDATA0` register.
            let word = unsafe { sysregs::mmio_read32(base + 0x18) };
            return Some((word & 0xFF) as u8);
        }
        core::hint::spin_loop();
    }
    None
}

/// Reads the current physical state of `volume_up`, `volume_down`, and `power` buttons.
///
/// Only the observer owner may poll. Report missing or failed reads
/// separately from a successful poll with no pressed buttons.
pub fn read_buttons() -> Option<ButtonSnapshot> {
    let mut snap = ButtonSnapshot::default();
    let mut sampled = false;
    let pon = PON_APID.load(Ordering::Acquire);
    if pon != APID_UNSET {
        if let Some(rt_sts) = spmi_observer_read_byte_lockfree(pon, PM6125_PON_INT_RT_STS_OFF) {
            sampled = true;
            snap.power = (rt_sts & PM6125_PON_KPDPWR_MASK) != 0;
            snap.volume_down = (rt_sts & PM6125_PON_RESIN_MASK) != 0;
        }
    }
    let vol_up = VOL_UP_APID.load(Ordering::Acquire);
    if vol_up != APID_UNSET {
        if let Some(sts) = spmi_observer_read_byte_lockfree(vol_up, PM6125_GPIO_STATUS_OFF) {
            // DTBO #14 `vol_up` is active-low (`GPIO_ACTIVE_LOW = 1`).
            sampled = true;
            snap.volume_up = (sts & PM6125_GPIO_STATUS_VAL_MASK) == 0;
        }
    }
    sampled.then_some(snap)
}

/// Returns the auto-reset countdown duration so the broken-Power-button device
/// always returns cleanly back to stock MIUI after streaming USB logs.
pub fn auto_reset_seconds() -> Option<u64> {
    AUTO_RESET_AFTER_SECONDS
}

/// Informs the framebuffer console whether `cont_splash_region` is currently
/// mapped as `NormalNc` under the active EL1 MMU.
///
/// When `true`, `flush_dirty_fb_band()` emits a barrier (`dsb_sy`) instead of redundant
/// `dc cvac` instructions over non-cacheable memory.
#[inline]
pub fn set_fb_mapped_nc(mapped_nc: bool) {
    FB_MAPPED_NC.store(mapped_nc, Ordering::Release);
}

/// Clean D-cache lines covering rows `[y, y + h)` of `fb` so the MDP/DSI DMA
/// scanout engine immediately observes pixel writes in DRAM.
#[inline]
fn clean_fb_band(fb: &SimpleFb, y: usize, h: usize) {
    let info = fb.info();
    if info.base == 0 || y >= info.height || h == 0 {
        return;
    }
    if FB_MAPPED_NC.load(Ordering::Acquire) {
        // Non-cacheable writes bypass D-cache; drain write buffers for MDP/DSI scanout.
        sysregs::dsb_sy();
        return;
    }
    let rows = h.min(info.height - y);
    let offset = y.saturating_mul(info.stride_bytes);
    let len = rows.saturating_mul(info.stride_bytes);
    let max_len = info.size_bytes().saturating_sub(offset);
    if max_len == 0 {
        return;
    }
    sysregs::clean_dcache_range(info.base + offset, len.min(max_len));
}

/// Flush only the modified row band reported by `FbConsole::write_bytes_dirty`.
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

/// Clean D-cache lines covering the `ramoops` header and the newly written ring slice.
fn clean_ramoops_written(base: usize, total_size: usize, prev_start: usize, len: usize) {
    if base == 0 || total_size <= RamoopsHeader::SIZE {
        return;
    }
    // Always flush the 12-byte header line so `start`/`size`/`sig` hit DRAM.
    sysregs::clean_dcache_range(base, RamoopsHeader::SIZE.max(64));
    let cap = total_size.saturating_sub(RamoopsHeader::SIZE);
    if cap == 0 || len == 0 {
        return;
    }
    let data = base + RamoopsHeader::SIZE;
    let written = len.min(cap);
    let off = prev_start % cap;
    let first = written.min(cap - off);
    sysregs::clean_dcache_range(data + off, first);
    if written > first {
        sysregs::clean_dcache_range(data, written - first);
    }
}

/// Draw an ASCII banner string directly onto `SimpleFb` without heap allocation.
fn draw_banner_text(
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

/// Center an ASCII banner string horizontally on `fb`.
fn draw_banner_text_centered(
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

/// Paint the unmistakable stage-1 visual proof banner on `cont_splash_region`.
/// This runs *before* touching `ramoops` or `GENI_UART` so even an early fault on
/// unclocked UART hardware leaves clear visual proof on the 1080x2340 LCD.
fn paint_boot_banner(fb: &mut SimpleFb) {
    // Replace stock Mi/Redmi splash with dark slate so the transition is unmistakable.
    fb.clear(Color::SLATE_BG);

    // Stage 1 status bar (GREEN): EL1 reached & cont_splash_region writable.
    fb.fill_rect(0, 0, fb.width(), BAR_HEIGHT, Color::GREEN);

    // Large, readable title lines centered for 1080x2340 panel.
    // "RUSNUX SM6125/GINKGO EL1" = 24 chars * (8 * 4) = 768 px wide (< 1080 px).
    draw_banner_text_centered(
        fb,
        112,
        "RUSNUX SM6125/GINKGO EL1",
        Color::WHITE,
        Color::SLATE_BG,
        4,
    );
    draw_banner_text_centered(
        fb,
        172,
        "RAM-ONLY BOOT | EMMC UNTOUCHED",
        Color::GREEN,
        Color::SLATE_BG,
        3,
    );
    let mut buffers = StackBuf::<64>::new();
    let _ = write!(buffers, "FB {:#X}", fb.info().base);
    if let Some(r) = hardware().ramoops {
        let _ = write!(buffers, "  RAMOOPS {:#X}", r.base);
    }
    draw_banner_text_centered(fb, 224, buffers.as_str(), Color::AMBER, Color::SLATE_BG, 2);

    // Divider line between banner and scrolling FbConsole area.
    fb.fill_rect(24, 284, fb.width().saturating_sub(48), 8, Color::CYAN);
    fb.flush();
    clean_fb_band(fb, 0, fb.height());
}

/// Draw a horizontal status bar at `row_y` and flush only those cache lines to DRAM.
fn paint_status_bar(fb: &mut SimpleFb, row_y: usize, color: Color) {
    fb.fill_rect(0, row_y, fb.width(), BAR_HEIGHT, color);
    fb.flush();
    clean_fb_band(fb, row_y, BAR_HEIGHT);
}

/// Write a string to `GENI_UART` using burst transfers and automatically disable
/// UART output on the first timeout so an unclocked bus never stalls boot logs.
fn write_geni_uart_checked(s: &str) {
    if !GENI_UART_READY.load(Ordering::Acquire) {
        return;
    }
    let mut guard = GENI_UART.lock();
    let Some(uart) = guard.as_mut() else { return };
    let mut buf = [0u8; 64];
    let mut pos = 0usize;
    for b in s.bytes() {
        if b == b'\n' {
            if pos + 2 > buf.len() {
                if uart.write_bytes_burst(&buf[..pos]).is_err() {
                    GENI_UART_READY.store(false, Ordering::Release);
                    return;
                }
                pos = 0;
            }
            buf[pos] = b'\r';
            buf[pos + 1] = b'\n';
            pos += 2;
        } else {
            if pos >= buf.len() {
                if uart.write_bytes_burst(&buf[..pos]).is_err() {
                    GENI_UART_READY.store(false, Ordering::Release);
                    return;
                }
                pos = 0;
            }
            buf[pos] = b;
            pos += 1;
        }
    }
    if pos > 0 && uart.write_bytes_burst(&buf[..pos]).is_err() {
        GENI_UART_READY.store(false, Ordering::Release);
    }
}

fn write_ramoops_and_clean(s: &str) {
    if let Some(ref mut ramoops) = *RAMOOPS.lock() {
        let prev_start = ramoops.read_header().start as usize;
        ramoops.write_str(s);
        ramoops.flush();
        clean_ramoops_written(ramoops.base(), ramoops.total_size(), prev_start, s.len());
    }
}

fn write_fbcon_and_clean(s: &str) {
    if let Some(ref mut fbcon) = *FBCON.lock() {
        fbcon.push_str(s);
    }
}

/// Renders and flushes any buffered partial line in the framebuffer console.
pub fn flush_fbcon() {
    if let Some(ref mut fbcon) = *FBCON.lock() {
        fbcon.flush_line();
    }
}

fn usb_inv_dcache(addr: usize, len: usize) {
    // SAFETY: `DmaCacheOps` callers only pass DMA buffer ranges whose cache
    // lines are not concurrently written with unrelated dirty data.
    unsafe { sysregs::inv_dcache_range(addr, len) };
}

fn usb_soft_disconnect_delay() {
    timer::delay_ms(50);
}

fn usb_delay_us(us: u32) {
    timer::delay_us(u64::from(us));
}

struct StackBuf<const N: usize> {
    bytes: [u8; N],
    len: usize,
}

impl<const N: usize> StackBuf<N> {
    const fn new() -> Self {
        Self {
            bytes: [0u8; N],
            len: 0,
        }
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len]).unwrap_or("")
    }
}

impl<const N: usize> Write for StackBuf<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let avail = N.saturating_sub(self.len);
        let copy = s.len().min(avail);
        self.bytes[self.len..self.len + copy].copy_from_slice(&s.as_bytes()[..copy]);
        self.len += copy;
        Ok(())
    }
}

fn enable_usb30_gdsc(gcc: usize) -> bool {
    let addr = gcc + GCC_USB30_PRIM_GDSC_OFFSET;
    // SAFETY: `GCC_BASE + GCC_USB30_PRIM_GDSC_OFFSET` is a verified 32-bit
    // aligned SM6125 GCC MMIO register mapped for EL1 device access.
    let val = unsafe { sysregs::mmio_read32(addr) };
    if val == 0xFFFF_FFFF {
        return false;
    }
    if (val & GDSC_SW_COLLAPSE) != 0 {
        // SAFETY: Clearing `GDSC_SW_COLLAPSE` requests power-on of `usb30_prim_gdsc`.
        unsafe { sysregs::mmio_write32(addr, val & !GDSC_SW_COLLAPSE) };
        sysregs::dsb_sy();
    }
    for _ in 0..500 {
        // SAFETY: Polling `GDSC_PWR_ON` on the same valid GCC MMIO register.
        let cur = unsafe { sysregs::mmio_read32(addr) };
        if (cur & GDSC_PWR_ON) != 0 {
            return true;
        }
        timer::delay_us(10);
    }
    false
}

fn enable_usb30_gcc_clocks(gcc: usize) {
    for &off in GCC_USB30_CBCR_OFFSETS {
        let addr = gcc + off;
        // SAFETY: Each offset in `GCC_USB30_CBCR_OFFSETS` is a verified 32-bit
        // aligned SM6125 GCC CBCR register relative to `GCC_BASE`.
        let val = unsafe { sysregs::mmio_read32(addr) };
        if (val & GCC_CBCR_CLK_ENABLE) == 0 {
            // SAFETY: Setting bit 0 enables the corresponding USB30 branch clock.
            unsafe { sysregs::mmio_write32(addr, val | GCC_CBCR_CLK_ENABLE) };
        }
    }
    sysregs::dsb_sy();
    timer::delay_us(200);
}

fn log_usb_diag(ok: bool, gdsc_ok: bool, phy_ok: bool, diag: Dwc3Diag) {
    let mut buf = StackBuf::<288>::new();
    let status = if ok { "CDC-ACM ready" } else { "skipped" };
    let _ = writeln!(
        buf,
        "[ginkgo] DWC3 {} gdsc={} phy={} stg={} hlt_to={} err={:?}\n[ginkgo] DWC3 ID=0x{:08x} GCTL=0x{:08x} DSTS=0x{:08x} DCTL=0x{:08x}\n[ginkgo] QSCRATCH GCFG=0x{:08x} HSPHY=0x{:08x}",
        status,
        u8::from(gdsc_ok),
        u8::from(phy_ok),
        diag.init_stage,
        u8::from(diag.halt_timed_out),
        diag.last_err,
        diag.gsnpsid,
        diag.gctl,
        diag.dsts,
        diag.dctl,
        diag.qscratch_general_cfg,
        diag.qscratch_hs_phy_ctrl
    );
    let msg = buf.as_str();
    write_ramoops_and_clean(msg);
    write_fbcon_and_clean(msg);
    if ok {
        let mut usb = USB_DBG.lock();
        let _ = usb.write_bulk_in(msg.as_bytes());
        let _ = usb.flush_tx_dma();
    }
}

fn ginkgo_write_str(s: &str) {
    // Write persistent log and framebuffer before UART/USB so a slow/dead bus
    // can never drop diagnostic output.
    write_ramoops_and_clean(s);
    write_fbcon_and_clean(s);
    if USB_DBG_READY.load(Ordering::Acquire) {
        let mut usb = USB_DBG.lock();
        let _ = usb.write_bulk_in(s.as_bytes());
        let _ = usb.poll_events();
        let _ = usb.flush_tx_dma();
    }
    write_geni_uart_checked(s);
}

/// Register available console transports. Missing nodes leave a transport idle.
pub fn init_console(progress: fn()) {
    let hw = hardware();
    let display = hw.splash.and_then(|r| {
        let info = peripherals::ginkgo_splash_info(r.base as usize);
        if info.size_bytes() as u64 > r.size {
            return None;
        }
        // SAFETY: This reserved range covers the entire framebuffer, owned by FBCON.
        let mut fb = unsafe { SimpleFb::new(info) };
        paint_boot_banner(&mut fb);
        Some(fb)
    });
    progress();
    if let Some(region) = hw.ramoops {
        // SAFETY: The firmware reservation is exclusively held under RAMOOPS after init.
        let mut r =
            unsafe { RamoopsConsole::new(region.base as usize, region.size as usize, true) };
        if r.init().is_ok() {
            let prev_start = r.read_header().start as usize;
            r.write_str(BOOT_MARKER);
            r.flush();
            clean_ramoops_written(r.base(), r.total_size(), prev_start, BOOT_MARKER.len());
            *RAMOOPS.lock() = Some(r);
        }
    }
    if let Some(mut fb) = display {
        paint_status_bar(&mut fb, BAR_HEIGHT, Color::CYAN);

        // Stage 3: Amber bar *before* touching GENI_UART MMIO. If clocks are gated off
        // and MMIO triggers an SError on hardware, the Amber bar confirms stages 1+2 ran.
        paint_status_bar(&mut fb, BAR_HEIGHT * 2, Color::AMBER);

        let mut fbcon = FbConsole::with_style(
            fb,
            FBCON_SCALE,
            FBCON_MARGIN_X,
            FBCON_MARGIN_Y,
            Color::WHITE,
            Color::SLATE_BG,
        );
        fbcon.set_wrap_rows(true);
        let dirty = fbcon.write_bytes_dirty(b"[ginkgo] framebuffer console ready\n");
        flush_dirty_fb_band(fbcon.inner(), dirty);
        *FBCON.lock() = Some(BufferedFbCon::new(fbcon));
    }
    progress();
    let uart_ok = hw.uart.is_some_and(|r| {
        // SAFETY: The console node supplied a checked GENI window. The handle is
        // transferred to the UART lock before any console writer can use it.
        let mut uart = unsafe { QcomGeniUart::from_base(r.base as usize) };
        if uart.fw_revision() == u32::MAX || uart.init().is_err() {
            return false;
        }
        *GENI_UART.lock() = Some(uart);
        true
    });
    GENI_UART_READY.store(uart_ok, Ordering::Release);

    // Update right-side indicator inside the Amber bar: GREEN = UART probed, RED = skipped.
    if let Some(ref mut fbcon) = *FBCON.lock() {
        let inner = fbcon.con.inner_mut();
        let ind_w = 96;
        let ind_x = inner.width().saturating_sub(ind_w + 16);
        let ind_color = if uart_ok { Color::GREEN } else { Color::RED };
        inner.fill_rect(ind_x, BAR_HEIGHT * 2, ind_w, BAR_HEIGHT, ind_color);
        inner.flush();
        clean_fb_band(inner, BAR_HEIGHT * 2, BAR_HEIGHT);
    }

    if uart_ok {
        write_ramoops_and_clean("[ginkgo] GENI UART probed (timeout-guarded)\n");
        write_fbcon_and_clean("[ginkgo] GENI UART probed (timeout-guarded)\n");
    } else {
        write_ramoops_and_clean("[ginkgo] GENI UART unavailable\n");
        write_fbcon_and_clean("[ginkgo] GENI UART unavailable\n");
    }

    progress();
    if let (Some(u), Some(gcc)) = (hw.usb, hw.gcc) {
        let gcc = gcc.base as usize;
        let gdsc_ok = enable_usb30_gdsc(gcc);
        enable_usb30_gcc_clocks(gcc);
        let phy = Qusb2PhyProfile::sm6125(
            u.phy.base as usize,
            u.clamp.base as usize,
            gcc + GCC_QUSB2PHY_PRIM_BCR_OFFSET,
        );
        let profile = Dwc3Profile {
            base: u.core.base as usize,
            size: u.core.size as usize,
            spi_irq: u.irq,
            reuse_bootloader_phy: false,
            glue: Some(QscratchProfile::sm6125_glue(u.wrapper.base as usize + 0xf8800)),
            utmi_8bit: true,
        };
        // SAFETY: QUSB2 PHY and clamp ranges are checked and clocks were prepared above.
        let phy_ok = unsafe { init_qusb2_phy(&phy, usb_delay_us) };
        let (usb_ok, usb_diag) = {
            let mut usb = USB_DBG.lock();
            // SAFETY: First and only binding of this pinned controller with exclusive
            // ownership of the verified core and QSCRATCH register windows.
            unsafe { usb.bind_profile(profile) };
            usb.set_cache_ops(DmaCacheOps {
                clean: sysregs::clean_dcache_range,
                inv: usb_inv_dcache,
                clean_inv: sysregs::clean_inv_dcache_range,
            });
            usb.set_soft_disconnect_delay(Some(usb_soft_disconnect_delay));
            let ok = usb.init_device_mode().is_ok();
            let diag = usb.diag();
            (ok, diag)
        };
        USB_DBG_READY.store(usb_ok, Ordering::Release);
        log_usb_diag(usb_ok, gdsc_ok, phy_ok, usb_diag);
    }

    console::register_write_fn(ginkgo_write_str);
}

/// Services pending DWC3 USB events and pumps queued Bulk IN log bytes to the host.
pub fn poll_usb_console() {
    if !USB_DBG_READY.load(Ordering::Acquire) {
        return;
    }
    let mut usb = USB_DBG.lock();
    let _ = usb.poll_events();
    let _ = usb.flush_tx_dma();
}

/// Flushes any partial framebuffer line and `ramoops` header prior to warm reset.
pub fn flush_persistent_logs() {
    flush_fbcon();
    if let Some(ref mut ramoops) = *RAMOOPS.lock() {
        ramoops.flush();
        sysregs::clean_dcache_range(ramoops.base(), RamoopsHeader::SIZE.max(64));
    }
    poll_usb_console();
}

/// Arms the verified SM6125 `APSS WDT` (`qcom,msm-watchdog`) hardware watchdog.
///
/// Counter registers are 20-bit (`WDT_MAX_TICKS = 0x000F_FFFF`, max `31s` @ `32,765 Hz`);
/// values are clamped strictly inside the 20-bit range so `BARK`/`BITE` never wrap.
/// Successful readback only confirms the programmed values. Whether BITE
/// resets this board under the shipping firmware needs a separate test.
pub fn arm_hw_watchdog(bark_secs: u32, bite_secs: u32) {
    let Some(wdt) = hardware().watchdog else {
        return;
    };
    let base = wdt.base as usize;
    let max_bark_secs = WDT_MAX_SECS.saturating_sub(1);
    let clamped_bark = bark_secs.min(max_bark_secs);
    let clamped_bite = bite_secs
        .min(WDT_MAX_SECS)
        .max(clamped_bark.saturating_add(1));
    let bark_ticks = clamped_bark
        .saturating_mul(WDT_CLK_HZ)
        .clamp(1, WDT_MAX_TICKS.saturating_sub(WDT_CLK_HZ));
    let bite_ticks = clamped_bite
        .saturating_mul(WDT_CLK_HZ)
        .clamp(bark_ticks.saturating_add(WDT_CLK_HZ), WDT_MAX_TICKS);
    // SAFETY: `WDT_BASE` and register offsets (`0x04..=0x14`) are verified directly
    // from `stock_boot/dtb` #8 (`qcom,msm-watchdog`) and `stock_boot/Image`
    // (`msm_watchdog_probe @ 0x53b114..0x53b230`, `wdog_disable @ 0x53b800`).
    unsafe {
        sysregs::mmio_write32(base + WDT_CTL_OFF, 0);
        sysregs::dsb_sy();
        sysregs::mmio_write32(base + WDT_BARK_TIME_OFF, bark_ticks);
        sysregs::mmio_write32(base + WDT_BITE_TIME_OFF, bite_ticks);
        sysregs::mmio_write32(base + WDT_CTL_OFF, WDT_CTL_ENABLE | WDT_CTL_WAKEUP_ENABLE);
        sysregs::mmio_write32(base + WDT_RST_OFF, 1);
        sysregs::dsb_sy();
    }
}

/// Pets (reloads) the SM6125 `APSS WDT` hardware watchdog counter.
pub fn pet_hw_watchdog() {
    let Some(wdt) = hardware().watchdog else {
        return;
    };
    // SAFETY: `WDT_BASE + WDT_RST_OFF` is the verified watchdog reset/pet register.
    unsafe {
        sysregs::mmio_write32(wdt.base as usize + WDT_RST_OFF, 1);
        sysregs::dsb_sy();
    }
}

/// Reads `(ctl, sts, bark_ticks, bite_ticks)` from `APSS WDT`.
pub fn read_hw_watchdog() -> (u32, u32, u32, u32) {
    let Some(wdt) = hardware().watchdog else {
        return (0, 0, 0, 0);
    };
    let base = wdt.base as usize;
    // SAFETY: Verified read-only accesses to `qcom,msm-watchdog` MMIO registers.
    unsafe {
        (
            sysregs::mmio_read32(base + WDT_CTL_OFF),
            sysregs::mmio_read32(base + WDT_STS_OFF),
            sysregs::mmio_read32(base + WDT_BARK_TIME_OFF),
            sysregs::mmio_read32(base + WDT_BITE_TIME_OFF),
        )
    }
}

/// Best-effort panic marker. Skip the ring on uncached secondaries, early
/// boot and contention. It is mapped NormalNc after the boot MMU handoff.
pub fn try_record_panic(message: &str) {
    if sysregs::read_sctlr_el1() & sysregs::sctlr::M == 0 || !FB_MAPPED_NC.load(Ordering::Acquire) {
        return;
    }
    if let Some(mut guard) = RAMOOPS.try_lock() {
        if let Some(ring) = guard.as_mut() {
            ring.write_str("\n[PANIC] ");
            ring.write_str(if message.len() <= 128 {
                message
            } else {
                "fatal kernel error"
            });
            ring.write_str("\n");
            sysregs::dsb_sy();
        }
    }
}

/// Request PSCI SYSTEM_RESET without taking locks, with SM6125
/// `PS_HOLD = 0` and `APSS WDT` immediate bite fallbacks.
pub fn emergency_reset() -> ! {
    // Never acquire a console, USB or ramoops lock on a reset path. The
    // interrupted CPU may own any of them and never release it.
    sysregs::disable_all_exceptions();
    let psci = PsciClient::new(Conduit::Smc);
    let _ = rusnux_arch_aarch64::psci::smc_call(
        rusnux_arch_aarch64::psci::fid::PSCI_SYSTEM_RESET,
        [0; 6],
    );
    if let Some(hold) = hardware().pshold {
        // SAFETY: The enabled PS_HOLD window contains the reset register.
        unsafe { sysregs::mmio_write32(hold.base as usize, 0) };
        sysregs::dsb_sy();
    }
    if let Some(wdt) = hardware().watchdog {
        // SAFETY: `WDT_BASE + WDT_BITE_TIME_OFF` / `WDT_RST_OFF` trigger hardware SoC reset.
        unsafe {
            sysregs::mmio_write32(wdt.base as usize + WDT_BITE_TIME_OFF, 1);
            sysregs::dsb_sy();
            sysregs::mmio_write32(wdt.base as usize + WDT_CTL_OFF, WDT_CTL_ENABLE);
            sysregs::mmio_write32(wdt.base as usize + WDT_RST_OFF, 1);
            sysregs::dsb_sy();
        }
    }
    psci.system_reset()
}

/// Returns the SM6125 GICv3 interrupt controller handle.
pub fn interrupt_controller() -> GicV3 {
    let r = hardware();
    // SAFETY: Discovery validated both GICv3 regions and all redistributor frames.
    unsafe { GicV3::with_stride(r.dist.base as usize, r.redist.base as usize, r.stride) }
}

/// Initializes GICv3 distributor and boot CPU redistributor/ICC interface.
pub fn init_irq() -> GicV3 {
    let gic = interrupt_controller();
    gic.init_distributor();
    gic.init_cpu_interface();
    gic
}

/// Returns the PSCI client (`smc` conduit under Qualcomm signed `hyp`).
pub fn psci_client(dtb_method: Option<&str>) -> PsciClient {
    dtb_method
        .and_then(PsciClient::from_method_str)
        .unwrap_or_else(|| PsciClient::new(Conduit::Smc))
}

/// Enables verified SM6125 `sdcc1` eMMC GCC branch clocks (`apps`, `ahb`, `ice_core`).
fn enable_sdcc1_clocks(gcc: usize) {
    for &off in GCC_SDCC1_CBCR_OFFSETS {
        let addr = gcc + off;
        // SAFETY: Each offset in `GCC_SDCC1_CBCR_OFFSETS` is a verified 32-bit
        // aligned SM6125 GCC CBCR register relative to `GCC_BASE`.
        let val = unsafe { sysregs::mmio_read32(addr) };
        if val == 0xFFFF_FFFF {
            continue;
        }
        if (val & GCC_CBCR_CLK_ENABLE) == 0 {
            // SAFETY: Setting bit 0 enables the corresponding `sdcc1` branch clock.
            unsafe { sysregs::mmio_write32(addr, val | GCC_CBCR_CLK_ENABLE) };
        }
    }
    sysregs::dsb_sy();
    timer::delay_us(100);
}

/// Enabled PSCI CPU affinities in firmware order.
pub fn cpu_mpidrs() -> &'static [u64] {
    &hardware().cpus
}
