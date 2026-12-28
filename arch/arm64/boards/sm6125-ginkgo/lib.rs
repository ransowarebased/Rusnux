#![no_std]

//! Redmi Note 8 (`ginkgo` / Qualcomm `SM6125` / Snapdragon 665 / `trinket`) BSP.
//!
//! All fixed MMIO bases, IRQs, and reserved-memory regions come strictly from
//! `work/stock_boot/dtb` (DTB index 8) extracted into [`dt_map`].

pub mod dt_map;

use core::fmt::Write;
use core::sync::atomic::{AtomicBool, Ordering};

use rusnux_arch_aarch64::gic::{GicV3, InterruptController};
use rusnux_arch_aarch64::psci::{Conduit, PsciClient};
use rusnux_arch_aarch64::sysregs;
use rusnux_arch_aarch64::timer;
use rusnux_arch_aarch64::IrqSafeSpinLock;
use rusnux_drv_console::{
    ConsoleDriver, GeniUartConfig, QcomGeniUart, RamoopsConsole, RamoopsHeader,
};
use rusnux_drv_display::{glyph_8x8, Color, FbConsole, Framebuffer, SimpleFb, FONT_WIDTH};
use rusnux_drv_usb::{
    init_qusb2_phy, DmaCacheOps, Dwc3Controller, Dwc3Diag, Dwc3Profile, Qusb2PhyProfile,
    UsbDeviceController,
};
use rusnux_kernel_core::console;

/// Short identifier for this board support package.
pub const BOARD_NAME: &str = "sm6125-ginkgo";
/// Approximate usable DDR size reported by stock Redmi Note 8 (`/proc/meminfo`: 3,720,708 kB).
/// Real regions are populated dynamically by ABL into `/memory`.
pub const FALLBACK_RAM_BASE: usize = 0x4000_0000;
/// Fallback DDR size (3 GiB) paired with [`FALLBACK_RAM_BASE`] when DTB `/memory` is unavailable.
pub const FALLBACK_RAM_SIZE: usize = 0xC000_0000;

/// Virtual timer PPI on SM6125 (DTB #8: PPI 3 = hwirq 27).
pub const TIMER_PPI_VIRTUAL: u32 = 27;

/// Never auto-poweroff on real hardware; instead auto-reboot back to stock MIUI
/// after 20 seconds so Windows `usbser.sys` has time to enumerate `COMx`, drain
/// the 16 KiB `tx_log` ring, and stream the countdown live.
pub const AUTO_POWEROFF_AFTER_SELFTEST: bool = false;
/// Countdown duration in seconds before automatically triggering a warm reset to MIUI.
pub const AUTO_RESET_AFTER_SECONDS: Option<u64> = Some(20);

/// Persistent ASCII marker written into `ramoops@61600000` on early EL1 entry.
pub const BOOT_MARKER: &str = "\n=== RUSNUX_BOOT_MARKER SM6125/GINKGO EL1 ===\n";

/// Top pixel band reserved for the large visual boot proof banner on 1080x2340 LCD.
const BANNER_HEIGHT: usize = 304;
const BAR_HEIGHT: usize = 28;
const FBCON_MARGIN_X: usize = 16;
const FBCON_MARGIN_Y: usize = 320;
const FBCON_SCALE: usize = 2;

static GENI_UART: IrqSafeSpinLock<QcomGeniUart> = IrqSafeSpinLock::new(
    // SAFETY: `GeniUartConfig::sm6125_default()` targets SM6125's DTB-verified
    // `ttyMSM0` GENI SE UART (`0x04A9_0000`), serialized by `IrqSafeSpinLock`.
    unsafe { QcomGeniUart::new(GeniUartConfig::sm6125_default()) },
);
static GENI_UART_READY: AtomicBool = AtomicBool::new(false);
static RAMOOPS: IrqSafeSpinLock<Option<RamoopsConsole>> = IrqSafeSpinLock::new(None);
static FBCON: IrqSafeSpinLock<Option<FbConsole<SimpleFb>>> = IrqSafeSpinLock::new(None);
static USB_DBG: IrqSafeSpinLock<Dwc3Controller> = IrqSafeSpinLock::new(
    // SAFETY: `Dwc3Profile::sm6125()` targets SM6125's DTB-verified DWC3/QSCRATCH
    // MMIO bases, and storing the controller in a `static IrqSafeSpinLock` keeps
    // its internal DMA rings/buffers at a fixed, identity-mapped address and
    // serializes all register access.
    unsafe { Dwc3Controller::new(Dwc3Profile::sm6125()) },
);
static USB_DBG_READY: AtomicBool = AtomicBool::new(false);

/// Returns the auto-reset countdown duration so the broken-Power-button device
/// always returns cleanly back to stock MIUI after streaming USB logs.
pub fn auto_reset_seconds() -> Option<u64> {
    AUTO_RESET_AFTER_SECONDS
}

/// Clean D-cache lines covering rows `[y, y + h)` of `fb` so the MDP/DSI DMA
/// scanout engine immediately observes pixel writes in DRAM.
#[inline]
fn clean_fb_band(fb: &SimpleFb, y: usize, h: usize) {
    let info = fb.info();
    if info.base == 0 || y >= info.height || h == 0 {
        return;
    }
    let rows = h.min(info.height - y);
    let offset = y.saturating_mul(info.stride_bytes);
    let len = rows.saturating_mul(info.stride_bytes);
    let max_len = dt_map::CONT_SPLASH_SIZE.saturating_sub(offset);
    if max_len == 0 {
        return;
    }
    sysregs::clean_dcache_range(info.base + offset, len.min(max_len));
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

/// Paint the unmistakable stage-1 visual proof banner on `cont_splash_region@5c000000`.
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
    draw_banner_text_centered(
        fb,
        224,
        "FB 0x5C000000  RAMOOPS 0x61600000",
        Color::AMBER,
        Color::SLATE_BG,
        2,
    );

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
    let mut uart = GENI_UART.lock();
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
        let _ = fbcon.write_str(s);
        // Clean the scrolling text band below the fixed banner so scanout updates live.
        let h = fbcon.inner().height().saturating_sub(BANNER_HEIGHT);
        clean_fb_band(fbcon.inner(), BANNER_HEIGHT, h);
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

fn enable_usb30_gdsc() -> bool {
    let addr = dt_map::GCC_BASE + dt_map::GCC_USB30_PRIM_GDSC_OFFSET;
    // SAFETY: `GCC_BASE + GCC_USB30_PRIM_GDSC_OFFSET` is a verified 32-bit
    // aligned SM6125 GCC MMIO register mapped for EL1 device access.
    let val = unsafe { sysregs::mmio_read32(addr) };
    if val == 0xFFFF_FFFF {
        return false;
    }
    if (val & dt_map::GDSC_SW_COLLAPSE) != 0 {
        // SAFETY: Clearing `GDSC_SW_COLLAPSE` requests power-on of `usb30_prim_gdsc`.
        unsafe { sysregs::mmio_write32(addr, val & !dt_map::GDSC_SW_COLLAPSE) };
        sysregs::dsb_sy();
    }
    for _ in 0..500 {
        // SAFETY: Polling `GDSC_PWR_ON` on the same valid GCC MMIO register.
        let cur = unsafe { sysregs::mmio_read32(addr) };
        if (cur & dt_map::GDSC_PWR_ON) != 0 {
            return true;
        }
        timer::delay_us(10);
    }
    false
}

fn enable_usb30_gcc_clocks() {
    for &off in dt_map::GCC_USB30_CBCR_OFFSETS {
        let addr = dt_map::GCC_BASE + off;
        // SAFETY: Each offset in `GCC_USB30_CBCR_OFFSETS` is a verified 32-bit
        // aligned SM6125 GCC CBCR register relative to `GCC_BASE`.
        let val = unsafe { sysregs::mmio_read32(addr) };
        if (val & dt_map::GCC_CBCR_CLK_ENABLE) == 0 {
            // SAFETY: Setting bit 0 enables the corresponding USB30 branch clock.
            unsafe { sysregs::mmio_write32(addr, val | dt_map::GCC_CBCR_CLK_ENABLE) };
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

/// Initializes the `cont_splash_region@5c000000` visual boot banner, persistent
/// `ramoops@61600000` console (with `BOOT_MARKER`), and safely probes GENI UART
/// (`ttyMSM0` at `0x04A9_0000`).
pub fn init_console() {
    // Stage 1: Framebuffer banner first (zero dependency on UART clocks).
    // SAFETY: Targets `cont_splash_region@5c000000` (1080x2340 RGB splash buffer
    // verified in stock DTB #8), exclusively owned by `init_console` and then
    // moved into `FBCON` under `IrqSafeSpinLock`.
    let mut fb = unsafe { SimpleFb::ginkgo_cont_splash() };
    paint_boot_banner(&mut fb);

    // Stage 2: Persistent ramoops@61600000 + RUSNUX_BOOT_MARKER + D-cache clean.
    {
        // SAFETY: `RAMOOPS_BASE`/`RAMOOPS_SIZE` (`0x6160_0000`, 4 MiB) come from
        // stock DTB #8 `/reserved-memory/ramoops`; exclusively owned by `RAMOOPS`
        // under `IrqSafeSpinLock` once stored.
        let mut r = unsafe { RamoopsConsole::new(dt_map::RAMOOPS_BASE, dt_map::RAMOOPS_SIZE, true) };
        if r.init().is_ok() {
            let prev_start = r.read_header().start as usize;
            r.write_str(BOOT_MARKER);
            r.flush();
            clean_ramoops_written(r.base(), r.total_size(), prev_start, BOOT_MARKER.len());
            *RAMOOPS.lock() = Some(r);
        }
        paint_status_bar(&mut fb, BAR_HEIGHT, Color::CYAN);
    }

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
    let _ = fbcon.write_str("[ginkgo] cont_splash banner + ramoops marker flushed\n");
    clean_fb_band(
        fbcon.inner(),
        BANNER_HEIGHT,
        fbcon.inner().height().saturating_sub(BANNER_HEIGHT),
    );
    *FBCON.lock() = Some(fbcon);

    // Probe GENI UART cautiously: bail out if bus reads all-ones (floating/gated).
    let uart_ok = {
        let mut uart = GENI_UART.lock();
        let rev = uart.fw_revision();
        if rev == 0xFFFF_FFFF {
            false
        } else {
            uart.init().is_ok()
        }
    };
    GENI_UART_READY.store(uart_ok, Ordering::Release);

    // Update right-side indicator inside the Amber bar: GREEN = UART probed, RED = skipped.
    if let Some(ref mut fbcon) = *FBCON.lock() {
        let inner = fbcon.inner_mut();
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
        write_ramoops_and_clean("[ginkgo] GENI UART skipped (bus returned 0xFFFFFFFF)\n");
        write_fbcon_and_clean("[ginkgo] GENI UART skipped (bus returned 0xFFFFFFFF)\n");
    }

    // Stage 4: Ensure SM6125 USB30 GDSC + GCC branch clocks are enabled,
    // initialize QUSB2 PHY with verified v1 sequence, then perform safe DWC3
    // USB 2.0 CDC-ACM device-mode init (real AArch64 D-cache maintenance,
    // 50ms soft-disconnect for clean host COMx enum).
    let gdsc_ok = enable_usb30_gdsc();
    enable_usb30_gcc_clocks();
    // SAFETY: USB30 GDSC and GCC branch clocks were enabled immediately above;
    // `Qusb2PhyProfile::sm6125()` uses verified SM6125 QUSB2 PHY v1 MMIO bases
    // and init sequence offsets for single-threaded early console init.
    let phy_ok = unsafe { init_qusb2_phy(&Qusb2PhyProfile::sm6125(), usb_delay_us) };
    let (usb_ok, usb_diag) = {
        let mut usb = USB_DBG.lock();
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

/// Flushes `ramoops` header + full written range to DRAM prior to warm reset.
pub fn flush_persistent_logs() {
    if let Some(ref mut ramoops) = *RAMOOPS.lock() {
        ramoops.flush();
        sysregs::clean_dcache_range(ramoops.base(), RamoopsHeader::SIZE.max(64));
    }
    poll_usb_console();
}

/// Reboots cleanly back into stock MIUI via PSCI SYSTEM_RESET, with SM6125
/// `PS_HOLD @ 0x0440_B000 = 0` hardware fallback if firmware returns.
pub fn emergency_reset() -> ! {
    flush_persistent_logs();
    let psci = PsciClient::new(Conduit::Smc);
    let _ = rusnux_arch_aarch64::psci::smc_call(rusnux_arch_aarch64::psci::fid::PSCI_SYSTEM_RESET, [0; 6]);
    // Hardware fallback: deassert PS_HOLD to trigger PMIC warm reset.
    // SAFETY: `PSHOLD_BASE` is the verified 32-bit aligned SM6125 `PS_HOLD`
    // MMIO register; writing 0 triggers an immediate hardware warm reset.
    unsafe { sysregs::mmio_write32(dt_map::PSHOLD_BASE, 0) };
    psci.system_reset()
}

/// Returns the SM6125 GICv3 interrupt controller handle.
pub fn interrupt_controller() -> GicV3 {
    // SAFETY: `GICD_BASE`, `GICR_BASE`, and `GICR_STRIDE` are verified SM6125
    // GICv3 MMIO addresses/spacing from stock DTB #8, mapped as device memory at EL1.
    unsafe { GicV3::with_stride(dt_map::GICD_BASE, dt_map::GICR_BASE, dt_map::GICR_STRIDE) }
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

/// Fallback RAM range used only when ABL DTB `/memory` isn't parsed yet.
pub fn ram_regions() -> &'static [(usize, usize)] {
    &[(FALLBACK_RAM_BASE, FALLBACK_RAM_SIZE)]
}

/// Enables verified SM6125 `sdcc1` eMMC GCC branch clocks (`apps`, `ahb`, `ice_core`).
pub fn enable_sdcc1_clocks() {
    for &off in dt_map::GCC_SDCC1_CBCR_OFFSETS {
        let addr = dt_map::GCC_BASE + off;
        // SAFETY: Each offset in `GCC_SDCC1_CBCR_OFFSETS` is a verified 32-bit
        // aligned SM6125 GCC CBCR register relative to `GCC_BASE`.
        let val = unsafe { sysregs::mmio_read32(addr) };
        if val == 0xFFFF_FFFF {
            continue;
        }
        if (val & dt_map::GCC_CBCR_CLK_ENABLE) == 0 {
            // SAFETY: Setting bit 0 enables the corresponding `sdcc1` branch clock.
            unsafe { sysregs::mmio_write32(addr, val | dt_map::GCC_CBCR_CLK_ENABLE) };
        }
    }
    sysregs::dsb_sy();
    timer::delay_us(100);
}

/// Returns verified SM6125 `/cpus` MPIDR affinities from DTB #8.
pub fn cpu_mpidrs() -> &'static [u64] {
    dt_map::CPU_MPIDRS
}

/// Returns verified SM6125 reserved-memory entries from DTB #8.
pub fn reserved_regions() -> &'static [dt_map::ReservedRegion] {
    dt_map::RESERVED_MEMORY
}
