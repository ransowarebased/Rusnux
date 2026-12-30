#![no_std]

//! Redmi Note 8 (`ginkgo` / Qualcomm `SM6125` / Snapdragon 665 / `trinket`) BSP.
//!
//! Hardware drivers (clocks, SPMI, buttons, watchdog, PS_HOLD reset, GENI UART,
//! SimpleFB/fbcon, QUSB2 PHY, DWC3 USB, and SDHCI-MSM) live under `drivers/` and
//! probe from the live device tree via `rusnux_drivers::probe_dt_drivers`.
//! This crate keeps only board identity, CPU cluster classification, the
//! immutable firmware resource snapshot for early MMU mapping, and thin boot glue.

extern crate alloc;
pub mod resources;

#[cfg(feature = "board")]
pub mod boot;
#[cfg(feature = "board")]
mod graphics;
#[cfg(feature = "board")]
pub mod peripherals;

#[cfg(feature = "board")]
mod board_impl {
use super::peripherals;
use super::resources::Resources;
use alloc::boxed::Box;
use core::fmt::Write;
use core::sync::atomic::{AtomicPtr, Ordering};

use rusnux_arch_aarch64::cputype::MidrInfo;
use rusnux_arch_aarch64::gic::{GicV3, InterruptController};
use rusnux_arch_aarch64::psci::{Conduit, PsciClient};
use rusnux_arch_aarch64::smp::{self, CpuCluster};
use rusnux_arch_aarch64::{barrier, cacheflush, sysreg, IrqSafeSpinLock};
use rusnux_drivers::simplefb::{self, SimpleFb, BANNER_BAR_HEIGHT};
use rusnux_drivers::{
    dwc3_qcom, fbcon, gpio_keys, msm_poweroff, qcom_geni_serial, qcom_wdt, StackBuf,
};
use rusnux_drv_console::ConsoleDriver;
use rusnux_drv_display::{Color, Framebuffer};
use rusnux_fs::ramoops::{RamoopsConsole, RamoopsHeader};
use rusnux_kernel_core::console;

pub use gpio_keys::ButtonSnapshot;

/// Qualcomm `MIDR_EL1` implementer code.
pub const QCOM_IMPLEMENTER: u8 = 0x51;
/// Qualcomm Kryo 260 Silver (little) primary part number (`0x51:0x801`).
pub const SM6125_KRYO260_LITTLE_PART: u16 = 0x801;
/// Qualcomm Kryo 260 Gold (big) primary part number (`0x51:0x800`).
pub const SM6125_KRYO260_BIG_PART: u16 = 0x800;

/// Short identifier for this board support package.
pub const BOARD_NAME: &str = "sm6125-ginkgo";
/// Normal USB drain after the diagnostic workload has finished.
pub const AUTO_POWEROFF_AFTER_SELFTEST: bool = false;
/// Countdown duration in seconds before automatically triggering a warm reset to MIUI.
pub const AUTO_RESET_AFTER_SECONDS: Option<u64> = Some(8);

/// Persistent ASCII marker written into `ramoops` on early EL1 entry.
pub const BOOT_MARKER: &str = "\n=== RUSNUX_BOOT_MARKER SM6125/GINKGO EL1 ===\n";

const FBCON_MARGIN_X: usize = 16;
const FBCON_MARGIN_Y: usize = 320;
const FBCON_SCALE: usize = 2;

static HARDWARE: AtomicPtr<Resources> = AtomicPtr::new(core::ptr::null_mut());
static RAMOOPS: IrqSafeSpinLock<Option<RamoopsConsole>> = IrqSafeSpinLock::new(None);

fn classify_kryo260(info: MidrInfo) -> CpuCluster {
    if info.implementer == QCOM_IMPLEMENTER && info.part_num == SM6125_KRYO260_LITTLE_PART {
        CpuCluster::Little
    } else if info.implementer == QCOM_IMPLEMENTER && info.part_num == SM6125_KRYO260_BIG_PART {
        CpuCluster::Big
    } else {
        CpuCluster::Unknown
    }
}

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

pub(crate) fn hardware() -> &'static Resources {
    let ptr = HARDWARE.load(Ordering::Acquire);
    assert!(!ptr.is_null());
    // SAFETY: `bind` publishes one immutable allocation which is never reclaimed.
    unsafe { &*ptr }
}

/// Returns the auto-reset countdown duration so the device returns cleanly to MIUI.
pub fn auto_reset_seconds() -> Option<u64> {
    AUTO_RESET_AFTER_SECONDS
}

/// Discovers PM6125 PON and Volume Up SPMI observer APIDs via `gpio_keys`.
pub fn init_button_poll() -> (Option<u16>, Option<u16>) {
    gpio_keys::init_pmic_button_poll()
}

/// Reads the current physical button snapshot via `gpio_keys`.
pub fn read_buttons() -> Option<ButtonSnapshot> {
    gpio_keys::read_pmic_buttons()
}

/// Informs `simplefb` whether `cont_splash_region` is mapped `NormalNc`.
#[inline]
pub fn set_fb_mapped_nc(mapped_nc: bool) {
    simplefb::set_fb_mapped_nc(mapped_nc);
}

fn clean_ramoops_written(base: usize, total_size: usize, prev_start: usize, len: usize) {
    if base == 0 || total_size <= RamoopsHeader::SIZE {
        return;
    }
    cacheflush::clean_dcache_range(base, RamoopsHeader::SIZE.max(64));
    let cap = total_size.saturating_sub(RamoopsHeader::SIZE);
    if cap == 0 || len == 0 {
        return;
    }
    let data = base + RamoopsHeader::SIZE;
    let written = len.min(cap);
    let off = prev_start % cap;
    let first = written.min(cap - off);
    cacheflush::clean_dcache_range(data + off, first);
    if written > first {
        cacheflush::clean_dcache_range(data, written - first);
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

fn write_log_sinks(s: &str) {
    write_ramoops_and_clean(s);
    fbcon::write_str(s);
}

fn ginkgo_write_str(s: &str) {
    // Write persistent log and framebuffer before UART/USB so a slow/dead bus
    // can never drop diagnostic output.
    write_log_sinks(s);
    dwc3_qcom::write_str(s);
    qcom_geni_serial::write_checked(s);
}

/// Renders and flushes any buffered partial line in the framebuffer console.
pub fn flush_fbcon() {
    fbcon::flush();
}

/// Registers available DT-probed console transports. Missing nodes leave a transport idle.
pub fn init_console(progress: fn()) {
    let hw = hardware();
    let display = simplefb::splash_region().or_else(|| {
        hw.splash
            .map(|r| (r.base as usize, r.size as usize))
    }).and_then(|(base, size)| {
        let info = peripherals::ginkgo_splash_info(base);
        if info.size_bytes() > size {
            return None;
        }
        // SAFETY: The reserved splash region covers the entire framebuffer, owned by FBCON.
        let mut fb = unsafe { SimpleFb::new(info) };
        let mut detail = StackBuf::<64>::new();
        let _ = write!(detail, "FB {:#X}", fb.info().base);
        if let Some(r) = hw.ramoops {
            let _ = write!(detail, "  RAMOOPS {:#X}", r.base);
        }
        simplefb::paint_boot_banner(
            &mut fb,
            "RUSNUX SM6125/GINKGO EL1",
            "RAM-ONLY BOOT | EMMC UNTOUCHED",
            detail.as_str(),
        );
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
        simplefb::paint_status_bar(&mut fb, BANNER_BAR_HEIGHT, Color::CYAN);
        // Amber bar *before* touching GENI_UART MMIO so an early SError proves stages 1+2 ran.
        simplefb::paint_status_bar(&mut fb, BANNER_BAR_HEIGHT * 2, Color::AMBER);
        fbcon::init_early(
            fb,
            FBCON_SCALE,
            FBCON_MARGIN_X,
            FBCON_MARGIN_Y,
            b"[ginkgo] framebuffer console ready\n",
        );
    }
    progress();
    let uart_ok = qcom_geni_serial::init_console();
    fbcon::set_status_indicator(
        BANNER_BAR_HEIGHT * 2,
        if uart_ok { Color::GREEN } else { Color::RED },
    );
    let uart_msg = if uart_ok {
        "[ginkgo] GENI UART probed (timeout-guarded)\n"
    } else {
        "[ginkgo] GENI UART unavailable\n"
    };
    write_log_sinks(uart_msg);

    progress();
    let _ = dwc3_qcom::init_console(write_log_sinks);
    console::register_write_fn(ginkgo_write_str);
}

/// Services pending DWC3 USB console events and flushes queued Bulk IN bytes.
pub fn poll_usb_console() {
    dwc3_qcom::poll_console();
}

/// Flushes any partial framebuffer line and `ramoops` header prior to warm reset.
pub fn flush_persistent_logs() {
    flush_fbcon();
    if let Some(ref mut ramoops) = *RAMOOPS.lock() {
        ramoops.flush();
        cacheflush::clean_dcache_range(ramoops.base(), RamoopsHeader::SIZE.max(64));
    }
    poll_usb_console();
}

/// Arms the DT-probed APSS hardware watchdog.
pub fn arm_hw_watchdog(bark_secs: u32, bite_secs: u32) {
    qcom_wdt::arm(bark_secs, bite_secs);
}

/// Pets (reloads) the DT-probed APSS hardware watchdog counter.
pub fn pet_hw_watchdog() {
    qcom_wdt::pet();
}

/// Reads `(ctl, sts, bark_ticks, bite_ticks)` from the DT-probed APSS watchdog.
pub fn read_hw_watchdog() -> (u32, u32, u32, u32) {
    qcom_wdt::read()
}

/// Best-effort panic marker. Skips the ring on uncached secondaries and early boot.
pub fn try_record_panic(message: &str) {
    if sysreg::read_sctlr_el1() & sysreg::sctlr::M == 0 || !simplefb::is_fb_mapped_nc() {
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
            barrier::dsb_sy();
        }
    }
}

/// Requests an emergency SoC reset via `msm_poweroff` (PSCI -> `PS_HOLD` -> WDT bite).
pub fn emergency_reset() -> ! {
    msm_poweroff::emergency_reset()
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

/// Enabled PSCI CPU affinities in firmware order.
pub fn cpu_mpidrs() -> &'static [u64] {
    &hardware().cpus
}
}
#[cfg(feature = "board")]
pub use board_impl::*;
