//! Qualcomm `QSCRATCH` wrapper glue for `qcom,dwc-usb3-msm` (`snps,dwc3`).
//!
//! Kept `Option<QscratchProfile>` on `Dwc3Profile` so non-Qualcomm platforms
//! pass `None` and touch zero vendor-specific MMIO.

use core::fmt::Write;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{compiler_fence, AtomicBool, AtomicU32, AtomicUsize, Ordering};

use rusnux_arch_aarch64::{cacheflush, timer, IrqSafeSpinLock};
use rusnux_drv_usb::{
    DmaCacheOps, Dwc3Controller, Dwc3Diag, Dwc3Glue, Dwc3GlueOps, Dwc3Profile, UsbDeviceController,
};
use rusnux_kernel_core::fdt::address::Device;

use crate::platform::{checked_mmio, InitcallLevel, PlatformDriver, ProbeContext};
use crate::{gcc_sm6125, phy_qcom_qusb2, StackBuf};

static USB_CORE_BASE: AtomicUsize = AtomicUsize::new(0);
static USB_CORE_SIZE: AtomicUsize = AtomicUsize::new(0);
static USB_WRAPPER_BASE: AtomicUsize = AtomicUsize::new(0);
static USB_IRQ: AtomicU32 = AtomicU32::new(0);
static USB_BOUND: AtomicBool = AtomicBool::new(false);

static USB_DBG: IrqSafeSpinLock<Dwc3Controller> = IrqSafeSpinLock::new(
    // SAFETY: The disabled profile cannot access MMIO. The controller remains
    // in static storage when the boot CPU binds its resources before DMA.
    unsafe { Dwc3Controller::new(Dwc3Profile::UNBOUND) },
);
static USB_DBG_READY: AtomicBool = AtomicBool::new(false);

/// Probes a `snps,dwc3` node under a `qcom,dwc-usb3-msm` wrapper.
///
/// Requires the matching QUSB2 PHY provider and GCC controller to have probed first.
/// Performs no MMIO accesses during probe.
pub fn dt_probe(dev: Device<'_, '_>, ctx: &ProbeContext) -> Result<(), i32> {
    if !dev.parent().is_compatible("qcom,dwc-usb3-msm") {
        return Err(-19);
    }
    let phy_phandle = phy_qcom_qusb2::phandle().ok_or(-517)?;
    if dev.node.u32_prop("usb-phy") != Some(phy_phandle) || gcc_sm6125::base().is_none() {
        return Err(-517);
    }
    let wrapper = dev
        .parent_reg(0)
        .and_then(|r| checked_mmio(r, 0xf882c))
        .ok_or(-19)?;
    let core = dev.reg(0).and_then(|r| checked_mmio(r, 0xcd00)).ok_or(-19)?;
    if core.base != wrapper.base || core.size > wrapper.size {
        return Err(-19);
    }
    let irq = ctx.resolve_spi(dev, "dwc_usb3").ok_or(-19)?;
    USB_CORE_BASE.store(core.base as usize, Ordering::Release);
    USB_CORE_SIZE.store(core.size as usize, Ordering::Release);
    USB_WRAPPER_BASE.store(wrapper.base as usize, Ordering::Release);
    USB_IRQ.store(irq, Ordering::Release);
    USB_BOUND.store(true, Ordering::Release);
    Ok(())
}

/// Platform driver descriptor for `snps,dwc3` inside `qcom,dwc-usb3-msm`.
pub static PLATFORM_DRIVER: PlatformDriver = PlatformDriver {
    name: "dwc3-qcom",
    of_match_table: &["snps,dwc3"],
    level: InitcallLevel::Late,
    probe: dt_probe,
};

fn usb_inv_dcache(addr: usize, len: usize) {
    // SAFETY: `DmaCacheOps` callers only pass DMA buffer ranges whose cache
    // lines are not concurrently written with unrelated dirty data.
    unsafe { cacheflush::inv_dcache_range(addr, len) };
}

fn usb_soft_disconnect_delay() {
    timer::delay_ms(50);
}

fn usb_delay_us(us: u32) {
    timer::delay_us(u64::from(us));
}

fn log_usb_diag(ok: bool, gdsc_ok: bool, phy_ok: bool, diag: Dwc3Diag, log_sink: fn(&str)) {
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
    log_sink(msg);
    if ok {
        let mut usb = USB_DBG.lock();
        let _ = usb.write_bulk_in(msg.as_bytes());
        let _ = usb.flush_tx_dma();
    }
}

/// Brings up the DT-probed Qualcomm DWC3 USB CDC-ACM debug console, if bound.
pub fn init_console(log_sink: fn(&str)) -> bool {
    if !USB_BOUND.load(Ordering::Acquire) {
        return false;
    }
    let Some(bcr_addr) = gcc_sm6125::qusb2_phy_bcr_addr() else {
        return false;
    };
    let Some(phy) = phy_qcom_qusb2::probed_profile(bcr_addr) else {
        return false;
    };
    let gdsc_ok = gcc_sm6125::enable_usb30_gdsc();
    gcc_sm6125::enable_usb30_clocks();
    let profile = Dwc3Profile {
        base: USB_CORE_BASE.load(Ordering::Acquire),
        size: USB_CORE_SIZE.load(Ordering::Acquire),
        spi_irq: USB_IRQ.load(Ordering::Acquire),
        reuse_bootloader_phy: false,
        glue: Some(QscratchProfile::sm6125_glue(
            USB_WRAPPER_BASE.load(Ordering::Acquire) + 0xf8800,
        )),
        utmi_8bit: true,
    };
    // SAFETY: QUSB2 PHY and clamp ranges were validated by `phy_qcom_qusb2::dt_probe`
    // and USB30 clocks were prepared above.
    let phy_ok = unsafe { phy_qcom_qusb2::init_qusb2_phy(&phy, usb_delay_us) };
    let (usb_ok, usb_diag) = {
        let mut usb = USB_DBG.lock();
        // SAFETY: First and only binding of this pinned controller with exclusive
        // ownership of the verified core and QSCRATCH register windows.
        unsafe { usb.bind_profile(profile) };
        usb.set_cache_ops(DmaCacheOps {
            clean: cacheflush::clean_dcache_range,
            inv: usb_inv_dcache,
            clean_inv: cacheflush::clean_inv_dcache_range,
        });
        usb.set_soft_disconnect_delay(Some(usb_soft_disconnect_delay));
        let ok = usb.init_device_mode().is_ok();
        let diag = usb.diag();
        (ok, diag)
    };
    USB_DBG_READY.store(usb_ok, Ordering::Release);
    log_usb_diag(usb_ok, gdsc_ok, phy_ok, usb_diag, log_sink);
    usb_ok
}

/// Writes `s` to the USB Bulk IN debug endpoint when ready, pumping TX DMA.
pub fn write_str(s: &str) {
    if USB_DBG_READY.load(Ordering::Acquire) {
        let mut usb = USB_DBG.lock();
        let _ = usb.write_bulk_in(s.as_bytes());
        let _ = usb.poll_events();
        let _ = usb.flush_tx_dma();
    }
}

/// Services pending DWC3 USB events and pumps queued Bulk IN log bytes to the host.
pub fn poll_console() {
    if !USB_DBG_READY.load(Ordering::Acquire) {
        return;
    }
    let mut usb = USB_DBG.lock();
    let _ = usb.poll_events();
    let _ = usb.flush_tx_dma();
}

const UTMI_MUX_SETTLE_SPINS: u32 = 500;
const QSCRATCH_SETTLE_SPINS: u32 = 10_000;

/// Optional Qualcomm `QSCRATCH` wrapper profile for SoCs whose DWC3 core gates
/// VBUS session valid, RAM1, and UTMI clock mux outside the standard Synopsys bank.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QscratchProfile {
    /// Physical/MMIO base address of the `QSCRATCH` register block (`0` disables access).
    pub base: usize,
    /// Offset of `GENERAL_CFG` from `base`.
    pub general_cfg_off: usize,
    /// Offset of `HS_PHY_CTRL` from `base`.
    pub hs_phy_ctrl_off: usize,
    /// Offset of the `RAM1` register from `base` (`0` skips `RAM1` programming).
    pub ram1_off: usize,
    /// Bits set in `GENERAL_CFG` when enabling the wrapper.
    pub general_cfg_set_bits: u32,
    /// Bits set in `RAM1` before UTMI mux switching.
    pub ram1_set_bits: u32,
    /// UTMI clock mux toggle bit in `GENERAL_CFG` (`0` skips the mux sequence).
    pub utmi_mux_bit: u32,
    /// Additional `GENERAL_CFG` bits asserted while the UTMI mux bit is high.
    pub utmi_mux_cfg_bits: u32,
    /// `UTMI_OTG_VBUS_VALID` bit in `HS_PHY_CTRL`.
    pub vbus_valid_bit: u32,
    /// Optional software session-valid select bit in `HS_PHY_CTRL` (`0` if unused).
    pub sw_sessvld_sel_bit: u32,
}

impl QscratchProfile {
    /// Verified SM6125 (`trinket`/`ginkgo`) `QSCRATCH` wrapper from stock `dwc3_msm`:
    /// - `base = 0x04EF_8800` (`core_base + 0x000F_8800`)
    /// - `GENERAL_CFG (+0x08)`: `0x04` (`0x8e9d04`) | `0x02` (`0x8ec250`) = `0x06`
    /// - `GENERAL_CFG (+0x08)` UTMI clk mux (`0x8e9d80..0x8e9e1c`):
    ///   `|= 0x100` -> delay -> `|= 0x009` -> delay -> `&= !0x100`
    /// - `RAM1 (+0x28)`: `|= 0x18` (`0x8e9d48`)
    /// - `HS_PHY_CTRL (+0x10)`: `UTMI_OTG_VBUS_VALID = 0x0010_0000` (`0x8ec164`/`0x8ec4ac`),
    ///   `sw_sessvld_sel_bit = 0` (zero writes to bit 28 anywhere in stock `dwc3_msm`!)
    pub const fn sm6125(base: usize) -> Self {
        Self {
            base,
            general_cfg_off: 0x08,
            hs_phy_ctrl_off: 0x10,
            ram1_off: 0x28,
            general_cfg_set_bits: 0x06,
            ram1_set_bits: 0x18,
            utmi_mux_bit: 0x100,
            utmi_mux_cfg_bits: 0x009,
            vbus_valid_bit: 0x0010_0000,
            sw_sessvld_sel_bit: 0,
        }
    }

    /// Returns a [`Dwc3Glue`] binding using the SM6125 `QSCRATCH` register layout at `base`.
    pub const fn sm6125_glue(base: usize) -> Dwc3Glue {
        Dwc3Glue {
            base,
            ops: &SM6125_QSCRATCH_OPS,
        }
    }

    #[inline]
    fn io_barrier() {
        compiler_fence(Ordering::SeqCst);
        #[cfg(target_arch = "aarch64")]
        // SAFETY: `dsb sy` is a pure system data synchronization barrier with no memory side effects.
        unsafe {
            core::arch::asm!("dsb sy", options(nostack, preserves_flags));
        }
    }

    /// Reads `(GENERAL_CFG, HS_PHY_CTRL)` for diagnostics.
    ///
    /// Returns `(0, 0)` when `self.base == 0`.
    ///
    /// # Safety
    /// If `self.base != 0`, the caller must ensure `self.base + self.general_cfg_off`
    /// and `self.base + self.hs_phy_ctrl_off` point to valid, mapped, 4-byte-aligned,
    /// readable `QSCRATCH` MMIO registers with no conflicting concurrent access.
    pub unsafe fn read_diag(&self) -> (u32, u32) {
        if self.base == 0 {
            return (0, 0);
        }
        // SAFETY: Guaranteed by caller under this function's `# Safety` contract.
        unsafe {
            (
                read_volatile((self.base + self.general_cfg_off) as *const u32),
                read_volatile((self.base + self.hs_phy_ctrl_off) as *const u32),
            )
        }
    }

    /// Applies `RAM1` and HS-only UTMI clock mux sequence (`dwc3_msm @ 0x8e9d04..0x8e9e1c`).
    ///
    /// # Safety
    /// Caller must ensure `self.base` maps valid QSCRATCH MMIO for the controller.
    pub unsafe fn apply_utmi_mux(&self) {
        if self.base == 0 || self.utmi_mux_bit == 0 {
            return;
        }
        if self.ram1_off != 0 && self.ram1_set_bits != 0 {
            let ram1_ptr = (self.base + self.ram1_off) as *mut u32;
            // SAFETY: The caller guarantees the QSCRATCH register mapping.
            let ram1 = unsafe { read_volatile(ram1_ptr) } | self.ram1_set_bits;
            // SAFETY: The caller guarantees the QSCRATCH register mapping.
            unsafe { write_volatile(ram1_ptr, ram1) };
            Self::io_barrier();
        }

        let gcfg_ptr = (self.base + self.general_cfg_off) as *mut u32;
        // SAFETY: The caller guarantees the QSCRATCH register mapping.
        let mut gcfg = unsafe { read_volatile(gcfg_ptr) } | self.general_cfg_set_bits | self.utmi_mux_bit;
        // SAFETY: The caller guarantees the QSCRATCH register mapping.
        unsafe { write_volatile(gcfg_ptr, gcfg) };
        Self::io_barrier();
        for _ in 0..UTMI_MUX_SETTLE_SPINS {
            core::hint::spin_loop();
        }

        gcfg |= self.utmi_mux_cfg_bits;
        // SAFETY: The caller guarantees the QSCRATCH register mapping.
        unsafe { write_volatile(gcfg_ptr, gcfg) };
        Self::io_barrier();
        for _ in 0..UTMI_MUX_SETTLE_SPINS {
            core::hint::spin_loop();
        }

        gcfg &= !self.utmi_mux_bit;
        // SAFETY: The caller guarantees the QSCRATCH register mapping.
        unsafe { write_volatile(gcfg_ptr, gcfg) };
        Self::io_barrier();
    }

    /// Drops `UTMI_OTG_VBUS_VALID` prior to soft-disconnect delay.
    ///
    /// # Safety
    /// Caller must ensure `self.base` maps valid QSCRATCH MMIO.
    pub unsafe fn drop_vbus(&self) {
        if self.base == 0 {
            return;
        }
        let ctrl_ptr = (self.base + self.hs_phy_ctrl_off) as *mut u32;
        // SAFETY: The caller guarantees the QSCRATCH register mapping.
        let val = unsafe { read_volatile(ctrl_ptr) } & !self.vbus_valid_bit;
        // SAFETY: The caller guarantees the QSCRATCH register mapping.
        unsafe { write_volatile(ctrl_ptr, val) };
        Self::io_barrier();
    }

    /// Re-asserts `GENERAL_CFG` and `UTMI_OTG_VBUS_VALID` and waits for UTMI/VBUS to settle.
    ///
    /// # Safety
    /// Caller must ensure `self.base` maps valid QSCRATCH MMIO.
    pub unsafe fn assert_vbus(&self) {
        if self.base == 0 {
            return;
        }
        let gcfg_ptr = (self.base + self.general_cfg_off) as *mut u32;
        // SAFETY: The caller guarantees the QSCRATCH register mapping.
        let gcfg = unsafe { read_volatile(gcfg_ptr) } | self.general_cfg_set_bits;
        // SAFETY: The caller guarantees the QSCRATCH register mapping.
        unsafe { write_volatile(gcfg_ptr, gcfg) };

        let ctrl_ptr = (self.base + self.hs_phy_ctrl_off) as *mut u32;
        // SAFETY: The caller guarantees the QSCRATCH register mapping.
        let ctrl = unsafe { read_volatile(ctrl_ptr) } | self.sw_sessvld_sel_bit | self.vbus_valid_bit;
        // SAFETY: The caller guarantees the QSCRATCH register mapping.
        unsafe { write_volatile(ctrl_ptr, ctrl) };
        Self::io_barrier();
        for _ in 0..QSCRATCH_SETTLE_SPINS {
            core::hint::spin_loop();
        }
    }
}

/// Static [`Dwc3GlueOps`] implementation for the SM6125 `QSCRATCH` wrapper layout.
pub static SM6125_QSCRATCH_OPS: QscratchOps = QscratchOps(QscratchProfile::sm6125(0));

/// Zero-base wrapper layout descriptor implementing [`Dwc3GlueOps`] for any runtime `base`.
pub struct QscratchOps(pub QscratchProfile);

impl Dwc3GlueOps for QscratchOps {
    unsafe fn read_diag(&self, base: usize) -> (u32, u32) {
        let p = QscratchProfile { base, ..self.0 };
        // SAFETY: Forwarded from `Dwc3GlueOps::read_diag`.
        unsafe { p.read_diag() }
    }

    unsafe fn apply_utmi_mux(&self, base: usize) {
        let p = QscratchProfile { base, ..self.0 };
        // SAFETY: Forwarded from `Dwc3GlueOps::apply_utmi_mux`.
        unsafe { p.apply_utmi_mux() };
    }

    unsafe fn drop_vbus(&self, base: usize) {
        let p = QscratchProfile { base, ..self.0 };
        // SAFETY: Forwarded from `Dwc3GlueOps::drop_vbus`.
        unsafe { p.drop_vbus() };
    }

    unsafe fn assert_vbus(&self, base: usize) {
        let p = QscratchProfile { base, ..self.0 };
        // SAFETY: Forwarded from `Dwc3GlueOps::assert_vbus`.
        unsafe { p.assert_vbus() };
    }
}

/// Checks the SM6125 `QSCRATCH` register layout. No MMIO is touched.
pub fn selftest_dwc3_qcom() -> bool {
    let q = QscratchProfile::sm6125(0x1000);
    q.base == 0x1000
        && q.general_cfg_off == 0x08
        && q.hs_phy_ctrl_off == 0x10
        && q.ram1_off == 0x28
        && q.general_cfg_set_bits == 0x06
        && q.ram1_set_bits == 0x18
        && q.utmi_mux_bit == 0x100
        && q.utmi_mux_cfg_bits == 0x009
        && q.vbus_valid_bit == 0x0010_0000
        && q.sw_sessvld_sel_bit == 0
}
