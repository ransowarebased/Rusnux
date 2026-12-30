//! Qualcomm SDHCI (`sdhci-msm`) register layout and host profile.

use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use rusnux_arch_aarch64::timer;
use rusnux_drv_storage::{
    SdhciHost, SdhciProfile, SdhciVendorOps, VENDOR_REG_DLL_STATUS, VENDOR_REG_PWRCTL_STATUS,
    VENDOR_REG_VENDOR_SPEC,
};
use rusnux_kernel_core::fdt::address::Device;
use rusnux_kernel_core::{log_info, log_warn};

use crate::gcc_sm6125;
use crate::platform::{checked_mmio, InitcallLevel, PlatformDriver, ProbeContext};

static EMMC_BOUND: AtomicBool = AtomicBool::new(false);
static EMMC_AMBIGUOUS: AtomicBool = AtomicBool::new(false);
static EMMC_HOST_BASE: AtomicUsize = AtomicUsize::new(0);
static EMMC_QUEUE_BASE: AtomicUsize = AtomicUsize::new(0);
static EMMC_IRQ: AtomicU32 = AtomicU32::new(0);

/// Probes a `qcom,sdhci-msm-v5` node representing the non-removable 8-bit eMMC host.
///
/// Requires GCC (`qcom,gcc-*`) to have probed first so `iface`/`core` clock ownership
/// can be verified. Performs no MMIO accesses during probe.
pub fn dt_probe(dev: Device<'_, '_>, ctx: &ProbeContext) -> Result<(), i32> {
    let n = dev.node;
    if !(n.has_property("non-removable") || n.has_property("qcom,nonremovable"))
        || n.u32_prop("bus-width")
            .or_else(|| n.u32_prop("qcom,bus-width"))
            != Some(8)
    {
        return Err(-19);
    }
    let gcc = gcc_sm6125::phandle().ok_or(-517)?;
    for name in ["iface", "core"] {
        let id = n
            .property("clock-names")
            .ok_or(-19)?
            .value
            .split(|b| *b == 0)
            .position(|s| {
                s == name.as_bytes() || s.strip_suffix(b"_clk") == Some(name.as_bytes())
            })
            .ok_or(-19)?;
        let clock = n
            .property("clocks")
            .ok_or(-19)?
            .value
            .chunks_exact(8)
            .nth(id)
            .ok_or(-19)?;
        if clock[..4] != gcc.to_be_bytes() {
            return Err(-19);
        }
    }
    let host = dev
        .named_reg("hc_mem", 0)
        .or_else(|| dev.named_reg("hc", 0))
        .and_then(|r| checked_mmio(r, 0x38c))
        .ok_or(-19)?;
    let queue = dev
        .named_reg("cmdq_mem", 1)
        .or_else(|| dev.named_reg("cqhci", 1))
        .and_then(|r| checked_mmio(r, 12))
        .ok_or(-19)?;
    if host.base < queue.base + queue.size && queue.base < host.base + host.size {
        return Err(-19);
    }
    let irq = ctx.resolve_spi(dev, "hc_irq").ok_or(-19)?;
    if EMMC_BOUND.swap(true, Ordering::AcqRel) {
        EMMC_AMBIGUOUS.store(true, Ordering::Release);
        return Err(-16);
    }
    EMMC_HOST_BASE.store(host.base as usize, Ordering::Release);
    EMMC_QUEUE_BASE.store(queue.base as usize, Ordering::Release);
    EMMC_IRQ.store(irq, Ordering::Release);
    Ok(())
}

/// Platform driver descriptor for `qcom,sdhci-msm-v5`.
pub static PLATFORM_DRIVER: PlatformDriver = PlatformDriver {
    name: "sdhci-msm",
    of_match_table: &["qcom,sdhci-msm-v5"],
    level: InitcallLevel::Late,
    probe: dt_probe,
};

/// Brings up the DT-probed SDCC1 eMMC host in read-only mode.
///
/// # Safety
/// Call once on the boot CPU with exclusive access to the controller and its clocks.
pub unsafe fn probe_root_device() -> Option<SdhciHost> {
    if !EMMC_BOUND.load(Ordering::Acquire) || EMMC_AMBIGUOUS.load(Ordering::Acquire) {
        return None;
    }
    gcc_sm6125::base()?;
    gcc_sm6125::enable_sdcc1_clocks();
    let profile = msm_v5_emmc(
        EMMC_HOST_BASE.load(Ordering::Acquire),
        EMMC_QUEUE_BASE.load(Ordering::Acquire),
        EMMC_IRQ.load(Ordering::Acquire),
    );
    // SAFETY: Caller owns the verified SDCC1 MMIO aperture and clocks are enabled.
    let mut host = unsafe { SdhciHost::from_profile(profile) };
    host.set_delay_fn(timer::delay_us);
    let probe_res = host.probe();
    let diag = host.diag();
    log_info!(
        "emmc",
        "probe={:?} ver=0x{:x} caps0=0x{:08x} pstate=0x{:08x}",
        probe_res,
        diag.host_ver,
        diag.caps0,
        diag.present_state
    );
    if probe_res.is_err() {
        report_storage(&host);
        return None;
    }
    Some(host)
}

/// Reports the negotiated controller state after GPT reads.
pub fn report_scan(host: &SdhciHost) {
    let d = host.diag();
    log_info!("emmc", "clk=0x{:04x} hc1=0x{:02x}", d.clk_ctl, d.host_ctl1);
}

/// Records controller diagnostics when partition discovery fails.
pub fn report_scan_failure(host: &SdhciHost) {
    let d = host.diag();
    log_warn!(
        "emmc",
        "init={} step={} br={} int=0x{:08x}",
        d.init_stage,
        d.last_step,
        d.blocks_read,
        d.int_status
    );
}

/// Records the last read when there was no usable boot partition.
pub fn report_storage(host: &SdhciHost) {
    let d = host.diag();
    log_info!(
        "emmc",
        "done blocks_read={} last_err={:?}",
        d.blocks_read,
        d.last_err
    );
}

/// Verified `sdhci_msm_offset_mci_removed` (v5) profile extracted from SM6125 / `ginkgo`
/// `work/stock_boot/Image` (`Documentation/re-ida-findings.md` & `@dt-re` #110).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SdhciMsmVendorRegs {
    /// Offset of `CORE_DDR_CONFIG`.
    pub ddr_config: usize,
    /// Offset of `CORE_DLL_CONFIG`.
    pub dll_config: usize,
    /// Offset of `CORE_DLL_STATUS`.
    pub dll_status: usize,
    /// Offset of `CORE_VENDOR_SPEC`.
    pub vendor_spec: usize,
    /// Offset of `CORE_VENDOR_SPEC_FUNC2`.
    pub vendor_spec_func2: usize,
    /// Offset of `CORE_VENDOR_SPEC_CAPABILITIES0`.
    pub capabilities0: usize,
    /// Offset of `CORE_PWRCTL_STATUS`.
    pub pwrctl_status: usize,
    /// Offset of `CORE_PWRCTL_MASK`.
    pub pwrctl_mask: usize,
    /// Offset of `CORE_PWRCTL_CLEAR`.
    pub pwrctl_clear: usize,
    /// Offset of `CORE_PWRCTL_CTL`.
    pub pwrctl_ctl: usize,
    /// Offset of `CORE_VENDOR_SPEC3`.
    pub vendor_spec3: usize,
    /// Offset of `CORE_DLL_CONFIG_2`.
    pub dll_config_2: usize,
    /// Offset of `CORE_DLL_CONFIG_3`.
    pub dll_config_3: usize,
    /// Offset of `CORE_MCI_VERSION`.
    pub mci_version: usize,
    /// Offset of `CORE_CORE_GENERICS`.
    pub core_generics: usize,
    /// Offset of `CORE_HC_MODE`.
    pub hc_mode: usize,
    /// Offset of `CORE_DDR_CONFIG_2`.
    pub ddr_config_2: usize,
}

impl SdhciMsmVendorRegs {
    /// Verified `sdhci_msm_offset_mci_removed` (v5) profile (`@dt-re` #110).
    /// Standard SDHCI registers sit at `+0x000..+0x0FF`; vendor regs at `+0x200..+0x388`.
    pub const fn v5_mci_removed() -> Self {
        Self {
            ddr_config: 0x000,
            dll_config: 0x200,
            dll_status: 0x208,
            vendor_spec: 0x20C,
            vendor_spec_func2: 0x210,
            capabilities0: 0x21C,
            pwrctl_status: 0x240,
            pwrctl_mask: 0x244,
            pwrctl_clear: 0x248,
            pwrctl_ctl: 0x24C,
            vendor_spec3: 0x250,
            dll_config_2: 0x254,
            dll_config_3: 0x258,
            mci_version: 0x320,
            core_generics: 0x32C,
            hc_mode: 0x35C,
            ddr_config_2: 0x388,
        }
    }
}

/// Static Qualcomm v5 MCI-removed register layout implementing [`SdhciVendorOps`].
pub static MSM_V5_VENDOR_REGS: SdhciMsmVendorRegs = SdhciMsmVendorRegs::v5_mci_removed();

/// Bind a Qualcomm v5 eMMC host to its translated HC and CQHCI windows and SPI.
pub const fn msm_v5_emmc(base: usize, queue: usize, spi_irq: u32) -> SdhciProfile {
    SdhciProfile {
        base,
        sdhci_off: 0,
        cmdq_base: Some(queue),
        spi_irq,
        default_rca: 1,
        high_capacity: true,
        reuse_bootloader_init: true,
        vendor_ops: Some(&MSM_V5_VENDOR_REGS),
    }
}

// Qualcomm `CORE_PWRCTL_STATUS` / `CTL` bits (`#125`).
const PWRCTL_BUS_OFF: u32 = 1 << 0;
const PWRCTL_BUS_ON: u32 = 1 << 1;
const PWRCTL_IO_LOW: u32 = 1 << 2;
const PWRCTL_IO_HIGH: u32 = 1 << 3;
const VENDOR_SPEC_IO_SIG_LOW: u32 = 1 << 16;

impl SdhciVendorOps for SdhciMsmVendorRegs {
    unsafe fn snapshot_vendor(&self, base: usize) -> (u32, u32, u32) {
        // SAFETY: Forwarded from `SdhciVendorOps::snapshot_vendor`.
        unsafe {
            (
                read_volatile((base + self.vendor_spec) as *const u32),
                read_volatile((base + self.pwrctl_status) as *const u32),
                read_volatile((base + self.hc_mode) as *const u32),
            )
        }
    }

    unsafe fn clear_pending_pwrctl(&self, base: usize) -> u32 {
        // SAFETY: Forwarded from `SdhciVendorOps::clear_pending_pwrctl`.
        let st = unsafe { read_volatile((base + self.pwrctl_status) as *const u32) };
        if st == 0 {
            return 0;
        }
        // SAFETY: Forwarded from `SdhciVendorOps::clear_pending_pwrctl`.
        unsafe { write_volatile((base + self.pwrctl_clear) as *mut u32, st) };
        let mut ctl = 0u32;
        if (st & PWRCTL_BUS_OFF) != 0 {
            ctl |= PWRCTL_BUS_OFF;
        }
        if (st & PWRCTL_BUS_ON) != 0 {
            ctl |= PWRCTL_BUS_ON;
        }
        if (st & PWRCTL_IO_LOW) != 0 {
            // SAFETY: Forwarded from `SdhciVendorOps::clear_pending_pwrctl`.
            let vs = unsafe { read_volatile((base + self.vendor_spec) as *const u32) };
            // SAFETY: Forwarded from `SdhciVendorOps::clear_pending_pwrctl`.
            unsafe {
                write_volatile(
                    (base + self.vendor_spec) as *mut u32,
                    vs | VENDOR_SPEC_IO_SIG_LOW,
                )
            };
        }
        if (st & PWRCTL_IO_HIGH) != 0 {
            ctl |= PWRCTL_IO_HIGH;
        }
        if ctl != 0 {
            // SAFETY: Forwarded from `SdhciVendorOps::clear_pending_pwrctl`.
            unsafe { write_volatile((base + self.pwrctl_ctl) as *mut u32, ctl) };
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        // SAFETY: Forwarded from `SdhciVendorOps::clear_pending_pwrctl`.
        unsafe { read_volatile((base + self.pwrctl_status) as *const u32) }
    }

    unsafe fn read_vendor_reg(&self, base: usize, slot: u32) -> Option<u32> {
        let off = match slot {
            VENDOR_REG_DLL_STATUS => self.dll_status,
            VENDOR_REG_VENDOR_SPEC => self.vendor_spec,
            VENDOR_REG_PWRCTL_STATUS => self.pwrctl_status,
            _ => return None,
        };
        // SAFETY: Forwarded from `SdhciVendorOps::read_vendor_reg`.
        Some(unsafe { read_volatile((base + off) as *const u32) })
    }
}

/// Checks that the Qualcomm host profile preserves the caller-supplied resources.
pub fn selftest_sdhci_msm() -> bool {
    // Synthetic addresses. No MMIO is touched.
    let profile = msm_v5_emmc(0x1000, 0x3000, 37);
    profile.base == 0x1000
        && profile.cmdq_base == Some(0x3000)
        && profile.spi_irq == 37
        && profile.reuse_bootloader_init
        && profile.vendor_ops.is_some()
}
