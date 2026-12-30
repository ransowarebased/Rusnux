//! Qualcomm `qcom,qusb2phy` (QUSB2 HSUSB2 PHY) initialization layer.
//!
//! Clean-room `#![no_std]`, zero-external-dep, zero-Linux implementation driven
//! strictly by DT/RE-injected [`Qusb2PhyProfile`] tables so non-Qualcomm
//! `snps,dwc3` platforms leave `Dwc3Profile::qusb2_phy = None` and touch zero
//! vendor PHY MMIO.
//!
//! SM6125 (`ginkgo` / `trinket`, `qcom,major-rev = 0x1`, `phy_type = "utmi"`,
//! `qcom,phy-clk-scheme = "cmos"`) sequence verified from `work/stock_boot/Image`
//! (`qusb_phy_init @ 0x8cc030..0x8cc6bc`) and DTB #8:
//! 1. `tcsr_clamp_dig_n_1p8 (0x003C_B250) &= !1` + `delay_us(100)` (`0x8cc0a8`)
//! 2. `gcc_qusb2phy_prim_bcr (0x0141_C000)`: bit 0 assert -> `delay_us(120)` -> deassert -> `delay_us(100)` (`0x8cc0c0`)
//! 3. `+0xB4` (`QUSB2PHY_PORT_POWERDOWN`) `= 0x23` (`0x8cc314`)
//! 4. `+0xC4` (`utmi_ctrl`) `= 0` (`0x8cc320`)
//! 5. Save `saved_clk = rd32(+0x04) | 0x80` (`0x8cc354`)
//! 6. Write 11 `(val, off)` pairs from `qcom,qusb-phy-init-seq` (`0x8cc384`)
//! 7. `+0xB4` (`QUSB2PHY_PORT_POWERDOWN`) `= 0x22` + `delay_us(160)` (`0x8cc5e4`)
//! 8. For `"cmos"`: `+0x04 = saved_clk` + `delay_us(110)` (`0x8cc614`)
//! 9. Non-fatal bounded poll of `+0x38` (`QUSB2PHY_PLL_STATUS`) bit 5 (`0x20`) (`0x8cc660`)

use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{compiler_fence, AtomicU32, AtomicUsize, Ordering};

use rusnux_drv_usb::UsbPhy;
use rusnux_kernel_core::fdt::address::Device;

use crate::platform::{checked_mmio, node_phandle, InitcallLevel, PlatformDriver, ProbeContext};

static QUSB2_PHANDLE: AtomicU32 = AtomicU32::new(0);
static QUSB2_BASE: AtomicUsize = AtomicUsize::new(0);
static QUSB2_CLAMP: AtomicUsize = AtomicUsize::new(0);

/// Probes a `qcom,qusb2phy` node and records its phandle, PHY window, and TCSR clamp.
///
/// Performs no MMIO accesses during probe.
pub fn dt_probe(dev: Device<'_, '_>, _ctx: &ProbeContext) -> Result<(), i32> {
    let ph = node_phandle(dev.node).ok_or(-19)?;
    let phy = dev
        .named_reg("qusb_phy_base", 0)
        .and_then(|r| checked_mmio(r, 0xfc))
        .ok_or(-19)?;
    let clamp = dev
        .named_reg("tcsr_clamp_dig_n_1p8", 1)
        .and_then(|r| checked_mmio(r, 4))
        .ok_or(-19)?;
    QUSB2_PHANDLE.store(ph, Ordering::Release);
    QUSB2_BASE.store(phy.base as usize, Ordering::Release);
    QUSB2_CLAMP.store(clamp.base as usize, Ordering::Release);
    Ok(())
}

/// Platform driver descriptor for `qcom,qusb2phy`.
pub static PLATFORM_DRIVER: PlatformDriver = PlatformDriver {
    name: "phy-qcom-qusb2",
    of_match_table: &["qcom,qusb2phy"],
    level: InitcallLevel::Device,
    probe: dt_probe,
};

/// Returns the DT phandle of the bound QUSB2 PHY provider, if probed.
pub fn phandle() -> Option<u32> {
    let ph = QUSB2_PHANDLE.load(Ordering::Acquire);
    (ph != 0).then_some(ph)
}

/// Builds a [`Qusb2PhyProfile`] from the DT-probed PHY and clamp addresses plus `bcr_reset_addr`.
pub fn probed_profile(bcr_reset_addr: usize) -> Option<Qusb2PhyProfile> {
    let base = QUSB2_BASE.load(Ordering::Acquire);
    let clamp = QUSB2_CLAMP.load(Ordering::Acquire);
    if base == 0 || clamp == 0 {
        return None;
    }
    Some(Qusb2PhyProfile::sm6125(base, clamp, bcr_reset_addr))
}

/// DT-verified SM6125 (`trinket`/`ginkgo`) `qusb@1613000` init sequence:
/// 11 `(value, offset)` pairs extracted directly from `work/stock_boot/dtb` #8.
pub const SM6125_QUSB2_INIT_SEQ: &[(u8, u16)] = &[
    (0xF8, 0x80),
    (0xA3, 0x84),
    (0x81, 0x88),
    (0xC7, 0x8C),
    (0x30, 0x08),
    (0x79, 0x0C),
    (0x21, 0x10),
    (0x14, 0x9C),
    (0x80, 0x04),
    (0x9F, 0x1C),
    (0x00, 0x18),
];

const PLL_POLL_TIMEOUT_US: u32 = 5_000;
const PLL_POLL_STEP_US: u32 = 10;

/// Board/DT-injected hardware descriptor for a `qcom,qusb2phy` instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Qusb2PhyProfile {
    /// Physical/MMIO base address of the QUSB2 PHY register block (`0` disables access).
    pub base: usize,
    /// MMIO address of the TCSR 1.8 V digital clamp register (`0` to skip).
    pub tcsr_clamp_addr: usize,
    /// MMIO address of the GCC block reset (`BCR`) register (`0` to skip).
    pub bcr_reset_addr: usize,
    /// Offset of `QUSB2PHY_PORT_POWERDOWN` from `base`.
    pub powerdown_off: usize,
    /// Value written to assert powerdown while tuning registers are programmed.
    pub powerdown_enable: u32,
    /// Value written to release powerdown after tuning registers are programmed.
    pub powerdown_release: u32,
    /// Offset of the UTMI control register from `base` (`0` to skip).
    pub utmi_ctrl_off: usize,
    /// Offset of the PLL clock-enable register from `base` (`0` to skip).
    pub pll_clk_en_off: usize,
    /// Bit set in the saved PLL clock-enable register value.
    pub pll_clk_en_bit: u32,
    /// `true` when the board uses the `"cmos"` PHY clock scheme.
    pub is_cmos_clk_scheme: bool,
    /// Offset of `QUSB2PHY_PLL_STATUS` from `base`.
    pub pll_status_off: usize,
    /// Lock-status bit polled in `QUSB2PHY_PLL_STATUS`.
    pub pll_lock_bit: u32,
    /// DT-supplied `(value, offset)` tuning writes replayed during initialization.
    pub init_seq: &'static [(u8, u16)],
}

impl Qusb2PhyProfile {
    /// Verified DTB #8 + `qusb_phy_init` profile for Qualcomm SM6125 (`trinket`/`ginkgo`).
    pub const fn sm6125(base: usize, tcsr_clamp_addr: usize, bcr_reset_addr: usize) -> Self {
        Self {
            base,
            tcsr_clamp_addr,
            bcr_reset_addr,
            powerdown_off: 0xB4,
            powerdown_enable: 0x23,
            powerdown_release: 0x22,
            utmi_ctrl_off: 0xC4,
            pll_clk_en_off: 0x04,
            pll_clk_en_bit: 0x80,
            is_cmos_clk_scheme: true,
            pll_status_off: 0x38,
            pll_lock_bit: 0x20,
            init_seq: SM6125_QUSB2_INIT_SEQ,
        }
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

/// Runs the verified `qusb_phy_init` power-up sequence for `profile`.
///
/// Probing `profile.base` happens *after* de-asserting `bcr_reset_addr` so a
/// PHY coming out of reset is not falsely skipped. Returns `false` without
/// hanging if `profile.base` is `0` or reads `0xFFFF_FFFF` after BCR release.
///
/// # Safety
/// Every non-zero MMIO address referenced by `profile` (`profile.base` plus
/// `powerdown_off`, `utmi_ctrl_off`, `pll_clk_en_off`, `pll_status_off`, and
/// every offset in `init_seq`, as well as `tcsr_clamp_addr` and `bcr_reset_addr`)
/// must map valid, 4-byte-aligned, read/write device MMIO with exclusive access
/// for the duration of the call.
pub unsafe fn init_qusb2_phy(profile: &Qusb2PhyProfile, delay_us: fn(u32)) -> bool {
    if profile.base == 0 {
        return false;
    }

    // 1. Clear active-high 1.8V digital clamp (`0x8cc0b4: and w9, w9, #0xfffffffe`).
    if profile.tcsr_clamp_addr != 0 {
        let clamp_ptr = profile.tcsr_clamp_addr as *mut u32;
        // SAFETY: Caller contract guarantees `tcsr_clamp_addr` maps aligned device MMIO.
        let clamp_val = unsafe { read_volatile(clamp_ptr) };
        if clamp_val != 0xFFFF_FFFF {
            // SAFETY: Caller contract guarantees `tcsr_clamp_addr` maps writable device MMIO.
            unsafe { write_volatile(clamp_ptr, clamp_val & !1) };
            io_barrier();
            delay_us(100);
        }
    }

    // 2. Pulse `gcc_qusb2phy_prim_bcr` bit 0 (`0x8cc0c0..0x8cc110`).
    if profile.bcr_reset_addr != 0 {
        let bcr_ptr = profile.bcr_reset_addr as *mut u32;
        // SAFETY: Caller contract guarantees `bcr_reset_addr` maps aligned device MMIO.
        let bcr_val = unsafe { read_volatile(bcr_ptr) };
        if bcr_val != 0xFFFF_FFFF {
            // SAFETY: Caller contract guarantees `bcr_reset_addr` maps writable device MMIO.
            unsafe { write_volatile(bcr_ptr, bcr_val | 1) };
            io_barrier();
            delay_us(120);
            // SAFETY: Caller contract guarantees `bcr_reset_addr` maps writable device MMIO.
            unsafe { write_volatile(bcr_ptr, bcr_val & !1) };
            io_barrier();
            delay_us(100);
        }
    }

    // Probe PHY MMIO after BCR deassert.
    // SAFETY: Caller contract guarantees `profile.base` maps readable, aligned PHY MMIO.
    let probe = unsafe { read_volatile(profile.base as *const u32) };
    if probe == 0xFFFF_FFFF {
        return false;
    }

    // 3. Hold PHY powerdown during tuning register programming (`0x8cc314`).
    let pd_ptr = (profile.base + profile.powerdown_off) as *mut u32;
    // SAFETY: Caller contract guarantees `base + powerdown_off` maps writable, aligned PHY MMIO.
    unsafe { write_volatile(pd_ptr, profile.powerdown_enable) };
    io_barrier();

    // 4. Clear UTMI ctrl when phy_type == "utmi" (`0x8cc320..0x8cc350`).
    if profile.utmi_ctrl_off != 0 {
        let utmi_ptr = (profile.base + profile.utmi_ctrl_off) as *mut u32;
        // SAFETY: Caller contract guarantees `base + utmi_ctrl_off` maps writable, aligned PHY MMIO.
        unsafe { write_volatile(utmi_ptr, 0) };
        io_barrier();
    }

    // 5. Save `rd32(+0x04) | 0x80` (`0x8cc354..0x8cc368`).
    let saved_clk = if profile.pll_clk_en_off != 0 {
        let clk_ptr = (profile.base + profile.pll_clk_en_off) as *const u32;
        // SAFETY: Caller contract guarantees `base + pll_clk_en_off` maps readable, aligned PHY MMIO.
        unsafe { read_volatile(clk_ptr) | profile.pll_clk_en_bit }
    } else {
        0
    };

    // 6. Replay DT `(val, off)` init sequence (`0x8cc384..0x8cc3e4`).
    for &(val, off) in profile.init_seq {
        let reg_ptr = (profile.base + off as usize) as *mut u32;
        // SAFETY: Caller contract guarantees each `init_seq` offset lies within writable, aligned PHY MMIO.
        unsafe { write_volatile(reg_ptr, u32::from(val)) };
        io_barrier();
    }

    // 7. Release powerdown -> transceiver ON (`0x8cc5e4..0x8cc610`).
    // SAFETY: Caller contract guarantees `base + powerdown_off` maps writable, aligned PHY MMIO.
    unsafe { write_volatile(pd_ptr, profile.powerdown_release) };
    io_barrier();
    delay_us(160);

    // 8. For `"cmos"` clock scheme, restore `+0x04 = saved_clk` (`0x8cc614..0x8cc64c`).
    if profile.is_cmos_clk_scheme && profile.pll_clk_en_off != 0 {
        let clk_ptr = (profile.base + profile.pll_clk_en_off) as *mut u32;
        // SAFETY: Caller contract guarantees `base + pll_clk_en_off` maps writable, aligned PHY MMIO.
        unsafe { write_volatile(clk_ptr, saved_clk) };
        io_barrier();
        delay_us(110);
    }

    // 9. Non-fatal bounded poll of PLL_STATUS lock bit (`0x8cc660..0x8cc67c`).
    let pll_ptr = (profile.base + profile.pll_status_off) as *const u32;
    let mut waited = 0u32;
    while waited < PLL_POLL_TIMEOUT_US {
        // SAFETY: Caller contract guarantees `base + pll_status_off` maps readable, aligned PHY MMIO.
        if (unsafe { read_volatile(pll_ptr) } & profile.pll_lock_bit) != 0 {
            break;
        }
        delay_us(PLL_POLL_STEP_US);
        waited += PLL_POLL_STEP_US;
    }
    true
}

impl UsbPhy for Qusb2PhyProfile {
    fn uses_8bit_utmi(&self) -> bool {
        true
    }

    unsafe fn init(&self, delay_us: fn(u32)) -> bool {
        // SAFETY: Forwarded from `UsbPhy::init`.
        unsafe { init_qusb2_phy(self, delay_us) }
    }
}

/// Checks the SM6125 QUSB2 profile (DTB #8 and `qusb_phy_init`). No MMIO is touched.
pub fn selftest_qusb2_phy() -> bool {
    let phy = Qusb2PhyProfile::sm6125(0x2000, 0x3000, 0x4000);
    phy.base == 0x2000
        && phy.tcsr_clamp_addr == 0x3000
        && phy.bcr_reset_addr == 0x4000
        && phy.powerdown_off == 0xB4
        && phy.powerdown_enable == 0x23
        && phy.powerdown_release == 0x22
        && phy.utmi_ctrl_off == 0xC4
        && phy.pll_clk_en_off == 0x04
        && phy.pll_clk_en_bit == 0x80
        && phy.is_cmos_clk_scheme
        && phy.pll_status_off == 0x38
        && phy.pll_lock_bit == 0x20
        && phy.init_seq.len() == 11
        && phy.init_seq[0] == (0xF8, 0x80)
        && phy.init_seq[10] == (0x00, 0x18)
}
