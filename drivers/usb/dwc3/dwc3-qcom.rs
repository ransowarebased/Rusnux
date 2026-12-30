//! Qualcomm `QSCRATCH` wrapper glue for `qcom,dwc-usb3-msm` (`snps,dwc3`).
//!
//! Kept `Option<QscratchProfile>` on `Dwc3Profile` so non-Qualcomm platforms
//! pass `None` and touch zero vendor-specific MMIO.

use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{compiler_fence, Ordering};

use rusnux_drv_usb::{Dwc3Glue, Dwc3GlueOps};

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
