//! Inspect and disable bootloader command queueing for polled PIO.

use super::sdhci::SdhciHost;
use core::ptr::{read_volatile, write_volatile};

/// CQE Configuration register offset relative to `cmdq_base` (`#125`).
pub const CQE_CFG_OFFSET: usize = 0x08;
/// `CQE_CFG_OFFSET` bit 0: Command Queueing Engine enable (`#125`).
pub const CQE_CFG_ENABLE: u32 = 1 << 0;

impl SdhciHost {
    pub(super) fn snapshot_cqe(&mut self) {
        if let Some(cqe) = self.profile.cmdq_base {
            // SAFETY: Caller contract requires `cmdq_base + CQE_CFG_OFFSET` to map readable, aligned CQE MMIO.
            self.diag.cqe_cfg = unsafe { read_volatile((cqe + CQE_CFG_OFFSET) as *const u32) };
        }
    }

    /// Disable Command Queueing Engine (`CQE`) if the bootloader left it enabled
    /// (`#125`: clearing `0x0474_5008` bit 0 restores standard `CMD17` PIO mode).
    pub(super) fn disable_cqe_if_enabled(&mut self) {
        if let Some(cqe) = self.profile.cmdq_base {
            let addr = (cqe + CQE_CFG_OFFSET) as *mut u32;
            // SAFETY: Caller contract requires `cmdq_base + CQE_CFG_OFFSET` to map readable, aligned CQE MMIO.
            let val = unsafe { read_volatile(addr) };
            self.diag.cqe_cfg = val;
            if (val & CQE_CFG_ENABLE) != 0 {
                // SAFETY: Caller contract requires `cmdq_base + CQE_CFG_OFFSET` to map writable, aligned CQE MMIO.
                unsafe { write_volatile(addr, val & !CQE_CFG_ENABLE) };
                // SAFETY: Caller contract requires `cmdq_base + CQE_CFG_OFFSET` to map readable, aligned CQE MMIO.
                self.diag.cqe_cfg = unsafe { read_volatile(addr) };
            }
        }
    }
}
