//! ARM Generic Interrupt Controller drivers: **GICv2** and **GICv3**.
//!
//! - [`GicV2`]: memory-mapped `GICD` + `GICC`.
//! - [`GicV3`]: memory-mapped `GICD` + `GICR` redistributors + ICC system
//!   registers (`icc_sre_el1`, `icc_pmr_el1`, `icc_igrpen1_el1`,
//!   `icc_iar1_el1`, `icc_eoir1_el1`, `icc_sgi1r_el1`).

#![no_std]

use rusnux_asm::{barrier, cputype, io, smp};

mod irq_gic;
mod irq_gic_v3;

pub use irq_gic::GicV2;
pub use irq_gic_v3::{icc, GicV3, GICV3_REDIST_STRIDE_DEFAULT};

/// Spurious interrupt ID returned when no pending interrupt is active.
pub const SPURIOUS_IRQ_ID: u32 = 1023;

/// Interrupt trigger mode for SPIs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TriggerMode {
    /// Active-high level-sensitive interrupt.
    LevelHigh,
    /// Rising-edge-triggered interrupt.
    EdgeRising,
}

/// Platform-independent interrupt controller interface.
pub trait InterruptController {
    /// Initializes the global distributor (`GICD`) and disables all SPIs with default routing.
    fn init_distributor(&self);
    /// Initializes the calling CPU's interrupt interface (`GICC` or `GICR` + `ICC_*_EL1`).
    fn init_cpu_interface(&self);
    /// Enables forwarding of interrupt ID `intid`.
    fn enable_irq(&self, intid: u32);
    /// Disables forwarding of interrupt ID `intid`.
    fn disable_irq(&self, intid: u32);
    /// Sets the priority byte for `intid` (lower value = higher priority).
    fn set_priority(&self, intid: u32, priority: u8);
    /// Configures the trigger mode (level or edge) for `intid` (ignored for SGIs).
    fn set_trigger(&self, intid: u32, mode: TriggerMode);
    /// Routes SPI `intid` to `target` (CPU bitmask on GICv2, `MPIDR_EL1` affinity on GICv3).
    fn set_target_cpu(&self, intid: u32, target: u64);
    /// Acknowledges and returns the highest-priority pending interrupt ID (or [`SPURIOUS_IRQ_ID`]).
    fn acknowledge_irq(&self) -> u32;
    /// Signals end-of-interrupt completion for `intid`.
    fn end_of_irq(&self, intid: u32);
    /// Sends a Software Generated Interrupt (`0..16`) to `target_list` in affinity level `aff1`.
    fn send_sgi(&self, intid: u8, target_list: u16, aff1: u8);
}

/// Version-neutral interrupt controller handle supporting both GICv2 and GICv3.
#[derive(Clone, Copy, Debug)]
pub enum Gic {
    /// MMIO CPU interface.
    V2(GicV2),
    /// System register CPU interface.
    V3(GicV3),
}

impl Gic {
    /// Read the pending private interrupt bits on the current CPU.
    pub fn read_ppi_pending(&self) -> u32 {
        match self {
            Self::V2(g) => g.read_ppi_pending(),
            Self::V3(g) => g.read_ppi_pending(),
        }
    }

    /// Clear an individual pending private interrupt.
    pub fn clear_ppi_pending(&self, intid: u32) {
        match self {
            Self::V2(g) => g.clear_ppi_pending(intid),
            Self::V3(g) => g.clear_ppi_pending(intid),
        }
    }

    /// Acknowledges the highest-priority pending interrupt, returning `(intid, eoi_token)`.
    ///
    /// On GICv2, `eoi_token` retains the SGI source `CPUID` bits `[12:10]` required by
    /// `GICC_EOIR`; on GICv3, `eoi_token` equals `intid`.
    pub fn acknowledge(&self) -> (u32, u32) {
        match self {
            Self::V2(g) => {
                let raw = g.acknowledge_raw();
                (raw & 0x3ff, raw)
            }
            Self::V3(g) => {
                let id = g.acknowledge_irq();
                (id, id)
            }
        }
    }

    /// Signals end-of-interrupt using the raw token returned by [`Self::acknowledge`].
    pub fn end_of_irq_token(&self, token: u32) {
        match self {
            Self::V2(g) => g.end_of_irq_raw(token),
            Self::V3(g) => g.end_of_irq(token),
        }
    }

    /// Sends SGI `intid` (`0..16`) to a specific logical CPU (`target_cpu` on GICv2,
    /// `target_mpidr` affinity routing on GICv3).
    pub fn send_sgi_to(&self, intid: u8, target_cpu: usize, target_mpidr: u64) {
        match self {
            Self::V2(g) => {
                if target_cpu < 8 {
                    g.send_sgi(intid, 1u16 << target_cpu, 0);
                }
            }
            Self::V3(g) => g.send_sgi_mpidr(intid, target_mpidr),
        }
    }
}

impl InterruptController for Gic {
    fn init_distributor(&self) {
        match self {
            Self::V2(g) => g.init_distributor(),
            Self::V3(g) => g.init_distributor(),
        }
    }

    fn init_cpu_interface(&self) {
        match self {
            Self::V2(g) => g.init_cpu_interface(),
            Self::V3(g) => g.init_cpu_interface(),
        }
    }

    fn enable_irq(&self, intid: u32) {
        match self {
            Self::V2(g) => g.enable_irq(intid),
            Self::V3(g) => g.enable_irq(intid),
        }
    }

    fn disable_irq(&self, intid: u32) {
        match self {
            Self::V2(g) => g.disable_irq(intid),
            Self::V3(g) => g.disable_irq(intid),
        }
    }

    fn set_priority(&self, intid: u32, priority: u8) {
        match self {
            Self::V2(g) => g.set_priority(intid, priority),
            Self::V3(g) => g.set_priority(intid, priority),
        }
    }

    fn set_trigger(&self, intid: u32, mode: TriggerMode) {
        match self {
            Self::V2(g) => g.set_trigger(intid, mode),
            Self::V3(g) => g.set_trigger(intid, mode),
        }
    }

    fn set_target_cpu(&self, intid: u32, target: u64) {
        match self {
            Self::V2(g) => g.set_target_cpu(intid, target),
            Self::V3(g) => g.set_target_cpu(intid, target),
        }
    }

    fn acknowledge_irq(&self) -> u32 {
        match self {
            Self::V2(g) => g.acknowledge_irq(),
            Self::V3(g) => g.acknowledge_irq(),
        }
    }

    fn end_of_irq(&self, intid: u32) {
        match self {
            Self::V2(g) => g.end_of_irq(intid),
            Self::V3(g) => g.end_of_irq(intid),
        }
    }

    fn send_sgi(&self, intid: u8, target_list: u16, aff1: u8) {
        match self {
            Self::V2(g) => g.send_sgi(intid, target_list, aff1),
            Self::V3(g) => g.send_sgi(intid, target_list, aff1),
        }
    }
}
