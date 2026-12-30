//! ARM Generic Interrupt Controller drivers: **GICv2** and **GICv3**.
//!
//! - [`GicV2`]: memory-mapped `GICD` + `GICC`.
//! - [`GicV3`]: memory-mapped `GICD` + `GICR` redistributors + ICC system
//!   registers (`icc_sre_el1`, `icc_pmr_el1`, `icc_igrpen1_el1`,
//!   `icc_iar1_el1`, `icc_eoir1_el1`, `icc_sgi1r_el1`).

#![no_std]

use rusnux_asm::{barrier, cputype, io, smp};

// Hyphenated upstream filenames retained without renaming.
#[path = "irq-gic.rs"]
mod v2;
#[path = "irq-gic-v3.rs"]
mod v3;

pub use v2::GicV2;
pub use v3::{icc, GicV3, GICV3_REDIST_STRIDE_DEFAULT};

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
