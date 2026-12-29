//! ARM Generic Interrupt Controller drivers: **GICv2** and **GICv3**.
//!
//! - [`GicV2`]: memory-mapped `GICD` + `GICC`.
//! - [`GicV3`]: memory-mapped `GICD` + `GICR` redistributors + ICC system
//!   registers (`icc_sre_el1`, `icc_pmr_el1`, `icc_igrpen1_el1`,
//!   `icc_iar1_el1`, `icc_eoir1_el1`, `icc_sgi1r_el1`).

use core::arch::asm;

use crate::sysregs::{self, mmio_read32, mmio_write32, mmio_write64};

/// Spurious interrupt ID returned when no pending interrupt is active.
pub const SPURIOUS_IRQ_ID: u32 = 1023;
/// Default redistributor stride for GICv3 (128 KiB per PE: RD_base + SGI_base).
pub const GICV3_REDIST_STRIDE_DEFAULT: usize = 0x2_0000;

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

// ===========================================================================
// GICv2
// ===========================================================================

mod gicv2_reg {
    pub(super) const GICD_CTLR: usize = 0x0000;
    pub(super) const GICD_TYPER: usize = 0x0004;
    pub(super) const GICD_ISENABLER: usize = 0x0100;
    pub(super) const GICD_ICENABLER: usize = 0x0180;
    pub(super) const GICD_ISPENDR0: usize = 0x0200;
    pub(super) const GICD_ICPENDR0: usize = 0x0280;
    pub(super) const GICD_IPRIORITYR: usize = 0x0400;
    pub(super) const GICD_ITARGETSR: usize = 0x0800;
    pub(super) const GICD_ICFGR: usize = 0x0C00;
    pub(super) const GICD_SGIR: usize = 0x0F00;

    pub(super) const GICC_CTLR: usize = 0x0000;
    pub(super) const GICC_PMR: usize = 0x0004;
    pub(super) const GICC_IAR: usize = 0x000C;
    pub(super) const GICC_EOIR: usize = 0x0010;
}

/// ARM GICv2 controller (`GICD` + `GICC` MMIO).
#[derive(Clone, Copy, Debug)]
pub struct GicV2 {
    /// Physical/identity-mapped base address of the GICv2 Distributor (`GICD`).
    pub gicd_base: usize,
    /// Physical/identity-mapped base address of the GICv2 CPU Interface (`GICC`).
    pub gicc_base: usize,
}

impl GicV2 {
    /// Creates a new GICv2 handle for the given `GICD` and `GICC` MMIO base addresses.
    ///
    /// # Safety
    /// `gicd_base` and `gicc_base` must be valid, properly aligned, device-mapped
    /// MMIO base addresses for the active GICv2 Distributor and CPU Interface,
    /// accessible at the exception level where methods on this handle are called.
    pub const unsafe fn new(gicd_base: usize, gicc_base: usize) -> Self {
        Self {
            gicd_base,
            gicc_base,
        }
    }

    /// Number of supported interrupt lines reported by `GICD_TYPER`.
    pub fn max_irqs(&self) -> u32 {
        // SAFETY: Assumes `gicd_base` points to a valid, device-mapped, 4-byte-aligned GICv2 Distributor.
        let typer = unsafe { mmio_read32(self.gicd_base + gicv2_reg::GICD_TYPER) };
        ((typer & 0x1f) + 1) * 32
    }

    /// Reads the calling PE's banked SGI/PPI pending bitmask (`GICD_ISPENDR0`).
    pub fn read_ppi_pending(&self) -> u32 {
        // SAFETY: `GICD_ISPENDR0` is banked per PE in GICv2; assumes `gicd_base` is valid.
        unsafe { mmio_read32(self.gicd_base + gicv2_reg::GICD_ISPENDR0) }
    }

    /// Clears a pending SGI/PPI (`0..32`) via `GICD_ICPENDR0` (no-op for `intid >= 32`).
    pub fn clear_ppi_pending(&self, intid: u32) {
        if intid >= 32 {
            return;
        }
        // SAFETY: `GICD_ICPENDR0` is banked per PE in GICv2; assumes `gicd_base` is valid.
        unsafe { mmio_write32(self.gicd_base + gicv2_reg::GICD_ICPENDR0, 1u32 << intid) };
        sysregs::dsb_sy();
    }
}

impl InterruptController for GicV2 {
    fn init_distributor(&self) {
        // SAFETY: Assumes `gicd_base` points to a valid, device-mapped GICv2 Distributor
        // and caller performs distributor initialization exclusively at EL1.
        unsafe {
            // Disable distributor during configuration.
            mmio_write32(self.gicd_base + gicv2_reg::GICD_CTLR, 0);

            let max_irqs = self.max_irqs();
            // Disable all SPIs and set default priority 0xA0 targeting CPU0.
            let mut intid = 32u32;
            while intid < max_irqs {
                mmio_write32(
                    self.gicd_base + gicv2_reg::GICD_ICENABLER + ((intid / 32) as usize) * 4,
                    0xFFFF_FFFF,
                );
                intid += 32;
            }
            for i in 32..max_irqs {
                self.set_priority(i, 0xA0);
                self.set_target_cpu(i, 0x01);
            }

            // Enable Group 0/1 forwarding.
            mmio_write32(self.gicd_base + gicv2_reg::GICD_CTLR, 1);
            sysregs::dsb_sy();
        }
    }

    fn init_cpu_interface(&self) {
        for i in 0..32u32 {
            self.set_priority(i, 0xA0);
        }
        // SAFETY: Assumes `gicd_base` and `gicc_base` are valid, device-mapped GICv2
        // frames accessible at the current EL.
        unsafe {
            // Enable SGIs (0..15) and set default PPI/SGI priority.
            mmio_write32(self.gicd_base + gicv2_reg::GICD_ISENABLER, 0x0000_FFFF);
            mmio_write32(self.gicc_base + gicv2_reg::GICC_PMR, 0xFF);
            mmio_write32(self.gicc_base + gicv2_reg::GICC_CTLR, 1);
        }
        sysregs::dsb_sy();
        sysregs::isb();
    }

    fn enable_irq(&self, intid: u32) {
        let reg = self.gicd_base + gicv2_reg::GICD_ISENABLER + ((intid / 32) as usize) * 4;
        // SAFETY: Assumes `gicd_base` is a valid GICv2 Distributor and `intid` is in range.
        unsafe { mmio_write32(reg, 1u32 << (intid % 32)) };
    }

    fn disable_irq(&self, intid: u32) {
        let reg = self.gicd_base + gicv2_reg::GICD_ICENABLER + ((intid / 32) as usize) * 4;
        // SAFETY: Assumes `gicd_base` is a valid GICv2 Distributor and `intid` is in range.
        unsafe { mmio_write32(reg, 1u32 << (intid % 32)) };
    }

    fn set_priority(&self, intid: u32, priority: u8) {
        let addr = self.gicd_base + gicv2_reg::GICD_IPRIORITYR + intid as usize;
        // SAFETY: `GICD_IPRIORITYR` supports byte-wide accesses; assumes `gicd_base` is valid and `intid` is in range.
        unsafe { sysregs::mmio_write8(addr, priority) };
    }

    fn set_trigger(&self, intid: u32, mode: TriggerMode) {
        if intid < 16 {
            return; // SGIs are fixed edge-triggered.
        }
        let reg = self.gicd_base + gicv2_reg::GICD_ICFGR + ((intid / 16) as usize) * 4;
        let shift = ((intid % 16) * 2) + 1;
        // SAFETY: Assumes `gicd_base` is a valid GICv2 Distributor and `intid` is in range.
        unsafe {
            let mut val = mmio_read32(reg);
            match mode {
                TriggerMode::LevelHigh => val &= !(1 << shift),
                TriggerMode::EdgeRising => val |= 1 << shift,
            }
            mmio_write32(reg, val);
        }
    }

    fn set_target_cpu(&self, intid: u32, target_mask: u64) {
        if intid < 32 {
            return; // SGI/PPI targets are banked per CPU.
        }
        let addr = self.gicd_base + gicv2_reg::GICD_ITARGETSR + intid as usize;
        // SAFETY: `GICD_ITARGETSR` supports byte-wide accesses for SPIs; assumes `gicd_base` is valid.
        unsafe { sysregs::mmio_write8(addr, target_mask as u8) };
    }

    fn acknowledge_irq(&self) -> u32 {
        // SAFETY: Assumes `gicc_base` is a valid, device-mapped GICv2 CPU Interface.
        unsafe { mmio_read32(self.gicc_base + gicv2_reg::GICC_IAR) & 0x3ff }
    }

    fn end_of_irq(&self, intid: u32) {
        // SAFETY: Assumes `gicc_base` is a valid, device-mapped GICv2 CPU Interface.
        unsafe { mmio_write32(self.gicc_base + gicv2_reg::GICC_EOIR, intid) };
    }

    fn send_sgi(&self, intid: u8, target_list: u16, _aff1: u8) {
        let val = ((u32::from(target_list) & 0xff) << 16) | (u32::from(intid) & 0x0f);
        // SAFETY: Assumes `gicd_base` is a valid, device-mapped GICv2 Distributor.
        unsafe { mmio_write32(self.gicd_base + gicv2_reg::GICD_SGIR, val) };
    }
}

// ===========================================================================
// GICv3
// ===========================================================================

mod gicv3_reg {
    pub(super) const GICD_CTLR: usize = 0x0000;
    pub(super) const GICD_TYPER: usize = 0x0004;
    pub(super) const GICD_IGROUPR: usize = 0x0080;
    pub(super) const GICD_ISENABLER: usize = 0x0100;
    pub(super) const GICD_ICENABLER: usize = 0x0180;
    pub(super) const GICD_IPRIORITYR: usize = 0x0400;
    pub(super) const GICD_ICFGR: usize = 0x0C00;
    pub(super) const GICD_IROUTER: usize = 0x6000;

    pub(super) const GICD_CTLR_ARE_NS: u32 = 1 << 4;
    pub(super) const GICD_CTLR_ENABLE_GRP1_NS: u32 = 1 << 1;
    pub(super) const GICD_CTLR_RWP: u32 = 1 << 31;

    // Redistributor RD_base offsets
    pub(super) const GICR_TYPER: usize = 0x0008;
    pub(super) const GICR_WAKER: usize = 0x0014;
    pub(super) const GICR_WAKER_PROCESSOR_SLEEP: u32 = 1 << 1;
    pub(super) const GICR_WAKER_CHILDREN_ASLEEP: u32 = 1 << 2;

    // Redistributor SGI_base frame (+64 KiB from RD_base)
    pub(super) const GICR_SGI_OFFSET: usize = 0x1_0000;
    pub(super) const GICR_IGROUPR0: usize = GICR_SGI_OFFSET + 0x0080;
    pub(super) const GICR_ISENABLER0: usize = GICR_SGI_OFFSET + 0x0100;
    pub(super) const GICR_ICENABLER0: usize = GICR_SGI_OFFSET + 0x0180;
    pub(super) const GICR_ISPENDR0: usize = GICR_SGI_OFFSET + 0x0200;
    pub(super) const GICR_ICPENDR0: usize = GICR_SGI_OFFSET + 0x0280;
    pub(super) const GICR_IPRIORITYR: usize = GICR_SGI_OFFSET + 0x0400;
    pub(super) const GICR_ICFGR1: usize = GICR_SGI_OFFSET + 0x0C04;
}

/// GICv3 CPU Interface system register helpers (`ICC_*_EL1`).
pub mod icc {
    use super::*;

    /// Reads `ICC_SRE_EL1` (System Register Enable).
    #[inline(always)]
    pub fn read_sre_el1() -> u64 {
        let v: u64;
        // SAFETY: Assumes caller runs at EL1+ on a PE implementing GICv3 system registers.
        unsafe { asm!("mrs {}, icc_sre_el1", out(reg) v, options(nomem, nostack, preserves_flags)) };
        v
    }

    /// Writes `ICC_SRE_EL1` and issues an `isb`.
    #[inline(always)]
    pub fn write_sre_el1(v: u64) {
        // SAFETY: Assumes caller runs at EL1+ with permission to write `ICC_SRE_EL1`.
        unsafe { asm!("msr icc_sre_el1, {}", in(reg) v, options(nostack, preserves_flags)) };
        sysregs::isb();
    }

    /// Writes `ICC_PMR_EL1` (Interrupt Priority Mask Register).
    #[inline(always)]
    pub fn write_pmr_el1(v: u64) {
        // SAFETY: Assumes caller runs at EL1+ with `ICC_SRE_EL1.SRE = 1`.
        unsafe { asm!("msr icc_pmr_el1, {}", in(reg) v, options(nostack, preserves_flags)) };
    }

    /// Writes `ICC_BPR1_EL1` (Group 1 Binary Point Register).
    #[inline(always)]
    pub fn write_bpr1_el1(v: u64) {
        // SAFETY: Assumes caller runs at EL1+ with `ICC_SRE_EL1.SRE = 1`.
        unsafe { asm!("msr icc_bpr1_el1, {}", in(reg) v, options(nostack, preserves_flags)) };
    }

    /// Writes `ICC_CTLR_EL1` (Interrupt Controller Control Register) and issues an `isb`.
    #[inline(always)]
    pub fn write_ctlr_el1(v: u64) {
        // SAFETY: Assumes caller runs at EL1+ with `ICC_SRE_EL1.SRE = 1`.
        unsafe { asm!("msr icc_ctlr_el1, {}", in(reg) v, options(nostack, preserves_flags)) };
        sysregs::isb();
    }

    /// Writes `ICC_IGRPEN1_EL1` (Group 1 Interrupt Enable Register) and issues an `isb`.
    #[inline(always)]
    pub fn write_igrpen1_el1(v: u64) {
        // SAFETY: Assumes caller runs at EL1+ with `ICC_SRE_EL1.SRE = 1`.
        unsafe { asm!("msr icc_igrpen1_el1, {}", in(reg) v, options(nostack, preserves_flags)) };
        sysregs::isb();
    }

    /// Reads `ICC_IAR1_EL1` (Group 1 Interrupt Acknowledge Register).
    #[inline(always)]
    pub fn read_iar1_el1() -> u64 {
        let v: u64;
        // SAFETY: Assumes caller runs at EL1+ with `ICC_SRE_EL1.SRE = 1`.
        unsafe { asm!("mrs {}, icc_iar1_el1", out(reg) v, options(nomem, nostack, preserves_flags)) };
        v
    }

    /// Writes `ICC_EOIR1_EL1` (Group 1 End of Interrupt Register) and issues an `isb`.
    #[inline(always)]
    pub fn write_eoir1_el1(v: u64) {
        // SAFETY: Assumes caller runs at EL1+ with `ICC_SRE_EL1.SRE = 1`.
        unsafe { asm!("msr icc_eoir1_el1, {}", in(reg) v, options(nostack, preserves_flags)) };
        sysregs::isb();
    }

    /// Writes `ICC_SGI1R_EL1` (Group 1 SGI Generation Register) and issues an `isb`.
    #[inline(always)]
    pub fn write_sgi1r_el1(v: u64) {
        // SAFETY: Assumes caller runs at EL1+ with `ICC_SRE_EL1.SRE = 1`.
        unsafe { asm!("msr icc_sgi1r_el1, {}", in(reg) v, options(nostack, preserves_flags)) };
        sysregs::isb();
    }
}

/// ARM GICv3 controller (`GICD` + `GICR` redistributors + `ICC_*_EL1` sysregs).
#[derive(Clone, Copy, Debug)]
pub struct GicV3 {
    /// Physical/identity-mapped base address of the GICv3 Distributor (`GICD`).
    pub gicd_base: usize,
    /// Physical/identity-mapped base address of the first GICv3 Redistributor frame (`GICR`).
    pub gicr_base: usize,
    /// Stride in bytes between consecutive per-PE `GICR` frames.
    pub gicr_stride: usize,
}

impl GicV3 {
    /// Creates a new GICv3 handle using [`GICV3_REDIST_STRIDE_DEFAULT`] (128 KiB).
    ///
    /// # Safety
    /// `gicd_base` and `gicr_base` must be valid, properly aligned, device-mapped
    /// MMIO base addresses for the active GICv3 Distributor and first Redistributor
    /// frame (with consecutive frames spaced by [`GICV3_REDIST_STRIDE_DEFAULT`]),
    /// accessible at the exception level where methods on this handle are called.
    pub const unsafe fn new(gicd_base: usize, gicr_base: usize) -> Self {
        Self {
            gicd_base,
            gicr_base,
            gicr_stride: GICV3_REDIST_STRIDE_DEFAULT,
        }
    }

    /// Creates a new GICv3 handle with an explicit per-PE redistributor frame `gicr_stride`.
    ///
    /// # Safety
    /// `gicd_base` and `gicr_base` must be valid, properly aligned, device-mapped
    /// MMIO base addresses for the active GICv3 Distributor and Redistributor
    /// region, and `gicr_stride` must match the hardware spacing between per-PE
    /// `GICR` frames.
    pub const unsafe fn with_stride(gicd_base: usize, gicr_base: usize, gicr_stride: usize) -> Self {
        Self {
            gicd_base,
            gicr_base,
            gicr_stride,
        }
    }

    /// Number of supported SPI lines reported by `GICD_TYPER`.
    pub fn max_irqs(&self) -> u32 {
        // SAFETY: Assumes `gicd_base` points to a valid, device-mapped, 4-byte-aligned GICv3 Distributor.
        let typer = unsafe { mmio_read32(self.gicd_base + gicv3_reg::GICD_TYPER) };
        ((typer & 0x1f) + 1) * 32
    }

    /// Reads the calling PE's SGI/PPI pending bitmask (`GICR_ISPENDR0`).
    pub fn read_ppi_pending(&self) -> u32 {
        let rbase = self.current_redist_base();
        // SAFETY: Assumes `rbase` is a valid, device-mapped `GICR` frame for the calling PE.
        unsafe { mmio_read32(rbase + gicv3_reg::GICR_ISPENDR0) }
    }

    /// Clears a pending SGI/PPI (`0..32`) via `GICR_ICPENDR0` (no-op for `intid >= 32`).
    pub fn clear_ppi_pending(&self, intid: u32) {
        if intid >= 32 {
            return;
        }
        let rbase = self.current_redist_base();
        // SAFETY: Assumes `rbase` is a valid, device-mapped `GICR` frame for the calling PE.
        unsafe { mmio_write32(rbase + gicv3_reg::GICR_ICPENDR0, 1u32 << intid) };
        sysregs::dsb_sy();
    }

    fn wait_rwp(&self) {
        let mut spins = 0u32;
        // SAFETY: Assumes `gicd_base` points to a valid, device-mapped GICv3 Distributor.
        while unsafe { mmio_read32(self.gicd_base + gicv3_reg::GICD_CTLR) }
            & gicv3_reg::GICD_CTLR_RWP
            != 0
        {
            spins = spins.wrapping_add(1);
            if spins > 1_000_000 {
                break;
            }
            core::hint::spin_loop();
        }
    }

    /// Locates the `GICR` frame matching the calling CPU's `MPIDR_EL1` affinity.
    pub fn current_redist_base(&self) -> usize {
        let mpidr = sysregs::read_mpidr_el1();
        let aff = ((mpidr >> 32) & 0xff) << 24 | (mpidr & 0x00ff_ffff);
        let mut base = self.gicr_base;
        for _ in 0..crate::smp::MAX_CPUS {
            // SAFETY: Assumes `gicr_base` spans valid `GICR` frames separated by `gicr_stride`,
            // stopping at the `Last` bit (bit 4) or `MAX_CPUS`.
            let typer = unsafe { sysregs::mmio_read64(base + gicv3_reg::GICR_TYPER) };
            let r_aff = typer >> 32;
            if r_aff == aff {
                return base;
            }
            // Bit 4 = Last redistributor in this region.
            if (typer & (1 << 4)) != 0 {
                break;
            }
            base += self.gicr_stride;
        }
        // Fallback to base redistributor if affinity wasn't matched.
        self.gicr_base
    }

    fn wake_redistributor(&self, rbase: usize) {
        // SAFETY: Assumes `rbase` is a valid, device-mapped GICv3 Redistributor RD_base frame.
        unsafe {
            let mut waker = mmio_read32(rbase + gicv3_reg::GICR_WAKER);
            waker &= !gicv3_reg::GICR_WAKER_PROCESSOR_SLEEP;
            mmio_write32(rbase + gicv3_reg::GICR_WAKER, waker);
            let mut spins = 0u32;
            while mmio_read32(rbase + gicv3_reg::GICR_WAKER)
                & gicv3_reg::GICR_WAKER_CHILDREN_ASLEEP
                != 0
            {
                spins = spins.wrapping_add(1);
                if spins > 1_000_000 {
                    break;
                }
                core::hint::spin_loop();
            }
        }
    }
}

impl InterruptController for GicV3 {
    fn init_distributor(&self) {
        // SAFETY: Assumes `gicd_base` is a valid, device-mapped GICv3 Distributor and
        // caller performs distributor initialization exclusively at EL1.
        unsafe {
            mmio_write32(self.gicd_base + gicv3_reg::GICD_CTLR, 0);
            self.wait_rwp();

            // Enable affinity routing (ARE_NS) before configuring SPIs.
            mmio_write32(
                self.gicd_base + gicv3_reg::GICD_CTLR,
                gicv3_reg::GICD_CTLR_ARE_NS,
            );
            sysregs::dsb_sy();

            let max_irqs = self.max_irqs();
            let mut reg_idx = 1usize;
            while reg_idx * 32 < max_irqs as usize {
                // Non-secure Group 1 for all SPIs.
                mmio_write32(
                    self.gicd_base + gicv3_reg::GICD_IGROUPR + reg_idx * 4,
                    0xFFFF_FFFF,
                );
                mmio_write32(
                    self.gicd_base + gicv3_reg::GICD_ICENABLER + reg_idx * 4,
                    0xFFFF_FFFF,
                );
                reg_idx += 1;
            }

            let boot_mpidr = sysregs::read_mpidr_el1() & 0xFF_00FF_FFFF;
            for i in 32..max_irqs {
                self.set_priority(i, 0xA0);
                self.set_target_cpu(i, boot_mpidr);
            }

            self.wait_rwp();
            mmio_write32(
                self.gicd_base + gicv3_reg::GICD_CTLR,
                gicv3_reg::GICD_CTLR_ARE_NS | gicv3_reg::GICD_CTLR_ENABLE_GRP1_NS,
            );
        }
        sysregs::dsb_sy();
        sysregs::isb();
    }

    fn init_cpu_interface(&self) {
        let rbase = self.current_redist_base();
        self.wake_redistributor(rbase);

        // SAFETY: Assumes `rbase` is a valid, device-mapped GICv3 Redistributor frame
        // belonging to the calling PE.
        unsafe {
            // Firmware can leave level-triggered PPIs enabled. Quiesce
            // them before unmasking IRQs, then enable only owned sources.
            mmio_write32(rbase + gicv3_reg::GICR_ICENABLER0, 0xFFFF_0000);
            sysregs::dsb_sy();
            // Put all SGIs/PPIs in Non-secure Group 1.
            mmio_write32(rbase + gicv3_reg::GICR_IGROUPR0, 0xFFFF_FFFF);
            for i in 0..32u32 {
                sysregs::mmio_write8(rbase + gicv3_reg::GICR_IPRIORITYR + i as usize, 0xA0);
            }
            // Enable SGIs (0..15).
            mmio_write32(rbase + gicv3_reg::GICR_ISENABLER0, 0x0000_FFFF);
        }
        sysregs::dsb_sy();

        // Enable system-register interface for EL1.
        let sre = icc::read_sre_el1() | 1;
        icc::write_sre_el1(sre);
        icc::write_pmr_el1(0xFF);
        icc::write_bpr1_el1(0);
        icc::write_ctlr_el1(0);
        icc::write_igrpen1_el1(1);
        sysregs::dsb_sy();
        sysregs::isb();
    }

    fn enable_irq(&self, intid: u32) {
        if intid < 32 {
            let rbase = self.current_redist_base();
            // SAFETY: Assumes `rbase` is a valid `GICR` frame for the calling PE.
            unsafe { mmio_write32(rbase + gicv3_reg::GICR_ISENABLER0, 1u32 << intid) };
        } else {
            let reg = self.gicd_base + gicv3_reg::GICD_ISENABLER + ((intid / 32) as usize) * 4;
            // SAFETY: Assumes `gicd_base` is a valid GICv3 Distributor and `intid` is in range.
            unsafe { mmio_write32(reg, 1u32 << (intid % 32)) };
        }
    }

    fn disable_irq(&self, intid: u32) {
        if intid < 32 {
            let rbase = self.current_redist_base();
            // SAFETY: Assumes `rbase` is a valid `GICR` frame for the calling PE.
            unsafe { mmio_write32(rbase + gicv3_reg::GICR_ICENABLER0, 1u32 << intid) };
        } else {
            let reg = self.gicd_base + gicv3_reg::GICD_ICENABLER + ((intid / 32) as usize) * 4;
            // SAFETY: Assumes `gicd_base` is a valid GICv3 Distributor and `intid` is in range.
            unsafe { mmio_write32(reg, 1u32 << (intid % 32)) };
        }
    }

    fn set_priority(&self, intid: u32, priority: u8) {
        if intid < 32 {
            let rbase = self.current_redist_base();
            // SAFETY: `GICR_IPRIORITYR` supports byte-wide accesses; assumes `rbase` is valid.
            unsafe {
                sysregs::mmio_write8(rbase + gicv3_reg::GICR_IPRIORITYR + intid as usize, priority)
            };
        } else {
            let addr = self.gicd_base + gicv3_reg::GICD_IPRIORITYR + intid as usize;
            // SAFETY: `GICD_IPRIORITYR` supports byte-wide accesses; assumes `gicd_base` is valid.
            unsafe { sysregs::mmio_write8(addr, priority) };
        }
    }

    fn set_trigger(&self, intid: u32, mode: TriggerMode) {
        if intid < 16 {
            return;
        }
        let reg = if intid < 32 {
            self.current_redist_base() + gicv3_reg::GICR_ICFGR1
        } else {
            self.gicd_base + gicv3_reg::GICD_ICFGR + ((intid / 16) as usize) * 4
        };
        let shift = ((intid % 16) * 2) + 1;
        // SAFETY: Assumes `reg` points to a valid `GICR_ICFGR1` or `GICD_ICFGR` register.
        unsafe {
            let mut val = mmio_read32(reg);
            match mode {
                TriggerMode::LevelHigh => val &= !(1 << shift),
                TriggerMode::EdgeRising => val |= 1 << shift,
            }
            mmio_write32(reg, val);
        }
    }

    fn set_target_cpu(&self, intid: u32, mpidr: u64) {
        if intid < 32 {
            return;
        }
        let aff = ((mpidr >> 32) & 0xff) << 32 | (mpidr & 0x00ff_ffff);
        let reg = self.gicd_base + gicv3_reg::GICD_IROUTER + (intid as usize) * 8;
        // SAFETY: `GICD_IROUTER` entries are 64-bit aligned; assumes `gicd_base` is valid and `intid` is in range.
        unsafe { mmio_write64(reg, aff) };
    }

    fn acknowledge_irq(&self) -> u32 {
        (icc::read_iar1_el1() & 0x00ff_ffff) as u32
    }

    fn end_of_irq(&self, intid: u32) {
        icc::write_eoir1_el1(u64::from(intid));
        sysregs::isb();
    }

    fn send_sgi(&self, intid: u8, target_list: u16, aff1: u8) {
        let sgi = (u64::from(aff1) << 16)
            | ((u64::from(intid) & 0x0f) << 24)
            | u64::from(target_list);
        icc::write_sgi1r_el1(sgi);
    }
}
