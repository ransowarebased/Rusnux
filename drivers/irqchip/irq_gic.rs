//! ARM GICv2 distributor and memory-mapped CPU interface.
use super::{InterruptController, TriggerMode};
use crate::io::{mmio_read32, mmio_write32};
use crate::{barrier, io};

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
        barrier::dsb_sy();
    }

    /// Reads the raw `GICC_IAR` register, retaining SGI source `CPUID` bits `[12:10]`.
    pub fn acknowledge_raw(&self) -> u32 {
        // SAFETY: Assumes `gicc_base` is a valid, device-mapped GICv2 CPU Interface.
        unsafe { mmio_read32(self.gicc_base + gicv2_reg::GICC_IAR) }
    }

    /// Writes the raw `GICC_IAR` token back to `GICC_EOIR` (preserving SGI source `CPUID`).
    pub fn end_of_irq_raw(&self, raw: u32) {
        // SAFETY: Assumes `gicc_base` is a valid, device-mapped GICv2 CPU Interface.
        unsafe { mmio_write32(self.gicc_base + gicv2_reg::GICC_EOIR, raw) };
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
            barrier::dsb_sy();
        }
    }

    fn init_cpu_interface(&self) {
        for i in 0..32u32 {
            self.set_priority(i, 0xA0);
        }
        // SAFETY: Assumes `gicd_base` and `gicc_base` are valid, device-mapped GICv2
        // frames accessible at the current EL.
        unsafe {
            // Quiesce stale PPIs (16..31) before enabling SGIs (0..15).
            mmio_write32(self.gicd_base + gicv2_reg::GICD_ICENABLER, 0xFFFF_0000);
            mmio_write32(self.gicd_base + gicv2_reg::GICD_ISENABLER, 0x0000_FFFF);
            mmio_write32(self.gicc_base + gicv2_reg::GICC_PMR, 0xFF);
            mmio_write32(self.gicc_base + gicv2_reg::GICC_CTLR, 1);
        }
        barrier::dsb_sy();
        barrier::isb();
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
        unsafe { io::mmio_write8(addr, priority) };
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
        unsafe { io::mmio_write8(addr, target_mask as u8) };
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
        barrier::dsb_ishst();
        // SAFETY: Assumes `gicd_base` is a valid, device-mapped GICv2 Distributor.
        unsafe { mmio_write32(self.gicd_base + gicv2_reg::GICD_SGIR, val) };
    }
}
