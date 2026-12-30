//! ARM SMMU v2 (ARM IHI 0062) stage-1 context setup.
//!
//! Global configuration is left as firmware set it (`qcom,skip-init`): the
//! driver claims one stream match group and one context bank. Page size and the
//! context bank window are read from `IDR1`.

use crate::regio::RegisterIo;

// Global register space 0.
const GR0_IDR0: usize = 0x020;
const GR0_IDR1: usize = 0x024;
const GR0_SMR: usize = 0x800;
const GR0_S2CR: usize = 0xC00;
// Global register space 1 (second SMMU page).
const GR1_CBAR: usize = 0x000;
const GR1_CBA2R: usize = 0x800;
// Context bank registers.
const CB_SCTLR: usize = 0x000;
const CB_ACTLR: usize = 0x004;
const CB_TCR2: usize = 0x010;
const CB_TTBR0: usize = 0x020;
const CB_TTBR1: usize = 0x028;
const CB_TCR: usize = 0x030;
const CB_MAIR0: usize = 0x038;
const CB_MAIR1: usize = 0x03C;
const CB_FSR: usize = 0x058;
const CB_FAR: usize = 0x060;
const CB_FSYNR0: usize = 0x068;
const CB_TLBIASID: usize = 0x610;
const CB_TLBSYNC: usize = 0x7F0;
const CB_TLBSTATUS: usize = 0x7F4;

const SMR_VALID: u32 = 1 << 31;
/// `CBAR.TYPE` = stage 1 with stage 2 bypass, write-back non-shareable hint.
const CBAR_S1_BYPASS_S2: u32 = (1 << 16) | (3 << 8) | (0xF << 12);
const CBA2R_VA64: u32 = 1;
/// `TG0` 4 KiB, inner/outer write-back walks, `T0SZ` 25, TTBR1 walks disabled.
const TCR_39BIT_4K: u32 = (64 - 39) | (1 << 8) | (1 << 10) | (3 << 12) | (1 << 23);
/// Index 0 non-cacheable, 1 write-back, 2 device.
const MAIR0: u32 = 0x0004_FF44;
const SCTLR_M: u32 = 1 << 0;
const SCTLR_TRE: u32 = 1 << 1;
const SCTLR_AFE: u32 = 1 << 2;
const SCTLR_CFRE: u32 = 1 << 5;
const SCTLR_CFIE: u32 = 1 << 6;
const SCTLR_ASIDPNE: u32 = 1 << 12;
const FSR_FAULTS: u32 = 0x4000_01FE;

/// Error returned by [`ArmSmmu`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmmuError {
    /// The ID registers are unreadable or describe no usable stage-1 SMMU.
    Unsupported,
    /// The context bank index is not implemented.
    NoContextBank,
    /// No free stream match group, or one already overlaps the stream.
    StreamConflict,
    /// `TLBSTATUS` stayed busy.
    Timeout,
}

/// Reported context fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContextFault {
    /// `SMMU_CBn_FSR`.
    pub status: u32,
    /// Faulting input address.
    pub address: u64,
    /// `SMMU_CBn_FSYNR0`.
    pub syndrome: u32,
}

/// Stream routed to a context bank.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stream {
    /// Stream identifier.
    pub id: u16,
    /// Identifier bits to ignore.
    pub mask: u16,
}

/// One SMMU instance.
pub struct ArmSmmu<IO> {
    io: IO,
    page_size: usize,
    cb_base: usize,
    stream_groups: usize,
    context_banks: usize,
}

impl<IO: RegisterIo> ArmSmmu<IO> {
    /// Reads the SMMU geometry. Performs no writes.
    pub fn probe(io: IO) -> Result<Self, SmmuError> {
        let (idr0, idr1) = (io.read(GR0_IDR0), io.read(GR0_IDR1));
        // S1TS (stage 1) and SMS (stream matching) are both required.
        if idr0 == u32::MAX || idr0 & (1 << 30) == 0 || idr0 & (1 << 27) == 0 {
            return Err(SmmuError::Unsupported);
        }
        let page_size = if idr1 & (1 << 31) != 0 { 0x10000 } else { 0x1000 };
        let pages = 1usize << (((idr1 >> 28) & 0x7) + 1);
        let context_banks = (idr1 & 0xFF) as usize;
        if context_banks == 0 {
            return Err(SmmuError::Unsupported);
        }
        Ok(Self {
            io,
            page_size,
            cb_base: pages * page_size,
            stream_groups: (idr0 & 0xFF) as usize,
            context_banks,
        })
    }

    /// Number of implemented context banks.
    pub const fn context_banks(&self) -> usize {
        self.context_banks
    }

    fn cb(&self, bank: usize) -> usize {
        self.cb_base + bank * self.page_size
    }

    fn write64(&mut self, offset: usize, value: u64) {
        self.io.write(offset, value as u32);
        self.io.write(offset + 4, (value >> 32) as u32);
    }

    /// Picks the group already matching `stream`, else a free one.
    fn stream_group(&self, stream: Stream) -> Result<usize, SmmuError> {
        let mut free = None;
        for group in 0..self.stream_groups {
            let smr = self.io.read(GR0_SMR + group * 4);
            if smr & SMR_VALID == 0 {
                free = free.or(Some(group));
                continue;
            }
            let (id, mask) = (smr as u16, (smr >> 16) as u16 & 0x7FFF);
            if (id ^ stream.id) & !(mask | stream.mask) == 0 {
                return if id == stream.id && mask == stream.mask {
                    Ok(group)
                } else {
                    Err(SmmuError::StreamConflict)
                };
            }
        }
        free.ok_or(SmmuError::StreamConflict)
    }

    /// Programs context bank `bank` with the table at `ttbr0` and routes `stream` to it.
    ///
    /// `actlr` is the implementation-defined value from `qcom,actlr`, if any.
    pub fn attach(
        &mut self,
        bank: usize,
        stream: Stream,
        ttbr0: u64,
        asid: u16,
        actlr: Option<u32>,
    ) -> Result<(), SmmuError> {
        if bank >= self.context_banks {
            return Err(SmmuError::NoContextBank);
        }
        let group = self.stream_group(stream)?;
        let gr1 = self.page_size;
        let cb = self.cb(bank);

        self.io.write(cb + CB_SCTLR, 0);
        self.io.write(gr1 + GR1_CBA2R + bank * 4, CBA2R_VA64);
        self.io.write(gr1 + GR1_CBAR + bank * 4, CBAR_S1_BYPASS_S2);
        // 40-bit output, sign bit of the upstream bus taken from bit 39.
        self.io.write(cb + CB_TCR2, 2 | (7 << 15));
        self.write64(cb + CB_TTBR0, ttbr0 | (u64::from(asid) << 48));
        self.write64(cb + CB_TTBR1, u64::from(asid) << 48);
        self.io.write(cb + CB_TCR, TCR_39BIT_4K);
        self.io.write(cb + CB_MAIR0, MAIR0);
        self.io.write(cb + CB_MAIR1, 0);
        if let Some(value) = actlr {
            self.io.write(cb + CB_ACTLR, value);
        }
        self.io.write(cb + CB_FSR, FSR_FAULTS);
        self.invalidate_asid(bank, asid)?;
        self.io.barrier();
        self.io.write(
            cb + CB_SCTLR,
            SCTLR_M | SCTLR_TRE | SCTLR_AFE | SCTLR_CFRE | SCTLR_CFIE | SCTLR_ASIDPNE,
        );

        // Route the stream last, once the bank translates.
        self.io.write(GR0_S2CR + group * 4, bank as u32);
        self.io.write(
            GR0_SMR + group * 4,
            SMR_VALID | (u32::from(stream.mask) << 16) | u32::from(stream.id),
        );
        Ok(())
    }

    /// Drops the TLB entries of `asid` after a page table change.
    pub fn invalidate_asid(&mut self, bank: usize, asid: u16) -> Result<(), SmmuError> {
        if bank >= self.context_banks {
            return Err(SmmuError::NoContextBank);
        }
        let cb = self.cb(bank);
        self.io.barrier();
        self.io.write(cb + CB_TLBIASID, u32::from(asid));
        self.io.write(cb + CB_TLBSYNC, 0);
        if self.io.poll(cb + CB_TLBSTATUS, 1, 0, 100_000, core::hint::spin_loop) {
            Ok(())
        } else {
            Err(SmmuError::Timeout)
        }
    }

    /// Returns and clears the pending fault of `bank`.
    pub fn take_fault(&mut self, bank: usize) -> Option<ContextFault> {
        if bank >= self.context_banks {
            return None;
        }
        let cb = self.cb(bank);
        let status = self.io.read(cb + CB_FSR);
        if status & FSR_FAULTS == 0 {
            return None;
        }
        let address = u64::from(self.io.read(cb + CB_FAR))
            | (u64::from(self.io.read(cb + CB_FAR + 4)) << 32);
        let syndrome = self.io.read(cb + CB_FSYNR0);
        self.io.write(cb + CB_FSR, status);
        Some(ContextFault {
            status,
            address,
            syndrome,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::regio::FakeIo;

    /// 4 KiB pages, 8 global pages, 8 context banks, 16 stream groups.
    fn smmu() -> FakeIo {
        let mut io = FakeIo::default();
        io.regs.insert(GR0_IDR0, (1 << 30) | (1 << 27) | 16);
        io.regs.insert(GR0_IDR1, (2 << 28) | 8);
        io
    }

    #[test]
    fn geometry_comes_from_idr1() {
        let smmu = ArmSmmu::probe(smmu()).unwrap();
        assert_eq!(smmu.context_banks(), 8);
        assert_eq!(smmu.cb(1), 0x9000);
        assert!(ArmSmmu::probe(FakeIo::default()).is_err());
    }

    #[test]
    fn attach_enables_the_bank_before_routing_the_stream() {
        let mut smmu = ArmSmmu::probe(smmu()).unwrap();
        let stream = Stream { id: 0, mask: 1 };
        smmu.attach(0, stream, 0x8000_0000, 1, Some(0x303)).unwrap();
        let writes: std::vec::Vec<usize> = smmu.io.log.iter().map(|w| w.0).collect();
        let sctlr = writes.iter().rposition(|&r| r == 0x8000 + CB_SCTLR).unwrap();
        let smr = writes.iter().position(|&r| r == GR0_SMR).unwrap();
        assert!(sctlr < smr);
        assert_eq!(smmu.io.read(GR0_SMR), SMR_VALID | (1 << 16));
        assert_eq!(smmu.io.read(0x8000 + CB_TTBR0 + 4), 1 << 16);
    }

    #[test]
    fn overlapping_stream_is_refused() {
        let mut io = smmu();
        io.regs.insert(GR0_SMR, SMR_VALID | (0x3FF << 16));
        let mut smmu = ArmSmmu::probe(io).unwrap();
        let stream = Stream { id: 0, mask: 1 };
        assert_eq!(
            smmu.attach(0, stream, 0x1000, 1, None),
            Err(SmmuError::StreamConflict)
        );
        assert!(smmu.io.log.is_empty());
    }
}
