//! Qualcomm SPMI PMIC Arbiter v5 register layer for PM6125 / PMI632 access.

use core::ptr::{read_volatile, write_volatile};

use crate::BusError;

/// Verified SPMI PMIC Arbiter core base from SM6125 / `ginkgo` stock DTB index 8
/// (`spmi@1c40000`, SPI 183; `pm6125` sid 0/1, `pmi632` sid 2/3).
pub const SM6125_SPMI_CORE_PLACEHOLDER: usize = 0x01C4_0000;
/// Verified SPMI PMIC Arbiter owner channels MMIO base from SM6125 / `ginkgo` DTB index 8.
pub const SM6125_SPMI_CHNLS_BASE: usize = 0x01E0_0000;
/// Verified SPMI PMIC Arbiter observer channels MMIO base from SM6125 / `ginkgo` DTB index 8.
pub const SM6125_SPMI_OBSRVR_BASE: usize = 0x03E0_0000;
/// Verified SPMI PMIC Arbiter interrupt controller MMIO base from SM6125 / `ginkgo` DTB index 8.
pub const SM6125_SPMI_INTR_BASE: usize = 0x03F0_0000;
/// Verified SPMI PMIC Arbiter configuration MMIO base from SM6125 / `ginkgo` DTB index 8.
pub const SM6125_SPMI_CNFG_PLACEHOLDER: usize = 0x01C0_A000;

// SPMI Arbiter v5 command opcodes (bits 31:27 of CMD register).
const SPMI_CMD_EXT_WRITEL: u32 = 0 << 27;
const SPMI_CMD_EXT_READL: u32 = 1 << 27;

// Arbiter channel register offsets relative to per-APID channel base (TODO(re): verify on SM6125).
const PMIC_ARB_CMD: usize = 0x00;
const PMIC_ARB_STATUS: usize = 0x08;
const PMIC_ARB_WDATA0: usize = 0x10;
const PMIC_ARB_RDATA0: usize = 0x18;

const SPMI_STATUS_DONE: u32 = 1 << 0;
const SPMI_STATUS_FAILURE: u32 = 1 << 1;
const SPMI_STATUS_DENIED: u32 = 1 << 2;
const SPMI_STATUS_DROPPED: u32 = 1 << 3;

const POLL_ITERS: u32 = 100_000;

/// Mapping descriptor tying an SPMI peripheral (`sid`, `ppid`) to an arbiter APID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpmiChannelDesc {
    /// SPMI slave identifier.
    pub sid: u8,
    /// Peripheral identifier (`(sid << 8) | (addr >> 8)`).
    pub ppid: u16,
    /// Assigned arbiter peripheral identifier (APID).
    pub apid: u16,
}

/// Typed SPMI PMIC Arbiter layout profile (keeps generic SPMI logic SoC-agnostic).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpmiArbProfile {
    /// Byte stride between consecutive owner channel register blocks.
    pub owner_channel_stride: usize,
    /// Byte stride between consecutive observer APID register blocks.
    pub observer_apid_stride: usize,
    /// Bit shift applied to the execution environment (`ee`) index in the observer window.
    pub observer_ee_shift: u32,
}

impl SpmiArbProfile {
    /// Verified Qualcomm SPMI PMIC Arbiter v5 layout extracted from SM6125 / `ginkgo`
    /// `work/stock_boot/Image` (`Documentation/re-ida-findings.md`).
    pub const fn v5_qcom() -> Self {
        Self {
            owner_channel_stride: 0x10000, // lsl #16
            observer_apid_stride: 0x80,
            observer_ee_shift: 16,
        }
    }

    /// Map `(sid, addr)` to APID using the hardware `cnfg` PPID->APID lookup table:
    /// `table[(sid << 8) | ((addr >> 8) & 0xff)] & 0x7fff`.
    pub fn ppid_to_apid(table: &[u16], sid: u8, addr: u16) -> Option<u16> {
        let idx = ((sid as usize) << 8) | (((addr >> 8) & 0xFF) as usize);
        table.get(idx).map(|&v| v & 0x7FFF)
    }

    /// Computes the byte offset of the owner channel block for `apid`.
    pub const fn owner_offset(self, apid: u16) -> usize {
        (apid as usize) * self.owner_channel_stride
    }

    /// Computes the byte offset of the observer channel block for execution environment `ee` and `apid`.
    pub const fn observer_offset(self, ee: u8, apid: u16) -> usize {
        ((ee as usize) << self.observer_ee_shift) + (apid as usize) * self.observer_apid_stride
    }
}

/// Qualcomm SPMI PMIC Arbiter v5 register-access driver.
///
/// Callers must ensure the configured `chnls_base`, `obsrvr_base`, and `cnfg_base`
/// refer to mapped, 4-byte-aligned SPMI arbiter MMIO windows and that any `apid`
/// passed to read/write methods falls within those windows.
pub struct QcomSpmiArb {
    chnls_base: usize,
    obsrvr_base: usize,
    cnfg_base: usize,
    ee: u8,
    profile: SpmiArbProfile,
}

impl QcomSpmiArb {
    /// Creates an SPMI arbiter driver targeting execution environment `0`.
    ///
    /// # Safety
    ///
    /// The caller must ensure that `chnls_base`, `obsrvr_base`, and `cnfg_base` refer to
    /// valid, mapped, 4-byte-aligned SPMI PMIC Arbiter MMIO windows matching `profile`,
    /// that every `apid` subsequently accessed lies within those mapped windows, and that
    /// channel accesses are exclusive or externally synchronized.
    pub const unsafe fn new(
        chnls_base: usize,
        obsrvr_base: usize,
        cnfg_base: usize,
        profile: SpmiArbProfile,
    ) -> Self {
        Self {
            chnls_base,
            obsrvr_base,
            cnfg_base,
            ee: 0,
            profile,
        }
    }

    /// Creates an SPMI arbiter driver targeting execution environment `ee`.
    ///
    /// # Safety
    ///
    /// The caller must satisfy all safety requirements of [`Self::new`] for the given
    /// bases, `profile`, and execution environment `ee` (ensuring observer offsets for
    /// `ee` remain within the mapped `obsrvr_base` window).
    pub const unsafe fn with_ee(
        chnls_base: usize,
        obsrvr_base: usize,
        cnfg_base: usize,
        ee: u8,
        profile: SpmiArbProfile,
    ) -> Self {
        Self {
            chnls_base,
            obsrvr_base,
            cnfg_base,
            ee,
            profile,
        }
    }

    /// Creates a driver using the verified SM6125 SPMI arbiter base addresses and v5 layout.
    ///
    /// # Safety
    ///
    /// The caller must ensure that [`SM6125_SPMI_CHNLS_BASE`], [`SM6125_SPMI_OBSRVR_BASE`],
    /// and [`SM6125_SPMI_CNFG_PLACEHOLDER`] are mapped as device MMIO matching
    /// [`SpmiArbProfile::v5_qcom`], that any `apid` later accessed is valid and mapped,
    /// and that channel accesses are exclusive or externally synchronized.
    pub const unsafe fn sm6125_placeholder() -> Self {
        // SAFETY: Propagated by the caller of `sm6125_placeholder`.
        unsafe {
            Self::new(
                SM6125_SPMI_CHNLS_BASE,
                SM6125_SPMI_OBSRVR_BASE,
                SM6125_SPMI_CNFG_PLACEHOLDER,
                SpmiArbProfile::v5_qcom(),
            )
        }
    }

    /// Returns the arbiter register-layout profile.
    pub const fn profile(&self) -> SpmiArbProfile {
        self.profile
    }

    /// Returns the configured execution environment (`ee`) index.
    pub const fn ee(&self) -> u8 {
        self.ee
    }

    /// Returns the arbiter configuration window base address.
    pub const fn cnfg_base(&self) -> usize {
        self.cnfg_base
    }

    #[inline]
    fn read32(addr: usize) -> u32 {
        // SAFETY: Caller must ensure `addr` lies within a mapped, 4-byte-aligned
        // SPMI arbiter MMIO window. This driver does not validate base addresses,
        // `apid` upper bounds, or concurrent channel access.
        unsafe { read_volatile(addr as *const u32) }
    }

    #[inline]
    fn write32(addr: usize, val: u32) {
        // SAFETY: Caller must ensure `addr` lies within a mapped, 4-byte-aligned
        // writable SPMI arbiter MMIO window. This driver does not validate base
        // addresses, `apid` upper bounds, or concurrent channel access.
        unsafe { write_volatile(addr as *mut u32, val) }
    }

    fn wait_status(base: usize) -> Result<(), BusError> {
        for _ in 0..POLL_ITERS {
            let st = Self::read32(base + PMIC_ARB_STATUS);
            if (st & SPMI_STATUS_DONE) != 0 {
                if (st & (SPMI_STATUS_FAILURE | SPMI_STATUS_DENIED | SPMI_STATUS_DROPPED)) != 0 {
                    return Err(BusError::HardwareError);
                }
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(BusError::Timeout)
    }

    /// Read 1..=4 bytes from PMIC peripheral `(apid, reg_off)`.
    pub fn read_bytes(&self, apid: u16, reg_off: u8, out: &mut [u8]) -> Result<(), BusError> {
        if out.is_empty() || out.len() > 4 {
            return Err(BusError::InvalidAddress);
        }
        let base = self.obsrvr_base + self.profile.observer_offset(self.ee, apid);
        let cmd = SPMI_CMD_EXT_READL | (u32::from(reg_off) << 4) | ((out.len() as u32) - 1);
        Self::write32(base + PMIC_ARB_CMD, cmd);
        Self::wait_status(base)?;
        let word = Self::read32(base + PMIC_ARB_RDATA0).to_le_bytes();
        out.copy_from_slice(&word[..out.len()]);
        Ok(())
    }

    /// Write 1..=4 bytes to PMIC peripheral `(apid, reg_off)`.
    pub fn write_bytes(&self, apid: u16, reg_off: u8, data: &[u8]) -> Result<(), BusError> {
        if data.is_empty() || data.len() > 4 {
            return Err(BusError::InvalidAddress);
        }
        let mut word = [0u8; 4];
        word[..data.len()].copy_from_slice(data);
        let base = self.chnls_base + self.profile.owner_offset(apid);
        Self::write32(base + PMIC_ARB_WDATA0, u32::from_le_bytes(word));
        let cmd = SPMI_CMD_EXT_WRITEL | (u32::from(reg_off) << 4) | ((data.len() as u32) - 1);
        Self::write32(base + PMIC_ARB_CMD, cmd);
        Self::wait_status(base)
    }

    /// Reads a single byte from PMIC peripheral `(apid, reg_off)`.
    pub fn read_byte(&self, apid: u16, reg_off: u8) -> Result<u8, BusError> {
        let mut b = [0u8; 1];
        self.read_bytes(apid, reg_off, &mut b)?;
        Ok(b[0])
    }

    /// Writes a single byte `val` to PMIC peripheral `(apid, reg_off)`.
    pub fn write_byte(&self, apid: u16, reg_off: u8, val: u8) -> Result<(), BusError> {
        self.write_bytes(apid, reg_off, &[val])
    }
}

/// PMIC voltage regulator interface (PM6125 / PMI632 rails).
pub trait PmicRegulator {
    /// Returns the human-readable regulator rail name.
    fn name(&self) -> &'static str;
    /// Enables the regulator output.
    fn enable(&mut self) -> Result<(), BusError>;
    /// Disables the regulator output.
    fn disable(&mut self) -> Result<(), BusError>;
    /// Returns whether the regulator output is currently enabled.
    fn is_enabled(&self) -> Result<bool, BusError>;
    /// Returns the current output voltage in microvolts.
    fn get_voltage_uv(&self) -> Result<u32, BusError>;
    /// Sets the target output voltage in microvolts.
    fn set_voltage_uv(&mut self, uv: u32) -> Result<(), BusError>;
}
