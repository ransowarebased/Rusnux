//! Qualcomm SPMI PMIC Arbiter v5 register layer for PM6125 / PMI632 access.

use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicUsize, Ordering};

use rusnux_arch_aarch64::io;
use rusnux_drv_bus::{BusError, SpmiBus};
use rusnux_kernel_core::fdt::address::Device;
use rusnux_kernel_core::log_info;

use crate::platform::{checked_mmio, InitcallLevel, PlatformDriver, ProbeContext};

static SPMI_CORE: AtomicUsize = AtomicUsize::new(0);
static SPMI_CHNLS: AtomicUsize = AtomicUsize::new(0);
static SPMI_OBSRVR: AtomicUsize = AtomicUsize::new(0);
static SPMI_CNFG: AtomicUsize = AtomicUsize::new(0);

/// Probes a `qcom,spmi-pmic-arb` v5 node (EE 0) and records its four MMIO windows.
///
/// Performs no MMIO accesses during probe.
pub fn dt_probe(dev: Device<'_, '_>, _ctx: &ProbeContext) -> Result<(), i32> {
    if dev.node.u32_prop("qcom,ee") != Some(0) {
        return Err(-19);
    }
    let core = dev
        .named_reg("core", 0)
        .and_then(|r| checked_mmio(r, SM6125_SPMI_CORE_SIZE as u64))
        .ok_or(-19)?;
    let chnls = dev
        .named_reg("chnls", 1)
        .and_then(|r| checked_mmio(r, 0x200_0000))
        .ok_or(-19)?;
    let obsrvr = dev
        .named_reg("obsrvr", 2)
        .and_then(|r| checked_mmio(r, 0x10000))
        .ok_or(-19)?;
    let cnfg = dev
        .named_reg("cnfg", 4)
        .and_then(|r| checked_mmio(r, 0xf00))
        .ok_or(-19)?;
    SPMI_CORE.store(core.base as usize, Ordering::Release);
    SPMI_CHNLS.store(chnls.base as usize, Ordering::Release);
    SPMI_OBSRVR.store(obsrvr.base as usize, Ordering::Release);
    SPMI_CNFG.store(cnfg.base as usize, Ordering::Release);
    Ok(())
}

/// Platform driver descriptor for `qcom,spmi-pmic-arb`.
pub static PLATFORM_DRIVER: PlatformDriver = PlatformDriver {
    name: "spmi-pmic-arb",
    of_match_table: &["qcom,spmi-pmic-arb"],
    level: InitcallLevel::Subsys,
    probe: dt_probe,
};

/// Returns the probed SPMI arbiter `core` MMIO base, if bound.
pub fn core_base() -> Option<usize> {
    let base = SPMI_CORE.load(Ordering::Acquire);
    (base != 0).then_some(base)
}

/// Returns the probed SPMI arbiter major hardware version (`5` on SM6125).
pub fn version_major() -> Option<u8> {
    let base = core_base()?;
    // SAFETY: `dt_probe` verified the `core` window covers `SM6125_SPMI_CORE_SIZE` bytes.
    let ver = unsafe { io::mmio_read32(base + PMIC_ARB_CORE_VERSION) };
    Some((ver >> 28) as u8)
}

/// Scans the v5 `core` APID map table to find the APID assigned to `ppid`.
pub fn find_apid_by_ppid(ppid: u16) -> Option<u16> {
    let base = core_base()?;
    if version_major()? < 5 {
        return None;
    }
    for apid in 0..SM6125_SPMI_MAX_APIDS {
        let addr = base + SpmiArbProfile::apid_map_offset(apid as u16);
        // SAFETY: The loop stays within `0..SM6125_SPMI_MAX_APIDS`, inside the validated `core` window.
        let entry = unsafe { io::mmio_read32(addr) };
        if entry == 0 {
            continue;
        }
        let entry_ppid = ((entry >> APID_MAP_PPID_SHIFT) & APID_MAP_PPID_MASK) as u16;
        if entry_ppid == ppid {
            return Some(apid as u16);
        }
    }
    None
}

/// Strictly read-only, lock-free single-byte SPMI observer `EXT_READL` (EE 0).
#[inline]
pub fn observer_read_byte_lockfree(apid: u16, reg_off: u8, poll_iters: u32) -> Option<u8> {
    let obsrvr = SPMI_OBSRVR.load(Ordering::Acquire);
    if obsrvr == 0 || usize::from(apid) >= SPMI_MAX_APIDS_LIMIT {
        return None;
    }
    let base = obsrvr + (apid as usize) * 0x80;
    let cmd = SpmiArbProfile::fmt_read_cmd(reg_off, 1);
    // SAFETY: Each APID slot fits within the validated EE 0 observer window (>= 0x10000 bytes).
    unsafe { io::mmio_write32(base + PMIC_ARB_CMD, cmd) };
    for _ in 0..poll_iters {
        // SAFETY: `base + PMIC_ARB_STATUS` is the verified status register inside the APID slot.
        let st = unsafe { io::mmio_read32(base + PMIC_ARB_STATUS) };
        if (st & SPMI_STATUS_DONE) != 0 {
            if (st & (SPMI_STATUS_FAILURE | SPMI_STATUS_DENIED | SPMI_STATUS_DROPPED)) != 0 {
                return None;
            }
            // SAFETY: `base + PMIC_ARB_RDATA0` is the verified read-data register inside the APID slot.
            let word = unsafe { io::mmio_read32(base + PMIC_ARB_RDATA0) };
            return Some((word & 0xFF) as u8);
        }
        core::hint::spin_loop();
    }
    None
}

const SPMI_MAX_APIDS_LIMIT: usize = SM6125_SPMI_MAX_APIDS;

/// Runs the strictly read-only probe on the DT-bound SPMI arbiter and logs the summary.
///
/// # Safety
/// Must be called once with exclusive access to the mapped PMIC observer window.
pub unsafe fn probe_and_log_readonly() {
    let Some(core) = core_base() else {
        return;
    };
    let chnls = SPMI_CHNLS.load(Ordering::Acquire);
    let obsrvr = SPMI_OBSRVR.load(Ordering::Acquire);
    let cnfg = SPMI_CNFG.load(Ordering::Acquire);
    // SAFETY: `dt_probe` validated all four v5 windows and the caller guarantees exclusive access.
    let spmi = unsafe { QcomSpmiArb::with_core(core, chnls, obsrvr, cnfg, 0, SpmiArbProfile::v5_qcom()) };
    let r = spmi.probe_readonly();
    log_info!(
        "spmi",
        "ver=0x{:08x} valid={} ee={} irq={} s0={:02x}/{:02x} s2={:02x}/{:02x}",
        r.hw_version,
        r.valid_apids,
        r.owned_by_ee,
        r.irq_owned_entries,
        r.pmic_sid0.periph_type,
        r.pmic_sid0.periph_subtype,
        r.pmic_sid2.periph_type,
        r.pmic_sid2.periph_subtype
    );
}

/// Verified size of the SM6125 SPMI PMIC Arbiter `core` MMIO window (DTB #8).
pub const SM6125_SPMI_CORE_SIZE: usize = 0x1100;
/// Maximum number of APID slots in the SM6125 `core` window: `(0x1100 - 0x0900) / 4`.
pub const SM6125_SPMI_MAX_APIDS: usize = 512;

/// Verified `PMIC_ARB_CORE_VERSION` offset within the `core` window
/// (`spmi_pmic_arb_probe` at `0xffffff80088b6ccc`: `ldr w23, [core_base]`).
pub const PMIC_ARB_CORE_VERSION: usize = 0x0000;
/// Verified v5 APID->PPID hardware mapping table base within the `core` window
/// (`pmic_arb_apid_map_offset_v5` at `0xffffff80088b7e70`: `0x900 + apid * 4`).
pub const PMIC_ARB_APID_MAP_V5_BASE: usize = 0x0900;
/// Verified v5 per-APID owner EE table base within the `cnfg` window
/// (`spmi_pmic_arb_probe` at `0xffffff80088b6fdc`: `0x700 + apid * 4`, owner EE in bits `2:0`).
pub const PMIC_ARB_REG_CHNL_V5_BASE: usize = 0x0700;

/// Verified channel command register offset relative to owner/observer APID base
/// (`pmic_arb_read_cmd` at `0xffffff80088b7288`, `pmic_arb_write_cmd` at `0xffffff80088b7508`).
pub const PMIC_ARB_CMD: usize = 0x00;
/// Verified channel status register offset relative to owner/observer APID base
/// (`pmic_arb_wait_for_done` at `0xffffff80088b79dc`: `offset + 0x8`).
pub const PMIC_ARB_STATUS: usize = 0x08;
/// Verified channel write data register 0 offset (`pmic_arb_write_cmd` at `0xffffff80088b749c`).
pub const PMIC_ARB_WDATA0: usize = 0x10;
/// Verified channel write data register 1 offset (`pmic_arb_write_cmd` at `0xffffff80088b74d4`).
pub const PMIC_ARB_WDATA1: usize = 0x14;
/// Verified channel read data register 0 offset (`pmic_arb_read_cmd` at `0xffffff80088b72b4`).
pub const PMIC_ARB_RDATA0: usize = 0x18;
/// Verified channel read data register 1 offset (`pmic_arb_read_cmd` at `0xffffff80088b72e8`).
pub const PMIC_ARB_RDATA1: usize = 0x1C;

// SPMI Arbiter v5 command opcodes (bits 31:27 of CMD register, verified via `pmic_arb_fmt_cmd_v2`).
const SPMI_CMD_EXT_WRITEL: u32 = 0 << 27;
const SPMI_CMD_EXT_READL: u32 = 1 << 27;

// Status bits verified in `pmic_arb_wait_for_done` (`0xffffff80088b79f0..0x88b7a34`).
const SPMI_STATUS_DONE: u32 = 1 << 0;
const SPMI_STATUS_FAILURE: u32 = 1 << 1;
const SPMI_STATUS_DENIED: u32 = 1 << 2;
const SPMI_STATUS_DROPPED: u32 = 1 << 3;

// APID map table entry bit layout (`spmi_pmic_arb_probe` at `0xffffff80088b6fd0..0x88b6fd4`).
const APID_MAP_PPID_SHIFT: u32 = 8;
const APID_MAP_PPID_MASK: u32 = 0x0FFF;
const APID_MAP_IRQ_OWNER_BIT: u32 = 1 << 24;
const PPID_TO_APID_VALID_BIT: u16 = 0x8000;

// PMIC REVID peripheral PID (`0x0100..=0x0105`: dig_min, dig_maj, ana_min, ana_maj, type, subtype).
const PMIC_REVID_PID: u16 = 0x01;
const PMIC_REVID_SID0_PPID: u16 = PMIC_REVID_PID;
const PMIC_REVID_SID2_PPID: u16 = (2 << 8) | PMIC_REVID_PID;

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

/// PMIC peripheral revision and type identification read from `0x0100..=0x0105`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SpmiPmicId {
    /// SPMI slave ID (`0` = PM6125, `2` = PMI632).
    pub sid: u8,
    /// Arbiter peripheral identifier matching `(sid << 8) | 0x01`.
    pub apid: u16,
    /// Digital minor revision (`0x0100`).
    pub dig_minor: u8,
    /// Digital major revision (`0x0101`).
    pub dig_major: u8,
    /// Analog minor revision (`0x0102`).
    pub ana_minor: u8,
    /// Analog major revision (`0x0103`).
    pub ana_major: u8,
    /// Peripheral type (`0x0104`).
    pub periph_type: u8,
    /// Peripheral subtype (`0x0105`).
    pub periph_subtype: u8,
    /// Whether this entry was successfully read via the observer channel.
    pub valid: bool,
}

/// Strictly read-only hardware probe report returned by [`QcomSpmiArb::probe_readonly`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SpmiProbeReport {
    /// Raw `PMIC_ARB_CORE_VERSION` register value read from `core_base + 0x0000`.
    pub hw_version: u32,
    /// Arbiter major hardware version (`hw_version >> 28`; `5` on SM6125).
    pub hw_major: u8,
    /// Whether `core_base` was non-zero and probed.
    pub core_probed: bool,
    /// Number of APID slots scanned in `core + 0x0900 + apid * 4`.
    pub apids_scanned: u16,
    /// Number of non-zero APID entries found in the `core` APID map table.
    pub valid_apids: u16,
    /// Number of valid APIDs owned by `self.ee()` (from `cnfg + 0x0700 + apid * 4`).
    pub owned_by_ee: u16,
    /// Number of valid APIDs with IRQ-owner flag (bit 24) set in the APID map entry.
    pub irq_owned_entries: u16,
    /// Optional REVID peripheral bytes read for SID 0 (`pm6125`) via observer channel.
    pub pmic_sid0: SpmiPmicId,
    /// Optional REVID peripheral bytes read for SID 2 (`pmi632`) via observer channel.
    pub pmic_sid2: SpmiPmicId,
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

    /// Map `(sid, addr)` to APID using the software PPID->APID lookup table built from
    /// `core + 0x900 + apid * 4` (`pmic_arb_ppid_to_apid_v5`: bit 15 = valid, bits 14:0 = APID).
    pub fn ppid_to_apid(table: &[u16], sid: u8, addr: u16) -> Option<u16> {
        let idx = ((sid as usize) << 8) | (((addr >> 8) & 0xFF) as usize);
        table.get(idx).and_then(|&v| {
            if (v & PPID_TO_APID_VALID_BIT) != 0 {
                Some(v & 0x7FFF)
            } else {
                None
            }
        })
    }

    /// Computes the byte offset of the owner channel block for `apid`.
    pub const fn owner_offset(self, apid: u16) -> usize {
        (apid as usize) * self.owner_channel_stride
    }

    /// Computes the byte offset of the observer channel block for execution environment `ee` and `apid`.
    pub const fn observer_offset(self, ee: u8, apid: u16) -> usize {
        ((ee as usize) << self.observer_ee_shift) + (apid as usize) * self.observer_apid_stride
    }

    /// Computes the v5 `core`-window offset of the APID->PPID mapping entry for `apid`.
    pub const fn apid_map_offset(apid: u16) -> usize {
        PMIC_ARB_APID_MAP_V5_BASE + (apid as usize) * 4
    }

    /// Computes the v5 `cnfg`-window offset of the channel owner-EE entry for `apid`.
    pub const fn reg_chnl_offset(apid: u16) -> usize {
        PMIC_ARB_REG_CHNL_V5_BASE + (apid as usize) * 4
    }

    /// Encodes a v5 `EXT_READL` command word (`pmic_arb_fmt_cmd_v2`).
    pub const fn fmt_read_cmd(reg_off: u8, len: u8) -> u32 {
        SPMI_CMD_EXT_READL | ((reg_off as u32) << 4) | (((len.saturating_sub(1)) & 0x7) as u32)
    }
}

/// Qualcomm SPMI PMIC Arbiter v5 register-access driver.
///
/// Callers must ensure the configured `core_base`, `chnls_base`, `obsrvr_base`, and `cnfg_base`
/// refer to mapped, 4-byte-aligned SPMI arbiter MMIO windows (or `0` to disable probing that
/// window) and that any `apid` passed to read/write methods falls within those windows.
pub struct QcomSpmiArb {
    core_base: usize,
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
            core_base: 0,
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
            core_base: 0,
            chnls_base,
            obsrvr_base,
            cnfg_base,
            ee,
            profile,
        }
    }

    /// Creates an SPMI arbiter driver with all four MMIO windows (`core`, `chnls`, `obsrvr`, `cnfg`).
    ///
    /// # Safety
    ///
    /// The caller must ensure that every non-zero base address refers to a valid, mapped,
    /// 4-byte-aligned SPMI PMIC Arbiter MMIO window matching `profile`, that every `apid`
    /// accessed lies within those windows, and that accesses are externally synchronized.
    pub const unsafe fn with_core(
        core_base: usize,
        chnls_base: usize,
        obsrvr_base: usize,
        cnfg_base: usize,
        ee: u8,
        profile: SpmiArbProfile,
    ) -> Self {
        Self {
            core_base,
            chnls_base,
            obsrvr_base,
            cnfg_base,
            ee,
            profile,
        }
    }

    /// Returns the arbiter `core` window base address (`0` if unconfigured).
    pub const fn core_base(&self) -> usize {
        self.core_base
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

    /// Read 1..=4 bytes from PMIC peripheral `(apid, reg_off)` via the observer window.
    ///
    /// This only issues an `EXT_READL` command transaction on the observer channel and never
    /// writes to PMIC peripheral registers or owner channels.
    pub fn read_bytes(&self, apid: u16, reg_off: u8, out: &mut [u8]) -> Result<(), BusError> {
        if out.is_empty() || out.len() > 4 {
            return Err(BusError::InvalidAddress);
        }
        let base = self.obsrvr_base + self.profile.observer_offset(self.ee, apid);
        let cmd = SpmiArbProfile::fmt_read_cmd(reg_off, out.len() as u8);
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

    fn probe_tables<FC, FG>(
        ee: u8,
        max_apids: u16,
        has_cnfg: bool,
        read_core: FC,
        read_cnfg: FG,
    ) -> (SpmiProbeReport, Option<u16>, Option<u16>)
    where
        FC: Fn(usize) -> u32,
        FG: Fn(usize) -> u32,
    {
        let mut report = SpmiProbeReport {
            core_probed: true,
            ..SpmiProbeReport::default()
        };
        let hw_version = read_core(PMIC_ARB_CORE_VERSION);
        let hw_major = (hw_version >> 28) as u8;
        report.hw_version = hw_version;
        report.hw_major = hw_major;
        if hw_major < 5 {
            return (report, None, None);
        }

        let limit = (max_apids as usize).min(SM6125_SPMI_MAX_APIDS);
        let mut sid0_apid = None;
        let mut sid2_apid = None;

        for apid in 0..limit {
            let entry = read_core(SpmiArbProfile::apid_map_offset(apid as u16));
            report.apids_scanned = report.apids_scanned.saturating_add(1);
            if entry == 0 {
                continue;
            }
            report.valid_apids = report.valid_apids.saturating_add(1);
            if (entry & APID_MAP_IRQ_OWNER_BIT) != 0 {
                report.irq_owned_entries = report.irq_owned_entries.saturating_add(1);
            }
            if has_cnfg {
                let owner_reg = read_cnfg(SpmiArbProfile::reg_chnl_offset(apid as u16));
                if (owner_reg & 0x7) as u8 == ee {
                    report.owned_by_ee = report.owned_by_ee.saturating_add(1);
                }
            }
            let ppid = ((entry >> APID_MAP_PPID_SHIFT) & APID_MAP_PPID_MASK) as u16;
            if ppid == PMIC_REVID_SID0_PPID && sid0_apid.is_none() {
                sid0_apid = Some(apid as u16);
            } else if ppid == PMIC_REVID_SID2_PPID && sid2_apid.is_none() {
                sid2_apid = Some(apid as u16);
            }
        }

        (report, sid0_apid, sid2_apid)
    }

    fn read_pmic_revid(&self, sid: u8, apid: u16) -> SpmiPmicId {
        let mut id = SpmiPmicId {
            sid,
            apid,
            ..SpmiPmicId::default()
        };
        let mut lo = [0u8; 4];
        let mut hi = [0u8; 2];
        if self.read_bytes(apid, 0x00, &mut lo).is_ok()
            && self.read_bytes(apid, 0x04, &mut hi).is_ok()
        {
            id.dig_minor = lo[0];
            id.dig_major = lo[1];
            id.ana_minor = lo[2];
            id.ana_major = lo[3];
            id.periph_type = hi[0];
            id.periph_subtype = hi[1];
            id.valid = true;
        }
        id
    }

    /// Runs a strictly read-only probe with explicit APID scan bound and observer toggle.
    ///
    /// Never writes to PMIC peripheral registers or owner channels; when `read_pmic_ids` is
    /// `true` and `obsrvr_base != 0`, issues only `EXT_READL` observer transactions on the
    /// REVID peripheral (`0x0100..=0x0105`) if discovered in the `core` APID map table.
    pub fn probe_readonly_opts(&self, max_apids: u16, read_pmic_ids: bool) -> SpmiProbeReport {
        if self.core_base == 0 {
            return SpmiProbeReport::default();
        }
        let core_base = self.core_base;
        let cnfg_base = self.cnfg_base;
        let (mut report, sid0_apid, sid2_apid) = Self::probe_tables(
            self.ee,
            max_apids,
            cnfg_base != 0,
            |off| Self::read32(core_base + off),
            |off| Self::read32(cnfg_base + off),
        );
        if read_pmic_ids && self.obsrvr_base != 0 {
            if let Some(apid) = sid0_apid {
                report.pmic_sid0 = self.read_pmic_revid(0, apid);
            }
            if let Some(apid) = sid2_apid {
                report.pmic_sid2 = self.read_pmic_revid(2, apid);
            }
        }
        report
    }

    /// Runs a strictly read-only SM6125 SPMI Arbiter v5 probe.
    ///
    /// Reads `PMIC_ARB_CORE_VERSION`, scans up to [`SM6125_SPMI_MAX_APIDS`] entries in
    /// `core + 0x0900`, counts EE-owned channels in `cnfg + 0x0700`, and (when `obsrvr_base != 0`)
    /// reads PMIC REVID bytes (`0x0100..=0x0105`) on SID 0/2 via observer `EXT_READL` only.
    pub fn probe_readonly(&self) -> SpmiProbeReport {
        self.probe_readonly_opts(SM6125_SPMI_MAX_APIDS as u16, self.obsrvr_base != 0)
    }
}

impl SpmiBus for QcomSpmiArb {
    fn read_bytes(&self, apid: u16, reg_off: u8, out: &mut [u8]) -> Result<(), BusError> {
        QcomSpmiArb::read_bytes(self, apid, reg_off, out)
    }

    fn write_bytes(&self, apid: u16, reg_off: u8, data: &[u8]) -> Result<(), BusError> {
        QcomSpmiArb::write_bytes(self, apid, reg_off, data)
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

/// Self-test for SPMI PMIC Arbiter v5 profiles, offsets, PPID->APID lookup, and read-only probe.
pub fn selftest_spmi() -> bool {
    let profile = SpmiArbProfile::v5_qcom();
    if profile.owner_channel_stride != 0x10000
        || profile.observer_apid_stride != 0x80
        || profile.observer_ee_shift != 16
    {
        return false;
    }
    if profile.owner_offset(3) != 0x3_0000
        || profile.observer_offset(0, 5) != 0x280
        || profile.observer_offset(2, 1) != 0x2_0080
        || SpmiArbProfile::apid_map_offset(0) != 0x0900
        || SpmiArbProfile::apid_map_offset(511) != 0x10FC
        || SpmiArbProfile::apid_map_offset(512) != SM6125_SPMI_CORE_SIZE
        || SpmiArbProfile::reg_chnl_offset(0) != 0x0700
        || SpmiArbProfile::reg_chnl_offset(4) != 0x0710
    {
        return false;
    }

    // Verify read command word strictly encodes EXT_READL opcode (1 << 27).
    let read_cmd = SpmiArbProfile::fmt_read_cmd(0x04, 2);
    if read_cmd != (SPMI_CMD_EXT_READL | (0x04 << 4) | 1) {
        return false;
    }
    if (read_cmd >> 27) != 1 {
        return false;
    }

    // Verify PPID->APID valid bit handling (bit 15 required) and bounds check.
    let mut table = [0u16; 0x0202];
    table[0x0001] = 0x8000 | 0x0007; // valid SID 0 PID 0x01 -> APID 7
    table[0x0201] = 0x0009; // missing valid bit 15 -> None
    if SpmiArbProfile::ppid_to_apid(&table, 0, 0x0100) != Some(7)
        || SpmiArbProfile::ppid_to_apid(&table, 2, 0x0100).is_some()
        || SpmiArbProfile::ppid_to_apid(&table, 3, 0x0100).is_some()
    {
        return false;
    }

    // Guard check: zero `core_base` must not dereference MMIO.
    // SAFETY: Zero bases are never dereferenced by `probe_readonly` when `core_base == 0`.
    let uninit = unsafe { QcomSpmiArb::with_core(0, 0, 0, 0, 0, profile) };
    let empty_report = uninit.probe_readonly();
    if empty_report.core_probed || empty_report.valid_apids != 0 {
        return false;
    }

    // Simulated v5 table scan with EE=0, IRQ-owner bit 24, and REVID PPIDs for SID 0 and SID 2.
    let (report, sid0, sid2) = QcomSpmiArb::probe_tables(
        0,
        6,
        true,
        |off| match off {
            PMIC_ARB_CORE_VERSION => 0x5000_0000,
            x if x == SpmiArbProfile::apid_map_offset(0) => (0x0001 << 8) | APID_MAP_IRQ_OWNER_BIT,
            x if x == SpmiArbProfile::apid_map_offset(1) => 0,
            x if x == SpmiArbProfile::apid_map_offset(2) => 0x0201 << 8,
            x if x == SpmiArbProfile::apid_map_offset(3) => 0x0008 << 8,
            _ => 0,
        },
        |off| match off {
            x if x == SpmiArbProfile::reg_chnl_offset(0) => 0, // EE 0
            x if x == SpmiArbProfile::reg_chnl_offset(2) => 2, // EE 2
            x if x == SpmiArbProfile::reg_chnl_offset(3) => 0, // EE 0
            _ => 0,
        },
    );
    if !report.core_probed
        || report.hw_major != 5
        || report.apids_scanned != 6
        || report.valid_apids != 3
        || report.owned_by_ee != 2
        || report.irq_owned_entries != 1
        || sid0 != Some(0)
        || sid2 != Some(2)
    {
        return false;
    }

    // Older hardware version (< 5) must stop before scanning v5 APID map offsets.
    let (old_report, old_sid0, old_sid2) =
        QcomSpmiArb::probe_tables(0, 8, true, |_| 0x2000_0000, |_| 0);
    old_report.core_probed
        && old_report.hw_major == 2
        && old_report.apids_scanned == 0
        && old_sid0.is_none()
        && old_sid2.is_none()
}
