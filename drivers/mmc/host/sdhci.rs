//! Strictly read-only SD Host Controller v4/v5 (SDHCI) PIO driver.
//!
//! Designed for generic multi-OEM AArch64 platforms; all SoC/board MMIO bases,
//! IRQs, and optional vendor hooks live in [`SdhciProfile`] /
//! [`SdhciVendorOps`].
//!
//! **Safety invariant**: This driver is strictly read-only. Write and erase
//! commands (`CMD24`, `CMD25`, `CMD35`, `CMD36`, `CMD38`) are unconditionally
//! rejected with [`StorageError::ReadOnly`], and [`BlockDevice::write_blocks`]
//! always returns `Err(StorageError::ReadOnly)`.

use core::ptr::{read_volatile, write_volatile};

use crate::{BlockDevice, StorageError};

use crate::core::{
    block,
    card::{MmcCard, SECTOR_SIZE},
    host::{MmcHostOps, Timing},
    mmc::{self, Identification},
    mmc_ops::MmcCommand,
};

// Hyphenated upstream filenames retained without renaming.
#[path = "cqhci-core.rs"]
mod cqhci;
#[path = "sdhci-pltfm.rs"]
mod pltfm;
#[path = "sdhci-selftest.rs"]
mod selftest;

// Keep the original public paths for board code and diagnostic consumers.
pub use crate::core::{block::MAX_MULTI_BLOCKS, card::CardState, mmc::*, mmc_ops::*};
pub use cqhci::*;
pub use pltfm::{
    SdhciProfile, SdhciVendorOps, VENDOR_REG_DLL_STATUS, VENDOR_REG_PWRCTL_STATUS,
    VENDOR_REG_VENDOR_SPEC,
};
pub use selftest::selftest_sdhci;

// Standard SDHCI register offsets (SD Host Controller Spec v4.20).
/// Standard SDHCI register: SDMA System Address / Argument 2 (`0x00`).
pub const SDHCI_DMA_ADDRESS: usize = 0x00;
/// Standard SDHCI register: Block Size (`0x04`, 16-bit).
pub const SDHCI_BLOCK_SIZE: usize = 0x04;
/// Standard SDHCI register: Block Count (`0x06`, 16-bit).
pub const SDHCI_BLOCK_COUNT: usize = 0x06;
/// Standard SDHCI register: Argument 1 (`0x08`, 32-bit).
pub const SDHCI_ARGUMENT: usize = 0x08;
/// Standard SDHCI register: Transfer Mode (`0x0C`, 16-bit).
pub const SDHCI_TRANSFER_MODE: usize = 0x0C;
/// Standard SDHCI register: Command (`0x0E`, 16-bit).
pub const SDHCI_COMMAND: usize = 0x0E;
/// Standard SDHCI register: Response word 0 (`0x10`, 32-bit).
pub const SDHCI_RESPONSE_0: usize = 0x10;
/// Standard SDHCI register: Response word 1 (`0x14`, 32-bit).
pub const SDHCI_RESPONSE_1: usize = 0x14;
/// Standard SDHCI register: Response word 2 (`0x18`, 32-bit).
pub const SDHCI_RESPONSE_2: usize = 0x18;
/// Standard SDHCI register: Response word 3 (`0x1C`, 32-bit).
pub const SDHCI_RESPONSE_3: usize = 0x1C;
/// Standard SDHCI register: Buffer Data Port for PIO transfers (`0x20`, 32-bit).
pub const SDHCI_BUFFER_DATA_PORT: usize = 0x20;
/// Standard SDHCI register: Present State (`0x24`, 32-bit).
pub const SDHCI_PRESENT_STATE: usize = 0x24;
/// Standard SDHCI register: Host Control 1 (`0x28`, 8-bit).
pub const SDHCI_HOST_CONTROL1: usize = 0x28;
/// Standard SDHCI register: Power Control (`0x29`, 8-bit).
pub const SDHCI_POWER_CONTROL: usize = 0x29;
/// Standard SDHCI register: Clock Control (`0x2C`, 16-bit).
pub const SDHCI_CLOCK_CONTROL: usize = 0x2C;
/// Standard SDHCI register: Timeout Control (`0x2E`, 8-bit).
pub const SDHCI_TIMEOUT_CONTROL: usize = 0x2E;
/// Standard SDHCI register: Software Reset (`0x2F`, 8-bit).
pub const SDHCI_SOFTWARE_RESET: usize = 0x2F;
/// Standard SDHCI register: Normal Interrupt Status (`0x30`, 32-bit combined with Error Status).
pub const SDHCI_INT_STATUS: usize = 0x30;
/// Standard SDHCI register: Error Interrupt Status (`0x32`, 16-bit).
pub const SDHCI_ERROR_INT_STATUS: usize = 0x32;
/// Standard SDHCI register: Normal/Error Interrupt Status Enable (`0x34`, 32-bit).
pub const SDHCI_INT_ENABLE: usize = 0x34;
/// Standard SDHCI register: Normal/Error Interrupt Signal Enable (`0x38`, 32-bit).
pub const SDHCI_SIGNAL_ENABLE: usize = 0x38;
/// Standard SDHCI register: Host Control 2 (`0x3E`, 16-bit).
pub const SDHCI_HOST_CONTROL2: usize = 0x3E;
/// Standard SDHCI register: Capabilities 0 (`0x40`, 32-bit).
pub const SDHCI_CAPABILITIES: usize = 0x40;
/// Standard SDHCI register: Capabilities 1 (`0x44`, 32-bit).
pub const SDHCI_CAPABILITIES_1: usize = 0x44;
/// Standard SDHCI register: ADMA System Address low 32 bits (`0x58`).
pub const SDHCI_ADMA_ADDRESS_LO: usize = 0x58;
/// Standard SDHCI register: ADMA System Address high 32 bits (`0x5C`).
pub const SDHCI_ADMA_ADDRESS_HI: usize = 0x5C;
/// Standard SDHCI register: Host Controller Version (`0xFE`, 16-bit).
pub const SDHCI_HOST_VERSION: usize = 0xFE;

// Present State bits.
/// `PRESENT_STATE`: Command Inhibit (CMD), bit 0.
pub const PRESENT_CMD_INHIBIT: u32 = 1 << 0;
/// `PRESENT_STATE`: Command Inhibit (DAT), bit 1.
pub const PRESENT_DATA_INHIBIT: u32 = 1 << 1;
/// `PRESENT_STATE`: Buffer Write Enable, bit 10.
pub const PRESENT_BUFFER_WRITE_EN: u32 = 1 << 10;
/// `PRESENT_STATE`: Buffer Read Enable, bit 11.
pub const PRESENT_BUFFER_READ_EN: u32 = 1 << 11;

// Transfer Mode bits.
/// `TRANSFER_MODE`: DMA Enable (bit 0).
pub const TRNS_DMA: u16 = 1 << 0;
/// `TRANSFER_MODE`: Block Count Enable (bit 1).
pub const TRNS_BLK_CNT_EN: u16 = 1 << 1;
/// `TRANSFER_MODE`: Auto CMD12 Enable (bit 2).
pub const TRNS_AUTO_CMD12: u16 = 1 << 2;
/// `TRANSFER_MODE`: Data Transfer Direction Select (`1` = read, bit 4).
pub const TRNS_READ: u16 = 1 << 4;
/// `TRANSFER_MODE`: Multi-Block Select (bit 5).
pub const TRNS_MULTI: u16 = 1 << 5;

// Command register response flags (bits 5:0 of SDHCI_COMMAND).
/// `COMMAND`: No response (`0x00`).
pub const CMD_RESP_NONE: u16 = 0x00;
/// `COMMAND`: 136-bit response type (R2, `0x01`).
pub const CMD_RESP_LONG: u16 = 0x01; // R2
/// `COMMAND`: 48-bit response type (R1/R3/R6/R7, `0x02`).
pub const CMD_RESP_SHORT: u16 = 0x02; // R1/R3/R6/R7
/// `COMMAND`: 48-bit response with busy check (R1b, `0x03`).
pub const CMD_RESP_SHORT_BUSY: u16 = 0x03; // R1b
/// `COMMAND`: Command CRC Check Enable (bit 3).
pub const CMD_CRC: u16 = 0x08;
/// `COMMAND`: Command Index Check Enable (bit 4).
pub const CMD_INDEX: u16 = 0x10;
/// `COMMAND`: Data Present Select (bit 5).
pub const CMD_DATA: u16 = 0x20;

// Interrupt Status bits (normal low 16 bits + error high 16 bits).
/// `INT_STATUS`: Command Complete (bit 0).
pub const INT_RESPONSE: u32 = 1 << 0;
/// `INT_STATUS`: Transfer Complete (bit 1).
pub const INT_DATA_END: u32 = 1 << 1;
/// `INT_STATUS`: Buffer Write Ready (bit 4).
pub const INT_BUFFER_WRITE_READY: u32 = 1 << 4;
/// `INT_STATUS`: Buffer Read Ready (bit 5).
pub const INT_BUFFER_READ_READY: u32 = 1 << 5;
/// `INT_STATUS`: Error Interrupt summary (bit 15).
pub const INT_ERROR: u32 = 1 << 15;
/// `INT_STATUS`: Error Interrupt Status bit mask (bits `[31:16]`).
pub const INT_ERROR_MASK: u32 = 0xFFFF_0000;
/// `INT_STATUS`: Mask covering all normal and error interrupt bits.
pub const INT_ALL_MASK: u32 = 0xFFFF_FFFF;

// Software Reset bits.
/// `SOFTWARE_RESET`: Software Reset for All (bit 0).
pub const RESET_ALL: u8 = 0x01;
/// `SOFTWARE_RESET`: Software Reset for CMD line (bit 1).
pub const RESET_CMD: u8 = 0x02;
/// `SOFTWARE_RESET`: Software Reset for DAT line (bit 2).
pub const RESET_DATA: u8 = 0x04;

// Power Control (0x29) bits.
/// `POWER_CONTROL`: SD Bus Power On (bit 0).
pub const PWR_BUS_ON: u8 = 0x01;
/// `POWER_CONTROL`: SD Bus Voltage Select 1.8 V (`0b101 << 1`).
pub const PWR_VOLT_1P8: u8 = 0x0A; // 1.8V (0b101 << 1)
/// `POWER_CONTROL`: SD Bus Voltage Select 3.0 V (`0b110 << 1`).
pub const PWR_VOLT_3P0: u8 = 0x0C; // 3.0V (0b110 << 1)
/// `POWER_CONTROL`: SD Bus Voltage Select 3.3 V (`0b111 << 1`).
pub const PWR_VOLT_3P3: u8 = 0x0E; // 3.3V (0b111 << 1)
/// `POWER_CONTROL`: 1.8 V bus power enabled (`0x0B`).
pub const PWR_1P8_ON: u8 = PWR_VOLT_1P8 | PWR_BUS_ON; // 0x0B
/// `POWER_CONTROL`: 3.3 V bus power enabled (`0x0F`).
pub const PWR_3P3_ON: u8 = PWR_VOLT_3P3 | PWR_BUS_ON; // 0x0F

// Capabilities0 (0x40) voltage support bits.
/// `CAPABILITIES0`: Voltage Support 3.3 V (bit 24).
pub const CAPS0_VOLT_3P3: u32 = 1 << 24;
/// `CAPABILITIES0`: Voltage Support 3.0 V (bit 25).
pub const CAPS0_VOLT_3P0: u32 = 1 << 25;
/// `CAPABILITIES0`: Voltage Support 1.8 V (bit 26).
pub const CAPS0_VOLT_1P8: u32 = 1 << 26;

// Clock Control (0x2C) bits.
/// `CLOCK_CONTROL`: Internal Clock Enable (bit 0).
pub const CLOCK_INT_EN: u16 = 1 << 0;
/// `CLOCK_CONTROL`: Internal Clock Stable (bit 1).
pub const CLOCK_INT_STABLE: u16 = 1 << 1;
/// `CLOCK_CONTROL`: SD/eMMC Card Clock Enable (bit 2).
pub const CLOCK_CARD_EN: u16 = 1 << 2;
/// `CLOCK_CONTROL`: 10-bit `SDCLK_FREQ_SEL` divider mask (bits `[15:6]`).
pub const CLOCK_DIV_MASK: u16 = 0xFFC0;
/// `SDCLK_FREQ_SEL = 250` (`0xFA`): ~400 kHz on a 200 MHz `base_clk` (`#131`).
pub const CLOCK_DIV_400KHZ_200MHZ: u16 = 250;
/// `SDCLK_FREQ_SEL = 4` (`0x04`): ~25 MHz on a 200 MHz `base_clk` (`#131`).
pub const CLOCK_DIV_25MHZ_200MHZ: u16 = 4;
/// `SDCLK_FREQ_SEL = 2` (`0x02`): ~50 MHz on a 200 MHz `base_clk` (eMMC High-Speed SDR).
pub const CLOCK_DIV_50MHZ_200MHZ: u16 = 2;
/// `HOST_CONTROL1`: High Speed Enable bit (bit 2).
pub const HOST_CTRL1_HIGH_SPEED: u8 = 1 << 2;

// Host Control 2 bits.
/// `HOST_CONTROL2`: Host Version 4 Enable (bit 12).
pub const CTRL2_HOST_V4_ENABLE: u16 = 1 << 12;
/// `HOST_CONTROL2`: 64-bit Addressing Enable (bit 13).
pub const CTRL2_64BIT_ADDR: u16 = 1 << 13;

/// Polling interrupt enable mask for read-only non-CMDQ PIO commands/transfers (`#125`).
/// Matches `sdhci_cmdq_clear_set_irqs(0)` (`0x01FF_0003`) + `BUFFER_READ_READY` (`BIT(5)`)
/// = `0x01FF_0023` (keeps `SIGNAL_ENABLE = 0` for polled mode).
pub const POLL_INT_ENABLE_MASK: u32 = 0x01FF_0023;

const POLL_ITERS: u32 = 500_000;

// ADMA2 descriptor attribute bits.
/// ADMA2 descriptor attribute: Valid entry (bit 0).
pub const ADMA2_ATTR_VALID: u16 = 1 << 0;
/// ADMA2 descriptor attribute: End of descriptor table (bit 1).
pub const ADMA2_ATTR_END: u16 = 1 << 1;
/// ADMA2 descriptor attribute: Generate interrupt on completion (bit 2).
pub const ADMA2_ATTR_INT: u16 = 1 << 2;
/// ADMA2 descriptor action: Transfer data (`0b10 << 4`).
pub const ADMA2_ATTR_ACT_TRAN: u16 = 0b10 << 4;
/// ADMA2 descriptor action: Link to next descriptor table (`0b11 << 4`).
pub const ADMA2_ATTR_ACT_LINK: u16 = 0b11 << 4;

/// 32-bit address ADMA2 descriptor (8 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Adma2Desc {
    /// Descriptor attribute bits (`ADMA2_ATTR_*`).
    pub attr: u16,
    /// Transfer length in bytes (`0` encodes 65,536 bytes per spec).
    pub len: u16,
    /// 32-bit DMA buffer physical address.
    pub addr: u32,
}

impl Adma2Desc {
    /// Constructs a 32-bit ADMA2 transfer descriptor, optionally marking `END`.
    pub const fn transfer(addr: u32, len: u16, end: bool) -> Self {
        let mut attr = ADMA2_ATTR_VALID | ADMA2_ATTR_ACT_TRAN;
        if end {
            attr |= ADMA2_ATTR_END;
        }
        Self { attr, len, addr }
    }
}

/// 64-bit address ADMA2 v4 descriptor (16 bytes, aligned for 64-bit addressing).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Adma2Desc64 {
    /// Descriptor attribute bits (`ADMA2_ATTR_*`).
    pub attr: u16,
    /// Transfer length in bytes (`0` encodes 65,536 bytes per spec).
    pub len: u16,
    /// Low 32 bits of the DMA buffer physical address.
    pub addr_lo: u32,
    /// High 32 bits of the DMA buffer physical address.
    pub addr_hi: u32,
    /// Reserved descriptor field (must be `0`).
    pub reserved: u32,
}

impl Adma2Desc64 {
    /// Constructs a 64-bit ADMA2 v4 transfer descriptor, optionally marking `END`.
    pub const fn transfer(addr: u64, len: u16, end: bool) -> Self {
        let mut attr = ADMA2_ATTR_VALID | ADMA2_ATTR_ACT_TRAN;
        if end {
            attr |= ADMA2_ATTR_END;
        }
        Self {
            attr,
            len,
            addr_lo: addr as u32,
            addr_hi: (addr >> 32) as u32,
            reserved: 0,
        }
    }
}

// Command encoding.
impl RespType {
    /// Encodes the response type into the low bits of `SDHCI_COMMAND`.
    #[inline]
    pub const fn flags(self) -> u16 {
        match self {
            Self::None => CMD_RESP_NONE,
            Self::R1 => CMD_RESP_SHORT | CMD_CRC | CMD_INDEX,
            Self::R3 => CMD_RESP_SHORT,
            Self::R1b => CMD_RESP_SHORT_BUSY | CMD_CRC | CMD_INDEX,
            Self::R2 => CMD_RESP_LONG | CMD_CRC,
        }
    }
}

/// Encoded SDHCI command descriptor submitted to [`SdhciHost::send_command`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SdhciCmd {
    /// 6-bit MMC/SD command index (`0..=63`).
    pub index: u8,
    /// 32-bit command argument written to `SDHCI_ARGUMENT`.
    pub arg: u32,
    /// Low 6 bits written to `SDHCI_COMMAND` (response type, CRC/index checks, data present).
    pub flags: u16,
    /// Value written to `SDHCI_TRANSFER_MODE` when `has_data` is `true`.
    pub transfer_mode: u16,
    /// Whether this command transfers a data phase over the DAT lines.
    pub has_data: bool,
}

impl SdhciCmd {
    /// Builds a command descriptor with no data phase.
    pub const fn no_data(index: u8, arg: u32, flags: u16) -> Self {
        Self {
            index,
            arg,
            flags,
            transfer_mode: 0,
            has_data: false,
        }
    }

    const fn encode(cmd: MmcCommand, blocks: u16) -> Self {
        let mut encoded = Self::no_data(cmd.index, cmd.arg, cmd.response.flags());
        if blocks != 0 {
            encoded.has_data = true;
            encoded.flags |= CMD_DATA;
            encoded.transfer_mode = TRNS_READ;
            if blocks > 1 {
                encoded.transfer_mode |= TRNS_MULTI | TRNS_BLK_CNT_EN | TRNS_AUTO_CMD12;
            }
        }
        encoded
    }

    /// Builds `CMD0` (`GO_IDLE_STATE`).
    pub const fn go_idle() -> Self {
        Self::encode(MmcCommand::go_idle(), 0)
    }

    /// Builds `CMD1` (`SEND_OP_COND`) with the given OCR argument.
    pub const fn send_op_cond(ocr: u32) -> Self {
        Self::encode(MmcCommand::send_op_cond(ocr), 0)
    }

    /// Builds `CMD2` (`ALL_SEND_CID`).
    pub const fn all_send_cid() -> Self {
        Self::encode(MmcCommand::all_send_cid(), 0)
    }

    /// Builds `CMD3` (`SET_RELATIVE_ADDR`) assigning `rca`.
    pub const fn set_relative_addr(rca: u16) -> Self {
        Self::encode(MmcCommand::set_relative_addr(rca), 0)
    }

    /// Builds `CMD7` (`SELECT_CARD`) for `rca`.
    pub const fn select_card(rca: u16) -> Self {
        Self::encode(MmcCommand::select_card(rca), 0)
    }

    /// Builds `CMD13` (`SEND_STATUS`) for `rca`.
    pub const fn send_status(rca: u16) -> Self {
        Self::encode(MmcCommand::send_status(rca), 0)
    }

    /// Builds `CMD16` (`SET_BLOCKLEN`) with block length `len`.
    pub const fn set_blocklen(len: u32) -> Self {
        Self::encode(MmcCommand::set_blocklen(len), 0)
    }

    /// Builds `CMD8` (`SEND_EXT_CSD`) to read the 512-byte eMMC `EXT_CSD` register.
    pub const fn send_ext_csd() -> Self {
        Self::encode(MmcCommand::send_ext_csd(), 1)
    }

    /// Builds `CMD17` (`count <= 1`) or `CMD18` (`count > 1`) read command starting at `lba`.
    pub const fn read_blocks(lba: u32, count: u16) -> Self {
        Self::encode(
            MmcCommand::read_blocks(lba, count),
            if count == 0 { 1 } else { count },
        )
    }

    /// Encode the 16-bit `SDHCI_COMMAND` register value.
    #[inline]
    pub const fn encoded_cmd_reg(self) -> u16 {
        ((self.index as u16) << 8) | (self.flags & 0x3F)
    }
}

// Controller diagnostics.
/// Step tag recorded in [`SdhciDiag::last_step`]: no step executed yet.
pub const STEP_NONE: u8 = 0;
/// Step tag: MMIO probe executed.
pub const STEP_PROBE: u8 = 1;
/// Step tag: clock preparation or divider update.
pub const STEP_CLK_PREP: u8 = 2;
/// Step tag: `CMD17` (`READ_SINGLE_BLOCK`) sent.
pub const STEP_CMD17_SEND: u8 = 6;
/// Step tag: waiting for `BUFFER_READ_READY`.
pub const STEP_CMD17_BRR: u8 = 7;
/// Step tag: reading sector words from `SDHCI_BUFFER_DATA_PORT`.
pub const STEP_CMD17_DATA: u8 = 8;
/// Step tag: waiting for `INT_DATA_END`.
pub const STEP_CMD17_XFER_END: u8 = 9;
/// Step tag: single-block read completed.
pub const STEP_DONE: u8 = 10;

/// Snapshot of SDHCI controller diagnostics for serial/USB-CDC logging.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SdhciDiag {
    /// Raw `SDHCI_HOST_VERSION` register value.
    pub host_ver: u16,
    /// Raw `SDHCI_CAPABILITIES` (low 32-bit) register value.
    pub caps0: u32,
    /// Last sampled `SDHCI_PRESENT_STATE` value.
    pub present_state: u32,
    /// Last sampled `SDHCI_INT_STATUS` value.
    pub int_status: u32,
    /// Last `SDHCI_INT_STATUS` value observed when an error occurred.
    pub last_err: u32,
    /// High 16 bits (`SDHCI_ERROR_INT_STATUS`) from the last error interrupt.
    pub err_int: u16,
    /// Most recent `STEP_*` diagnostic tag.
    pub last_step: u8,
    /// Most recent `INIT_STAGE_*` diagnostic tag.
    pub init_stage: u8,
    /// Raw `SDHCI_POWER_CONTROL` register value.
    pub pwr_reg: u8,
    /// Raw `SDHCI_CLOCK_CONTROL` register value.
    pub clk_ctl: u16,
    /// Raw `SDHCI_HOST_CONTROL1` register value.
    pub host_ctl1: u8,
    /// Raw `SDHCI_HOST_CONTROL2` register value.
    pub host_ctl2: u16,
    /// Raw `SDHCI_INT_ENABLE` register value.
    pub int_enable: u32,
    /// Vendor `CORE_VENDOR_SPEC` register value (`0` if unavailable).
    pub vendor_spec: u32,
    /// Vendor `CORE_PWRCTL_STATUS` register value (`0` if unavailable).
    pub pwrctl_status: u32,
    /// Vendor `CORE_HC_MODE` register value (`0` if unavailable).
    pub hc_mode: u32,
    /// Command Queueing Engine configuration register value (`0` if unavailable).
    pub cqe_cfg: u32,
    /// Last `CMD1` OCR response (`resp[0]`).
    pub ocr: u32,
    /// Last command `SDHCI_RESPONSE_0` value.
    pub resp0: u32,
    /// Total 512-byte data sectors read by CMD17 and CMD18.
    pub blocks_read: u64,
    /// Reported card capacity in 512-byte sectors (`0` if unknown).
    pub total_blocks: u64,
}

impl SdhciDiag {
    const EMPTY: Self = Self {
        host_ver: 0,
        caps0: 0,
        present_state: 0,
        int_status: 0,
        last_err: 0,
        err_int: 0,
        last_step: STEP_NONE,
        init_stage: INIT_STAGE_ABL_DIRECT,
        pwr_reg: 0,
        clk_ctl: 0,
        host_ctl1: 0,
        host_ctl2: 0,
        int_enable: 0,
        vendor_spec: 0,
        pwrctl_status: 0,
        hc_mode: 0,
        cqe_cfg: 0,
        ocr: 0,
        resp0: 0,
        blocks_read: 0,
        total_blocks: 0,
    };
}

/// Strictly read-only SDHCI v4/v5 host controller driver using polled PIO transfers.
pub struct SdhciHost {
    profile: SdhciProfile,
    card: MmcCard,
    diag: SdhciDiag,
    poll_limit: u32,
    delay_fn: Option<fn(u64)>,
}

impl SdhciHost {
    /// Creates a new host controller bound to `profile`.
    ///
    /// # Safety
    /// The caller must ensure that any non-zero `profile.base` (plus `profile.sdhci_off`
    /// and any attached `profile.vendor_ops` registers) and any `profile.cmdq_base`
    /// (plus `CQE_CFG_OFFSET`) map valid, aligned, read/write device MMIO for the
    /// lifetime of this host, with exclusive access (no conflicting concurrent driver).
    pub const unsafe fn from_profile(profile: SdhciProfile) -> Self {
        Self {
            profile,
            card: MmcCard::new(profile.default_rca, profile.high_capacity),
            diag: SdhciDiag::EMPTY,
            poll_limit: POLL_ITERS,
            delay_fn: None,
        }
    }

    /// Creates a generic standard-SDHCI host at MMIO `base` with no vendor extensions.
    ///
    /// # Safety
    /// If `base != 0`, it must map a valid, aligned, read/write standard SDHCI MMIO
    /// register frame for the lifetime of this host, with exclusive access.
    pub const unsafe fn new(base: usize) -> Self {
        // SAFETY: Forwarded from this function's `# Safety` contract.
        unsafe { Self::from_profile(SdhciProfile::generic_mmio(base, 0)) }
    }

    /// Creates a host at MMIO `base` with an attached static vendor hook implementation.
    ///
    /// # Safety
    /// If `base != 0`, `base` (covering both the standard SDHCI frame and every
    /// register accessed by `vendor_ops`) must map valid, aligned, read/write device
    /// MMIO for the lifetime of this host, with exclusive access.
    pub const unsafe fn with_vendor_profile(
        base: usize,
        vendor_ops: &'static dyn SdhciVendorOps,
    ) -> Self {
        // SAFETY: Forwarded from this function's `# Safety` contract.
        unsafe {
            Self::from_profile(SdhciProfile {
                base,
                sdhci_off: 0x000,
                cmdq_base: None,
                spi_irq: 0,
                default_rca: 1,
                high_capacity: true,
                reuse_bootloader_init: true,
                vendor_ops: Some(vendor_ops),
            })
        }
    }

    /// Installs or clears the vendor hook implementation.
    pub fn set_vendor_ops(&mut self, ops: Option<&'static dyn SdhciVendorOps>) {
        self.profile.vendor_ops = ops;
    }

    /// Returns the attached vendor hook implementation, if any.
    pub const fn vendor_ops(&self) -> Option<&'static dyn SdhciVendorOps> {
        self.profile.vendor_ops
    }

    /// Read the vendor `DLL_STATUS` register if a vendor hook is attached.
    pub fn read_vendor_dll_status(&self) -> Option<u32> {
        // SAFETY: Caller contract requires `self.profile.base` to map readable vendor MMIO.
        self.profile
            .vendor_ops
            .and_then(|ops| unsafe { ops.read_vendor_reg(self.profile.base, VENDOR_REG_DLL_STATUS) })
    }

    /// Read the vendor `VENDOR_SPEC` register if a vendor hook is attached.
    pub fn read_vendor_spec(&self) -> Option<u32> {
        // SAFETY: Caller contract requires `self.profile.base` to map readable vendor MMIO.
        self.profile
            .vendor_ops
            .and_then(|ops| unsafe { ops.read_vendor_reg(self.profile.base, VENDOR_REG_VENDOR_SPEC) })
    }

    /// Read the vendor `PWRCTL_STATUS` register if a vendor hook is attached.
    pub fn read_vendor_pwrctl_status(&self) -> Option<u32> {
        // SAFETY: Caller contract requires `self.profile.base` to map readable vendor MMIO.
        self.profile.vendor_ops.and_then(|ops| unsafe {
            ops.read_vendor_reg(self.profile.base, VENDOR_REG_PWRCTL_STATUS)
        })
    }

    /// Returns a reference to the board/SoC [`SdhciProfile`].
    pub const fn profile(&self) -> &SdhciProfile {
        &self.profile
    }

    /// Returns the configured controller aperture base address.
    pub const fn base(&self) -> usize {
        self.profile.base
    }

    /// Returns the base address of the standard SDHCI register frame.
    pub const fn sdhci_base(&self) -> usize {
        self.profile.base + self.profile.sdhci_off
    }

    /// Returns the last tracked [`CardState`].
    pub const fn state(&self) -> CardState {
        self.card.state
    }

    /// Sets the relative card address (`RCA`) used for `CMD3`, `CMD7`, and `CMD13`.
    pub fn set_rca(&mut self, rca: u16) {
        self.card.rca = rca;
    }

    /// Sets the bounded iteration limit for register polling loops (clamped to `>= 1`).
    pub fn set_poll_limit(&mut self, iters: u32) {
        self.poll_limit = iters.max(1);
    }

    /// Attach a calibrated microsecond delay callback (e.g. ARM generic timer).
    pub fn set_delay_fn(&mut self, delay_us: fn(u64)) {
        self.delay_fn = Some(delay_us);
    }

    /// Updates the known card sector count, block size, and addressing mode.
    pub fn set_card_geometry(&mut self, block_count: u64, block_size: usize, high_capacity: bool) {
        self.card.block_count = block_count;
        self.card.block_size = block_size;
        self.card.high_capacity = high_capacity;
    }

    /// Returns the known total sector count (`0` if not yet populated).
    pub const fn total_blocks(&self) -> u64 {
        self.card.block_count
    }

    /// Parse `SEC_COUNT` (`EXT_CSD[215:212]`, little-endian u32) from a 512-byte
    /// eMMC EXT_CSD response.
    #[inline]
    pub const fn parse_ext_csd_sec_count(ext_csd: &[u8; SECTOR_SIZE]) -> u64 {
        MmcCard::sector_count(ext_csd)
    }

    /// Read SEC_COUNT via CMD8 without counting it as a data sector.
    pub fn read_ext_csd_sec_count(&mut self) -> Result<u64, StorageError> {
        mmc::read_ext_csd(self)
    }

    #[inline]
    fn read32(&self, off: usize) -> u32 {
        // SAFETY: Caller contract requires `self.sdhci_base() + off` to map readable, aligned SDHCI MMIO.
        unsafe { read_volatile((self.sdhci_base() + off) as *const u32) }
    }

    #[inline]
    fn write32(&self, off: usize, val: u32) {
        // SAFETY: Caller contract requires `self.sdhci_base() + off` to map writable, aligned SDHCI MMIO.
        unsafe { write_volatile((self.sdhci_base() + off) as *mut u32, val) }
    }

    #[inline]
    fn read16(&self, off: usize) -> u16 {
        // SAFETY: Caller contract requires `self.sdhci_base() + off` to map readable, aligned SDHCI MMIO.
        unsafe { read_volatile((self.sdhci_base() + off) as *const u16) }
    }

    #[inline]
    fn write16(&self, off: usize, val: u16) {
        // SAFETY: Caller contract requires `self.sdhci_base() + off` to map writable, aligned SDHCI MMIO.
        unsafe { write_volatile((self.sdhci_base() + off) as *mut u16, val) }
    }

    #[inline]
    fn read8(&self, off: usize) -> u8 {
        // SAFETY: Caller contract requires `self.sdhci_base() + off` to map readable SDHCI MMIO.
        unsafe { read_volatile((self.sdhci_base() + off) as *const u8) }
    }

    #[inline]
    fn write8(&self, off: usize, val: u8) {
        // SAFETY: Caller contract requires `self.sdhci_base() + off` to map writable SDHCI MMIO.
        unsafe { write_volatile((self.sdhci_base() + off) as *mut u8, val) }
    }

    /// Reads the raw `SDHCI_HOST_VERSION` register.
    pub fn host_version(&self) -> u16 {
        self.read16(SDHCI_HOST_VERSION)
    }

    /// Reads `(CAPABILITIES0, CAPABILITIES1)` from the standard SDHCI frame.
    pub fn capabilities(&self) -> (u32, u32) {
        (
            self.read32(SDHCI_CAPABILITIES),
            self.read32(SDHCI_CAPABILITIES_1),
        )
    }

    /// Returns a copy of the cached [`SdhciDiag`] snapshot.
    pub const fn diag(&self) -> SdhciDiag {
        SdhciDiag {
            ocr: self.card.ocr,
            init_stage: self.card.init_stage,
            total_blocks: self.card.block_count,
            ..self.diag
        }
    }

    /// Samples live standard, vendor, and CQE registers into [`Self::diag`] and returns it.
    pub fn snapshot_diag(&mut self) -> SdhciDiag {
        if self.profile.base != 0 {
            self.diag.host_ver = self.read16(SDHCI_HOST_VERSION);
            self.diag.caps0 = self.read32(SDHCI_CAPABILITIES);
            self.diag.present_state = self.read32(SDHCI_PRESENT_STATE);
            self.diag.int_status = self.read32(SDHCI_INT_STATUS);
            self.diag.err_int = self.read16(SDHCI_ERROR_INT_STATUS);
            self.diag.pwr_reg = self.read8(SDHCI_POWER_CONTROL);
            self.diag.clk_ctl = self.read16(SDHCI_CLOCK_CONTROL);
            self.diag.host_ctl1 = self.read8(SDHCI_HOST_CONTROL1);
            self.diag.host_ctl2 = self.read16(SDHCI_HOST_CONTROL2);
            self.diag.int_enable = self.read32(SDHCI_INT_ENABLE);

            if let Some(ops) = self.profile.vendor_ops {
                // SAFETY: Caller contract requires `self.profile.base` to map readable vendor MMIO.
                let (vendor_spec, pwrctl_status, hc_mode) =
                    unsafe { ops.snapshot_vendor(self.profile.base) };
                self.diag.vendor_spec = vendor_spec;
                self.diag.pwrctl_status = pwrctl_status;
                self.diag.hc_mode = hc_mode;
            }
            self.snapshot_cqe();
        }
        self.diag()
    }

    /// Ensure normal & error interrupt status bits are latched for polled non-CMDQ
    /// PIO mode (`0x01FF_0023`) and keep `SIGNAL_ENABLE = 0` so no GIC IRQs fire.
    /// Explicitly replaces any CMDQ-mode mask (`0xFFFF_C000`) left by ABL (`#125`).
    #[inline]
    fn ensure_poll_int_enabled(&mut self) {
        let int_en = self.read32(SDHCI_INT_ENABLE);
        if (int_en & POLL_INT_ENABLE_MASK) != POLL_INT_ENABLE_MASK {
            self.write32(SDHCI_INT_ENABLE, POLL_INT_ENABLE_MASK);
        }
        self.write32(SDHCI_SIGNAL_ENABLE, 0);
        self.diag.int_enable = self.read32(SDHCI_INT_ENABLE);
    }

    /// Select a valid bus voltage from `CAPABILITIES0` (`0x0B` = 1.8V+ON on SM6125,
    /// `0x0F` = 3.3V+ON when 3.3V is supported) and wait 10 ms to settle (`#131`).
    pub const fn select_power_ctrl_from_caps(caps0: u32) -> u8 {
        if (caps0 & CAPS0_VOLT_1P8) != 0 && (caps0 & CAPS0_VOLT_3P3) == 0 {
            PWR_1P8_ON
        } else if (caps0 & CAPS0_VOLT_3P3) != 0 {
            PWR_3P3_ON
        } else if (caps0 & CAPS0_VOLT_3P0) != 0 {
            PWR_VOLT_3P0 | PWR_BUS_ON
        } else {
            PWR_1P8_ON
        }
    }

    /// Encode a 10-bit `SDCLK_FREQ_SEL` divider into `SDHCI_CLOCK_CONTROL (0x2C)`.
    #[inline]
    pub const fn encode_clk_ctrl(div: u16, internal_en: bool, sd_clk_en: bool) -> u16 {
        let clamped = div & 0x03FF;
        let lo = (clamped & 0x00FF) << 8;
        let hi = ((clamped >> 8) & 0x0003) << 6;
        let mut reg = lo | hi;
        if internal_en {
            reg |= CLOCK_INT_EN;
        }
        if sd_clk_en {
            reg |= CLOCK_CARD_EN;
        }
        reg
    }

    /// Power on the eMMC bus if currently off (`SDHCI_POWER_CONTROL == 0`).
    fn ensure_bus_powered(&mut self) {
        let cur = self.read8(SDHCI_POWER_CONTROL);
        self.diag.pwr_reg = cur;
        if (cur & PWR_BUS_ON) != 0 {
            return;
        }
        let caps0 = self.read32(SDHCI_CAPABILITIES);
        self.diag.caps0 = caps0;
        let val = Self::select_power_ctrl_from_caps(caps0);
        self.write8(SDHCI_POWER_CONTROL, val);
        self.diag.pwr_reg = self.read8(SDHCI_POWER_CONTROL);
        self.delay_us(10_000);
    }

    /// Program the 10-bit `SDCLK_FREQ_SEL` divider safely (`SD_CLK_EN` off -> write
    /// divider + `INT_EN` -> wait `STABLE` -> enable `SD_CLK_EN`).
    pub fn set_clock_divider(&mut self, div: u16) -> Result<(), StorageError> {
        self.diag.last_step = STEP_CLK_PREP;
        self.write16(SDHCI_CLOCK_CONTROL, Self::encode_clk_ctrl(div, true, false));
        self.wait_clock_stable()?;
        self.write16(SDHCI_CLOCK_CONTROL, Self::encode_clk_ctrl(div, true, true));
        self.diag.clk_ctl = self.read16(SDHCI_CLOCK_CONTROL);
        Ok(())
    }

    /// Ensure `INTERNAL_CLK_EN` + `SD_CLK_EN` are active. If the bootloader left
    /// a zero divider (`div == 0`), programs `CLOCK_DIV_400KHZ_200MHZ` (`0xFA`)
    /// so the card is never driven at an un-divided 200 MHz base clock (`#131`).
    fn ensure_clock_running(&mut self) -> Result<(), StorageError> {
        self.diag.last_step = STEP_CLK_PREP;
        let mut clk = self.read16(SDHCI_CLOCK_CONTROL);
        self.diag.clk_ctl = clk;
        if (clk & CLOCK_DIV_MASK) == 0 {
            return self.set_clock_divider(CLOCK_DIV_400KHZ_200MHZ);
        }
        if (clk & CLOCK_INT_EN) == 0 {
            clk |= CLOCK_INT_EN;
            self.write16(SDHCI_CLOCK_CONTROL, clk);
        }
        if (clk & CLOCK_INT_STABLE) == 0 {
            self.wait_clock_stable()?;
            clk = self.read16(SDHCI_CLOCK_CONTROL);
        }
        if (clk & CLOCK_CARD_EN) == 0 {
            clk |= CLOCK_CARD_EN;
            self.write16(SDHCI_CLOCK_CONTROL, clk);
        }
        self.diag.clk_ctl = self.read16(SDHCI_CLOCK_CONTROL);
        Ok(())
    }

    /// Strictly read-only eMMC card identification (`CMD0 -> CMD1 -> CMD2 -> CMD3 -> CMD7`).
    /// Configures 1.8V bus power (from `CAPABILITIES0`), `TIMEOUT_CONTROL = 0x0E`,
    /// ~400 kHz clock (`div = 250` on 200 MHz `base_clk`), and polling `INT_ENABLE = 0x01FF_0023`.
    /// Never issues `RESET_ALL` or any write/erase command.
    pub fn init_emmc_card_readonly(&mut self) -> Result<(), StorageError> {
        self.prepare_pio()?;
        self.ensure_bus_powered();
        self.set_timing(Timing::Identification)?;
        self.clear_int_status(INT_ALL_MASK);

        let result = mmc::init_card(self);
        if result.is_ok() || result == Err(StorageError::Timeout) {
            self.snapshot_diag();
        }
        result
    }

    /// Safe non-destructive bus probe: verifies the MMIO aperture responds with
    /// valid `HOST_VERSION` and `CAPABILITIES0` (neither `0` nor all-ones).
    pub fn probe(&mut self) -> Result<SdhciDiag, StorageError> {
        if self.profile.base == 0 {
            return Err(StorageError::NotInitialized);
        }
        self.diag.last_step = STEP_PROBE;
        let d = self.snapshot_diag();
        if d.host_ver == 0 || d.host_ver == 0xFFFF || d.caps0 == 0 || d.caps0 == 0xFFFF_FFFF {
            return Err(StorageError::CardAbsent);
        }
        Ok(d)
    }

    /// Issues a software reset for the bits selected in `mask` (`RESET_*`).
    pub fn reset(&mut self, mask: u8) -> Result<(), StorageError> {
        self.write8(SDHCI_SOFTWARE_RESET, mask);
        for _ in 0..self.poll_limit {
            if (self.read8(SDHCI_SOFTWARE_RESET) & mask) == 0 {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(StorageError::Timeout)
    }

    /// Enables Host Controller v4 mode and 64-bit addressing in `SDHCI_HOST_CONTROL2`.
    pub fn enable_v4_64bit(&mut self) {
        let ctrl2 = self.read16(SDHCI_HOST_CONTROL2);
        self.write16(
            SDHCI_HOST_CONTROL2,
            ctrl2 | CTRL2_HOST_V4_ENABLE | CTRL2_64BIT_ADDR,
        );
    }

    /// Waits with bounded polling for `CLOCK_INT_STABLE` in `SDHCI_CLOCK_CONTROL`.
    pub fn wait_clock_stable(&self) -> Result<(), StorageError> {
        for _ in 0..self.poll_limit {
            if (self.read16(SDHCI_CLOCK_CONTROL) & CLOCK_INT_STABLE) != 0 {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(StorageError::Timeout)
    }

    /// Bounded wait for `CMD_INHIBIT` (and optionally `DAT_INHIBIT`) to clear.
    pub fn wait_inhibit_clear(&mut self, need_data: bool) -> Result<(), StorageError> {
        let mask = PRESENT_CMD_INHIBIT | if need_data { PRESENT_DATA_INHIBIT } else { 0 };
        for _ in 0..self.poll_limit {
            let st = self.read32(SDHCI_PRESENT_STATE);
            self.diag.present_state = st;
            if (st & mask) == 0 {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(StorageError::Timeout)
    }

    /// Clear normal and error interrupt status bits (`0x30..0x34`).
    #[inline]
    fn clear_int_status(&self, mask: u32) {
        self.write32(SDHCI_INT_STATUS, mask);
    }

    /// Basic controller reset and polled interrupt mask setup.
    /// Does not re-tune vendor HS400 DLL; prefer `probe()` when reusing ABL state.
    pub fn init_controller(&mut self) -> Result<(), StorageError> {
        self.probe()?;
        self.reset(RESET_ALL)?;
        self.enable_v4_64bit();
        self.write8(SDHCI_TIMEOUT_CONTROL, 0x0E);
        self.write32(SDHCI_INT_ENABLE, INT_ALL_MASK);
        self.write32(SDHCI_SIGNAL_ENABLE, 0);
        self.clear_int_status(INT_ALL_MASK);
        let clk = self.read16(SDHCI_CLOCK_CONTROL);
        self.write16(SDHCI_CLOCK_CONTROL, clk | CLOCK_INT_EN);
        self.wait_clock_stable()?;
        let clk = self.read16(SDHCI_CLOCK_CONTROL);
        self.write16(SDHCI_CLOCK_CONTROL, clk | CLOCK_CARD_EN);
        self.card.state = CardState::Idle;
        Ok(())
    }

    /// Issue a read-only SDHCI command with explicit response type.
    /// Rejects all write/erase commands with [`StorageError::ReadOnly`].
    pub fn issue_cmd(
        &mut self,
        cmd: u8,
        arg: u32,
        resp_type: RespType,
    ) -> Result<[u32; 4], StorageError> {
        self.send_command(SdhciCmd::no_data(cmd, arg, resp_type.flags()))
    }

    /// Sends a pre-built read-only [`SdhciCmd`] and returns its four 32-bit response words.
    ///
    /// Rejects all write/erase/program/lock commands with [`StorageError::ReadOnly`].
    pub fn send_command(&mut self, cmd: SdhciCmd) -> Result<[u32; 4], StorageError> {
        if is_forbidden_write_cmd(cmd.index) {
            return Err(StorageError::ReadOnly);
        }
        if self.profile.base == 0 {
            return Err(StorageError::NotInitialized);
        }
        // Always ensure status bits latch BEFORE issuing any command so INT_STATUS
        // never stays stuck at 0 when the bootloader cleared INT_ENABLE.
        self.ensure_poll_int_enabled();
        self.wait_inhibit_clear(cmd.has_data)?;

        self.clear_int_status(INT_ALL_MASK);
        self.write32(SDHCI_ARGUMENT, cmd.arg);
        if cmd.has_data {
            self.write16(SDHCI_TRANSFER_MODE, cmd.transfer_mode);
        }
        self.write16(SDHCI_COMMAND, cmd.encoded_cmd_reg());

        // Commands with no response complete on `INT_RESPONSE` (command complete)
        // in SDHCI polled mode.
        self.wait_int(INT_RESPONSE, StorageError::CommandError)?;
        let resp0 = self.read32(SDHCI_RESPONSE_0);
        self.diag.resp0 = resp0;
        Ok([
            resp0,
            self.read32(SDHCI_RESPONSE_1),
            self.read32(SDHCI_RESPONSE_2),
            self.read32(SDHCI_RESPONSE_3),
        ])
    }

    fn wait_int(&mut self, mask: u32, error: StorageError) -> Result<(), StorageError> {
        for _ in 0..self.poll_limit {
            let irq = self.read32(SDHCI_INT_STATUS);
            self.diag.int_status = irq;
            if (irq & (INT_ERROR | INT_ERROR_MASK)) != 0 {
                self.diag.last_err = irq;
                self.diag.err_int = (irq >> 16) as u16;
                self.clear_int_status(INT_ERROR | INT_ERROR_MASK);
                let _ = self.reset(RESET_CMD | RESET_DATA);
                return Err(error);
            }
            if (irq & mask) != 0 {
                self.clear_int_status(mask);
                return Ok(());
            }
            core::hint::spin_loop();
        }
        let _ = self.snapshot_diag();
        Err(StorageError::Timeout)
    }

    // Polled transfers for EXT_CSD and sector reads.
    fn prepare_pio(&mut self) -> Result<(), StorageError> {
        if self.profile.base == 0 {
            return Err(StorageError::NotInitialized);
        }
        self.disable_cqe_if_enabled();
        if let Some(ops) = self.profile.vendor_ops {
            // SAFETY: Caller contract requires `self.profile.base` to map read/write vendor MMIO.
            self.diag.pwrctl_status = unsafe { ops.clear_pending_pwrctl(self.profile.base) };
        }
        self.ensure_poll_int_enabled();
        self.write8(SDHCI_TIMEOUT_CONTROL, 0x0E);

        Ok(())
    }

    fn read_data(&mut self, cmd: MmcCommand, buf: &mut [u8]) -> Result<[u32; 4], StorageError> {
        if self.base() == 0 {
            return Err(StorageError::NotInitialized);
        }
        let count = buf.len() / SECTOR_SIZE;
        if count == 0 || count > MAX_MULTI_BLOCKS || buf.len() != count * SECTOR_SIZE {
            return Err(StorageError::UnalignedBuffer);
        }
        let sectors = matches!(
            cmd.index,
            CMD17_READ_SINGLE_BLOCK | CMD18_READ_MULTIPLE_BLOCK
        );
        // Sector requests already prepared the bus. CMD8 may run independently.
        if !sectors {
            self.ensure_poll_int_enabled();
        }
        self.write16(SDHCI_BLOCK_SIZE, SECTOR_SIZE as u16);
        self.write16(SDHCI_BLOCK_COUNT, count as u16);
        if sectors {
            self.diag.last_step = STEP_CMD17_SEND;
        }
        let resp = self.send_command(SdhciCmd::encode(cmd, count as u16))?;
        for block in buf.chunks_exact_mut(SECTOR_SIZE) {
            if sectors {
                self.diag.last_step = STEP_CMD17_BRR;
            }
            self.wait_int(INT_BUFFER_READ_READY, StorageError::DataError)?;
            if sectors {
                self.diag.last_step = STEP_CMD17_DATA;
            }
            for dst in block.chunks_exact_mut(4) {
                dst.copy_from_slice(&self.read32(SDHCI_BUFFER_DATA_PORT).to_le_bytes());
            }
        }
        if sectors {
            self.diag.last_step = STEP_CMD17_XFER_END;
        }
        self.wait_int(INT_DATA_END, StorageError::DataError)?;
        if sectors {
            self.diag.last_step = STEP_DONE;
            self.diag.blocks_read = self.diag.blocks_read.saturating_add(count as u64);
        }
        Ok(resp)
    }

    /// Read a single 512-byte sector using polled 32-bit PIO reads from
    /// `SDHCI_BUFFER_DATA_PORT (0x20)`.
    ///
    /// If the bootloader left `POWER_CONTROL == 0` or `CLK_CTL` divider `== 0`,
    /// performs full strictly read-only eMMC initialization (`CMD0..CMD7` at
    /// ~400 kHz, 1.8V bus power) before issuing `CMD17`.
    pub fn read_block_pio(
        &mut self,
        lba: u64,
        buf: &mut [u8; SECTOR_SIZE],
    ) -> Result<(), StorageError> {
        block::read_chunk(self, lba, buf)
    }

    /// Read `count` (`1..=MAX_MULTI_BLOCKS`) contiguous 512-byte sectors using
    /// `CMD18` (`READ_MULTIPLE_BLOCK`) with controller `AUTO_CMD12` and polled PIO.
    pub fn read_blocks_multi_pio(
        &mut self,
        lba: u64,
        count: u16,
        buf: &mut [u8],
    ) -> Result<(), StorageError> {
        if self.profile.base == 0 {
            return Err(StorageError::NotInitialized);
        }
        let n = usize::from(count);
        if n == 0 || n > MAX_MULTI_BLOCKS {
            return Err(StorageError::OutOfBounds);
        }
        if buf.len() != n * SECTOR_SIZE {
            return Err(StorageError::UnalignedBuffer);
        }
        if n == 1 {
            let mut sector = [0u8; SECTOR_SIZE];
            self.read_block_pio(lba, &mut sector)?;
            buf.copy_from_slice(&sector);
            return Ok(());
        }

        block::read_chunk(self, lba, buf)
    }

    /// Run minimal eMMC identification sequence (`CMD0 -> CMD1 -> CMD2 -> CMD3 -> CMD7`).
    pub fn identify_emmc(&mut self) -> Result<(), StorageError> {
        mmc::identify(
            self,
            Identification::Minimal {
                attempts: self.poll_limit,
            },
        )
    }
}

impl MmcHostOps for SdhciHost {
    fn card(&mut self) -> &mut MmcCard {
        &mut self.card
    }

    fn request(
        &mut self,
        cmd: MmcCommand,
        data: Option<&mut [u8]>,
    ) -> Result<[u32; 4], StorageError> {
        match data {
            Some(buf) => self.read_data(cmd, buf),
            None => self.send_command(SdhciCmd::encode(cmd, 0)),
        }
    }

    fn trace_step(&mut self, step: u8) {
        self.diag.last_step = step;
    }

    fn delay_us(&self, us: u64) {
        if let Some(f) = self.delay_fn {
            f(us);
        } else {
            let spins = us.saturating_mul(200);
            for _ in 0..spins {
                core::hint::spin_loop();
            }
        }
    }

    fn set_timing(&mut self, timing: Timing) -> Result<(), StorageError> {
        match timing {
            Timing::Identification => self.set_clock_divider(CLOCK_DIV_400KHZ_200MHZ),
            Timing::Legacy => self.set_clock_divider(CLOCK_DIV_25MHZ_200MHZ),
            Timing::HighSpeed => {
                self.wait_inhibit_clear(true)?;
                let hc1 = self.read8(SDHCI_HOST_CONTROL1);
                self.write8(SDHCI_HOST_CONTROL1, hc1 | HOST_CTRL1_HIGH_SPEED);
                let result = self.set_clock_divider(CLOCK_DIV_50MHZ_200MHZ);
                if result.is_err() {
                    self.write8(SDHCI_HOST_CONTROL1, hc1 & !HOST_CTRL1_HIGH_SPEED);
                }
                result
            }
        }
    }

    fn prepare_read(&mut self) -> Result<(), StorageError> {
        self.prepare_pio()?;
        if self.card.state != CardState::Transfer {
            let pwr = self.read8(SDHCI_POWER_CONTROL);
            let clk = self.read16(SDHCI_CLOCK_CONTROL);
            self.diag.pwr_reg = pwr;
            self.diag.clk_ctl = clk;
            if (pwr & PWR_BUS_ON) == 0 || (clk & CLOCK_DIV_MASK) == 0 {
                self.init_emmc_card_readonly()?;
            } else {
                self.ensure_clock_running()?;

                if self.profile.reuse_bootloader_init {
                    mmc::resume_card(self);
                }
            }
        }
        Ok(())
    }
}

impl BlockDevice for SdhciHost {
    fn block_size(&self) -> usize {
        self.card.block_size
    }

    fn block_count(&self) -> u64 {
        self.card.block_count
    }

    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        block::read_blocks(self, lba, buf)
    }

    fn write_blocks(&mut self, _lba: u64, _buf: &[u8]) -> Result<(), StorageError> {
        Err(StorageError::ReadOnly)
    }
}
