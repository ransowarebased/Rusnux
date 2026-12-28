//! Strictly read-only SD Host Controller v4/v5 (SDHCI) PIO driver.
//!
//! Designed for generic multi-OEM AArch64 platforms; all SoC/board MMIO bases,
//! IRQs, and vendor register offsets live in [`SdhciProfile`] /
//! [`SdhciMsmVendorRegs`].
//!
//! **Safety invariant**: This driver is strictly read-only. Write and erase
//! commands (`CMD24`, `CMD25`, `CMD35`, `CMD36`, `CMD38`) are unconditionally
//! rejected with [`StorageError::ReadOnly`], and [`BlockDevice::write_blocks`]
//! always returns `Err(StorageError::ReadOnly)`.

use core::ptr::{read_volatile, write_volatile};

use crate::{BlockDevice, StorageError};

#[path = "sdhci-msm.rs"]
mod msm;
#[path = "sdhci-selftest.rs"]
mod selftest;

pub use msm::*;
pub use selftest::selftest_sdhci;

/// CQE Configuration register offset relative to `cmdq_base` (`#125`).
pub const CQE_CFG_OFFSET: usize = 0x08;
/// `CQE_CFG_OFFSET` bit 0: Command Queueing Engine enable (`#125`).
pub const CQE_CFG_ENABLE: u32 = 1 << 0;

// Qualcomm `CORE_PWRCTL_STATUS` / `CTL` bits (`#125`).
const PWRCTL_BUS_OFF: u32 = 1 << 0;
const PWRCTL_BUS_ON: u32 = 1 << 1;
const PWRCTL_IO_LOW: u32 = 1 << 2;
const PWRCTL_IO_HIGH: u32 = 1 << 3;
const VENDOR_SPEC_IO_SIG_LOW: u32 = 1 << 16;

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

// Host Control 2 bits.
/// `HOST_CONTROL2`: Host Version 4 Enable (bit 12).
pub const CTRL2_HOST_V4_ENABLE: u16 = 1 << 12;
/// `HOST_CONTROL2`: 64-bit Addressing Enable (bit 13).
pub const CTRL2_64BIT_ADDR: u16 = 1 << 13;

// Common MMC/eMMC commands.
/// MMC command `CMD0`: `GO_IDLE_STATE`.
pub const CMD0_GO_IDLE_STATE: u8 = 0;
/// MMC command `CMD1`: `SEND_OP_COND`.
pub const CMD1_SEND_OP_COND: u8 = 1;
/// MMC command `CMD2`: `ALL_SEND_CID`.
pub const CMD2_ALL_SEND_CID: u8 = 2;
/// MMC command `CMD3`: `SET_RELATIVE_ADDR`.
pub const CMD3_SET_RELATIVE_ADDR: u8 = 3;
/// MMC command `CMD7`: `SELECT_CARD` / `DESELECT_CARD`.
pub const CMD7_SELECT_CARD: u8 = 7;
/// MMC command `CMD8`: `SEND_EXT_CSD`.
pub const CMD8_SEND_EXT_CSD: u8 = 8;
/// MMC command `CMD13`: `SEND_STATUS`.
pub const CMD13_SEND_STATUS: u8 = 13;
/// MMC command `CMD16`: `SET_BLOCKLEN`.
pub const CMD16_SET_BLOCKLEN: u8 = 16;
/// MMC command `CMD17`: `READ_SINGLE_BLOCK`.
pub const CMD17_READ_SINGLE_BLOCK: u8 = 17;
/// MMC command `CMD18`: `READ_MULTIPLE_BLOCK`.
pub const CMD18_READ_MULTIPLE_BLOCK: u8 = 18;

// Forbidden write/erase/program/lock commands (always rejected in this read-only driver).
/// Forbidden MMC command `CMD24`: `WRITE_SINGLE_BLOCK`.
pub const CMD24_WRITE_SINGLE_BLOCK: u8 = 24;
/// Forbidden MMC command `CMD25`: `WRITE_MULTIPLE_BLOCK`.
pub const CMD25_WRITE_MULTIPLE_BLOCK: u8 = 25;
/// Forbidden MMC command `CMD26`: `PROGRAM_CID`.
pub const CMD26_PROGRAM_CID: u8 = 26;
/// Forbidden MMC command `CMD27`: `PROGRAM_CSD`.
pub const CMD27_PROGRAM_CSD: u8 = 27;
/// Forbidden MMC command `CMD35`: `ERASE_GROUP_START`.
pub const CMD35_ERASE_GROUP_START: u8 = 35;
/// Forbidden MMC command `CMD36`: `ERASE_GROUP_END`.
pub const CMD36_ERASE_GROUP_END: u8 = 36;
/// Forbidden MMC command `CMD38`: `ERASE`.
pub const CMD38_ERASE: u8 = 38;
/// Forbidden MMC command `CMD42`: `LOCK_UNLOCK`.
pub const CMD42_LOCK_UNLOCK: u8 = 42;
/// Forbidden MMC command `CMD43`: `Q_MANAGEMENT`.
pub const CMD43_Q_MANAGEMENT: u8 = 43;

// R1 card status `CURRENT_STATE` field (bits 12:9).
const R1_STATE_SHIFT: u32 = 9;
const R1_STATE_MASK: u32 = 0x0F;
const R1_STATE_STANDBY: u32 = 3;
const R1_STATE_TRANSFER: u32 = 4;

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

const POLL_ITERS: u32 = 500_000;
const SECTOR_SIZE: usize = 512;

/// Returns `true` for any MMC/eMMC write, erase, program, or lock command
/// rejected by this read-only driver.
#[inline]
pub const fn is_forbidden_write_cmd(cmd: u8) -> bool {
    matches!(
        cmd,
        CMD24_WRITE_SINGLE_BLOCK
            | CMD25_WRITE_MULTIPLE_BLOCK
            | CMD26_PROGRAM_CID
            | CMD27_PROGRAM_CSD
            | CMD35_ERASE_GROUP_START
            | CMD36_ERASE_GROUP_END
            | CMD38_ERASE
            | CMD42_LOCK_UNLOCK
            | CMD43_Q_MANAGEMENT
    )
}

/// Response type descriptor for [`SdhciHost::issue_cmd`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RespType {
    /// No response expected.
    None,
    /// R1 / R3 / R6 / R7 (48-bit response, CRC + index checked).
    R1,
    /// R1 without CRC/index check (e.g. CMD1 OCR).
    R3,
    /// R1b (48-bit response with busy signaling).
    R1b,
    /// R2 (136-bit CID/CSD response).
    R2,
}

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

/// Polling interrupt enable mask for read-only non-CMDQ PIO commands/transfers (`#125`).
/// Matches `sdhci_cmdq_clear_set_irqs(0)` (`0x01FF_0003`) + `BUFFER_READ_READY` (`BIT(5)`)
/// = `0x01FF_0023` (keeps `SIGNAL_ENABLE = 0` for polled mode).
pub const POLL_INT_ENABLE_MASK: u32 = 0x01FF_0023;

/// Step tag recorded in [`SdhciDiag::last_step`]: no step executed yet.
pub const STEP_NONE: u8 = 0;
/// Step tag: MMIO probe executed.
pub const STEP_PROBE: u8 = 1;
/// Step tag: clock preparation or divider update.
pub const STEP_CLK_PREP: u8 = 2;
/// Step tag: `CMD13` (`SEND_STATUS`) issued.
pub const STEP_CMD13: u8 = 3;
/// Step tag: `CMD7` (`SELECT_CARD`) issued.
pub const STEP_CMD7: u8 = 4;
/// Step tag: `CMD16` (`SET_BLOCKLEN`) issued.
pub const STEP_CMD16: u8 = 5;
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

/// Initialization stage tag recorded in [`SdhciDiag::init_stage`]: reusing bootloader init directly.
pub const INIT_STAGE_ABL_DIRECT: u8 = 0;
/// Initialization stage tag: `CMD0` (`GO_IDLE_STATE`).
pub const INIT_STAGE_CMD0: u8 = 1;
/// Initialization stage tag: `CMD1` (`SEND_OP_COND`).
pub const INIT_STAGE_CMD1: u8 = 2;
/// Initialization stage tag: `CMD2` (`ALL_SEND_CID`).
pub const INIT_STAGE_CMD2: u8 = 3;
/// Initialization stage tag: `CMD3` (`SET_RELATIVE_ADDR`).
pub const INIT_STAGE_CMD3: u8 = 4;
/// Initialization stage tag: `CMD7` (`SELECT_CARD`).
pub const INIT_STAGE_CMD7: u8 = 5;
/// Initialization stage tag: read-only card initialization complete.
pub const INIT_STAGE_READY: u8 = 6;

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
    /// Total 512-byte sectors read by [`SdhciHost::read_block_pio`].
    pub blocks_read: u64,
    /// Reported card capacity in 512-byte sectors (`0` if unknown).
    pub total_blocks: u64,
}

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

/// Tracked MMC/eMMC card state-machine state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardState {
    /// Card not yet identified or probed.
    Absent,
    /// Idle state (after `CMD0`).
    Idle,
    /// Ready state (after `CMD1` completed with busy bit set).
    Ready,
    /// Identification state (after `CMD2`).
    Ident,
    /// Standby state (after `CMD3`).
    Standby,
    /// Transfer state (after `CMD7` selection).
    Transfer,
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

    /// Builds `CMD0` (`GO_IDLE_STATE`).
    pub const fn go_idle() -> Self {
        Self::no_data(CMD0_GO_IDLE_STATE, 0, CMD_RESP_NONE)
    }

    /// Builds `CMD1` (`SEND_OP_COND`) with the given OCR argument.
    pub const fn send_op_cond(ocr: u32) -> Self {
        Self::no_data(CMD1_SEND_OP_COND, ocr, RespType::R3.flags())
    }

    /// Builds `CMD2` (`ALL_SEND_CID`).
    pub const fn all_send_cid() -> Self {
        Self::no_data(CMD2_ALL_SEND_CID, 0, RespType::R2.flags())
    }

    /// Builds `CMD3` (`SET_RELATIVE_ADDR`) assigning `rca`.
    pub const fn set_relative_addr(rca: u16) -> Self {
        Self::no_data(
            CMD3_SET_RELATIVE_ADDR,
            (rca as u32) << 16,
            RespType::R1.flags(),
        )
    }

    /// Builds `CMD7` (`SELECT_CARD`) for `rca`.
    pub const fn select_card(rca: u16) -> Self {
        Self::no_data(
            CMD7_SELECT_CARD,
            (rca as u32) << 16,
            RespType::R1b.flags(),
        )
    }

    /// Builds `CMD13` (`SEND_STATUS`) for `rca`.
    pub const fn send_status(rca: u16) -> Self {
        Self::no_data(CMD13_SEND_STATUS, (rca as u32) << 16, RespType::R1.flags())
    }

    /// Builds `CMD16` (`SET_BLOCKLEN`) with block length `len`.
    pub const fn set_blocklen(len: u32) -> Self {
        Self::no_data(CMD16_SET_BLOCKLEN, len, RespType::R1.flags())
    }

    /// Builds `CMD8` (`SEND_EXT_CSD`) to read the 512-byte eMMC `EXT_CSD` register.
    pub const fn send_ext_csd() -> Self {
        Self {
            index: CMD8_SEND_EXT_CSD,
            arg: 0,
            flags: RespType::R1.flags() | CMD_DATA,
            transfer_mode: TRNS_READ,
            has_data: true,
        }
    }

    /// Builds `CMD17` (`count <= 1`) or `CMD18` (`count > 1`) read command starting at `lba`.
    pub const fn read_blocks(lba: u32, count: u16) -> Self {
        let multi = count > 1;
        Self {
            index: if multi {
                CMD18_READ_MULTIPLE_BLOCK
            } else {
                CMD17_READ_SINGLE_BLOCK
            },
            arg: lba,
            flags: RespType::R1.flags() | CMD_DATA,
            transfer_mode: TRNS_READ
                | if multi {
                    TRNS_MULTI | TRNS_BLK_CNT_EN | TRNS_AUTO_CMD12
                } else {
                    0
                },
            has_data: true,
        }
    }

    /// Encode the 16-bit `SDHCI_COMMAND` register value.
    #[inline]
    pub const fn encoded_cmd_reg(self) -> u16 {
        ((self.index as u16) << 8) | (self.flags & 0x3F)
    }
}

/// Strictly read-only SDHCI v4/v5 host controller driver using polled PIO transfers.
pub struct SdhciHost {
    profile: SdhciProfile,
    block_size: usize,
    block_count: u64,
    rca: u16,
    state: CardState,
    high_capacity: bool,
    diag: SdhciDiag,
    poll_limit: u32,
    delay_fn: Option<fn(u64)>,
}

impl SdhciHost {
    /// Creates a new host controller bound to `profile`.
    ///
    /// # Safety
    /// The caller must ensure that any non-zero `profile.base` (plus `profile.sdhci_off`
    /// and any attached `profile.vendor_regs` offsets) and any `profile.cmdq_base`
    /// (plus `CQE_CFG_OFFSET`) map valid, aligned, read/write device MMIO for the
    /// lifetime of this host, with exclusive access (no conflicting concurrent driver).
    pub const unsafe fn from_profile(profile: SdhciProfile) -> Self {
        Self {
            profile,
            block_size: SECTOR_SIZE,
            block_count: 0,
            rca: profile.default_rca,
            state: CardState::Absent,
            high_capacity: profile.high_capacity,
            diag: SdhciDiag {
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
            },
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

    /// Creates a host at MMIO `base` with an attached Qualcomm vendor register table.
    ///
    /// # Safety
    /// If `base != 0`, `base` (covering both the standard SDHCI frame and every
    /// offset in `vendor_profile`) must map valid, aligned, read/write device MMIO
    /// for the lifetime of this host, with exclusive access.
    pub const unsafe fn with_vendor_profile(
        base: usize,
        vendor_profile: SdhciMsmVendorRegs,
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
                vendor_regs: Some(vendor_profile),
            })
        }
    }

    /// Creates a host preconfigured with [`SdhciProfile::sm6125_emmc`].
    ///
    /// # Safety
    /// The SM6125 eMMC MMIO apertures (`SM6125_SDHCI_BASE` and `SM6125_SDHCI_CMDQ_BASE`,
    /// including the `v5_mci_removed` vendor offsets) must be validly mapped, aligned,
    /// read/write, and exclusively accessed for the lifetime of this host.
    pub const unsafe fn sm6125_emmc() -> Self {
        // SAFETY: Forwarded from this function's `# Safety` contract.
        unsafe { Self::from_profile(SdhciProfile::sm6125_emmc()) }
    }

    /// Returns a reference to the board/SoC [`SdhciProfile`].
    pub const fn profile(&self) -> &SdhciProfile {
        &self.profile
    }

    /// Installs or clears the Qualcomm vendor register offset table.
    pub fn set_vendor_profile(&mut self, profile: Option<SdhciMsmVendorRegs>) {
        self.profile.vendor_regs = profile;
    }

    /// Returns the attached vendor register offset table, if any.
    pub const fn vendor_profile(&self) -> Option<&SdhciMsmVendorRegs> {
        self.profile.vendor_regs.as_ref()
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
        self.state
    }

    /// Returns a copy of the cached [`SdhciDiag`] snapshot.
    pub const fn diag(&self) -> SdhciDiag {
        self.diag
    }

    /// Sets the relative card address (`RCA`) used for `CMD3`, `CMD7`, and `CMD13`.
    pub fn set_rca(&mut self, rca: u16) {
        self.rca = rca;
    }

    /// Sets the bounded iteration limit for register polling loops (clamped to `>= 1`).
    pub fn set_poll_limit(&mut self, iters: u32) {
        self.poll_limit = iters.max(1);
    }

    /// Attach a calibrated microsecond delay callback (e.g. ARM generic timer).
    pub fn set_delay_fn(&mut self, delay_us: fn(u64)) {
        self.delay_fn = Some(delay_us);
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

    /// Updates the known card sector count, block size, and addressing mode.
    pub fn set_card_geometry(&mut self, block_count: u64, block_size: usize, high_capacity: bool) {
        self.block_count = block_count;
        self.block_size = block_size;
        self.high_capacity = high_capacity;
        self.diag.total_blocks = block_count;
    }

    /// Returns the known total sector count (`0` if not yet populated).
    pub const fn total_blocks(&self) -> u64 {
        self.block_count
    }

    /// Parse `SEC_COUNT` (`EXT_CSD[215:212]`, little-endian u32) from a 512-byte
    /// eMMC EXT_CSD response.
    #[inline]
    pub const fn parse_ext_csd_sec_count(ext_csd: &[u8; SECTOR_SIZE]) -> u64 {
        u32::from_le_bytes([ext_csd[212], ext_csd[213], ext_csd[214], ext_csd[215]]) as u64
    }

    /// Read eMMC `EXT_CSD` via strictly read-only `CMD8` (`SEND_EXT_CSD`) and
    /// return `SEC_COUNT` (`EXT_CSD[215:212]`). Does not alter `blocks_read`
    /// data-sector counter unless successful.
    pub fn read_ext_csd_sec_count(&mut self) -> Result<u64, StorageError> {
        self.ensure_poll_int_enabled();
        self.write16(SDHCI_BLOCK_SIZE, SECTOR_SIZE as u16);
        self.write16(SDHCI_BLOCK_COUNT, 1);

        let _ = self.send_command(SdhciCmd::send_ext_csd())?;
        self.wait_int(INT_BUFFER_READ_READY)?;

        let mut ext_csd = [0u8; SECTOR_SIZE];
        for w in 0..(SECTOR_SIZE / 4) {
            let word = self.read32(SDHCI_BUFFER_DATA_PORT).to_le_bytes();
            ext_csd[w * 4..w * 4 + 4].copy_from_slice(&word);
        }
        self.wait_int(INT_DATA_END)?;

        let sec_count = Self::parse_ext_csd_sec_count(&ext_csd);
        if sec_count > 0 {
            self.block_count = sec_count;
            self.diag.total_blocks = sec_count;
        }
        Ok(sec_count)
    }

    #[inline]
    fn read32_abs(&self, off: usize) -> u32 {
        // SAFETY: Caller contract requires `self.profile.base + off` to map readable, aligned controller MMIO.
        unsafe { read_volatile((self.profile.base + off) as *const u32) }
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

    /// Read the vendor `DLL_STATUS` register if a vendor profile is attached.
    pub fn read_vendor_dll_status(&self) -> Option<u32> {
        self.profile.vendor_regs.map(|p| self.read32_abs(p.dll_status))
    }

    /// Read the vendor `VENDOR_SPEC` register if a vendor profile is attached.
    pub fn read_vendor_spec(&self) -> Option<u32> {
        self.profile.vendor_regs.map(|p| self.read32_abs(p.vendor_spec))
    }

    /// Read the vendor `PWRCTL_STATUS` register if a vendor profile is attached.
    pub fn read_vendor_pwrctl_status(&self) -> Option<u32> {
        self.profile
            .vendor_regs
            .map(|p| self.read32_abs(p.pwrctl_status))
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
            if let Some(p) = self.profile.vendor_regs {
                self.diag.vendor_spec = self.read32_abs(p.vendor_spec);
                self.diag.pwrctl_status = self.read32_abs(p.pwrctl_status);
                self.diag.hc_mode = self.read32_abs(p.hc_mode);
            }
            if let Some(cqe) = self.profile.cmdq_base {
                // SAFETY: Caller contract requires `cmdq_base + CQE_CFG_OFFSET` to map readable, aligned CQE MMIO.
                self.diag.cqe_cfg = unsafe { read_volatile((cqe + CQE_CFG_OFFSET) as *const u32) };
            }
        }
        self.diag
    }

    /// Disable Command Queueing Engine (`CQE`) if the bootloader left it enabled
    /// (`#125`: clearing `0x0474_5008` bit 0 restores standard `CMD17` PIO mode).
    fn disable_cqe_if_enabled(&mut self) {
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

    /// Clear any pending `CORE_PWRCTL_STATUS` transition bits before issuing
    /// commands (`#125`). Leaves untouched when `0x240 == 0`.
    fn clear_pending_pwrctl(&mut self) {
        if let Some(p) = self.profile.vendor_regs {
            let st = self.read32_abs(p.pwrctl_status);
            self.diag.pwrctl_status = st;
            if st == 0 {
                return;
            }
            // SAFETY: Caller contract requires `self.profile.base + p.pwrctl_clear` to map writable, aligned vendor MMIO.
            unsafe { write_volatile((self.profile.base + p.pwrctl_clear) as *mut u32, st) };
            let mut ctl = 0u32;
            if (st & PWRCTL_BUS_OFF) != 0 {
                ctl |= PWRCTL_BUS_OFF;
            }
            if (st & PWRCTL_BUS_ON) != 0 {
                ctl |= PWRCTL_BUS_ON;
            }
            if (st & PWRCTL_IO_LOW) != 0 {
                let vs = self.read32_abs(p.vendor_spec);
                // SAFETY: Caller contract requires `self.profile.base + p.vendor_spec` to map writable, aligned vendor MMIO.
                unsafe {
                    write_volatile(
                        (self.profile.base + p.vendor_spec) as *mut u32,
                        vs | VENDOR_SPEC_IO_SIG_LOW,
                    )
                };
            }
            if (st & PWRCTL_IO_HIGH) != 0 {
                ctl |= PWRCTL_IO_HIGH;
            }
            if ctl != 0 {
                // SAFETY: Caller contract requires `self.profile.base + p.pwrctl_ctl` to map writable, aligned vendor MMIO.
                unsafe { write_volatile((self.profile.base + p.pwrctl_ctl) as *mut u32, ctl) };
            }
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            self.diag.pwrctl_status = self.read32_abs(p.pwrctl_status);
        }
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
        if self.profile.base == 0 {
            return Err(StorageError::NotInitialized);
        }
        self.disable_cqe_if_enabled();
        self.clear_pending_pwrctl();
        self.ensure_poll_int_enabled();
        self.write8(SDHCI_TIMEOUT_CONTROL, 0x0E);
        self.ensure_bus_powered();
        self.set_clock_divider(CLOCK_DIV_400KHZ_200MHZ)?;
        self.clear_int_status(INT_ALL_MASK);

        // CMD0: GO_IDLE_STATE
        self.diag.init_stage = INIT_STAGE_CMD0;
        let _ = self.send_command(SdhciCmd::go_idle())?;
        self.state = CardState::Idle;
        self.delay_us(5_000);

        // CMD1: SEND_OP_COND (up to 100 attempts x 10 ms until OCR bit 31 busy=1)
        self.diag.init_stage = INIT_STAGE_CMD1;
        let mut ready = false;
        for _ in 0..100u32 {
            let resp = self.send_command(SdhciCmd::send_op_cond(0x40FF_8080))?;
            self.diag.ocr = resp[0];
            if (resp[0] & (1 << 31)) != 0 {
                self.high_capacity = (resp[0] & (1 << 30)) != 0;
                ready = true;
                break;
            }
            self.delay_us(10_000);
        }
        if !ready {
            let _ = self.snapshot_diag();
            return Err(StorageError::Timeout);
        }
        self.state = CardState::Ready;

        // CMD2: ALL_SEND_CID
        self.diag.init_stage = INIT_STAGE_CMD2;
        let _ = self.send_command(SdhciCmd::all_send_cid())?;
        self.state = CardState::Ident;

        // CMD3: SET_RELATIVE_ADDR (RCA = self.rca)
        self.diag.init_stage = INIT_STAGE_CMD3;
        let _ = self.send_command(SdhciCmd::set_relative_addr(self.rca))?;
        self.state = CardState::Standby;

        // CMD7: SELECT_CARD into TRANSFER state
        self.diag.init_stage = INIT_STAGE_CMD7;
        let _ = self.send_command(SdhciCmd::select_card(self.rca))?;
        self.state = CardState::Transfer;

        if !self.high_capacity {
            let _ = self.issue_cmd(CMD16_SET_BLOCKLEN, SECTOR_SIZE as u32, RespType::R1);
        }
        // Populate real card capacity from EXT_CSD[215:212] via read-only CMD8.
        // Non-fatal if CMD8 fails so GPT reads still proceed.
        let _ = self.read_ext_csd_sec_count();

        // Bump clock from ~400 kHz to ~25 MHz (in-spec MMC legacy <= 26 MHz);
        // fall back to 400 kHz if divider lock fails.
        if self.set_clock_divider(CLOCK_DIV_25MHZ_200MHZ).is_err() {
            let _ = self.set_clock_divider(CLOCK_DIV_400KHZ_200MHZ);
        }

        self.diag.init_stage = INIT_STAGE_READY;
        let _ = self.snapshot_diag();
        Ok(())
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
        self.state = CardState::Idle;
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
        if is_forbidden_write_cmd(cmd) {
            return Err(StorageError::ReadOnly);
        }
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
        for _ in 0..self.poll_limit {
            let irq = self.read32(SDHCI_INT_STATUS);
            self.diag.int_status = irq;
            if (irq & (INT_ERROR | INT_ERROR_MASK)) != 0 {
                self.diag.last_err = irq;
                self.diag.err_int = (irq >> 16) as u16;
                self.clear_int_status(INT_ERROR | INT_ERROR_MASK);
                let _ = self.reset(RESET_CMD | RESET_DATA);
                return Err(StorageError::CommandError);
            }
            if (irq & INT_RESPONSE) != 0 {
                self.clear_int_status(INT_RESPONSE);
                let resp0 = self.read32(SDHCI_RESPONSE_0);
                self.diag.resp0 = resp0;
                return Ok([
                    resp0,
                    self.read32(SDHCI_RESPONSE_1),
                    self.read32(SDHCI_RESPONSE_2),
                    self.read32(SDHCI_RESPONSE_3),
                ]);
            }
            core::hint::spin_loop();
        }
        let _ = self.snapshot_diag();
        Err(StorageError::Timeout)
    }

    /// Run minimal eMMC identification sequence (`CMD0 -> CMD1 -> CMD2 -> CMD3 -> CMD7`).
    pub fn identify_emmc(&mut self) -> Result<(), StorageError> {
        let _ = self.send_command(SdhciCmd::go_idle())?;
        self.state = CardState::Idle;

        let mut ready = false;
        for _ in 0..self.poll_limit {
            let resp = self.send_command(SdhciCmd::send_op_cond(0x40FF_8080))?;
            if (resp[0] & (1 << 31)) != 0 {
                self.high_capacity = (resp[0] & (1 << 30)) != 0;
                ready = true;
                break;
            }
        }
        if !ready {
            return Err(StorageError::Timeout);
        }
        self.state = CardState::Ready;
        let _ = self.send_command(SdhciCmd::all_send_cid())?;
        self.state = CardState::Ident;
        let _ = self.send_command(SdhciCmd::set_relative_addr(self.rca))?;
        self.state = CardState::Standby;
        let _ = self.send_command(SdhciCmd::select_card(self.rca))?;
        self.state = CardState::Transfer;
        Ok(())
    }

    /// Ensure an ABL-initialized eMMC card is ready for read-only PIO access.
    /// Does not issue `RESET_ALL`, preserving bootloader clocks and HS tuning.
    /// Never aborts if `CMD13` fails (ABL may have left a different RCA selected).
    fn prepare_bootloader_card(&mut self) {
        if !self.profile.reuse_bootloader_init || self.state == CardState::Transfer {
            return;
        }
        self.ensure_poll_int_enabled();
        let _ = self.ensure_clock_running();

        // Probe card state with CMD13 (SEND_STATUS) using the configured RCA.
        self.diag.last_step = STEP_CMD13;
        if let Ok(resp) = self.issue_cmd(
            CMD13_SEND_STATUS,
            u32::from(self.rca) << 16,
            RespType::R1,
        ) {
            let card_state = (resp[0] >> R1_STATE_SHIFT) & R1_STATE_MASK;
            match card_state {
                R1_STATE_TRANSFER => {
                    self.state = CardState::Transfer;
                }
                R1_STATE_STANDBY => {
                    self.diag.last_step = STEP_CMD7;
                    if self
                        .issue_cmd(CMD7_SELECT_CARD, u32::from(self.rca) << 16, RespType::R1b)
                        .is_ok()
                    {
                        self.state = CardState::Transfer;
                    }
                }
                _ => {}
            }
        }
        // If card is byte-addressed, ensure 512-byte block length via CMD16.
        if !self.high_capacity {
            self.diag.last_step = STEP_CMD16;
            let _ = self.issue_cmd(CMD16_SET_BLOCKLEN, SECTOR_SIZE as u32, RespType::R1);
        }
    }

    fn wait_int(&mut self, mask: u32) -> Result<(), StorageError> {
        for _ in 0..self.poll_limit {
            let irq = self.read32(SDHCI_INT_STATUS);
            self.diag.int_status = irq;
            if (irq & (INT_ERROR | INT_ERROR_MASK)) != 0 {
                self.diag.last_err = irq;
                self.diag.err_int = (irq >> 16) as u16;
                self.clear_int_status(INT_ERROR | INT_ERROR_MASK);
                let _ = self.reset(RESET_CMD | RESET_DATA);
                return Err(StorageError::DataError);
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

    /// Read a single 512-byte sector using polled 32-bit PIO reads from
    /// `SDHCI_BUFFER_DATA_PORT (0x20)`.
    ///
    /// If the bootloader left `POWER_CONTROL == 0` or `CLK_CTL` divider `== 0`,
    /// performs full strictly read-only eMMC initialization (`CMD0..CMD7` at
    /// ~400 kHz, 1.8V bus power) before issuing `CMD17`.
    pub fn read_block_pio(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), StorageError> {
        if self.profile.base == 0 {
            return Err(StorageError::NotInitialized);
        }
        self.disable_cqe_if_enabled();
        self.clear_pending_pwrctl();
        self.ensure_poll_int_enabled();
        self.write8(SDHCI_TIMEOUT_CONTROL, 0x0E);

        if self.state != CardState::Transfer {
            let pwr = self.read8(SDHCI_POWER_CONTROL);
            let clk = self.read16(SDHCI_CLOCK_CONTROL);
            self.diag.pwr_reg = pwr;
            self.diag.clk_ctl = clk;
            if (pwr & PWR_BUS_ON) == 0 || (clk & CLOCK_DIV_MASK) == 0 {
                self.init_emmc_card_readonly()?;
            } else {
                self.ensure_clock_running()?;
                self.prepare_bootloader_card();
            }
        }

        let addr_arg = if self.high_capacity {
            u32::try_from(lba).map_err(|_| StorageError::OutOfBounds)?
        } else {
            let byte_off = lba
                .checked_mul(SECTOR_SIZE as u64)
                .ok_or(StorageError::OutOfBounds)?;
            u32::try_from(byte_off).map_err(|_| StorageError::OutOfBounds)?
        };

        // Ensure block size = 512 (bits [11:0]), count = 1, and single-block PIO read
        // (DMA_EN = 0, DIR_READ = 1, BLK_CNT_EN = 0, MULTI_BLK = 0).
        self.write16(SDHCI_BLOCK_SIZE, SECTOR_SIZE as u16);
        self.write16(SDHCI_BLOCK_COUNT, 1);

        self.diag.last_step = STEP_CMD17_SEND;
        let _ = self.send_command(SdhciCmd::read_blocks(addr_arg, 1))?;

        self.diag.last_step = STEP_CMD17_BRR;
        self.wait_int(INT_BUFFER_READ_READY)?;

        self.diag.last_step = STEP_CMD17_DATA;
        for w in 0..(SECTOR_SIZE / 4) {
            let word = self.read32(SDHCI_BUFFER_DATA_PORT).to_le_bytes();
            let dst = &mut buf[w * 4..w * 4 + 4];
            dst.copy_from_slice(&word);
        }

        self.diag.last_step = STEP_CMD17_XFER_END;
        self.wait_int(INT_DATA_END)?;
        self.diag.last_step = STEP_DONE;
        self.diag.blocks_read = self.diag.blocks_read.saturating_add(1);
        self.state = CardState::Transfer;
        Ok(())
    }
}

impl BlockDevice for SdhciHost {
    fn block_size(&self) -> usize {
        self.block_size
    }

    fn block_count(&self) -> u64 {
        self.block_count
    }

    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        if self.block_size != SECTOR_SIZE || (buf.len() % SECTOR_SIZE) != 0 {
            return Err(StorageError::UnalignedBuffer);
        }
        let blocks = buf.len() / SECTOR_SIZE;
        if blocks == 0 {
            return Ok(());
        }
        if self.block_count != 0 {
            let end = lba
                .checked_add(blocks as u64)
                .ok_or(StorageError::OutOfBounds)?;
            if end > self.block_count {
                return Err(StorageError::OutOfBounds);
            }
        }
        let mut sector = [0u8; SECTOR_SIZE];
        for i in 0..blocks {
            let cur_lba = lba
                .checked_add(i as u64)
                .ok_or(StorageError::OutOfBounds)?;
            self.read_block_pio(cur_lba, &mut sector)?;
            let off = i * SECTOR_SIZE;
            buf[off..off + SECTOR_SIZE].copy_from_slice(&sector);
        }
        Ok(())
    }

    fn write_blocks(&mut self, _lba: u64, _buf: &[u8]) -> Result<(), StorageError> {
        Err(StorageError::ReadOnly)
    }
}
