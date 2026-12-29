//! MMC command arguments, responses and read-only policy.

/// MMC command `CMD6`: `SWITCH` (used for volatile `HS_TIMING` selection).
pub const CMD6_SWITCH: u8 = 6;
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

/// Response expected from the card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RespType {
    /// No response expected.
    None,
    /// R1 (48-bit response, CRC + index checked).
    R1,
    /// R1 without CRC/index check (e.g. CMD1 OCR).
    R3,
    /// R1b (48-bit response with busy signaling).
    R1b,
    /// R2 (136-bit CID/CSD response).
    R2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MmcCommand {
    pub index: u8,
    pub arg: u32,
    pub response: RespType,
}

impl MmcCommand {
    pub(crate) const fn new(index: u8, arg: u32, response: RespType) -> Self {
        Self {
            index,
            arg,
            response,
        }
    }

    /// Builds `CMD0` (`GO_IDLE_STATE`).
    pub(crate) const fn go_idle() -> Self {
        Self::new(CMD0_GO_IDLE_STATE, 0, RespType::None)
    }

    /// Builds `CMD1` (`SEND_OP_COND`) with the given OCR argument.
    pub(crate) const fn send_op_cond(ocr: u32) -> Self {
        Self::new(CMD1_SEND_OP_COND, ocr, RespType::R3)
    }

    /// Builds `CMD2` (`ALL_SEND_CID`).
    pub(crate) const fn all_send_cid() -> Self {
        Self::new(CMD2_ALL_SEND_CID, 0, RespType::R2)
    }

    /// Builds `CMD3` (`SET_RELATIVE_ADDR`) assigning `rca`.
    pub(crate) const fn set_relative_addr(rca: u16) -> Self {
        Self::new(CMD3_SET_RELATIVE_ADDR, (rca as u32) << 16, RespType::R1)
    }

    /// Builds `CMD7` (`SELECT_CARD`) for `rca`.
    pub(crate) const fn select_card(rca: u16) -> Self {
        Self::new(CMD7_SELECT_CARD, (rca as u32) << 16, RespType::R1b)
    }

    /// Builds `CMD13` (`SEND_STATUS`) for `rca`.
    pub(crate) const fn send_status(rca: u16) -> Self {
        Self::new(CMD13_SEND_STATUS, (rca as u32) << 16, RespType::R1)
    }

    /// Builds `CMD16` (`SET_BLOCKLEN`) with block length `len`.
    pub(crate) const fn set_blocklen(len: u32) -> Self {
        Self::new(CMD16_SET_BLOCKLEN, len, RespType::R1)
    }

    pub(crate) const fn send_ext_csd() -> Self {
        Self::new(CMD8_SEND_EXT_CSD, 0, RespType::R1)
    }

    pub(crate) const fn read_blocks(address: u32, count: u16) -> Self {
        Self::new(
            if count > 1 {
                CMD18_READ_MULTIPLE_BLOCK
            } else {
                CMD17_READ_SINGLE_BLOCK
            },
            address,
            RespType::R1,
        )
    }
}
