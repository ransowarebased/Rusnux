//! eMMC identification, bootloader handoff and speed negotiation.

use super::{
    card::{CardState, SECTOR_SIZE},
    host::{MmcHostOps, Timing},
    mmc_ops::{MmcCommand, RespType, CMD6_SWITCH},
};
use crate::StorageError;

/// `CMD6` argument selecting eMMC `HS_TIMING = 1` (High Speed SDR up to 52 MHz, volatile).
const CMD6_ARG_HS_TIMING_1: u32 = 0x03B9_0100;
/// `EXT_CSD[196]` (`DEVICE_TYPE`) bit 1: High-Speed eMMC @ 52 MHz supported.
const EXT_CSD_DEV_TYPE_HS_52MHZ: u8 = 1 << 1;
// R1 card status `CURRENT_STATE` field (bits 12:9).
const R1_STATE_SHIFT: u32 = 9;
const R1_STATE_MASK: u32 = 0x0F;
const R1_STATE_STANDBY: u32 = 3;
const R1_STATE_TRANSFER: u32 = 4;
/// Step tag: `CMD13` (`SEND_STATUS`) issued.
pub const STEP_CMD13: u8 = 3;
/// Step tag: `CMD7` (`SELECT_CARD`) issued.
pub const STEP_CMD7: u8 = 4;
/// Step tag: `CMD16` (`SET_BLOCKLEN`) issued.
pub const STEP_CMD16: u8 = 5;
/// Initialization stage tag recorded in `init_stage`: reusing bootloader init directly.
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

pub(crate) fn read_ext_csd(host: &mut impl MmcHostOps) -> Result<u64, StorageError> {
    let mut data = [0; SECTOR_SIZE];
    host.request(MmcCommand::send_ext_csd(), Some(&mut data))?;
    Ok(host.card().update_ext_csd(&data))
}

// Minimal identification runs on an already configured bus. Cold initialization
// also records the boot diagnostic stages and observes the power-up delays.
pub(crate) enum Identification {
    Minimal { attempts: u32 },
    Cold,
}

pub(crate) fn identify(
    host: &mut impl MmcHostOps,
    mode: Identification,
) -> Result<(), StorageError> {
    let attempts = match mode {
        Identification::Minimal { attempts } => attempts,
        Identification::Cold => 100,
    };
    let cold = matches!(mode, Identification::Cold);
    let issue = |host: &mut _, stage, cmd| {
        if cold {
            MmcHostOps::card(host).init_stage = stage;
        }
        MmcHostOps::request(host, cmd, None)
    };
    issue(host, INIT_STAGE_CMD0, MmcCommand::go_idle())?;
    host.card().state = CardState::Idle;
    if cold {
        host.delay_us(5_000);
    }
    for _ in 0..attempts {
        let ocr = issue(host, INIT_STAGE_CMD1, MmcCommand::send_op_cond(0x40FF_8080))?[0];
        if cold {
            host.card().ocr = ocr;
        }
        if ocr & (1 << 31) != 0 {
            host.card().high_capacity = ocr & (1 << 30) != 0;
            host.card().state = CardState::Ready;
            break;
        }
        if cold {
            host.delay_us(10_000);
        }
    }
    if host.card().state != CardState::Ready {
        return Err(StorageError::Timeout);
    }
    issue(host, INIT_STAGE_CMD2, MmcCommand::all_send_cid())?;
    host.card().state = CardState::Ident;
    let rca = host.card().rca;
    issue(host, INIT_STAGE_CMD3, MmcCommand::set_relative_addr(rca))?;
    host.card().state = CardState::Standby;
    issue(host, INIT_STAGE_CMD7, MmcCommand::select_card(rca))?;
    host.card().state = CardState::Transfer;
    Ok(())
}

pub(crate) fn init_card(host: &mut impl MmcHostOps) -> Result<(), StorageError> {
    identify(host, Identification::Cold)?;
    if !host.card().high_capacity {
        let _ = host.request(MmcCommand::set_blocklen(SECTOR_SIZE as u32), None);
    }
    // Capacity discovery is optional for early GPT reads. Keep cached card
    // information when the EXT_CSD transfer fails.
    let _ = read_ext_csd(host);
    let high_speed = host.card().device_type & EXT_CSD_DEV_TYPE_HS_52MHZ != 0
        && host
            .request(
                MmcCommand::new(CMD6_SWITCH, CMD6_ARG_HS_TIMING_1, RespType::R1b),
                None,
            )
            .is_ok()
        && host.set_timing(Timing::HighSpeed).is_ok();
    if !high_speed && host.set_timing(Timing::Legacy).is_err() {
        let _ = host.set_timing(Timing::Identification);
    }
    host.card().init_stage = INIT_STAGE_READY;
    Ok(())
}

// A bootloader may have selected a different RCA. Keep the existing read
// attempt even if CMD13 fails, without resetting the bus or changing timing.
pub(crate) fn resume_card(host: &mut impl MmcHostOps) {
    let rca = host.card().rca;
    host.trace_step(STEP_CMD13);
    if let Ok(resp) = host.request(MmcCommand::send_status(rca), None) {
        match (resp[0] >> R1_STATE_SHIFT) & R1_STATE_MASK {
            R1_STATE_TRANSFER => host.card().state = CardState::Transfer,
            R1_STATE_STANDBY => {
                host.trace_step(STEP_CMD7);
                if host.request(MmcCommand::select_card(rca), None).is_ok() {
                    host.card().state = CardState::Transfer;
                }
            }
            _ => {}
        }
    }
    if !host.card().high_capacity {
        host.trace_step(STEP_CMD16);
        let _ = host.request(MmcCommand::set_blocklen(SECTOR_SIZE as u32), None);
    }
}
