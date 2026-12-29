//! Card identity, state and sector addressing.

use crate::StorageError;

pub(crate) const SECTOR_SIZE: usize = 512;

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

pub(crate) struct MmcCard {
    pub block_size: usize,
    pub block_count: u64,
    pub rca: u16,
    pub state: CardState,
    pub high_capacity: bool,
    pub device_type: u8,
    pub ocr: u32,
    pub init_stage: u8,
}

impl MmcCard {
    pub(crate) const fn new(rca: u16, high_capacity: bool) -> Self {
        Self {
            block_size: SECTOR_SIZE,
            block_count: 0,
            rca,
            state: CardState::Absent,
            high_capacity,
            device_type: 0,
            ocr: 0,
            init_stage: super::mmc::INIT_STAGE_ABL_DIRECT,
        }
    }

    pub(crate) fn address(&self, lba: u64) -> Result<u32, StorageError> {
        let addr = if self.high_capacity {
            lba
        } else {
            lba.checked_mul(SECTOR_SIZE as u64)
                .ok_or(StorageError::OutOfBounds)?
        };
        u32::try_from(addr).map_err(|_| StorageError::OutOfBounds)
    }

    pub(crate) const fn sector_count(ext_csd: &[u8; SECTOR_SIZE]) -> u64 {
        u32::from_le_bytes([ext_csd[212], ext_csd[213], ext_csd[214], ext_csd[215]]) as u64
    }

    pub(crate) fn update_ext_csd(&mut self, data: &[u8; SECTOR_SIZE]) -> u64 {
        self.device_type = data[196];
        let count = Self::sector_count(data);
        if count != 0 {
            self.block_count = count;
        }
        count
    }
}
