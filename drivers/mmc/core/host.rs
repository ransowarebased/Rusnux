//! Operations supplied by a synchronous, read-only MMC host.

use super::{card::MmcCard, mmc_ops::MmcCommand};
use crate::StorageError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Timing {
    Identification,
    Legacy,
    HighSpeed,
}

pub(crate) trait MmcHostOps {
    fn card(&mut self) -> &mut MmcCard;
    fn request(
        &mut self,
        cmd: MmcCommand,
        data: Option<&mut [u8]>,
    ) -> Result<[u32; 4], StorageError>;
    fn delay_us(&self, us: u64);
    fn set_timing(&mut self, timing: Timing) -> Result<(), StorageError>;
    // The host may have inherited an initialized card from the bootloader.
    // Resolve that before translating the LBA to a command argument.
    fn prepare_read(&mut self) -> Result<(), StorageError>;
    fn trace_step(&mut self, _step: u8) {}
}
