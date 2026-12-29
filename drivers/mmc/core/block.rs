//! Fixed-sector reads, request splitting and single-sector retry.

use super::{
    card::{CardState, SECTOR_SIZE},
    host::MmcHostOps,
    mmc_ops::MmcCommand,
};
use crate::StorageError;

/// Maximum blocks transferred per single `CMD18` multi-block PIO command (32 KiB).
pub const MAX_MULTI_BLOCKS: usize = 64;

pub(crate) fn read_chunk(
    host: &mut impl MmcHostOps,
    lba: u64,
    buf: &mut [u8],
) -> Result<(), StorageError> {
    let count = buf.len() / SECTOR_SIZE;
    if !(1..=MAX_MULTI_BLOCKS).contains(&count) {
        return Err(StorageError::OutOfBounds);
    }
    if buf.len() != count * SECTOR_SIZE {
        return Err(StorageError::UnalignedBuffer);
    }
    host.prepare_read()?;
    let address = host.card().address(lba)?;
    host.request(MmcCommand::read_blocks(address, count as u16), Some(buf))?;
    host.card().state = CardState::Transfer;
    Ok(())
}

pub(crate) fn read_blocks(
    host: &mut impl MmcHostOps,
    lba: u64,
    buf: &mut [u8],
) -> Result<(), StorageError> {
    let card = host.card();
    if card.block_size != SECTOR_SIZE || !buf.len().is_multiple_of(SECTOR_SIZE) {
        return Err(StorageError::UnalignedBuffer);
    }
    if buf.is_empty() {
        return Ok(());
    }
    let blocks = (buf.len() / SECTOR_SIZE) as u64;
    let last = lba
        .checked_add(blocks - 1)
        .ok_or(StorageError::OutOfBounds)?;
    if card.block_count != 0 && last >= card.block_count {
        return Err(StorageError::OutOfBounds);
    }
    for (index, chunk) in buf.chunks_mut(MAX_MULTI_BLOCKS * SECTOR_SIZE).enumerate() {
        let current = lba + (index * MAX_MULTI_BLOCKS) as u64;
        if chunk.len() == SECTOR_SIZE || read_chunk(host, current, chunk).is_err() {
            // Retry the entire chunk after a failed CMD18, even if some data arrived.
            let mut sector = [0; SECTOR_SIZE];
            for (i, dst) in chunk.chunks_exact_mut(SECTOR_SIZE).enumerate() {
                read_chunk(host, current + i as u64, &mut sector)?;
                dst.copy_from_slice(&sector);
            }
        }
    }
    Ok(())
}
