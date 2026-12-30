#![no_std]
//! In-memory `BlockDevice` implementations for GPT/ext4/f2fs self-tests.

use rusnux_block::{BlockDevice, StorageError};

/// Read-write in-memory [`BlockDevice`] backed by a caller-supplied mutable byte slice.
pub struct RamBlockDevice<'a> {
    data: &'a mut [u8],
    block_size: usize,
}

impl<'a> RamBlockDevice<'a> {
    /// Wraps `data` as a block device with logical block size `block_size`.
    ///
    /// Returns [`StorageError::UnalignedBuffer`] if `block_size == 0` or `data.len()`
    /// is not a multiple of `block_size`.
    pub fn new(data: &'a mut [u8], block_size: usize) -> Result<Self, StorageError> {
        if block_size == 0 || (data.len() % block_size) != 0 {
            return Err(StorageError::UnalignedBuffer);
        }
        Ok(Self { data, block_size })
    }

    /// Returns a shared view of the underlying byte storage.
    pub fn as_bytes(&self) -> &[u8] {
        self.data
    }
}

impl BlockDevice for RamBlockDevice<'_> {
    fn block_size(&self) -> usize {
        self.block_size
    }

    fn block_count(&self) -> u64 {
        (self.data.len() / self.block_size) as u64
    }

    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        if (buf.len() % self.block_size) != 0 {
            return Err(StorageError::UnalignedBuffer);
        }
        let start = (lba as usize)
            .checked_mul(self.block_size)
            .ok_or(StorageError::OutOfBounds)?;
        let end = start
            .checked_add(buf.len())
            .ok_or(StorageError::OutOfBounds)?;
        if end > self.data.len() {
            return Err(StorageError::OutOfBounds);
        }
        buf.copy_from_slice(&self.data[start..end]);
        Ok(())
    }

    fn write_blocks(&mut self, lba: u64, buf: &[u8]) -> Result<(), StorageError> {
        if (buf.len() % self.block_size) != 0 {
            return Err(StorageError::UnalignedBuffer);
        }
        let start = (lba as usize)
            .checked_mul(self.block_size)
            .ok_or(StorageError::OutOfBounds)?;
        let end = start
            .checked_add(buf.len())
            .ok_or(StorageError::OutOfBounds)?;
        if end > self.data.len() {
            return Err(StorageError::OutOfBounds);
        }
        self.data[start..end].copy_from_slice(buf);
        Ok(())
    }
}

/// Read-only in-memory [`BlockDevice`] backed by an immutable byte slice.
pub struct RomBlockDevice<'a> {
    data: &'a [u8],
    block_size: usize,
}

impl<'a> RomBlockDevice<'a> {
    /// Wraps `data` as a read-only block device with logical block size `block_size`.
    ///
    /// Returns [`StorageError::UnalignedBuffer`] if `block_size == 0` or `data.len()`
    /// is not a multiple of `block_size`.
    pub fn new(data: &'a [u8], block_size: usize) -> Result<Self, StorageError> {
        if block_size == 0 || (data.len() % block_size) != 0 {
            return Err(StorageError::UnalignedBuffer);
        }
        Ok(Self { data, block_size })
    }
}

impl BlockDevice for RomBlockDevice<'_> {
    fn block_size(&self) -> usize {
        self.block_size
    }

    fn block_count(&self) -> u64 {
        (self.data.len() / self.block_size) as u64
    }

    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        if (buf.len() % self.block_size) != 0 {
            return Err(StorageError::UnalignedBuffer);
        }
        let start = (lba as usize)
            .checked_mul(self.block_size)
            .ok_or(StorageError::OutOfBounds)?;
        let end = start
            .checked_add(buf.len())
            .ok_or(StorageError::OutOfBounds)?;
        if end > self.data.len() {
            return Err(StorageError::OutOfBounds);
        }
        buf.copy_from_slice(&self.data[start..end]);
        Ok(())
    }

    fn write_blocks(&mut self, _lba: u64, _buf: &[u8]) -> Result<(), StorageError> {
        Err(StorageError::ReadOnly)
    }
}
