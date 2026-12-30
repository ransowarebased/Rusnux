//! Byte-addressed, bounded read access to sector-oriented devices.
extern crate alloc;
use self::alloc::{vec, vec::Vec};
use super::{BlockDevice, StorageError as Error};
type Result<T> = core::result::Result<T, Error>;
/// Open a byte range only after verifying both the physical device and extent.
pub struct Media<B> {
    device: B,
    block: usize,
    len: u64,
}
impl<B: BlockDevice> Media<B> {
    /// Check sector size and total byte capacity.
    pub fn open(device: B) -> Result<Self> {
        let block = device.block_size();
        if !matches!(block, 512 | 2048 | 4096) {
            return Err(Error::UnsupportedVersion);
        }
        let len = device
            .block_count()
            .checked_mul(block as u64)
            .ok_or(Error::CorruptMetadata)?;
        Ok(Self { device, block, len })
    }
    /// Total addressable bytes.
    pub fn size(&self) -> u64 {
        self.len
    }
    /// Read up to two MiB at a byte offset.
    pub fn read(&mut self, offset: u64, n: usize) -> Result<Vec<u8>> {
        if offset
            .checked_add(n as u64)
            .is_none_or(|end| end > self.len)
            || n > 2 * 1024 * 1024
        {
            return Err(Error::CorruptMetadata);
        }
        if n == 0 {
            return Ok(Vec::new());
        }
        let first = offset / self.block as u64;
        let skip = (offset % self.block as u64) as usize;
        let mut data = vec![0; (skip + n).next_multiple_of(self.block)];
        self.device.read_blocks(first, &mut data)?;
        data.copy_within(skip..skip + n, 0);
        data.truncate(n);
        Ok(data)
    }
}

#[derive(Clone, Copy)]
/// Contiguous read-only byte range within a device.
pub struct Extent {
    /// Byte offset on the underlying disk.
    pub base: u64,
    /// Number of addressable bytes.
    pub len: u64,
}
impl Extent {
    /// Read without crossing the end of this extent.
    pub fn read<B: BlockDevice>(&self, dev: &mut Media<B>, at: u64, n: usize) -> Result<Vec<u8>> {
        if at.checked_add(n as u64).is_none_or(|end| end > self.len) {
            return Err(Error::CorruptMetadata);
        }
        dev.read(self.base.checked_add(at).ok_or(Error::CorruptMetadata)?, n)
    }
}
