#![no_std]
//! Block device interface, RAM-backed storage and GPT partitions.

#[path = "partitions/efi.rs"]
pub mod gpt;
#[path = "../drivers/block/brd.rs"]
pub mod ramdisk;

/// Error conditions returned by [`BlockDevice`], partition, and filesystem operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageError {
    /// Requested block offset or byte range exceeds the device or partition boundary.
    OutOfBounds,
    /// Buffer length or block size is zero or not a multiple of the block size.
    UnalignedBuffer,
    /// Write or modifying operation attempted on a read-only device or view.
    ReadOnly,
    /// Hardware controller operation timed out before completing.
    Timeout,
    /// Storage command failed at the controller or protocol layer.
    CommandError,
    /// Data transfer failed due to a bus, CRC, or media error.
    DataError,
    /// On-disk header or superblock signature did not match the expected magic value.
    InvalidMagic,
    /// Header or payload checksum (e.g., CRC32 or SHA-256) failed verification.
    BadChecksum,
    /// On-disk format version, block size, or feature flag is not supported.
    UnsupportedVersion,
    /// Device or driver has not been initialized yet.
    NotInitialized,
    /// Removable storage card or medium is not present.
    CardAbsent,
    /// Caller-supplied buffer is smaller than required for the operation.
    BufferTooSmall,
    /// Fixed-capacity partition table or output array cannot hold another entry.
    TableFull,
    /// Requested partition, directory entry, or path was not found.
    NotFound,
    /// Path component or target inode is not a directory.
    NotADirectory,
    /// Operation expected a non-directory inode, but found a directory.
    IsADirectory,
    /// Operation expected a symbolic link inode, but found another file type.
    NotASymlink,
    /// Path component is empty or exceeds filesystem naming limits.
    InvalidPath,
    /// On-disk metadata is structurally inconsistent or violates format invariants.
    CorruptMetadata,
}

/// Platform-agnostic block storage device interface.
pub trait BlockDevice {
    /// Returns the logical block size in bytes.
    fn block_size(&self) -> usize;
    /// Returns the total number of logical blocks addressable on this device.
    fn block_count(&self) -> u64;
    /// Reads `buf.len() / block_size()` contiguous blocks starting at `lba` into `buf`.
    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), StorageError>;
    /// Writes `buf.len() / block_size()` contiguous blocks from `buf` starting at `lba`.
    fn write_blocks(&mut self, lba: u64, buf: &[u8]) -> Result<(), StorageError>;
    /// Flushes any cached writes to backing storage. Defaults to a no-op.
    fn flush(&mut self) -> Result<(), StorageError> {
        Ok(())
    }
}
