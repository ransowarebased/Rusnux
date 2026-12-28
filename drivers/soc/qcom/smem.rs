//! Qualcomm Shared Memory (SMEM) TOC/partition parser targeting `smem@46000000`.

use crate::BusError;

/// Verified reserved-memory node base address from SM6125 / `ginkgo` DTB #8.
pub const SM6125_SMEM_BASE: usize = 0x4600_0000;
/// Verified reserved-memory node size (`0x200000` = 2 MiB) from SM6125 / `ginkgo` DTB #8.
pub const SM6125_SMEM_SIZE: usize = 0x0020_0000;

/// SMEM v12 Table of Contents magic: `"$TOC"` (little-endian).
pub const SMEM_TOC_MAGIC: u32 = 0x434F_5424;

/// SMEM partition header magic: `"$PRT"` (little-endian).
pub const SMEM_PTABLE_MAGIC: u32 = 0x5452_5024;

/// Private item entry canary.
pub const SMEM_PRIVATE_CANARY: u16 = 0xA5A5;

/// SMEM item ID for the ARM partition table.
pub const SMEM_ITEM_AARM_PARTITION_TABLE: u16 = 3;
/// SMEM item ID for firmware version information.
pub const SMEM_ITEM_VERSION_INFO: u16 = 7;
/// SMEM item ID for the applications processor boot mode.
pub const SMEM_ITEM_APPS_BOOT_MODE: u16 = 8;
/// SMEM item ID for board identification information.
pub const SMEM_ITEM_BOARD_INFO_LOCATION: u16 = 137;

/// Qualcomm SMEM processor/subsystem host identifier.
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmemHost {
    /// Applications processor (ARM).
    Apps = 0,
    /// Modem subsystem (MPSS).
    Modem = 1,
    /// Audio DSP (ADSP).
    Adsp = 2,
    /// Sensors subsystem.
    Sns = 3,
    /// Wireless connectivity subsystem (WCNSS).
    Wcnss = 6,
    /// Compute DSP (CDSP).
    Cdsp = 9,
    /// Global shared partition sentinel.
    Global = 0xFFFF,
}

/// On-memory header for the SMEM Table of Contents (TOC).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmemTocHeader {
    /// Magic identifier; must equal [`SMEM_TOC_MAGIC`].
    pub identifier: u32,
    /// TOC format version.
    pub version: u32,
    /// Number of [`SmemTocEntry`] records following this header.
    pub num_entries: u32,
    /// Reserved words.
    pub reserved: [u32; 5],
}

/// Descriptor entry within the SMEM Table of Contents.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmemTocEntry {
    /// Byte offset of the partition from the start of SMEM.
    pub offset: u32,
    /// Total partition size in bytes.
    pub size: u32,
    /// Partition flags.
    pub flags: u32,
    /// First host ID sharing this partition.
    pub host0: u16,
    /// Second host ID sharing this partition.
    pub host1: u16,
    /// Cacheline alignment size in bytes.
    pub size_cacheline: u32,
    /// Reserved words.
    pub reserved: [u32; 3],
}

/// Header placed at the beginning of a private SMEM partition.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmemPartitionHeader {
    /// Magic identifier; must equal [`SMEM_PTABLE_MAGIC`].
    pub magic: u32,
    /// First host ID owning this partition.
    pub host0: u16,
    /// Second host ID owning this partition.
    pub host1: u16,
    /// Total partition size in bytes.
    pub size: u32,
    /// Offset to the start of unallocated uncached space within the partition.
    pub offset_free_uncached: u32,
    /// Offset to the start of unallocated cached space within the partition.
    pub offset_free_cached: u32,
    /// Reserved words.
    pub reserved: [u32; 3],
}

/// Byte span locating an item inside an SMEM backing buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmemItemRef {
    /// Byte offset from the start of the SMEM buffer.
    pub offset: usize,
    /// Payload length in bytes excluding trailing padding.
    pub size: usize,
}

/// Safe read-only parser over an SMEM slice (mapped `smem@46000000` or test buffer).
pub struct QcomSmem<'a> {
    mem: &'a [u8],
}

impl<'a> QcomSmem<'a> {
    /// Creates an SMEM parser over `mem` after validating the trailing TOC header.
    pub fn from_slice(mem: &'a [u8]) -> Result<Self, BusError> {
        let smem = Self { mem };
        let _ = smem.toc_header()?;
        Ok(smem)
    }

    /// Returns the underlying raw SMEM byte slice.
    pub fn raw(&self) -> &'a [u8] {
        self.mem
    }

    /// Parse the SMEM TOC header located at the last 4 KiB of the SMEM region.
    pub fn toc_header(&self) -> Result<SmemTocHeader, BusError> {
        if self.mem.len() < 4096 {
            return Err(BusError::BufferTooSmall);
        }
        let base = self.mem.len() - 4096;
        let hdr = SmemTocHeader {
            identifier: le_u32(self.mem, base),
            version: le_u32(self.mem, base + 4),
            num_entries: le_u32(self.mem, base + 8),
            reserved: [0; 5],
        };
        if hdr.identifier != SMEM_TOC_MAGIC {
            return Err(BusError::InvalidMagic);
        }
        Ok(hdr)
    }

    /// Parses and returns the TOC entry at zero-based index `idx`.
    pub fn toc_entry(&self, idx: usize) -> Result<SmemTocEntry, BusError> {
        let hdr = self.toc_header()?;
        if idx >= hdr.num_entries as usize {
            return Err(BusError::NotFound);
        }
        let off = (self.mem.len() - 4096) + 32 + idx * 32;
        if off + 32 > self.mem.len() {
            return Err(BusError::BufferTooSmall);
        }
        Ok(SmemTocEntry {
            offset: le_u32(self.mem, off),
            size: le_u32(self.mem, off + 4),
            flags: le_u32(self.mem, off + 8),
            host0: le_u16(self.mem, off + 12),
            host1: le_u16(self.mem, off + 14),
            size_cacheline: le_u32(self.mem, off + 16),
            reserved: [0; 3],
        })
    }

    /// Finds the TOC entry for the partition shared between `host_a` and `host_b`.
    pub fn find_partition(&self, host_a: SmemHost, host_b: SmemHost) -> Result<SmemTocEntry, BusError> {
        let hdr = self.toc_header()?;
        let a = host_a as u16;
        let b = host_b as u16;
        for i in 0..hdr.num_entries as usize {
            let e = self.toc_entry(i)?;
            if (e.host0 == a && e.host1 == b) || (e.host0 == b && e.host1 == a) {
                return Ok(e);
            }
        }
        Err(BusError::NotFound)
    }

    /// Look up a private SMEM item inside the partition shared between `SmemHost::Apps` and `peer`.
    pub fn find_item(&self, peer: SmemHost, item_id: u16) -> Result<SmemItemRef, BusError> {
        let entry = self.find_partition(SmemHost::Apps, peer)?;
        let part_start = entry.offset as usize;
        let part_end = part_start
            .checked_add(entry.size as usize)
            .ok_or(BusError::BufferTooSmall)?;
        if part_end > self.mem.len() || entry.size < 32 {
            return Err(BusError::BufferTooSmall);
        }
        let magic = le_u32(self.mem, part_start);
        if magic != SMEM_PTABLE_MAGIC {
            return Err(BusError::InvalidMagic);
        }
        let offset_free_uncached = le_u32(self.mem, part_start + 12) as usize;
        let limit = part_start
            .checked_add(offset_free_uncached)
            .unwrap_or(part_end)
            .min(part_end);

        // Walk uncached private entries starting right after the 32-byte partition header.
        let mut cursor = part_start + 32;
        while cursor + 16 <= limit {
            let canary = le_u16(self.mem, cursor);
            if canary != SMEM_PRIVATE_CANARY {
                break;
            }
            let cur_item = le_u16(self.mem, cursor + 2);
            let cur_size = le_u32(self.mem, cursor + 4) as usize;
            let padding_hdr = le_u16(self.mem, cursor + 8) as usize;
            let padding_data = le_u16(self.mem, cursor + 10) as usize;
            let data_off = cursor + 16 + padding_hdr;
            let data_len = cur_size.saturating_sub(padding_data);
            if cur_item == item_id {
                if data_off + data_len > part_end {
                    return Err(BusError::BufferTooSmall);
                }
                return Ok(SmemItemRef {
                    offset: data_off,
                    size: data_len,
                });
            }
            cursor = cursor + 16 + padding_hdr + cur_size;
        }
        Err(BusError::NotFound)
    }

    /// Returns a slice referencing private item `item_id` shared with `peer`.
    pub fn read_item(&self, peer: SmemHost, item_id: u16) -> Result<&'a [u8], BusError> {
        let r = self.find_item(peer, item_id)?;
        Ok(&self.mem[r.offset..r.offset + r.size])
    }
}

#[inline]
fn le_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

#[inline]
fn le_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}
