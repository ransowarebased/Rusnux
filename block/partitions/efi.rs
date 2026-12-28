//! Complete pure-Rust `no_std` GUID Partition Table (GPT) parser with CRC32 validation.

use crate::{BlockDevice, StorageError};

/// Expected 8-byte ASCII signature at the start of a GPT header (`"EFI PART"`).
pub const GPT_SIGNATURE: [u8; 8] = *b"EFI PART";
/// Minimum valid GPT header size in bytes per the UEFI specification.
pub const GPT_HEADER_MIN_SIZE: usize = 92;
/// Minimum valid GPT partition entry size in bytes per the UEFI specification.
pub const GPT_ENTRY_MIN_SIZE: usize = 128;

/// Reflected IEEE 802.3 CRC32 (polynomial `0xEDB8_8320`) used by GPT headers/arrays.
pub fn crc32_ieee(data: &[u8]) -> u32 {
    crc32_update(0xFFFF_FFFF, data) ^ 0xFFFF_FFFF
}

/// Continues an incremental reflected IEEE 802.3 CRC32 calculation over `data`.
pub fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

/// Parsed and CRC32-verified GUID Partition Table header (LBA 1 for primary GPT).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GptHeader {
    /// Signature bytes (`"EFI PART"`).
    pub signature: [u8; 8],
    /// GPT specification revision (typically `0x0001_0000` for 1.0).
    pub revision: u32,
    /// Header size in bytes covered by [`Self::header_crc32`].
    pub header_size: u32,
    /// Stored IEEE 802.3 CRC32 of the header with bytes `16..20` zeroed.
    pub header_crc32: u32,
    /// Logical block address containing this header.
    pub current_lba: u64,
    /// Logical block address of the alternate/backup GPT header.
    pub backup_lba: u64,
    /// First usable logical block address for partition data.
    pub first_usable_lba: u64,
    /// Last usable logical block address (inclusive) for partition data.
    pub last_usable_lba: u64,
    /// Raw 16-byte disk GUID.
    pub disk_guid: [u8; 16],
    /// Starting LBA of the partition entry array.
    pub partition_entry_lba: u64,
    /// Total number of partition entry slots in the array.
    pub num_partition_entries: u32,
    /// Size in bytes of each partition entry slot (at least [`GPT_ENTRY_MIN_SIZE`]).
    pub partition_entry_size: u32,
    /// Stored IEEE 802.3 CRC32 of the entire partition entry array.
    pub partition_entry_array_crc32: u32,
}

impl GptHeader {
    /// Parses a GPT header from `sector` and verifies signature, sizes, and header CRC32.
    pub fn parse_and_verify(sector: &[u8]) -> Result<Self, StorageError> {
        if sector.len() < GPT_HEADER_MIN_SIZE {
            return Err(StorageError::BufferTooSmall);
        }
        let mut sig = [0u8; 8];
        sig.copy_from_slice(&sector[0..8]);
        if sig != GPT_SIGNATURE {
            return Err(StorageError::InvalidMagic);
        }
        let header_size = le_u32(sector, 12);
        if (header_size as usize) < GPT_HEADER_MIN_SIZE || (header_size as usize) > sector.len() {
            return Err(StorageError::UnsupportedVersion);
        }
        let stored_crc = le_u32(sector, 16);

        // Compute CRC32 over header_size bytes with bytes [16..20] zeroed.
        let mut crc = 0xFFFF_FFFFu32;
        crc = crc32_update(crc, &sector[0..16]);
        crc = crc32_update(crc, &[0, 0, 0, 0]);
        crc = crc32_update(crc, &sector[20..header_size as usize]);
        let computed = crc ^ 0xFFFF_FFFF;
        if computed != stored_crc {
            return Err(StorageError::BadChecksum);
        }

        let entry_size = le_u32(sector, 84);
        if (entry_size as usize) < GPT_ENTRY_MIN_SIZE {
            return Err(StorageError::UnsupportedVersion);
        }

        let mut disk_guid = [0u8; 16];
        disk_guid.copy_from_slice(&sector[56..72]);

        Ok(Self {
            signature: sig,
            revision: le_u32(sector, 8),
            header_size,
            header_crc32: stored_crc,
            current_lba: le_u64(sector, 24),
            backup_lba: le_u64(sector, 32),
            first_usable_lba: le_u64(sector, 40),
            last_usable_lba: le_u64(sector, 48),
            disk_guid,
            partition_entry_lba: le_u64(sector, 72),
            num_partition_entries: le_u32(sector, 80),
            partition_entry_size: entry_size,
            partition_entry_array_crc32: le_u32(sector, 88),
        })
    }
}

/// Parsed GPT partition entry describing a single contiguous LBA range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GptEntry {
    /// Raw 16-byte partition type GUID (all zeros indicates an unused entry).
    pub type_guid: [u8; 16],
    /// Raw 16-byte unique partition GUID.
    pub unique_guid: [u8; 16],
    /// Inclusive starting LBA of the partition.
    pub first_lba: u64,
    /// Inclusive ending LBA of the partition.
    pub last_lba: u64,
    /// UEFI partition attribute bitfield.
    pub attributes: u64,
    /// UTF-16LE partition name (up to 36 code units, NUL-terminated).
    pub name_utf16: [u16; 36],
}

impl Default for GptEntry {
    fn default() -> Self {
        Self {
            type_guid: [0; 16],
            unique_guid: [0; 16],
            first_lba: 0,
            last_lba: 0,
            attributes: 0,
            name_utf16: [0; 36],
        }
    }
}

impl GptEntry {
    /// Parses a single GPT partition entry from at least [`GPT_ENTRY_MIN_SIZE`] bytes.
    pub fn parse(raw: &[u8]) -> Result<Self, StorageError> {
        if raw.len() < GPT_ENTRY_MIN_SIZE {
            return Err(StorageError::BufferTooSmall);
        }
        let mut type_guid = [0u8; 16];
        let mut unique_guid = [0u8; 16];
        type_guid.copy_from_slice(&raw[0..16]);
        unique_guid.copy_from_slice(&raw[16..32]);
        let mut name_utf16 = [0u16; 36];
        for (i, slot) in name_utf16.iter_mut().enumerate() {
            let off = 56 + i * 2;
            *slot = u16::from_le_bytes([raw[off], raw[off + 1]]);
        }
        Ok(Self {
            type_guid,
            unique_guid,
            first_lba: le_u64(raw, 32),
            last_lba: le_u64(raw, 40),
            attributes: le_u64(raw, 48),
            name_utf16,
        })
    }

    /// Returns `true` if the partition type GUID is all zeros (unused slot).
    pub fn is_unused(&self) -> bool {
        self.type_guid == [0u8; 16]
    }

    /// Returns the number of sectors covered by `[first_lba, last_lba]`, or `0` if inverted.
    pub fn sector_count(&self) -> u64 {
        if self.last_lba >= self.first_lba {
            self.last_lba - self.first_lba + 1
        } else {
            0
        }
    }

    /// Decode the UTF-16LE partition name into `out` as UTF-8.
    /// Stops at the first NUL code unit. Returns the decoded string slice.
    pub fn decode_name<'a>(&self, out: &'a mut [u8]) -> &'a str {
        let mut pos = 0usize;
        let mut i = 0usize;
        while i < self.name_utf16.len() {
            let u = self.name_utf16[i];
            if u == 0 {
                break;
            }
            let ch = if (0xD800..=0xDBFF).contains(&u) && i + 1 < self.name_utf16.len() {
                let low = self.name_utf16[i + 1];
                if (0xDC00..=0xDFFF).contains(&low) {
                    i += 1;
                    let cp = 0x10000 + (u32::from(u - 0xD800) << 10) + u32::from(low - 0xDC00);
                    char::from_u32(cp).unwrap_or('?')
                } else {
                    '?'
                }
            } else {
                char::from_u32(u32::from(u)).unwrap_or('?')
            };
            let mut tmp = [0u8; 4];
            let encoded = ch.encode_utf8(&mut tmp).as_bytes();
            if pos + encoded.len() > out.len() {
                break;
            }
            out[pos..pos + encoded.len()].copy_from_slice(encoded);
            pos += encoded.len();
            i += 1;
        }
        core::str::from_utf8(&out[..pos]).unwrap_or("")
    }

    /// Exact partition name comparison (e.g. `"system"`, `"vendor"`, `"userdata"`).
    pub fn name_eq(&self, target: &str) -> bool {
        let mut buf = [0u8; 144];
        self.decode_name(&mut buf) == target
    }
}

/// Summary returned by streaming GPT scans without allocating a full [`GptTable`] on the stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GptSummary {
    /// Disk GUID read from the verified GPT header.
    pub disk_guid: [u8; 16],
    /// Total partition slots declared in the GPT header.
    pub num_entries_total: u32,
    /// Number of non-unused partition entries encountered.
    pub live_partitions: usize,
    /// Number of live entries copied into the caller's output slice.
    pub stored_partitions: usize,
    /// `true` once both the header and entry-array CRC32 checks succeeded.
    pub crc_ok: bool,
}

/// Strictly read-only, bounds-checked slice view of a single partition on any [`BlockDevice`].
pub struct PartitionView<'a, D: BlockDevice + ?Sized> {
    dev: &'a mut D,
    start_lba: u64,
    sector_count: u64,
}

impl<'a, D: BlockDevice + ?Sized> PartitionView<'a, D> {
    /// Create a read-only view covering `[start_lba, start_lba + sector_count)`.
    pub fn new(
        dev: &'a mut D,
        start_lba: u64,
        sector_count: u64,
    ) -> Result<Self, StorageError> {
        let end = start_lba
            .checked_add(sector_count)
            .ok_or(StorageError::OutOfBounds)?;
        if end > dev.block_count() {
            return Err(StorageError::OutOfBounds);
        }
        Ok(Self {
            dev,
            start_lba,
            sector_count,
        })
    }

    /// Create a read-only view from a parsed [`GptEntry`].
    pub fn from_entry(dev: &'a mut D, entry: &GptEntry) -> Result<Self, StorageError> {
        if entry.is_unused() {
            return Err(StorageError::NotFound);
        }
        Self::new(dev, entry.first_lba, entry.sector_count())
    }

    /// Returns the starting physical LBA of this partition view on the underlying device.
    pub fn start_lba(&self) -> u64 {
        self.start_lba
    }

    /// Returns the length of this partition view in logical sectors.
    pub fn sector_count(&self) -> u64 {
        self.sector_count
    }
}

impl<D: BlockDevice + ?Sized> BlockDevice for PartitionView<'_, D> {
    fn block_size(&self) -> usize {
        self.dev.block_size()
    }

    fn block_count(&self) -> u64 {
        self.sector_count
    }

    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        let bs = self.dev.block_size();
        if bs == 0 || (buf.len() % bs) != 0 {
            return Err(StorageError::UnalignedBuffer);
        }
        let blocks = (buf.len() / bs) as u64;
        let end = lba.checked_add(blocks).ok_or(StorageError::OutOfBounds)?;
        if end > self.sector_count {
            return Err(StorageError::OutOfBounds);
        }
        let phys_lba = self
            .start_lba
            .checked_add(lba)
            .ok_or(StorageError::OutOfBounds)?;
        self.dev.read_blocks(phys_lba, buf)
    }

    fn write_blocks(&mut self, _lba: u64, _buf: &[u8]) -> Result<(), StorageError> {
        Err(StorageError::ReadOnly)
    }
}

/// Stream, CRC32-verify, and copy live GPT partition entries into caller-provided `out`.
///
/// Unlike [`GptTable::parse`], this does not allocate a full entry array on the stack.
/// If `out` is smaller than the number of live partitions, the first `out.len()` entries
/// are stored, the full partition-entry array CRC32 is still verified, and the summary
/// reports both `live_partitions` and `stored_partitions`.
pub fn scan_gpt_partitions_summary(
    dev: &mut dyn BlockDevice,
    out: &mut [GptEntry],
) -> Result<GptSummary, StorageError> {
    let (_, summary) = scan_gpt_into(dev, out, false)?;
    Ok(summary)
}

/// Stream and CRC32-verify GPT partitions into `out`, returning the number of entries stored.
pub fn scan_gpt_partitions(
    dev: &mut dyn BlockDevice,
    out: &mut [GptEntry],
) -> Result<usize, StorageError> {
    let summary = scan_gpt_partitions_summary(dev, out)?;
    Ok(summary.stored_partitions)
}

fn scan_gpt_into<D: BlockDevice + ?Sized>(
    dev: &mut D,
    out: &mut [GptEntry],
    fail_on_full: bool,
) -> Result<(GptHeader, GptSummary), StorageError> {
    let bs = dev.block_size();
    if !(512..=4096).contains(&bs) {
        return Err(StorageError::UnsupportedVersion);
    }
    let mut sector = [0u8; 4096];
    dev.read_blocks(1, &mut sector[..bs])?;
    let header = GptHeader::parse_and_verify(&sector[..bs])?;

    let entry_size = header.partition_entry_size as usize;
    let num_entries = header.num_partition_entries as usize;
    let total_bytes = num_entries
        .checked_mul(entry_size)
        .ok_or(StorageError::OutOfBounds)?;
    let total_blocks = total_bytes.div_ceil(bs);

    let mut cur_entry_buf = [0u8; 512];
    if entry_size > cur_entry_buf.len() {
        return Err(StorageError::UnsupportedVersion);
    }

    let mut live_partitions = 0usize;
    let mut stored_partitions = 0usize;
    let mut crc = 0xFFFF_FFFFu32;
    let mut bytes_hashed = 0usize;
    let mut cur_entry_pos = 0usize;

    for blk in 0..total_blocks {
        let lba = header
            .partition_entry_lba
            .checked_add(blk as u64)
            .ok_or(StorageError::OutOfBounds)?;
        dev.read_blocks(lba, &mut sector[..bs])?;
        let remain = total_bytes - bytes_hashed;
        let take = bs.min(remain);
        crc = crc32_update(crc, &sector[..take]);
        bytes_hashed += take;

        for &b in &sector[..take] {
            cur_entry_buf[cur_entry_pos] = b;
            cur_entry_pos += 1;
            if cur_entry_pos == entry_size {
                cur_entry_pos = 0;
                let entry = GptEntry::parse(&cur_entry_buf[..entry_size])?;
                if !entry.is_unused() {
                    live_partitions += 1;
                    if stored_partitions < out.len() {
                        out[stored_partitions] = entry;
                        stored_partitions += 1;
                    } else if fail_on_full {
                        return Err(StorageError::TableFull);
                    }
                }
            }
        }
    }

    if (crc ^ 0xFFFF_FFFF) != header.partition_entry_array_crc32 {
        return Err(StorageError::BadChecksum);
    }

    let summary = GptSummary {
        disk_guid: header.disk_guid,
        num_entries_total: header.num_partition_entries,
        live_partitions,
        stored_partitions,
        crc_ok: true,
    };
    Ok((header, summary))
}

/// Fixed-capacity GPT table (`MAX` = 128 covers standard Android/ginkgo eMMC layouts).
pub struct GptTable<const MAX: usize = 128> {
    /// Verified primary GPT header read from LBA 1.
    pub header: GptHeader,
    entries: [GptEntry; MAX],
    count: usize,
}

impl<const MAX: usize> GptTable<MAX> {
    /// Parse and CRC32-verify the primary GPT header (LBA 1) and partition entry array.
    pub fn parse<D: BlockDevice + ?Sized>(dev: &mut D) -> Result<Self, StorageError> {
        let mut entries = [GptEntry::default(); MAX];
        let (header, summary) = scan_gpt_into(dev, &mut entries, true)?;
        Ok(Self {
            header,
            entries,
            count: summary.stored_partitions,
        })
    }

    /// Returns the slice of live parsed partition entries.
    pub fn entries(&self) -> &[GptEntry] {
        &self.entries[..self.count]
    }

    /// Returns the number of live partition entries stored in this table.
    pub fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` if no live partition entries were found.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Searches live partition entries for an exact UTF-8 name match.
    pub fn find_by_name(&self, name: &str) -> Option<&GptEntry> {
        self.entries().iter().find(|e| e.name_eq(name))
    }
}

#[inline]
fn le_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn le_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}
