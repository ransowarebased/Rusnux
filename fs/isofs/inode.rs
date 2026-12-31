#![no_std]
//! ISO9660 primary volume lookup of files with contiguous extents.
use rusnux_block::{
    bio::{Extent, Media},
    BlockDevice, StorageError as Error,
};
type Result<T> = core::result::Result<T, Error>;
fn field<const N: usize>(b: &[u8], pos: usize) -> Result<[u8; N]> {
    b.get(pos..)
        .and_then(|s| s.get(..N))
        .and_then(|s| s.try_into().ok())
        .ok_or(Error::CorruptMetadata)
}
fn u16le(b: &[u8], pos: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(field(b, pos)?))
}
fn u32le(b: &[u8], pos: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(field(b, pos)?))
}
fn component(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name != "."
        && name != ".."
        && !name.contains(['\0', '/'])
}

const SECTOR: u64 = 2048;
/// Largest directory read into memory.
const MAX_DIRECTORY: u64 = 1 << 20;
fn both(b: &[u8], i: usize) -> Result<u32> {
    let le = u32le(b, i)?;
    if le != u32::from_be_bytes(field(b, i + 4)?) {
        return Err(Error::CorruptMetadata);
    }
    Ok(le)
}
fn extent(b: &[u8], capacity: u64) -> Result<Extent> {
    if b.len() < 34 || b[1] != 0 || b[25] & 0x80 != 0 || b[26] != 0 || b[27] != 0 {
        return Err(Error::UnsupportedVersion);
    }
    let base = u64::from(both(b, 2)?) * SECTOR;
    let len = u64::from(both(b, 10)?);
    if base + len > capacity {
        return Err(Error::CorruptMetadata);
    }
    Ok(Extent { base, len })
}
/// Return the extent of the file at `path` on the primary volume. Components are
/// separated by `/` and compare with the recorded names in lowercase, without
/// their version and trailing dot.
pub fn lookup<B: BlockDevice>(dev: &mut Media<B>, path: &str) -> Result<Extent> {
    let pvd = dev.read(16 * SECTOR, SECTOR as usize)?;
    if &pvd[..7] != b"\x01CD001\x01"
        || u16le(&pvd, 128)? != 2048
        || u16::from_be_bytes(field(&pvd, 130)?) != 2048
    {
        return Err(Error::UnsupportedVersion);
    }
    let cap = u64::from(both(&pvd, 80)?) * SECTOR;
    if cap > dev.size() {
        return Err(Error::CorruptMetadata);
    }
    if pvd[156] < 34 || pvd[181] & 2 == 0 {
        return Err(Error::CorruptMetadata);
    }
    let mut found = extent(&pvd[156..], cap)?;
    let mut names = path.split('/').peekable();
    while let Some(name) = names.next() {
        if !component(name) {
            return Err(Error::InvalidPath);
        }
        found = child(dev, found, name, names.peek().is_some(), cap)?;
    }
    Ok(found)
}

/// Find `name` in `directory`, as a directory or as a file.
fn child<B: BlockDevice>(
    dev: &mut Media<B>,
    directory: Extent,
    name: &str,
    wants_directory: bool,
    cap: u64,
) -> Result<Extent> {
    if directory.len > MAX_DIRECTORY {
        return Err(Error::TableFull);
    }
    let bytes = directory.read(dev, 0, directory.len as usize)?;
    let mut found = None;
    let mut pos = 0;
    while pos < bytes.len() {
        let size = usize::from(bytes[pos]);
        if size == 0 {
            pos = (pos + 1).next_multiple_of(SECTOR as usize);
            continue;
        }
        if pos % SECTOR as usize + size > SECTOR as usize {
            return Err(Error::CorruptMetadata);
        }
        let record = bytes.get(pos..pos + size).ok_or(Error::CorruptMetadata)?;
        pos += size;
        if size < 34 {
            return Err(Error::CorruptMetadata);
        }
        if (record[25] & 2 != 0) != wants_directory {
            continue;
        }
        let recorded = record
            .get(33..33 + record[32] as usize)
            .ok_or(Error::CorruptMetadata)?;
        // The entries for the directory itself and its parent.
        if recorded == [0] || recorded == [1] {
            continue;
        }
        let raw = core::str::from_utf8(recorded).map_err(|_| Error::CorruptMetadata)?;
        let recorded = raw.split(';').next().unwrap_or("").trim_end_matches('.');
        if recorded.eq_ignore_ascii_case(name) && found.replace(extent(record, cap)?).is_some() {
            return Err(Error::CorruptMetadata);
        }
    }
    found.ok_or(Error::NotFound)
}
