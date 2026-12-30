#![no_std]
//! ISO9660 primary volume and root directory for contiguous file extents.
extern crate alloc;
use alloc::{collections::BTreeMap, string::String};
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
/// Return primary-volume file names and their bounded extents.
pub fn index<B: BlockDevice>(dev: &mut Media<B>) -> Result<BTreeMap<String, Extent>> {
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
    let root = extent(&pvd[156..], cap)?;
    let bytes = root.read(dev, 0, root.len as usize)?;
    let mut files = BTreeMap::new();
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
        if record[25] & 2 != 0 {
            continue;
        }
        let name = record
            .get(33..33 + record[32] as usize)
            .ok_or(Error::CorruptMetadata)?;
        let raw = core::str::from_utf8(name).map_err(|_| Error::CorruptMetadata)?;
        let key = raw
            .split(';')
            .next()
            .unwrap_or("")
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if !component(&key) || files.insert(key, extent(record, cap)?).is_some() {
            return Err(Error::CorruptMetadata);
        }
    }
    Ok(files)
}
