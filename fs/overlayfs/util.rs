//! Alternating snapshots. Only a disk bearing our explicit provisioning
//! marker can be written. The active bank is never updated in place.
use super::*;
use alloc::{collections::BTreeMap, rc::Rc};
use core::cell::RefCell;
use rusnux_block::gpt::crc32_ieee;

/// 32 MiB, fixed so a wrong-sized disk cannot be mistaken for a save disk.
pub const SAVE_SECTORS: u64 = 65536;
/// Marker in sector zero, written exclusively by the host provisioning tool.
pub const SAVE_MAGIC: &[u8; 16] = b"RUSNUX-SAVE-v1\0\0";
// The high bit distinguishes a directory with copied-up metadata
// from a newly created directory which hides its lower children.
const MERGE_DIR: u32 = 1 << 31;
const MAGIC: &[u8; 8] = b"RXLAYER1";
const SECTOR: usize = 512;
const START: u64 = 8;
const SPAN: u64 = (SAVE_SECTORS - START) / 2;
pub(super) const CAP: usize = SPAN as usize * SECTOR;
pub(super) const HEADER: usize = 32;
pub(super) const MAX_ITEMS: usize = 4096;
pub(super) const MAX_FILE: usize = 8 << 20;

type Map = BTreeMap<String, Item>;
pub(super) struct Save<D> {
    dev: D,
    id: u32,
    generation: u64,
    active: usize,
}

fn encode(entries: &Map) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(
        4 + entries
            .iter()
            .map(|(s, i)| s.len() + i.len() + HEADER)
            .sum::<usize>(),
    );
    bytes.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for (name, item) in entries {
        let pos = bytes.len();
        bytes.resize(pos + HEADER, 0);
        bytes[pos..pos + 4].copy_from_slice(&(name.len() as u32).to_le_bytes());
        if let Item::Upper(node) = item {
            let n = node.borrow();
            let st = n.stat;
            let saved_mode = st.mode | if n.merge { MERGE_DIR } else { 0 };
            for (i, v) in [saved_mode, st.uid, st.gid, st.mtime, n.data.len() as u32]
                .into_iter()
                .enumerate()
            {
                let at = pos + 4 + i * 4;
                bytes[at..at + 4].copy_from_slice(&v.to_le_bytes());
            }
            bytes[pos + 24..pos + 32].copy_from_slice(&st.ino.to_le_bytes());
        }
        bytes.extend_from_slice(name.as_bytes());
        if let Item::Upper(node) = item {
            bytes.extend_from_slice(&node.borrow().data)
        }
    }
    if bytes.len() > CAP {
        return Err(Error::NoSpace);
    }
    Ok(bytes)
}
fn decode(bytes: &[u8]) -> Result<Map> {
    let count = u32le(bytes, 0)? as usize;
    if count > MAX_ITEMS {
        return Err(Error::Corrupt);
    }
    let mut input = &bytes[4..];
    let mut map = BTreeMap::new();
    for _ in 0..count {
        let name_len = u32le(input, 0)? as usize;
        let saved_mode = u32le(input, 4)?;
        let mode = saved_mode & !MERGE_DIR;
        let merge = saved_mode & MERGE_DIR != 0;
        if merge && mode & 0o170000 != DIR {
            return Err(Error::Corrupt);
        }
        let len = u32le(input, 20)? as usize;
        if !(2..=4096).contains(&name_len) || len > MAX_FILE {
            return Err(Error::Corrupt);
        }
        let end = HEADER + name_len;
        let name = string(input.get(HEADER..end).ok_or(Error::Corrupt)?)?;
        if !name.starts_with('/') || !name[1..].split('/').all(component) {
            return Err(Error::Corrupt);
        }
        let data = input.get(end..end + len).ok_or(Error::Corrupt)?;
        let item = if mode == 0 && len == 0 {
            Item::Whiteout
        } else {
            let stat = Stat {
                mode,
                uid: u32le(input, 8)?,
                gid: u32le(input, 12)?,
                mtime: u32le(input, 16)?,
                size: len as u64,
                ino: u64le(input, 24)?,
            };
            if stat.ino < UPPER_START || stat.ino == u64::MAX || mode > 0xffff {
                return Err(Error::Corrupt);
            }
            match stat.kind() {
                FILE => {}
                DIR if len == 0 => {}
                LINK if len != 0 && len <= 4096 && !string(data)?.contains('\0') => {}
                _ => return Err(Error::Corrupt),
            }
            Item::Upper(Rc::new(RefCell::new(Upper {
                stat,
                data: data.to_vec(),
                merge,
            })))
        };
        if map.insert(name, item).is_some() {
            return Err(Error::Corrupt);
        }
        input = &input[end + len..];
    }
    if !input.is_empty() {
        return Err(Error::Corrupt);
    }
    Ok(map)
}

impl<D: BlockDevice> Save<D> {
    pub(super) fn mount(mut dev: D, id: u32) -> Result<(Self, Map)> {
        if dev.block_size() != SECTOR || dev.block_count() != SAVE_SECTORS {
            return Err(Error::Unmarked);
        }
        let mut sector = [0; SECTOR];
        dev.read_blocks(0, &mut sector)?;
        if &sector[..16] != SAVE_MAGIC || sector[16..].iter().any(|&v| v != 0) {
            return Err(Error::Unmarked);
        }
        let mut candidates = Vec::new();
        let mut blank = 0;
        for bank in 0..2 {
            dev.read_blocks(1 + bank as u64, &mut sector)?;
            if sector.iter().all(|&v| v == 0) {
                blank += 1;
                continue;
            }
            if &sector[..8] != MAGIC || crc32_ieee(&sector[..28]) != u32le(&sector, 28)? {
                continue;
            }
            if u32le(&sector, 8)? != id {
                return Err(Error::WrongImage);
            }
            let n = u32le(&sector, 20)? as usize;
            let generation = u64le(&sector, 12)?;
            if (4..=CAP).contains(&n) && generation != 0 {
                candidates.push((generation, bank, n, u32le(&sector, 24)?))
            }
        }
        candidates.sort_unstable();
        while let Some((generation, active, n, checksum)) = candidates.pop() {
            let mut data = vec![0; n.next_multiple_of(SECTOR)];
            dev.read_blocks(START + active as u64 * SPAN, &mut data)?;
            data.truncate(n);
            if crc32_ieee(&data) != checksum {
                continue;
            }
            if let Ok(entries) = decode(&data) {
                return Ok((
                    Self {
                        dev,
                        id,
                        generation,
                        active,
                    },
                    entries,
                ));
            }
        }
        if blank != 2 {
            return Err(Error::Corrupt);
        }
        Ok((
            Self {
                dev,
                id,
                generation: 0,
                active: 1,
            },
            Map::new(),
        ))
    }
    pub(super) fn generation(&self) -> u64 {
        self.generation
    }
    pub(super) fn commit(&mut self, map: &Map) -> Result<()> {
        let generation = self.generation.checked_add(1).ok_or(Error::Limit)?;
        let target = 1 - self.active;
        let mut data = encode(map)?;
        let mut header = [0; SECTOR];
        header[..8].copy_from_slice(MAGIC);
        header[8..12].copy_from_slice(&self.id.to_le_bytes());
        header[12..20].copy_from_slice(&generation.to_le_bytes());
        header[20..24].copy_from_slice(&(data.len() as u32).to_le_bytes());
        header[24..28].copy_from_slice(&crc32_ieee(&data).to_le_bytes());
        let checksum = crc32_ieee(&header[..28]);
        header[28..32].copy_from_slice(&checksum.to_le_bytes());
        data.resize(data.len().next_multiple_of(SECTOR), 0);
        self.dev.write_blocks(START + target as u64 * SPAN, &data)?;
        self.dev.flush()?;
        self.dev.write_blocks(1 + target as u64, &header)?;
        self.dev.flush()?;
        self.active = target;
        self.generation = generation;
        Ok(())
    }
}
