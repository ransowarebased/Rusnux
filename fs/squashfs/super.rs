#![no_std]
//! SquashFS 4.0 reader. Metadata references contain a byte offset in a
//! compressed table and a second offset in its decoded 8 KiB block.
extern crate alloc;
use alloc::{string::String, vec, vec::Vec};
use rusnux_block::{
    bio::{Extent, Media},
    BlockDevice, StorageError as Error,
};
type Result<T> = core::result::Result<T, Error>;
/// POSIX metadata exposed by the mount.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stat {
    /// Unique within this mount.
    pub ino: u64,
    /// File type and permission bits.
    pub mode: u32,
    /// Numeric owner and group from the SquashFS ID table.
    pub uid: u32,
    /// Numeric group.
    pub gid: u32,
    /// Modification time in seconds since the Unix epoch.
    pub mtime: u32,
    /// File or target length in bytes.
    pub size: u64,
}
impl Stat {
    /// Return the file type without permission bits.
    pub fn kind(self) -> u32 {
        self.mode & 0o170000
    }
}
/// Regular file mode.
pub const FILE: u32 = 0o100000;
/// Directory mode.
pub const DIR: u32 = 0o040000;
/// Symbolic link mode.
pub const LINK: u32 = 0o120000;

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
fn u64le(b: &[u8], pos: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(field(b, pos)?))
}

fn component(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name != "."
        && name != ".."
        && !name.contains(['\0', '/'])
}
fn string(b: &[u8]) -> Result<String> {
    Ok(core::str::from_utf8(b)
        .map_err(|_| Error::InvalidPath)?
        .into())
}

use alloc::{collections::BTreeMap, rc::Rc};

const META: usize = 8192;
const RAW: u32 = 1 << 24;
const MAX_DIR: usize = 1024 * 1024;
const NO_FRAGMENT: u32 = u32::MAX;
const MAX_BLOCK: usize = 1024 * 1024;
const MAX_TABLE: usize = 16 * 1024 * 1024;

/// Compressor of every metadata and data block of an image.
#[derive(Clone, Copy)]
enum Compression {
    Xz,
    Zstd,
}

impl Compression {
    fn from_id(id: u16) -> Result<Self> {
        match id {
            4 => Ok(Self::Xz),
            6 => Ok(Self::Zstd),
            _ => Err(Error::UnsupportedVersion),
        }
    }

    /// Expands one block to at most `limit` bytes.
    fn decode(self, src: &[u8], limit: usize) -> Result<Vec<u8>> {
        match self {
            Self::Xz => xz_wrapper::decode(src, limit),
            Self::Zstd => zstd_wrapper::decode(src, limit),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Id {
    layer: usize,
    reference: u64,
}

#[derive(Clone)]
/// Metadata and deferred data locations in a mounted image.
pub struct Inode {
    id: Id,
    /// Ownership, size and file type.
    pub stat: Stat,
    payload: Payload,
}
#[derive(Clone)]
enum Payload {
    Directory(Cursor, usize),
    Regular {
        start: u64,
        blocks: Cursor,
        frag: u32,
        offset: usize,
    },
    Link(String),
    Special,
}
impl Inode {
    /// Symlink contents as stored in the image.
    pub fn target(&self) -> Result<&str> {
        match &self.payload {
            Payload::Link(s) => Ok(s),
            _ => Err(Error::InvalidPath),
        }
    }
}

#[derive(Clone, Copy)]
struct Cursor {
    block: u64,
    offset: usize,
}
impl Cursor {
    fn at(block: u64, offset: usize) -> Self {
        Self { block, offset }
    }
}

struct Layer {
    extent: Extent,
    block_size: usize,
    compression: Compression,
    root: u64,
    inode_table: u64,
    dir_table: u64,
    fragments: u32,
    fragment_table: u64,
    ids: Vec<u32>,
    // Read this contiguous tail in one pass instead of seeking the optical
    // drive for every path component. Data blocks are still read on demand.
    tables: Vec<u8>,
    metadata: BTreeMap<u64, (u64, Rc<Vec<u8>>)>,
}
type Children = BTreeMap<String, u64>;

mod xz_wrapper;
mod zstd_wrapper;
impl Layer {
    fn open<B: BlockDevice>(media: &mut Media<B>, mut extent: Extent) -> Result<Self> {
        let sb = extent.read(media, 0, 96)?;
        if &sb[..4] != b"hsqs"
            || u16le(&sb, 28)? != 4
            || u16le(&sb, 30)? != 0
        {
            return Err(Error::UnsupportedVersion);
        }
        let compression = Compression::from_id(u16le(&sb, 20)?)?;
        let block_size = u32le(&sb, 12)? as usize;
        if !block_size.is_power_of_two()
            || !(4096..=MAX_BLOCK).contains(&block_size)
            || block_size.trailing_zeros() != u32::from(u16le(&sb, 22)?)
        {
            return Err(Error::CorruptMetadata);
        }
        let used = u64le(&sb, 40)?;
        let inode_table = u64le(&sb, 64)?;
        let dir_table = u64le(&sb, 72)?;
        if used > extent.len
            || inode_table < 96
            || dir_table < inode_table
            || dir_table > used
            || used - inode_table > MAX_TABLE as u64
        {
            return Err(Error::CorruptMetadata);
        }
        extent.len = used;
        let mut tables = Vec::with_capacity((used - inode_table) as usize);
        let mut pos = inode_table;
        while pos < used {
            let n = (used - pos).min(1 << 20) as usize;
            tables.extend_from_slice(&extent.read(media, pos, n)?);
            pos += n as u64;
        }
        let mut layer = Self {
            extent,
            block_size,
            compression,
            root: u64le(&sb, 32)?,
            inode_table,
            dir_table,
            fragments: u32le(&sb, 16)?,
            fragment_table: u64le(&sb, 80)?,
            ids: Vec::new(),
            tables,
            metadata: BTreeMap::new(),
        };
        let count = usize::from(u16le(&sb, 26)?);
        let ids = u64le(&sb, 48)?;
        for i in 0..count.div_ceil(META / 4) {
            let block = layer.pointer(ids, i)?;
            let data = layer.block(block)?.1;
            let n = (count - layer.ids.len()).min(META / 4);
            for j in 0..n {
                layer.ids.push(u32le(&data, j * 4)?)
            }
        }
        Ok(layer)
    }
    fn index(&self, pos: u64) -> Result<usize> {
        let rel = pos
            .checked_sub(self.inode_table)
            .ok_or(Error::CorruptMetadata)?;
        if rel >= self.tables.len() as u64 {
            return Err(Error::CorruptMetadata);
        }
        Ok(rel as usize)
    }
    fn pointer(&self, table: u64, i: usize) -> Result<u64> {
        let pos = self.index(table)?;
        u64le(&self.tables, pos + i * 8)
    }
    fn block(&mut self, pos: u64) -> Result<(u64, Rc<Vec<u8>>)> {
        if let Some(c) = self.metadata.get(&pos) {
            return Ok(c.clone());
        }
        let at = self.index(pos)?;
        let header = u16le(&self.tables, at)?;
        let n = usize::from(header & 0x7fff);
        if !(1..=META).contains(&n) {
            return Err(Error::CorruptMetadata);
        }
        let raw = self
            .tables
            .get(at + 2..at + 2 + n)
            .ok_or(Error::CorruptMetadata)?;
        let data = if header & 0x8000 != 0 {
            raw.to_vec()
        } else {
            self.compression.decode(raw, META)?
        };
        let ret = (pos + 2 + n as u64, Rc::new(data));
        if self.metadata.len() >= 96 {
            self.metadata.clear()
        }
        self.metadata.insert(pos, ret.clone());
        Ok(ret)
    }
    fn read_meta(&mut self, c: &mut Cursor, n: usize) -> Result<Vec<u8>> {
        if n > MAX_DIR {
            return Err(Error::TableFull);
        }
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            let (next, data) = self.block(c.block)?;
            if c.offset >= data.len() {
                return Err(Error::CorruptMetadata);
            }
            let take = (n - out.len()).min(data.len() - c.offset);
            out.extend_from_slice(&data[c.offset..c.offset + take]);
            c.offset += take;
            if c.offset == data.len() {
                *c = Cursor::at(next, 0)
            }
        }
        Ok(out)
    }
    fn children(&mut self, node: &Inode) -> Result<Children> {
        let Payload::Directory(mut c, n) = node.payload else {
            return Err(Error::NotADirectory);
        };
        let data = self.read_meta(&mut c, n)?;
        let mut pos = 0;
        let mut map = Children::new();
        while pos < n {
            let count = u32le(&data, pos)?;
            if count >= 256 {
                return Err(Error::CorruptMetadata);
            }
            let block = u64::from(u32le(&data, pos + 4)?);
            pos += 12;
            for _ in 0..=count {
                let off = u16le(&data, pos)?;
                let len = usize::from(u16le(&data, pos + 6)?) + 1;
                pos += 8;
                let name = string(data.get(pos..pos + len).ok_or(Error::CorruptMetadata)?)?;
                if !component(&name)
                    || usize::from(off) >= META
                    || map.insert(name, (block << 16) | u64::from(off)).is_some()
                {
                    return Err(Error::CorruptMetadata);
                }
                pos += len;
            }
        }
        Ok(map)
    }
    fn fragment(&mut self, index: u32) -> Result<(u64, u32)> {
        let block = self.pointer(self.fragment_table, index as usize / (META / 16))?;
        let data = self.block(block)?.1;
        let at = (index as usize % (META / 16)) * 16;
        Ok((u64le(&data, at)?, u32le(&data, at + 8)?))
    }
}

/// Independent volumes sharing one block device and a bounded cache.
pub struct Reader<B> {
    dev: Media<B>,
    layers: Vec<Layer>,
    dirs: BTreeMap<(usize, u64), Rc<Children>>,
    entries: usize,
    data: Vec<(u64, u32, Rc<Vec<u8>>)>,
    /// CRC of the ordered set of image headers.
    pub fingerprint: u32,
}
impl<B: BlockDevice> Reader<B> {
    /// Open independent read-only extents. The caller defines the order.
    pub fn open(mut dev: Media<B>, images: &[Extent]) -> Result<Self> {
        if images.is_empty() || images.len() > 16 {
            return Err(Error::InvalidPath);
        }
        let mut layers = Vec::new();
        let mut crc = u32::MAX;
        for &extent in images {
            let layer = Layer::open(&mut dev, extent)?;
            crc = rusnux_block::gpt::crc32_update(crc, &extent.read(&mut dev, 0, 96)?);
            layers.push(layer);
        }
        Ok(Self {
            dev,
            layers,
            dirs: BTreeMap::new(),
            entries: 0,
            data: Vec::new(),
            fingerprint: !crc,
        })
    }
    /// Return the root inode of each volume.
    pub fn roots(&mut self) -> Result<Vec<Inode>> {
        self.layers
            .iter_mut()
            .enumerate()
            .map(|(layer, sfs)| {
                sfs.inode(Id {
                    layer,
                    reference: sfs.root,
                })
            })
            .collect()
    }
    /// Look up a single child of one directory.
    pub fn child(&mut self, dir: &Inode, name: &str) -> Result<Option<Inode>> {
        let layer = dir.id.layer;
        let entries = self.children(dir)?;
        let Some(&reference) = entries.get(name) else {
            return Ok(None);
        };
        self.layers[layer].inode(Id { layer, reference }).map(Some)
    }
    /// Read the inode numbers of the immediate children without following links.
    pub fn list(&mut self, dir: &Inode) -> Result<Vec<(String, u64)>> {
        let layer = dir.id.layer;
        self.children(dir)?
            .iter()
            .map(|(name, &reference)| {
                let file = self.layers[layer].inode(Id { layer, reference })?;
                Ok((name.clone(), file.stat.ino))
            })
            .collect()
    }
    fn children(&mut self, node: &Inode) -> Result<Rc<Children>> {
        let key = (node.id.layer, node.id.reference);
        if let Some(children) = self.dirs.get(&key) {
            return Ok(children.clone());
        }
        let map = Rc::new(self.layers[key.0].children(node)?);
        if self.entries + map.len() > 16000 || self.dirs.len() >= 128 {
            self.dirs.clear();
            self.entries = 0
        }
        self.entries += map.len();
        self.dirs.insert(key, map.clone());
        Ok(map)
    }
}
mod file;
mod inode;
