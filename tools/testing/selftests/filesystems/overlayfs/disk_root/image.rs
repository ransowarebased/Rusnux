//! Synthetic in-memory ISO9660 + SquashFS v4.0 optical image and two-bank
//! save disk fixtures for `disk_root_regression` tests.

use rusnux_block::{BlockDevice, StorageError};
use rusnux_overlayfs::{SAVE_MAGIC, SAVE_SECTORS};
use std::sync::{Arc, Mutex};

const ISO_SECTOR: usize = 2048;
const SAVE_SECTOR: usize = 512;
const DATA_START_SECTOR: usize = 8;
const BANK_MAGIC: &[u8; 8] = b"RXLAYER1";

const SFS_BLOCK_SIZE: usize = 4096;
const SFS_BLOCK_LOG: u16 = 12;
const SFS_META_BLOCK: usize = 8192;
const SFS_RAW_BLOCK: u32 = 1 << 24;
const SFS_NO_FRAGMENT: u32 = u32::MAX;
const SFS_SUPERBLOCK_LEN: usize = 96;

const INITIAL_ISSUE: &[u8] = b"Rusnux TrixiePup\n";
const DASH_LEN: usize = 10_000;

/// Ordered SquashFS layer filenames stored on the synthetic optical disc,
/// highest priority first.
pub(crate) const LAYERS: [&str; 2] = ["adrv.sfs", "puppy.sfs"];

/// Initial contents of `/etc/hostname` in the lower `puppy.sfs` layer.
pub(crate) const INITIAL_HOSTNAME: &[u8] = b"puppypc\n";

/// Deterministic multi-block, multi-sector payload stored at `/bin/dash`.
pub(crate) fn expected_dash_bytes() -> Vec<u8> {
    let mut out = Vec::with_capacity(DASH_LEN);
    out.extend_from_slice(b"\x7fELF-RUSNUX-DASH-FIXTURE\n");
    for i in out.len()..DASH_LEN {
        let byte = (i.wrapping_mul(131) ^ (i >> 8).wrapping_mul(17) ^ 0x5A) as u8;
        out.push(byte);
    }
    out
}

/// Read-only in-memory optical disc backed by 2048-byte ISO9660 sectors.
#[derive(Clone)]
pub(crate) struct OpticalDisc {
    data: Arc<[u8]>,
}

impl OpticalDisc {
    /// Returns a full byte copy of the optical image for immutability checks.
    pub(crate) fn snapshot(&self) -> Vec<u8> {
        self.data.to_vec()
    }
}

impl BlockDevice for OpticalDisc {
    fn block_size(&self) -> usize {
        ISO_SECTOR
    }

    fn block_count(&self) -> u64 {
        (self.data.len() / ISO_SECTOR) as u64
    }

    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        if buf.len() % ISO_SECTOR != 0 {
            return Err(StorageError::UnalignedBuffer);
        }
        let start = usize::try_from(lba)
            .ok()
            .and_then(|s| s.checked_mul(ISO_SECTOR))
            .ok_or(StorageError::OutOfBounds)?;
        let end = start
            .checked_add(buf.len())
            .ok_or(StorageError::OutOfBounds)?;
        let slice = self.data.get(start..end).ok_or(StorageError::OutOfBounds)?;
        buf.copy_from_slice(slice);
        Ok(())
    }

    fn write_blocks(&mut self, _lba: u64, _buf: &[u8]) -> Result<(), StorageError> {
        panic!("attempted to modify read-only optical media")
    }
}

struct SaveBacking {
    data: Vec<u8>,
    writes: Vec<u64>,
    fail_lba: Option<u64>,
}

/// Thread-safe in-memory 32 MiB save disk matching the two-bank `RXLAYER1`
/// layout used by `rusnux-overlayfs`.
#[derive(Clone)]
pub(crate) struct SaveDisk(Arc<Mutex<SaveBacking>>);

impl SaveDisk {
    /// Creates a freshly provisioned save disk with `SAVE_MAGIC` at sector 0
    /// and all remaining sectors zeroed.
    pub(crate) fn new_provisioned() -> Self {
        let mut data = vec![0u8; SAVE_SECTORS as usize * SAVE_SECTOR];
        data[..SAVE_MAGIC.len()].copy_from_slice(SAVE_MAGIC);
        Self(Arc::new(Mutex::new(SaveBacking {
            data,
            writes: Vec::new(),
            fail_lba: None,
        })))
    }

    /// Deep-copies the current disk bytes into an independent handle with an
    /// empty write log and no fault injection.
    pub(crate) fn clone_bytes(&self) -> Self {
        let data = self.snapshot();
        Self(Arc::new(Mutex::new(SaveBacking {
            data,
            writes: Vec::new(),
            fail_lba: None,
        })))
    }

    /// Returns a full byte copy of the save disk image.
    pub(crate) fn snapshot(&self) -> Vec<u8> {
        self.0.lock().expect("save disk lock poisoned").data.clone()
    }

    /// Returns the number of `write_blocks` operations completed since creation
    /// or the last [`Self::clear_writes`] call.
    pub(crate) fn write_count(&self) -> usize {
        self.0.lock().expect("save disk lock poisoned").writes.len()
    }

    /// Clears the recorded write log without modifying disk bytes.
    pub(crate) fn clear_writes(&self) {
        self.0.lock().expect("save disk lock poisoned").writes.clear();
    }

    /// Directly overwrites raw bytes at `byte_offset` without recording a
    /// block-device write (used for test setup such as foreign media markers).
    pub(crate) fn overwrite_at(&self, byte_offset: usize, bytes: &[u8]) {
        let mut guard = self.0.lock().expect("save disk lock poisoned");
        guard.data[byte_offset..byte_offset + bytes.len()].copy_from_slice(bytes);
    }

    /// Injects a `StorageError::CommandError` on writes covering `lba`.
    pub(crate) fn set_fail_lba(&self, lba: Option<u64>) {
        self.0.lock().expect("save disk lock poisoned").fail_lba = lba;
    }

    /// Inspects sectors 1 and 2 for `RXLAYER1` headers and returns committed
    /// `(generation, bank_idx)` pairs sorted ascending by generation.
    pub(crate) fn committed_banks(&self) -> Vec<(u64, usize)> {
        let guard = self.0.lock().expect("save disk lock poisoned");
        let mut banks = Vec::new();
        for bank_idx in 0..2 {
            let start = (1 + bank_idx) * SAVE_SECTOR;
            let header = &guard.data[start..start + SAVE_SECTOR];
            if &header[..8] == BANK_MAGIC {
                let raw: [u8; 8] = header[12..20]
                    .try_into()
                    .expect("RXLAYER1 generation field length");
                banks.push((u64::from_le_bytes(raw), bank_idx));
            }
        }
        banks.sort_unstable();
        banks
    }

    /// Flips a single bit inside `bank_idx`'s payload (sector
    /// `8 + bank_idx * ((SAVE_SECTORS - 8) / 2)`, byte offset `+5`), simulating
    /// a torn sector write while leaving the header intact.
    pub(crate) fn corrupt_bank_payload_bit(&self, bank_idx: usize) {
        assert!(bank_idx < 2, "bank index out of range: {bank_idx}");
        let span = (SAVE_SECTORS as usize - DATA_START_SECTOR) / 2;
        let pos = (DATA_START_SECTOR + bank_idx * span) * SAVE_SECTOR + 5;
        let mut guard = self.0.lock().expect("save disk lock poisoned");
        guard.data[pos] ^= 1;
    }

    /// Flips a single bit in `bank_idx`'s header sector (`1 + bank_idx`).
    pub(crate) fn corrupt_bank_header_bit(&self, bank_idx: usize) {
        assert!(bank_idx < 2, "bank index out of range: {bank_idx}");
        let pos = (1 + bank_idx) * SAVE_SECTOR;
        let mut guard = self.0.lock().expect("save disk lock poisoned");
        guard.data[pos] ^= 1;
    }
}

impl BlockDevice for SaveDisk {
    fn block_size(&self) -> usize {
        SAVE_SECTOR
    }

    fn block_count(&self) -> u64 {
        SAVE_SECTORS
    }

    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        if buf.len() % SAVE_SECTOR != 0 {
            return Err(StorageError::UnalignedBuffer);
        }
        let start = usize::try_from(lba)
            .ok()
            .and_then(|s| s.checked_mul(SAVE_SECTOR))
            .ok_or(StorageError::OutOfBounds)?;
        let end = start
            .checked_add(buf.len())
            .ok_or(StorageError::OutOfBounds)?;
        let guard = self.0.lock().expect("save disk lock poisoned");
        let slice = guard.data.get(start..end).ok_or(StorageError::OutOfBounds)?;
        buf.copy_from_slice(slice);
        Ok(())
    }

    fn write_blocks(&mut self, lba: u64, buf: &[u8]) -> Result<(), StorageError> {
        assert_ne!(lba, 0, "attempted to overwrite save disk marker sector 0");
        if buf.len() % SAVE_SECTOR != 0 {
            return Err(StorageError::UnalignedBuffer);
        }
        let start = usize::try_from(lba)
            .ok()
            .and_then(|s| s.checked_mul(SAVE_SECTOR))
            .ok_or(StorageError::OutOfBounds)?;
        let end = start
            .checked_add(buf.len())
            .ok_or(StorageError::OutOfBounds)?;
        let sectors = (buf.len() / SAVE_SECTOR) as u64;
        let mut guard = self.0.lock().expect("save disk lock poisoned");
        if end > guard.data.len() {
            return Err(StorageError::OutOfBounds);
        }
        if guard
            .fail_lba
            .is_some_and(|target| target >= lba && target < lba.saturating_add(sectors))
        {
            return Err(StorageError::CommandError);
        }
        guard.writes.push(lba);
        guard.data[start..end].copy_from_slice(buf);
        Ok(())
    }
}

/// Builds a deterministic two-layer ISO9660 optical image containing
/// `adrv.sfs` (higher priority) and `puppy.sfs` (lower priority).
pub(crate) fn build_disk_root_iso() -> OpticalDisc {
    let dash = expected_dash_bytes();
    let adrv = build_squashfs(&adrv_tree(), 1_700_000_001);
    let puppy = build_squashfs(&puppy_tree(&dash), 1_700_000_002);
    build_iso(&[("ADRV.SFS;1", &adrv), ("PUPPY.SFS;1", &puppy)])
}

enum NodeSpec<'a> {
    Dir {
        mode: u16,
        children: Vec<(&'a str, NodeSpec<'a>)>,
    },
    File {
        mode: u16,
        data: &'a [u8],
    },
    Symlink {
        mode: u16,
        target: &'a str,
    },
}

fn adrv_tree() -> NodeSpec<'static> {
    NodeSpec::Dir {
        mode: 0o755,
        children: vec![(
            "usr",
            NodeSpec::Dir {
                mode: 0o755,
                children: vec![(
                    "bin",
                    NodeSpec::Dir {
                        mode: 0o755,
                        children: vec![(
                            "sha256sum",
                            NodeSpec::Symlink {
                                mode: 0o777,
                                target: "sha256sum-FULL",
                            },
                        )],
                    },
                )],
            },
        )],
    }
}

fn puppy_tree(dash: &[u8]) -> NodeSpec<'_> {
    NodeSpec::Dir {
        mode: 0o755,
        children: vec![
            (
                "bin",
                NodeSpec::Dir {
                    mode: 0o755,
                    children: vec![(
                        "dash",
                        NodeSpec::File {
                            mode: 0o755,
                            data: dash,
                        },
                    )],
                },
            ),
            (
                "dev",
                NodeSpec::Dir {
                    mode: 0o755,
                    children: Vec::new(),
                },
            ),
            (
                "etc",
                NodeSpec::Dir {
                    mode: 0o755,
                    children: vec![
                        (
                            "hostname",
                            NodeSpec::File {
                                mode: 0o644,
                                data: INITIAL_HOSTNAME,
                            },
                        ),
                        (
                            "issue",
                            NodeSpec::File {
                                mode: 0o644,
                                data: INITIAL_ISSUE,
                            },
                        ),
                    ],
                },
            ),
            (
                "proc",
                NodeSpec::Dir {
                    mode: 0o755,
                    children: Vec::new(),
                },
            ),
            (
                "root",
                NodeSpec::Dir {
                    mode: 0o755,
                    children: Vec::new(),
                },
            ),
            (
                "usr",
                NodeSpec::Dir {
                    mode: 0o755,
                    children: vec![(
                        "bin",
                        NodeSpec::Dir {
                            mode: 0o755,
                            children: vec![(
                                "sha256sum",
                                NodeSpec::Symlink {
                                    mode: 0o777,
                                    target: "/bin/busybox",
                                },
                            )],
                        },
                    )],
                },
            ),
        ],
    }
}

struct SquashBuilder {
    mtime: u32,
    data: Vec<u8>,
    inodes: Vec<u8>,
    dirs: Vec<u8>,
    next_ino: u32,
}

impl SquashBuilder {
    fn new(mtime: u32) -> Self {
        Self {
            mtime,
            data: vec![0u8; SFS_SUPERBLOCK_LEN],
            inodes: Vec::new(),
            dirs: Vec::new(),
            next_ino: 1,
        }
    }

    fn alloc_ino(&mut self) -> u32 {
        let ino = self.next_ino;
        self.next_ino += 1;
        ino
    }

    fn push_common_header(&mut self, kind: u16, mode: u16, ino: u32) {
        self.inodes.extend_from_slice(&kind.to_le_bytes());
        self.inodes.extend_from_slice(&mode.to_le_bytes());
        self.inodes.extend_from_slice(&0u16.to_le_bytes()); // uid_idx -> ID table[0] = 0
        self.inodes.extend_from_slice(&0u16.to_le_bytes()); // gid_idx -> ID table[0] = 0
        self.inodes.extend_from_slice(&self.mtime.to_le_bytes());
        self.inodes.extend_from_slice(&ino.to_le_bytes());
    }

    fn emit(&mut self, node: &NodeSpec<'_>, parent_ino: u32) -> (u32, u16, u16) {
        let ino = self.alloc_ino();
        match node {
            NodeSpec::File { mode, data } => self.emit_file(ino, *mode, data),
            NodeSpec::Symlink { mode, target } => self.emit_symlink(ino, *mode, target),
            NodeSpec::Dir { mode, children } => self.emit_dir(ino, parent_ino, *mode, children),
        }
    }

    fn emit_file(&mut self, ino: u32, mode: u16, data: &[u8]) -> (u32, u16, u16) {
        let start = u32::try_from(self.data.len()).expect("squashfs data offset overflow");
        self.data.extend_from_slice(data);
        let inode_off = u16::try_from(self.inodes.len()).expect("inode metadata overflow");
        self.push_common_header(2, mode, ino);
        self.inodes.extend_from_slice(&start.to_le_bytes());
        self.inodes
            .extend_from_slice(&SFS_NO_FRAGMENT.to_le_bytes());
        self.inodes.extend_from_slice(&0u32.to_le_bytes());
        let file_size = u32::try_from(data.len()).expect("file size overflow");
        self.inodes.extend_from_slice(&file_size.to_le_bytes());
        for chunk in data.chunks(SFS_BLOCK_SIZE) {
            let chunk_len = u32::try_from(chunk.len()).expect("chunk size overflow");
            let tag = SFS_RAW_BLOCK | chunk_len;
            self.inodes.extend_from_slice(&tag.to_le_bytes());
        }
        (ino, inode_off, 2)
    }

    fn emit_symlink(&mut self, ino: u32, mode: u16, target: &str) -> (u32, u16, u16) {
        let inode_off = u16::try_from(self.inodes.len()).expect("inode metadata overflow");
        self.push_common_header(3, mode, ino);
        self.inodes.extend_from_slice(&1u32.to_le_bytes()); // nlink
        let target_len = u32::try_from(target.len()).expect("symlink length overflow");
        self.inodes.extend_from_slice(&target_len.to_le_bytes());
        self.inodes.extend_from_slice(target.as_bytes());
        (ino, inode_off, 3)
    }

    fn emit_dir(
        &mut self,
        ino: u32,
        parent_ino: u32,
        mode: u16,
        children: &[(&str, NodeSpec<'_>)],
    ) -> (u32, u16, u16) {
        let mut emitted = Vec::with_capacity(children.len());
        for &(name, ref child) in children {
            let (child_ino, child_off, child_kind) = self.emit(child, ino);
            emitted.push((name, child_ino, child_off, child_kind));
        }

        let dir_off = u16::try_from(self.dirs.len()).expect("directory metadata overflow");
        if !emitted.is_empty() {
            assert!(emitted.len() <= 256, "single dir header supports <= 256 entries");
            let base_ino = emitted[0].1;
            let count = u32::try_from(emitted.len() - 1).expect("dir entry count overflow");
            self.dirs.extend_from_slice(&count.to_le_bytes());
            self.dirs.extend_from_slice(&0u32.to_le_bytes()); // inode meta block 0
            self.dirs.extend_from_slice(&base_ino.to_le_bytes());
            for (name, child_ino, child_off, child_kind) in emitted {
                let delta = i16::try_from(i64::from(child_ino) - i64::from(base_ino))
                    .expect("dir inode delta overflow");
                let name_len = u16::try_from(name.len() - 1).expect("name length overflow");
                self.dirs.extend_from_slice(&child_off.to_le_bytes());
                self.dirs.extend_from_slice(&delta.to_le_bytes());
                self.dirs.extend_from_slice(&child_kind.to_le_bytes());
                self.dirs.extend_from_slice(&name_len.to_le_bytes());
                self.dirs.extend_from_slice(name.as_bytes());
            }
        }
        let dir_len = self.dirs.len() - usize::from(dir_off);
        let file_size = u16::try_from(dir_len + 3).expect("dir size overflow");
        let nlink = u32::try_from(children.len() + 2).expect("nlink overflow");

        let inode_off = u16::try_from(self.inodes.len()).expect("inode metadata overflow");
        self.push_common_header(1, mode, ino);
        self.inodes.extend_from_slice(&0u32.to_le_bytes()); // dir meta block 0
        self.inodes.extend_from_slice(&nlink.to_le_bytes());
        self.inodes.extend_from_slice(&file_size.to_le_bytes());
        self.inodes.extend_from_slice(&dir_off.to_le_bytes());
        self.inodes.extend_from_slice(&parent_ino.to_le_bytes());
        (ino, inode_off, 1)
    }

    fn finish(self, root_off: u16) -> Vec<u8> {
        assert!(!self.inodes.is_empty() && self.inodes.len() <= SFS_META_BLOCK);
        assert!(self.dirs.len() <= SFS_META_BLOCK);

        let mut out = self.data;
        let inode_table = out.len() as u64;
        push_raw_meta_block(&mut out, &self.inodes);

        let dir_table = out.len() as u64;
        if !self.dirs.is_empty() {
            push_raw_meta_block(&mut out, &self.dirs);
        }

        let id_meta_pos = out.len() as u64;
        push_raw_meta_block(&mut out, &0u32.to_le_bytes());
        let id_table = out.len() as u64;
        out.extend_from_slice(&id_meta_pos.to_le_bytes());
        let bytes_used = out.len() as u64;

        let inode_count = self.next_ino - 1;
        write_sfs_superblock(
            &mut out[..SFS_SUPERBLOCK_LEN],
            SuperblockLayout {
                inode_count,
                mtime: self.mtime,
                root_ref: u64::from(root_off),
                bytes_used,
                id_table,
                inode_table,
                dir_table,
            },
        );
        out.resize(out.len().next_multiple_of(ISO_SECTOR), 0);
        out
    }
}

struct SuperblockLayout {
    inode_count: u32,
    mtime: u32,
    root_ref: u64,
    bytes_used: u64,
    id_table: u64,
    inode_table: u64,
    dir_table: u64,
}

fn build_squashfs(root: &NodeSpec<'_>, mtime: u32) -> Vec<u8> {
    let mut builder = SquashBuilder::new(mtime);
    let (_root_ino, root_off, _kind) = builder.emit(root, 1);
    builder.finish(root_off)
}

fn push_raw_meta_block(out: &mut Vec<u8>, payload: &[u8]) {
    let len = u16::try_from(payload.len()).expect("metadata block overflow");
    let header = 0x8000u16 | len;
    out.extend_from_slice(&header.to_le_bytes());
    out.extend_from_slice(payload);
}

fn write_sfs_superblock(sb: &mut [u8], layout: SuperblockLayout) {
    sb[..4].copy_from_slice(b"hsqs");
    put32(sb, 4, layout.inode_count);
    put32(sb, 8, layout.mtime);
    put32(sb, 12, SFS_BLOCK_SIZE as u32);
    put32(sb, 16, 0); // fragments
    put16(sb, 20, 6); // zstd id (all blocks stored raw/uncompressed)
    put16(sb, 22, SFS_BLOCK_LOG);
    put16(sb, 24, 0); // flags
    put16(sb, 26, 1); // id_count
    put16(sb, 28, 4); // version_major
    put16(sb, 30, 0); // version_minor
    put64(sb, 32, layout.root_ref);
    put64(sb, 40, layout.bytes_used);
    put64(sb, 48, layout.id_table);
    put64(sb, 56, u64::MAX); // xattr_id_table
    put64(sb, 64, layout.inode_table);
    put64(sb, 72, layout.dir_table);
    put64(sb, 80, u64::MAX); // fragment_table
    put64(sb, 88, u64::MAX); // export_table
}

fn build_iso(files: &[(&str, &[u8])]) -> OpticalDisc {
    let payload_sectors: usize = files
        .iter()
        .map(|(_, bytes)| {
            assert_eq!(bytes.len() % ISO_SECTOR, 0, "layer must be sector-aligned");
            bytes.len() / ISO_SECTOR
        })
        .sum();
    let total_sectors = 18 + payload_sectors;
    let total_sectors_u32 = u32::try_from(total_sectors).expect("ISO sector count overflow");
    let mut image = vec![0u8; total_sectors * ISO_SECTOR];

    let pvd = &mut image[16 * ISO_SECTOR..17 * ISO_SECTOR];
    pvd[..7].copy_from_slice(b"\x01CD001\x01");
    put_both32(pvd, 80, total_sectors_u32);
    put16(pvd, 128, ISO_SECTOR as u16);
    pvd[130..132].copy_from_slice(&(ISO_SECTOR as u16).to_be_bytes());
    pvd[156] = 34;
    put_both32(pvd, 158, 17);
    put_both32(pvd, 166, ISO_SECTOR as u32);
    pvd[156 + 25] = 2; // directory flag
    pvd[156 + 32] = 1; // root id length

    let mut dir_pos = 17 * ISO_SECTOR;
    let mut next_sector: u32 = 18;
    for &(iso_name, bytes) in files {
        let name_bytes = iso_name.as_bytes();
        let rec_len = (33 + name_bytes.len()).next_multiple_of(2);
        assert!(rec_len >= 34 && (dir_pos % ISO_SECTOR) + rec_len <= ISO_SECTOR);
        let rec = &mut image[dir_pos..dir_pos + rec_len];
        rec[0] = u8::try_from(rec_len).expect("ISO dir record length overflow");
        put_both32(rec, 2, next_sector);
        put_both32(
            rec,
            10,
            u32::try_from(bytes.len()).expect("ISO file length overflow"),
        );
        rec[32] = u8::try_from(name_bytes.len()).expect("ISO name length overflow");
        rec[33..33 + name_bytes.len()].copy_from_slice(name_bytes);
        dir_pos += rec_len;

        let start = usize::try_from(next_sector).expect("sector index overflow") * ISO_SECTOR;
        image[start..start + bytes.len()].copy_from_slice(bytes);
        next_sector += u32::try_from(bytes.len() / ISO_SECTOR).expect("sector delta overflow");
    }

    OpticalDisc {
        data: Arc::from(image),
    }
}

fn put16(buf: &mut [u8], pos: usize, value: u16) {
    buf[pos..pos + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(buf: &mut [u8], pos: usize, value: u32) {
    buf[pos..pos + 4].copy_from_slice(&value.to_le_bytes());
}

fn put64(buf: &mut [u8], pos: usize, value: u64) {
    buf[pos..pos + 8].copy_from_slice(&value.to_le_bytes());
}

fn put_both32(buf: &mut [u8], pos: usize, value: u32) {
    buf[pos..pos + 4].copy_from_slice(&value.to_le_bytes());
    buf[pos + 4..pos + 8].copy_from_slice(&value.to_be_bytes());
}
