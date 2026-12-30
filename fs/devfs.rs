//! In-memory `/dev` filesystem (`DevFs`) supporting dynamic device node
//! registration, standard character devices (`/dev/null`, `/dev/zero`,
//! `/dev/full`, `/dev/urandom`, `/dev/random`, `/dev/tty`, `/dev/console`,
//! `/dev/ptmx`, `/dev/kmsg`), and stdio symlinks
//! (`/dev/stdin`, `/dev/stdout`, `/dev/stderr`).

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rusnux_arch_aarch64::IrqSafeSpinLock;

use super::{read_slice_at, DirEntry, FileOps, Filesystem, NodeKind, Stat, VfsError, VfsStatFs};
use crate::log_info;

const TMPFS_MAGIC: i64 = 0x0102_1994;

/// Character device number for `/dev/ashmem` (misc major 10, minor 4).
pub const ASHMEM_CHAR_RDEV: u64 = 0x0a04;

/// `/dev/ashmem` character device registration implementing [`FileOps`].
///
/// Advertises `/dev/ashmem` metadata (`S_IFCHR | 0666`, `rdev = 0x0a04`).
/// Per-open `AshmemRegion` instances are bound to individual file descriptors
/// in the process runtime rather than sharing a single global VFS offset, so
/// stateless VFS `read`/`write`/`ioctl` calls return [`VfsError::NotSupported`].
pub struct AshmemDevOps {
    ino: u64,
}

impl AshmemDevOps {
    /// Creates a new `/dev/ashmem` device node descriptor with inode `ino`.
    pub const fn new(ino: u64) -> Self {
        Self { ino }
    }
}

impl FileOps for AshmemDevOps {
    fn open(&self, _flags: super::OpenFlags) -> Result<(), VfsError> {
        Ok(())
    }

    fn close(&self) -> Result<(), VfsError> {
        Ok(())
    }

    fn read(&self, _offset: u64, _buf: &mut [u8]) -> Result<usize, VfsError> {
        Err(VfsError::NotSupported)
    }

    fn write(&self, _offset: u64, _buf: &[u8]) -> Result<usize, VfsError> {
        Err(VfsError::NotSupported)
    }

    fn ioctl(&self, _cmd: u32, _arg: usize) -> Result<isize, VfsError> {
        Err(VfsError::NotSupported)
    }

    fn stat(&self) -> Result<Stat, VfsError> {
        Ok(Stat::new(
            self.ino,
            NodeKind::CharDevice,
            0o666,
            ASHMEM_CHAR_RDEV,
            0,
        ))
    }
}

/// Temporary no-op placeholder [`FileOps`] strictly for unimplemented character
/// devices (NOT a Linux kernel API). Real drivers bind dedicated ops instead
/// (for example, `/dev/ashmem` uses [`AshmemDevOps`]).
pub struct StubDeviceOps {
    stat: Stat,
}

impl StubDeviceOps {
    /// Creates a new stub device node with the given inode number, kind, mode, and `rdev`.
    pub const fn new(ino: u64, kind: NodeKind, mode: u32, rdev: u64) -> Self {
        Self {
            stat: Stat::new(ino, kind, mode, rdev, 0),
        }
    }
}

impl FileOps for StubDeviceOps {
    fn read(&self, _offset: u64, _buf: &mut [u8]) -> Result<usize, VfsError> {
        Ok(0)
    }

    fn write(&self, _offset: u64, buf: &[u8]) -> Result<usize, VfsError> {
        Ok(buf.len())
    }

    fn stat(&self) -> Result<Stat, VfsError> {
        Ok(self.stat)
    }
}

/// `/dev/null` implementation: reads return EOF (0), writes succeed and discard.
struct NullOps {
    ino: u64,
}

impl FileOps for NullOps {
    fn read(&self, _offset: u64, _buf: &mut [u8]) -> Result<usize, VfsError> {
        Ok(0)
    }

    fn write(&self, _offset: u64, buf: &[u8]) -> Result<usize, VfsError> {
        Ok(buf.len())
    }

    fn stat(&self) -> Result<Stat, VfsError> {
        Ok(Stat::new(self.ino, NodeKind::CharDevice, 0o666, 0x0103, 0))
    }
}

/// `/dev/zero` implementation: reads fill `buf` with `0x00`, writes discard.
struct ZeroOps {
    ino: u64,
}

impl FileOps for ZeroOps {
    fn read(&self, _offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        buf.fill(0);
        Ok(buf.len())
    }

    fn write(&self, _offset: u64, buf: &[u8]) -> Result<usize, VfsError> {
        Ok(buf.len())
    }

    fn stat(&self) -> Result<Stat, VfsError> {
        Ok(Stat::new(self.ino, NodeKind::CharDevice, 0o666, 0x0105, 0))
    }
}

/// `/dev/full` implementation: reads return zeros, writes fail with `NoSpace` (`ENOSPC`).
struct FullOps {
    ino: u64,
}

impl FileOps for FullOps {
    fn read(&self, _offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        buf.fill(0);
        Ok(buf.len())
    }

    fn write(&self, _offset: u64, _buf: &[u8]) -> Result<usize, VfsError> {
        Err(VfsError::NoSpace)
    }

    fn stat(&self) -> Result<Stat, VfsError> {
        Ok(Stat::new(self.ino, NodeKind::CharDevice, 0o666, 0x0107, 0))
    }
}

/// `/dev/urandom` and `/dev/random` implementation backed by [`crate::rng`].
struct RandomOps {
    ino: u64,
    rdev: u64,
}

impl FileOps for RandomOps {
    fn read(&self, _offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        crate::rng::fill_random(buf);
        Ok(buf.len())
    }

    fn write(&self, _offset: u64, buf: &[u8]) -> Result<usize, VfsError> {
        crate::rng::seed_global_rng(buf);
        Ok(buf.len())
    }

    fn stat(&self) -> Result<Stat, VfsError> {
        Ok(Stat::new(
            self.ino,
            NodeKind::CharDevice,
            0o666,
            self.rdev,
            0,
        ))
    }
}

/// `/dev/tty` and `/dev/console` backed by [`crate::console`].
struct ConsoleOps {
    ino: u64,
    mode: u32,
    rdev: u64,
}

impl FileOps for ConsoleOps {
    fn read(&self, _offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        let mut n = 0;
        while n < buf.len() {
            match crate::console::read_byte() {
                Some(b) => {
                    buf[n] = b;
                    n += 1;
                }
                None => break,
            }
        }
        Ok(n)
    }

    fn write(&self, _offset: u64, buf: &[u8]) -> Result<usize, VfsError> {
        for &b in buf {
            if b == b'\n' {
                crate::console::write_byte(b'\r');
            }
            crate::console::write_byte(b);
        }
        Ok(buf.len())
    }

    fn stat(&self) -> Result<Stat, VfsError> {
        Ok(Stat::new(
            self.ino,
            NodeKind::CharDevice,
            self.mode,
            self.rdev,
            0,
        ))
    }
}

/// `/dev/kmsg` implementation backed by the kernel log ring buffer.
struct KmsgOps {
    ino: u64,
}

impl FileOps for KmsgOps {
    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        let total = crate::log::ring_len();
        if total == 0 || (offset as usize) >= total {
            return Ok(0);
        }
        let mut snapshot = vec![0u8; total];
        let copied = crate::log::read_ring(&mut snapshot);
        Ok(read_slice_at(&snapshot[..copied], offset, buf))
    }

    fn write(&self, _offset: u64, buf: &[u8]) -> Result<usize, VfsError> {
        let msg = core::str::from_utf8(buf)
            .unwrap_or("<non-utf8>")
            .trim_end_matches(['\r', '\n']);
        log_info!("kmsg", "{}", msg);
        Ok(buf.len())
    }

    fn stat(&self) -> Result<Stat, VfsError> {
        Ok(Stat::new(
            self.ino,
            NodeKind::CharDevice,
            0o644,
            0x010b,
            crate::log::ring_len() as u64,
        ))
    }
}

/// `/dev/ptmx` clean stub so PTY-probing tools fail gracefully instead of `ENOENT`.
struct PtmxStubOps {
    ino: u64,
}

impl FileOps for PtmxStubOps {
    fn read(&self, _offset: u64, _buf: &mut [u8]) -> Result<usize, VfsError> {
        Ok(0)
    }

    fn write(&self, _offset: u64, buf: &[u8]) -> Result<usize, VfsError> {
        Ok(buf.len())
    }

    fn ioctl(&self, _cmd: u32, _arg: usize) -> Result<isize, VfsError> {
        Err(VfsError::NotSupported)
    }

    fn stat(&self) -> Result<Stat, VfsError> {
        Ok(Stat::new(self.ino, NodeKind::CharDevice, 0o666, 0x0502, 0))
    }
}

enum DevEntry {
    Device(Box<dyn FileOps>),
    Symlink { ino: u64, target: &'static str },
}

impl DevEntry {
    fn stat(&self) -> Result<Stat, VfsError> {
        match self {
            Self::Device(ops) => ops.stat(),
            Self::Symlink { ino, target } => Ok(Stat::new(
                *ino,
                NodeKind::Symlink,
                0o777,
                0,
                target.len() as u64,
            )),
        }
    }
}

struct DevNode {
    name: String,
    entry: DevEntry,
}

/// In-memory device node registry mounted at `/dev`.
pub struct DevFs {
    nodes: Vec<DevNode>,
    dyn_nodes: IrqSafeSpinLock<Vec<DevNode>>,
    labels: IrqSafeSpinLock<alloc::collections::BTreeMap<u64, Vec<u8>>>,
    next_ino: u64,
    dyn_next_ino: AtomicU64,
}

impl DevFs {
    /// Creates an empty `/dev` registry with inode numbering starting at 2.
    pub const fn new() -> Self {
        Self {
            nodes: Vec::new(),
            labels: IrqSafeSpinLock::new(alloc::collections::BTreeMap::new()),
            dyn_nodes: IrqSafeSpinLock::new(Vec::new()),
            next_ino: 2,
            dyn_next_ino: AtomicU64::new(0x1_8000),
        }
    }

    fn alloc_ino(&mut self) -> u64 {
        let ino = self.next_ino;
        self.next_ino += 1;
        ino
    }

    fn insert_entry(&mut self, name: &str, entry: DevEntry) {
        let clean = name.trim_matches('/').to_string();
        if let Some(existing) = self.nodes.iter_mut().find(|n| n.name == clean) {
            existing.entry = entry;
        } else {
            self.nodes.push(DevNode { name: clean, entry });
        }
    }

    /// Registers a named device node (e.g. `"binderfs/binder"` → `/dev/binderfs/binder`).
    pub fn register_device(
        &mut self,
        name: &str,
        kind: NodeKind,
        mode: u32,
        rdev: u64,
    ) -> u64 {
        let ino = self.alloc_ino();
        let ops = Box::new(StubDeviceOps::new(ino, kind, mode, rdev));
        self.register_with_ops(name, ops);
        ino
    }

    /// Registers a device node backed by a custom [`FileOps`] driver.
    pub fn register_with_ops(&mut self, name: &str, ops: Box<dyn FileOps>) {
        self.insert_entry(name, DevEntry::Device(ops));
    }

    /// Registers a symbolic link under `/dev` (e.g. `"stdin"` → `"/proc/self/fd/0"`).
    pub fn register_symlink(&mut self, name: &str, target: &'static str) -> u64 {
        let ino = self.alloc_ino();
        self.insert_entry(name, DevEntry::Symlink { ino, target });
        ino
    }

    /// Registers the real core generic character devices and stdio symlinks:
    /// `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/urandom`, `/dev/random`,
    /// `/dev/tty`, `/dev/console`, `/dev/ptmx`, `/dev/kmsg`,
    /// `/dev/stdin`, `/dev/stdout`, `/dev/stderr`.
    pub fn register_core_nodes(&mut self) {
        let ino = self.alloc_ino();
        self.register_with_ops("null", Box::new(NullOps { ino }));
        let ino = self.alloc_ino();
        self.register_with_ops("zero", Box::new(ZeroOps { ino }));
        let ino = self.alloc_ino();
        self.register_with_ops("full", Box::new(FullOps { ino }));
        let ino = self.alloc_ino();
        self.register_with_ops("urandom", Box::new(RandomOps { ino, rdev: 0x0109 }));
        let ino = self.alloc_ino();
        self.register_with_ops("random", Box::new(RandomOps { ino, rdev: 0x0108 }));
        let ino = self.alloc_ino();
        self.register_with_ops(
            "tty",
            Box::new(ConsoleOps {
                ino,
                mode: 0o666,
                rdev: 0x0500,
            }),
        );
        let ino = self.alloc_ino();
        self.register_with_ops(
            "console",
            Box::new(ConsoleOps {
                ino,
                mode: 0o600,
                rdev: 0x0501,
            }),
        );
        let ino = self.alloc_ino();
        self.register_with_ops("ptmx", Box::new(PtmxStubOps { ino }));
        let ino = self.alloc_ino();
        self.register_with_ops("kmsg", Box::new(KmsgOps { ino }));
        self.register_symlink("stdin", "/proc/self/fd/0");
        self.register_symlink("stdout", "/proc/self/fd/1");
        self.register_symlink("stderr", "/proc/self/fd/2");
    }

    /// Registers optional Android IPC character devices under `/dev/binderfs/*`
    /// and `/dev/ashmem`.
    ///
    /// Legacy `/dev/{binder,hwbinder,vndbinder}` symlinks and node ownership/mode
    /// policy belong in userspace (`init.rc` / `ueventd.rc`) via
    /// [`Self::register_symlink`] or symlink creation after mounting `binderfs`.
    /// Vendor nodes (such as `/dev/diag` or `/dev/ion`) must be registered by
    /// their respective drivers when enabled.
    pub fn register_android_ipc_nodes(&mut self) {
        self.register_device("binderfs/binder", NodeKind::CharDevice, 0o666, 0x0a01);
        self.register_device("binderfs/hwbinder", NodeKind::CharDevice, 0o666, 0x0a02);
        self.register_device("binderfs/vndbinder", NodeKind::CharDevice, 0o666, 0x0a03);
        let ino = self.alloc_ino();
        self.register_with_ops("ashmem", Box::new(AshmemDevOps::new(ino)));
    }

    /// Returns the number of registered device nodes.
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    fn find(&self, rel_path: &str) -> Result<&DevNode, VfsError> {
        let clean = rel_path.trim_matches('/');
        self.nodes
            .iter()
            .find(|n| n.name == clean)
            .ok_or(VfsError::NotFound)
    }

    fn has_dir(&self, dir: &str) -> bool {
        self.nodes
            .iter()
            .any(|n| n.name.starts_with(dir) && n.name.as_bytes().get(dir.len()) == Some(&b'/'))
    }
}

impl Default for DevFs {
    fn default() -> Self {
        Self::new()
    }
}

impl Filesystem for DevFs {
    fn fs_type(&self) -> &'static str {
        "devtmpfs"
    }

    fn security_label(&self, ino: u64) -> Result<Option<Vec<u8>>, VfsError> {
        Ok(self.labels.lock().get(&ino).cloned())
    }

    fn set_security_label(&self, ino: u64, label: Vec<u8>) -> Result<(), VfsError> {
        // Synthetic directory entries do not have distinct inode numbers.
        if ino == 0x1_0000 { return Err(VfsError::NotSupported); }
        self.labels.lock().insert(ino, label);
        Ok(())
    }

    fn lookup(&self, rel_path: &str) -> Result<Stat, VfsError> {
        let clean = rel_path.trim_matches('/');
        if clean.is_empty() {
            return Ok(Stat::new(1, NodeKind::Directory, 0o755, 0, 0));
        }
        if let Some(node) = self.nodes.iter().find(|n| n.name == clean) {
            return node.entry.stat();
        }
        if let Some(node) = self.dyn_nodes.lock().iter().find(|n| n.name == clean) {
            return node.entry.stat();
        }
        if self.has_dir("binderfs") {
            if let Some(sub) = clean.strip_prefix("binderfs/") {
                if !sub.is_empty() && !sub.contains('/') {
                    for info in crate::binder_file::binder_instance_list() {
                        if info.name == sub {
                            let rdev = (u64::from(info.major) << 8) | u64::from(info.minor);
                            return Ok(Stat::new(
                                0x2_0000 + u64::from(info.id),
                                NodeKind::CharDevice,
                                0o666,
                                rdev,
                                0,
                            ));
                        }
                    }
                }
            }
        }
        if self.has_dir(clean)
            || self
                .dyn_nodes
                .lock()
                .iter()
                .any(|n| n.name.starts_with(clean) && n.name.as_bytes().get(clean.len()) == Some(&b'/'))
        {
            return Ok(Stat::new(0x1_0000, NodeKind::Directory, 0o755, 0, 0));
        }
        Err(VfsError::NotFound)
    }

    fn llookup(&self, rel_path: &str) -> Result<Stat, VfsError> {
        self.lookup(rel_path)
    }

    fn read(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        match &self.find(rel_path)?.entry {
            DevEntry::Device(ops) => ops.read(offset, buf),
            DevEntry::Symlink { .. } => Err(VfsError::InvalidArg),
        }
    }

    fn write(&self, rel_path: &str, offset: u64, buf: &[u8]) -> Result<usize, VfsError> {
        match &self.find(rel_path)?.entry {
            DevEntry::Device(ops) => ops.write(offset, buf),
            DevEntry::Symlink { .. } => Err(VfsError::InvalidArg),
        }
    }

    fn ioctl(&self, rel_path: &str, cmd: u32, arg: usize) -> Result<isize, VfsError> {
        match &self.find(rel_path)?.entry {
            DevEntry::Device(ops) => ops.ioctl(cmd, arg),
            DevEntry::Symlink { .. } => Err(VfsError::NotSupported),
        }
    }

    fn readlink(&self, rel_path: &str) -> Result<String, VfsError> {
        let clean = rel_path.trim_matches('/');
        if clean.is_empty() || self.has_dir(clean) {
            return Err(VfsError::InvalidArg);
        }
        match &self.find(clean)?.entry {
            DevEntry::Symlink { target, .. } => Ok((*target).to_string()),
            DevEntry::Device(_) => Err(VfsError::InvalidArg),
        }
    }

    fn readdir(&self, rel_path: &str) -> Result<Vec<DirEntry>, VfsError> {
        let clean = rel_path.trim_matches('/');
        let has_dyn_dir = !clean.is_empty()
            && self
                .dyn_nodes
                .lock()
                .iter()
                .any(|n| n.name.starts_with(clean) && n.name.as_bytes().get(clean.len()) == Some(&b'/'));
        if !clean.is_empty() && !self.has_dir(clean) && !has_dyn_dir {
            return Err(VfsError::NotADirectory);
        }
        let mut out = Vec::new();
        for node in &self.nodes {
            let rest = if clean.is_empty() {
                node.name.as_str()
            } else if let Some(after) = node
                .name
                .strip_prefix(clean)
                .and_then(|s| s.strip_prefix('/'))
            {
                after
            } else {
                continue;
            };
            if let Some((dir, _)) = rest.split_once('/') {
                if !out.iter().any(|e: &DirEntry| e.name == dir) {
                    out.push(DirEntry {
                        ino: 0x1_0000,
                        kind: NodeKind::Directory,
                        name: dir.to_string(),
                    });
                }
            } else {
                let st = node.entry.stat()?;
                out.push(DirEntry {
                    ino: st.ino,
                    kind: st.kind,
                    name: rest.to_string(),
                });
            }
        }
        let dyn_nodes = self.dyn_nodes.lock();
        for node in dyn_nodes.iter() {
            let rest = if clean.is_empty() {
                node.name.as_str()
            } else if let Some(after) = node
                .name
                .strip_prefix(clean)
                .and_then(|s| s.strip_prefix('/'))
            {
                after
            } else {
                continue;
            };
            if let Some((dir, _)) = rest.split_once('/') {
                if !out.iter().any(|e: &DirEntry| e.name == dir) {
                    out.push(DirEntry {
                        ino: 0x1_0000,
                        kind: NodeKind::Directory,
                        name: dir.to_string(),
                    });
                }
            } else if !out.iter().any(|e: &DirEntry| e.name == rest) {
                let st = node.entry.stat()?;
                out.push(DirEntry {
                    ino: st.ino,
                    kind: st.kind,
                    name: rest.to_string(),
                });
            }
        }
        drop(dyn_nodes);
        if clean == "binderfs" && self.has_dir("binderfs") {
            for info in crate::binder_file::binder_instance_list() {
                if !out.iter().any(|e: &DirEntry| e.name == info.name) {
                    out.push(DirEntry {
                        ino: 0x2_0000 + u64::from(info.id),
                        kind: NodeKind::CharDevice,
                        name: info.name,
                    });
                }
            }
        }
        Ok(out)
    }

    fn mknod(
        &self,
        rel_path: &str,
        kind: NodeKind,
        mode: u32,
        rdev: u64,
    ) -> Result<Stat, VfsError> {
        let clean = rel_path.trim_matches('/');
        if clean.is_empty() {
            return Err(VfsError::InvalidArg);
        }
        if self.nodes.iter().any(|n| n.name == clean) {
            return Err(VfsError::AlreadyExists);
        }
        let mut dyn_nodes = self.dyn_nodes.lock();
        if dyn_nodes.iter().any(|n| n.name == clean) {
            return Err(VfsError::AlreadyExists);
        }
        let ino = self.dyn_next_ino.fetch_add(1, Ordering::Relaxed);
        let ops = Box::new(StubDeviceOps::new(ino, kind, mode & 0o7777, rdev));
        let st = ops.stat()?;
        dyn_nodes.push(DevNode {
            name: clean.to_string(),
            entry: DevEntry::Device(ops),
        });
        Ok(st)
    }

    fn statfs(&self) -> Result<VfsStatFs, VfsError> {
        Ok(VfsStatFs {
            fs_type: TMPFS_MAGIC,
            block_size: 4096,
            blocks: 0,
            bfree: 0,
            bavail: 0,
            files: 0,
            ffree: 0,
            namelen: 255,
            flags: 0,
        })
    }
}
