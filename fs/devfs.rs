//! In-memory `/dev` filesystem (`DevFs`) supporting dynamic device node
//! registration and real core character devices (`/dev/null`, `/dev/zero`,
//! `/dev/urandom`, `/dev/kmsg`, `/dev/diag`).

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use super::{read_slice_at, DirEntry, FileOps, Filesystem, NodeKind, Stat, VfsError};
use crate::log_info;

/// Default no-op device node placeholder used until a real driver binds.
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

/// `/dev/urandom` implementation backed by [`crate::rng`] (RFC 8439 ChaCha20).
struct UrandomOps {
    ino: u64,
}

impl FileOps for UrandomOps {
    fn read(&self, _offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        crate::rng::fill_random(buf);
        Ok(buf.len())
    }

    fn write(&self, _offset: u64, buf: &[u8]) -> Result<usize, VfsError> {
        crate::rng::seed_global_rng(buf);
        Ok(buf.len())
    }

    fn stat(&self) -> Result<Stat, VfsError> {
        Ok(Stat::new(self.ino, NodeKind::CharDevice, 0o666, 0x0109, 0))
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

/// `/dev/diag` clean stub so vendor diagnostic daemons degrade gracefully.
struct DiagStubOps {
    ino: u64,
}

impl FileOps for DiagStubOps {
    fn open(&self, _flags: super::OpenFlags) -> Result<(), VfsError> {
        Ok(())
    }

    fn close(&self) -> Result<(), VfsError> {
        Ok(())
    }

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
        Ok(Stat::new(self.ino, NodeKind::CharDevice, 0o660, 0x0a0b, 0))
    }
}

struct DevNode {
    name: String,
    ops: Box<dyn FileOps>,
}

/// In-memory device node registry mounted at `/dev`.
pub struct DevFs {
    nodes: Vec<DevNode>,
    next_ino: u64,
}

impl DevFs {
    /// Creates an empty `/dev` registry with inode numbering starting at 2.
    pub const fn new() -> Self {
        Self {
            nodes: Vec::new(),
            next_ino: 2,
        }
    }

    fn alloc_ino(&mut self) -> u64 {
        let ino = self.next_ino;
        self.next_ino += 1;
        ino
    }

    /// Registers a named device node (e.g. `"binder"` → `/dev/binder`).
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
        let clean = name.trim_start_matches('/').to_string();
        if let Some(existing) = self.nodes.iter_mut().find(|n| n.name == clean) {
            existing.ops = ops;
        } else {
            self.nodes.push(DevNode { name: clean, ops });
        }
    }

    /// Registers the real core generic character devices:
    /// `/dev/null`, `/dev/zero`, `/dev/urandom`, `/dev/kmsg`, `/dev/diag`.
    pub fn register_core_nodes(&mut self) {
        let ino = self.alloc_ino();
        self.register_with_ops("null", Box::new(NullOps { ino }));
        let ino = self.alloc_ino();
        self.register_with_ops("zero", Box::new(ZeroOps { ino }));
        let ino = self.alloc_ino();
        self.register_with_ops("urandom", Box::new(UrandomOps { ino }));
        let ino = self.alloc_ino();
        self.register_with_ops("kmsg", Box::new(KmsgOps { ino }));
        let ino = self.alloc_ino();
        self.register_with_ops("diag", Box::new(DiagStubOps { ino }));
        self.register_device("console", NodeKind::CharDevice, 0o600, 0x0501);
    }

    /// Populates core generic Linux + Android/MIUI `/dev` nodes.
    /// Vendor/SoC-specific nodes should be registered by the active board/driver layer.
    pub fn register_default_miui_nodes(&mut self) {
        self.register_core_nodes();
        self.register_device("binder", NodeKind::CharDevice, 0o666, 0x0a01);
        self.register_device("hwbinder", NodeKind::CharDevice, 0o666, 0x0a02);
        self.register_device("vndbinder", NodeKind::CharDevice, 0o666, 0x0a03);
        self.register_device("ashmem", NodeKind::CharDevice, 0o666, 0x0a04);
        self.register_device("ion", NodeKind::CharDevice, 0o664, 0x0a05);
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

    fn lookup(&self, rel_path: &str) -> Result<Stat, VfsError> {
        let clean = rel_path.trim_matches('/');
        if clean.is_empty() {
            return Ok(Stat::new(1, NodeKind::Directory, 0o755, 0, 0));
        }
        self.find(clean)?.ops.stat()
    }

    fn read(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        self.find(rel_path)?.ops.read(offset, buf)
    }

    fn write(&self, rel_path: &str, offset: u64, buf: &[u8]) -> Result<usize, VfsError> {
        self.find(rel_path)?.ops.write(offset, buf)
    }

    fn ioctl(&self, rel_path: &str, cmd: u32, arg: usize) -> Result<isize, VfsError> {
        self.find(rel_path)?.ops.ioctl(cmd, arg)
    }

    fn readdir(&self, rel_path: &str) -> Result<Vec<DirEntry>, VfsError> {
        if !rel_path.trim_matches('/').is_empty() {
            return Err(VfsError::NotADirectory);
        }
        let mut out = Vec::with_capacity(self.nodes.len());
        for node in &self.nodes {
            let st = node.ops.stat()?;
            out.push(DirEntry {
                ino: st.ino,
                kind: st.kind,
                name: node.name.clone(),
            });
        }
        Ok(out)
    }
}
