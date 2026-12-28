//! Skeleton `/sys` filesystem (`SysFs`) with simple key/value attributes.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use super::{read_slice_at, DirEntry, Filesystem, NodeKind, Stat, VfsError};

struct SysAttr {
    ino: u64,
    path: String,
    value: String,
}

/// Minimal attribute-backed `/sys` skeleton.
pub struct SysFs {
    attrs: Vec<SysAttr>,
    next_ino: u64,
}

impl SysFs {
    /// Creates an empty `/sys` attribute registry with inode numbering starting at 2.
    pub const fn new() -> Self {
        Self {
            attrs: Vec::new(),
            next_ino: 2,
        }
    }

    /// Registers or updates a virtual attribute (e.g. `"kernel/uevent_seqnum"`).
    pub fn set_attr(&mut self, rel_path: &str, value: &str) {
        let clean = rel_path.trim_matches('/').to_string();
        if let Some(a) = self.attrs.iter_mut().find(|a| a.path == clean) {
            a.value = value.to_string();
            return;
        }
        let ino = self.next_ino;
        self.next_ino += 1;
        self.attrs.push(SysAttr {
            ino,
            path: clean,
            value: value.to_string(),
        });
    }
}

impl Default for SysFs {
    fn default() -> Self {
        Self::new()
    }
}

impl Filesystem for SysFs {
    fn fs_type(&self) -> &'static str {
        "sysfs"
    }

    fn lookup(&self, rel_path: &str) -> Result<Stat, VfsError> {
        let clean = rel_path.trim_matches('/');
        if clean.is_empty() {
            return Ok(Stat::new(1, NodeKind::Directory, 0o555, 0, 0));
        }
        if let Some(attr) = self.attrs.iter().find(|a| a.path == clean) {
            return Ok(Stat::new(
                attr.ino,
                NodeKind::Regular,
                0o444,
                0,
                attr.value.len() as u64,
            ));
        }
        // Treat prefix matches as virtual directories.
        let prefix_dir = self.attrs.iter().any(|a| {
            a.path
                .strip_prefix(clean)
                .map(|r| r.starts_with('/'))
                .unwrap_or(false)
        });
        if prefix_dir {
            Ok(Stat::new(1, NodeKind::Directory, 0o555, 0, 0))
        } else {
            Err(VfsError::NotFound)
        }
    }

    fn read(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        let clean = rel_path.trim_matches('/');
        let attr = self
            .attrs
            .iter()
            .find(|a| a.path == clean)
            .ok_or(VfsError::NotFound)?;
        Ok(read_slice_at(attr.value.as_bytes(), offset, buf))
    }

    fn write(&self, _rel_path: &str, _offset: u64, _buf: &[u8]) -> Result<usize, VfsError> {
        Err(VfsError::ReadOnly)
    }

    fn ioctl(&self, _rel_path: &str, _cmd: u32, _arg: usize) -> Result<isize, VfsError> {
        Err(VfsError::NotSupported)
    }

    fn readdir(&self, rel_path: &str) -> Result<Vec<DirEntry>, VfsError> {
        let clean = rel_path.trim_matches('/');
        let mut out = Vec::new();
        for attr in &self.attrs {
            let rest = if clean.is_empty() {
                attr.path.as_str()
            } else if let Some(r) = attr.path.strip_prefix(clean) {
                match r.strip_prefix('/') {
                    Some(x) => x,
                    None => continue,
                }
            } else {
                continue;
            };
            let (name, kind, ino) = match rest.split_once('/') {
                Some((dir, _)) => (dir, NodeKind::Directory, 1),
                None => (rest, NodeKind::Regular, attr.ino),
            };
            if !out.iter().any(|e: &DirEntry| e.name == name) {
                out.push(DirEntry {
                    ino,
                    kind,
                    name: name.to_string(),
                });
            }
        }
        Ok(out)
    }
}
