//! Read-only newc root. File data borrows the firmware-reserved RAM disk.
use crate::memory::BootMemory;
use alloc::{format, string::ToString, vec::Vec};
use rusnux_kernel_core::fdt::Fdt;
use rusnux_kernel_core::mm::pmm::PhysRegion;
use rusnux_kernel_core::vfs::{DirEntry, Filesystem, NodeKind, Stat, VfsError};

pub(super) fn locate(tree: &Fdt<'_>, mem: &BootMemory) -> Result<Option<PhysRegion>, &'static str> {
    let Some(chosen) = tree.find_node("/chosen") else {
        return Ok(None);
    };
    let address = |name| match chosen.property(name)?.value.len() {
        4 => chosen.u32_prop(name).map(u64::from),
        8 => chosen.u64_prop(name),
        _ => None,
    };
    if !chosen.has_property("linux,initrd-start") && !chosen.has_property("linux,initrd-end") {
        return Ok(None);
    }
    let base = address("linux,initrd-start").ok_or("bad initrd-start")?;
    let end = address("linux,initrd-end").ok_or("bad initrd-end")?;
    let r = PhysRegion::new(base, end.saturating_sub(base));
    let (window, len) = crate::virt::boot::RAM_WINDOW;
    if r.size == 0
        || r.size > 64 * 1024 * 1024
        || r.overlaps(&mem.image)
        || r.overlaps(&mem.dtb)
        || base < window as u64
        || end > (window + len) as u64
        || !mem
            .ram
            .iter()
            .any(|ram| base >= ram.base && end <= ram.end())
    {
        return Err("initrd outside usable RAM");
    }
    Ok(Some(r))
}

#[derive(Clone)]
struct Entry {
    path: &'static str,
    data: &'static [u8],
    stat: Stat,
}

#[derive(Clone)]
pub(super) struct RamFs(Vec<Entry>);

impl RamFs {
    pub(super) fn parse(mut bytes: &'static [u8]) -> Option<Self> {
        let mut entries = Vec::new();
        loop {
            let header = bytes.get(..110)?;
            if &header[..6] != b"070701" {
                return None;
            }
            let field = |i: usize| {
                usize::from_str_radix(
                    core::str::from_utf8(&header[6 + 8 * i..14 + 8 * i]).ok()?,
                    16,
                )
                .ok()
            };
            let end = 110usize.checked_add(field(11)?)?;
            let path = core::str::from_utf8(bytes.get(110..end)?.strip_suffix(&[0])?).ok()?;
            if path == "TRAILER!!!" {
                return Some(Self(entries));
            }
            let path = path.strip_prefix("./").unwrap_or(path);
            let path = if path == "." { "" } else { path };
            if path.starts_with('/') || path.split('/').any(|s| s == "..") || entries.len() >= 1024
            {
                return None;
            }
            let start = end.next_multiple_of(4);
            let finish = start.checked_add(field(6)?)?;
            let data = bytes.get(start..finish)?;
            let mode = field(1)? as u32;
            let kind = match mode & 0o170000 {
                0o100000 => NodeKind::Regular,
                0o040000 => NodeKind::Directory,
                0o120000 => NodeKind::Symlink,
                _ => return None,
            };
            entries.push(Entry {
                path,
                data,
                stat: Stat::new(field(0)? as u64, kind, mode & 0o7777, 0, data.len() as u64),
            });
            bytes = bytes.get(finish.next_multiple_of(4)..)?;
        }
    }

    fn resolve(&self, name: &str) -> Result<&Entry, VfsError> {
        let mut path = name.trim_matches('/').to_string();
        for _ in 0..8 {
            let entry = self
                .0
                .iter()
                .find(|e| e.path == path)
                .ok_or(VfsError::NotFound)?;
            if entry.stat.kind != NodeKind::Symlink {
                return Ok(entry);
            }
            let target = core::str::from_utf8(entry.data).map_err(|_| VfsError::InvalidArg)?;
            path = if let Some(abs) = target.strip_prefix('/') {
                abs.to_string()
            } else if let Some((parent, _)) = entry.path.rsplit_once('/') {
                format!("{parent}/{target}")
            } else {
                target.to_string()
            };
        }
        Err(VfsError::InvalidArg)
    }

    pub(super) fn executable(&self, path: &str) -> Option<&'static [u8]> {
        let e = self.resolve(path).ok()?;
        (e.stat.kind == NodeKind::Regular && e.stat.mode & 0o111 != 0).then_some(e.data)
    }
}

impl Filesystem for RamFs {
    fn fs_type(&self) -> &'static str {
        "rootfs"
    }
    fn lookup(&self, path: &str) -> Result<Stat, VfsError> {
        Ok(self.resolve(path)?.stat)
    }
    fn read(&self, path: &str, offset: u64, out: &mut [u8]) -> Result<usize, VfsError> {
        let e = self.resolve(path)?;
        if e.stat.kind == NodeKind::Directory {
            return Err(VfsError::IsADirectory);
        }
        let data = e.data.get(offset as usize..).unwrap_or_default();
        let n = out.len().min(data.len());
        out[..n].copy_from_slice(&data[..n]);
        Ok(n)
    }
    fn write(&self, _: &str, _: u64, _: &[u8]) -> Result<usize, VfsError> {
        Err(VfsError::ReadOnly)
    }
    fn ioctl(&self, _: &str, _: u32, _: usize) -> Result<isize, VfsError> {
        Err(VfsError::NotSupported)
    }
    fn readdir(&self, path: &str) -> Result<Vec<DirEntry>, VfsError> {
        let d = self.resolve(path)?;
        if d.stat.kind != NodeKind::Directory {
            return Err(VfsError::NotADirectory);
        }
        Ok(self
            .0
            .iter()
            .filter_map(|e| {
                let (parent, name) = e.path.rsplit_once('/').unwrap_or(("", e.path));
                (parent == d.path && !name.is_empty()).then(|| DirEntry {
                    ino: e.stat.ino,
                    kind: e.stat.kind,
                    name: name.to_string(),
                })
            })
            .collect())
    }
}
