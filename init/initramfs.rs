//! Read-only newc root. File data borrows the firmware-reserved RAM disk.
use crate::memory::BootMemory;
use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec::Vec,
};
use rusnux_kernel_core::fdt::Fdt;
use rusnux_kernel_core::mm::pmm::PhysRegion;
use rusnux_kernel_core::runtime;
use rusnux_kernel_core::vfs::{
    char_dev::mkdev, normalize_path, DirEntry, Filesystem, NodeKind, Stat, TmpFs, Vfs, VfsError, VfsStatFs,
    MAX_SYMLINK_DEPTH,
};
use rusnux_linux_compat::errno::Errno;

const RAMFS_MAGIC: i64 = 0x8584_58f6;
const MAX_INITRAMFS_ENTRIES: usize = 2048;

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
    let (window, len) = crate::platform::info()
        .ram_window
        .ok_or("RAM window unavailable")?;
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
            if path.starts_with('/')
                || path.split('/').any(|s| s == "..")
                || entries.len() >= MAX_INITRAMFS_ENTRIES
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
                0o010000 => NodeKind::Fifo,
                0o020000 => NodeKind::CharDevice,
                0o060000 => NodeKind::BlockDevice,
                0o140000 => NodeKind::Socket,
                _ => return None,
            };
            entries.push(Entry {
                path,
                data,
                stat: Stat::new(
                    field(0)? as u64,
                    kind,
                    mode & 0o7777,
                    mkdev(field(9)? as u32, field(10)? as u32),
                    data.len() as u64,
                ),
            });
            bytes = bytes.get(finish.next_multiple_of(4)..)?;
        }
    }

    fn expand_target(link_path: &str, target: &str, rest: &str) -> String {
        let base = if let Some(abs) = target.strip_prefix('/') {
            abs.to_string()
        } else if let Some((parent, _)) = link_path.rsplit_once('/') {
            format!("{parent}/{target}")
        } else {
            target.to_string()
        };
        if rest.is_empty() {
            normalize_path(&base)
        } else {
            normalize_path(&format!("{base}/{rest}"))
        }
    }

    fn resolve_entry(&self, name: &str, follow_last: bool) -> Result<&Entry, VfsError> {
        let mut path = normalize_path(name);
        for _ in 0..=MAX_SYMLINK_DEPTH {
            if let Some(entry) = self.0.iter().find(|e| e.path == path) {
                if !follow_last || entry.stat.kind != NodeKind::Symlink {
                    return Ok(entry);
                }
                let target =
                    core::str::from_utf8(entry.data).map_err(|_| VfsError::InvalidArg)?;
                path = Self::expand_target(entry.path, target, "");
                continue;
            }
            // Check intermediate symlink prefixes (e.g. `/usr/bin/sh` with `/usr/bin -> /bin`).
            if !path.is_empty() {
                let mut expanded = None;
                let mut prefix = alloc::string::String::new();
                let mut parts = path.split('/').peekable();
                while let Some(part) = parts.next() {
                    if parts.peek().is_none() {
                        break;
                    }
                    if !prefix.is_empty() {
                        prefix.push('/');
                    }
                    prefix.push_str(part);
                    if let Some(entry) = self.0.iter().find(|e| e.path == prefix) {
                        if entry.stat.kind == NodeKind::Symlink {
                            let target = core::str::from_utf8(entry.data)
                                .map_err(|_| VfsError::InvalidArg)?;
                            let rest = path.get(prefix.len() + 1..).unwrap_or("");
                            expanded = Some(Self::expand_target(entry.path, target, rest));
                            break;
                        }
                    } else {
                        break;
                    }
                }
                if let Some(next) = expanded {
                    path = next;
                    continue;
                }
            }
            return Err(VfsError::NotFound);
        }
        Err(VfsError::Loop)
    }

    pub(super) fn executable(&self, path: &str) -> Option<&'static [u8]> {
        let e = self.resolve_entry(path, true).ok()?;
        (e.stat.kind == NodeKind::Regular && e.stat.mode & 0o111 != 0).then_some(e.data)
    }
}

impl Filesystem for RamFs {
    fn static_executable(&self, path: &str) -> Option<&'static [u8]> {
        self.executable(path)
    }

    fn fs_type(&self) -> &'static str {
        "rootfs"
    }
    fn lookup(&self, path: &str) -> Result<Stat, VfsError> {
        Ok(self.resolve_entry(path, true)?.stat)
    }
    fn llookup(&self, path: &str) -> Result<Stat, VfsError> {
        Ok(self.resolve_entry(path, false)?.stat)
    }
    fn read(&self, path: &str, offset: u64, out: &mut [u8]) -> Result<usize, VfsError> {
        let e = self.resolve_entry(path, true)?;
        if e.stat.kind == NodeKind::Directory {
            return Err(VfsError::IsADirectory);
        }
        let data = e.data.get(offset as usize..).unwrap_or_default();
        let n = out.len().min(data.len());
        out[..n].copy_from_slice(&data[..n]);
        Ok(n)
    }
    fn readlink(&self, path: &str) -> Result<alloc::string::String, VfsError> {
        let e = self.resolve_entry(path, false)?;
        if e.stat.kind != NodeKind::Symlink {
            return Err(VfsError::InvalidArg);
        }
        core::str::from_utf8(e.data)
            .map(ToString::to_string)
            .map_err(|_| VfsError::InvalidArg)
    }
    fn write(&self, _: &str, _: u64, _: &[u8]) -> Result<usize, VfsError> {
        Err(VfsError::ReadOnly)
    }
    fn ioctl(&self, _: &str, _: u32, _: usize) -> Result<isize, VfsError> {
        Err(VfsError::NotSupported)
    }
    fn readdir(&self, path: &str) -> Result<Vec<DirEntry>, VfsError> {
        let d = self.resolve_entry(path, true)?;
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
    fn statfs(&self) -> Result<VfsStatFs, VfsError> {
        Ok(VfsStatFs {
            fs_type: RAMFS_MAGIC,
            block_size: 4096,
            blocks: 0,
            bfree: 0,
            bavail: 0,
            files: self.0.len() as u64,
            ffree: 0,
            namelen: 255,
            flags: 1, // ST_RDONLY
        })
    }
    fn is_read_only(&self) -> bool {
        true
    }
}

/// Mount the read-only root and the shell's writable scratch directories.
pub(super) fn mount(fs: RamFs) -> Result<Vfs, Errno> {
    // The same device nodes as a disk root (see the boot profile).
    #[cfg(feature = "android-compat")]
    let mut vfs = runtime::init_boot_vfs();
    #[cfg(not(feature = "android-compat"))]
    let mut vfs = runtime::init_vfs_mounts();
    vfs.mount("/", Box::new(fs)).map_err(|_| Errno::EINVAL)?;
    let _ = vfs.mount("/tmp", Box::new(TmpFs::new()));
    let _ = vfs.mount("/var", Box::new(TmpFs::with_root_mode(0o755)));
    let _ = vfs.mount("/run", Box::new(TmpFs::with_root_mode(0o755)));
    Ok(vfs)
}
