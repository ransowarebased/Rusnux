//! Skeleton `/sys` filesystem (`SysFs`) with key/value attributes and dynamic
//! CPU topology entries (`devices/system/cpu/{online,possible,present,kernel_max,cpuN}`).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use rusnux_arch_aarch64::smp;

use super::{read_slice_at, DirEntry, Filesystem, NodeKind, Stat, VfsError, VfsStatFs};

const SYSFS_MAGIC: i64 = 0x6265_6572;

struct SysAttr {
    ino: u64,
    path: String,
    value: String,
}

fn cpu_count() -> usize {
    smp::online_cpu_count().clamp(1, smp::MAX_CPUS)
}

fn cpu_range() -> String {
    let n = cpu_count();
    if n <= 1 {
        "0\n".to_string()
    } else {
        format!("0-{}\n", n - 1)
    }
}

fn dynamic_attr(clean: &str) -> Option<(u64, String)> {
    match clean {
        "devices/system/cpu/online" => Some((1000, cpu_range())),
        "devices/system/cpu/possible" => Some((1001, cpu_range())),
        "devices/system/cpu/present" => Some((1002, cpu_range())),
        "devices/system/cpu/kernel_max" => Some((1003, format!("{}\n", smp::MAX_CPUS - 1))),
        "kernel/uevent_seqnum" => Some((1004, "0\n".to_string())),
        "class/net/lo/mtu" => Some((1200, "65536\n".to_string())),
        "class/net/lo/flags" => Some((1201, "0x9\n".to_string())),
        "class/net/lo/type" => Some((1202, "772\n".to_string())),
        "class/net/lo/address" => Some((1203, "00:00:00:00:00:00\n".to_string())),
        "class/net/lo/operstate" => Some((1204, "unknown\n".to_string())),
        _ => {
            let rest = clean.strip_prefix("devices/system/cpu/cpu")?;
            let (idx_str, attr) = rest.split_once('/')?;
            let idx = idx_str.parse::<usize>().ok()?;
            if idx < cpu_count() && attr == "online" {
                Some((1100 + idx as u64, "1\n".to_string()))
            } else {
                None
            }
        }
    }
}

fn dynamic_paths() -> Vec<(u64, String)> {
    let mut out = alloc::vec![
        (1000, "devices/system/cpu/online".to_string()),
        (1001, "devices/system/cpu/possible".to_string()),
        (1002, "devices/system/cpu/present".to_string()),
        (1003, "devices/system/cpu/kernel_max".to_string()),
        (1004, "kernel/uevent_seqnum".to_string()),
        (1200, "class/net/lo/mtu".to_string()),
        (1201, "class/net/lo/flags".to_string()),
        (1202, "class/net/lo/type".to_string()),
        (1203, "class/net/lo/address".to_string()),
        (1204, "class/net/lo/operstate".to_string()),
    ];
    for idx in 0..cpu_count() {
        out.push((1100 + idx as u64, format!("devices/system/cpu/cpu{idx}/online")));
    }
    out
}

/// Minimal attribute-backed `/sys` filesystem with built-in CPU topology defaults.
pub struct SysFs {
    attrs: Vec<SysAttr>,
    next_ino: u64,
}

impl SysFs {
    /// Creates a `/sys` attribute registry with inode numbering starting at 2.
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
        if let Some((ino, val)) = dynamic_attr(clean) {
            return Ok(Stat::new(ino, NodeKind::Regular, 0o444, 0, val.len() as u64));
        }
        // Treat prefix matches on explicit or dynamic attributes as virtual directories.
        let prefix_dir = self.attrs.iter().any(|a| {
            a.path
                .strip_prefix(clean)
                .map(|r| r.starts_with('/'))
                .unwrap_or(false)
        }) || dynamic_paths().iter().any(|(_, p)| {
            p.strip_prefix(clean)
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
        if let Some(attr) = self.attrs.iter().find(|a| a.path == clean) {
            return Ok(read_slice_at(attr.value.as_bytes(), offset, buf));
        }
        if let Some((_, val)) = dynamic_attr(clean) {
            return Ok(read_slice_at(val.as_bytes(), offset, buf));
        }
        Err(VfsError::NotFound)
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
        let mut visit = |path: &str, ino: u64| {
            let rest = if clean.is_empty() {
                path
            } else if let Some(r) = path.strip_prefix(clean) {
                match r.strip_prefix('/') {
                    Some(x) => x,
                    None => return,
                }
            } else {
                return;
            };
            let (name, kind, entry_ino) = match rest.split_once('/') {
                Some((dir, _)) => (dir, NodeKind::Directory, 1),
                None => (rest, NodeKind::Regular, ino),
            };
            // A trailing "." attribute only declares an empty directory.
            if name != "." && !out.iter().any(|e: &DirEntry| e.name == name) {
                out.push(DirEntry {
                    ino: entry_ino,
                    kind,
                    name: name.to_string(),
                });
            }
        };
        for attr in &self.attrs {
            visit(&attr.path, attr.ino);
        }
        for (ino, path) in dynamic_paths() {
            visit(&path, ino);
        }
        Ok(out)
    }

    fn statfs(&self) -> Result<VfsStatFs, VfsError> {
        Ok(VfsStatFs {
            fs_type: SYSFS_MAGIC,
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

    fn mount_opts(&self) -> &'static str {
        "rw,nosuid,nodev,noexec,relatime"
    }
}
