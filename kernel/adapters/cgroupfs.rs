//! `cgroup` and `cgroup2` filesystems over the [`rusnux_cgroup`] core.

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use rusnux_arch::IrqSafeSpinLock;
use rusnux_cgroup::{Cgroups, Error};
use rusnux_linux_compat::errno::Errno;

use crate::vfs::{DirEntry, Filesystem, NodeKind, Stat, VfsError, VfsStatFs};

pub(crate) const CGROUP_SUPER_MAGIC: i64 = 0x0027_e0eb;
pub(crate) const CGROUP2_SUPER_MAGIC: i64 = 0x6367_7270;

pub(crate) static CGROUPS: IrqSafeSpinLock<Cgroups> = IrqSafeSpinLock::new(Cgroups::new());

// Filesystem operations carry no credentials, so the syscall entry records them.
static CALLER_PID: AtomicU64 = AtomicU64::new(1);
static CALLER_EUID: AtomicU32 = AtomicU32::new(0);

pub(crate) fn set_caller(pid: u64, euid: u32) {
    CALLER_PID.store(pid, Ordering::Relaxed);
    CALLER_EUID.store(euid, Ordering::Relaxed);
}

fn error(e: Error) -> VfsError {
    match e {
        Error::NotFound => VfsError::NotFound,
        Error::Exists => VfsError::AlreadyExists,
        Error::Busy => VfsError::Busy,
        Error::Invalid => VfsError::InvalidArg,
        Error::Limit => VfsError::NoSpace,
    }
}

fn require_root() -> Result<(), VfsError> {
    if CALLER_EUID.load(Ordering::Relaxed) == 0 {
        Ok(())
    } else {
        Err(VfsError::PermissionDenied)
    }
}

/// `mount -t cgroup2`: the tree rooted at the cgroup namespace `cgroup_ns`.
pub(crate) fn cgroup2_get_tree(cgroup_ns: u32) -> Box<dyn Filesystem> {
    let root = crate::nsproxy::NS_TABLES.lock().cgroup_root(cgroup_ns);
    CGROUPS.lock().init();
    Box::new(CgroupFs { root, v2: true })
}

/// `mount -t cgroup`: a v1 hierarchy of the controllers named in `options`.
pub(crate) fn cgroup1_get_tree(options: &str) -> Result<Box<dyn Filesystem>, Errno> {
    let mask = controllers(options)?;
    let root = CGROUPS.lock().mount_v1(mask).map_err(|_| Errno::EBUSY)?;
    Ok(Box::new(CgroupFs { root, v2: false }))
}

fn controllers(data: &str) -> Result<u8, Errno> {
    let mut mask = 0;
    for option in data.split(',').filter(|o| !o.is_empty()) {
        match rusnux_cgroup::controller_bit(option) {
            Some(bit) => mask |= bit,
            // Named hierarchies and unimplemented controllers.
            None => return Err(Errno::EINVAL),
        }
    }
    if mask == 0 {
        return Err(Errno::EINVAL);
    }
    Ok(mask)
}

/// One mounted view of a hierarchy, rooted at `root`.
pub(crate) struct CgroupFs {
    pub(crate) root: u64,
    pub(crate) v2: bool,
}

// Inode numbers carry the cgroup id so a directory fd can be turned back into
// its cgroup: `id << 8` for the directory, plus the file index for files.
fn dir_ino(id: u64) -> u64 {
    id << 8
}

impl CgroupFs {
    fn resolve(&self, cg: &Cgroups, rel: &str) -> Result<(u64, Option<&'static str>), VfsError> {
        let rel = rel.trim_matches('/');
        if let Ok(id) = cg.walk(self.root, rel) {
            return Ok((id, None));
        }
        let (dir, name) = rel.rsplit_once('/').unwrap_or(("", rel));
        let id = cg.walk(self.root, dir).map_err(error)?;
        let file = cg.files(id).into_iter().find(|&f| f == name);
        Ok((id, Some(file.ok_or(VfsError::NotFound)?)))
    }

    fn stat_of(cg: &Cgroups, id: u64, file: Option<&str>) -> Stat {
        match file {
            None => Stat::new(dir_ino(id), NodeKind::Directory, 0o755, 0, 0),
            Some(name) => {
                let index = cg.files(id).iter().position(|&f| f == name).unwrap_or(0);
                let mode = match name {
                    "cgroup.controllers" | "cgroup.events" | "cpu.stat" | "pids.current" => 0o444,
                    _ => 0o644,
                };
                Stat::new(dir_ino(id) + 1 + index as u64, NodeKind::Regular, mode, 0, 0)
            }
        }
    }

    fn split(rel: &str) -> (&str, &str) {
        let rel = rel.trim_matches('/');
        rel.rsplit_once('/').unwrap_or(("", rel))
    }
}

impl Filesystem for CgroupFs {
    fn fs_type(&self) -> &'static str {
        if self.v2 {
            "cgroup2"
        } else {
            "cgroup"
        }
    }

    fn lookup(&self, rel_path: &str) -> Result<Stat, VfsError> {
        let cg = CGROUPS.lock();
        let (id, file) = self.resolve(&cg, rel_path)?;
        Ok(Self::stat_of(&cg, id, file))
    }

    fn read(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        let cg = CGROUPS.lock();
        let (id, file) = self.resolve(&cg, rel_path)?;
        let text = cg.read(id, file.ok_or(VfsError::IsADirectory)?).map_err(error)?;
        let start = usize::try_from(offset).unwrap_or(usize::MAX).min(text.len());
        let n = (text.len() - start).min(buf.len());
        buf[..n].copy_from_slice(&text.as_bytes()[start..start + n]);
        Ok(n)
    }

    fn write(&self, rel_path: &str, _offset: u64, buf: &[u8]) -> Result<usize, VfsError> {
        require_root()?;
        let text = core::str::from_utf8(buf).map_err(|_| VfsError::InvalidArg)?;
        let mut cg = CGROUPS.lock();
        let (id, file) = self.resolve(&cg, rel_path)?;
        let caller = CALLER_PID.load(Ordering::Relaxed);
        cg.write(id, file.ok_or(VfsError::IsADirectory)?, text, caller)
            .map_err(error)?;
        Ok(buf.len())
    }

    // `echo x > file` opens with O_TRUNC.
    fn truncate(&self, rel_path: &str, _size: u64) -> Result<(), VfsError> {
        require_root()?;
        self.lookup(rel_path).map(|_| ())
    }

    fn mkdir(&self, rel_path: &str, _mode: u32) -> Result<Stat, VfsError> {
        require_root()?;
        let (dir, name) = Self::split(rel_path);
        let mut cg = CGROUPS.lock();
        let parent = cg.walk(self.root, dir).map_err(error)?;
        let id = cg.mkdir(parent, name).map_err(error)?;
        Ok(Self::stat_of(&cg, id, None))
    }

    fn rmdir(&self, rel_path: &str) -> Result<(), VfsError> {
        require_root()?;
        let (dir, name) = Self::split(rel_path);
        let released = {
            let mut cg = CGROUPS.lock();
            let parent = cg.walk(self.root, dir).map_err(error)?;
            cg.rmdir(parent, name).map_err(error)?
        };
        let mut bpf = crate::bpf_syscall::BPF.lock();
        for prog in released {
            bpf.put(rusnux_bpf::ObjRef::Prog(prog));
        }
        Ok(())
    }

    fn ioctl(&self, _rel_path: &str, _cmd: u32, _arg: usize) -> Result<isize, VfsError> {
        Err(VfsError::NotSupported)
    }

    fn readdir(&self, rel_path: &str) -> Result<Vec<DirEntry>, VfsError> {
        let cg = CGROUPS.lock();
        let (id, file) = self.resolve(&cg, rel_path)?;
        if file.is_some() {
            return Err(VfsError::NotADirectory);
        }
        let dirs = cg.children(id).into_iter().map(|(name, child)| DirEntry {
            ino: dir_ino(child),
            kind: NodeKind::Directory,
            name,
        });
        let files = cg.files(id).into_iter().enumerate().map(|(i, name)| DirEntry {
            ino: dir_ino(id) + 1 + i as u64,
            kind: NodeKind::Regular,
            name: String::from(name).to_string(),
        });
        Ok(dirs.chain(files).collect())
    }

    fn statfs(&self) -> Result<VfsStatFs, VfsError> {
        Ok(VfsStatFs {
            fs_type: if self.v2 {
                CGROUP2_SUPER_MAGIC
            } else {
                CGROUP_SUPER_MAGIC
            },
            block_size: 4096,
            namelen: 255,
            ..VfsStatFs::default()
        })
    }
}
