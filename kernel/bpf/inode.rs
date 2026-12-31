//! bpffs: directories and pinned objects (`BPF_OBJ_PIN`, `BPF_OBJ_GET`).

use crate::syscall::{new_fd, obj_fd, Attr, BPF};
use crate::ObjRef;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use rusnux_fs::internal::Current;
use rusnux_fs::namei::absolute_path;
use rusnux_fs::namespace::vfs_to_errno;
use rusnux_linux::uaccess;
use rusnux_linux::vfs::{DirEntry, Filesystem, NodeKind, Stat, VfsError, VfsStatFs};
use rusnux_locking::IrqSafeSpinLock;
use rusnux_security::selinux::hooks::MacHooks;
use rusnux_uapi::errno::Errno;

const BPF_FS_MAGIC: i64 = 0xcafe_4a11_u32 as i64;

// Set only while BPF_OBJ_PIN creates its node, so mknod(2) cannot forge a pin.
static PENDING_PIN: IrqSafeSpinLock<Option<ObjRef>> = IrqSafeSpinLock::new(None);

struct Node {
    ino: u64,
    pin: Option<ObjRef>,
}

/// One bpffs instance, each pin holding one reference.
pub struct BpfFs {
    nodes: IrqSafeSpinLock<(u64, BTreeMap<String, Node>)>,
}

impl BpfFs {
    /// An empty instance.
    pub fn boxed() -> Box<Self> {
        Box::new(Self {
            nodes: IrqSafeSpinLock::new((1, BTreeMap::new())),
        })
    }

    fn stat_of(ino: u64, pin: Option<ObjRef>) -> Stat {
        let Some(obj) = pin else {
            return Stat::new(ino, NodeKind::Directory, 0o755, 0, 0);
        };
        let rdev = match obj {
            ObjRef::Map(id) => (1u64 << 32) | u64::from(id),
            ObjRef::Prog(id) => (2u64 << 32) | u64::from(id),
        };
        Stat::new(ino, NodeKind::Regular, 0o600, rdev, 0)
    }

    fn insert(&self, rel: &str, pin: Option<ObjRef>) -> Result<Stat, VfsError> {
        let rel = rel.trim_matches('/');
        let mut guard = self.nodes.lock();
        let (last, nodes) = &mut *guard;
        if let Some((parent, _)) = rel.rsplit_once('/') {
            if !nodes.get(parent).is_some_and(|n| n.pin.is_none()) {
                return Err(VfsError::NotFound);
            }
        }
        if rel.is_empty() || nodes.contains_key(rel) {
            return Err(VfsError::AlreadyExists);
        }
        if nodes.len() >= 256 {
            return Err(VfsError::NoSpace);
        }
        *last += 1;
        nodes.insert(rel.to_string(), Node { ino: *last, pin });
        Ok(Self::stat_of(*last, pin))
    }
}

impl Drop for BpfFs {
    fn drop(&mut self) {
        let pins: Vec<ObjRef> = self.nodes.lock().1.values().filter_map(|n| n.pin).collect();
        let mut bpf = BPF.lock();
        for obj in pins {
            bpf.put(obj);
        }
    }
}

impl Filesystem for BpfFs {
    fn fs_type(&self) -> &'static str {
        "bpf"
    }

    fn lookup(&self, rel_path: &str) -> Result<Stat, VfsError> {
        let rel = rel_path.trim_matches('/');
        if rel.is_empty() {
            return Ok(Self::stat_of(1, None));
        }
        let guard = self.nodes.lock();
        let node = guard.1.get(rel).ok_or(VfsError::NotFound)?;
        Ok(Self::stat_of(node.ino, node.pin))
    }

    fn mkdir(&self, rel_path: &str, _mode: u32) -> Result<Stat, VfsError> {
        self.insert(rel_path, None)
    }

    fn mknod(
        &self,
        rel_path: &str,
        _kind: NodeKind,
        _mode: u32,
        _rdev: u64,
    ) -> Result<Stat, VfsError> {
        let pin = PENDING_PIN
            .lock()
            .take()
            .ok_or(VfsError::PermissionDenied)?;
        let made = self.insert(rel_path, Some(pin));
        if made.is_err() {
            // Hand the reference back to the caller.
            *PENDING_PIN.lock() = Some(pin);
        }
        made
    }

    fn unlink(&self, rel_path: &str) -> Result<(), VfsError> {
        let rel = rel_path.trim_matches('/');
        let pin = {
            let mut guard = self.nodes.lock();
            if guard.1.get(rel).ok_or(VfsError::NotFound)?.pin.is_none() {
                return Err(VfsError::IsADirectory);
            }
            guard.1.remove(rel).and_then(|n| n.pin)
        };
        if let Some(obj) = pin {
            BPF.lock().put(obj);
        }
        Ok(())
    }

    fn rmdir(&self, rel_path: &str) -> Result<(), VfsError> {
        let rel = rel_path.trim_matches('/');
        let prefix = format!("{rel}/");
        let mut guard = self.nodes.lock();
        if guard.1.get(rel).ok_or(VfsError::NotFound)?.pin.is_some() {
            return Err(VfsError::NotADirectory);
        }
        if guard.1.keys().any(|k| k.starts_with(&prefix)) {
            return Err(VfsError::NotEmpty);
        }
        guard.1.remove(rel);
        Ok(())
    }

    fn read(&self, _rel_path: &str, _offset: u64, _buf: &mut [u8]) -> Result<usize, VfsError> {
        Err(VfsError::PermissionDenied)
    }

    fn write(&self, _rel_path: &str, _offset: u64, _buf: &[u8]) -> Result<usize, VfsError> {
        Err(VfsError::PermissionDenied)
    }

    fn ioctl(&self, _rel_path: &str, _cmd: u32, _arg: usize) -> Result<isize, VfsError> {
        Err(VfsError::NotSupported)
    }

    fn readdir(&self, rel_path: &str) -> Result<Vec<DirEntry>, VfsError> {
        let rel = rel_path.trim_matches('/');
        let guard = self.nodes.lock();
        Ok(guard
            .1
            .iter()
            .filter_map(|(path, node)| {
                let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
                (parent == rel).then(|| DirEntry {
                    ino: node.ino,
                    kind: Self::stat_of(node.ino, node.pin).kind,
                    name: name.to_string(),
                })
            })
            .collect())
    }

    fn statfs(&self) -> Result<VfsStatFs, VfsError> {
        Ok(VfsStatFs {
            fs_type: BPF_FS_MAGIC,
            block_size: 4096,
            namelen: 255,
            ..VfsStatFs::default()
        })
    }
}

fn user_path<C: Current>(rt: &C, ptr: usize) -> Result<String, Errno> {
    Ok(absolute_path(rt, &uaccess::copy_cstr_from_user(ptr, 256)?))
}

fn on_bpffs<C: Current>(rt: &C, path: &str) -> bool {
    let parent = path.rsplit_once('/').map_or("/", |(p, _)| p);
    let parent = if parent.is_empty() { "/" } else { parent };
    rt.vfs()
        .and_then(|v| v.statfs(parent).ok())
        .is_some_and(|s| s.fs_type == BPF_FS_MAGIC)
}

pub(crate) fn obj_pin<C: Current>(rt: &mut C, attr: &Attr) -> Result<usize, Errno> {
    let path = user_path(rt, attr.ptr(0))?;
    let obj = obj_fd(rt, i32::try_from(attr.u32(8)).map_err(|_| Errno::EBADF)?)?;
    if !on_bpffs(rt, &path) {
        return Err(Errno::EPERM);
    }
    rt.mac_path(
        &path[..path.rfind('/').unwrap_or(0).max(1)],
        true,
        &["write"],
    )?;
    BPF.lock().get(obj);
    *PENDING_PIN.lock() = Some(obj);
    let made = rt
        .vfs()
        .ok_or(Errno::ENOENT)?
        .mknod(&path, NodeKind::Regular, 0o600, 0);
    let unused = PENDING_PIN.lock().take().is_some();
    if made.is_err() || unused {
        BPF.lock().put(obj);
    }
    made.map_err(vfs_to_errno)?;
    Ok(0)
}

pub(crate) fn obj_get<C: Current>(rt: &mut C, attr: &Attr) -> Result<usize, Errno> {
    let path = user_path(rt, attr.ptr(0))?;
    if !on_bpffs(rt, &path) {
        return Err(Errno::EPERM);
    }
    rt.mac_path(&path, true, &["read"])?;
    let stat = rt
        .vfs()
        .ok_or(Errno::ENOENT)?
        .lstat(&path)
        .map_err(vfs_to_errno)?;
    let id = stat.rdev as u32;
    let obj = match stat.rdev >> 32 {
        1 => ObjRef::Map(id),
        2 => ObjRef::Prog(id),
        _ => return Err(Errno::EINVAL),
    };
    if !BPF.lock().get(obj) {
        return Err(Errno::ENOENT);
    }
    new_fd(rt, obj)
}
