//! In-memory read-write `tmpfs` filesystem supporting regular files,
//! directories, symbolic links, hard links, special nodes (FIFOs, device nodes,
//! sockets), POSIX metadata/timestamps, `truncate`, `rename`, `unlink`,
//! `rmdir`, `readdir`, `mknod`, and `statfs`.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use rusnux_arch::{timer, IrqSafeSpinLock};

use rusnux_linux::vfs::{
    normalize_path, read_slice_at, DirEntry, Filesystem, NodeKind, Stat, VfsError, VfsStatFs,
    MAX_SYMLINK_DEPTH,
};

/// Linux `TMPFS_MAGIC` constant reported by `statfs`.
pub const TMPFS_MAGIC: i64 = 0x0102_1994;
/// Default per-mount byte budget (2 MiB, safe for the 8 MiB early kernel heap).
pub const DEFAULT_TMPFS_MAX_BYTES: usize = 2 * 1024 * 1024;
/// Default per-mount inode cap.
pub const DEFAULT_TMPFS_MAX_INODES: usize = 4096;
/// Maximum filename component length in bytes.
pub const TMPFS_MAX_NAME_LEN: usize = 255;

const BLOCK_SIZE: u64 = 4096;
const ROOT_INO: u64 = 1;

fn now_ts() -> (u64, u64) {
    let ns = timer::uptime_ns();
    (ns / 1_000_000_000, ns % 1_000_000_000)
}

enum TmpContent {
    Regular(Vec<u8>),
    Directory(BTreeMap<String, u64>),
    Symlink(String),
    Special,
}

struct TmpInode {
    ino: u64,
    kind: NodeKind,
    mode: u32,
    nlink: u32,
    uid: u32,
    gid: u32,
    rdev: u64,
    atime_sec: u64,
    atime_nsec: u64,
    mtime_sec: u64,
    mtime_nsec: u64,
    ctime_sec: u64,
    ctime_nsec: u64,
    content: TmpContent,
    security_label: Option<Vec<u8>>,
}

impl TmpInode {
    fn new(ino: u64, kind: NodeKind, mode: u32, rdev: u64, content: TmpContent) -> Self {
        let (sec, nsec) = now_ts();
        let nlink = if kind == NodeKind::Directory { 2 } else { 1 };
        Self {
            ino,
            kind,
            mode: mode & 0o7777,
            nlink,
            uid: 0,
            gid: 0,
            rdev,
            atime_sec: sec,
            atime_nsec: nsec,
            mtime_sec: sec,
            mtime_nsec: nsec,
            ctime_sec: sec,
            ctime_nsec: nsec,
            content,
            security_label: None,
        }
    }

    fn size(&self) -> u64 {
        match &self.content {
            TmpContent::Regular(data) => data.len() as u64,
            TmpContent::Symlink(target) => target.len() as u64,
            TmpContent::Directory(_) | TmpContent::Special => 0,
        }
    }

    fn to_stat(&self) -> Stat {
        Stat {
            ino: self.ino,
            kind: self.kind,
            mode: self.mode,
            nlink: self.nlink,
            uid: self.uid,
            gid: self.gid,
            rdev: self.rdev,
            size: self.size(),
            atime_sec: self.atime_sec,
            atime_nsec: self.atime_nsec,
            mtime_sec: self.mtime_sec,
            mtime_nsec: self.mtime_nsec,
            ctime_sec: self.ctime_sec,
            ctime_nsec: self.ctime_nsec,
        }
    }

    fn touch_mtime_ctime(&mut self) {
        let (sec, nsec) = now_ts();
        self.mtime_sec = sec;
        self.mtime_nsec = nsec;
        self.ctime_sec = sec;
        self.ctime_nsec = nsec;
    }

    fn touch_ctime(&mut self) {
        let (sec, nsec) = now_ts();
        self.ctime_sec = sec;
        self.ctime_nsec = nsec;
    }

    fn touch_atime(&mut self) {
        let (sec, nsec) = now_ts();
        self.atime_sec = sec;
        self.atime_nsec = nsec;
    }
}

struct TmpFsInner {
    inodes: BTreeMap<u64, TmpInode>,
    next_ino: u64,
    used_bytes: usize,
    max_bytes: usize,
    max_inodes: usize,
}

impl TmpFsInner {
    fn new(root_mode: u32, max_bytes: usize, max_inodes: usize) -> Self {
        let mut inodes = BTreeMap::new();
        inodes.insert(
            ROOT_INO,
            TmpInode::new(
                ROOT_INO,
                NodeKind::Directory,
                root_mode,
                0,
                TmpContent::Directory(BTreeMap::new()),
            ),
        );
        Self {
            inodes,
            next_ino: ROOT_INO + 1,
            used_bytes: 0,
            max_bytes,
            max_inodes: max_inodes.max(2),
        }
    }

    fn alloc_inode(
        &mut self,
        kind: NodeKind,
        mode: u32,
        rdev: u64,
        content: TmpContent,
    ) -> Result<u64, VfsError> {
        if self.inodes.len() >= self.max_inodes {
            return Err(VfsError::NoSpace);
        }
        let ino = self.next_ino;
        self.next_ino = self.next_ino.checked_add(1).ok_or(VfsError::NoSpace)?;
        self.inodes
            .insert(ino, TmpInode::new(ino, kind, mode, rdev, content));
        Ok(ino)
    }

    fn split_parent_name<'a>(rel: &'a str) -> Result<(&'a str, &'a str), VfsError> {
        if rel.is_empty() {
            return Err(VfsError::InvalidArg);
        }
        let (parent, name) = match rel.rsplit_once('/') {
            Some((p, n)) => (p, n),
            None => ("", rel),
        };
        if name.is_empty() || name == "." || name == ".." || name.len() > TMPFS_MAX_NAME_LEN {
            return Err(VfsError::InvalidArg);
        }
        Ok((parent, name))
    }

    fn resolve_ino(&self, rel_path: &str, follow_last: bool) -> Result<u64, VfsError> {
        let mut current = normalize_path(rel_path);
        for _ in 0..=MAX_SYMLINK_DEPTH {
            if current.is_empty() {
                return Ok(ROOT_INO);
            }
            let mut ino = ROOT_INO;
            let mut restarted = false;
            let parts: Vec<&str> = current.split('/').collect();
            for (idx, part) in parts.iter().enumerate() {
                let is_last = idx + 1 == parts.len();
                let node = self.inodes.get(&ino).ok_or(VfsError::NotFound)?;
                let TmpContent::Directory(children) = &node.content else {
                    return Err(VfsError::NotADirectory);
                };
                let child_ino = *children.get(*part).ok_or(VfsError::NotFound)?;
                let child = self.inodes.get(&child_ino).ok_or(VfsError::NotFound)?;
                if child.kind == NodeKind::Symlink && (!is_last || follow_last) {
                    let TmpContent::Symlink(target) = &child.content else {
                        return Err(VfsError::IoError);
                    };
                    if target.starts_with('/') {
                        // Absolute symlinks must be expanded by the outer `Vfs` mount table.
                        return Err(VfsError::NotFound);
                    }
                    let mut next = String::new();
                    for seg in &parts[..idx] {
                        if !next.is_empty() {
                            next.push('/');
                        }
                        next.push_str(seg);
                    }
                    if !next.is_empty() {
                        next.push('/');
                    }
                    next.push_str(target);
                    for seg in &parts[idx + 1..] {
                        next.push('/');
                        next.push_str(seg);
                    }
                    current = normalize_path(&next);
                    restarted = true;
                    break;
                }
                ino = child_ino;
            }
            if !restarted {
                return Ok(ino);
            }
        }
        Err(VfsError::Loop)
    }

    fn dir_child(&self, dir_ino: u64, name: &str) -> Result<Option<u64>, VfsError> {
        let dir = self.inodes.get(&dir_ino).ok_or(VfsError::NotFound)?;
        let TmpContent::Directory(children) = &dir.content else {
            return Err(VfsError::NotADirectory);
        };
        Ok(children.get(name).copied())
    }

    fn release_inode(&mut self, ino: u64) {
        let remove = if let Some(node) = self.inodes.get_mut(&ino) {
            node.nlink = node.nlink.saturating_sub(1);
            if node.nlink == 0 {
                true
            } else {
                node.touch_ctime();
                false
            }
        } else {
            false
        };
        if remove {
            if let Some(old) = self.inodes.remove(&ino) {
                if let TmpContent::Regular(data) = old.content {
                    self.used_bytes = self.used_bytes.saturating_sub(data.len());
                }
            }
        }
    }

    fn is_descendant(&self, ancestor_ino: u64, candidate_ino: u64) -> bool {
        if ancestor_ino == candidate_ino {
            return true;
        }
        let mut stack = Vec::new();
        stack.push(ancestor_ino);
        while let Some(ino) = stack.pop() {
            let Some(node) = self.inodes.get(&ino) else {
                continue;
            };
            if let TmpContent::Directory(children) = &node.content {
                for &child in children.values() {
                    if child == candidate_ino {
                        return true;
                    }
                    if matches!(
                        self.inodes.get(&child).map(|n| n.kind),
                        Some(NodeKind::Directory)
                    ) {
                        stack.push(child);
                    }
                }
            }
        }
        false
    }

    fn check_and_grow_regular(&mut self, ino: u64, new_len: usize) -> Result<(), VfsError> {
        let cur_len = match self.inodes.get(&ino).ok_or(VfsError::NotFound)?.content {
            TmpContent::Regular(ref data) => data.len(),
            TmpContent::Directory(_) => return Err(VfsError::IsADirectory),
            _ => return Err(VfsError::InvalidArg),
        };
        if new_len > cur_len {
            let delta = new_len - cur_len;
            if self.used_bytes.saturating_add(delta) > self.max_bytes {
                return Err(VfsError::NoSpace);
            }
            let node = self.inodes.get_mut(&ino).ok_or(VfsError::NotFound)?;
            if let TmpContent::Regular(ref mut data) = node.content {
                data.try_reserve(delta).map_err(|_| VfsError::NoSpace)?;
                data.resize(new_len, 0);
            }
            self.used_bytes += delta;
        }
        Ok(())
    }
}

/// Thread-safe in-memory read-write filesystem (`tmpfs`).
pub struct TmpFs {
    inner: IrqSafeSpinLock<TmpFsInner>,
}

impl TmpFs {
    /// Creates an empty `tmpfs` with sticky `0o1777` root permissions and default limits.
    pub fn new() -> Self {
        Self::with_limits(0o1777, DEFAULT_TMPFS_MAX_BYTES, DEFAULT_TMPFS_MAX_INODES)
    }

    /// Creates an empty `tmpfs` with a custom root directory mode (e.g. `0o755` for `/var`).
    pub fn with_root_mode(root_mode: u32) -> Self {
        Self::with_limits(root_mode, DEFAULT_TMPFS_MAX_BYTES, DEFAULT_TMPFS_MAX_INODES)
    }

    /// Creates an empty `tmpfs` with explicit root mode, byte cap, and inode cap.
    pub fn with_limits(root_mode: u32, max_bytes: usize, max_inodes: usize) -> Self {
        Self {
            inner: IrqSafeSpinLock::new(TmpFsInner::new(root_mode, max_bytes, max_inodes)),
        }
    }

    /// Returns the number of bytes currently stored in regular files.
    pub fn used_bytes(&self) -> usize {
        self.inner.lock().used_bytes
    }

    /// Returns the number of live inodes (including the root directory).
    pub fn inode_count(&self) -> usize {
        self.inner.lock().inodes.len()
    }
}

impl Default for TmpFs {
    fn default() -> Self {
        Self::new()
    }
}

impl Filesystem for TmpFs {
    fn fs_type(&self) -> &'static str {
        "tmpfs"
    }

    fn security_label(&self, ino: u64) -> Result<Option<Vec<u8>>, VfsError> {
        let inner = self.inner.lock();
        Ok(inner.inodes.get(&ino).ok_or(VfsError::NotFound)?.security_label.clone())
    }

    fn set_security_label(&self, ino: u64, label: Vec<u8>) -> Result<(), VfsError> {
        let mut inner = self.inner.lock();
        let node = inner.inodes.get_mut(&ino).ok_or(VfsError::NotFound)?;
        node.security_label = Some(label);
        node.touch_ctime();
        Ok(())
    }

    fn lookup(&self, rel_path: &str) -> Result<Stat, VfsError> {
        let inner = self.inner.lock();
        let ino = inner.resolve_ino(rel_path, true)?;
        Ok(inner.inodes.get(&ino).ok_or(VfsError::NotFound)?.to_stat())
    }

    fn llookup(&self, rel_path: &str) -> Result<Stat, VfsError> {
        let inner = self.inner.lock();
        let ino = inner.resolve_ino(rel_path, false)?;
        Ok(inner.inodes.get(&ino).ok_or(VfsError::NotFound)?.to_stat())
    }

    fn read(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        let mut inner = self.inner.lock();
        let ino = inner.resolve_ino(rel_path, true)?;
        let node = inner.inodes.get_mut(&ino).ok_or(VfsError::NotFound)?;
        let n = match &node.content {
            TmpContent::Regular(data) => read_slice_at(data, offset, buf),
            TmpContent::Directory(_) => return Err(VfsError::IsADirectory),
            TmpContent::Special => 0,
            TmpContent::Symlink(_) => return Err(VfsError::InvalidArg),
        };
        node.touch_atime();
        Ok(n)
    }

    fn write(&self, rel_path: &str, offset: u64, buf: &[u8]) -> Result<usize, VfsError> {
        let mut inner = self.inner.lock();
        let ino = inner.resolve_ino(rel_path, true)?;
        let kind = inner.inodes.get(&ino).ok_or(VfsError::NotFound)?.kind;
        match kind {
            NodeKind::Directory => return Err(VfsError::IsADirectory),
            NodeKind::Regular => {}
            NodeKind::Fifo | NodeKind::CharDevice | NodeKind::BlockDevice | NodeKind::Socket => {
                return Ok(buf.len());
            }
            NodeKind::Symlink => return Err(VfsError::InvalidArg),
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let off = usize::try_from(offset).map_err(|_| VfsError::NoSpace)?;
        let end = off.checked_add(buf.len()).ok_or(VfsError::NoSpace)?;
        inner.check_and_grow_regular(ino, end)?;
        let node = inner.inodes.get_mut(&ino).ok_or(VfsError::NotFound)?;
        if let TmpContent::Regular(ref mut data) = node.content {
            data[off..end].copy_from_slice(buf);
        }
        node.touch_mtime_ctime();
        Ok(buf.len())
    }

    fn ioctl(&self, _rel_path: &str, _cmd: u32, _arg: usize) -> Result<isize, VfsError> {
        Err(VfsError::NotSupported)
    }

    fn readdir(&self, rel_path: &str) -> Result<Vec<DirEntry>, VfsError> {
        let inner = self.inner.lock();
        let ino = inner.resolve_ino(rel_path, true)?;
        let node = inner.inodes.get(&ino).ok_or(VfsError::NotFound)?;
        let TmpContent::Directory(children) = &node.content else {
            return Err(VfsError::NotADirectory);
        };
        let mut out = Vec::with_capacity(children.len());
        for (name, &child_ino) in children {
            if let Some(child) = inner.inodes.get(&child_ino) {
                out.push(DirEntry {
                    ino: child.ino,
                    kind: child.kind,
                    name: name.clone(),
                });
            }
        }
        Ok(out)
    }

    fn create(&self, rel_path: &str, mode: u32, exclusive: bool) -> Result<Stat, VfsError> {
        let norm = normalize_path(rel_path);
        let (parent, name) = TmpFsInner::split_parent_name(&norm)?;
        let mut inner = self.inner.lock();
        let parent_ino = inner.resolve_ino(parent, true)?;
        if let Some(existing_ino) = inner.dir_child(parent_ino, name)? {
            if exclusive {
                return Err(VfsError::AlreadyExists);
            }
            let existing = inner.inodes.get(&existing_ino).ok_or(VfsError::NotFound)?;
            if existing.kind == NodeKind::Directory {
                return Err(VfsError::IsADirectory);
            }
            return Ok(existing.to_stat());
        }
        let ino = inner.alloc_inode(
            NodeKind::Regular,
            mode,
            0,
            TmpContent::Regular(Vec::new()),
        )?;
        let stat = inner.inodes.get(&ino).ok_or(VfsError::IoError)?.to_stat();
        let parent_node = inner.inodes.get_mut(&parent_ino).ok_or(VfsError::NotFound)?;
        if let TmpContent::Directory(ref mut children) = parent_node.content {
            children.insert(name.to_string(), ino);
        }
        parent_node.touch_mtime_ctime();
        Ok(stat)
    }

    fn mkdir(&self, rel_path: &str, mode: u32) -> Result<Stat, VfsError> {
        let norm = normalize_path(rel_path);
        let (parent, name) = TmpFsInner::split_parent_name(&norm)?;
        let mut inner = self.inner.lock();
        let parent_ino = inner.resolve_ino(parent, true)?;
        if inner.dir_child(parent_ino, name)?.is_some() {
            return Err(VfsError::AlreadyExists);
        }
        let ino = inner.alloc_inode(
            NodeKind::Directory,
            mode,
            0,
            TmpContent::Directory(BTreeMap::new()),
        )?;
        let stat = inner.inodes.get(&ino).ok_or(VfsError::IoError)?.to_stat();
        let parent_node = inner.inodes.get_mut(&parent_ino).ok_or(VfsError::NotFound)?;
        if let TmpContent::Directory(ref mut children) = parent_node.content {
            children.insert(name.to_string(), ino);
        }
        parent_node.nlink = parent_node.nlink.saturating_add(1);
        parent_node.touch_mtime_ctime();
        Ok(stat)
    }

    fn unlink(&self, rel_path: &str) -> Result<(), VfsError> {
        let norm = normalize_path(rel_path);
        let (parent, name) = TmpFsInner::split_parent_name(&norm)?;
        let mut inner = self.inner.lock();
        let parent_ino = inner.resolve_ino(parent, true)?;
        let child_ino = inner
            .dir_child(parent_ino, name)?
            .ok_or(VfsError::NotFound)?;
        if inner.inodes.get(&child_ino).ok_or(VfsError::NotFound)?.kind == NodeKind::Directory {
            return Err(VfsError::IsADirectory);
        }
        let parent_node = inner.inodes.get_mut(&parent_ino).ok_or(VfsError::NotFound)?;
        if let TmpContent::Directory(ref mut children) = parent_node.content {
            children.remove(name);
        }
        parent_node.touch_mtime_ctime();
        inner.release_inode(child_ino);
        Ok(())
    }

    fn rmdir(&self, rel_path: &str) -> Result<(), VfsError> {
        let norm = normalize_path(rel_path);
        let (parent, name) = TmpFsInner::split_parent_name(&norm)?;
        let mut inner = self.inner.lock();
        let parent_ino = inner.resolve_ino(parent, true)?;
        let child_ino = inner
            .dir_child(parent_ino, name)?
            .ok_or(VfsError::NotFound)?;
        let child = inner.inodes.get(&child_ino).ok_or(VfsError::NotFound)?;
        let TmpContent::Directory(children) = &child.content else {
            return Err(VfsError::NotADirectory);
        };
        if !children.is_empty() {
            return Err(VfsError::NotEmpty);
        }
        let parent_node = inner.inodes.get_mut(&parent_ino).ok_or(VfsError::NotFound)?;
        if let TmpContent::Directory(ref mut pchildren) = parent_node.content {
            pchildren.remove(name);
        }
        parent_node.nlink = parent_node.nlink.saturating_sub(1);
        parent_node.touch_mtime_ctime();
        inner.inodes.remove(&child_ino);
        Ok(())
    }

    fn rename(&self, old_rel: &str, new_rel: &str) -> Result<(), VfsError> {
        let old_norm = normalize_path(old_rel);
        let new_norm = normalize_path(new_rel);
        let (old_parent, old_name) = TmpFsInner::split_parent_name(&old_norm)?;
        let (new_parent, new_name) = TmpFsInner::split_parent_name(&new_norm)?;
        let mut inner = self.inner.lock();
        let old_parent_ino = inner.resolve_ino(old_parent, true)?;
        let new_parent_ino = inner.resolve_ino(new_parent, true)?;
        let old_ino = inner
            .dir_child(old_parent_ino, old_name)?
            .ok_or(VfsError::NotFound)?;
        if old_parent_ino == new_parent_ino && old_name == new_name {
            return Ok(());
        }
        let old_is_dir =
            inner.inodes.get(&old_ino).ok_or(VfsError::NotFound)?.kind == NodeKind::Directory;
        if old_is_dir && inner.is_descendant(old_ino, new_parent_ino) {
            return Err(VfsError::InvalidArg);
        }
        let replaced_ino = inner.dir_child(new_parent_ino, new_name)?;
        if let Some(dst_ino) = replaced_ino {
            if dst_ino == old_ino {
                // POSIX: renaming a hard link onto another link to the same inode is a no-op.
                return Ok(());
            }
            let dst = inner.inodes.get(&dst_ino).ok_or(VfsError::NotFound)?;
            match (old_is_dir, &dst.content) {
                (true, TmpContent::Directory(children)) => {
                    if !children.is_empty() {
                        return Err(VfsError::NotEmpty);
                    }
                }
                (true, _) => return Err(VfsError::NotADirectory),
                (false, TmpContent::Directory(_)) => return Err(VfsError::IsADirectory),
                (false, _) => {}
            }
        }
        if let Some(old_p) = inner.inodes.get_mut(&old_parent_ino) {
            if let TmpContent::Directory(ref mut children) = old_p.content {
                children.remove(old_name);
            }
            if old_is_dir && old_parent_ino != new_parent_ino {
                old_p.nlink = old_p.nlink.saturating_sub(1);
            }
            old_p.touch_mtime_ctime();
        }
        if let Some(dst_ino) = replaced_ino {
            let dst_is_dir =
                inner.inodes.get(&dst_ino).map(|n| n.kind) == Some(NodeKind::Directory);
            if dst_is_dir {
                if let Some(new_p) = inner.inodes.get_mut(&new_parent_ino) {
                    new_p.nlink = new_p.nlink.saturating_sub(1);
                }
                inner.inodes.remove(&dst_ino);
            } else {
                inner.release_inode(dst_ino);
            }
        }
        if let Some(new_p) = inner.inodes.get_mut(&new_parent_ino) {
            if let TmpContent::Directory(ref mut children) = new_p.content {
                children.insert(new_name.to_string(), old_ino);
            }
            if old_is_dir && old_parent_ino != new_parent_ino {
                new_p.nlink = new_p.nlink.saturating_add(1);
            }
            new_p.touch_mtime_ctime();
        }
        if let Some(moved) = inner.inodes.get_mut(&old_ino) {
            moved.touch_ctime();
        }
        Ok(())
    }

    fn symlink(&self, target: &str, link_rel: &str) -> Result<Stat, VfsError> {
        if target.is_empty() {
            return Err(VfsError::InvalidArg);
        }
        let norm = normalize_path(link_rel);
        let (parent, name) = TmpFsInner::split_parent_name(&norm)?;
        let mut inner = self.inner.lock();
        let parent_ino = inner.resolve_ino(parent, true)?;
        if inner.dir_child(parent_ino, name)?.is_some() {
            return Err(VfsError::AlreadyExists);
        }
        let ino = inner.alloc_inode(
            NodeKind::Symlink,
            0o777,
            0,
            TmpContent::Symlink(target.to_string()),
        )?;
        let stat = inner.inodes.get(&ino).ok_or(VfsError::IoError)?.to_stat();
        let parent_node = inner.inodes.get_mut(&parent_ino).ok_or(VfsError::NotFound)?;
        if let TmpContent::Directory(ref mut children) = parent_node.content {
            children.insert(name.to_string(), ino);
        }
        parent_node.touch_mtime_ctime();
        Ok(stat)
    }

    fn link(&self, old_rel: &str, new_rel: &str) -> Result<Stat, VfsError> {
        let new_norm = normalize_path(new_rel);
        let (new_parent, new_name) = TmpFsInner::split_parent_name(&new_norm)?;
        let mut inner = self.inner.lock();
        let old_ino = inner.resolve_ino(old_rel, false)?;
        let old_kind = inner.inodes.get(&old_ino).ok_or(VfsError::NotFound)?.kind;
        if old_kind == NodeKind::Directory {
            return Err(VfsError::PermissionDenied);
        }
        let new_parent_ino = inner.resolve_ino(new_parent, true)?;
        if inner.dir_child(new_parent_ino, new_name)?.is_some() {
            return Err(VfsError::AlreadyExists);
        }
        let target = inner.inodes.get_mut(&old_ino).ok_or(VfsError::NotFound)?;
        target.nlink = target.nlink.saturating_add(1);
        target.touch_ctime();
        let stat = target.to_stat();
        let parent_node = inner
            .inodes
            .get_mut(&new_parent_ino)
            .ok_or(VfsError::NotFound)?;
        if let TmpContent::Directory(ref mut children) = parent_node.content {
            children.insert(new_name.to_string(), old_ino);
        }
        parent_node.touch_mtime_ctime();
        Ok(stat)
    }

    fn readlink(&self, rel_path: &str) -> Result<String, VfsError> {
        let inner = self.inner.lock();
        let ino = inner.resolve_ino(rel_path, false)?;
        let node = inner.inodes.get(&ino).ok_or(VfsError::NotFound)?;
        match &node.content {
            TmpContent::Symlink(target) => Ok(target.clone()),
            _ => Err(VfsError::InvalidArg),
        }
    }

    fn truncate(&self, rel_path: &str, size: u64) -> Result<(), VfsError> {
        let new_len = usize::try_from(size).map_err(|_| VfsError::NoSpace)?;
        let mut inner = self.inner.lock();
        let ino = inner.resolve_ino(rel_path, true)?;
        let cur_len = match inner.inodes.get(&ino).ok_or(VfsError::NotFound)?.content {
            TmpContent::Regular(ref data) => data.len(),
            TmpContent::Directory(_) => return Err(VfsError::IsADirectory),
            _ => return Err(VfsError::InvalidArg),
        };
        if new_len > cur_len {
            inner.check_and_grow_regular(ino, new_len)?;
        } else if new_len < cur_len {
            let delta = cur_len - new_len;
            let node = inner.inodes.get_mut(&ino).ok_or(VfsError::NotFound)?;
            if let TmpContent::Regular(ref mut data) = node.content {
                data.truncate(new_len);
            }
            inner.used_bytes = inner.used_bytes.saturating_sub(delta);
        }
        inner
            .inodes
            .get_mut(&ino)
            .ok_or(VfsError::NotFound)?
            .touch_mtime_ctime();
        Ok(())
    }

    fn chmod(&self, rel_path: &str, mode: u32) -> Result<(), VfsError> {
        let mut inner = self.inner.lock();
        let ino = inner.resolve_ino(rel_path, true)?;
        let node = inner.inodes.get_mut(&ino).ok_or(VfsError::NotFound)?;
        node.mode = mode & 0o7777;
        node.touch_ctime();
        Ok(())
    }

    fn chown(
        &self,
        rel_path: &str,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<(), VfsError> {
        let mut inner = self.inner.lock();
        let ino = inner.resolve_ino(rel_path, false)?;
        let node = inner.inodes.get_mut(&ino).ok_or(VfsError::NotFound)?;
        if let Some(u) = uid {
            node.uid = u;
        }
        if let Some(g) = gid {
            node.gid = g;
        }
        node.touch_ctime();
        Ok(())
    }

    fn utimes(
        &self,
        rel_path: &str,
        atime: Option<(u64, u64)>,
        mtime: Option<(u64, u64)>,
    ) -> Result<(), VfsError> {
        let mut inner = self.inner.lock();
        let ino = inner.resolve_ino(rel_path, true)?;
        let node = inner.inodes.get_mut(&ino).ok_or(VfsError::NotFound)?;
        if let Some((sec, nsec)) = atime {
            node.atime_sec = sec;
            node.atime_nsec = nsec;
        }
        if let Some((sec, nsec)) = mtime {
            node.mtime_sec = sec;
            node.mtime_nsec = nsec;
        }
        node.touch_ctime();
        Ok(())
    }

    fn mknod(
        &self,
        rel_path: &str,
        kind: NodeKind,
        mode: u32,
        rdev: u64,
    ) -> Result<Stat, VfsError> {
        let content = match kind {
            NodeKind::Regular => TmpContent::Regular(Vec::new()),
            NodeKind::Fifo | NodeKind::CharDevice | NodeKind::BlockDevice | NodeKind::Socket => {
                TmpContent::Special
            }
            NodeKind::Directory | NodeKind::Symlink => return Err(VfsError::InvalidArg),
        };
        let norm = normalize_path(rel_path);
        let (parent, name) = TmpFsInner::split_parent_name(&norm)?;
        let mut inner = self.inner.lock();
        let parent_ino = inner.resolve_ino(parent, true)?;
        if inner.dir_child(parent_ino, name)?.is_some() {
            return Err(VfsError::AlreadyExists);
        }
        let ino = inner.alloc_inode(kind, mode, rdev, content)?;
        let stat = inner.inodes.get(&ino).ok_or(VfsError::IoError)?.to_stat();
        let parent_node = inner.inodes.get_mut(&parent_ino).ok_or(VfsError::NotFound)?;
        if let TmpContent::Directory(ref mut children) = parent_node.content {
            children.insert(name.to_string(), ino);
        }
        parent_node.touch_mtime_ctime();
        Ok(stat)
    }

    fn statfs(&self) -> Result<VfsStatFs, VfsError> {
        let inner = self.inner.lock();
        let total_blocks = (inner.max_bytes as u64) / BLOCK_SIZE;
        let used_blocks = (inner.used_bytes as u64).div_ceil(BLOCK_SIZE);
        let free_blocks = total_blocks.saturating_sub(used_blocks);
        let files = inner.max_inodes as u64;
        let ffree = files.saturating_sub(inner.inodes.len() as u64);
        Ok(VfsStatFs {
            fs_type: TMPFS_MAGIC,
            // `BLOCK_SIZE` is 4096, well within `i64::MAX`.
            block_size: BLOCK_SIZE.cast_signed(),
            blocks: total_blocks,
            bfree: free_blocks,
            bavail: free_blocks,
            files,
            ffree,
            // `TMPFS_MAX_NAME_LEN` is 255, well within `i64::MAX`.
            namelen: TMPFS_MAX_NAME_LEN.cast_signed() as i64,
            flags: 0,
        })
    }

    fn mount_opts(&self) -> &'static str {
        "rw,nosuid,nodev"
    }
}
