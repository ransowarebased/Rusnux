//! Attribute changes, boot-only mounts and the VFS operations of an overlay.
use super::*;
use rusnux_linux::vfs::{
    normalize_abs, DirEntry, Filesystem, NodeKind, Stat as VfsStat, VfsError, VfsStatFs,
};
impl<B: BlockDevice, D: BlockDevice> Root<B, D> {
    pub(super) fn check_write(&self, path: &str) -> Result<()> {
        if self.snapshots.contains_key(path) || self.snapshots.contains_key(parent(path)) {
            return Err(Error::ReadOnly);
        }
        Ok(())
    }
    /// Change permission bits or whole-second mtime. Returns the promoted
    /// handle so a caller can keep an existing descriptor attached to it.
    pub fn setattr(&mut self, node: &Node, mode: Option<u32>, mtime: Option<u32>) -> Result<Node> {
        self.check_write(node.path())?;
        if node.path() == "/" || !matches!(node.stat().kind(), DIR | FILE | LINK) {
            return Err(Error::Unsupported);
        }
        if mode.is_some() && node.stat().kind() == LINK {
            return Err(Error::Unsupported);
        }
        if mode.is_none() && mtime.is_none() {
            return Ok(node.clone());
        }
        if matches!(node.obj, Object::Lower(_))
            && self.lookup(node.path(), false)?.stat().ino != node.stat().ino
        {
            return Err(Error::Missing);
        }
        let promoted = self.promote(node.clone(), false)?;
        let Object::Upper(n) = &promoted.obj else {
            return Err(Error::Invalid);
        };
        {
            let mut guard = n.borrow_mut();
            if let Some(bits) = mode {
                guard.stat.mode = guard.stat.kind() | (bits & 0o7777)
            }
            if let Some(sec) = mtime {
                guard.stat.mtime = sec
            }
        }
        self.dirty = true;
        Ok(promoted)
    }

    /// Cover an existing directory with a read-only tree for this boot only.
    /// Supply parents before children. Paths are relative to the mount point.
    /// Entries are never included in checkpoints.
    pub fn mount_snapshot(&mut self, at: &str, entries: &[(&str, u32, &[u8])]) -> Result<()> {
        let mount = self.lookup(at, true)?;
        if mount.stat().kind() != DIR {
            return Err(Error::NotDir);
        }
        if mount.path() == "/" || mount.read_only() {
            return Err(Error::Invalid);
        }
        let base = mount.path();
        if self
            .snapshots
            .keys()
            .any(|p| p.strip_prefix(base).is_some_and(|s| s.starts_with('/')))
        {
            return Err(Error::Exists);
        }
        let mut next = BTreeMap::<String, Rc<Upper>>::new();
        for (relative, mode, data) in
            core::iter::once(("", DIR | 0o555, &[][..])).chain(entries.iter().copied())
        {
            let path = if relative.is_empty() {
                String::from(base)
            } else {
                let mut p = String::from(base);
                for name in relative.split('/') {
                    p = join(&p, name)?
                }
                if !next.get(parent(&p)).is_some_and(|d| d.stat.kind() == DIR) {
                    return Err(Error::NotDir);
                }
                p
            };
            match mode & 0o170000 {
                DIR if data.is_empty() => {}
                FILE if data.len() <= MAX_FILE => {}
                LINK if !data.is_empty() && data.len() <= 4096 && !string(data)?.contains('\0') => {
                }
                _ => return Err(Error::Invalid),
            }
            let stat = Stat {
                ino: SNAPSHOT_START + (self.snapshots.len() + next.len()) as u64,
                mode: mode & !0o222,
                uid: 0,
                gid: 0,
                mtime: self.now,
                size: data.len() as u64,
            };
            let item = Rc::new(Upper {
                stat,
                data: data.to_vec(),
                merge: false,
            });
            if next.insert(path, item).is_some() {
                return Err(Error::Exists);
            }
        }
        self.snapshots.append(&mut next);
        Ok(())
    }
}

const STATFS_BLOCK_SIZE: u64 = 4096;
const ST_RDONLY: i64 = 1;

const S_IFMT: u32 = 0o170_000;
const S_IFIFO: u32 = 0o010_000;
const S_IFCHR: u32 = 0o020_000;
const S_IFBLK: u32 = 0o060_000;
const S_IFSOCK: u32 = 0o140_000;

/// Maps an [`Error`] to the closest [`VfsError`].
pub(crate) fn overlay_to_vfs_error(err: Error) -> VfsError {
    match err {
        Error::Device(_) | Error::Corrupt => VfsError::IoError,
        Error::Unmarked | Error::WrongImage => VfsError::IoError,
        Error::Unsupported => VfsError::NotSupported,
        Error::Missing => VfsError::NotFound,
        Error::NotDir => VfsError::NotADirectory,
        Error::IsDir => VfsError::IsADirectory,
        Error::Invalid => VfsError::InvalidArg,
        Error::Exists => VfsError::AlreadyExists,
        Error::NotEmpty => VfsError::NotEmpty,
        Error::Loop => VfsError::Loop,
        // `VfsError` has no `FileTooBig` variant; `NoSpace` reflects size/entry caps.
        Error::Limit | Error::NoSpace => VfsError::NoSpace,
        Error::CrossDevice => VfsError::CrossDevice,
        Error::ReadOnly => VfsError::ReadOnly,
    }
}

fn convert_kind(mode: u32) -> NodeKind {
    match mode & S_IFMT {
        DIR => NodeKind::Directory,
        FILE => NodeKind::Regular,
        LINK => NodeKind::Symlink,
        S_IFCHR => NodeKind::CharDevice,
        S_IFBLK => NodeKind::BlockDevice,
        S_IFIFO => NodeKind::Fifo,
        S_IFSOCK => NodeKind::Socket,
        _ => NodeKind::Regular,
    }
}

fn convert_stat(st: Stat) -> VfsStat {
    let kind = convert_kind(st.mode);
    let mtime = u64::from(st.mtime);
    VfsStat {
        ino: st.ino,
        kind,
        mode: st.mode & 0o7777,
        nlink: if kind == NodeKind::Directory { 2 } else { 1 },
        uid: st.uid,
        gid: st.gid,
        rdev: 0,
        size: st.size,
        atime_sec: mtime,
        atime_nsec: 0,
        mtime_sec: mtime,
        mtime_nsec: 0,
        ctime_sec: mtime,
        ctime_nsec: 0,
    }
}

fn child_abs(parent_abs: &str, name: &str) -> String {
    let mut out = String::with_capacity(parent_abs.len() + 1 + name.len());
    out.push_str(parent_abs);
    if parent_abs != "/" {
        out.push('/');
    }
    out.push_str(name);
    out
}

impl<B: BlockDevice + Send + Sync, D: BlockDevice + Send + Sync> Filesystem for OverlayFs<B, D> {
    fn fs_type(&self) -> &'static str {
        "overlay"
    }

    fn lookup(&self, rel_path: &str) -> core::result::Result<VfsStat, VfsError> {
        let abs = normalize_abs(rel_path);
        let mut inner = self.inner.lock();
        let node = inner.0.lookup(&abs, true).map_err(overlay_to_vfs_error)?;
        Ok(convert_stat(node.stat()))
    }

    fn llookup(&self, rel_path: &str) -> core::result::Result<VfsStat, VfsError> {
        let abs = normalize_abs(rel_path);
        let mut inner = self.inner.lock();
        let node = inner.0.lookup(&abs, false).map_err(overlay_to_vfs_error)?;
        Ok(convert_stat(node.stat()))
    }

    fn read(
        &self,
        rel_path: &str,
        offset: u64,
        buf: &mut [u8],
    ) -> core::result::Result<usize, VfsError> {
        let abs = normalize_abs(rel_path);
        let mut inner = self.inner.lock();
        let node = inner.0.lookup(&abs, true).map_err(overlay_to_vfs_error)?;
        let Ok(off) = usize::try_from(offset) else {
            return Ok(0);
        };
        inner.0.read(&node, off, buf).map_err(overlay_to_vfs_error)
    }

    fn write(
        &self,
        rel_path: &str,
        offset: u64,
        buf: &[u8],
    ) -> core::result::Result<usize, VfsError> {
        self.writable()?;
        let abs = normalize_abs(rel_path);
        let off = usize::try_from(offset).map_err(|_| VfsError::NoSpace)?;
        let mut inner = self.inner.lock();
        self.refresh_time(&mut inner.0);
        let node = inner
            .0
            .open(
                &abs,
                Open {
                    write: true,
                    ..Open::default()
                },
            )
            .map_err(overlay_to_vfs_error)?;
        inner.0.write(&node, off, buf).map_err(overlay_to_vfs_error)
    }

    fn ioctl(
        &self,
        _rel_path: &str,
        _cmd: u32,
        _arg: usize,
    ) -> core::result::Result<isize, VfsError> {
        Err(VfsError::NotSupported)
    }

    fn readdir(&self, rel_path: &str) -> core::result::Result<Vec<DirEntry>, VfsError> {
        let abs = normalize_abs(rel_path);
        let mut inner = self.inner.lock();
        let dir = inner.0.lookup(&abs, true).map_err(overlay_to_vfs_error)?;
        let names = inner.0.list(&dir).map_err(overlay_to_vfs_error)?;
        let mut out = Vec::with_capacity(names.len());
        for (name, ino) in names {
            let entry_path = child_abs(dir.path(), &name);
            let child = inner
                .0
                .lookup(&entry_path, false)
                .map_err(overlay_to_vfs_error)?;
            out.push(DirEntry {
                ino,
                kind: convert_kind(child.stat().mode),
                name,
            });
        }
        Ok(out)
    }

    fn create(
        &self,
        rel_path: &str,
        mode: u32,
        exclusive: bool,
    ) -> core::result::Result<VfsStat, VfsError> {
        self.writable()?;
        let abs = normalize_abs(rel_path);
        let mut inner = self.inner.lock();
        self.refresh_time(&mut inner.0);
        let node = inner
            .0
            .open(
                &abs,
                Open {
                    write: true,
                    create: Some(mode & 0o7777),
                    exclusive,
                    no_follow: exclusive,
                    ..Open::default()
                },
            )
            .map_err(overlay_to_vfs_error)?;
        Ok(convert_stat(node.stat()))
    }

    fn mkdir(&self, rel_path: &str, mode: u32) -> core::result::Result<VfsStat, VfsError> {
        self.writable()?;
        let abs = normalize_abs(rel_path);
        let mut inner = self.inner.lock();
        self.refresh_time(&mut inner.0);
        inner
            .0
            .mkdir(&abs, mode & 0o7777)
            .map_err(overlay_to_vfs_error)?;
        let node = inner.0.lookup(&abs, false).map_err(overlay_to_vfs_error)?;
        Ok(convert_stat(node.stat()))
    }

    fn unlink(&self, rel_path: &str) -> core::result::Result<(), VfsError> {
        self.writable()?;
        let abs = normalize_abs(rel_path);
        self.inner
            .lock()
            .0
            .unlink(&abs, false)
            .map_err(overlay_to_vfs_error)
    }

    fn rmdir(&self, rel_path: &str) -> core::result::Result<(), VfsError> {
        self.writable()?;
        let abs = normalize_abs(rel_path);
        self.inner
            .lock()
            .0
            .unlink(&abs, true)
            .map_err(overlay_to_vfs_error)
    }

    fn rename(&self, old_rel: &str, new_rel: &str) -> core::result::Result<(), VfsError> {
        self.writable()?;
        let old_abs = normalize_abs(old_rel);
        let new_abs = normalize_abs(new_rel);
        self.inner
            .lock()
            .0
            .rename(&old_abs, &new_abs, false)
            .map_err(overlay_to_vfs_error)
    }

    fn symlink(&self, target: &str, link_rel: &str) -> core::result::Result<VfsStat, VfsError> {
        self.writable()?;
        let link_abs = normalize_abs(link_rel);
        let mut inner = self.inner.lock();
        self.refresh_time(&mut inner.0);
        inner
            .0
            .symlink(&link_abs, target)
            .map_err(overlay_to_vfs_error)?;
        let node = inner
            .0
            .lookup(&link_abs, false)
            .map_err(overlay_to_vfs_error)?;
        Ok(convert_stat(node.stat()))
    }

    fn link(&self, _old_rel: &str, _new_rel: &str) -> core::result::Result<VfsStat, VfsError> {
        self.writable()?;
        Err(VfsError::NotSupported)
    }

    fn readlink(&self, rel_path: &str) -> core::result::Result<String, VfsError> {
        let abs = normalize_abs(rel_path);
        let mut inner = self.inner.lock();
        let node = inner.0.lookup(&abs, false).map_err(overlay_to_vfs_error)?;
        node.target().map_err(overlay_to_vfs_error)
    }

    fn truncate(&self, rel_path: &str, size: u64) -> core::result::Result<(), VfsError> {
        self.writable()?;
        let abs = normalize_abs(rel_path);
        let target_len = usize::try_from(size).map_err(|_| VfsError::NoSpace)?;
        let mut inner = self.inner.lock();
        self.refresh_time(&mut inner.0);
        let node = inner
            .0
            .open(
                &abs,
                Open {
                    write: true,
                    truncate: target_len == 0,
                    ..Open::default()
                },
            )
            .map_err(overlay_to_vfs_error)?;
        if target_len > 0 {
            inner
                .0
                .truncate(&node, target_len)
                .map_err(overlay_to_vfs_error)?;
        }
        Ok(())
    }

    fn chmod(&self, rel_path: &str, mode: u32) -> core::result::Result<(), VfsError> {
        self.writable()?;
        let abs = normalize_abs(rel_path);
        let mut inner = self.inner.lock();
        let node = inner.0.lookup(&abs, true).map_err(overlay_to_vfs_error)?;
        inner
            .0
            .setattr(&node, Some(mode & 0o7777), None)
            .map_err(overlay_to_vfs_error)?;
        Ok(())
    }

    fn chown(
        &self,
        rel_path: &str,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> core::result::Result<(), VfsError> {
        self.writable()?;
        if uid.is_none() && gid.is_none() {
            let abs = normalize_abs(rel_path);
            let mut inner = self.inner.lock();
            inner.0.lookup(&abs, true).map_err(overlay_to_vfs_error)?;
            return Ok(());
        }
        Err(VfsError::NotSupported)
    }

    fn utimes(
        &self,
        rel_path: &str,
        _atime: Option<(u64, u64)>,
        mtime: Option<(u64, u64)>,
    ) -> core::result::Result<(), VfsError> {
        self.writable()?;
        let abs = normalize_abs(rel_path);
        let mut inner = self.inner.lock();
        let node = inner.0.lookup(&abs, true).map_err(overlay_to_vfs_error)?;
        if let Some((sec, _nsec)) = mtime {
            let sec_u32 = u32::try_from(sec).unwrap_or(u32::MAX);
            inner
                .0
                .setattr(&node, None, Some(sec_u32))
                .map_err(overlay_to_vfs_error)?;
        }
        Ok(())
    }

    fn mknod(
        &self,
        _rel_path: &str,
        _kind: NodeKind,
        _mode: u32,
        _rdev: u64,
    ) -> core::result::Result<VfsStat, VfsError> {
        self.writable()?;
        Err(VfsError::NotSupported)
    }

    fn statfs(&self) -> core::result::Result<VfsStatFs, VfsError> {
        let (cap_bytes, used_bytes, max_items, used_items) = self.inner.lock().0.usage();
        let blocks = cap_bytes as u64 / STATFS_BLOCK_SIZE;
        let free_blocks = cap_bytes.saturating_sub(used_bytes) as u64 / STATFS_BLOCK_SIZE;
        let files = max_items as u64;
        let ffree = max_items.saturating_sub(used_items) as u64;
        Ok(VfsStatFs {
            fs_type: OVERLAYFS_SUPER_MAGIC,
            block_size: STATFS_BLOCK_SIZE as i64,
            blocks,
            bfree: free_blocks,
            bavail: free_blocks,
            files,
            ffree,
            namelen: 255,
            flags: if self.read_only { ST_RDONLY } else { 0 },
        })
    }

    fn is_read_only(&self) -> bool {
        self.read_only
    }

    fn mount_opts(&self) -> &'static str {
        if self.read_only {
            "ro"
        } else {
            "rw"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::boxed::Box;
    use alloc::sync::Arc;
    use alloc::vec;
    use core::result::Result;
    use rusnux_block::StorageError;

    struct MemOptical(Vec<u8>);

    impl BlockDevice for MemOptical {
        fn block_size(&self) -> usize {
            2048
        }
        fn block_count(&self) -> u64 {
            self.0.len() as u64 / 2048
        }
        fn read_blocks(&mut self, lba: u64, out: &mut [u8]) -> Result<(), StorageError> {
            let at = lba as usize * 2048;
            out.copy_from_slice(&self.0[at..at + out.len()]);
            Ok(())
        }
        fn write_blocks(&mut self, _: u64, _: &[u8]) -> Result<(), StorageError> {
            panic!("attempted write to read-only optical media");
        }
    }

    #[derive(Clone)]
    struct MemSave(Arc<IrqSafeSpinLock<Vec<u8>>>);

    impl MemSave {
        fn new() -> Self {
            let mut data = vec![0u8; SAVE_SECTORS as usize * 512];
            data[..16].copy_from_slice(SAVE_MAGIC);
            Self(Arc::new(IrqSafeSpinLock::new(data)))
        }
    }

    impl BlockDevice for MemSave {
        fn block_size(&self) -> usize {
            512
        }
        fn block_count(&self) -> u64 {
            SAVE_SECTORS
        }
        fn read_blocks(&mut self, lba: u64, out: &mut [u8]) -> Result<(), StorageError> {
            let at = lba as usize * 512;
            let guard = self.0.lock();
            out.copy_from_slice(&guard[at..at + out.len()]);
            Ok(())
        }
        fn write_blocks(&mut self, lba: u64, data: &[u8]) -> Result<(), StorageError> {
            let at = lba as usize * 512;
            let mut guard = self.0.lock();
            guard[at..at + data.len()].copy_from_slice(data);
            Ok(())
        }
        fn flush(&mut self) -> Result<(), StorageError> {
            Ok(())
        }
    }

    fn put16(buf: &mut [u8], pos: usize, n: u16) {
        buf[pos..pos + 2].copy_from_slice(&n.to_le_bytes());
    }

    fn put32(buf: &mut [u8], pos: usize, n: u32) {
        buf[pos..pos + 4].copy_from_slice(&n.to_le_bytes());
    }

    /// Minimal two-layer uncompressed SquashFS image containing `/base`.
    fn make_optical() -> (MemOptical, [Extent; 2]) {
        let mut image = vec![0u8; 24 * 2048];
        for (i, content) in [b"first", b"other"].iter().enumerate() {
            let sector = 18 + 2 * i as u32;
            let sb = &mut image[sector as usize * 2048..][..4096];
            sb[..4].copy_from_slice(b"hsqs");
            for (pos, value) in [
                (4, 2),
                (8, sector),
                (12, 4096),
                (40, 238),
                (48, 230),
                (64, 128),
                (72, 198),
            ] {
                put32(sb, pos, value);
            }
            for (pos, value) in [(20, 6), (22, 12), (26, 1), (28, 4)] {
                put16(sb, pos, value);
            }
            sb[96..101].copy_from_slice(*content);
            put16(sb, 128, 0x8044);
            let root = &mut sb[130..162];
            put16(root, 0, 1);
            put16(root, 2, 0o755);
            put32(root, 12, 1);
            put16(root, 24, 27);
            let file = &mut sb[162..198];
            put16(file, 0, 2);
            put16(file, 2, 0o644);
            put32(file, 12, 2);
            put32(file, 16, 96);
            put32(file, 20, u32::MAX);
            put32(file, 28, 5);
            put32(file, 32, 0x1000005);
            put16(sb, 198, 0x8018);
            put32(sb, 208, 1);
            put16(sb, 212, 32);
            put16(sb, 214, 1);
            put16(sb, 216, 2);
            put16(sb, 218, 3);
            sb[220..224].copy_from_slice(b"base");
            put16(sb, 224, 0x8004);
            put32(sb, 226, 42);
            put32(sb, 230, 224);
        }
        let extents = [
            Extent {
                base: 18 * 2048,
                len: 4096,
            },
            Extent {
                base: 20 * 2048,
                len: 4096,
            },
        ];
        (MemOptical(image), extents)
    }

    fn mount_fs(save: MemSave) -> OverlayFs<MemOptical, MemSave> {
        let (optical, extents) = make_optical();
        let media = Media::open(optical).unwrap();
        OverlayFs::mount(media, &extents, save).unwrap()
    }

    #[test]
    fn overlay_vfs_lookup_read_write_copy_up_and_persist() {
        fn fixed_clock() -> u32 {
            1_700_000_000
        }
        let save = MemSave::new();
        let fs = mount_fs(save.clone()).with_clock(fixed_clock);
        assert_eq!(fs.fs_type(), "overlay");
        assert_eq!(fs.generation(), 0);

        let root_st = fs.lookup("").unwrap();
        assert_eq!(root_st.kind, NodeKind::Directory);
        assert_eq!(root_st.mode, 0o755);

        let base_st = fs.lookup("base").unwrap();
        assert_eq!(base_st.kind, NodeKind::Regular);
        assert_eq!(base_st.mode, 0o644);
        assert_eq!(base_st.uid, 42);
        assert_eq!(base_st.size, 5);

        let mut buf = [0u8; 32];
        assert_eq!(fs.read("base", 0, &mut buf).unwrap(), 5);
        assert_eq!(&buf[..5], b"first");
        assert_eq!(fs.read("base", 100, &mut buf).unwrap(), 0);

        // Copy-up write on lower-layer file.
        assert_eq!(fs.write("base", 5, b"-saved").unwrap(), 6);
        assert_eq!(fs.read("base", 0, &mut buf).unwrap(), 11);
        assert_eq!(&buf[..11], b"first-saved");
        assert_eq!(fs.lookup("base").unwrap().mtime_sec, 1_700_000_000);

        // Metadata changes: chmod + utimes.
        fs.chmod("base", 0o600).unwrap();
        assert_eq!(fs.lookup("base").unwrap().mode, 0o600);
        fs.utimes("base", None, Some((1_700_000_123, 0))).unwrap();
        assert_eq!(fs.lookup("base").unwrap().mtime_sec, 1_700_000_123);
        assert_eq!(
            fs.chown("base", Some(10), None),
            Err(VfsError::NotSupported)
        );
        assert_eq!(fs.chown("base", None, None), Ok(()));

        // Checkpoint and remount.
        fs.sync().unwrap();
        assert_eq!(fs.generation(), 1);
        drop(fs);

        let fs = mount_fs(save);
        assert_eq!(fs.generation(), 1);
        assert_eq!(fs.lookup("base").unwrap().mode, 0o600);
        assert_eq!(fs.lookup("base").unwrap().mtime_sec, 1_700_000_123);
        assert_eq!(fs.read("base", 0, &mut buf).unwrap(), 11);
        assert_eq!(&buf[..11], b"first-saved");
    }

    #[test]
    fn overlay_vfs_namespace_ops_and_statfs() {
        let fs = mount_fs(MemSave::new());
        let dir_st = fs.mkdir("work", 0o750).unwrap();
        assert_eq!(dir_st.kind, NodeKind::Directory);
        assert_eq!(dir_st.mode, 0o750);

        fs.create("work/item", 0o640, true).unwrap();
        assert_eq!(
            fs.create("work/item", 0o640, true),
            Err(VfsError::AlreadyExists)
        );
        fs.write("work/item", 0, b"abcdef").unwrap();
        fs.truncate("work/item", 3).unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(fs.read("work/item", 0, &mut buf).unwrap(), 3);
        assert_eq!(&buf[..3], b"abc");

        fs.rename("work/item", "work/renamed").unwrap();
        assert_eq!(fs.lookup("work/item"), Err(VfsError::NotFound));

        let link_st = fs.symlink("renamed", "work/link").unwrap();
        assert_eq!(link_st.kind, NodeKind::Symlink);
        assert_eq!(fs.llookup("work/link").unwrap().kind, NodeKind::Symlink);
        assert_eq!(fs.lookup("work/link").unwrap().kind, NodeKind::Regular);
        assert_eq!(fs.readlink("work/link").unwrap(), "renamed");
        assert_eq!(fs.readlink("work/renamed"), Err(VfsError::InvalidArg));

        let entries = fs.readdir("work").unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "link");
        assert_eq!(entries[0].kind, NodeKind::Symlink);
        assert_eq!(entries[1].name, "renamed");
        assert_eq!(entries[1].kind, NodeKind::Regular);

        assert_eq!(fs.rmdir("work"), Err(VfsError::NotEmpty));
        fs.unlink("work/link").unwrap();
        fs.unlink("work/renamed").unwrap();
        fs.rmdir("work").unwrap();
        assert_eq!(fs.lookup("work"), Err(VfsError::NotFound));

        // Whiteout hides lower file.
        fs.unlink("base").unwrap();
        assert_eq!(fs.lookup("base"), Err(VfsError::NotFound));
        assert!(fs.readdir("").unwrap().is_empty());

        let sf = fs.statfs().unwrap();
        assert_eq!(sf.fs_type, OVERLAYFS_SUPER_MAGIC);
        assert!(sf.blocks > 0);
        assert!(sf.bfree <= sf.blocks);
        assert!(sf.files > 0);
        assert_eq!(sf.flags, 0);
    }

    #[test]
    fn overlay_vfs_snapshot_and_read_only_mount() {
        let fs = mount_fs(MemSave::new());
        fs.mkdir("ro", 0o555).unwrap();
        fs.mount_snapshot("ro", &[("info", FILE | 0o444, b"boot")])
            .unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(fs.read("ro/info", 0, &mut buf).unwrap(), 4);
        assert_eq!(&buf[..4], b"boot");
        assert_eq!(fs.write("ro/info", 0, b"nope"), Err(VfsError::ReadOnly));
        assert_eq!(fs.unlink("ro/info"), Err(VfsError::ReadOnly));

        let ro_fs = mount_fs(MemSave::new()).with_read_only(true);
        assert!(ro_fs.is_read_only());
        assert_eq!(ro_fs.mount_opts(), "ro");
        assert_eq!(ro_fs.write("base", 0, b"x"), Err(VfsError::ReadOnly));
        assert_eq!(ro_fs.mkdir("x", 0o755), Err(VfsError::ReadOnly));
        assert_eq!(ro_fs.statfs().unwrap().flags, ST_RDONLY);
    }

    #[test]
    fn overlay_vfs_mounts_in_vfs_table() {
        let mut vfs = rusnux_fs::vfs::Vfs::new();
        let fs = mount_fs(MemSave::new());
        vfs.mount("/", Box::new(fs)).unwrap();
        assert_eq!(vfs.read_all("/base").unwrap(), b"first");
        vfs.create("/hello", 0o644, true).unwrap();
        vfs.write("/hello", 0, b"world").unwrap();
        assert_eq!(vfs.read_all("/hello").unwrap(), b"world");
    }

    #[test]
    fn error_mapping_covers_all_variants() {
        assert_eq!(
            overlay_to_vfs_error(Error::Device(StorageError::Timeout)),
            VfsError::IoError
        );
        assert_eq!(overlay_to_vfs_error(Error::Corrupt), VfsError::IoError);
        assert_eq!(overlay_to_vfs_error(Error::Unmarked), VfsError::IoError);
        assert_eq!(overlay_to_vfs_error(Error::WrongImage), VfsError::IoError);
        assert_eq!(
            overlay_to_vfs_error(Error::Unsupported),
            VfsError::NotSupported
        );
        assert_eq!(overlay_to_vfs_error(Error::Missing), VfsError::NotFound);
        assert_eq!(overlay_to_vfs_error(Error::NotDir), VfsError::NotADirectory);
        assert_eq!(overlay_to_vfs_error(Error::IsDir), VfsError::IsADirectory);
        assert_eq!(overlay_to_vfs_error(Error::Invalid), VfsError::InvalidArg);
        assert_eq!(overlay_to_vfs_error(Error::Exists), VfsError::AlreadyExists);
        assert_eq!(overlay_to_vfs_error(Error::NotEmpty), VfsError::NotEmpty);
        assert_eq!(overlay_to_vfs_error(Error::Loop), VfsError::Loop);
        assert_eq!(overlay_to_vfs_error(Error::Limit), VfsError::NoSpace);
        assert_eq!(overlay_to_vfs_error(Error::NoSpace), VfsError::NoSpace);
        assert_eq!(
            overlay_to_vfs_error(Error::CrossDevice),
            VfsError::CrossDevice
        );
        assert_eq!(overlay_to_vfs_error(Error::ReadOnly), VfsError::ReadOnly);
    }
}
