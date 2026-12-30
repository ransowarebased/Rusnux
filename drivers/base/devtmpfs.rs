//! `devtmpfs`: the `tmpfs` instance in which the kernel creates device nodes.
//!
//! It is a normal writable filesystem, so userspace (`init`, `ueventd`, `mdev`)
//! may rename, `chmod`, `chown`, link or remove anything in it. The driver core
//! only adds a node when a device appears and removes it when the device goes
//! away, leaving alone whatever userspace replaced.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use rusnux_arch_aarch64::IrqSafeSpinLock;

use rusnux_char::mem;
use rusnux_fs::vfs::char_dev::CharNode;
use rusnux_fs::vfs::{DirEntry, Filesystem, NodeKind, Stat, TmpFs, VfsError, VfsStatFs};

static SYSTEM: IrqSafeSpinLock<Option<Arc<TmpFs>>> = IrqSafeSpinLock::new(None);

/// Handle to a `devtmpfs` superblock.
pub struct DevTmpFs {
    tree: Arc<TmpFs>,
}

fn new_superblock() -> Arc<TmpFs> {
    let fs = Arc::new(TmpFs::with_root_mode(0o755));
    for (name, target) in mem::CORE_DEV_LINKS {
        // A fresh filesystem cannot already hold these names.
        let _ = fs.symlink(target, name);
    }
    fs
}

impl DevTmpFs {
    /// The system instance shared by every `devtmpfs` mount. The driver core
    /// publishes hot-plugged devices here.
    pub fn system() -> Self {
        let mut system = SYSTEM.lock();
        Self {
            tree: system.get_or_insert_with(new_superblock).clone(),
        }
    }

    /// A separate superblock, detached from hotplug. Used by self-tests.
    pub fn private() -> Self {
        crate::driver_init();
        Self {
            tree: new_superblock(),
        }
    }

    /// Creates the device node `name`, including its parent directories.
    pub fn create_node(
        &self,
        name: &str,
        kind: NodeKind,
        mode: u32,
        rdev: u64,
    ) -> Result<(), VfsError> {
        for (end, _) in name.match_indices('/') {
            match self.tree.mkdir(&name[..end], 0o755) {
                Ok(_) | Err(VfsError::AlreadyExists) => {}
                Err(e) => return Err(e),
            }
        }
        self.tree.mknod(name, kind, mode, rdev)?;
        Ok(())
    }

    /// Removes the node `name` if it is still the device `(kind, rdev)`, then
    /// prunes the directories it leaves empty.
    pub fn delete_node(&self, name: &str, kind: NodeKind, rdev: u64) {
        match self.tree.llookup(name) {
            Ok(st) if st.kind == kind && st.rdev == rdev => {}
            _ => return,
        }
        if self.tree.unlink(name).is_err() {
            return;
        }
        let mut dir = name;
        while let Some((parent, _)) = dir.rsplit_once('/') {
            if self.tree.rmdir(parent).is_err() {
                break;
            }
            dir = parent;
        }
    }

    fn register_nodes(&self, nodes: &[CharNode]) {
        for node in nodes {
            // Already present on a shared superblock.
            let _ = self.create_node(node.devname, NodeKind::CharDevice, node.mode, node.rdev());
        }
    }

    /// Creates the generic Unix character nodes (`null`, `zero`, `tty`, ...).
    pub fn register_core_nodes(&self) {
        self.register_nodes(mem::CORE_CHAR_NODES);
    }

    /// Creates `binderfs/{binder,hwbinder,vndbinder}` and `ashmem`.
    ///
    /// The legacy `/dev/{binder,hwbinder,vndbinder}` links and all ownership or
    /// mode policy stay in userspace.
    pub fn register_android_ipc_nodes(&self) {
        self.register_nodes(mem::ANDROID_IPC_NODES);
    }
}

impl Filesystem for DevTmpFs {
    fn fs_type(&self) -> &'static str {
        "devtmpfs"
    }
    fn mount_opts(&self) -> &'static str {
        "rw,nosuid,relatime"
    }
    fn security_label(&self, ino: u64) -> Result<Option<Vec<u8>>, VfsError> {
        self.tree.security_label(ino)
    }
    fn set_security_label(&self, ino: u64, label: Vec<u8>) -> Result<(), VfsError> {
        self.tree.set_security_label(ino, label)
    }
    fn lookup(&self, path: &str) -> Result<Stat, VfsError> {
        self.tree.lookup(path)
    }
    fn llookup(&self, path: &str) -> Result<Stat, VfsError> {
        self.tree.llookup(path)
    }
    fn read(&self, path: &str, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        self.tree.read(path, offset, buf)
    }
    fn write(&self, path: &str, offset: u64, buf: &[u8]) -> Result<usize, VfsError> {
        self.tree.write(path, offset, buf)
    }
    fn ioctl(&self, path: &str, cmd: u32, arg: usize) -> Result<isize, VfsError> {
        self.tree.ioctl(path, cmd, arg)
    }
    fn readdir(&self, path: &str) -> Result<Vec<DirEntry>, VfsError> {
        self.tree.readdir(path)
    }
    fn create(&self, path: &str, mode: u32, exclusive: bool) -> Result<Stat, VfsError> {
        self.tree.create(path, mode, exclusive)
    }
    fn mkdir(&self, path: &str, mode: u32) -> Result<Stat, VfsError> {
        self.tree.mkdir(path, mode)
    }
    fn unlink(&self, path: &str) -> Result<(), VfsError> {
        self.tree.unlink(path)
    }
    fn rmdir(&self, path: &str) -> Result<(), VfsError> {
        self.tree.rmdir(path)
    }
    fn rename(&self, old: &str, new: &str) -> Result<(), VfsError> {
        self.tree.rename(old, new)
    }
    fn symlink(&self, target: &str, link: &str) -> Result<Stat, VfsError> {
        self.tree.symlink(target, link)
    }
    fn link(&self, old: &str, new: &str) -> Result<Stat, VfsError> {
        self.tree.link(old, new)
    }
    fn readlink(&self, path: &str) -> Result<String, VfsError> {
        self.tree.readlink(path)
    }
    fn truncate(&self, path: &str, size: u64) -> Result<(), VfsError> {
        self.tree.truncate(path, size)
    }
    fn chmod(&self, path: &str, mode: u32) -> Result<(), VfsError> {
        self.tree.chmod(path, mode)
    }
    fn chown(&self, path: &str, uid: Option<u32>, gid: Option<u32>) -> Result<(), VfsError> {
        self.tree.chown(path, uid, gid)
    }
    fn utimes(
        &self,
        path: &str,
        atime: Option<(u64, u64)>,
        mtime: Option<(u64, u64)>,
    ) -> Result<(), VfsError> {
        self.tree.utimes(path, atime, mtime)
    }
    fn mknod(&self, path: &str, kind: NodeKind, mode: u32, rdev: u64) -> Result<Stat, VfsError> {
        self.tree.mknod(path, kind, mode, rdev)
    }
    fn statfs(&self) -> Result<VfsStatFs, VfsError> {
        self.tree.statfs()
    }
}

/// Boxes a handle to the system instance for mounting.
pub fn system_fs() -> Box<dyn Filesystem> {
    crate::driver_init();
    Box::new(DevTmpFs::system())
}
