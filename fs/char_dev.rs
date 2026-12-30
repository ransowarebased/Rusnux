//! Character device number registry (Linux `fs/char_dev.c`).
//!
//! I/O on a character node reaches its driver through `major:minor`, never
//! through the node's name, so a node made by `mknod` on any filesystem behaves
//! like the one `devtmpfs` created.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;

use rusnux_arch::IrqSafeSpinLock;

use crate::vfs::{FileOps, NodeKind, Stat, VfsError};

/// A character node known at build time.
#[derive(Clone, Copy, Debug)]
pub struct CharNode {
    /// Kernel device name (`sysfs` directory name).
    pub name: &'static str,
    /// Path of the node relative to `/dev`.
    pub devname: &'static str,
    /// Class directory under `/sys/class`.
    pub class: &'static str,
    /// Major number.
    pub major: u32,
    /// Minor number.
    pub minor: u32,
    /// Default node permissions.
    pub mode: u32,
}

impl CharNode {
    /// Encoded `dev_t`.
    pub const fn rdev(&self) -> u64 {
        mkdev(self.major, self.minor)
    }
}

static CHRDEVS: IrqSafeSpinLock<BTreeMap<u64, Arc<dyn FileOps>>> =
    IrqSafeSpinLock::new(BTreeMap::new());

pub use rusnux_linux::char_dev::mkdev;

/// Major number of an encoded `dev_t`.
pub const fn major(dev: u64) -> u32 {
    ((dev >> 8) & 0xfff) as u32
}

/// Minor number of an encoded `dev_t`.
pub const fn minor(dev: u64) -> u32 {
    ((dev & 0xff) | ((dev >> 12) & !0xff)) as u32
}

/// Binds `ops` to the character device number `rdev`.
pub fn register_chrdev(rdev: u64, ops: Arc<dyn FileOps>) -> Result<(), VfsError> {
    let mut map = CHRDEVS.lock();
    if map.contains_key(&rdev) {
        return Err(VfsError::AlreadyExists);
    }
    map.insert(rdev, ops);
    Ok(())
}

/// Removes the driver bound to `rdev`.
pub fn unregister_chrdev(rdev: u64) {
    CHRDEVS.lock().remove(&rdev);
}

/// Returns the driver bound to `rdev`, without holding the registry lock.
pub fn chrdev(rdev: u64) -> Option<Arc<dyn FileOps>> {
    CHRDEVS.lock().get(&rdev).cloned()
}

/// Looks up operations for a device node. Other nodes use their filesystem's operations.
pub fn device_ops(stat: &Stat) -> Result<Option<Arc<dyn FileOps>>, VfsError> {
    match stat.kind {
        NodeKind::CharDevice => chrdev(stat.rdev).map(Some).ok_or(VfsError::NoDevice),
        NodeKind::BlockDevice => Err(VfsError::NoDevice),
        _ => Ok(None),
    }
}
