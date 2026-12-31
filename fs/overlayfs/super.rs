#![no_std]
//! Read-only SquashFS layers with a persistent copy-on-write root.
//! Paths passed to the overlay are UTF-8. The block layer has no distribution
//! or controller dependencies. In particular the optical device is never written.

extern crate alloc;
use alloc::{
    collections::{BTreeMap, VecDeque},
    rc::Rc,
    string::String,
    vec,
    vec::Vec,
};
use core::cell::RefCell;
use rusnux_arch::IrqSafeSpinLock;
use rusnux_block::{BlockDevice, StorageError};
use rusnux_linux::vfs::{normalize_abs, VfsError};

mod copy_up;
mod dir;
mod file;
mod inode;
mod namei;
mod util;
use rusnux_block::bio::{Extent, Media};
use rusnux_squashfs::{Inode, Reader};
pub use rusnux_squashfs::{Stat, DIR, FILE, LINK};
pub use util::{SAVE_MAGIC, SAVE_SECTORS};
type Result<T> = core::result::Result<T, Error>;

/// Errors shared by mount, lookup, mutation and checkpoint operations.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Error {
    /// Device failure, including a failed flush.
    Device(StorageError),
    /// Truncated or internally inconsistent disk structures.
    Corrupt,
    /// Unsupported format, codec or inode.
    Unsupported,
    /// Directory entry was not found.
    Missing,
    /// A component of the path was not a directory.
    NotDir,
    /// Regular file operation on a directory.
    IsDir,
    /// Malformed name or invalid argument.
    Invalid,
    /// Name already exists.
    Exists,
    /// Directory still has children.
    NotEmpty,
    /// Too many symbolic links.
    Loop,
    /// The configured resource limit was reached.
    Limit,
    /// The save disk is full.
    NoSpace,
    /// The save disk was not initialized for this purpose.
    Unmarked,
    /// The save disk belongs to a different set of lower layers.
    WrongImage,
    /// The operation would need to move a tree across layers.
    CrossDevice,
    /// A transient read-only mount covers this path.
    ReadOnly,
}
impl From<StorageError> for Error {
    fn from(e: StorageError) -> Self {
        match e {
            StorageError::NotFound => Self::Missing,
            StorageError::NotADirectory => Self::NotDir,
            StorageError::UnsupportedVersion => Self::Unsupported,
            StorageError::InvalidPath => Self::Invalid,
            StorageError::CorruptMetadata => Self::Corrupt,
            _ => Self::Device(e),
        }
    }
}

fn field<const N: usize>(b: &[u8], pos: usize) -> Result<[u8; N]> {
    b.get(pos..)
        .and_then(|s| s.get(..N))
        .and_then(|s| s.try_into().ok())
        .ok_or(Error::Corrupt)
}

fn u32le(b: &[u8], pos: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(field(b, pos)?))
}
fn u64le(b: &[u8], pos: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(field(b, pos)?))
}

fn component(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name != "."
        && name != ".."
        && !name.contains(['\0', '/'])
}
fn string(b: &[u8]) -> Result<String> {
    Ok(core::str::from_utf8(b).map_err(|_| Error::Invalid)?.into())
}

use util::{Save, CAP, HEADER, MAX_FILE, MAX_ITEMS};

const SNAPSHOT_START: u64 = 1 << 47;
const UPPER_START: u64 = 1 << 48;
/// Inodes in boot-only mounts are disjoint from the lower and upper ranges.
pub fn is_snapshot(ino: u64) -> bool {
    (SNAPSHOT_START..UPPER_START).contains(&ino)
}
struct Upper {
    stat: Stat,
    data: Vec<u8>,
    merge: bool,
}
#[derive(Clone)]
enum Item {
    Whiteout,
    Upper(Rc<RefCell<Upper>>),
}
impl Item {
    fn len(&self) -> usize {
        match self {
            Self::Whiteout => 0,
            Self::Upper(v) => v.borrow().data.len(),
        }
    }
}

#[derive(Clone)]
enum Object {
    Lower(Inode),
    Upper(Rc<RefCell<Upper>>),
    Snapshot(Rc<Upper>),
}
/// A resolved file or directory. A handle survives removal from the namespace.
#[derive(Clone)]
pub struct Node {
    path: String,
    obj: Object,
}
impl Node {
    /// Canonical path at the time of lookup.
    pub fn path(&self) -> &str {
        &self.path
    }
    /// Current size, permissions and identity.
    pub fn stat(&self) -> Stat {
        match &self.obj {
            Object::Lower(n) => n.stat,
            Object::Upper(n) => n.borrow().stat,
            Object::Snapshot(n) => n.stat,
        }
    }
    /// True for an immutable in-memory mount.
    pub fn read_only(&self) -> bool {
        matches!(self.obj, Object::Snapshot(_))
    }
    /// Read the target of a symlink without following it.
    pub fn target(&self) -> Result<String> {
        match &self.obj {
            Object::Lower(n) => Ok(n.target()?.into()),
            Object::Snapshot(n) if n.stat.kind() == LINK => string(&n.data),
            Object::Upper(n) if n.borrow().stat.kind() == LINK => string(&n.borrow().data),
            _ => Err(Error::Invalid),
        }
    }
}
/// Access intent independent of the syscall numbering and flag layout.
#[derive(Clone, Copy, Default)]
pub struct Open {
    /// Permit changing the file and copy up if needed.
    pub write: bool,
    /// Create a regular file with these permission bits if absent.
    pub create: Option<u32>,
    /// Fail when the final path component is a symbolic link.
    pub no_follow: bool,
    /// Create only if the name is absent, including dangling symlinks.
    pub exclusive: bool,
    /// Discard the old contents on a writable open.
    pub truncate: bool,
    /// Require an existing directory.
    pub directory: bool,
}

/// One mounted, writable root over an ordered list of SFS files in an ISO.
pub struct Root<B, D> {
    lower: Reader<B>,
    upper: BTreeMap<String, Item>,
    snapshots: BTreeMap<String, Rc<Upper>>,
    save: Save<D>,
    dirty: bool,
    next: u64,
    now: u32,
}
fn parent(path: &str) -> &str {
    match path.rsplit_once('/') {
        Some(("", _)) | None => "/",
        Some((p, _)) => p,
    }
}
fn join(dir: &str, leaf: &str) -> Result<String> {
    if !component(leaf) {
        return Err(Error::Invalid);
    }
    let mut path = String::from(dir.trim_end_matches('/'));
    path.push('/');
    path.push_str(leaf);
    if path.len() > 4096 {
        return Err(Error::Limit);
    }
    Ok(path)
}
impl<B: BlockDevice, D: BlockDevice> Root<B, D> {
    /// Mount only the specified extents, highest priority first.
    pub fn mount(media: Media<B>, images: &[Extent], save: D) -> Result<Self> {
        let lower = Reader::open(media, images)?;
        let (save, upper) = Save::mount(save, lower.fingerprint)?;
        let mut next = UPPER_START;
        for item in upper.values() {
            if let Item::Upper(node) = item {
                next = next.max(node.borrow().stat.ino + 1)
            }
        }
        Ok(Self {
            lower,
            upper,
            snapshots: BTreeMap::new(),
            save,
            next,
            dirty: false,
            now: 0,
        })
    }
    /// Supply the wall clock in whole seconds for new writes.
    pub fn set_time(&mut self, now: u32) {
        self.now = now
    }
    /// Current whole-second timestamp supplied by the caller.
    pub fn time(&self) -> u32 {
        self.now
    }
    /// Capacity and usage of a single checkpoint, in bytes and entries.
    pub fn usage(&self) -> (usize, usize, usize, usize) {
        (CAP, self.space(), MAX_ITEMS, self.upper.len())
    }
    /// Current durable generation. Zero indicates a fresh save volume.
    pub fn generation(&self) -> u64 {
        self.save.generation()
    }
    /// Flush a new checkpoint only when the mounted namespace changed.
    pub fn sync(&mut self) -> Result<()> {
        if self.dirty {
            self.save.commit(&self.upper)?;
            self.dirty = false
        }
        Ok(())
    }
}

/// Linux `OVERLAYFS_SUPER_MAGIC` reported by `statfs`.
pub const OVERLAYFS_SUPER_MAGIC: i64 = 0x794c_7630;

struct OverlayInner<B, D>(Root<B, D>);

// SAFETY: All `Rc` and `RefCell` values inside `Root` and its
// internal `Reader` are private to the `Root` instance and
// never escape through its public API. `OverlayFs` never clones or returns a
// `Node` outside the `IrqSafeSpinLock`, and both backing
// block devices `B` and `D` are bounded by `Send`. Every access to `Root` is
// serialized by `IrqSafeSpinLock`.
unsafe impl<B: Send, D: Send> Send for OverlayInner<B, D> {}

/// Thread-safe [`Filesystem`] adapter wrapping a persistent [`Root`].
///
/// [`Filesystem`]: rusnux_linux::vfs::Filesystem
pub struct OverlayFs<B, D> {
    pub(crate) inner: IrqSafeSpinLock<OverlayInner<B, D>>,
    pub(crate) read_only: bool,
    pub(crate) clock: Option<fn() -> u32>,
}

impl<B: BlockDevice + Send, D: BlockDevice + Send> OverlayFs<B, D> {
    /// Wraps an already-mounted [`Root`] as a read-write VFS `Filesystem`.
    pub fn new(root: Root<B, D>) -> Self {
        Self {
            inner: IrqSafeSpinLock::new(OverlayInner(root)),
            read_only: false,
            clock: None,
        }
    }

    /// Mounts ordered SquashFS `images` (highest priority first) over `save`
    /// and wraps the resulting [`Root`] as a VFS `Filesystem`.
    pub fn mount(media: Media<B>, images: &[Extent], save: D) -> Result<Self> {
        Ok(Self::new(Root::mount(media, images, save)?))
    }

    /// Configures whether VFS mutating operations are rejected with [`VfsError::ReadOnly`].
    pub fn with_read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    /// Installs a whole-second wall-clock source consulted before mutations.
    pub fn with_clock(mut self, clock: fn() -> u32) -> Self {
        self.clock = Some(clock);
        self
    }

    pub(crate) fn refresh_time(&self, root: &mut Root<B, D>) {
        if let Some(clock) = self.clock {
            root.set_time(clock());
        }
    }

    /// Sets the whole-second Unix timestamp recorded on subsequent writes.
    pub fn set_time(&self, now: u32) {
        self.inner.lock().0.set_time(now);
    }

    /// Returns the durable checkpoint generation (`0` for a fresh save volume).
    pub fn generation(&self) -> u64 {
        self.inner.lock().0.generation()
    }

    /// Flushes a new checkpoint to the save device if the upper layer is dirty.
    pub fn sync(&self) -> core::result::Result<(), VfsError> {
        self.inner
            .lock()
            .0
            .sync()
            .map_err(inode::overlay_to_vfs_error)
    }

    /// Covers an existing directory with an immutable, boot-only snapshot tree.
    /// Entries are never written to the save device.
    pub fn mount_snapshot(
        &self,
        at: &str,
        entries: &[(&str, u32, &[u8])],
    ) -> core::result::Result<(), VfsError> {
        let abs = normalize_abs(at);
        self.inner
            .lock()
            .0
            .mount_snapshot(&abs, entries)
            .map_err(inode::overlay_to_vfs_error)
    }

    pub(crate) fn writable(&self) -> core::result::Result<(), VfsError> {
        if self.read_only {
            Err(VfsError::ReadOnly)
        } else {
            Ok(())
        }
    }
}
