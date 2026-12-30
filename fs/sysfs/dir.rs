//! `sysfs`: the kernel object tree mounted at `/sys`.
//!
//! One tree exists for the whole system and every mount shows it. The kernel
//! populates it (see the driver core); userspace can read it, follow its links
//! and write the attributes that accept input, but cannot create or remove
//! entries.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;

use rusnux_arch_aarch64::IrqSafeSpinLock;

use super::{read_slice_at, DirEntry, Filesystem, NodeKind, Stat, VfsError, VfsStatFs};
use rusnux_of::fdt::FdtNode;

const SYSFS_MAGIC: i64 = 0x6265_6572;
const ROOT_INO: u64 = 1;
/// Size reported for text attributes, as on Linux (one page).
const ATTR_SIZE: u64 = 4096;
/// Inode numbers of device tree properties: `flag | node << 16 | index`.
const PROP_INO: u64 = 1 << 48;

type Show = Arc<dyn Fn() -> Vec<u8> + Send + Sync>;
type Store = Arc<dyn Fn(&[u8]) -> Result<(), VfsError> + Send + Sync>;

#[derive(Clone)]
enum Content {
    Dir {
        children: BTreeMap<String, u64>,
        /// Device tree node whose properties appear as files here. They are
        /// read from the firmware blob on demand instead of being copied.
        props: Option<FdtNode<'static>>,
    },
    Link(String),
    Attr {
        show: Show,
        store: Option<Store>,
    },
    Blob(&'static [u8]),
}

struct Node {
    mode: u32,
    content: Content,
}

impl Node {
    fn dir() -> Self {
        Self {
            mode: 0o755,
            content: Content::Dir {
                children: BTreeMap::new(),
                props: None,
            },
        }
    }
}

/// A resolved path: either a tree node or a device tree property.
enum Entry<'a> {
    Node(u64, &'a Node),
    Prop(u64, &'static [u8]),
}

impl Entry<'_> {
    fn stat(&self) -> Stat {
        match self {
            Self::Prop(ino, value) => {
                Stat::new(*ino, NodeKind::Regular, 0o444, 0, value.len() as u64)
            }
            Self::Node(ino, node) => {
                let (kind, size) = match &node.content {
                    Content::Dir { .. } => (NodeKind::Directory, 0),
                    Content::Link(target) => (NodeKind::Symlink, target.len() as u64),
                    Content::Attr { .. } => (NodeKind::Regular, ATTR_SIZE),
                    Content::Blob(data) => (NodeKind::Regular, data.len() as u64),
                };
                Stat::new(*ino, kind, node.mode, 0, size)
            }
        }
    }
}

struct Tree {
    nodes: BTreeMap<u64, Node>,
    labels: BTreeMap<u64, Vec<u8>>,
    next_ino: u64,
}

impl Tree {
    fn root(&mut self) {
        self.nodes.entry(ROOT_INO).or_insert_with(Node::dir);
    }

    fn entry(&self, path: &str) -> Result<Entry<'_>, VfsError> {
        let mut ino = ROOT_INO;
        let mut node = self.nodes.get(&ino).ok_or(VfsError::NotFound)?;
        let mut parts = path.split('/').filter(|p| !p.is_empty()).peekable();
        while let Some(part) = parts.next() {
            let Content::Dir { children, props } = &node.content else {
                return Err(VfsError::NotADirectory);
            };
            let Some(&child) = children.get(part) else {
                let prop = props.and_then(|dt| {
                    let mut found = None;
                    let mut index = 0;
                    dt.for_each_prop(|p| {
                        if found.is_none() && p.name == part {
                            found = Some((index, p.value));
                        }
                        index += 1;
                    });
                    found
                });
                return match prop {
                    Some((index, value)) if parts.peek().is_none() => {
                        Ok(Entry::Prop(PROP_INO | ino << 16 | index, value))
                    }
                    _ => Err(VfsError::NotFound),
                };
            };
            ino = child;
            node = self.nodes.get(&ino).ok_or(VfsError::NotFound)?;
        }
        Ok(Entry::Node(ino, node))
    }

    fn child(&self, dir: u64, name: &str) -> Option<u64> {
        match &self.nodes.get(&dir)?.content {
            Content::Dir { children, .. } => children.get(name).copied(),
            _ => None,
        }
    }

    /// Adds `node` as `name` inside the directory `dir`.
    fn insert(&mut self, dir: u64, name: &str, node: Node) -> Result<u64, VfsError> {
        let ino = self.next_ino;
        match &mut self.nodes.get_mut(&dir).ok_or(VfsError::NotFound)?.content {
            Content::Dir { children, .. } => {
                if children.contains_key(name) {
                    return Err(VfsError::AlreadyExists);
                }
                children.insert(name.to_string(), ino);
            }
            _ => return Err(VfsError::NotADirectory),
        }
        self.next_ino += 1;
        self.nodes.insert(ino, node);
        Ok(ino)
    }

    fn dir_all(&mut self, path: &str) -> Result<u64, VfsError> {
        self.root();
        let mut ino = ROOT_INO;
        for part in path.split('/').filter(|p| !p.is_empty()) {
            ino = match self.child(ino, part) {
                Some(child) => child,
                None => self.insert(ino, part, Node::dir())?,
            };
        }
        match self.nodes.get(&ino).map(|n| &n.content) {
            Some(Content::Dir { .. }) => Ok(ino),
            _ => Err(VfsError::NotADirectory),
        }
    }

    fn add(&mut self, path: &str, node: Node) -> Result<(), VfsError> {
        let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
        let dir = self.dir_all(parent)?;
        self.insert(dir, name, node).map(|_| ())
    }

    fn free(&mut self, ino: u64) {
        if let Some(Node {
            content: Content::Dir { children, .. },
            ..
        }) = self.nodes.remove(&ino)
        {
            for child in children.into_values() {
                self.free(child);
            }
        }
        self.labels.remove(&ino);
    }

    fn remove(&mut self, path: &str) {
        let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
        let Ok(Entry::Node(dir, _)) = self.entry(parent) else {
            return;
        };
        let removed = match self.nodes.get_mut(&dir).map(|n| &mut n.content) {
            Some(Content::Dir { children, .. }) => children.remove(name),
            _ => None,
        };
        if let Some(ino) = removed {
            self.free(ino);
        }
    }
}

static TREE: IrqSafeSpinLock<Tree> = IrqSafeSpinLock::new(Tree {
    nodes: BTreeMap::new(),
    labels: BTreeMap::new(),
    next_ino: ROOT_INO + 1,
});

/// Creates the directory `path` and any missing parent.
pub fn create_dir_all(path: &str) -> Result<(), VfsError> {
    TREE.lock().dir_all(path).map(|_| ())
}

fn add_attr(path: &str, mode: u32, show: Show, store: Option<Store>) -> Result<(), VfsError> {
    TREE.lock().add(
        path,
        Node {
            mode,
            content: Content::Attr { show, store },
        },
    )
}

/// Adds a read-only attribute with a fixed value.
pub fn create_attr(path: &str, value: &str) -> Result<(), VfsError> {
    let value = value.to_string();
    create_attr_ro(path, move || value.clone().into_bytes())
}

/// Adds a read-only attribute rendered on every read.
pub fn create_attr_ro(
    path: &str,
    show: impl Fn() -> Vec<u8> + Send + Sync + 'static,
) -> Result<(), VfsError> {
    add_attr(path, 0o444, Arc::new(show), None)
}

/// Adds an attribute userspace may write. Each `write` is one `store` call.
pub fn create_attr_rw(
    path: &str,
    mode: u32,
    show: impl Fn() -> Vec<u8> + Send + Sync + 'static,
    store: impl Fn(&[u8]) -> Result<(), VfsError> + Send + Sync + 'static,
) -> Result<(), VfsError> {
    add_attr(path, mode, Arc::new(show), Some(Arc::new(store)))
}

/// Adds a binary file backed by memory that lives for the whole boot.
pub fn create_blob(path: &str, mode: u32, data: &'static [u8]) -> Result<(), VfsError> {
    TREE.lock().add(
        path,
        Node {
            mode,
            content: Content::Blob(data),
        },
    )
}

/// Creates the directory `path` showing the properties of `dt` as files.
pub fn create_dt_dir(path: &str, dt: FdtNode<'static>) -> Result<(), VfsError> {
    let mut tree = TREE.lock();
    let ino = tree.dir_all(path)?;
    if let Some(Node {
        content: Content::Dir { props, .. },
        ..
    }) = tree.nodes.get_mut(&ino)
    {
        *props = Some(dt);
    }
    Ok(())
}

/// Relative path from the directory holding `link` to `target`.
fn relative(link: &str, target: &str) -> String {
    let dirs: Vec<&str> = link.split('/').collect();
    let dirs = &dirs[..dirs.len().saturating_sub(1)];
    let parts: Vec<&str> = target.split('/').collect();
    let common = dirs
        .iter()
        .zip(&parts)
        .take_while(|(a, b)| a == b)
        .count()
        .min(parts.len().saturating_sub(1));
    let mut out: Vec<&str> = alloc::vec![".."; dirs.len() - common];
    out.extend_from_slice(&parts[common..]);
    out.join("/")
}

/// Creates a symbolic link at `path` to `target`, both relative to `/sys`.
pub fn create_link(path: &str, target: &str) -> Result<(), VfsError> {
    TREE.lock().add(
        path,
        Node {
            mode: 0o777,
            content: Content::Link(relative(path, target)),
        },
    )
}

/// Removes `path` and everything below it.
pub fn remove(path: &str) {
    TREE.lock().remove(path);
}

/// Removes the link at `path` only if it still points to `target`.
pub fn remove_link_to(path: &str, target: &str) {
    let mut tree = TREE.lock();
    let points_there = matches!(
        tree.entry(path),
        Ok(Entry::Node(_, Node { content: Content::Link(to), .. })) if *to == relative(path, target)
    );
    if points_there {
        tree.remove(path);
    }
}

/// Callbacks supplied by the driver core (`drivers/base`) to break the
/// dependency cycle between `sysfs` and device registration.
#[derive(Clone, Copy)]
struct DeviceHooks {
    driver_init: fn(),
    sync_cpus: fn(),
}

static DEVICE_HOOKS: IrqSafeSpinLock<Option<DeviceHooks>> = IrqSafeSpinLock::new(None);

/// Registers the driver core hooks invoked lazily by [`SysFs`].
pub fn register_device_hooks(driver_init: fn(), sync_cpus: fn()) {
    *DEVICE_HOOKS.lock() = Some(DeviceHooks {
        driver_init,
        sync_cpus,
    });
}

/// Handle to the system `sysfs` tree.
#[derive(Default)]
pub struct SysFs;

impl SysFs {
    /// Returns a mountable handle, registering the generic devices first.
    pub fn new() -> Self {
        let hook = DEVICE_HOOKS.lock().map(|h| h.driver_init);
        if let Some(driver_init) = hook {
            driver_init();
        }
        Self
    }

    /// Publishes devices discovered lazily (processors brought up after boot).
    fn sync(path: &str) {
        if path.starts_with("devices/system/cpu") || path.starts_with("bus/cpu") {
            let hook = DEVICE_HOOKS.lock().map(|h| h.sync_cpus);
            if let Some(sync_cpus) = hook {
                sync_cpus();
            }
        }
    }

    fn stat_of(path: &str) -> Result<Stat, VfsError> {
        Self::sync(path);
        Ok(TREE.lock().entry(path)?.stat())
    }
}

impl Filesystem for SysFs {
    fn fs_type(&self) -> &'static str {
        "sysfs"
    }

    fn mount_opts(&self) -> &'static str {
        "rw,nosuid,nodev,noexec,relatime"
    }

    fn lookup(&self, path: &str) -> Result<Stat, VfsError> {
        Self::stat_of(path)
    }

    fn security_label(&self, ino: u64) -> Result<Option<Vec<u8>>, VfsError> {
        Ok(TREE.lock().labels.get(&ino).cloned())
    }

    fn set_security_label(&self, ino: u64, label: Vec<u8>) -> Result<(), VfsError> {
        TREE.lock().labels.insert(ino, label);
        Ok(())
    }

    fn read(&self, path: &str, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        Self::sync(path);
        let show = {
            let tree = TREE.lock();
            match tree.entry(path)? {
                Entry::Prop(_, value) => return Ok(read_slice_at(value, offset, buf)),
                Entry::Node(_, node) => match &node.content {
                    Content::Attr { show, .. } => show.clone(),
                    Content::Blob(data) => return Ok(read_slice_at(data, offset, buf)),
                    Content::Dir { .. } => return Err(VfsError::IsADirectory),
                    Content::Link(_) => return Err(VfsError::InvalidArg),
                },
            }
        };
        // Rendered outside the tree lock: callbacks may look at the tree.
        Ok(read_slice_at(&show(), offset, buf))
    }

    fn write(&self, path: &str, _offset: u64, buf: &[u8]) -> Result<usize, VfsError> {
        let store = {
            let tree = TREE.lock();
            match tree.entry(path)? {
                Entry::Node(_, node) => match &node.content {
                    Content::Attr { store, .. } => store.clone(),
                    Content::Dir { .. } => return Err(VfsError::IsADirectory),
                    _ => None,
                },
                Entry::Prop(..) => None,
            }
        };
        store.ok_or(VfsError::PermissionDenied)?(buf)?;
        Ok(buf.len())
    }

    // Shells open attributes with `O_TRUNC`; the value is replaced by `write`.
    fn truncate(&self, path: &str, _size: u64) -> Result<(), VfsError> {
        Self::stat_of(path).map(|_| ())
    }

    fn ioctl(&self, _path: &str, _cmd: u32, _arg: usize) -> Result<isize, VfsError> {
        Err(VfsError::NotSupported)
    }

    fn readlink(&self, path: &str) -> Result<String, VfsError> {
        let tree = TREE.lock();
        match tree.entry(path)? {
            Entry::Node(
                _,
                Node {
                    content: Content::Link(target),
                    ..
                },
            ) => Ok(target.clone()),
            _ => Err(VfsError::InvalidArg),
        }
    }

    fn readdir(&self, path: &str) -> Result<Vec<DirEntry>, VfsError> {
        Self::sync(path);
        let tree = TREE.lock();
        let Entry::Node(ino, node) = tree.entry(path)? else {
            return Err(VfsError::NotADirectory);
        };
        let Content::Dir { children, props } = &node.content else {
            return Err(VfsError::NotADirectory);
        };
        let mut out = Vec::new();
        for (name, &child) in children {
            if let Some(node) = tree.nodes.get(&child) {
                let st = Entry::Node(child, node).stat();
                out.push(DirEntry {
                    ino: st.ino,
                    kind: st.kind,
                    name: name.clone(),
                });
            }
        }
        if let Some(dt) = props {
            let mut index = 0;
            dt.for_each_prop(|p| {
                if !children.contains_key(p.name) {
                    out.push(DirEntry {
                        ino: PROP_INO | ino << 16 | index,
                        kind: NodeKind::Regular,
                        name: p.name.to_string(),
                    });
                }
                index += 1;
            });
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
}
