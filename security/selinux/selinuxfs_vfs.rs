//! `/sys/fs/selinux` as seen by syscalls. The node tree and its contents live
//! in the security server; this file adds DAC, MAC and user memory.

use super::hooks::{avc_check, default_sid, mac_active, mac_audit, MacHost, SELINUX};
use super::{
    selinuxfs_is_transaction, selinuxfs_write_permission, SelinuxError, MAX_POLICY_BYTES,
    SECINITSID_SECURITY, SELINUX_MAX_CONTEXT_LEN,
};
use alloc::{boxed::Box, format, string::String, sync::Arc, vec::Vec};
use rusnux_linux::fs::{File, FileOperations};
use rusnux_linux::vfs::{DirEntry, NodeKind};
use rusnux_locking::IrqSafeSpinLock;
use rusnux_uapi::errno::Errno;
use rusnux_uapi::types::{Stat, StatFs};

/// Mount point for `selinuxfs`.
pub const SELINUX_FS_PATH: &str = "/sys/fs/selinux";

/// `statfs.f_type` that libselinux requires of the mount.
pub const SELINUXFS_MAGIC: i64 = 0xf97c_ff8c;

/// Kernel operations required by `selinuxfs`.
pub trait SelinuxFsHost: MacHost {
    /// Calling process effective user ID.
    fn euid(&self) -> u32;
    /// Installs `file` into the calling process descriptor table.
    fn fd_install(&mut self, file: Arc<File<Self>>, fd_flags: i32) -> Result<i32, Errno>;
    /// Validates a user address range for reading or writing.
    fn validate_user_range(&self, addr: usize, len: usize, write: bool) -> Result<(), Errno>;
    /// Copies bytes from user memory into `dst`.
    fn copy_from_user(&self, src: usize, dst: &mut [u8]) -> Result<(), Errno>;
    /// Copies bytes from `src` into user memory.
    fn copy_to_user(&self, dst: usize, src: &[u8]) -> Result<(), Errno>;
    /// Generic `llseek(2)` helper using `size` for `SEEK_END`.
    fn generic_file_llseek(
        &mut self,
        file: &File<Self>,
        offset: isize,
        whence: i32,
        size: impl FnOnce(&mut Self) -> Result<isize, Errno>,
    ) -> Result<usize, Errno>;
}

/// Maps a [`SelinuxError`] to its Linux `errno`.
pub fn selinux_to_errno(err: SelinuxError) -> Errno {
    match err {
        SelinuxError::UnknownNode => Errno::ENOENT,
        SelinuxError::ReadOnlyNode | SelinuxError::WriteOnlyNode | SelinuxError::AccessDenied => {
            Errno::EACCES
        }
        SelinuxError::BufferTooSmall => Errno::ENOSPC,
        SelinuxError::EmptyPolicy
        | SelinuxError::TruncatedPolicy
        | SelinuxError::BadMagic
        | SelinuxError::BadPolicyString
        | SelinuxError::UnsupportedVersion
        | SelinuxError::InvalidValue => Errno::EINVAL,
    }
}

/// Path below the mount point, `""` for the mount point itself.
pub fn selinuxfs_rel(path: &str) -> Option<&str> {
    match path.strip_prefix(SELINUX_FS_PATH)? {
        "" => Some(""),
        rest => rest.strip_prefix('/'),
    }
}

fn node_mode(rel: &str, directory: bool) -> u32 {
    if directory {
        return 0o040_555;
    }
    match rel {
        "load" => 0o100_600,
        "enforce" | "checkreqprot" => 0o100_644,
        "commit_pending_bools" => 0o100_200,
        "null" => 0o100_666,
        _ if selinuxfs_is_transaction(rel) => 0o100_666,
        _ if rel.starts_with("booleans/") => 0o100_644,
        _ => 0o100_444,
    }
}

/// Deterministic inode number for a `selinuxfs` path.
pub fn selinuxfs_ino(rel: &str) -> u64 {
    let hash = rel
        .bytes()
        .fold(0u32, |h, b| h.wrapping_mul(31).wrapping_add(u32::from(b)));
    0x5e00_0000 + u64::from(hash & 0x00ff_ffff)
}

/// `(st_mode, st_size)` of a node, `None` when it does not exist.
pub fn selinuxfs_attr(rel: &str) -> Option<(u32, usize)> {
    let selinux = SELINUX.lock();
    let directory = selinux.node_is_dir(rel)?;
    let size = if directory {
        0
    } else {
        selinux.read_node(rel).map_or(0, |data| data.len())
    };
    Some((node_mode(rel, directory), size))
}

/// `search` down to the node, then `perms` on it, with `genfscon` labels.
fn mac_selinuxfs<C: MacHost>(
    cx: &C,
    rel: &str,
    directory: bool,
    perms: &[&str],
) -> Result<(), Errno> {
    if !mac_active() {
        return Ok(());
    }
    let node = format!("/{rel}");
    let source = cx.current_security().sid;
    if !rel.is_empty() {
        for (index, _) in node.match_indices('/') {
            let dir = &node[..index.max(1)];
            let sid = default_sid(cx, "selinuxfs", dir, "dir");
            avc_check(cx, source, sid, "dir", &["search"], Some(SELINUX_FS_PATH))?;
        }
    }
    let class = if directory { "dir" } else { "file" };
    let sid = default_sid(cx, "selinuxfs", &node, class);
    let path = format!("{SELINUX_FS_PATH}{node}");
    avc_check(cx, source, sid, class, perms, Some(&path))
}

/// Opens a `selinuxfs` node and installs its descriptor.
pub fn open_selinuxfs<C: SelinuxFsHost>(
    cx: &mut C,
    rel: &str,
    read: bool,
    write: bool,
    fd_flags: i32,
    status_flags: i32,
) -> Result<usize, Errno> {
    let directory = SELINUX.lock().node_is_dir(rel).ok_or(Errno::ENOENT)?;
    if directory && write {
        return Err(Errno::EISDIR);
    }
    let mut perms = ["open", "", ""];
    let mut n = 1;
    for (wanted, perm) in [(read, "read"), (write, "write")] {
        if wanted {
            perms[n] = perm;
            n += 1;
        }
    }
    mac_selinuxfs(cx, rel, directory, &perms[..n])?;
    let node = SelinuxNode {
        name: String::from(rel),
        reply: IrqSafeSpinLock::new(Vec::new()),
    };
    let file = Arc::new(File::new(Box::new(node), None, status_flags));
    cx.fd_install(file, fd_flags).map(|fd| fd as usize)
}

/// `stat(2)` of a node path: search permission plus `getattr`.
pub fn stat_selinuxfs<C: MacHost>(cx: &C, rel: &str) -> Result<(u32, usize), Errno> {
    let attr = selinuxfs_attr(rel).ok_or(Errno::ENOENT)?;
    mac_selinuxfs(cx, rel, (attr.0 & 0o170_000) == 0o040_000, &["getattr"])?;
    Ok(attr)
}

/// Bytes behind a descriptor: the reply of its last transaction, or the
/// current value of the node.
pub fn selinuxfs_contents(name: &str, reply: &[u8]) -> Result<Vec<u8>, Errno> {
    if selinuxfs_is_transaction(name) && !reply.is_empty() {
        return Ok(reply.to_vec());
    }
    let selinux = SELINUX.lock();
    if selinux.node_is_dir(name) == Some(true) {
        return Err(Errno::EISDIR);
    }
    selinux.read_node(name).map_err(selinux_to_errno)
}

fn write_selinux_node<C: SelinuxFsHost>(
    cx: &C,
    file: &File<C>,
    node: &SelinuxNode,
    buf: usize,
    count: usize,
) -> Result<usize, Errno> {
    let name = node.name.as_str();
    if name == "null" {
        cx.validate_user_range(buf, count, false)?;
        return Ok(count);
    }
    let perm = selinuxfs_write_permission(name).ok_or(Errno::EACCES)?;
    let transaction = selinuxfs_is_transaction(name);
    if !transaction && cx.euid() != 0 {
        return Err(Errno::EPERM);
    }
    if mac_active() {
        let source = cx.current_security().sid;
        avc_check(cx, source, SECINITSID_SECURITY, "security", &[perm], None)?;
    }
    let limit = if name == "load" {
        MAX_POLICY_BYTES
    } else {
        3 * SELINUX_MAX_CONTEXT_LEN + 64
    };
    if count > limit {
        return Err(Errno::EFBIG);
    }
    if count == 0 {
        return Err(Errno::EINVAL);
    }
    cx.validate_user_range(buf, count, false)?;
    let mut input = Vec::new();
    input.try_reserve_exact(count).map_err(|_| Errno::ENOMEM)?;
    input.resize(count, 0);
    cx.copy_from_user(buf, &mut input)?;
    if !transaction {
        let written = SELINUX
            .lock()
            .write_node(name, &input)
            .map_err(selinux_to_errno)?;
        selinux_status_changed();
        return Ok(written);
    }
    let result = SELINUX.lock().transaction(name, &input);
    // Checks made by the server (`validatetrans`) may leave records.
    mac_audit(cx, None);
    let result = result.map_err(selinux_to_errno)?;
    *node.reply.lock() = result;
    file.set_pos(0);
    Ok(count)
}

/// Report a change of mode, policy or booleans to the log.
fn selinux_status_changed() {
    let status = SELINUX.lock().status();
    rusnux_printk::log_info!(
        "selinux",
        "enforcing={} policyload={} seqno={}",
        status.enforcing,
        status.policyload,
        status.sequence
    );
}

/// An open selinuxfs node.
struct SelinuxNode {
    /// Path below the mount point.
    name: String,
    /// Reply of the last transaction written to it.
    reply: IrqSafeSpinLock<Vec<u8>>,
}

impl SelinuxNode {
    fn contents(&self) -> Result<Vec<u8>, Errno> {
        let reply = self.reply.lock().clone();
        selinuxfs_contents(&self.name, &reply)
    }
}

impl<C: SelinuxFsHost> FileOperations<C> for SelinuxNode {
    fn read(&self, file: &File<C>, cx: &mut C, buf: usize, count: usize) -> Result<usize, Errno> {
        if count == 0 {
            return Ok(0);
        }
        cx.validate_user_range(buf, count, true)?;
        let data = self.contents()?;
        let pos = file.pos() as usize;
        if pos >= data.len() {
            return Ok(0);
        }
        let n = count.min(data.len() - pos);
        cx.copy_to_user(buf, &data[pos..pos + n])?;
        file.advance(n);
        Ok(n)
    }

    fn write(&self, file: &File<C>, cx: &mut C, buf: usize, count: usize) -> Result<usize, Errno> {
        write_selinux_node(cx, file, self, buf, count)
    }

    fn llseek(
        &self,
        file: &File<C>,
        cx: &mut C,
        offset: isize,
        whence: i32,
    ) -> Result<usize, Errno> {
        let size = self.contents().map_or(0, |data| data.len()) as isize;
        cx.generic_file_llseek(file, offset, whence, |_cx| Ok(size))
    }

    /// Directory positions of a node share its byte offset.
    fn iterate_shared(&self, _file: &File<C>, _cx: &mut C) -> Result<Vec<DirEntry>, Errno> {
        Ok(SELINUX
            .lock()
            .list_dir(&self.name)
            .ok_or(Errno::ENOTDIR)?
            .into_iter()
            .map(|(child, directory)| DirEntry {
                ino: selinuxfs_ino(&child),
                kind: if directory {
                    NodeKind::Directory
                } else {
                    NodeKind::Regular
                },
                name: child,
            })
            .collect())
    }

    fn getattr(
        &self,
        _file: &File<C>,
        _cx: &mut C,
        _fd: i32,
        stat: &mut Stat,
    ) -> Result<(), Errno> {
        let (mode, size) = selinuxfs_attr(&self.name).ok_or(Errno::ENOENT)?;
        stat.st_ino = selinuxfs_ino(&self.name);
        stat.st_mode = mode;
        stat.st_size = size as i64;
        Ok(())
    }

    fn super_statfs(&self) -> Option<StatFs> {
        Some(selinuxfs_statfs())
    }
}

/// `statfs(2)` of the mount.
pub fn selinuxfs_statfs() -> StatFs {
    StatFs {
        f_type: SELINUXFS_MAGIC,
        f_bsize: 4096,
        f_blocks: 0,
        f_bfree: 0,
        f_bavail: 0,
        f_files: 0,
        f_ffree: 0,
        f_fsid: [0, 0],
        f_namelen: 255,
        f_frsize: 4096,
        f_flags: 0,
        f_spare: [0; 4],
    }
}
