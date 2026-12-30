//! `/sys/fs/selinux` as seen by syscalls. The node tree and its contents live
//! in the security server; this file adds DAC, MAC and user memory.
use super::file_table::{alloc_file, File};
use super::read_write::generic_file_llseek;
use super::{uaccess, KernelSyscallRuntime, SELINUX_FS_PATH};
use crate::arch::IrqSafeSpinLock;
use crate::fs::FileOperations;
use crate::vfs::{DirEntry, NodeKind};
use alloc::{format, string::String, vec::Vec};
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::{Stat, StatFs};
use rusnux_security::selinux::{
    selinuxfs_is_transaction, selinuxfs_write_permission, SelinuxError, MAX_POLICY_BYTES,
    SECINITSID_SECURITY, SELINUX_MAX_CONTEXT_LEN,
};

/// `statfs.f_type` that libselinux requires of the mount.
pub(super) const SELINUXFS_MAGIC: i64 = 0xf97c_ff8c;

pub(super) fn selinux_to_errno(err: SelinuxError) -> Errno {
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
pub(super) fn selinuxfs_rel(path: &str) -> Option<&str> {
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

pub(super) fn selinuxfs_ino(rel: &str) -> u64 {
    let hash = rel
        .bytes()
        .fold(0u32, |h, b| h.wrapping_mul(31).wrapping_add(u32::from(b)));
    0x5e00_0000 + u64::from(hash & 0x00ff_ffff)
}

impl KernelSyscallRuntime {
    /// `(st_mode, st_size)` of a node, `None` when it does not exist.
    pub(super) fn selinuxfs_attr(&self, rel: &str) -> Option<(u32, usize)> {
        let selinux = crate::selinux_hooks::SELINUX.lock();
        let directory = selinux.node_is_dir(rel)?;
        let size = if directory {
            0
        } else {
            selinux.read_node(rel).map_or(0, |data| data.len())
        };
        Some((node_mode(rel, directory), size))
    }

    /// `search` down to the node, then `perms` on it, with `genfscon` labels.
    fn mac_selinuxfs(&mut self, rel: &str, directory: bool, perms: &[&str]) -> Result<(), Errno> {
        if !self.mac_active() {
            return Ok(());
        }
        let node = format!("/{rel}");
        let source = self.cred.security.sid;
        if !rel.is_empty() {
            for (index, _) in node.match_indices('/') {
                let dir = &node[..index.max(1)];
                let sid = self.default_sid("selinuxfs", dir, "dir");
                self.avc_check(source, sid, "dir", &["search"], Some(SELINUX_FS_PATH))?;
            }
        }
        let class = if directory { "dir" } else { "file" };
        let sid = self.default_sid("selinuxfs", &node, class);
        let path = format!("{SELINUX_FS_PATH}{node}");
        self.avc_check(source, sid, class, perms, Some(&path))
    }

    pub(super) fn open_selinuxfs(
        &mut self,
        rel: &str,
        read: bool,
        write: bool,
        fd_flags: i32,
        status_flags: i32,
    ) -> Result<usize, Errno> {
        let directory = crate::selinux_hooks::SELINUX
            .lock()
            .node_is_dir(rel)
            .ok_or(Errno::ENOENT)?;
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
        self.mac_selinuxfs(rel, directory, &perms[..n])?;
        let node = SelinuxNode {
            name: String::from(rel),
            reply: IrqSafeSpinLock::new(Vec::new()),
        };
        let file = alloc_file(node, None, status_flags);
        self.fd_install(file, fd_flags).map(|fd| fd as usize)
    }

    /// `stat(2)` of a node path: search permission plus `getattr`.
    pub(super) fn stat_selinuxfs(&mut self, rel: &str) -> Result<(u32, usize), Errno> {
        let attr = self.selinuxfs_attr(rel).ok_or(Errno::ENOENT)?;
        self.mac_selinuxfs(rel, (attr.0 & 0o170_000) == 0o040_000, &["getattr"])?;
        Ok(attr)
    }

    /// Bytes behind a descriptor: the reply of its last transaction, or the
    /// current value of the node.
    pub(super) fn selinuxfs_contents(&self, name: &str, reply: &[u8]) -> Result<Vec<u8>, Errno> {
        if selinuxfs_is_transaction(name) && !reply.is_empty() {
            return Ok(reply.to_vec());
        }
        let selinux = crate::selinux_hooks::SELINUX.lock();
        if selinux.node_is_dir(name) == Some(true) {
            return Err(Errno::EISDIR);
        }
        selinux.read_node(name).map_err(selinux_to_errno)
    }

    fn write_selinux_node(
        &mut self,
        file: &File,
        node: &SelinuxNode,
        buf: usize,
        count: usize,
    ) -> Result<usize, Errno> {
        let name = node.name.as_str();
        if name == "null" {
            uaccess::validate_user_range(buf, count, false)?;
            return Ok(count);
        }
        let perm = selinuxfs_write_permission(name).ok_or(Errno::EACCES)?;
        let transaction = selinuxfs_is_transaction(name);
        if !transaction && self.cred.euid != 0 {
            return Err(Errno::EPERM);
        }
        if self.mac_active() {
            let source = self.cred.security.sid;
            self.avc_check(source, SECINITSID_SECURITY, "security", &[perm], None)?;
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
        uaccess::validate_user_range(buf, count, false)?;
        let mut input = Vec::new();
        input.try_reserve_exact(count).map_err(|_| Errno::ENOMEM)?;
        input.resize(count, 0);
        uaccess::copy_from_user(buf, &mut input)?;
        if !transaction {
            let written = crate::selinux_hooks::SELINUX
                .lock()
                .write_node(name, &input)
                .map_err(selinux_to_errno)?;
            self.selinux_status_changed();
            return Ok(written);
        }
        let result = crate::selinux_hooks::SELINUX.lock().transaction(name, &input);
        // Checks made by the server (`validatetrans`) may leave records.
        self.mac_audit(None);
        let result = result.map_err(selinux_to_errno)?;
        *node.reply.lock() = result;
        file.set_pos(0);
        Ok(count)
    }

    /// Report a change of mode, policy or booleans to the log.
    fn selinux_status_changed(&mut self) {
        let status = crate::selinux_hooks::SELINUX.lock().status();
        crate::log_info!(
            "selinux",
            "enforcing={} policyload={} seqno={}",
            status.enforcing,
            status.policyload,
            status.sequence
        );
    }
}

/// An open selinuxfs node.
struct SelinuxNode {
    /// Path below the mount point.
    name: String,
    /// Reply of the last transaction written to it.
    reply: IrqSafeSpinLock<Vec<u8>>,
}

impl SelinuxNode {
    fn contents(&self, rt: &KernelSyscallRuntime) -> Result<Vec<u8>, Errno> {
        let reply = self.reply.lock().clone();
        rt.selinuxfs_contents(&self.name, &reply)
    }
}

impl FileOperations<KernelSyscallRuntime> for SelinuxNode {
    fn read(&self, file: &File, rt: &mut KernelSyscallRuntime, buf: usize, count: usize) -> Result<usize, Errno> {
        if count == 0 {
            return Ok(0);
        }
        uaccess::validate_user_range(buf, count, true)?;
        let data = self.contents(rt)?;
        let pos = file.pos() as usize;
        if pos >= data.len() {
            return Ok(0);
        }
        let n = count.min(data.len() - pos);
        uaccess::copy_to_user(buf, &data[pos..pos + n])?;
        file.advance(n);
        Ok(n)
    }

    fn write(&self, file: &File, rt: &mut KernelSyscallRuntime, buf: usize, count: usize) -> Result<usize, Errno> {
        rt.write_selinux_node(file, self, buf, count)
    }

    fn llseek(&self, file: &File, rt: &mut KernelSyscallRuntime, offset: isize, whence: i32) -> Result<usize, Errno> {
        let size = self.contents(rt).map_or(0, |data| data.len()) as isize;
        generic_file_llseek(file, offset, whence, || Ok(size))
    }

    /// Directory positions of a node share its byte offset.
    fn iterate_shared(&self, _file: &File, _rt: &mut KernelSyscallRuntime) -> Result<Vec<DirEntry>, Errno> {
        Ok(crate::selinux_hooks::SELINUX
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

    fn getattr(&self, _file: &File, rt: &mut KernelSyscallRuntime, _fd: i32, stat: &mut Stat) -> Result<(), Errno> {
        let (mode, size) = rt.selinuxfs_attr(&self.name).ok_or(Errno::ENOENT)?;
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
pub(super) fn selinuxfs_statfs() -> StatFs {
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
