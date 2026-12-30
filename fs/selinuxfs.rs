//! `/sys/fs/selinux` as seen by syscalls. The node tree and its contents live
//! in the security server; this file adds DAC, MAC and user memory.
use super::file::{FdEntry, FdKind};
use super::{uaccess, KernelSyscallRuntime, SELINUX_FS_PATH};
use alloc::{format, string::String, vec::Vec};
use rusnux_linux_compat::errno::Errno;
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
        let fd = self.alloc_fd_from(
            0,
            FdKind::SelinuxNode {
                name: String::from(rel),
                reply: Vec::new(),
                offset: 0,
            },
            fd_flags,
            status_flags,
        )?;
        Ok(fd as usize)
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

    pub(crate) fn write_selinux_node(
        &mut self,
        fd: i32,
        name: &str,
        buf: usize,
        count: usize,
    ) -> Result<usize, Errno> {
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
        if let Some(Some(FdEntry {
            kind: FdKind::SelinuxNode { reply, offset, .. },
            ..
        })) = self.files.lock().fds.get_mut(fd as usize)
        {
            *reply = result;
            *offset = 0;
        }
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
