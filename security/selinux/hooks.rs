//! Task and inode hooks for the syscall runtime. Labels belong to the
//! resolved inode. A missing label uses the policy's initial unlabeled SID.
//! Every hook is a no-op until a policy has been loaded.
use crate::{
    file::FdKind,
    namespace::vfs_to_errno,
    selinuxfs::selinux_to_errno,
    vfs::{NodeKind, VfsError},
    KernelSyscallRuntime,
};
use alloc::vec::Vec;
use rusnux_linux_compat::errno::Errno;
use rusnux_security::selinux::{SelinuxMode, SECINITSID_UNLABELED};

pub(crate) fn class(kind: NodeKind) -> &'static str {
    match kind {
        NodeKind::Regular => "file",
        NodeKind::Directory => "dir",
        NodeKind::Symlink => "lnk_file",
        NodeKind::CharDevice => "chr_file",
        NodeKind::BlockDevice => "blk_file",
        NodeKind::Fifo => "fifo_file",
        NodeKind::Socket => "sock_file",
    }
}

pub(crate) struct Object {
    pub kind: NodeKind,
    pub label: Option<Vec<u8>>,
    pub readonly: bool,
}

fn parent(path: &str) -> &str {
    match path.rsplit_once('/') {
        Some((dir, _)) if !dir.is_empty() => dir,
        _ => "/",
    }
}

impl KernelSyscallRuntime {
    pub(crate) fn mac_active(&self) -> bool {
        self.selinux.policy_info().is_some()
    }

    pub(crate) fn security_object(
        &mut self,
        path: &str,
        follow: bool,
        ext4: bool,
    ) -> Result<Object, Errno> {
        if !ext4 {
            if let Some(vfs) = &self.vfs {
                match vfs.security_inode(path, follow) {
                    Ok((fs, st)) => {
                        return Ok(Object {
                            kind: st.kind,
                            label: fs.security_label(st.ino).map_err(vfs_to_errno)?,
                            readonly: false,
                        })
                    }
                    Err(VfsError::NotFound) => (),
                    Err(err) => return Err(vfs_to_errno(err)),
                }
            }
        }
        let backend = self.ro_fs.as_mut().ok_or(Errno::ENOENT)?;
        Ok(Object {
            kind: NodeKind::Regular,
            label: backend.security_label(path, follow)?,
            readonly: true,
        })
    }

    pub(crate) fn inode_sid(&mut self, obj: &Object) -> u32 {
        match obj.label.as_deref() {
            None => SECINITSID_UNLABELED,
            // Invalid labels never inherit the permissions of another type.
            Some(label) => self.selinux.context_to_sid(label).unwrap_or(0),
        }
    }

    pub(crate) fn mac_allow(
        &mut self,
        target: u32,
        class: &str,
        perms: &[&str],
    ) -> Result<(), Errno> {
        self.selinux
            .authorize(self.selinux_sid, target, class, perms)
            .map_err(selinux_to_errno)
    }

    /// Check a permission of the current domain on itself, such as `fork`.
    pub(crate) fn mac_self(&mut self, perm: &str) -> Result<(), Errno> {
        if !self.mac_active() {
            return Ok(());
        }
        self.mac_allow(self.selinux_sid, "process", &[perm])
    }

    /// A missing node passes: the caller's own lookup reports it.
    fn mac_node(
        &mut self,
        path: &str,
        follow: bool,
        class_override: Option<&str>,
        perms: &[&str],
    ) -> Result<(), Errno> {
        let obj = match self.security_object(path, follow, false) {
            Ok(obj) => obj,
            Err(Errno::ENOENT) => return Ok(()),
            Err(err) => return Err(err),
        };
        let sid = self.inode_sid(&obj);
        self.mac_allow(sid, class_override.unwrap_or(class(obj.kind)), perms)
    }

    /// `dir { search }` on every directory leading to `path`.
    pub(crate) fn mac_walk(&mut self, path: &str) -> Result<(), Errno> {
        if !self.mac_active() || path == "/" {
            return Ok(());
        }
        for (index, _) in path.match_indices('/') {
            self.mac_node(&path[..index.max(1)], true, Some("dir"), &["search"])?;
        }
        Ok(())
    }

    /// Path walk followed by a check on the named inode.
    pub(crate) fn mac_path(
        &mut self,
        path: &str,
        follow: bool,
        perms: &[&str],
    ) -> Result<(), Errno> {
        if !self.mac_active() {
            return Ok(());
        }
        self.mac_walk(path)?;
        self.mac_node(path, follow, None, perms)
    }

    /// Permissions requested by `open(2)` on an existing inode.
    pub(crate) fn mac_open(
        &mut self,
        path: &str,
        follow: bool,
        read: bool,
        write: bool,
        append: bool,
    ) -> Result<(), Errno> {
        let mut perms = ["open"; 3];
        let mut n = 1;
        if read {
            perms[n] = "read";
            n += 1;
        }
        if write {
            perms[n] = if append { "append" } else { "write" };
            n += 1;
        }
        self.mac_path(path, follow, &perms[..n])
    }

    /// SID and class of the inode behind a file descriptor, if it has one
    /// and a policy is loaded.
    pub(crate) fn fd_security(&mut self, fd: i32) -> Result<Option<(u32, &'static str)>, Errno> {
        if !self.mac_active() {
            return Ok(None);
        }
        let entry = self
            .fds
            .get(fd as usize)
            .and_then(Option::as_ref)
            .ok_or(Errno::EBADF)?;
        let (path, ext4) = match &entry.kind {
            FdKind::VfsFile { path, .. } => (path.clone(), false),
            FdKind::Ext4File { path, .. } => (path.clone(), true),
            _ => return Ok(None),
        };
        let obj = self.security_object(&path, true, ext4)?;
        Ok(Some((self.inode_sid(&obj), class(obj.kind))))
    }

    pub(crate) fn mac_fd(&mut self, fd: i32, perms: &[&str]) -> Result<(), Errno> {
        match self.fd_security(fd)? {
            Some((sid, class)) => self.mac_allow(sid, class, perms),
            None => Ok(()),
        }
    }

    /// Check the parent of a directory entry about to be added or removed.
    fn mac_parent(&mut self, path: &str, perm: &str) -> Result<(), Errno> {
        self.mac_walk(path)?;
        self.mac_node(parent(path), true, Some("dir"), &["write", perm])
    }

    /// Authorize a new inode and return the label it must receive.
    pub(crate) fn mac_create(
        &mut self,
        path: &str,
        kind: NodeKind,
        extra: &[&str],
    ) -> Result<Option<Vec<u8>>, Errno> {
        if !self.mac_active() {
            return Ok(None);
        }
        self.mac_parent(path, "add_name")?;
        let dir = self.security_object(parent(path), true, false)?;
        let parent_sid = self.inode_sid(&dir);
        let class = class(kind);
        let Some(class_id) = self.selinux.class_id(class) else {
            // A class the policy does not know follows `handle_unknown`.
            self.mac_allow(parent_sid, class, &["create"])?;
            return Ok(None);
        };
        let name = path.rsplit('/').next();
        let sid = match self
            .selinux
            .transition_sid(self.selinux_sid, parent_sid, class_id, name)
        {
            Ok(sid) => sid,
            Err(_) if self.selinux.mode() == SelinuxMode::Permissive => return Ok(None),
            Err(_) => return Err(Errno::EACCES),
        };
        self.mac_allow(sid, class, &["create"])?;
        self.mac_allow(sid, class, extra)?;
        self.selinux
            .sid_to_context(sid)
            .map(Some)
            .map_err(selinux_to_errno)
    }

    /// Attach the label chosen by [`Self::mac_create`]. A filesystem without
    /// xattr support leaves the inode unlabeled.
    pub(crate) fn label_created(&self, path: &str, label: Option<Vec<u8>>) -> Result<(), Errno> {
        let Some(label) = label else { return Ok(()) };
        let vfs = self.vfs.as_ref().ok_or(Errno::ENOENT)?;
        let (fs, st) = vfs.security_inode(path, false).map_err(vfs_to_errno)?;
        match fs.set_security_label(st.ino, label) {
            Ok(()) | Err(VfsError::NotSupported) => Ok(()),
            Err(err) => {
                let _ = if st.kind == NodeKind::Directory {
                    vfs.rmdir(path)
                } else {
                    vfs.unlink(path)
                };
                Err(vfs_to_errno(err))
            }
        }
    }

    pub(crate) fn mac_link(&mut self, old: &str, new: &str) -> Result<(), Errno> {
        if !self.mac_active() {
            return Ok(());
        }
        self.mac_path(old, false, &["link"])?;
        self.mac_parent(new, "add_name")
    }

    pub(crate) fn mac_unlink(&mut self, path: &str, directory: bool) -> Result<(), Errno> {
        if !self.mac_active() {
            return Ok(());
        }
        self.mac_parent(path, "remove_name")?;
        let perm = if directory { "rmdir" } else { "unlink" };
        self.mac_node(path, false, None, &[perm])
    }

    pub(crate) fn mac_rename(&mut self, old: &str, new: &str) -> Result<(), Errno> {
        if !self.mac_active() {
            return Ok(());
        }
        self.mac_parent(old, "remove_name")?;
        let source = self.security_object(old, false, false)?;
        let sid = self.inode_sid(&source);
        self.mac_allow(sid, class(source.kind), &["rename"])?;
        if source.kind == NodeKind::Directory && parent(old) != parent(new) {
            self.mac_allow(sid, "dir", &["reparent"])?;
        }
        self.mac_parent(new, "add_name")?;
        match self.security_object(new, false, false) {
            Ok(target) => self.mac_unlink(new, target.kind == NodeKind::Directory),
            Err(Errno::ENOENT) => Ok(()),
            Err(err) => Err(err),
        }
    }

    /// `mmap(2)` and `mprotect(2)`. `file` is `None` for anonymous memory.
    pub(crate) fn mac_map(
        &mut self,
        file: Option<(u32, &'static str)>,
        shared: bool,
        write: bool,
        execute: bool,
    ) -> Result<(), Errno> {
        if !self.mac_active() {
            return Ok(());
        }
        // Private writable code is as dangerous as anonymous code.
        if execute && (file.is_none() || (!shared && write)) {
            self.mac_self("execmem")?;
        }
        let Some((sid, class)) = file else {
            return Ok(());
        };
        self.mac_allow(sid, class, &["read"])?;
        if shared && write {
            self.mac_allow(sid, class, &["write"])?;
        }
        if execute {
            self.mac_allow(sid, class, &["execute"])?;
        }
        Ok(())
    }

    pub(crate) fn mac_exec(&mut self, path: &str) -> Result<u32, Errno> {
        let current = self.selinux_sid;
        if !self.mac_active() {
            return Ok(current);
        }
        self.mac_walk(path)?;
        let obj = self.security_object(path, true, false)?;
        let file = self.inode_sid(&obj);
        self.mac_allow(file, "file", &["execute"])?;
        let Some(process) = self.selinux.class_id("process") else {
            self.mac_allow(file, "file", &["execute_no_trans"])?;
            return Ok(current);
        };
        let next = match self.selinux.transition_sid(current, file, process, None) {
            Ok(next) => next,
            Err(_) if self.selinux.mode() == SelinuxMode::Permissive => return Ok(current),
            Err(_) => return Err(Errno::EACCES),
        };
        if current == next {
            self.mac_allow(file, "file", &["execute_no_trans"])?;
        } else {
            if self.no_new_privs {
                return Err(Errno::EACCES);
            }
            self.mac_allow(next, "process", &["transition"])?;
            self.selinux
                .authorize(next, file, "file", &["entrypoint"])
                .map_err(selinux_to_errno)?;
            self.selinux
                .validate_transition(current, next, current, process)
                .map_err(selinux_to_errno)?;
        }
        Ok(next)
    }
}
