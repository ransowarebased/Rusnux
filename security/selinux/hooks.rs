//! Task and inode hooks for the syscall runtime. Labels belong to the
//! resolved inode. A missing label uses the policy's initial unlabeled SID.
//! Every hook is a no-op until a policy has been loaded.
use crate::{
    file::FdKind,
    global::Global,
    namespace::vfs_to_errno,
    selinuxfs::selinux_to_errno,
    vfs::{NodeKind, VfsError},
    KernelSyscallRuntime,
};

/// Global SELinux policy server and enforcement state.
pub(crate) static SELINUX: Global<SelinuxState> = Global::new(SelinuxState::new);
/// SELinux labels of sockets and memfds, shared by all tasks.
pub(crate) static OBJECT_LABELS: Global<ObjectLabels> = Global::new(ObjectLabels::new);
use alloc::{collections::BTreeMap, string::String, vec::Vec};
use rusnux_linux_compat::errno::Errno;
use rusnux_security::selinux::{
    capability_perm, netlink_message_perm, socket_class, SelinuxMode, SelinuxState, SECINITSID_FILE, SECINITSID_KERNEL,
    SECINITSID_UNLABELED,
};

/// `fs_use_*` behaviors as stored in the binary policy.
const FS_USE_XATTR: u32 = 1;
const FS_USE_TRANS: u32 = 2;
const FS_USE_TASK: u32 = 3;

/// Kinds of kernel objects whose label lives beside their table slot.
pub(crate) const UNIX_OBJECT: u8 = 0;
pub(crate) const NETLINK_OBJECT: u8 = 1;
pub(crate) const INET_OBJECT: u8 = 2;
pub(crate) const MEMFD_OBJECT: u8 = 3;

/// Label of a socket or memfd. A SID of zero means it predates the policy.
#[derive(Clone, Copy)]
pub(crate) struct ObjectSecurity {
    pub sid: u32,
    pub class: &'static str,
    /// Label of the connected peer socket.
    pub peer: u32,
}

pub(crate) type ObjectLabels = BTreeMap<(u8, usize), ObjectSecurity>;

/// Key of the label slot behind a descriptor kind.
pub(crate) fn object_key(kind: &FdKind) -> Option<(u8, usize)> {
    Some(match *kind {
        FdKind::UnixSock { id } => (UNIX_OBJECT, id),
        FdKind::NetlinkSock { id } => (NETLINK_OBJECT, id),
        FdKind::InetSock { id } => (INET_OBJECT, id),
        FdKind::Memfd { id, .. } => (MEMFD_OBJECT, id),
        _ => return None,
    })
}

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
    pub fstype: &'static str,
    /// Path inside the filesystem, always starting with `/`.
    pub path: String,
}

/// Print the `avc:` records left by the checks just made.
pub(crate) fn audit_flush(selinux: &mut SelinuxState, pid: u64, comm: &[u8], path: Option<&str>) {
    let comm = comm.split(|&b| b == 0).next().unwrap_or_default();
    let comm = core::str::from_utf8(comm).unwrap_or("?");
    for record in selinux.take_audit() {
        let message = match path {
            Some(path) => {
                // Keep the contexts and `permissive=` within one log line.
                let mut end = path.len().min(160);
                while !path.is_char_boundary(end) {
                    end -= 1;
                }
                let path = &path[..end];
                selinux.audit_message(
                    &record,
                    format_args!("pid={pid} comm=\"{comm}\" path=\"{path}\""),
                )
            }
            None => selinux.audit_message(&record, format_args!("pid={pid} comm=\"{comm}\"")),
        };
        crate::log_info!("audit", "{}", message);
    }
}

fn parent(path: &str) -> &str {
    match path.rsplit_once('/') {
        Some((dir, _)) if !dir.is_empty() => dir,
        _ => "/",
    }
}

impl KernelSyscallRuntime {
    pub(crate) fn mac_active(&self) -> bool {
        SELINUX.lock().policy_info().is_some()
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
                    Ok((fs, st, rel)) => {
                        return Ok(Object {
                            kind: st.kind,
                            label: fs.security_label(st.ino).map_err(vfs_to_errno)?,
                            readonly: false,
                            fstype: fs.fs_type(),
                            path: alloc::format!("/{rel}"),
                        })
                    }
                    Err(VfsError::NotFound) => (),
                    Err(err) => return Err(vfs_to_errno(err)),
                }
            }
        }
        let mut ro_fs = crate::ext4_file::RO_FS.lock();
        let backend = ro_fs.as_mut().ok_or(Errno::ENOENT)?;
        Ok(Object {
            kind: NodeKind::Regular,
            label: backend.security_label(path, follow)?,
            readonly: true,
            fstype: "ext4",
            path: String::from(path),
        })
    }

    pub(crate) fn inode_sid(&mut self, obj: &Object) -> u32 {
        match obj.label.as_deref() {
            // Invalid labels never inherit the permissions of another type.
            Some(label) => SELINUX.lock().context_to_sid(label).unwrap_or(0),
            None => self.default_sid(obj.fstype, &obj.path, class(obj.kind)),
        }
    }

    /// SID of an inode without a stored label, from the policy's `fs_use_*`
    /// and `genfscon` statements.
    pub(crate) fn default_sid(&mut self, fstype: &str, path: &str, class: &str) -> u32 {
        let mut selinux = SELINUX.lock();
        let Some(class_id) = selinux.class_id(class) else {
            return SECINITSID_UNLABELED;
        };
        match selinux.fs_use(fstype) {
            Some((FS_USE_XATTR, _)) if selinux.has_initial_sid(SECINITSID_FILE) => {
                SECINITSID_FILE
            }
            Some((FS_USE_XATTR, _)) => SECINITSID_UNLABELED,
            Some((FS_USE_TRANS, superblock)) if path == "/" => superblock,
            Some((FS_USE_TRANS, superblock)) => selinux
                .transition_sid(SECINITSID_KERNEL, superblock, class_id, None)
                .unwrap_or(superblock),
            Some((FS_USE_TASK, _)) => self.cred.security.sid,
            _ => {
                if fstype == "proc" {
                    let first = path.trim_start_matches('/').split('/').next();
                    if let Some(sid) = first.and_then(crate::vfs::procfs::task_sid) {
                        return sid;
                    }
                }
                selinux
                    .genfs_sid(fstype, path, class_id)
                    .unwrap_or(SECINITSID_UNLABELED)
            }
        }
    }

    pub(crate) fn mac_audit(&mut self, path: Option<&str>) {
        let mut selinux = SELINUX.lock();
        audit_flush(&mut selinux, self.pid, &self.comm, path);
    }

    /// One AVC check followed by its audit records.
    pub(crate) fn avc_check(
        &mut self,
        source: u32,
        target: u32,
        class: &str,
        perms: &[&str],
        path: Option<&str>,
    ) -> Result<(), Errno> {
        let result = SELINUX.lock().authorize(source, target, class, perms);
        self.mac_audit(path);
        result.map_err(selinux_to_errno)
    }

    pub(crate) fn mac_allow(
        &mut self,
        target: u32,
        class: &str,
        perms: &[&str],
    ) -> Result<(), Errno> {
        self.avc_check(self.cred.security.sid, target, class, perms, None)
    }

    /// Check a permission of the current domain on itself, such as `fork`.
    pub(crate) fn mac_self(&mut self, perm: &str) -> Result<(), Errno> {
        if !self.mac_active() {
            return Ok(());
        }
        self.mac_allow(self.cred.security.sid, "process", &[perm])
    }

    /// Check a `process` permission of the current domain on another task.
    pub(crate) fn mac_task(&mut self, target: u32, perm: &str) -> Result<(), Errno> {
        if !self.mac_active() {
            return Ok(());
        }
        self.mac_allow(target, "process", &[perm])
    }

    /// `kill(2)` family: the permission depends on the signal.
    pub(crate) fn mac_signal(&mut self, target: u32, signal: u32) -> Result<(), Errno> {
        self.mac_task(
            target,
            match signal {
                0 => "signull",
                9 => "sigkill",
                17 => "sigchld",
                19 => "sigstop",
                _ => "signal",
            },
        )
    }

    /// SELinux side of `capable()`, applied after the DAC decision.
    pub(crate) fn mac_capable(&mut self, capability: u32) -> Result<(), Errno> {
        if !self.mac_active() {
            return Ok(());
        }
        let Some((class, perm)) = capability_perm(capability) else {
            return Ok(());
        };
        self.mac_allow(self.cred.security.sid, class, &[perm])
            .map_err(|_| Errno::EPERM)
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
        let class = class_override.unwrap_or(class(obj.kind));
        self.avc_check(self.cred.security.sid, sid, class, perms, Some(path))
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
        let kind = {
            let files = self.files.lock();
            files
                .fds
                .get(fd as usize)
                .and_then(Option::as_ref)
                .ok_or(Errno::EBADF)?
                .kind
                .clone()
        };
        let (path, ext4) = match &kind {
            FdKind::VfsFile { path, .. } => (path.clone(), false),
            FdKind::Ext4File { path, .. } => (path.clone(), true),
            FdKind::Ashmem { .. } => (String::from("/dev/ashmem"), false),
            FdKind::Binder { .. } => (String::from("/dev/binderfs/binder"), false),
            kind @ (FdKind::Memfd { .. }
            | FdKind::UnixSock { .. }
            | FdKind::NetlinkSock { .. }
            | FdKind::InetSock { .. }) => {
                let object = object_key(kind).map(|key| self.object_security(key));
                return Ok(object.map(|o| (o.sid, o.class)));
            }
            _ => return Ok(None),
        };
        let obj = self.security_object(&path, true, ext4)?;
        Ok(Some((self.inode_sid(&obj), class(obj.kind))))
    }

    /// Objects created before the policy was loaded belong to the kernel.
    pub(crate) fn or_kernel(&self, sid: u32) -> u32 {
        if sid == 0 {
            SECINITSID_KERNEL
        } else {
            sid
        }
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
        let Some(class_id) = SELINUX.lock().class_id(class) else {
            // A class the policy does not know follows `handle_unknown`.
            self.mac_allow(parent_sid, class, &["create"])?;
            return Ok(None);
        };
        let name = path.rsplit('/').next();
        let sid = if self.cred.security.create_sid != 0 {
            self.cred.security.create_sid
        } else {
            let mut selinux = SELINUX.lock();
            match selinux.transition_sid(self.cred.security.sid, parent_sid, class_id, name) {
                Ok(sid) => sid,
                Err(_) if selinux.mode() == SelinuxMode::Permissive => return Ok(None),
                Err(_) => return Err(Errno::EACCES),
            }
        };
        let source = self.cred.security.sid;
        self.avc_check(source, sid, class, &["create"], Some(path))?;
        self.avc_check(source, sid, class, extra, Some(path))?;
        let fs_use = SELINUX.lock().fs_use(dir.fstype);
        if let Some((_, superblock)) = fs_use {
            if SELINUX.lock().class_id("filesystem").is_some() {
                self.avc_check(sid, superblock, "filesystem", &["associate"], Some(path))?;
            }
        }
        SELINUX
            .lock()
            .sid_to_context(sid)
            .map(Some)
            .map_err(selinux_to_errno)
    }

    /// Attach the label chosen by [`Self::mac_create`]. A filesystem without
    /// xattr support leaves the inode unlabeled.
    pub(crate) fn label_created(&self, path: &str, label: Option<Vec<u8>>) -> Result<(), Errno> {
        let Some(label) = label else { return Ok(()) };
        let vfs = self.vfs.as_ref().ok_or(Errno::ENOENT)?;
        let (fs, st, _) = vfs.security_inode(path, false).map_err(vfs_to_errno)?;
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
        let current = self.cred.security.sid;
        self.avc_check(current, sid, class(source.kind), &["rename"], Some(old))?;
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

    /// Label of a socket or memfd. Objects created before the policy was
    /// loaded belong to the kernel.
    pub(crate) fn object_security(&self, key: (u8, usize)) -> ObjectSecurity {
        let mut object = OBJECT_LABELS.lock().get(&key).copied().unwrap_or(ObjectSecurity {
            sid: 0,
            class: match key.0 {
                UNIX_OBJECT => "unix_stream_socket",
                NETLINK_OBJECT => "netlink_socket",
                INET_OBJECT => "socket",
                _ => "file",
            },
            peer: 0,
        });
        object.sid = self.or_kernel(object.sid);
        object.peer = self.or_kernel(object.peer);
        object
    }

    /// `socket { create }` for a new socket; returns the label it receives.
    pub(crate) fn mac_socket_create(
        &mut self,
        domain: i32,
        kind: i32,
        protocol: i32,
    ) -> Result<ObjectSecurity, Errno> {
        let class = socket_class(domain, kind, protocol);
        let mut sid = 0;
        if self.mac_active() {
            let current = self.cred.security.sid;
            let mut selinux = SELINUX.lock();
            sid = match selinux.class_id(class) {
                _ if self.cred.security.sockcreate_sid != 0 => self.cred.security.sockcreate_sid,
                Some(id) => selinux
                    .transition_sid(current, current, id, None)
                    .unwrap_or(current),
                None => current,
            };
            drop(selinux);
            self.mac_allow(sid, class, &["create"])?;
        }
        Ok(ObjectSecurity {
            sid,
            class,
            peer: 0,
        })
    }

    /// A permission of the socket's own class. Descriptors that are not
    /// sockets pass, their caller reports `ENOTSOCK`.
    pub(crate) fn mac_socket(&mut self, kind: &FdKind, perm: &str) -> Result<(), Errno> {
        match object_key(kind) {
            Some(key) if self.mac_active() && key.0 != MEMFD_OBJECT => {
                let object = self.object_security(key);
                self.mac_allow(object.sid, object.class, &[perm])
            }
            _ => Ok(()),
        }
    }

    /// Netlink requests also need the permission of their message type.
    pub(crate) fn mac_netlink_send(&mut self, id: usize, data: &[u8]) -> Result<(), Errno> {
        if !self.mac_active() {
            return Ok(());
        }
        let object = self.object_security((NETLINK_OBJECT, id));
        self.mac_allow(object.sid, object.class, &["write"])?;
        let mut rest = data;
        while rest.len() >= 16 {
            let length = u32::from_ne_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
            let message = u16::from_ne_bytes([rest[4], rest[5]]);
            if let Some(perm) = netlink_message_perm(object.class, message) {
                self.mac_allow(object.sid, object.class, &[perm])?;
            }
            let step = length.max(16).next_multiple_of(4);
            rest = rest.get(step..).unwrap_or_default();
        }
        Ok(())
    }

    /// Label of the memfd created by the current task, as on its tmpfs.
    pub(crate) fn label_memfd(&mut self, id: usize) {
        let mut sid = 0;
        if self.mac_active() {
            let current = self.cred.security.sid;
            sid = current;
            let mut selinux = SELINUX.lock();
            if let Some(class) = selinux.class_id("file") {
                if let Some((_, superblock)) = selinux.fs_use("tmpfs") {
                    sid = selinux
                        .transition_sid(current, superblock, class, None)
                        .unwrap_or(current);
                }
            }
        }
        OBJECT_LABELS.lock().insert(
            (MEMFD_OBJECT, id),
            ObjectSecurity {
                sid,
                class: "file",
                peer: 0,
            },
        );
    }

    pub(crate) fn mac_binder_context_mgr(&mut self) -> Result<(), Errno> {
        if !self.mac_active() {
            return Ok(());
        }
        self.mac_allow(self.cred.security.sid, "binder", &["set_context_mgr"])
    }

    /// Checks for one transaction or reply from the current task toward
    /// `target`. `fds` are the sender's descriptors carried by the parcel.
    pub(crate) fn mac_binder_transaction(
        &mut self,
        target: u32,
        call: bool,
        transfer: bool,
        fds: &[i32],
    ) -> Result<(), Errno> {
        if !self.mac_active() {
            return Ok(());
        }
        if call {
            self.mac_allow(target, "binder", &["call"])?;
        }
        if transfer {
            self.mac_allow(target, "binder", &["transfer"])?;
        }
        let source = self.cred.security.sid;
        for &fd in fds {
            if source != target {
                self.avc_check(target, source, "fd", &["use"], None)?;
            }
            let access = self.file_access(fd)?;
            if let Some((sid, class)) = self.fd_security(fd)? {
                self.avc_check(target, sid, class, access, None)?;
            }
        }
        Ok(())
    }

    /// Permissions implied by the access mode of a descriptor.
    pub(crate) fn file_access(&self, fd: i32) -> Result<&'static [&'static str], Errno> {
        let status_flags = {
            let files = self.files.lock();
            files
                .fds
                .get(fd as usize)
                .and_then(Option::as_ref)
                .ok_or(Errno::EBADF)?
                .status_flags
        };
        Ok(match status_flags & 3 {
            0 => &["read"],
            1 => &["write"],
            _ => &["read", "write"],
        })
    }

    /// `ptrace(2)`: `process { ptrace }` from the tracer onto the tracee.
    pub(crate) fn mac_ptrace(&mut self, tracer: u32, tracee: u32) -> Result<(), Errno> {
        if !self.mac_active() {
            return Ok(());
        }
        self.avc_check(tracer, tracee, "process", &["ptrace"], None)
            .map_err(|_| Errno::EPERM)
    }

    /// `mount(2)`: `capability { sys_admin }` and `dir { mounton }`.
    pub(crate) fn mac_mount(&mut self, target: &str) -> Result<(), Errno> {
        if !self.mac_active() {
            return Ok(());
        }
        self.mac_path(target, true, &["mounton"])
    }

    pub(crate) fn mac_exec(&mut self, path: &str) -> Result<u32, Errno> {
        let current = self.cred.security.sid;
        if !self.mac_active() {
            return Ok(current);
        }
        self.mac_walk(path)?;
        let obj = self.security_object(path, true, false)?;
        let file = self.inode_sid(&obj);
        self.avc_check(current, file, "file", &["execute"], Some(path))?;
        let Some(process) = SELINUX.lock().class_id("process") else {
            self.avc_check(current, file, "file", &["execute_no_trans"], Some(path))?;
            return Ok(current);
        };
        let next = if self.cred.security.exec_sid != 0 {
            self.cred.security.exec_sid
        } else {
            let mut selinux = SELINUX.lock();
            match selinux.transition_sid(current, file, process, None) {
                Ok(next) => next,
                Err(_) if selinux.mode() == SelinuxMode::Permissive => return Ok(current),
                Err(_) => return Err(Errno::EACCES),
            }
        };
        if current == next {
            self.avc_check(current, file, "file", &["execute_no_trans"], Some(path))?;
        } else {
            if self.no_new_privs {
                return Err(Errno::EACCES);
            }
            self.avc_check(current, next, "process", &["transition"], Some(path))?;
            self.avc_check(next, file, "file", &["entrypoint"], Some(path))?;
            let result = SELINUX
                .lock()
                .validate_transition(current, next, current, process);
            result.map_err(selinux_to_errno)?;
        }
        Ok(next)
    }
}
