//! Task and inode hooks for the syscall runtime. Labels belong to the
//! resolved inode. A missing label uses the policy's initial unlabeled SID.
//! Every hook is a no-op until a policy has been loaded.

use super::selinuxfs_vfs::selinux_to_errno;
use super::{
    capability_perm, netlink_message_perm, socket_class, SelinuxMode, SelinuxState, TaskSecurity,
    SECINITSID_FILE, SECINITSID_KERNEL, SECINITSID_UNLABELED,
};
use alloc::{collections::BTreeMap, string::String, vec::Vec};
use rusnux_lib::global::Global;
use rusnux_linux::fs::FileContext;
use rusnux_linux::vfs::NodeKind;
use rusnux_uapi::errno::Errno;

/// Global SELinux policy server and enforcement state.
pub static SELINUX: Global<SelinuxState> = Global::new(SelinuxState::new);
/// SELinux labels of sockets and memfds, shared by all tasks.
pub static OBJECT_LABELS: Global<ObjectLabels> = Global::new(ObjectLabels::new);

/// `fs_use_*` behaviors as stored in the binary policy.
const FS_USE_XATTR: u32 = 1;
const FS_USE_TRANS: u32 = 2;
const FS_USE_TASK: u32 = 3;

/// Kinds of kernel objects whose label lives beside their table slot.
pub const UNIX_OBJECT: u8 = 0;
/// Netlink socket label namespace.
pub const NETLINK_OBJECT: u8 = 1;
/// `AF_INET`/`AF_INET6` socket label namespace.
pub const INET_OBJECT: u8 = 2;
/// `memfd` label namespace.
pub const MEMFD_OBJECT: u8 = 3;

/// Label of a socket or memfd. A SID of zero means it predates the policy.
#[derive(Clone, Copy)]
pub struct ObjectSecurity {
    /// Object security identifier.
    pub sid: u32,
    /// Object class name (e.g. `"unix_stream_socket"`, `"file"`).
    pub class: &'static str,
    /// Label of the connected peer socket.
    pub peer: u32,
}

/// Map from `(object_kind, slot_id)` to [`ObjectSecurity`].
pub type ObjectLabels = BTreeMap<(u8, usize), ObjectSecurity>;

/// Maps a VFS [`NodeKind`] to its SELinux object class name.
pub fn class(kind: NodeKind) -> &'static str {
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

/// Resolved object metadata consumed by SELinux inode hooks.
pub struct Object {
    /// VFS node type.
    pub kind: NodeKind,
    /// Stored `security.selinux` extended attribute value, if any.
    pub label: Option<Vec<u8>>,
    /// Whether the underlying filesystem is read-only.
    pub readonly: bool,
    /// Filesystem type name (e.g. `"tmpfs"`, `"ext4"`, `"proc"`).
    pub fstype: &'static str,
    /// Path inside the filesystem, always starting with `/`.
    pub path: String,
}

/// Kernel operations required by SELinux runtime hooks.
pub trait MacHost: FileContext {
    /// Calling task's SELinux security attributes.
    fn current_security(&self) -> &TaskSecurity;
    /// Calling task's PID (for audit messages).
    fn current_pid(&self) -> u64;
    /// Calling task's `comm` bytes (for audit messages).
    fn current_comm(&self) -> &[u8];
    /// Calling task's `no_new_privs` flag.
    fn no_new_privs(&self) -> bool;
    /// Resolves `path` to an [`Object`] on the VFS or read-only backend.
    fn security_object(&mut self, path: &str, follow: bool, ext4: bool) -> Result<Object, Errno>;
    /// Looks up the SELinux SID of a `/proc/<pid>` entry if `component` is a PID.
    fn proc_task_sid(&self, component: &str) -> Option<u32>;
    /// Returns the SELinux `(sid, class)` for an open file descriptor, if any.
    fn fd_file_security(&mut self, fd: i32) -> Result<Option<(u32, &'static str)>, Errno>;
    /// Attaches a newly created inode label on the VFS.
    fn label_created(&self, path: &str, label: Option<Vec<u8>>) -> Result<(), Errno>;
    /// Returns the permissions implied by the open mode of `fd`.
    fn file_access(&self, fd: i32) -> Result<&'static [&'static str], Errno>;
}

/// Print the `avc:` records left by the checks just made.
pub fn audit_flush(selinux: &mut SelinuxState, pid: u64, comm: &[u8], path: Option<&str>) {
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
        rusnux_printk::log_info!("audit", "{}", message);
    }
}

fn parent(path: &str) -> &str {
    match path.rsplit_once('/') {
        Some((dir, _)) if !dir.is_empty() => dir,
        _ => "/",
    }
}

/// Returns `true` when an SELinux policy is loaded.
pub fn mac_active() -> bool {
    SELINUX.lock().policy_info().is_some()
}

/// Resolves the SID of `obj` from its stored label or policy defaults.
pub fn inode_sid<C: MacHost>(cx: &mut C, obj: &Object) -> u32 {
    match obj.label.as_deref() {
        // Invalid labels never inherit the permissions of another type.
        Some(label) => SELINUX.lock().context_to_sid(label).unwrap_or(0),
        None => default_sid(cx, obj.fstype, &obj.path, class(obj.kind)),
    }
}

/// SID of an inode without a stored label, from the policy's `fs_use_*`
/// and `genfscon` statements.
pub fn default_sid<C: MacHost>(cx: &C, fstype: &str, path: &str, class: &str) -> u32 {
    let mut selinux = SELINUX.lock();
    let Some(class_id) = selinux.class_id(class) else {
        return SECINITSID_UNLABELED;
    };
    match selinux.fs_use(fstype) {
        Some((FS_USE_XATTR, _)) if selinux.has_initial_sid(SECINITSID_FILE) => SECINITSID_FILE,
        Some((FS_USE_XATTR, _)) => SECINITSID_UNLABELED,
        Some((FS_USE_TRANS, superblock)) if path == "/" => superblock,
        Some((FS_USE_TRANS, superblock)) => selinux
            .transition_sid(SECINITSID_KERNEL, superblock, class_id, None)
            .unwrap_or(superblock),
        Some((FS_USE_TASK, _)) => cx.current_security().sid,
        _ => {
            if fstype == "proc" {
                let first = path.trim_start_matches('/').split('/').next();
                if let Some(sid) = first.and_then(|c| cx.proc_task_sid(c)) {
                    return sid;
                }
            }
            selinux
                .genfs_sid(fstype, path, class_id)
                .unwrap_or(SECINITSID_UNLABELED)
        }
    }
}

/// Flushes pending AVC audit records for the calling task.
pub fn mac_audit<C: MacHost>(cx: &C, path: Option<&str>) {
    let mut selinux = SELINUX.lock();
    audit_flush(&mut selinux, cx.current_pid(), cx.current_comm(), path);
}

/// One AVC check followed by its audit records.
pub fn avc_check<C: MacHost>(
    cx: &C,
    source: u32,
    target: u32,
    class: &str,
    perms: &[&str],
    path: Option<&str>,
) -> Result<(), Errno> {
    let result = SELINUX.lock().authorize(source, target, class, perms);
    mac_audit(cx, path);
    result.map_err(selinux_to_errno)
}

/// Checks `perms` from the calling task's SID to `(target, class)`.
pub fn mac_allow<C: MacHost>(
    cx: &C,
    target: u32,
    class: &str,
    perms: &[&str],
) -> Result<(), Errno> {
    avc_check(cx, cx.current_security().sid, target, class, perms, None)
}

/// Check a permission of the current domain on itself, such as `fork`.
pub fn mac_self<C: MacHost>(cx: &C, perm: &str) -> Result<(), Errno> {
    if !mac_active() {
        return Ok(());
    }
    mac_allow(cx, cx.current_security().sid, "process", &[perm])
}

/// Check a `process` permission of the current domain on another task.
pub fn mac_task<C: MacHost>(cx: &C, target: u32, perm: &str) -> Result<(), Errno> {
    if !mac_active() {
        return Ok(());
    }
    mac_allow(cx, target, "process", &[perm])
}

/// `kill(2)` family: the permission depends on the signal.
pub fn mac_signal<C: MacHost>(cx: &C, target: u32, signal: u32) -> Result<(), Errno> {
    mac_task(
        cx,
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
pub fn mac_capable<C: MacHost>(cx: &C, capability: u32) -> Result<(), Errno> {
    if !mac_active() {
        return Ok(());
    }
    let Some((class, perm)) = capability_perm(capability) else {
        return Ok(());
    };
    mac_allow(cx, cx.current_security().sid, class, &[perm]).map_err(|_| Errno::EPERM)
}

/// A missing node passes: the caller's own lookup reports it.
fn mac_node<C: MacHost>(
    cx: &mut C,
    path: &str,
    follow: bool,
    class_override: Option<&str>,
    perms: &[&str],
) -> Result<(), Errno> {
    let obj = match cx.security_object(path, follow, false) {
        Ok(obj) => obj,
        Err(Errno::ENOENT) => return Ok(()),
        Err(err) => return Err(err),
    };
    let sid = inode_sid(cx, &obj);
    let class = class_override.unwrap_or(class(obj.kind));
    avc_check(cx, cx.current_security().sid, sid, class, perms, Some(path))
}

/// `dir { search }` on every directory leading to `path`.
pub fn mac_walk<C: MacHost>(cx: &mut C, path: &str) -> Result<(), Errno> {
    if !mac_active() || path == "/" {
        return Ok(());
    }
    for (index, _) in path.match_indices('/') {
        mac_node(cx, &path[..index.max(1)], true, Some("dir"), &["search"])?;
    }
    Ok(())
}

/// Path walk followed by a check on the named inode.
pub fn mac_path<C: MacHost>(
    cx: &mut C,
    path: &str,
    follow: bool,
    perms: &[&str],
) -> Result<(), Errno> {
    if !mac_active() {
        return Ok(());
    }
    mac_walk(cx, path)?;
    mac_node(cx, path, follow, None, perms)
}

/// Permissions requested by `open(2)` on an existing inode.
pub fn mac_open<C: MacHost>(
    cx: &mut C,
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
    mac_path(cx, path, follow, &perms[..n])
}

/// SID and class of the inode behind a file descriptor, if it has one
/// and a policy is loaded.
pub fn fd_security<C: MacHost>(cx: &mut C, fd: i32) -> Result<Option<(u32, &'static str)>, Errno> {
    if !mac_active() {
        return Ok(None);
    }
    cx.fd_file_security(fd)
}

/// SID and class of the inode at `path`.
pub fn path_security<C: MacHost>(
    cx: &mut C,
    path: &str,
    ext4: bool,
) -> Result<Option<(u32, &'static str)>, Errno> {
    let obj = cx.security_object(path, true, ext4)?;
    Ok(Some((inode_sid(cx, &obj), class(obj.kind))))
}

/// Objects created before the policy was loaded belong to the kernel.
pub fn or_kernel(sid: u32) -> u32 {
    if sid == 0 {
        SECINITSID_KERNEL
    } else {
        sid
    }
}

/// Checks `perms` against the object behind descriptor `fd`.
pub fn mac_fd<C: MacHost>(cx: &mut C, fd: i32, perms: &[&str]) -> Result<(), Errno> {
    match fd_security(cx, fd)? {
        Some((sid, class)) => mac_allow(cx, sid, class, perms),
        None => Ok(()),
    }
}

/// Check the parent of a directory entry about to be added or removed.
fn mac_parent<C: MacHost>(cx: &mut C, path: &str, perm: &str) -> Result<(), Errno> {
    mac_walk(cx, path)?;
    mac_node(cx, parent(path), true, Some("dir"), &["write", perm])
}

/// Authorize a new inode and return the label it must receive.
pub fn mac_create<C: MacHost>(
    cx: &mut C,
    path: &str,
    kind: NodeKind,
    extra: &[&str],
) -> Result<Option<Vec<u8>>, Errno> {
    if !mac_active() {
        return Ok(None);
    }
    mac_parent(cx, path, "add_name")?;
    let dir = cx.security_object(parent(path), true, false)?;
    let parent_sid = inode_sid(cx, &dir);
    let class = class(kind);
    let Some(class_id) = SELINUX.lock().class_id(class) else {
        // A class the policy does not know follows `handle_unknown`.
        mac_allow(cx, parent_sid, class, &["create"])?;
        return Ok(None);
    };
    let name = path.rsplit('/').next();
    let source = cx.current_security().sid;
    let create_sid = cx.current_security().create_sid;
    let sid = if create_sid != 0 {
        create_sid
    } else {
        let mut selinux = SELINUX.lock();
        match selinux.transition_sid(source, parent_sid, class_id, name) {
            Ok(sid) => sid,
            Err(_) if selinux.mode() == SelinuxMode::Permissive => return Ok(None),
            Err(_) => return Err(Errno::EACCES),
        }
    };
    avc_check(cx, source, sid, class, &["create"], Some(path))?;
    avc_check(cx, source, sid, class, extra, Some(path))?;
    let fs_use = SELINUX.lock().fs_use(dir.fstype);
    if let Some((_, superblock)) = fs_use {
        if SELINUX.lock().class_id("filesystem").is_some() {
            avc_check(
                cx,
                sid,
                superblock,
                "filesystem",
                &["associate"],
                Some(path),
            )?;
        }
    }
    SELINUX
        .lock()
        .sid_to_context(sid)
        .map(Some)
        .map_err(selinux_to_errno)
}

/// Checks `link(2)` permissions.
pub fn mac_link<C: MacHost>(cx: &mut C, old: &str, new: &str) -> Result<(), Errno> {
    if !mac_active() {
        return Ok(());
    }
    mac_path(cx, old, false, &["link"])?;
    mac_parent(cx, new, "add_name")
}

/// Checks `unlink(2)` / `rmdir(2)` permissions.
pub fn mac_unlink<C: MacHost>(cx: &mut C, path: &str, directory: bool) -> Result<(), Errno> {
    if !mac_active() {
        return Ok(());
    }
    mac_parent(cx, path, "remove_name")?;
    let perm = if directory { "rmdir" } else { "unlink" };
    mac_node(cx, path, false, None, &[perm])
}

/// Checks `rename(2)` permissions.
pub fn mac_rename<C: MacHost>(cx: &mut C, old: &str, new: &str) -> Result<(), Errno> {
    if !mac_active() {
        return Ok(());
    }
    mac_parent(cx, old, "remove_name")?;
    let source = cx.security_object(old, false, false)?;
    let sid = inode_sid(cx, &source);
    let current = cx.current_security().sid;
    avc_check(cx, current, sid, class(source.kind), &["rename"], Some(old))?;
    if source.kind == NodeKind::Directory && parent(old) != parent(new) {
        mac_allow(cx, sid, "dir", &["reparent"])?;
    }
    mac_parent(cx, new, "add_name")?;
    match cx.security_object(new, false, false) {
        Ok(target) => mac_unlink(cx, new, target.kind == NodeKind::Directory),
        Err(Errno::ENOENT) => Ok(()),
        Err(err) => Err(err),
    }
}

/// `mmap(2)` and `mprotect(2)`. `file` is `None` for anonymous memory.
pub fn mac_map<C: MacHost>(
    cx: &C,
    file: Option<(u32, &'static str)>,
    shared: bool,
    write: bool,
    execute: bool,
) -> Result<(), Errno> {
    if !mac_active() {
        return Ok(());
    }
    // Private writable code is as dangerous as anonymous code.
    if execute && (file.is_none() || (!shared && write)) {
        mac_self(cx, "execmem")?;
    }
    let Some((sid, class)) = file else {
        return Ok(());
    };
    mac_allow(cx, sid, class, &["read"])?;
    if shared && write {
        mac_allow(cx, sid, class, &["write"])?;
    }
    if execute {
        mac_allow(cx, sid, class, &["execute"])?;
    }
    Ok(())
}

/// Label of a socket or memfd. Objects created before the policy was
/// loaded belong to the kernel.
pub fn object_security(key: (u8, usize)) -> ObjectSecurity {
    let mut object = OBJECT_LABELS
        .lock()
        .get(&key)
        .copied()
        .unwrap_or(ObjectSecurity {
            sid: 0,
            class: match key.0 {
                UNIX_OBJECT => "unix_stream_socket",
                NETLINK_OBJECT => "netlink_socket",
                INET_OBJECT => "socket",
                _ => "file",
            },
            peer: 0,
        });
    object.sid = or_kernel(object.sid);
    object.peer = or_kernel(object.peer);
    object
}

/// `socket { create }` for a new socket; returns the label it receives.
pub fn mac_socket_create<C: MacHost>(
    cx: &C,
    domain: i32,
    kind: i32,
    protocol: i32,
) -> Result<ObjectSecurity, Errno> {
    let class = socket_class(domain, kind, protocol);
    let mut sid = 0;
    if mac_active() {
        let current = cx.current_security().sid;
        let sockcreate_sid = cx.current_security().sockcreate_sid;
        let mut selinux = SELINUX.lock();
        sid = match selinux.class_id(class) {
            _ if sockcreate_sid != 0 => sockcreate_sid,
            Some(id) => selinux
                .transition_sid(current, current, id, None)
                .unwrap_or(current),
            None => current,
        };
        drop(selinux);
        mac_allow(cx, sid, class, &["create"])?;
    }
    Ok(ObjectSecurity {
        sid,
        class,
        peer: 0,
    })
}

/// A permission of the socket's own class.
pub fn mac_socket<C: MacHost>(cx: &C, key: (u8, usize), perm: &str) -> Result<(), Errno> {
    if !mac_active() {
        return Ok(());
    }
    let object = object_security(key);
    mac_allow(cx, object.sid, object.class, &[perm])
}

/// Netlink requests also need the permission of their message type.
pub fn mac_netlink_send<C: MacHost>(cx: &C, id: usize, data: &[u8]) -> Result<(), Errno> {
    if !mac_active() {
        return Ok(());
    }
    let object = object_security((NETLINK_OBJECT, id));
    mac_allow(cx, object.sid, object.class, &["write"])?;
    let mut rest = data;
    while rest.len() >= 16 {
        let length = u32::from_ne_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        let message = u16::from_ne_bytes([rest[4], rest[5]]);
        if let Some(perm) = netlink_message_perm(object.class, message) {
            mac_allow(cx, object.sid, object.class, &[perm])?;
        }
        let step = length.max(16).next_multiple_of(4);
        rest = rest.get(step..).unwrap_or_default();
    }
    Ok(())
}

/// Label of the memfd created by the current task, as on its tmpfs.
pub fn label_memfd<C: MacHost>(cx: &C, id: usize) {
    let mut sid = 0;
    if mac_active() {
        let current = cx.current_security().sid;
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

/// Checks `binder { set_context_mgr }`.
pub fn mac_binder_context_mgr<C: MacHost>(cx: &C) -> Result<(), Errno> {
    if !mac_active() {
        return Ok(());
    }
    mac_allow(
        cx,
        cx.current_security().sid,
        "binder",
        &["set_context_mgr"],
    )
}

/// Checks for one transaction or reply from the current task toward
/// `target`. `fds` are the sender's descriptors carried by the parcel.
pub fn mac_binder_transaction<C: MacHost>(
    cx: &mut C,
    target: u32,
    call: bool,
    transfer: bool,
    fds: &[i32],
) -> Result<(), Errno> {
    if !mac_active() {
        return Ok(());
    }
    if call {
        mac_allow(cx, target, "binder", &["call"])?;
    }
    if transfer {
        mac_allow(cx, target, "binder", &["transfer"])?;
    }
    let source = cx.current_security().sid;
    for &fd in fds {
        if source != target {
            avc_check(cx, target, source, "fd", &["use"], None)?;
        }
        let access = cx.file_access(fd)?;
        if let Some((sid, class)) = fd_security(cx, fd)? {
            avc_check(cx, target, sid, class, access, None)?;
        }
    }
    Ok(())
}

/// `ptrace(2)`: `process { ptrace }` from the tracer onto the tracee.
pub fn mac_ptrace<C: MacHost>(cx: &C, tracer: u32, tracee: u32) -> Result<(), Errno> {
    if !mac_active() {
        return Ok(());
    }
    avc_check(cx, tracer, tracee, "process", &["ptrace"], None).map_err(|_| Errno::EPERM)
}

/// `mount(2)`: `dir { mounton }`.
pub fn mac_mount<C: MacHost>(cx: &mut C, target: &str) -> Result<(), Errno> {
    if !mac_active() {
        return Ok(());
    }
    mac_path(cx, target, true, &["mounton"])
}

/// Checks `execve(2)` domain transition and returns the new task SID.
pub fn mac_exec<C: MacHost>(cx: &mut C, path: &str) -> Result<u32, Errno> {
    let current = cx.current_security().sid;
    if !mac_active() {
        return Ok(current);
    }
    mac_walk(cx, path)?;
    let obj = cx.security_object(path, true, false)?;
    let file = inode_sid(cx, &obj);
    avc_check(cx, current, file, "file", &["execute"], Some(path))?;
    let Some(process) = SELINUX.lock().class_id("process") else {
        avc_check(cx, current, file, "file", &["execute_no_trans"], Some(path))?;
        return Ok(current);
    };
    let exec_sid = cx.current_security().exec_sid;
    let next = if exec_sid != 0 {
        exec_sid
    } else {
        let mut selinux = SELINUX.lock();
        match selinux.transition_sid(current, file, process, None) {
            Ok(next) => next,
            Err(_) if selinux.mode() == SelinuxMode::Permissive => return Ok(current),
            Err(_) => return Err(Errno::EACCES),
        }
    };
    if current == next {
        avc_check(cx, current, file, "file", &["execute_no_trans"], Some(path))?;
    } else {
        if cx.no_new_privs() {
            return Err(Errno::EACCES);
        }
        avc_check(cx, current, next, "process", &["transition"], Some(path))?;
        avc_check(cx, next, file, "file", &["entrypoint"], Some(path))?;
        let result = SELINUX
            .lock()
            .validate_transition(current, next, current, process);
        result.map_err(selinux_to_errno)?;
    }
    Ok(next)
}

/// The hooks as methods of the task they check.
pub trait MacHooks: MacHost + Sized {
    /// Whether a policy is loaded and checked.
    fn mac_active(&self) -> bool {
        mac_active()
    }

    /// The SID of the inode behind `obj`.
    fn inode_sid(&mut self, obj: &Object) -> u32 {
        inode_sid(self, obj)
    }

    /// Checks `perms` of `source` on `target`, auditing a denial.
    fn avc_check(
        &self,
        source: u32,
        target: u32,
        class: &str,
        perms: &[&str],
        path: Option<&str>,
    ) -> Result<(), Errno> {
        avc_check(self, source, target, class, perms, path)
    }

    /// Checks `perms` of the current task on `target`.
    fn mac_allow(&self, target: u32, class: &str, perms: &[&str]) -> Result<(), Errno> {
        mac_allow(self, target, class, perms)
    }

    /// Checks a `process` permission of the current task on itself.
    fn mac_self(&self, perm: &str) -> Result<(), Errno> {
        mac_self(self, perm)
    }

    /// Checks a `process` permission of the current task on `target`.
    fn mac_task(&self, target: u32, perm: &str) -> Result<(), Errno> {
        mac_task(self, target, perm)
    }

    /// Checks that `signal` may be sent to `target`.
    fn mac_signal(&self, target: u32, signal: u32) -> Result<(), Errno> {
        mac_signal(self, target, signal)
    }

    /// Checks that the current domain may use `capability`.
    fn mac_capable(&self, capability: u32) -> Result<(), Errno> {
        mac_capable(self, capability)
    }

    /// Checks `search` on every directory leading to `path`.
    fn mac_walk(&mut self, path: &str) -> Result<(), Errno> {
        mac_walk(self, path)
    }

    /// Checks `perms` on the inode at `path`.
    fn mac_path(&mut self, path: &str, follow: bool, perms: &[&str]) -> Result<(), Errno> {
        mac_path(self, path, follow, perms)
    }

    /// Checks that `path` may be opened with the given access.
    fn mac_open(
        &mut self,
        path: &str,
        follow: bool,
        read: bool,
        write: bool,
        append: bool,
    ) -> Result<(), Errno> {
        mac_open(self, path, follow, read, write, append)
    }

    /// SID and class of the object open at `fd`, if it is labeled.
    fn fd_security(&mut self, fd: i32) -> Result<Option<(u32, &'static str)>, Errno> {
        fd_security(self, fd)
    }

    /// SID and class of the object at `path`, if it is labeled.
    fn path_security(
        &mut self,
        path: &str,
        ext4: bool,
    ) -> Result<Option<(u32, &'static str)>, Errno> {
        path_security(self, path, ext4)
    }

    /// Checks `perms` on the object open at `fd`.
    fn mac_fd(&mut self, fd: i32, perms: &[&str]) -> Result<(), Errno> {
        mac_fd(self, fd, perms)
    }

    /// Checks creation of `path`; returns the label of the new inode.
    fn mac_create(
        &mut self,
        path: &str,
        kind: NodeKind,
        extra: &[&str],
    ) -> Result<Option<Vec<u8>>, Errno> {
        mac_create(self, path, kind, extra)
    }

    /// Checks a hard link from `old` to `new`.
    fn mac_link(&mut self, old: &str, new: &str) -> Result<(), Errno> {
        mac_link(self, old, new)
    }

    /// Checks the removal of `path`.
    fn mac_unlink(&mut self, path: &str, directory: bool) -> Result<(), Errno> {
        mac_unlink(self, path, directory)
    }

    /// Checks a rename from `old` to `new`.
    fn mac_rename(&mut self, old: &str, new: &str) -> Result<(), Errno> {
        mac_rename(self, old, new)
    }

    /// Checks a mapping with the given access.
    fn mac_map(
        &self,
        file: Option<(u32, &'static str)>,
        shared: bool,
        write: bool,
        execute: bool,
    ) -> Result<(), Errno> {
        mac_map(self, file, shared, write, execute)
    }

    /// Checks socket creation; returns the label of the socket.
    fn mac_socket_create(
        &self,
        domain: i32,
        kind: i32,
        protocol: i32,
    ) -> Result<ObjectSecurity, Errno> {
        mac_socket_create(self, domain, kind, protocol)
    }

    /// Checks `perm` on an open socket.
    fn mac_socket(&self, key: (u8, usize), perm: &str) -> Result<(), Errno> {
        mac_socket(self, key, perm)
    }

    /// Checks the messages of a netlink `send`.
    fn mac_netlink_send(&self, id: usize, data: &[u8]) -> Result<(), Errno> {
        mac_netlink_send(self, id, data)
    }

    /// Labels a new `memfd`.
    fn label_memfd(&self, id: usize) {
        label_memfd(self, id);
    }

    /// Checks that `tracer` may trace `tracee`.
    fn mac_ptrace(&self, tracer: u32, tracee: u32) -> Result<(), Errno> {
        mac_ptrace(self, tracer, tracee)
    }

    /// Checks a mount on `target`.
    fn mac_mount(&mut self, target: &str) -> Result<(), Errno> {
        mac_mount(self, target)
    }

    /// Checks execution of `path`; returns the domain of the new image.
    fn mac_exec(&mut self, path: &str) -> Result<u32, Errno> {
        mac_exec(self, path)
    }
}

impl<T: MacHost> MacHooks for T {}
