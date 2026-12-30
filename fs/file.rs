use super::eventpoll::EpollEntry;
use super::{KernelSyscallRuntime, FD_CLOEXEC, MAX_ASHMEM, O_CLOEXEC};
use crate::global::Global;
use alloc::string::String;
use alloc::vec::Vec;
use rusnux_ipc::ashmem::AshmemRuntimeTable;
use rusnux_linux_compat::errno::Errno;

/// Global `/dev/ashmem` runtime region table.
pub(crate) static ASHMEM: Global<AshmemRuntimeTable> =
    Global::new(|| AshmemRuntimeTable::new(MAX_ASHMEM));

#[derive(Clone, Debug)]
pub(super) struct FdEntry {
    pub(super) kind: FdKind,
    pub(super) fd_flags: i32,
    pub(super) status_flags: i32,
}

impl FdEntry {
    pub(super) fn new(kind: FdKind, fd_flags: i32, status_flags: i32) -> Self {
        Self {
            kind,
            fd_flags,
            status_flags,
        }
    }
}

#[derive(Clone, Debug)]
pub(super) enum FdKind {
    Stdin,
    Stdout,
    Stderr,
    VfsFile { path: String, offset: u64 },
    Epoll { entries: Vec<EpollEntry> },
    PipeRead { id: usize },
    PipeWrite { id: usize },
    Memfd { id: usize, offset: usize },
    UnixSock { id: usize },
    NetlinkSock { id: usize },
    InetSock { id: usize },
    Binder { instance_id: u32, offset: usize },
    Ashmem { id: usize, offset: usize },
    SelinuxNode { name: String, offset: usize, reply: Vec<u8> },
    Ext4File { path: String, offset: u64 },
    /// `/proc/<pid>/attr/*`; `attr` indexes `procfs::ATTRS`.
    ProcAttr { pid: u64, attr: usize, offset: usize },
    EventFd { id: usize },
    Namespace { kind: crate::nsproxy::NsKind, id: u32 },
    Bpf { obj: rusnux_bpf::ObjRef },
}

pub(super) fn sys_close_range(
    rt: &mut KernelSyscallRuntime,
    first: u32,
    last: u32,
    flags: u32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if first > last {
        return Err(Errno::EINVAL);
    }
    let cloexec_only = (flags & 4) != 0; // CLOSE_RANGE_CLOEXEC
    let mut to_drop = Vec::new();
    {
        let mut files = rt.files.lock();
        let start = first as usize;
        let end = (last as usize).min(files.fds.len().saturating_sub(1));
        if start <= end {
            for fd in start..=end {
                if cloexec_only {
                    if let Some(Some(entry)) = files.fds.get_mut(fd) {
                        entry.fd_flags |= FD_CLOEXEC;
                    }
                } else if let Some(entry) = files.fds.get_mut(fd).and_then(Option::take) {
                    to_drop.push(entry.kind);
                }
            }
        }
    }
    for kind in to_drop {
        rt.drop_fd_kind(kind);
    }
    Ok(0)
}

pub(super) fn sys_dup(rt: &mut KernelSyscallRuntime, oldfd: i32) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if oldfd < 0 {
        return Err(Errno::EBADF);
    }
    let (old_kind, status_flags) = {
        let files = rt.files.lock();
        let Some(Some(old_entry)) = files.fds.get(oldfd as usize) else {
            return Err(Errno::EBADF);
        };
        (old_entry.kind.clone(), old_entry.status_flags)
    };
    let new_kind = rt.clone_fd_ref(&old_kind);
    match rt.alloc_fd_from(0, new_kind.clone(), 0, status_flags) {
        Ok(fd) => Ok(fd as usize),
        Err(e) => {
            rt.drop_fd_kind(new_kind);
            Err(e)
        }
    }
}

pub(super) fn sys_dup3(
    rt: &mut KernelSyscallRuntime,
    oldfd: i32,
    newfd: i32,
    flags: i32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    let (old_kind, status_flags) = {
        let files = rt.files.lock();
        if oldfd < 0 || newfd < 0 || (newfd as usize) >= files.fds.len() {
            return Err(Errno::EBADF);
        }
        if oldfd == newfd || (flags & !O_CLOEXEC) != 0 {
            return Err(Errno::EINVAL);
        }
        let Some(Some(old_entry)) = files.fds.get(oldfd as usize) else {
            return Err(Errno::EBADF);
        };
        (old_entry.kind.clone(), old_entry.status_flags)
    };
    let fd_flags = if (flags & O_CLOEXEC) != 0 {
        FD_CLOEXEC
    } else {
        0
    };
    let new_kind = rt.clone_fd_ref(&old_kind);
    let prev = rt.files.lock().fds[newfd as usize].take();
    if let Some(prev) = prev {
        rt.drop_fd_kind(prev.kind);
    }
    rt.files.lock().fds[newfd as usize] = Some(FdEntry::new(new_kind, fd_flags, status_flags));
    Ok(newfd as usize)
}

impl KernelSyscallRuntime {
    pub(super) fn alloc_fd(&mut self, kind: FdKind) -> Result<i32, Errno> {
        self.alloc_fd_from(0, kind, 0, 0)
    }

    /// Validates `src_fd`, clones its [`FdKind`], and increments its underlying reference count
    /// for transfer over Binder or `AF_UNIX` `SCM_RIGHTS`.
    pub(super) fn dup_fd_kind(&mut self, src_fd: i32) -> Result<FdKind, Errno> {
        if src_fd < 0 {
            return Err(Errno::EBADF);
        }
        let kind = match self.files.lock().fds.get(src_fd as usize).and_then(Option::as_ref) {
            Some(entry) => entry.kind.clone(),
            None => return Err(Errno::EBADF),
        };
        Ok(self.clone_fd_ref(&kind))
    }

    /// Installs a previously duplicated [`FdKind`] into the lowest free FD slot.
    ///
    /// Drops the transferred reference cleanly if the FD table is full (`EMFILE`).
    pub(super) fn install_transferred_fd(
        &mut self,
        kind: FdKind,
        cloexec: bool,
    ) -> Result<i32, Errno> {
        let fd_flags = if cloexec { FD_CLOEXEC } else { 0 };
        {
            let mut files = self.files.lock();
            for i in 0..files.fds.len() {
                if files.fds[i].is_none() {
                    files.fds[i] = Some(FdEntry::new(kind, fd_flags, 0));
                    return Ok(i as i32);
                }
            }
        }
        self.drop_fd_kind(kind);
        Err(Errno::EMFILE)
    }

    pub(super) fn alloc_fd_from(
        &mut self,
        min_fd: usize,
        kind: FdKind,
        fd_flags: i32,
        status_flags: i32,
    ) -> Result<i32, Errno> {
        let mut files = self.files.lock();
        if min_fd >= files.fds.len() {
            return Err(Errno::EINVAL);
        }
        for i in min_fd..files.fds.len() {
            if files.fds[i].is_none() {
                files.fds[i] = Some(FdEntry::new(kind, fd_flags, status_flags));
                return Ok(i as i32);
            }
        }
        Err(Errno::EMFILE)
    }

    pub(super) fn clone_fd_ref(&mut self, kind: &FdKind) -> FdKind {
        match kind {
            FdKind::PipeRead { id } => {
                crate::pipe::PIPES.lock().inc_reader(*id);
                FdKind::PipeRead { id: *id }
            }
            FdKind::PipeWrite { id } => {
                crate::pipe::PIPES.lock().inc_writer(*id);
                FdKind::PipeWrite { id: *id }
            }
            FdKind::Memfd { id, offset } => {
                crate::memfd::MEMFDS.lock().inc_ref(*id);
                FdKind::Memfd {
                    id: *id,
                    offset: *offset,
                }
            }
            FdKind::UnixSock { id } => {
                crate::af_unix::UNIX_SOCKS.lock().inc_ref(*id);
                FdKind::UnixSock { id: *id }
            }
            FdKind::NetlinkSock { id } => {
                crate::socket::NETLINK_SOCKS.lock().inc_ref(*id);
                FdKind::NetlinkSock { id: *id }
            }
            FdKind::InetSock { id } => {
                crate::socket::INET_SOCKS.lock().inc_ref(*id);
                FdKind::InetSock { id: *id }
            }
            FdKind::Binder {
                instance_id,
                offset,
            } => {
                crate::binder_file::binder_inc_open(*instance_id, self.pid as i32);
                FdKind::Binder {
                    instance_id: *instance_id,
                    offset: *offset,
                }
            }
            FdKind::Ashmem { id, offset } => {
                ASHMEM.lock().inc_ref(*id);
                FdKind::Ashmem {
                    id: *id,
                    offset: *offset,
                }
            }
            FdKind::EventFd { id } => {
                crate::eventfd::EVENTFDS.lock().inc_ref(*id);
                FdKind::EventFd { id: *id }
            }
            FdKind::Namespace { kind, id } => {
                crate::nsproxy::NS_TABLES.lock().get(*kind, *id);
                FdKind::Namespace { kind: *kind, id: *id }
            }
            FdKind::Bpf { obj } => {
                crate::bpf_syscall::BPF.lock().get(*obj);
                FdKind::Bpf { obj: *obj }
            }
            other => other.clone(),
        }
    }

    pub(super) fn drop_fd_kind(&mut self, kind: FdKind) {
        let mut pending = alloc::vec![kind];
        while let Some(cur) = pending.pop() {
            match cur {
                FdKind::PipeRead { id } => {
                    crate::pipe::pipe_close_reader(id);
                    let _ = crate::task::SCHEDULER.lock().wake_matching(|t| {
                        matches!(t.wait_reason, crate::task::WaitReason::Pipe { id: wid, write: true } if wid == id)
                    });
                }
                FdKind::PipeWrite { id } => {
                    crate::pipe::pipe_close_writer(id);
                    let _ = crate::task::SCHEDULER.lock().wake_matching(|t| {
                        matches!(t.wait_reason, crate::task::WaitReason::Pipe { id: wid, write: false } if wid == id)
                    });
                }
                FdKind::Memfd { id, .. } => crate::memfd::MEMFDS.lock().close(id),
                FdKind::UnixSock { id } => {
                    let drained = crate::af_unix::UNIX_SOCKS.lock().close_take_fds(id);
                    pending.extend(drained);
                }
                FdKind::NetlinkSock { id } => crate::socket::NETLINK_SOCKS.lock().close(id),
                FdKind::InetSock { id } => {
                    crate::socket::INET_SOCKS.lock().close(id);
                    self.release_inet_meta(id);
                }
                FdKind::Namespace { kind, id } => crate::nsproxy::NS_TABLES.lock().put(kind, id),
                FdKind::Bpf { obj } => crate::bpf_syscall::BPF.lock().put(obj),
                FdKind::Ashmem { id, .. } => {
                    let _ = ASHMEM.lock().close_with(id, crate::mm::pmm::pmm_free_frame);
                }
                FdKind::EventFd { id } => crate::eventfd::EVENTFDS.lock().close(id),
                FdKind::Binder { instance_id, .. } => {
                    crate::binder_file::binder_dec_open_and_maybe_unregister(
                        instance_id,
                        self.pid as i32,
                    );
                }
                _ => {}
            }
        }
    }
}
