//! Task-binding runtime adapters for [`rusnux_fs::eventpoll`].

use super::file_table::{alloc_file, File};
use super::{
    signal, task, uaccess, KernelSyscallRuntime, FD_CLOEXEC, MAX_EPOLL_EVENTS, POLLERR, POLLHUP,
};
use crate::arch::IrqSafeSpinLock;
use crate::fs::FileOperations;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::size_of;
use rusnux_arch::{abi::EpollEvent, timer};
use rusnux_fs::eventpoll::EpollEntry;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::Stat;
use rusnux_uapi::linux::eventpoll::{
    EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLOUT, EPOLLPRI, EPOLL_CLOEXEC, EPOLL_CTL_DEL,
};

const POLLNVAL: i16 = 0x0020;

const _: () = {
    assert!(POLLERR as u32 == EPOLLERR);
    assert!(POLLHUP as u32 == EPOLLHUP);
};

/// An epoll instance: the descriptors it watches.
struct EventPoll {
    entries: IrqSafeSpinLock<Vec<EpollEntry>>,
}

impl FileOperations<KernelSyscallRuntime> for EventPoll {
    fn poll(&self, _file: &File, _rt: &mut KernelSyscallRuntime, _requested: i16) -> i16 {
        0
    }

    fn getattr(
        &self,
        _file: &File,
        _rt: &mut KernelSyscallRuntime,
        fd: i32,
        stat: &mut Stat,
    ) -> Result<(), Errno> {
        stat.st_ino = 1000 + fd as u64;
        stat.st_mode = 0o010_600;
        Ok(())
    }
}

pub(crate) fn sys_epoll_create1(rt: &mut KernelSyscallRuntime, flags: i32) -> Result<usize, Errno> {
    if flags & !EPOLL_CLOEXEC != 0 {
        return Err(Errno::EINVAL);
    }
    let fd_flags = if flags & EPOLL_CLOEXEC != 0 {
        FD_CLOEXEC
    } else {
        0
    };
    let epoll = EventPoll {
        entries: IrqSafeSpinLock::new(Vec::new()),
    };
    rt.fd_install(alloc_file(epoll, None, 0), fd_flags)
        .map(|fd| fd as usize)
}

pub(crate) fn sys_epoll_ctl(
    rt: &mut KernelSyscallRuntime,
    epfd: i32,
    op: i32,
    fd: i32,
    event: usize,
) -> Result<usize, Errno> {
    let event: EpollEvent = if op == EPOLL_CTL_DEL {
        EpollEvent::default()
    } else {
        uaccess::read_user_val(event)?
    };
    rt.with_file(epfd, |rt, file| {
        rt.with_file(fd, |_, target| {
            let epoll = file.private::<EventPoll>().ok_or(Errno::EINVAL)?;
            if Arc::ptr_eq(file, target) {
                return Err(Errno::EINVAL);
            }
            let mut entries = epoll.entries.lock();
            rusnux_fs::eventpoll::control(&mut entries, op, fd, event, MAX_EPOLL_EVENTS)
        })
    })
}

pub(crate) fn sys_epoll_pwait(
    rt: &mut KernelSyscallRuntime,
    epfd: i32,
    events: usize,
    maxevents: i32,
    timeout: i32,
    sigmask: usize,
    sigsetsize: usize,
) -> Result<usize, Errno> {
    rt.set_user_sigmask(sigmask, sigsetsize)?;
    let result = do_epoll_wait(rt, epfd, events, maxevents, timeout);
    rt.restore_saved_sigmask_unless(matches!(result, Ok(None) | Err(Errno::EINTR)));
    result.map(|ready| ready.unwrap_or(0))
}

/// `None` means the task blocked.
fn do_epoll_wait(
    rt: &mut KernelSyscallRuntime,
    epfd: i32,
    events: usize,
    maxevents: i32,
    timeout: i32,
) -> Result<Option<usize>, Errno> {
    let maxevents = usize::try_from(maxevents)
        .ok()
        .filter(|&max| max > 0)
        .ok_or(Errno::EINVAL)?;
    if events == 0 {
        return Err(Errno::EFAULT);
    }
    let snapshot = rt.epoll_entries(epfd)?;

    let mut ready = 0usize;
    for entry in snapshot {
        if ready >= maxevents {
            break;
        }
        let matched = rt.epoll_item_poll(&entry);
        if matched != 0 {
            let address = ready
                .checked_mul(size_of::<EpollEvent>())
                .and_then(|offset| events.checked_add(offset))
                .ok_or(Errno::EFAULT)?;
            uaccess::write_user_val(address, EpollEvent::new(matched, entry.data))?;
            ready += 1;
        }
    }

    if ready == 0 && timeout != 0 {
        if signal::has_unmasked_pending(rt) {
            return Err(Errno::EINTR);
        }
        if rt.unwind_on_exit {
            let deadline_ns = u64::try_from(timeout)
                .ok()
                .map(|ms| timer::uptime_ns().saturating_add(ms * 1_000_000));
            task::request_block(task::WaitRequest {
                reason: task::WaitReason::Epoll { epfd },
                deadline_ns,
            });
            return Ok(None);
        }
    }
    Ok(Some(ready))
}

impl KernelSyscallRuntime {
    /// Copy of what `epfd` watches.
    fn epoll_entries(&mut self, epfd: i32) -> Result<Vec<EpollEntry>, Errno> {
        self.with_file(epfd, |_, file| {
            let epoll = file.private::<EventPoll>().ok_or(Errno::EINVAL)?;
            let entries = epoll.entries.lock().clone();
            Ok(entries)
        })
    }

    /// The events `entry` reports now; zero if its descriptor is closed.
    fn epoll_item_poll(&mut self, entry: &EpollEntry) -> u32 {
        let wanted = entry.events & (EPOLLIN | EPOLLPRI | EPOLLOUT);
        let got = self.fd_poll_events(entry.fd, wanted as i16);
        if got & POLLNVAL != 0 {
            return 0;
        }
        u32::from(got as u16) & (wanted | EPOLLERR | EPOLLHUP)
    }

    /// Returns `true` if any descriptor registered in epoll instance `epfd` is currently ready.
    pub fn epoll_has_ready(&mut self, epfd: i32) -> bool {
        self.epoll_entries(epfd)
            .is_ok_and(|entries| entries.iter().any(|entry| self.epoll_item_poll(entry) != 0))
    }
}
