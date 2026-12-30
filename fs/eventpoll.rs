//! Interest lists of `epoll`, as in Linux `fs/eventpoll.c`.

use crate::internal::Current;
use crate::select::{fd_poll_events, POLLNVAL};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::size_of;
use rusnux_arch::abi::fcntl::FD_CLOEXEC;
use rusnux_arch::{abi::EpollEvent, timer, IrqSafeSpinLock};
use rusnux_linux::file::alloc_file;
use rusnux_linux::fs::{File, FileOperations};
use rusnux_linux::sched::{WaitReason, WaitRequest};
use rusnux_linux::uaccess;
use rusnux_uapi::errno::Errno;
use rusnux_uapi::linux::eventpoll::{
    EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLOUT, EPOLLPRI, EPOLL_CLOEXEC, EPOLL_CTL_ADD, EPOLL_CTL_DEL,
    EPOLL_CTL_MOD,
};
use rusnux_uapi::poll::{POLLERR, POLLHUP};
use rusnux_uapi::types::Stat;

/// Maximum number of descriptors registered in a single epoll instance.
pub const MAX_EPOLL_EVENTS: usize = 16;

#[derive(Clone, Copy, Debug)]
pub struct EpollEntry {
    pub fd: i32,
    pub events: u32,
    pub data: u64,
}

/// `epoll_ctl` on the list `entries`. `EPOLL_CTL_DEL` ignores `event`.
pub fn control(
    entries: &mut Vec<EpollEntry>,
    op: i32,
    fd: i32,
    event: EpollEvent,
    limit: usize,
) -> Result<usize, Errno> {
    let entry = EpollEntry {
        fd,
        events: event.events,
        data: event.data,
    };
    let found = entries.iter().position(|e| e.fd == fd);
    match (op, found) {
        (EPOLL_CTL_ADD, Some(_)) => return Err(Errno::EEXIST),
        (EPOLL_CTL_ADD, None) if entries.len() >= limit => return Err(Errno::ENOSPC),
        (EPOLL_CTL_ADD, None) => entries.push(entry),
        (EPOLL_CTL_MOD, Some(at)) => entries[at] = entry,
        (EPOLL_CTL_DEL, Some(at)) => {
            entries.remove(at);
        }
        (EPOLL_CTL_MOD | EPOLL_CTL_DEL, None) => return Err(Errno::ENOENT),
        _ => return Err(Errno::EINVAL),
    }
    Ok(0)
}

const _: () = {
    assert!(POLLERR as u32 == EPOLLERR);
    assert!(POLLHUP as u32 == EPOLLHUP);
};

/// An epoll instance: the descriptors it watches.
struct EventPoll {
    entries: IrqSafeSpinLock<Vec<EpollEntry>>,
}

impl<C: Current> FileOperations<C> for EventPoll {
    fn poll(&self, _file: &File<C>, _rt: &mut C, _requested: i16) -> i16 {
        0
    }

    fn getattr(&self, _file: &File<C>, _rt: &mut C, fd: i32, stat: &mut Stat) -> Result<(), Errno> {
        stat.st_ino = 1000 + fd as u64;
        stat.st_mode = 0o010_600;
        Ok(())
    }
}

/// `epoll_create1(2)`.
pub fn sys_epoll_create1<C: Current>(rt: &mut C, flags: i32) -> Result<usize, Errno> {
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

/// `epoll_ctl(2)`.
pub fn sys_epoll_ctl<C: Current>(
    rt: &mut C,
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
            control(&mut entries, op, fd, event, MAX_EPOLL_EVENTS)
        })
    })
}

/// `epoll_pwait(2)`.
pub fn sys_epoll_pwait<C: Current>(
    rt: &mut C,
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
fn do_epoll_wait<C: Current>(
    rt: &mut C,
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
    let snapshot = epoll_entries(rt, epfd)?;

    let mut ready = 0usize;
    for entry in snapshot {
        if ready >= maxevents {
            break;
        }
        let matched = epoll_item_poll(rt, &entry);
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
        if rt.signal_pending() {
            return Err(Errno::EINTR);
        }
        if rt.may_block() {
            let deadline_ns = u64::try_from(timeout)
                .ok()
                .map(|ms| timer::uptime_ns().saturating_add(ms * 1_000_000));
            rt.request_block(WaitRequest {
                reason: WaitReason::Epoll { epfd },
                deadline_ns,
            });
            return Ok(None);
        }
    }
    Ok(Some(ready))
}

/// Copy of what `epfd` watches.
fn epoll_entries<C: Current>(rt: &mut C, epfd: i32) -> Result<Vec<EpollEntry>, Errno> {
    rt.with_file(epfd, |_, file| {
        let epoll = file.private::<EventPoll>().ok_or(Errno::EINVAL)?;
        let entries = epoll.entries.lock().clone();
        Ok(entries)
    })
}

/// The events `entry` reports now; zero if its descriptor is closed.
fn epoll_item_poll<C: Current>(rt: &mut C, entry: &EpollEntry) -> u32 {
    let wanted = entry.events & (EPOLLIN | EPOLLPRI | EPOLLOUT);
    let got = fd_poll_events(rt, entry.fd, wanted as i16);
    if got & POLLNVAL != 0 {
        return 0;
    }
    u32::from(got as u16) & (wanted | EPOLLERR | EPOLLHUP)
}

/// Returns `true` if any descriptor registered in epoll instance `epfd` is currently ready.
pub fn epoll_has_ready<C: Current>(rt: &mut C, epfd: i32) -> bool {
    epoll_entries(rt, epfd)
        .is_ok_and(|entries| entries.iter().any(|entry| epoll_item_poll(rt, entry) != 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_reports_duplicates_full_sets_and_missing_entries() {
        let mut entries = Vec::new();
        let event = EpollEvent::new(1, 9);
        let mut run = |op, fd| control(&mut entries, op, fd, event, 1);
        assert_eq!(run(EPOLL_CTL_ADD, 3), Ok(0));
        assert_eq!(run(EPOLL_CTL_ADD, 3), Err(Errno::EEXIST));
        assert_eq!(run(EPOLL_CTL_ADD, 4), Err(Errno::ENOSPC));
        assert_eq!(run(EPOLL_CTL_MOD, 4), Err(Errno::ENOENT));
        assert_eq!(run(9, 3), Err(Errno::EINVAL));
        assert_eq!(run(EPOLL_CTL_DEL, 3), Ok(0));
        assert_eq!(run(EPOLL_CTL_DEL, 3), Err(Errno::ENOENT));
        assert!(entries.is_empty());
    }
}
