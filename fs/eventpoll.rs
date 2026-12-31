//! Interest lists of `epoll`, as in Linux `fs/eventpoll.c`.

use crate::internal::Current;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::mem::size_of;
use rusnux_arch::abi::fcntl::FD_CLOEXEC;
use rusnux_arch::{abi::EpollEvent, timer, IrqSafeSpinLock};
use rusnux_linux::file::alloc_file;
use rusnux_linux::fs::{File, FileContext, FileOperations};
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

/// One watched `(file, fd)` pair, as Linux keys them. The reference is weak:
/// the item goes away with the file, not with the descriptor.
struct EpItem<F> {
    file: Weak<F>,
    fd: i32,
    events: u32,
    data: u64,
}

impl<F> Clone for EpItem<F> {
    fn clone(&self) -> Self {
        Self {
            file: self.file.clone(),
            fd: self.fd,
            events: self.events,
            data: self.data,
        }
    }
}

/// `epoll_ctl` on the list `items` for `fd`, which names `file` now.
/// `EPOLL_CTL_DEL` ignores `event`.
fn control<F>(
    items: &mut Vec<EpItem<F>>,
    op: i32,
    file: &Arc<F>,
    fd: i32,
    event: EpollEvent,
    limit: usize,
) -> Result<usize, Errno> {
    items.retain(|item| item.file.strong_count() > 0);
    let found = items
        .iter()
        .position(|item| item.fd == fd && core::ptr::eq(item.file.as_ptr(), Arc::as_ptr(file)));
    let item = EpItem {
        file: Arc::downgrade(file),
        fd,
        events: event.events,
        data: event.data,
    };
    match (op, found) {
        (EPOLL_CTL_ADD, Some(_)) => return Err(Errno::EEXIST),
        (EPOLL_CTL_ADD, None) if items.len() >= limit => return Err(Errno::ENOSPC),
        (EPOLL_CTL_ADD, None) => items.push(item),
        (EPOLL_CTL_MOD, Some(at)) => items[at] = item,
        (EPOLL_CTL_DEL, Some(at)) => {
            items.remove(at);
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

/// An epoll instance: the files it watches.
struct EventPoll<C: FileContext> {
    items: IrqSafeSpinLock<Vec<EpItem<File<C>>>>,
}

impl<C: Current> FileOperations<C> for EventPoll<C> {
    fn poll(&self, _file: &File<C>, _rt: &mut C, _requested: i16) -> i16 {
        0
    }

    fn getattr(&self, _file: &File<C>, _rt: &mut C, fd: i32, stat: &mut Stat) -> Result<(), Errno> {
        stat.st_ino = 1000 + u64::try_from(fd).map_err(|_| Errno::EBADF)?;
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
    let epoll = EventPoll::<C> {
        items: IrqSafeSpinLock::new(Vec::new()),
    };
    rt.fd_install(alloc_file(epoll, None, 0), fd_flags)
        .and_then(|fd| usize::try_from(fd).map_err(|_| Errno::EBADF))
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
        rt.with_file(fd, |rt, target| {
            if !target.f_op.can_poll(target, rt) {
                return Err(Errno::EPERM);
            }
            let epoll = file.private::<EventPoll<C>>().ok_or(Errno::EINVAL)?;
            if Arc::ptr_eq(file, target) {
                return Err(Errno::EINVAL);
            }
            let mut items = epoll.items.lock();
            control(&mut items, op, target, fd, event, MAX_EPOLL_EVENTS)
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
    let restarted = rt.poll_end_ns().take();
    let end = restarted.or_else(|| {
        u64::try_from(timeout)
            .ok()
            .map(|ms| timer::uptime_ns().saturating_add(ms * 1_000_000))
    });
    rt.set_user_sigmask(sigmask, sigsetsize)?;
    let result = do_epoll_wait(rt, epfd, events, maxevents, end);
    rt.restore_saved_sigmask_unless(matches!(result, Ok(None) | Err(Errno::EINTR)));
    result.map(|ready| ready.unwrap_or(0))
}

/// Scans until something is ready or `end` passes. `None` means the task
/// blocked and the call will restart.
fn do_epoll_wait<C: Current>(
    rt: &mut C,
    epfd: i32,
    events: usize,
    maxevents: i32,
    end: Option<u64>,
) -> Result<Option<usize>, Errno> {
    let maxevents = usize::try_from(maxevents)
        .ok()
        .filter(|&max| max > 0)
        .ok_or(Errno::EINVAL)?;
    if events == 0 {
        return Err(Errno::EFAULT);
    }
    let snapshot = epoll_items(rt, epfd)?;

    let mut ready = 0usize;
    for item in snapshot {
        if ready >= maxevents {
            break;
        }
        let matched = epoll_item_poll(rt, &item);
        if matched != 0 {
            let address = ready
                .checked_mul(size_of::<EpollEvent>())
                .and_then(|offset| events.checked_add(offset))
                .ok_or(Errno::EFAULT)?;
            uaccess::write_user_val(address, EpollEvent::new(matched, item.data))?;
            ready += 1;
        }
    }

    if ready == 0 && end.is_none_or(|end| timer::uptime_ns() < end) {
        if rt.signal_pending() {
            return Err(Errno::EINTR);
        }
        if rt.may_block() {
            *rt.poll_end_ns() = end;
            rt.request_block(WaitRequest {
                reason: WaitReason::Epoll { epfd },
                deadline_ns: end,
            });
            return Ok(None);
        }
    }
    Ok(Some(ready))
}

/// Copy of what `epfd` watches.
fn epoll_items<C: Current>(rt: &mut C, epfd: i32) -> Result<Vec<EpItem<File<C>>>, Errno> {
    rt.with_file(epfd, |_, file| {
        let epoll = file.private::<EventPoll<C>>().ok_or(Errno::EINVAL)?;
        let items = epoll.items.lock().clone();
        Ok(items)
    })
}

/// The events `item` reports now; zero if its file is gone.
fn epoll_item_poll<C: Current>(rt: &mut C, item: &EpItem<File<C>>) -> u32 {
    let Some(file) = item.file.upgrade() else {
        return 0;
    };
    let wanted = item.events & (EPOLLIN | EPOLLPRI | EPOLLOUT);
    let got = file.f_op.poll(&file, rt, wanted as i16);
    rt.fput(file);
    u32::from(got.cast_unsigned()) & (wanted | EPOLLERR | EPOLLHUP)
}

/// Returns `true` if any file watched by epoll instance `epfd` is currently ready.
pub fn epoll_has_ready<C: Current>(rt: &mut C, epfd: i32) -> bool {
    epoll_items(rt, epfd).is_ok_and(|items| items.iter().any(|item| epoll_item_poll(rt, item) != 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_reports_duplicates_full_sets_and_missing_entries() {
        let mut items = Vec::new();
        let (file, other) = (Arc::new(0u8), Arc::new(0u8));
        let event = EpollEvent::new(1, 9);
        let mut run = |op, file, fd| control(&mut items, op, file, fd, event, 1);
        assert_eq!(run(EPOLL_CTL_ADD, &file, 3), Ok(0));
        assert_eq!(run(EPOLL_CTL_ADD, &file, 3), Err(Errno::EEXIST));
        assert_eq!(run(EPOLL_CTL_ADD, &file, 4), Err(Errno::ENOSPC));
        assert_eq!(run(EPOLL_CTL_MOD, &file, 4), Err(Errno::ENOENT));
        assert_eq!(run(EPOLL_CTL_MOD, &other, 3), Err(Errno::ENOENT));
        assert_eq!(run(9, &file, 3), Err(Errno::EINVAL));
        assert_eq!(run(EPOLL_CTL_DEL, &file, 3), Ok(0));
        assert_eq!(run(EPOLL_CTL_DEL, &file, 3), Err(Errno::ENOENT));
        assert!(items.is_empty());
    }

    #[test]
    fn items_are_keyed_by_file_and_descriptor() {
        let mut items = Vec::new();
        let (old, new) = (Arc::new(0u8), Arc::new(0u8));
        let event = EpollEvent::new(1, 9);
        assert_eq!(control(&mut items, EPOLL_CTL_ADD, &old, 3, event, 4), Ok(0));
        // The number now names another file while the first one is still open.
        assert_eq!(control(&mut items, EPOLL_CTL_ADD, &new, 3, event, 4), Ok(0));
        assert_eq!(items.len(), 2);
        // Releasing a file drops its item and frees its place.
        drop(old);
        assert_eq!(control(&mut items, EPOLL_CTL_ADD, &new, 4, event, 2), Ok(0));
        assert_eq!(items.len(), 2);
    }
}
