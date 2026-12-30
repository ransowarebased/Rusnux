use super::file::{FdEntry, FdKind};
use super::{signal, task, uaccess, KernelSyscallRuntime, MAX_EPOLL_EVENTS, POLLERR, POLLHUP};
use alloc::vec::Vec;
use core::mem::size_of;
use rusnux_arch_aarch64::timer;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::EpollEvent;

const EPOLL_CTL_ADD: i32 = 1;
const EPOLL_CTL_DEL: i32 = 2;
const EPOLL_CTL_MOD: i32 = 3;
const EPOLLIN: u32 = 0x001;
const EPOLLPRI: u32 = 0x002;
const EPOLLOUT: u32 = 0x004;
const EPOLLERR: u32 = 0x008;
const EPOLLHUP: u32 = 0x010;
const POLLNVAL: i16 = 0x0020;

const _: () = {
    assert!(POLLERR as u32 == EPOLLERR);
    assert!(POLLHUP as u32 == EPOLLHUP);
};

#[derive(Clone, Copy, Debug)]
pub(super) struct EpollEntry {
    pub(super) fd: i32,
    pub(super) events: u32,
    pub(super) data: u64,
}

pub(super) fn sys_epoll_create1(
    rt: &mut KernelSyscallRuntime,
    _flags: i32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    let fd = rt.alloc_fd(FdKind::Epoll {
        entries: Vec::new(),
    })?;
    Ok(fd as usize)
}

pub(super) fn sys_epoll_ctl(
    rt: &mut KernelSyscallRuntime,
    epfd: i32,
    op: i32,
    fd: i32,
    event: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if epfd < 0 || (epfd as usize) >= rt.files.lock().fds.len() {
        return Err(Errno::EBADF);
    }
    let mut files = rt.files.lock();
    let Some(FdEntry {
        kind: FdKind::Epoll { entries },
        ..
    }) = files.fds[epfd as usize].as_mut()
    else {
        return Err(Errno::EINVAL);
    };
    match op {
        EPOLL_CTL_ADD => {
            if event == 0 {
                return Err(Errno::EFAULT);
            }
            if entries.iter().any(|e| e.fd == fd) {
                return Err(Errno::EEXIST);
            }
            if entries.len() >= MAX_EPOLL_EVENTS {
                return Err(Errno::ENOSPC);
            }
            let ev: EpollEvent = uaccess::read_user_val(event)?;
            entries.push(EpollEntry {
                fd,
                events: ev.events,
                data: ev.data,
            });
            Ok(0)
        }
        EPOLL_CTL_MOD => {
            let ev: EpollEvent = uaccess::read_user_val(event)?;
            let entry = entries
                .iter_mut()
                .find(|e| e.fd == fd)
                .ok_or(Errno::ENOENT)?;
            entry.events = ev.events;
            entry.data = ev.data;
            Ok(0)
        }
        EPOLL_CTL_DEL => {
            let pos = entries
                .iter()
                .position(|e| e.fd == fd)
                .ok_or(Errno::ENOENT)?;
            entries.remove(pos);
            Ok(0)
        }
        _ => Err(Errno::EINVAL),
    }
}

pub(super) fn sys_epoll_pwait(
    rt: &mut KernelSyscallRuntime,
    epfd: i32,
    events: usize,
    maxevents: i32,
    timeout: i32,
    sigmask: usize,
    sigsetsize: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if events == 0 || maxevents <= 0 {
        return Err(Errno::EINVAL);
    }
    let snapshot: Vec<EpollEntry> = match rt.files.lock().fds.get(epfd as usize).and_then(|s| s.as_ref()) {
        Some(FdEntry {
            kind: FdKind::Epoll { entries },
            ..
        }) => entries.clone(),
        _ => return Err(Errno::EBADF),
    };
    let saved_mask = if sigmask != 0 && sigsetsize == 8 {
        let prev = rt.sig_mask;
        let next: u64 = uaccess::read_user_val(sigmask)?;
        rt.sig_mask = next;
        Some(prev)
    } else {
        None
    };

    let mut ready = 0usize;
    let mut err: Option<Errno> = None;
    for entry in snapshot {
        if ready >= maxevents as usize {
            break;
        }
        let req_i16 = (entry.events & (EPOLLIN | EPOLLPRI | EPOLLOUT)) as i16;
        let rev = rt.fd_poll_events(entry.fd, req_i16);
        if (rev & POLLNVAL) != 0 {
            continue;
        }
        let interest = (entry.events & (EPOLLIN | EPOLLPRI | EPOLLOUT)) | EPOLLERR | EPOLLHUP;
        let matched = u32::from(rev as u16) & interest;
        if matched != 0 {
            let out_ev = EpollEvent {
                events: matched,
                _pad: 0,
                data: entry.data,
            };
            let dst = ready
                .checked_mul(size_of::<EpollEvent>())
                .and_then(|off| events.checked_add(off));
            match dst {
                Some(addr) => {
                    if let Err(e) = uaccess::write_user_val(addr, out_ev) {
                        err = Some(e);
                        break;
                    }
                    ready += 1;
                }
                None => {
                    err = Some(Errno::EFAULT);
                    break;
                }
            }
        }
    }

    if err.is_none() && ready == 0 && timeout != 0 {
        if signal::has_unmasked_pending(rt) {
            err = Some(Errno::EINTR);
        } else if rt.unwind_on_exit {
            let deadline_ns = if timeout > 0 {
                Some(timer::uptime_ns().saturating_add((timeout as u64).saturating_mul(1_000_000)))
            } else {
                None
            };
            task::request_block(task::WaitRequest {
                reason: task::WaitReason::Epoll { epfd },
                deadline_ns,
            });
        }
    }

    if let Some(prev) = saved_mask {
        rt.sig_mask = prev;
    }
    if let Some(e) = err {
        return Err(e);
    }
    Ok(ready)
}

impl KernelSyscallRuntime {
    /// Returns `true` if any descriptor registered in epoll instance `epfd` is currently ready.
    pub fn epoll_has_ready(&mut self, epfd: i32) -> bool {
        let snapshot = {
            let files = self.files.lock();
            let Some(FdEntry {
                kind: FdKind::Epoll { entries },
                ..
            }) = files.fds.get(epfd as usize).and_then(|s| s.as_ref())
            else {
                return false;
            };
            entries.clone()
        };
        for entry in snapshot {
            let req = (entry.events & (EPOLLIN | EPOLLPRI | EPOLLOUT)) as i16;
            let rev = self.fd_poll_events(entry.fd, req);
            if (rev & POLLNVAL) != 0 {
                continue;
            }
            let interest = (entry.events & (EPOLLIN | EPOLLPRI | EPOLLOUT)) | EPOLLERR | EPOLLHUP;
            if (u32::from(rev as u16) & interest) != 0 {
                return true;
            }
        }
        false
    }
}
