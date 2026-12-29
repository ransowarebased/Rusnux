use super::file::{FdEntry, FdKind};
use super::{uaccess, KernelSyscallRuntime, MAX_EPOLL_EVENTS};
use alloc::vec::Vec;
use core::mem::size_of;
use rusnux_arch_aarch64::timer;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::EpollEvent;

const EPOLL_CTL_ADD: i32 = 1;
const EPOLL_CTL_DEL: i32 = 2;
const EPOLL_CTL_MOD: i32 = 3;
const EPOLLIN: u32 = 0x001;
const EPOLLOUT: u32 = 0x004;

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
    if epfd < 0 || (epfd as usize) >= rt.fds.len() {
        return Err(Errno::EBADF);
    }
    let Some(FdEntry {
        kind: FdKind::Epoll { entries },
        ..
    }) = rt.fds[epfd as usize].as_mut()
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
    _sigmask: usize,
    _sigsetsize: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if events == 0 || maxevents <= 0 {
        return Err(Errno::EINVAL);
    }
    let snapshot: Vec<EpollEntry> = match rt.fds.get(epfd as usize).and_then(|s| s.as_ref()) {
        Some(FdEntry {
            kind: FdKind::Epoll { entries },
            ..
        }) => entries.clone(),
        _ => return Err(Errno::EBADF),
    };
    let mut ready = 0usize;
    for entry in snapshot {
        if ready >= maxevents as usize {
            break;
        }
        let mask = entry.events & (EPOLLIN | EPOLLOUT);
        if mask != 0 {
            let out_ev = EpollEvent {
                events: mask,
                _pad: 0,
                data: entry.data,
            };
            let offset = ready
                .checked_mul(size_of::<EpollEvent>())
                .ok_or(Errno::EFAULT)?;
            let dst = events.checked_add(offset).ok_or(Errno::EFAULT)?;
            uaccess::write_user_val(dst, out_ev)?;
            ready += 1;
        }
    }
    if ready == 0 && timeout > 0 {
        timer::delay_us((timeout as u64).min(10) * 1_000);
    }
    Ok(ready)
}
