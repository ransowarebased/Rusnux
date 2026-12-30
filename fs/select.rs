use super::file::FdKind;
use super::{signal, task, uaccess, KernelSyscallRuntime, POLLERR, POLLHUP};
use crate::vfs::{char_dev::mkdev, NodeKind};
use core::mem::size_of;
use rusnux_arch_aarch64::{timer, usermode};
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::Timespec;

// `poll` / `ppoll` event flags (Linux AArch64 ABI).
const POLLIN: i16 = 0x0001;
const POLLOUT: i16 = 0x0004;
const POLLNVAL: i16 = 0x0020;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

const _: () = {
    assert!(size_of::<PollFd>() == 8);
};

pub(super) fn sys_ppoll(
    rt: &mut KernelSyscallRuntime,
    fds: usize,
    nfds: usize,
    tmo_p: usize,
    sigmask: usize,
    sigsetsize: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if nfds > 1024 {
        return Err(Errno::EINVAL);
    }
    if fds == 0 && nfds > 0 {
        return Err(Errno::EFAULT);
    }
    let saved_mask = if sigmask != 0 && sigsetsize == 8 {
        let prev = rt.sig_mask;
        let next: u64 = uaccess::read_user_val(sigmask)?;
        rt.sig_mask = next;
        Some(prev)
    } else {
        None
    };
    let deadline_ns: Option<u64> = if tmo_p != 0 {
        let ts: Timespec = uaccess::read_user_val(tmo_p)?;
        if ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
            if let Some(prev) = saved_mask {
                rt.sig_mask = prev;
            }
            return Err(Errno::EINVAL);
        }
        let dur_ns = (ts.tv_sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec as u64);
        Some(timer::uptime_ns().saturating_add(dur_ns))
    } else {
        None
    };
    let wait_enabled = crate::tty_io::TTY.lock().serial_shell && usermode::is_user_mode_active();
    let other_runnable =
        crate::task::SCHEDULER.lock().has_runnable_other(rt.tid) || task::has_other_runnable_task(rt.tid);
    let mut interrupted = false;
    let ready = loop {
        let mut ready = 0usize;
        let mut watches_stdin = false;
        for i in 0..nfds {
            let addr = fds
                .checked_add(i.checked_mul(size_of::<PollFd>()).ok_or(Errno::EFAULT)?)
                .ok_or(Errno::EFAULT)?;
            let mut pfd: PollFd = uaccess::read_user_val(addr)?;
            if pfd.fd >= 0 && rt.fd_is_tty_in(pfd.fd) && (pfd.events & POLLIN) != 0 {
                watches_stdin = true;
            }
            pfd.revents = if pfd.fd < 0 {
                0
            } else {
                rt.fd_poll_events(pfd.fd, pfd.events)
            };
            if pfd.revents != 0 {
                ready += 1;
            }
            uaccess::write_user_val(addr, pfd)?;
        }
        if ready > 0 {
            break ready;
        }
        if let Some(deadline) = deadline_ns {
            if timer::uptime_ns() >= deadline {
                break ready;
            }
        }
        if signal::has_unmasked_pending(rt) {
            interrupted = true;
            break 0;
        }
        if rt.unwind_on_exit && other_runnable && (deadline_ns.is_some() || watches_stdin) {
            task::request_block(task::WaitRequest {
                reason: task::WaitReason::Poll,
                deadline_ns,
            });
            break 0;
        }
        if !wait_enabled {
            break ready;
        }
        if deadline_ns.is_none() && !watches_stdin {
            // Avoid single-core infinite spin when no console input fd is being polled.
            break ready;
        }
        if watches_stdin {
            let _ = rt.stdin_has_byte();
        }
        core::hint::spin_loop();
    };
    if let Some(prev) = saved_mask {
        rt.sig_mask = prev;
    }
    if interrupted {
        return Err(Errno::EINTR);
    }
    Ok(ready)
}

pub(super) fn sys_pselect6(
    rt: &mut KernelSyscallRuntime,
    nfds: i32,
    readfds: usize,
    writefds: usize,
    exceptfds: usize,
    timeout: usize,
    _sigmask: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if !(0..=1024).contains(&nfds) {
        return Err(Errno::EINVAL);
    }
    let nbytes = (nfds as usize).div_ceil(8).clamp(8, 128);
    let mut rbits = [0u8; 128];
    let mut wbits = [0u8; 128];
    if readfds != 0 {
        uaccess::copy_from_user(readfds, &mut rbits[..nbytes])?;
    }
    if writefds != 0 {
        uaccess::copy_from_user(writefds, &mut wbits[..nbytes])?;
    }
    let mut rout = [0u8; 128];
    let mut wout = [0u8; 128];
    let mut ready = 0usize;
    for fd in 0..(nfds as usize) {
        let byte = fd / 8;
        let bit = 1u8 << (fd % 8);
        let want_r = readfds != 0 && (rbits[byte] & bit) != 0;
        let want_w = writefds != 0 && (wbits[byte] & bit) != 0;
        if !want_r && !want_w {
            continue;
        }
        let req = (if want_r { POLLIN } else { 0 }) | (if want_w { POLLOUT } else { 0 });
        let rev = rt.fd_poll_events(fd as i32, req);
        if (rev & POLLNVAL) != 0 {
            return Err(Errno::EBADF);
        }
        if want_r && (rev & (POLLIN | POLLHUP)) != 0 {
            rout[byte] |= bit;
            ready += 1;
        }
        if want_w && (rev & POLLOUT) != 0 {
            wout[byte] |= bit;
            ready += 1;
        }
    }
    if readfds != 0 {
        uaccess::copy_to_user(readfds, &rout[..nbytes])?;
    }
    if writefds != 0 {
        uaccess::copy_to_user(writefds, &wout[..nbytes])?;
    }
    if exceptfds != 0 {
        let zeros = [0u8; 128];
        uaccess::copy_to_user(exceptfds, &zeros[..nbytes])?;
    }
    if ready == 0 && timeout != 0 {
        let ts: Timespec = uaccess::read_user_val(timeout)?;
        if ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
            return Err(Errno::EINVAL);
        }
        let dur_ns = (ts.tv_sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec as u64);
        if dur_ns > 0 {
            if signal::has_unmasked_pending(rt) {
                return Err(Errno::EINTR);
            }
            if rt.unwind_on_exit
                && (crate::task::SCHEDULER.lock().has_runnable_other(rt.tid)
                    || task::has_other_runnable_task(rt.tid))
            {
                task::request_block(task::WaitRequest {
                    reason: task::WaitReason::Poll,
                    deadline_ns: Some(timer::uptime_ns().saturating_add(dur_ns)),
                });
            } else {
                let us = (dur_ns / 1_000).min(50_000);
                if us > 0 {
                    timer::delay_us(us);
                }
            }
        }
    }
    Ok(ready)
}

impl KernelSyscallRuntime {
    pub(super) fn fd_poll_events(&mut self, fd: i32, requested: i16) -> i16 {
        let Some(kind) = self
            .files
            .lock()
            .fds
            .get(fd as usize)
            .and_then(Option::as_ref)
            .map(|e| e.kind.clone())
        else {
            return POLLNVAL;
        };
        let mut rev: i16 = 0;
        match &kind {
            FdKind::Stdin => {
                if (requested & POLLIN) != 0
                    && (!crate::tty_io::TTY.lock().serial_shell || self.stdin_has_byte())
                {
                    rev |= POLLIN;
                }
            }
            FdKind::VfsFile { path, .. } if self.is_console_node(path) => {
                if (requested & POLLIN) != 0
                    && (!crate::tty_io::TTY.lock().serial_shell || self.stdin_has_byte())
                {
                    rev |= POLLIN;
                }
                if (requested & POLLOUT) != 0 {
                    rev |= POLLOUT;
                }
            }
            FdKind::Stdout | FdKind::Stderr => {
                if (requested & POLLOUT) != 0 {
                    rev |= POLLOUT;
                }
            }
            FdKind::PipeRead { id } => {
                let pipes = crate::pipe::PIPES.lock();
                if (requested & POLLIN) != 0 && pipes.readable(*id) {
                    rev |= POLLIN;
                }
                if pipes.has_eof(*id) {
                    rev |= POLLHUP;
                }
            }
            FdKind::PipeWrite { id } => {
                let pipes = crate::pipe::PIPES.lock();
                if (requested & POLLOUT) != 0 && pipes.writable(*id) {
                    rev |= POLLOUT;
                }
                if pipes.is_broken(*id) {
                    rev |= POLLERR;
                }
            }
            FdKind::EventFd { id } => {
                if let Some(Some(ev)) = crate::eventfd::EVENTFDS.lock().slots.get(*id) {
                    if (requested & POLLIN) != 0 && ev.counter > 0 {
                        rev |= POLLIN;
                    }
                    if (requested & POLLOUT) != 0 && ev.counter < u64::MAX - 1 {
                        rev |= POLLOUT;
                    }
                }
            }
            FdKind::UnixSock { id } => {
                if let Ok((r, w, hup)) = crate::af_unix::UNIX_SOCKS.lock().poll_ready(*id) {
                    if r && (requested & POLLIN) != 0 {
                        rev |= POLLIN;
                    }
                    if w && (requested & POLLOUT) != 0 {
                        rev |= POLLOUT;
                    }
                    if hup {
                        rev |= POLLHUP;
                    }
                }
            }
            FdKind::NetlinkSock { id } => {
                if let Ok((r, w, hup)) = crate::socket::NETLINK_SOCKS.lock().poll_ready(*id) {
                    if r && (requested & POLLIN) != 0 {
                        rev |= POLLIN;
                    }
                    if w && (requested & POLLOUT) != 0 {
                        rev |= POLLOUT;
                    }
                    if hup {
                        rev |= POLLHUP;
                    }
                }
            }
            FdKind::InetSock { id } => {
                if let Ok((r, w, hup)) = crate::socket::INET_SOCKS.lock().poll_ready(*id) {
                    if r && (requested & POLLIN) != 0 {
                        rev |= POLLIN;
                    }
                    if w && (requested & POLLOUT) != 0 {
                        rev |= POLLOUT;
                    }
                    if hup {
                        rev |= POLLHUP;
                    }
                }
            }
            FdKind::VfsFile { .. }
            | FdKind::Memfd { .. }
            | FdKind::Ext4File { .. }
            | FdKind::Ashmem { .. }
            | FdKind::SelinuxNode { .. }
            | FdKind::ProcAttr { .. } => {
                rev |= requested & (POLLIN | POLLOUT);
            }
            FdKind::Epoll { .. }
            | FdKind::Binder { .. }
            | FdKind::Namespace { .. }
            | FdKind::Bpf { .. } => {}
        }
        rev
    }

    /// Whether `path` names `/dev/tty` or `/dev/console`, under any name.
    pub(super) fn is_console_node(&self, path: &str) -> bool {
        self.vfs
            .as_ref()
            .and_then(|vfs| vfs.stat(path).ok())
            .is_some_and(|st| {
                st.kind == NodeKind::CharDevice
                    && (st.rdev == mkdev(5, 0) || st.rdev == mkdev(5, 1))
            })
    }

    pub(super) fn fd_bytes_available(&mut self, fd: i32) -> Option<usize> {
        let kind = self
            .files
            .lock()
            .fds
            .get(fd as usize)
            .and_then(Option::as_ref)
            .map(|e| e.kind.clone())?;
        match &kind {
            FdKind::Memfd { id, offset } => {
                let sz = crate::memfd::MEMFDS.lock().size(*id).ok()?;
                Some(sz.saturating_sub(*offset))
            }
            FdKind::VfsFile { path, offset } => {
                let sz = self.vfs.as_ref()?.stat(path).ok()?.size;
                Some(sz.saturating_sub(*offset) as usize)
            }
            FdKind::Ext4File { path, offset } => {
                let p = path.clone();
                let off = *offset;
                let sz = crate::ext4_file::RO_FS.lock().as_mut()?.stat_size(&p)?;
                Some(sz.saturating_sub(off) as usize)
            }
            FdKind::PipeRead { id } => Some(crate::pipe::PIPES.lock().bytes_available(*id)),
            FdKind::UnixSock { id } => crate::af_unix::UNIX_SOCKS.lock().bytes_available(*id).ok(),
            FdKind::NetlinkSock { id } => crate::socket::NETLINK_SOCKS.lock().bytes_available(*id).ok(),
            FdKind::InetSock { id } => crate::socket::INET_SOCKS.lock().bytes_available(*id).ok(),
            FdKind::EventFd { id } => {
                let _ = crate::eventfd::EVENTFDS.lock().slots.get(*id).and_then(Option::as_ref)?;
                Some(size_of::<u64>())
            }
            _ => None,
        }
    }
}
