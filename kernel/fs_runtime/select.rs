//! Task-binding runtime adapters for [`rusnux_fs::select`].

use super::{signal, task, uaccess, KernelSyscallRuntime};
use crate::fs::POLLIN;
use alloc::vec::Vec;
use core::mem::size_of;
use rusnux_arch::{timer, usermode};
use rusnux_fs::select::{fd_set_words, timeout_ns, FdSets, PollFd, POLLNVAL};
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::Timespec;

/// How long a call that cannot block waits before it gives up.
const BUSY_WAIT_NS: u64 = 50_000_000;

pub(crate) fn sys_poll(
    rt: &mut KernelSyscallRuntime,
    fds: usize,
    nfds: usize,
    timeout_ms: i32,
) -> Result<usize, Errno> {
    let restarted = rt.poll_end_ns.take();
    let end = restarted.or_else(|| {
        u64::try_from(timeout_ms)
            .ok()
            .map(|ms| timer::uptime_ns().saturating_add(ms * 1_000_000))
    });
    do_sys_poll(rt, fds, nfds, end).map(|ready| ready.unwrap_or(0))
}

pub(crate) fn sys_ppoll(
    rt: &mut KernelSyscallRuntime,
    fds: usize,
    nfds: usize,
    tmo_p: usize,
    sigmask: usize,
    sigsetsize: usize,
) -> Result<usize, Errno> {
    let restarted = rt.poll_end_ns.take();
    let timeout = read_timeout(tmo_p)?;
    let end = restarted.or_else(|| end_after(timeout));
    with_sigmask(rt, sigmask, sigsetsize, |rt| {
        do_sys_poll(rt, fds, nfds, end)
    })
}

pub(crate) fn sys_pselect6(
    rt: &mut KernelSyscallRuntime,
    nfds: i32,
    readfds: usize,
    writefds: usize,
    exceptfds: usize,
    tsp: usize,
    sig: usize,
) -> Result<usize, Errno> {
    let restarted = rt.poll_end_ns.take();
    // `{ const sigset_t *ss; size_t ss_len; }`
    let [sigmask, sigsetsize]: [usize; 2] = if sig == 0 {
        [0, 0]
    } else {
        uaccess::read_user_val(sig)?
    };
    let timeout = read_timeout(tsp)?;
    let end = restarted.or_else(|| end_after(timeout));
    with_sigmask(rt, sigmask, sigsetsize, |rt| {
        do_select(rt, nfds, [readfds, writefds, exceptfds], end)
    })
}

fn read_timeout(ptr: usize) -> Result<Option<u64>, Errno> {
    if ptr == 0 {
        return Ok(None);
    }
    timeout_ns(uaccess::read_user_val::<Timespec>(ptr)?).map(Some)
}

fn end_after(timeout: Option<u64>) -> Option<u64> {
    timeout.map(|ns| timer::uptime_ns().saturating_add(ns))
}

/// Runs `op` under the temporary signal mask of `ppoll` or `pselect6`. `None`
/// from `op` means the call blocked and keeps the mask while it waits.
fn with_sigmask(
    rt: &mut KernelSyscallRuntime,
    mask: usize,
    size: usize,
    op: impl FnOnce(&mut KernelSyscallRuntime) -> Result<Option<usize>, Errno>,
) -> Result<usize, Errno> {
    rt.set_user_sigmask(mask, size)?;
    let result = op(rt);
    rt.restore_saved_sigmask_unless(matches!(result, Ok(None) | Err(Errno::EINTR)));
    result.map(|ready| ready.unwrap_or(0))
}

/// Scans `ufds` until one is ready or `end` passes. `None` means it blocked.
fn do_sys_poll(
    rt: &mut KernelSyscallRuntime,
    ufds: usize,
    nfds: usize,
    end: Option<u64>,
) -> Result<Option<usize>, Errno> {
    if nfds > 1024 {
        return Err(Errno::EINVAL);
    }
    wait_for_events(rt, end, |rt| {
        let mut ready = 0usize;
        let mut watches_stdin = false;
        for i in 0..nfds {
            let addr = i
                .checked_mul(size_of::<PollFd>())
                .and_then(|offset| ufds.checked_add(offset))
                .ok_or(Errno::EFAULT)?;
            let mut pfd: PollFd = uaccess::read_user_val(addr)?;
            if pfd.fd >= 0 && (pfd.events & POLLIN) != 0 && rt.fd_is_tty_in(pfd.fd) {
                watches_stdin = true;
            }
            pfd.update(|fd, events| rt.fd_poll_events(fd, events));
            if pfd.revents != 0 {
                ready += 1;
            }
            uaccess::write_user_val(addr, pfd)?;
        }
        Ok((ready, watches_stdin))
    })
}

/// `select` on the user sets `sets`. The result sets are written only when the
/// call returns, since a restart reads them again.
fn do_select(
    rt: &mut KernelSyscallRuntime,
    nfds: i32,
    sets: [usize; 3],
    end: Option<u64>,
) -> Result<Option<usize>, Errno> {
    let nfds = usize::try_from(nfds).map_err(|_| Errno::EINVAL)?;
    // Like Linux, ignore bits past the end of the descriptor table.
    let nfds = nfds.min(rt.files.lock().fds.len());
    let mut wanted = FdSets::new(nfds);
    let buffers = [&mut wanted.input, &mut wanted.output, &mut wanted.except];
    for (ptr, words) in sets.into_iter().zip(buffers) {
        if ptr != 0 {
            read_fd_set(ptr, words)?;
        }
    }
    let mut ready = FdSets::new(nfds);
    let found = wait_for_events(rt, end, |rt| {
        let (result, count) = wanted.scan(nfds, |fd, events| rt.fd_poll_events(fd, events))?;
        ready = result;
        let watches_stdin = (0..nfds)
            .any(|fd| wanted.input[fd / 64] & (1 << (fd % 64)) != 0 && rt.fd_is_tty_in(fd as i32));
        Ok((count, watches_stdin))
    })?;
    if found.is_some() {
        for (ptr, words) in sets
            .into_iter()
            .zip([&ready.input, &ready.output, &ready.except])
        {
            if ptr != 0 {
                write_fd_set(ptr, words)?;
            }
        }
    }
    Ok(found)
}

fn read_fd_set(ptr: usize, words: &mut [u64]) -> Result<(), Errno> {
    let mut bytes: Vec<u8> = alloc::vec![0; fd_set_words(words.len() * 64) * 8];
    uaccess::copy_from_user(ptr, &mut bytes)?;
    for (word, chunk) in words.iter_mut().zip(bytes.chunks_exact(8)) {
        *word = u64::from_le_bytes(chunk.try_into().map_err(|_| Errno::EFAULT)?);
    }
    Ok(())
}

fn write_fd_set(ptr: usize, words: &[u64]) -> Result<(), Errno> {
    let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    uaccess::copy_to_user(ptr, &bytes)
}

/// Repeats `scan`, which returns how much is ready and whether it watches the
/// console, until something is ready, `end` passes or a signal arrives.
/// `None` means the task blocked and the call will restart.
fn wait_for_events(
    rt: &mut KernelSyscallRuntime,
    end: Option<u64>,
    mut scan: impl FnMut(&mut KernelSyscallRuntime) -> Result<(usize, bool), Errno>,
) -> Result<Option<usize>, Errno> {
    let wait_enabled = crate::tty_io::TTY.lock().serial_shell && usermode::is_user_mode_active();
    let other_runnable = crate::task::SCHEDULER.lock().has_runnable_other(rt.tid)
        || task::has_other_runnable_task(rt.tid);
    loop {
        let (ready, watches_stdin) = scan(rt)?;
        let now = timer::uptime_ns();
        if ready > 0 || end.is_some_and(|end| now >= end) {
            return Ok(Some(ready));
        }
        if signal::has_unmasked_pending(rt) {
            return Err(Errno::EINTR);
        }
        if rt.unwind_on_exit && other_runnable {
            rt.poll_end_ns = end;
            task::request_block(task::WaitRequest {
                reason: task::WaitReason::Poll,
                deadline_ns: end,
            });
            return Ok(None);
        }
        if !wait_enabled {
            // Nothing else can run: let part of a finite timeout pass.
            if let Some(end) = end {
                timer::delay_us((end - now).min(BUSY_WAIT_NS) / 1_000);
            }
            return Ok(Some(0));
        }
        if end.is_none() && !watches_stdin {
            // Avoid single-core infinite spin when no console input fd is being polled.
            return Ok(Some(0));
        }
        if watches_stdin {
            let _ = crate::tty_io::stdin_has_byte();
        }
        core::hint::spin_loop();
    }
}

impl KernelSyscallRuntime {
    /// Events of `fd` among `requested`, `POLLNVAL` if it is not open.
    pub(crate) fn fd_poll_events(&mut self, fd: i32, requested: i16) -> i16 {
        self.with_file(fd, |rt, file| Ok(file.f_op.poll(file, rt, requested)))
            .unwrap_or(POLLNVAL)
    }

    fn fd_is_tty_in(&mut self, fd: i32) -> bool {
        self.with_file(fd, |_, file| Ok(file.f_op.is_tty_input(file)))
            .unwrap_or(false)
    }
}
