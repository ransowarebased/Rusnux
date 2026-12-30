//! `select` and `poll`, as in Linux `fs/select.c`.

use crate::internal::Current;
use alloc::vec::Vec;
use core::mem::size_of;
use rusnux_arch::{timer, usermode};
use rusnux_linux::fs::{POLLIN, POLLOUT};
use rusnux_linux::sched::{WaitReason, WaitRequest};
use rusnux_linux::uaccess;
use rusnux_uapi::errno::Errno;
use rusnux_uapi::poll::{POLLERR, POLLHUP, POLLPRI};
use rusnux_uapi::types::Timespec;

// `poll` / `ppoll` event flags (Linux AArch64 ABI).
pub const POLLNVAL: i16 = 0x0020;

// The events that mark a descriptor in each set of `select`.
const SELECT_IN: i16 = POLLIN | POLLHUP | POLLERR;
const SELECT_OUT: i16 = POLLOUT | POLLERR;
const SELECT_EX: i16 = POLLPRI;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct PollFd {
    pub fd: i32,
    pub events: i16,
    pub revents: i16,
}

const _: () = {
    assert!(size_of::<PollFd>() == 8);
};

impl PollFd {
    pub fn update(&mut self, poll: impl FnOnce(i32, i16) -> i16) {
        self.revents = if self.fd < 0 {
            0
        } else {
            poll(self.fd, self.events)
        };
    }
}

/// Nanoseconds in a `ppoll` or `pselect6` timeout.
pub fn timeout_ns(ts: Timespec) -> Result<u64, Errno> {
    if ts.tv_sec < 0 || !(0..1_000_000_000).contains(&ts.tv_nsec) {
        return Err(Errno::EINVAL);
    }
    Ok((ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64))
}

/// Words of an `fd_set` that hold `nfds` bits.
pub const fn fd_set_words(nfds: usize) -> usize {
    nfds.div_ceil(u64::BITS as usize)
}

/// The read, write and exception sets of one `select`. An absent set is empty.
pub struct FdSets {
    /// Descriptors watched for reading.
    pub input: Vec<u64>,
    /// Descriptors watched for writing.
    pub output: Vec<u64>,
    /// Descriptors watched for exceptional conditions.
    pub except: Vec<u64>,
}

impl FdSets {
    /// Empty sets for `nfds` descriptors.
    pub fn new(nfds: usize) -> Self {
        let words = alloc::vec![0; fd_set_words(nfds)];
        Self {
            input: words.clone(),
            output: words.clone(),
            except: words,
        }
    }

    /// One pass over the first `nfds` descriptors of `self`: the ready sets
    /// and how many bits they have. A descriptor that is not open is `EBADF`.
    pub fn scan(
        &self,
        nfds: usize,
        mut poll: impl FnMut(i32, i16) -> i16,
    ) -> Result<(Self, usize), Errno> {
        let mut ready = Self::new(nfds);
        let mut count = 0;
        for fd in 0..nfds {
            let (word, bit) = (fd / 64, 1u64 << (fd % 64));
            let wanted = [
                (self.input[word], SELECT_IN, POLLIN),
                (self.output[word], SELECT_OUT, POLLOUT),
                (self.except[word], SELECT_EX, POLLPRI),
            ];
            let events = wanted
                .iter()
                .filter(|(set, _, _)| set & bit != 0)
                .fold(0, |events, (_, _, request)| events | request);
            if events == 0 {
                continue;
            }
            let got = poll(fd as i32, events);
            if got & POLLNVAL != 0 {
                return Err(Errno::EBADF);
            }
            let out = [&mut ready.input, &mut ready.output, &mut ready.except];
            for ((set, mask, _), out) in wanted.iter().zip(out) {
                if set & bit != 0 && got & mask != 0 {
                    out[word] |= bit;
                    count += 1;
                }
            }
        }
        Ok((ready, count))
    }
}

/// How long a call that cannot block waits before it gives up.
const BUSY_WAIT_NS: u64 = 50_000_000;

/// `poll(2)`.
pub fn sys_poll<C: Current>(
    rt: &mut C,
    fds: usize,
    nfds: usize,
    timeout_ms: i32,
) -> Result<usize, Errno> {
    let restarted = rt.poll_end_ns().take();
    let end = restarted.or_else(|| {
        u64::try_from(timeout_ms)
            .ok()
            .map(|ms| timer::uptime_ns().saturating_add(ms * 1_000_000))
    });
    do_sys_poll(rt, fds, nfds, end).map(|ready| ready.unwrap_or(0))
}

/// `ppoll(2)`.
pub fn sys_ppoll<C: Current>(
    rt: &mut C,
    fds: usize,
    nfds: usize,
    tmo_p: usize,
    sigmask: usize,
    sigsetsize: usize,
) -> Result<usize, Errno> {
    let restarted = rt.poll_end_ns().take();
    let timeout = read_timeout(tmo_p)?;
    let end = restarted.or_else(|| end_after(timeout));
    with_sigmask(rt, sigmask, sigsetsize, |rt| {
        do_sys_poll(rt, fds, nfds, end)
    })
}

/// `pselect6(2)`.
pub fn sys_pselect6<C: Current>(
    rt: &mut C,
    nfds: i32,
    readfds: usize,
    writefds: usize,
    exceptfds: usize,
    tsp: usize,
    sig: usize,
) -> Result<usize, Errno> {
    let restarted = rt.poll_end_ns().take();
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
fn with_sigmask<C: Current>(
    rt: &mut C,
    mask: usize,
    size: usize,
    op: impl FnOnce(&mut C) -> Result<Option<usize>, Errno>,
) -> Result<usize, Errno> {
    rt.set_user_sigmask(mask, size)?;
    let result = op(rt);
    rt.restore_saved_sigmask_unless(matches!(result, Ok(None) | Err(Errno::EINTR)));
    result.map(|ready| ready.unwrap_or(0))
}

/// Scans `ufds` until one is ready or `end` passes. `None` means it blocked.
fn do_sys_poll<C: Current>(
    rt: &mut C,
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
            if pfd.fd >= 0 && (pfd.events & POLLIN) != 0 && fd_is_tty_in(rt, pfd.fd) {
                watches_stdin = true;
            }
            pfd.update(|fd, events| fd_poll_events(rt, fd, events));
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
fn do_select<C: Current>(
    rt: &mut C,
    nfds: i32,
    sets: [usize; 3],
    end: Option<u64>,
) -> Result<Option<usize>, Errno> {
    let nfds = usize::try_from(nfds).map_err(|_| Errno::EINVAL)?;
    // Like Linux, ignore bits past the end of the descriptor table.
    let nfds = nfds.min(rt.files().lock().fds.len());
    let mut wanted = FdSets::new(nfds);
    let buffers = [&mut wanted.input, &mut wanted.output, &mut wanted.except];
    for (ptr, words) in sets.into_iter().zip(buffers) {
        if ptr != 0 {
            read_fd_set(ptr, words)?;
        }
    }
    let mut ready = FdSets::new(nfds);
    let found = wait_for_events(rt, end, |rt| {
        let (result, count) = wanted.scan(nfds, |fd, events| fd_poll_events(rt, fd, events))?;
        ready = result;
        let watches_stdin = (0..nfds)
            .any(|fd| wanted.input[fd / 64] & (1 << (fd % 64)) != 0 && fd_is_tty_in(rt, fd as i32));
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
fn wait_for_events<C: Current>(
    rt: &mut C,
    end: Option<u64>,
    mut scan: impl FnMut(&mut C) -> Result<(usize, bool), Errno>,
) -> Result<Option<usize>, Errno> {
    let wait_enabled = rt.is_serial_shell() && usermode::is_user_mode_active();
    let other_runnable = rt.other_task_queued() || rt.other_task_runnable();
    loop {
        let (ready, watches_stdin) = scan(rt)?;
        let now = timer::uptime_ns();
        if ready > 0 || end.is_some_and(|end| now >= end) {
            return Ok(Some(ready));
        }
        if rt.signal_pending() {
            return Err(Errno::EINTR);
        }
        if rt.may_block() && other_runnable {
            *rt.poll_end_ns() = end;
            rt.request_block(WaitRequest {
                reason: WaitReason::Poll,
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
            rt.poll_console();
        }
        core::hint::spin_loop();
    }
}

/// Events of `fd` among `requested`, `POLLNVAL` if it is not open.
pub fn fd_poll_events<C: Current>(rt: &mut C, fd: i32, requested: i16) -> i16 {
    rt.with_file(fd, |rt, file| Ok(file.f_op.poll(file, rt, requested)))
        .unwrap_or(POLLNVAL)
}

fn fd_is_tty_in<C: Current>(rt: &mut C, fd: i32) -> bool {
    rt.with_file(fd, |_, file| Ok(file.f_op.is_tty_input(file)))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fd_sets_are_whole_words() {
        assert_eq!(fd_set_words(0), 0);
        assert_eq!(fd_set_words(1), 1);
        assert_eq!(fd_set_words(64), 1);
        assert_eq!(fd_set_words(65), 2);
    }

    #[test]
    fn scan_reports_each_set() {
        let mut sets = FdSets::new(70);
        sets.input[0] = 1 << 3;
        sets.input[1] = 1 << 1;
        sets.output[0] = 1 << 3;
        sets.except[0] = 1 << 3;
        let (ready, count) = sets
            .scan(70, |fd, _| if fd == 3 { POLLIN | POLLOUT } else { POLLHUP })
            .unwrap();
        assert_eq!(count, 3);
        assert_eq!(ready.input, [1 << 3, 1 << 1]);
        assert_eq!(ready.output, [1 << 3, 0]);
        assert_eq!(ready.except, [0, 0]);
    }

    #[test]
    fn a_closed_descriptor_in_any_set_is_ebadf() {
        let mut sets = FdSets::new(8);
        sets.except[0] = 1 << 5;
        assert_eq!(sets.scan(8, |_, _| POLLNVAL).err(), Some(Errno::EBADF));
        // Bits at and above `nfds` are not looked at.
        assert!(sets.scan(5, |_, _| POLLNVAL).is_ok());
    }

    #[test]
    fn timeouts_are_validated() {
        let ts = |tv_sec, tv_nsec| Timespec { tv_sec, tv_nsec };
        assert_eq!(timeout_ns(ts(1, 5)), Ok(1_000_000_005));
        assert_eq!(timeout_ns(ts(-1, 0)), Err(Errno::EINVAL));
        assert_eq!(timeout_ns(ts(0, 1_000_000_000)), Err(Errno::EINVAL));
        assert_eq!(timeout_ns(ts(i64::MAX, 0)), Ok(u64::MAX));
    }
}
