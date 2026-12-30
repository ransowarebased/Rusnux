//! `select` and `poll`, as in Linux `fs/select.c`.

use alloc::vec::Vec;
use core::mem::size_of;
use rusnux_linux::fs::{POLLIN, POLLOUT};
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
