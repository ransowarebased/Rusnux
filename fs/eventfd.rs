//! `eventfd2(2)` (Linux `fs/eventfd.c`).

use crate::internal::Current;
use crate::pipe::wait_event;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::size_of;
use rusnux_arch::abi::fcntl::{FD_CLOEXEC, O_CLOEXEC, O_NONBLOCK};
use rusnux_lib::global::Global;
use rusnux_linux::file::alloc_file;
use rusnux_linux::fs::{File, FileOperations, POLLIN, POLLOUT};
use rusnux_linux::sched::WaitReason;
use rusnux_linux::uaccess;
use rusnux_uapi::errno::Errno;
use rusnux_uapi::types::Stat;

pub struct EventFdTable {
    slots: Vec<Option<EventFdState>>,
}

impl EventFdTable {
    pub fn new(capacity: usize) -> Self {
        let mut slots = Vec::with_capacity(capacity);
        for _ in 0..capacity {
            slots.push(None);
        }
        Self { slots }
    }

    pub fn create(&mut self, initval: u32, semaphore: bool) -> Result<usize, Errno> {
        for (i, slot) in self.slots.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(EventFdState {
                    counter: u64::from(initval),
                    semaphore,
                });
                return Ok(i);
            }
        }
        Err(Errno::EMFILE)
    }

    pub fn close(&mut self, id: usize) {
        if let Some(slot) = self.slots.get_mut(id) {
            *slot = None;
        }
    }

    pub fn get_mut(&mut self, id: usize) -> Result<&mut EventFdState, Errno> {
        self.slots
            .get_mut(id)
            .and_then(Option::as_mut)
            .ok_or(Errno::EBADF)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct EventFdState {
    pub counter: u64,
    pub semaphore: bool,
}

impl EventFdState {
    /// The highest value the counter takes.
    pub const MAX: u64 = u64::MAX - 1;

    /// The value of one `read`, taken off the counter; `None` while it is zero.
    pub fn take(&mut self) -> Option<u64> {
        if self.counter == 0 {
            return None;
        }
        let value = if self.semaphore { 1 } else { self.counter };
        self.counter -= value;
        Some(value)
    }

    /// Adds the value of one `write`. A sum past [`Self::MAX`] is `EAGAIN` and
    /// leaves the counter as it was.
    pub fn add(&mut self, value: u64) -> Result<(), Errno> {
        if value == u64::MAX {
            return Err(Errno::EINVAL);
        }
        self.counter = self
            .counter
            .checked_add(value)
            .filter(|&sum| sum <= Self::MAX)
            .ok_or(Errno::EAGAIN)?;
        Ok(())
    }
}

// `eventfd2` flags.
const EFD_SEMAPHORE: i32 = 1;
const EFD_CLOEXEC: i32 = O_CLOEXEC;
const EFD_NONBLOCK: i32 = O_NONBLOCK;

/// Maximum number of concurrent eventfd counters.
pub const MAX_EVENTFDS: usize = 16;

/// Global kernel eventfd table.
pub static EVENTFDS: Global<EventFdTable> = Global::new(|| EventFdTable::new(MAX_EVENTFDS));

/// `eventfd2(2)`.
pub fn sys_eventfd2<C: Current>(rt: &mut C, initval: u32, flags: i32) -> Result<usize, Errno> {
    if (flags & !(EFD_CLOEXEC | EFD_NONBLOCK | EFD_SEMAPHORE)) != 0 {
        return Err(Errno::EINVAL);
    }
    let fd_flags = if (flags & EFD_CLOEXEC) != 0 {
        FD_CLOEXEC
    } else {
        0
    };
    let status_flags = flags & EFD_NONBLOCK;
    let semaphore = (flags & EFD_SEMAPHORE) != 0;
    let id = EVENTFDS.lock().create(initval, semaphore)?;
    let file = alloc_file(EventFd(id), None, status_flags);
    rt.fd_install(file, fd_flags)
        .and_then(|fd| usize::try_from(fd).map_err(|_| Errno::EBADF))
}

/// The open file of counter `0`.
struct EventFd(usize);

impl EventFd {
    fn wait_reason(&self, write: bool) -> WaitReason {
        WaitReason::EventFd { id: self.0, write }
    }
}

impl<C: Current> FileOperations<C> for EventFd {
    fn read(&self, file: &File<C>, rt: &mut C, buf: usize, count: usize) -> Result<usize, Errno> {
        if count < size_of::<u64>() {
            return Err(Errno::EINVAL);
        }
        let taken = EVENTFDS.lock().get_mut(self.0)?.take();
        let Some(out) = taken else {
            return Err(wait_event(rt, file, self.wait_reason(false)));
        };
        rt.wake_up(self.wait_reason(true));
        uaccess::write_user_val(buf, out)?;
        Ok(size_of::<u64>())
    }

    fn write(&self, file: &File<C>, rt: &mut C, buf: usize, count: usize) -> Result<usize, Errno> {
        if count < size_of::<u64>() {
            return Err(Errno::EINVAL);
        }
        let val: u64 = uaccess::read_user_val(buf)?;
        let added = EVENTFDS.lock().get_mut(self.0)?.add(val);
        match added {
            Err(Errno::EAGAIN) => return Err(wait_event(rt, file, self.wait_reason(true))),
            result => result?,
        }
        rt.wake_up(self.wait_reason(false));
        Ok(size_of::<u64>())
    }

    fn poll(&self, _file: &File<C>, _rt: &mut C, requested: i16) -> i16 {
        let mut events = 0;
        let mut tbl = EVENTFDS.lock();
        if let Ok(ev) = tbl.get_mut(self.0) {
            if (requested & POLLIN) != 0 && ev.counter > 0 {
                events |= POLLIN;
            }
            if (requested & POLLOUT) != 0 && ev.counter < EventFdState::MAX {
                events |= POLLOUT;
            }
        }
        events
    }

    fn bytes_available(&self, _file: &File<C>, _rt: &mut C) -> Result<usize, Errno> {
        Ok(EVENTFDS
            .lock()
            .get_mut(self.0)
            .map_or(0, |_| size_of::<u64>()))
    }

    fn getattr(
        &self,
        _file: &File<C>,
        _rt: &mut C,
        _fd: i32,
        stat: &mut Stat,
    ) -> Result<(), Errno> {
        stat.st_ino = 4300 + self.0 as u64;
        stat.st_mode = 0o010_600;
        Ok(())
    }

    fn release(&self, _file: &File<C>, rt: &mut C, _put: &mut Vec<Arc<File<C>>>) {
        EVENTFDS.lock().close(self.0);
        // A sleeper restarts and finds its descriptor closed.
        rt.wake_up(self.wait_reason(false));
        rt.wake_up(self.wait_reason(true));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_stops_below_u64_max() {
        let mut state = EventFdState {
            counter: 0,
            semaphore: false,
        };
        assert_eq!(state.add(u64::MAX), Err(Errno::EINVAL));
        assert_eq!(state.add(u64::MAX - 2), Ok(()));
        assert_eq!(state.add(2), Err(Errno::EAGAIN));
        assert_eq!(state.counter, u64::MAX - 2);
        assert_eq!(state.add(1), Ok(()));
        assert_eq!(state.counter, EventFdState::MAX);
        assert_eq!(state.add(0), Ok(()));
        assert_eq!(state.add(1), Err(Errno::EAGAIN));
    }

    #[test]
    fn read_takes_the_counter_or_one() {
        let mut state = EventFdState {
            counter: 3,
            semaphore: true,
        };
        assert_eq!(state.take(), Some(1));
        state.semaphore = false;
        assert_eq!(state.take(), Some(2));
        assert_eq!(state.take(), None);
    }
}
