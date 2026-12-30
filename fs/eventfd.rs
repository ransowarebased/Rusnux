use super::file::FdKind;
use super::{KernelSyscallRuntime, FD_CLOEXEC, MAX_EVENTFDS, O_CLOEXEC, O_NONBLOCK};
use crate::global::Global;
use alloc::vec::Vec;
use rusnux_linux_compat::errno::Errno;

// `eventfd2` flags.
const EFD_SEMAPHORE: i32 = 1;
const EFD_CLOEXEC: i32 = O_CLOEXEC;
const EFD_NONBLOCK: i32 = O_NONBLOCK;

pub(crate) static EVENTFDS: Global<EventFdTable> = Global::new(EventFdTable::new);

pub(crate) struct EventFdTable {
    pub(crate) slots: Vec<Option<EventFdState>>,
}

impl EventFdTable {
    pub(crate) fn new() -> Self {
        let mut slots = Vec::with_capacity(MAX_EVENTFDS);
        for _ in 0..MAX_EVENTFDS {
            slots.push(None);
        }
        Self { slots }
    }

    pub(crate) fn create(&mut self, initval: u32, semaphore: bool) -> Result<usize, Errno> {
        for (i, slot) in self.slots.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(EventFdState {
                    counter: u64::from(initval),
                    semaphore,
                    refs: 1,
                });
                return Ok(i);
            }
        }
        Err(Errno::EMFILE)
    }

    pub(crate) fn inc_ref(&mut self, id: usize) {
        if let Some(Some(ev)) = self.slots.get_mut(id) {
            ev.refs = ev.refs.saturating_add(1);
        }
    }

    pub(crate) fn close(&mut self, id: usize) {
        let drop_slot = if let Some(Some(ev)) = self.slots.get_mut(id) {
            ev.refs = ev.refs.saturating_sub(1);
            ev.refs == 0
        } else {
            false
        };
        if drop_slot {
            self.slots[id] = None;
        }
    }
}

pub(super) fn sys_eventfd2(
    rt: &mut KernelSyscallRuntime,
    initval: u32,
    flags: i32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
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
    match rt.alloc_fd_from(0, FdKind::EventFd { id }, fd_flags, status_flags) {
        Ok(fd) => Ok(fd as usize),
        Err(e) => {
            EVENTFDS.lock().close(id);
            Err(e)
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct EventFdState {
    pub(crate) counter: u64,
    pub(crate) semaphore: bool,
    pub(crate) refs: usize,
}
