shared_operations! {
    use alloc::vec::Vec;
    use rusnux_uapi::errno::Errno;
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
}

task_operations! {
    use super::file_table::{alloc_file, File, FileRef};
    use super::{uaccess, KernelSyscallRuntime, FD_CLOEXEC, MAX_EVENTFDS, O_CLOEXEC, O_NONBLOCK};
    use crate::fs::{FileOperations, POLLIN, POLLOUT};
    use crate::global::Global;
    use alloc::vec::Vec;
    use core::mem::size_of;
    use rusnux_fs::eventfd::EventFdTable;
    use rusnux_linux_compat::errno::Errno;
    use rusnux_linux_compat::types::Stat;

    // `eventfd2` flags.
    const EFD_SEMAPHORE: i32 = 1;
    const EFD_CLOEXEC: i32 = O_CLOEXEC;
    const EFD_NONBLOCK: i32 = O_NONBLOCK;

    pub(crate) static EVENTFDS: Global<EventFdTable> = Global::new(|| EventFdTable::new(MAX_EVENTFDS));


    pub(super) fn sys_eventfd2(
        rt: &mut KernelSyscallRuntime,
        initval: u32,
        flags: i32,
    ) -> Result<usize, Errno> {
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
        rt.fd_install(file, fd_flags).map(|fd| fd as usize)
    }

    /// The open file of counter `0`.
    struct EventFd(usize);

    impl FileOperations<KernelSyscallRuntime> for EventFd {
        fn read(
            &self,
            _file: &File,
            _rt: &mut KernelSyscallRuntime,
            buf: usize,
            count: usize,
        ) -> Result<usize, Errno> {
            if count < size_of::<u64>() {
                return Err(Errno::EINVAL);
            }
            let out = {
                let mut tbl = EVENTFDS.lock();
                let slot = tbl.get_mut(self.0)?;
                if slot.counter == 0 {
                    return Err(Errno::EAGAIN);
                }
                if slot.semaphore {
                    slot.counter -= 1;
                    1u64
                } else {
                    let v = slot.counter;
                    slot.counter = 0;
                    v
                }
            };
            uaccess::write_user_val(buf, out)?;
            Ok(size_of::<u64>())
        }

        fn write(
            &self,
            _file: &File,
            _rt: &mut KernelSyscallRuntime,
            buf: usize,
            count: usize,
        ) -> Result<usize, Errno> {
            if count < size_of::<u64>() {
                return Err(Errno::EINVAL);
            }
            let val: u64 = uaccess::read_user_val(buf)?;
            if val == u64::MAX {
                return Err(Errno::EINVAL);
            }
            let mut tbl = EVENTFDS.lock();
            let slot = tbl.get_mut(self.0)?;
            slot.counter = slot.counter.checked_add(val).ok_or(Errno::EAGAIN)?;
            Ok(size_of::<u64>())
        }

        fn poll(&self, _file: &File, _rt: &mut KernelSyscallRuntime, requested: i16) -> i16 {
            let mut events = 0;
            let mut tbl = EVENTFDS.lock();
            if let Ok(ev) = tbl.get_mut(self.0) {
                if (requested & POLLIN) != 0 && ev.counter > 0 {
                    events |= POLLIN;
                }
                if (requested & POLLOUT) != 0 && ev.counter < u64::MAX - 1 {
                    events |= POLLOUT;
                }
            }
            events
        }

        fn bytes_available(
            &self,
            _file: &File,
            _rt: &mut KernelSyscallRuntime,
        ) -> Result<usize, Errno> {
            Ok(EVENTFDS
                .lock()
                .get_mut(self.0)
                .map_or(0, |_| size_of::<u64>()))
        }

        fn getattr(
            &self,
            _file: &File,
            _rt: &mut KernelSyscallRuntime,
            _fd: i32,
            stat: &mut Stat,
        ) -> Result<(), Errno> {
            stat.st_ino = 4300 + self.0 as u64;
            stat.st_mode = 0o010_600;
            Ok(())
        }

        fn release(&self, _file: &File, _rt: &mut KernelSyscallRuntime, _put: &mut Vec<FileRef>) {
            EVENTFDS.lock().close(self.0);
        }
    }
}
