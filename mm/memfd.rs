use super::file::FdKind;
use super::{KernelSyscallRuntime, FD_CLOEXEC, MAX_MEMFDS, MAX_MEMFD_SIZE};
use crate::global::Global;
use alloc::vec::Vec;
use rusnux_linux_compat::errno::Errno;

pub(crate) static MEMFDS: Global<MemfdTable> = Global::new(MemfdTable::new);

struct MemfdEntry {
    data: Vec<u8>,
    refs: usize,
}

pub(crate) struct MemfdTable {
    slots: Vec<Option<MemfdEntry>>,
}

impl MemfdTable {
    pub(crate) fn new() -> Self {
        let mut slots = Vec::with_capacity(MAX_MEMFDS);
        for _ in 0..MAX_MEMFDS {
            slots.push(None);
        }
        Self { slots }
    }

    pub(crate) fn create(&mut self) -> Result<usize, Errno> {
        for (i, slot) in self.slots.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(MemfdEntry {
                    data: Vec::new(),
                    refs: 1,
                });
                return Ok(i);
            }
        }
        Err(Errno::EMFILE)
    }

    pub(crate) fn inc_ref(&mut self, id: usize) {
        if let Some(Some(m)) = self.slots.get_mut(id) {
            m.refs = m.refs.saturating_add(1);
        }
    }

    pub(crate) fn close(&mut self, id: usize) {
        let drop_slot = if let Some(Some(m)) = self.slots.get_mut(id) {
            m.refs = m.refs.saturating_sub(1);
            m.refs == 0
        } else {
            false
        };
        if drop_slot {
            self.slots[id] = None;
        }
    }

    pub(crate) fn size(&self, id: usize) -> Result<usize, Errno> {
        match self.slots.get(id) {
            Some(Some(m)) => Ok(m.data.len()),
            _ => Err(Errno::EBADF),
        }
    }

    pub(crate) fn truncate(&mut self, id: usize, new_len: usize) -> Result<(), Errno> {
        if new_len > MAX_MEMFD_SIZE {
            return Err(Errno::EINVAL);
        }
        let Some(Some(m)) = self.slots.get_mut(id) else {
            return Err(Errno::EBADF);
        };
        m.data.resize(new_len, 0);
        Ok(())
    }

    pub(crate) fn read(&self, id: usize, offset: usize, out: &mut [u8]) -> Result<usize, Errno> {
        let Some(Some(m)) = self.slots.get(id) else {
            return Err(Errno::EBADF);
        };
        if offset >= m.data.len() {
            return Ok(0);
        }
        let n = out.len().min(m.data.len() - offset);
        out[..n].copy_from_slice(&m.data[offset..offset + n]);
        Ok(n)
    }

    pub(crate) fn write(&mut self, id: usize, offset: usize, data: &[u8]) -> Result<usize, Errno> {
        let Some(Some(m)) = self.slots.get_mut(id) else {
            return Err(Errno::EBADF);
        };
        let end = offset.checked_add(data.len()).ok_or(Errno::EFBIG)?;
        if end > MAX_MEMFD_SIZE {
            return Err(Errno::ENOSPC);
        }
        if end > m.data.len() {
            m.data.resize(end, 0);
        }
        m.data[offset..end].copy_from_slice(data);
        Ok(data.len())
    }
}

pub(super) fn sys_memfd_create(
    rt: &mut KernelSyscallRuntime,
    name: usize,
    flags: u32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    let _name = rt.read_cstr(name, 249)?;
    let fd_flags = if (flags & 1) != 0 { FD_CLOEXEC } else { 0 };
    let id = MEMFDS.lock().create()?;
    rt.label_memfd(id);
    match rt.alloc_fd_from(0, FdKind::Memfd { id, offset: 0 }, fd_flags, 0) {
        Ok(fd) => Ok(fd as usize),
        Err(e) => {
            MEMFDS.lock().close(id);
            Err(e)
        }
    }
}
