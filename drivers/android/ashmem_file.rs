use super::MAX_ASHMEM;
use alloc::boxed::Box;
use alloc::vec::Vec;
use rusnux_ipc::ashmem::{AshmemError, AshmemRegion};
use rusnux_linux_compat::errno::Errno;

pub(super) struct AshmemEntry {
    pub(super) region: Box<AshmemRegion>,
    pub(super) backing: Vec<u8>,
    refs: usize,
}

pub(super) struct AshmemRuntimeTable {
    slots: Vec<Option<AshmemEntry>>,
}

impl AshmemRuntimeTable {
    pub(super) fn new() -> Self {
        let mut slots = Vec::with_capacity(MAX_ASHMEM);
        for _ in 0..MAX_ASHMEM {
            slots.push(None);
        }
        Self { slots }
    }

    pub(super) fn create(&mut self) -> Result<usize, Errno> {
        for (i, slot) in self.slots.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(AshmemEntry {
                    region: Box::new(AshmemRegion::new()),
                    backing: Vec::new(),
                    refs: 1,
                });
                return Ok(i);
            }
        }
        Err(Errno::EMFILE)
    }

    pub(super) fn inc_ref(&mut self, id: usize) {
        if let Some(Some(entry)) = self.slots.get_mut(id) {
            entry.refs = entry.refs.saturating_add(1);
        }
    }

    pub(super) fn close(&mut self, id: usize) {
        let drop_slot = if let Some(Some(entry)) = self.slots.get_mut(id) {
            entry.refs = entry.refs.saturating_sub(1);
            entry.refs == 0
        } else {
            false
        };
        if drop_slot {
            self.slots[id] = None;
        }
    }

    pub(super) fn get(&self, id: usize) -> Option<&AshmemEntry> {
        self.slots.get(id).and_then(|s| s.as_ref())
    }

    pub(super) fn get_mut(&mut self, id: usize) -> Option<&mut AshmemEntry> {
        self.slots.get_mut(id).and_then(|s| s.as_mut())
    }

    pub(super) fn purge_all(&mut self) -> usize {
        let mut total = 0usize;
        for entry in self.slots.iter_mut().flatten() {
            total += entry.region.purge_unpinned();
        }
        total
    }
}

pub(super) fn ashmem_to_errno(err: AshmemError) -> Errno {
    match err {
        AshmemError::UnsupportedIoctl => Errno::ENOTTY,
        AshmemError::RangeTableFull | AshmemError::TableFull => Errno::ENOMEM,
        AshmemError::NotFound => Errno::EBADF,
        AshmemError::AlreadySized
        | AshmemError::NotSized
        | AshmemError::InvalidRange
        | AshmemError::InvalidProtMask
        | AshmemError::InvalidArg
        | AshmemError::NameTooLong
        | AshmemError::NoBacking => Errno::EINVAL,
    }
}
