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
