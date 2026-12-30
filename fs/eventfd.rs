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

impl EventFdState {
    /// The highest value the counter takes.
    pub const MAX: u64 = u64::MAX - 1;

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
}
