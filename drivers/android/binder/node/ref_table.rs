//! Client handle reference table and death-notification records.

use super::super::defs::MAX_BINDER_REFS;
use super::super::error::BinderError;

/// Subscription entry tracking a client process awaiting `BR_DEAD_BINDER`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeathNotification {
    /// Opaque userspace cookie echoed back in `BR_DEAD_BINDER` / `BR_CLEAR_DEATH_NOTIFICATION_DONE`.
    pub cookie: u64,
    /// Process ID that requested the death notification.
    pub subscriber_pid: i32,
    /// `true` when cancellation was requested and `BR_CLEAR_DEATH_NOTIFICATION_DONE` is pending.
    pub pending_clear: bool,
}

impl DeathNotification {
    /// Creates a new active death notification subscription.
    pub const fn new(subscriber_pid: i32, cookie: u64) -> Self {
        Self {
            cookie,
            subscriber_pid,
            pending_clear: false,
        }
    }
}

/// Client handle referencing a [`super::BinderNode`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BinderRef {
    /// Per-process client handle descriptor (non-zero; `0` is the context manager).
    pub handle: u32,
    /// Process ID holding this reference.
    pub owner_pid: i32,
    /// Identifier of the referenced [`super::BinderNode::debug_id`].
    pub target_node_id: u32,
    /// Strong references held by `owner_pid`.
    pub strong_refs: u32,
    /// Weak references held by `owner_pid`.
    pub weak_refs: u32,
    /// Registered death-notification cookie, if any.
    pub death_cookie: Option<u64>,
}

/// Fixed-capacity table storing client [`BinderRef`] handle mappings.
pub struct RefTable {
    slots: [Option<BinderRef>; MAX_BINDER_REFS],
}

impl Default for RefTable {
    fn default() -> Self {
        Self::new()
    }
}

impl RefTable {
    /// Creates an empty reference table.
    pub const fn new() -> Self {
        Self {
            slots: [None; MAX_BINDER_REFS],
        }
    }

    /// Removes all reference entries.
    pub fn clear(&mut self) {
        self.slots.fill(None);
    }

    /// Inserts `entry` into the first free slot.
    pub fn insert(&mut self, entry: BinderRef) -> Result<(), BinderError> {
        let slot = self
            .slots
            .iter_mut()
            .find(|r| r.is_none())
            .ok_or(BinderError::TableFull)?;
        *slot = Some(entry);
        Ok(())
    }

    /// Finds the array index matching `(owner_pid, handle)`.
    pub fn find_index(&self, owner_pid: i32, handle: u32) -> Option<usize> {
        self.slots
            .iter()
            .position(|opt| matches!(opt, Some(r) if r.owner_pid == owner_pid && r.handle == handle))
    }

    /// Returns a shared reference matching `(owner_pid, handle)`.
    pub fn find(&self, owner_pid: i32, handle: u32) -> Option<&BinderRef> {
        self.slots
            .iter()
            .flatten()
            .find(|r| r.owner_pid == owner_pid && r.handle == handle)
    }

    /// Returns a mutable reference matching `(owner_pid, handle)`.
    pub fn find_mut(&mut self, owner_pid: i32, handle: u32) -> Option<&mut BinderRef> {
        self.slots
            .iter_mut()
            .flatten()
            .find(|r| r.owner_pid == owner_pid && r.handle == handle)
    }

    /// Returns a mutable reference matching `(owner_pid, target_node_id)`.
    pub fn find_by_target_mut(
        &mut self,
        owner_pid: i32,
        target_node_id: u32,
    ) -> Option<&mut BinderRef> {
        self.slots
            .iter_mut()
            .flatten()
            .find(|r| r.owner_pid == owner_pid && r.target_node_id == target_node_id)
    }

    /// Removes and returns the entry at `index`, if occupied.
    pub fn take(&mut self, index: usize) -> Option<BinderRef> {
        self.slots.get_mut(index).and_then(Option::take)
    }

    /// Returns a mutable reference to the raw slot at `index`.
    pub fn slot_mut(&mut self, index: usize) -> Option<&mut Option<BinderRef>> {
        self.slots.get_mut(index)
    }

    /// Returns the number of occupied entries.
    pub fn count(&self) -> usize {
        self.slots.iter().flatten().count()
    }

    /// Iterates over all occupied [`BinderRef`] entries.
    pub fn iter(&self) -> impl Iterator<Item = &BinderRef> {
        self.slots.iter().flatten()
    }

    /// Iterates mutably over all occupied [`BinderRef`] entries.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut BinderRef> {
        self.slots.iter_mut().flatten()
    }
}
