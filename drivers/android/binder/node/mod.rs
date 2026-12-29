//! Binder node ownership, reference counts, and death-notification subscriber tracking.

pub mod ref_table;

pub use ref_table::{BinderRef, DeathNotification, RefTable};

use super::defs::MAX_NODE_DEATH_SUBS;
use super::error::BinderError;

/// Registered Binder node owned by a process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BinderNode {
    /// Kernel-assigned unique node identifier within a [`super::BinderContext`].
    pub debug_id: u32,
    /// Process ID that owns the underlying Binder object.
    pub owner_pid: i32,
    /// Owner-space userspace pointer to the local object.
    pub ptr: u64,
    /// Opaque cookie associated with the object by its owner.
    pub cookie: u64,
    /// Active strong reference count across clients.
    pub strong_refs: u32,
    /// Active weak reference count across clients.
    pub weak_refs: u32,
    /// Internal kernel-held strong reference count.
    pub internal_strong_refs: u32,
    /// `FLAT_BINDER_FLAG_*` flags supplied when the node was created.
    pub flags: u32,
    /// `true` while at least one asynchronous transaction is active on this node.
    pub has_async_txn: bool,
    /// Clients subscribed to `BR_DEAD_BINDER` when this node's owner exits.
    pub death_subscribers: [Option<DeathNotification>; MAX_NODE_DEATH_SUBS],
}

impl BinderNode {
    /// Creates a new [`BinderNode`] owned by `owner_pid` with one initial strong reference.
    pub const fn new(debug_id: u32, owner_pid: i32, ptr: u64, cookie: u64, flags: u32) -> Self {
        Self {
            debug_id,
            owner_pid,
            ptr,
            cookie,
            strong_refs: 1,
            weak_refs: 0,
            internal_strong_refs: 1,
            flags,
            has_async_txn: false,
            death_subscribers: [None; MAX_NODE_DEATH_SUBS],
        }
    }

    /// Registers a death-notification subscriber `(subscriber_pid, cookie)` on this node.
    pub fn add_death_subscriber(
        &mut self,
        subscriber_pid: i32,
        cookie: u64,
    ) -> Result<(), BinderError> {
        if self.death_subscribers.iter().flatten().any(|d| {
            d.subscriber_pid == subscriber_pid && d.cookie == cookie && !d.pending_clear
        }) {
            return Err(BinderError::AlreadyExists);
        }
        let slot = self
            .death_subscribers
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(BinderError::TableFull)?;
        *slot = Some(DeathNotification::new(subscriber_pid, cookie));
        Ok(())
    }

    /// Removes a matching death-notification subscriber and returns its record.
    pub fn clear_death_subscriber(
        &mut self,
        subscriber_pid: i32,
        cookie: u64,
    ) -> Result<DeathNotification, BinderError> {
        for slot in &mut self.death_subscribers {
            if let Some(sub) = *slot {
                if sub.subscriber_pid == subscriber_pid && sub.cookie == cookie {
                    let mut cleared = sub;
                    cleared.pending_clear = true;
                    *slot = None;
                    return Ok(cleared);
                }
            }
        }
        Err(BinderError::InvalidHandle)
    }

    /// Takes and clears all active death-notification subscribers for delivery on node death.
    pub fn take_death_subscribers(&mut self) -> [Option<DeathNotification>; MAX_NODE_DEATH_SUBS] {
        let taken = self.death_subscribers;
        self.death_subscribers = [None; MAX_NODE_DEATH_SUBS];
        taken
    }

    /// Returns the number of registered death-notification subscribers on this node.
    pub fn death_subscriber_count(&self) -> usize {
        self.death_subscribers.iter().flatten().count()
    }
}
