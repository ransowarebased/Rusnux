//! Per-process freeze state tracking (`BINDER_FREEZE` / `BINDER_GET_FROZEN_INFO`).

use super::abi::BinderFrozenStatusInfo;

/// Tracks whether a Binder process is frozen and whether transactions arrived while frozen.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FreezeState {
    /// `true` when incoming synchronous transactions are rejected with `BR_FROZEN_REPLY`.
    pub frozen: bool,
    /// `true` if a synchronous transaction targeted this process while frozen.
    pub sync_recv: bool,
    /// `true` if an asynchronous transaction was queued for this process while frozen.
    pub async_recv: bool,
    /// Optional caller cookie associated with the active freeze request.
    pub cookie: u64,
    /// Number of asynchronous transactions queued while frozen and not yet consumed.
    pub pending_async_count: u32,
}

impl FreezeState {
    /// Creates an unfrozen initial [`FreezeState`].
    pub const fn new() -> Self {
        Self {
            frozen: false,
            sync_recv: false,
            async_recv: false,
            cookie: 0,
            pending_async_count: 0,
        }
    }

    /// Freezes the process, clearing prior `sync_recv`/`async_recv` flags.
    pub fn enable(&mut self, cookie: u64) {
        self.frozen = true;
        self.sync_recv = false;
        self.async_recv = false;
        self.cookie = cookie;
    }

    /// Unfreezes the process and clears transient `sync_recv`/`async_recv` indicators.
    pub fn disable(&mut self) {
        self.frozen = false;
        self.sync_recv = false;
        self.async_recv = false;
        self.cookie = 0;
    }

    /// Records a rejected synchronous transaction attempt while frozen.
    pub fn record_sync_attempt(&mut self) {
        self.sync_recv = true;
    }

    /// Records an asynchronous transaction queued while frozen.
    pub fn record_async_queued(&mut self) {
        self.async_recv = true;
        self.pending_async_count = self.pending_async_count.saturating_add(1);
    }

    /// Decrements [`Self::pending_async_count`] after draining a queued one-way transaction.
    pub fn consume_async(&mut self) {
        self.pending_async_count = self.pending_async_count.saturating_sub(1);
    }

    /// Produces the UAPI [`BinderFrozenStatusInfo`] snapshot for `pid`.
    pub const fn frozen_info(&self, pid: u32) -> BinderFrozenStatusInfo {
        BinderFrozenStatusInfo {
            pid,
            sync_recv: if self.sync_recv { 1 } else { 0 },
            async_recv: if self.async_recv { 1 } else { 0 },
        }
    }

    /// Resets freeze state to its initial unfrozen defaults.
    pub fn reset(&mut self) {
        *self = Self::new();
    }
}
