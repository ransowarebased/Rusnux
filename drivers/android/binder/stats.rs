//! Runtime counters and high-watermark statistics for a [`super::BinderContext`].

/// Cumulative telemetry counters for one Binder domain context.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BinderStats {
    /// Total non-reply transactions accepted.
    pub txns: u64,
    /// Total scatter-gather transactions (`BC_TRANSACTION_SG` / `BC_REPLY_SG`) accepted.
    pub sg_txns: u64,
    /// Total replies accepted.
    pub replies: u64,
    /// Total asynchronous (`TF_ONE_WAY`) transactions accepted.
    pub oneway: u64,
    /// Total arena buffer allocations succeeded.
    pub allocs: u64,
    /// Total arena buffer allocations released.
    pub frees: u64,
    /// High-watermark bytes allocated in any single process arena.
    pub peak_alloc_bytes: usize,
    /// Total allocation failures caused by insufficient arena space or table capacity.
    pub oom_errors: u64,
    /// Total `BR_DEAD_BINDER` notifications delivered to subscribers.
    pub deaths_delivered: u64,
    /// Total deferred file descriptors drained via `drain_deferred_closes`.
    pub deferred_closes: u64,
    /// Total synchronous transactions rejected because the target process was frozen.
    pub frozen_rejects: u64,
    /// Total asynchronous transactions queued while the target process was frozen.
    pub frozen_async_queued: u64,
}

impl BinderStats {
    /// Creates a zero-initialized [`BinderStats`] snapshot.
    pub const fn new() -> Self {
        Self {
            txns: 0,
            sg_txns: 0,
            replies: 0,
            oneway: 0,
            allocs: 0,
            frees: 0,
            peak_alloc_bytes: 0,
            oom_errors: 0,
            deaths_delivered: 0,
            deferred_closes: 0,
            frozen_rejects: 0,
            frozen_async_queued: 0,
        }
    }

    /// Resets all counters to zero.
    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// Records a successful arena allocation and updates [`Self::peak_alloc_bytes`].
    pub fn record_alloc(&mut self, proc_used_bytes: usize) {
        self.allocs = self.allocs.saturating_add(1);
        if proc_used_bytes > self.peak_alloc_bytes {
            self.peak_alloc_bytes = proc_used_bytes;
        }
    }
}
