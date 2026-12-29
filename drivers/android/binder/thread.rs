//! Per-thread Binder looper state and synchronous transaction call stack.

use super::defs::{BinderReturnEvent, MAX_THREAD_INBOX, MAX_THREAD_TXN_STACK};
use super::error::BinderError;
use super::ring::RingBuf;

/// Userspace looper registration state for a [`BinderThread`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LooperState {
    /// Thread has not issued `BC_REGISTER_LOOPER` or `BC_ENTER_LOOPER`.
    #[default]
    None,
    /// Thread joined the pool in response to `BR_SPAWN_LOOPER` (`BC_REGISTER_LOOPER`).
    Registered,
    /// Application-managed main thread entered the loop (`BC_ENTER_LOOPER`).
    Entered,
    /// Thread exited the looper pool (`BC_EXIT_LOOPER`).
    Exited,
}

/// Entry recording an in-flight synchronous transaction routed through a thread.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TxnStackEntry {
    /// Kernel-assigned transaction identifier.
    pub txn_id: u64,
    /// Calling process ID.
    pub from_pid: i32,
    /// Calling thread ID.
    pub from_tid: i32,
    /// Target process ID servicing this transaction.
    pub to_pid: i32,
}

/// Bounded LIFO stack mapping nested synchronous calls to their reply targets.
#[derive(Clone, Copy, Debug)]
pub struct BinderTransactionStack {
    entries: [Option<TxnStackEntry>; MAX_THREAD_TXN_STACK],
    len: usize,
}

impl Default for BinderTransactionStack {
    fn default() -> Self {
        Self::new()
    }
}

impl BinderTransactionStack {
    /// Creates an empty transaction stack.
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_THREAD_TXN_STACK],
            len: 0,
        }
    }

    /// Pushes a synchronous transaction entry onto the top of the stack.
    pub fn push(&mut self, entry: TxnStackEntry) -> Result<(), BinderError> {
        if self.len >= MAX_THREAD_TXN_STACK {
            return Err(BinderError::QueueFull);
        }
        self.entries[self.len] = Some(entry);
        self.len += 1;
        Ok(())
    }

    /// Pops the most recent synchronous transaction entry for reply routing.
    pub fn pop(&mut self) -> Option<TxnStackEntry> {
        if self.len == 0 {
            return None;
        }
        self.len -= 1;
        self.entries[self.len].take()
    }

    /// Peeks at the top entry without removing it.
    pub fn peek(&self) -> Option<&TxnStackEntry> {
        if self.len == 0 {
            return None;
        }
        self.entries[self.len - 1].as_ref()
    }

    /// Returns the current nesting depth.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no synchronous transactions are active on this stack.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Clears all entries.
    pub fn clear(&mut self) {
        self.entries = [None; MAX_THREAD_TXN_STACK];
        self.len = 0;
    }
}

/// Per-thread Binder state inside a [`super::BinderProcState`].
pub struct BinderThread {
    /// Thread identifier (`tid`).
    pub tid: i32,
    /// Current looper lifecycle state.
    pub looper_state: LooperState,
    /// Synchronous call stack used for routing replies back to callers.
    pub txn_stack: BinderTransactionStack,
    /// `true` while the thread is idle and waiting for incoming work.
    pub waiting: bool,
    /// Scheduler task identifier blocked waiting on this thread's inbox, if any.
    pub waiter_tid: Option<u64>,
    inbox: RingBuf<BinderReturnEvent, MAX_THREAD_INBOX>,
}

impl BinderThread {
    /// Creates a new thread record for `tid`.
    pub const fn new(tid: i32) -> Self {
        Self {
            tid,
            looper_state: LooperState::None,
            txn_stack: BinderTransactionStack::new(),
            waiting: false,
            waiter_tid: None,
            inbox: RingBuf::new(),
        }
    }

    /// Transitions the thread into [`LooperState::Registered`].
    pub fn register_looper(&mut self) {
        self.looper_state = LooperState::Registered;
    }

    /// Transitions the thread into [`LooperState::Entered`].
    pub fn enter_looper(&mut self) {
        self.looper_state = LooperState::Entered;
    }

    /// Transitions the thread into [`LooperState::Exited`] and clears waiting state.
    pub fn exit_looper(&mut self) {
        self.looper_state = LooperState::Exited;
        self.waiting = false;
    }

    /// Returns `true` if the thread is actively participating as a looper.
    pub const fn is_looper(&self) -> bool {
        matches!(
            self.looper_state,
            LooperState::Registered | LooperState::Entered
        )
    }

    /// Sets whether this thread is currently blocked waiting for work.
    pub fn set_waiting(&mut self, waiting: bool) {
        self.waiting = waiting;
    }

    /// Enqueues a return event into this thread's inbox.
    pub fn push_event(&mut self, ev: BinderReturnEvent) -> Result<(), BinderError> {
        self.inbox.push(ev).map_err(|_| BinderError::QueueFull)
    }

    /// Dequeues the oldest pending return event from this thread's inbox.
    pub fn pop_event(&mut self) -> Option<BinderReturnEvent> {
        self.inbox.pop()
    }

    /// Returns the number of queued return events in this thread's inbox.
    pub const fn inbox_len(&self) -> usize {
        self.inbox.len()
    }
}
