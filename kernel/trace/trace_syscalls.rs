use super::KernelSyscallRuntime;
use crate::global::Global;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use rusnux_linux_compat::errno::Errno;

/// Number of sticky bootstrap entries captured from the start of a trace session.
pub const SYSCALL_TRACE_HEAD: usize = 32;
/// Number of rolling tail entries captured at the end of a trace session.
pub const SYSCALL_TRACE_TAIL: usize = 32;
/// Total capacity of the compact syscall trace ring (`32` head + `32` tail).
pub const MAX_SYSCALL_TRACE: usize = SYSCALL_TRACE_HEAD + SYSCALL_TRACE_TAIL;

static TRACE_ENABLED: AtomicBool = AtomicBool::new(false);
pub(crate) static TRACE: Global<Box<SyscallTraceBuffer>> =
    Global::new(|| Box::new(SyscallTraceBuffer::new()));

/// Compact syscall trace record kept in the kernel trace buffer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SyscallTraceEntry {
    /// Syscall number from the active ABI.
    pub nr: u32,
    /// First argument (`x0`).
    pub arg0: u64,
    /// Second argument (`x1`).
    pub arg1: u64,
    /// Third argument (`x2`).
    pub arg2: u64,
    /// Signed Linux ABI return value (`>= 0` or `-errno`).
    pub ret: i64,
}

/// Summary counters for the active syscall trace buffer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SyscallTraceSummary {
    /// Total syscalls recorded since the last [`KernelSyscallRuntime::reset_trace`].
    pub total_syscalls: u64,
    /// Number of recorded calls that returned `-ENOSYS`.
    pub unhandled_count: u64,
    /// First syscall number that returned `-ENOSYS`, if any.
    pub first_unhandled_nr: Option<u32>,
    /// Number of sticky head entries currently stored (`0..=32`).
    pub head_len: usize,
    /// Number of rolling tail entries currently stored (`0..=32`).
    pub tail_len: usize,
}

pub(crate) struct SyscallTraceBuffer {
    head: [SyscallTraceEntry; SYSCALL_TRACE_HEAD],
    head_len: usize,
    tail: [SyscallTraceEntry; SYSCALL_TRACE_TAIL],
    tail_len: usize,
    tail_pos: usize,
    ordered: [SyscallTraceEntry; MAX_SYSCALL_TRACE],
    ordered_len: usize,
    total_syscalls: u64,
    unhandled_count: u64,
    first_unhandled_nr: Option<u32>,
}

impl SyscallTraceBuffer {
    const fn new() -> Self {
        let empty = SyscallTraceEntry {
            nr: 0,
            arg0: 0,
            arg1: 0,
            arg2: 0,
            ret: 0,
        };
        Self {
            head: [empty; SYSCALL_TRACE_HEAD],
            head_len: 0,
            tail: [empty; SYSCALL_TRACE_TAIL],
            tail_len: 0,
            tail_pos: 0,
            ordered: [empty; MAX_SYSCALL_TRACE],
            ordered_len: 0,
            total_syscalls: 0,
            unhandled_count: 0,
            first_unhandled_nr: None,
        }
    }

    fn reset(&mut self) {
        self.head_len = 0;
        self.tail_len = 0;
        self.tail_pos = 0;
        self.ordered_len = 0;
        self.total_syscalls = 0;
        self.unhandled_count = 0;
        self.first_unhandled_nr = None;
    }

    fn record(&mut self, nr: usize, args: [usize; 6], ret: isize) {
        let entry = SyscallTraceEntry {
            nr: nr as u32,
            arg0: args[0] as u64,
            arg1: args[1] as u64,
            arg2: args[2] as u64,
            ret: ret as i64,
        };
        self.total_syscalls = self.total_syscalls.saturating_add(1);
        if ret == Errno::ENOSYS.as_isize() {
            self.unhandled_count = self.unhandled_count.saturating_add(1);
            if self.first_unhandled_nr.is_none() {
                self.first_unhandled_nr = Some(nr as u32);
            }
        }
        if self.head_len < SYSCALL_TRACE_HEAD {
            self.head[self.head_len] = entry;
            self.head_len += 1;
        } else {
            self.tail[self.tail_pos] = entry;
            self.tail_pos = (self.tail_pos + 1) % SYSCALL_TRACE_TAIL;
            if self.tail_len < SYSCALL_TRACE_TAIL {
                self.tail_len += 1;
            }
        }
        self.sync_ordered();
    }

    fn sync_ordered(&mut self) {
        let mut idx = 0usize;
        let mut i = 0usize;
        while i < self.head_len {
            self.ordered[idx] = self.head[i];
            idx += 1;
            i += 1;
        }
        let start = if self.tail_len == SYSCALL_TRACE_TAIL {
            self.tail_pos
        } else {
            0
        };
        let mut j = 0usize;
        while j < self.tail_len {
            let slot = (start + j) % SYSCALL_TRACE_TAIL;
            self.ordered[idx] = self.tail[slot];
            idx += 1;
            j += 1;
        }
        self.ordered_len = idx;
    }

    fn entries(&self) -> &[SyscallTraceEntry] {
        &self.ordered[..self.ordered_len]
    }

    const fn summary(&self) -> SyscallTraceSummary {
        SyscallTraceSummary {
            total_syscalls: self.total_syscalls,
            unhandled_count: self.unhandled_count,
            first_unhandled_nr: self.first_unhandled_nr,
            head_len: self.head_len,
            tail_len: self.tail_len,
        }
    }
}

impl KernelSyscallRuntime {
    /// Turns recording of dispatched syscalls on or off. Off at boot.
    pub fn set_trace_enabled(&mut self, enabled: bool) {
        TRACE_ENABLED.store(enabled, Ordering::Relaxed);
    }

    /// Whether dispatched syscalls are being recorded.
    pub fn trace_enabled(&self) -> bool {
        TRACE_ENABLED.load(Ordering::Relaxed)
    }

    /// Clears the syscall trace ring buffer and resets summary counters.
    pub fn reset_trace(&mut self) {
        TRACE.lock().reset();
    }

    /// Records a completed syscall into the sticky-head + rolling-tail trace buffer.
    pub fn record_syscall_trace(&mut self, nr: usize, args: [usize; 6], ret: isize) {
        TRACE.lock().record(nr, args, ret);
    }

    /// Returns the ordered trace entries: first up to `32` bootstrap calls
    /// followed by the most recent up to `32` calls.
    pub fn trace_entries(&self) -> Vec<SyscallTraceEntry> {
        TRACE.lock().entries().to_vec()
    }

    /// Returns aggregate counters for the syscall trace buffer.
    pub fn trace_summary(&self) -> SyscallTraceSummary {
        TRACE.lock().summary()
    }
}
