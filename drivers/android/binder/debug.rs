//! `no_std` textual state formatter in the style of `binder_logs/state`.

use core::fmt::{self, Write};

use super::context::BinderContext;

struct SliceWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> SliceWriter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }
}

impl Write for SliceWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        let avail = self.buf.len().saturating_sub(self.pos);
        let to_copy = bytes.len().min(avail);
        if to_copy > 0 {
            self.buf[self.pos..self.pos + to_copy].copy_from_slice(&bytes[..to_copy]);
            self.pos += to_copy;
        }
        Ok(())
    }
}

/// Formats a compact human-readable snapshot of `ctx` into `out` and returns bytes written.
///
/// Output never panics and silently truncates if `out` is smaller than the full snapshot.
pub fn format_context_summary(ctx: &BinderContext, out: &mut [u8]) -> usize {
    let mut w = SliceWriter::new(out);
    let stats = ctx.stats();
    let _ = writeln!(
        w,
        "binder state: domain={} context_mgr={:?} procs={} nodes={} refs={} pending_txns={}",
        ctx.domain().binderfs_name(),
        ctx.context_mgr_node(),
        ctx.proc_count(),
        ctx.node_count(),
        ctx.ref_count(),
        ctx.pending_transactions(),
    );
    let _ = writeln!(
        w,
        "stats: txns={} sg={} replies={} oneway={} allocs={} frees={} peak={} oom={} deaths={} deferred_closes={} frozen_rejects={} frozen_async={}",
        stats.txns,
        stats.sg_txns,
        stats.replies,
        stats.oneway,
        stats.allocs,
        stats.frees,
        stats.peak_alloc_bytes,
        stats.oom_errors,
        stats.deaths_delivered,
        stats.deferred_closes,
        stats.frozen_rejects,
        stats.frozen_async_queued,
    );
    for proc_state in ctx.proc_states() {
        let _ = writeln!(
            w,
            "proc {} euid={} looper={} frozen={} sync_recv={} async_recv={} pending_async={} allocs={} used={} free={} peak={} pages_mapped={} pages_shrinkable={} inbox={} deferred={}",
            proc_state.pid,
            proc_state.euid,
            proc_state.looper_threads,
            u8::from(proc_state.freeze.frozen),
            u8::from(proc_state.freeze.sync_recv),
            u8::from(proc_state.freeze.async_recv),
            proc_state.freeze.pending_async_count,
            proc_state.active_allocation_count(),
            proc_state.range_alloc.used_bytes(),
            proc_state.range_alloc.free_bytes(),
            proc_state.range_alloc.peak_bytes(),
            proc_state.page_range.mapped_count(),
            proc_state.page_range.shrinkable_count(),
            proc_state.inbox_len(),
            proc_state.deferred_closes.len(),
        );
    }
    w.pos
}
