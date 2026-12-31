//! Android Binder / HwBinder / VndBinder ABI constants, structs, and modular `no_std` IPC engine.
//!
//! Targets Linux binder protocol version 8 (`binderfs`), structured to mirror upstream Linux's
//! `drivers/android/binder/` module layout in pure `no_std` Rust.
//! Zero external crates, zero Linux C code, zero SoC-specific constants.

use rusnux_uapi::linux::android::binder as abi;
pub mod allocation;
pub mod rust_binderfs;
pub use rust_binderfs as binderfs;
pub mod context;
pub mod debug;
pub mod deferred_close;
pub mod defs;
pub mod error;
pub mod freeze;
pub mod node;
pub mod page_range;
pub mod process;
pub mod range_alloc;
pub mod ring;
#[cfg(feature = "alloc")]
pub mod rust_binder_main;
mod selftest;
pub mod stats;
pub mod thread;
pub mod transaction;

pub use abi::*;
pub use allocation::{Allocation, AllocationLayout, AllocationMeta};
pub use binderfs::{BinderfsTable, BINDERFS_DEFAULT_MAJOR};
pub use context::BinderContext;
pub use debug::format_context_summary;
pub use deferred_close::{DeferredCloseEntry, DeferredCloseQueue};
pub use defs::{
    BinderDomain, BinderReturnEvent, BinderTransaction, BINDER_ALLOC_ALIGN,
    MAX_BINDERFS_INSTANCES, MAX_BINDER_NODES, MAX_BINDER_PROCS, MAX_BINDER_REFS, MAX_BINDER_TXNS,
    MAX_DEFERRED_CLOSES, MAX_FREE_RANGES, MAX_NODE_DEATH_SUBS, MAX_PROC_ALLOCS, MAX_PROC_INBOX,
    MAX_PROC_THREADS, MAX_PROC_WAITERS, MAX_THREAD_INBOX, MAX_THREAD_TXN_STACK, MAX_TRACKED_PAGES,
    MAX_TRANSLATED_OBJS, PAGE_SIZE,
};
pub use error::BinderError;
pub use freeze::FreezeState;
pub use node::{BinderNode, BinderRef, DeathNotification, RefTable};
pub use page_range::PageRangeTracker;
pub use process::BinderProcState;
pub use range_alloc::{FreeRange, RangeAlloc};
pub use ring::RingBuf;
pub use selftest::selftest_binder;
pub use stats::BinderStats;
pub use thread::{BinderThread, BinderTransactionStack, LooperState, TxnStackEntry};
pub use transaction::ArenaCopyOps;
