//! Modules compiled with the task runtime. The host test harness emulates
//! the same userspace ABI as the ARM64 kernel. The x86 boot image currently
//! has its own entry point and process runtime.
#[path = "arm64/kernel/signal_frame.rs"]
pub(crate) mod signal_frame;
#[path = "arm64/mm/user_space.rs"]
pub(crate) mod user_mm;
