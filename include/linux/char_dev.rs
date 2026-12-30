//! Character device dispatch and services provided to file drivers.
use crate::fdtable::FdTable;
use crate::sched::DeviceKey;
use rusnux_uapi::{errno::Errno, types::Stat};

/// Operations shared by all instances of a character driver.
pub struct CharDriver<C> {
    /// Namespace for wait queues and mapping teardown.
    pub major: u32,
    /// Resolves a path to a driver-local instance.
    pub lookup: fn(&str) -> Option<u32>,
    /// Opens the instance with descriptor and status flags.
    pub open: fn(&mut C, u32, i32, i32) -> Result<usize, Errno>,
    /// Fills device-specific inode metadata.
    pub getattr: fn(u32, &mut Stat),
    /// Releases mapping resources for an instance and process.
    pub unmap: fn(u32, i32),
    /// Drops per-process state on exit.
    pub exit: fn(i32),
}

/// Runtime services available to mapped character devices.
pub trait DeviceContext: FdTable {
    /// Calling process TGID (`pid`).
    fn pid(&self) -> i32;
    /// Calling thread ID (`tid`).
    fn tid(&self) -> u64;
    /// Calling process effective UID.
    fn euid(&self) -> u32;
    /// Whether blocking calls should unwind back to the scheduler.
    fn unwind_on_exit(&self) -> bool;
    /// Zeroes a freshly allocated 4 KiB physical RAM frame.
    fn zero_phys_page(&self, pa: u64);
    /// Zeroes `[off, off + len)` inside a 4 KiB physical RAM frame.
    fn zero_phys_range(&self, pa: u64, off: usize, len: usize);
    /// Copies from a 4 KiB physical RAM frame at `off` into `dst`.
    fn copy_from_phys_page(&self, pa: u64, off: usize, dst: &mut [u8]);
    /// Copies `src` into a 4 KiB physical RAM frame at `off`.
    fn copy_to_phys_page(&self, pa: u64, off: usize, src: &[u8]);
    /// Returns read-only EL0 page flags.
    fn readonly_user_flags(&self) -> Self::PageFlags;
    /// Maps one shared physical frame into user virtual memory.
    fn map_shared_page(
        &self,
        page_va: usize,
        pa: usize,
        flags: &Self::PageFlags,
    ) -> Result<(), Errno>;
    /// Completes a batch of shared page mappings (cache/TLB maintenance).
    fn finish_shared_map(&self, executable: bool);
    /// Publishes a virtual character device under /dev.
    fn publish_device(
        &self,
        class: &'static str,
        name: &str,
        node: &str,
        major: u32,
        minor: u32,
        mode: u32,
    );
    /// Wakes a preferred thread or one waiter on the device queue.
    fn wake_device(key: DeviceKey, tid: u64);
    /// Checks for pending signals before sleeping.
    fn has_unmasked_pending(&self) -> bool;
    /// Waits interruptibly for an event on the device queue.
    fn block_on_device(&self, key: DeviceKey);
    /// Resolves the SELinux SID for `target_pid` (or the kernel SID if unknown).
    fn target_task_sid(&self, target_pid: i32) -> u32;
}

/// Encodes `major:minor` as a userspace `dev_t`.
pub const fn mkdev(major: u32, minor: u32) -> u64 {
    ((minor & 0xff) as u64)
        | (((major & 0xfff) as u64) << 8)
        | (((minor & !0xff) as u64) << 12)
}
