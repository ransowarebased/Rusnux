//! Character device dispatch and services provided to file drivers.
use crate::fs::{File, FileContext};
use crate::sched::DeviceKey;
use alloc::sync::Arc;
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
pub trait DeviceContext: FileContext {
    /// Copies bytes produced by `fill` to userspace memory at `buf`.
    fn read_to_user(
        &mut self,
        buf: usize,
        count: usize,
        fill: impl FnMut(&mut Self, &mut [u8]) -> Result<usize, Errno>,
    ) -> Result<usize, Errno>;
    /// Copies bytes from userspace memory at `buf` into `sink`.
    fn write_from_user(
        &mut self,
        buf: usize,
        count: usize,
        sink: impl FnMut(&mut Self, &[u8]) -> Result<usize, Errno>,
    ) -> Result<usize, Errno>;
    /// Generic `llseek(2)` helper using `size` for `SEEK_END`.
    fn generic_file_llseek(
        &mut self,
        file: &File<Self>,
        offset: isize,
        whence: i32,
        size: impl FnOnce(&mut Self) -> Result<isize, Errno>,
    ) -> Result<usize, Errno>;
    /// Copies a NUL-terminated C string from user memory into `dst`, returning its length.
    fn copy_cstr_from_user(&self, addr: usize, dst: &mut [u8]) -> Result<usize, Errno>;
    /// Calling process TGID (`pid`).
    fn pid(&self) -> i32;
    /// Calling thread ID (`tid`).
    fn tid(&self) -> u64;
    /// Calling process effective UID.
    fn euid(&self) -> u32;
    /// Whether blocking calls should unwind back to the scheduler.
    fn unwind_on_exit(&self) -> bool;
    /// Increments open count/registers a new descriptor in the calling task.
    fn fd_install(&mut self, file: Arc<File<Self>>, fd_flags: i32) -> Result<i32, Errno>;
    /// Looks up an open file by descriptor number.
    fn fget(&self, fd: i32) -> Result<Arc<File<Self>>, Errno>;
    /// Closes a pre-duplicated descriptor that was not consumed.
    fn close_fd(&mut self, fd: i32) -> Result<(), Errno>;
    /// Copies raw bytes from user memory into `dst`.
    fn copy_from_user(&self, src: usize, dst: &mut [u8]) -> Result<(), Errno>;
    /// Copies raw bytes from `src` into user memory.
    fn copy_to_user(&self, dst: usize, src: &[u8]) -> Result<(), Errno>;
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
    /// Returns `true` when MAC policy enforcement is active.
    fn mac_active(&self) -> bool;
    /// Resolves the SELinux SID for `target_pid` (or the kernel SID if unknown).
    fn target_task_sid(&self, target_pid: i32) -> u32;
    /// Returns the SELinux `(sid, class)` for `path`, if MAC is active.
    fn path_security(
        &mut self,
        path: &str,
        follow: bool,
    ) -> Result<Option<(u32, &'static str)>, Errno>;
}

/// Encodes `major:minor` as a userspace `dev_t`.
pub const fn mkdev(major: u32, minor: u32) -> u64 {
    ((minor & 0xff) as u64)
        | (((major & 0xfff) as u64) << 8)
        | (((minor & !0xff) as u64) << 12)
}
