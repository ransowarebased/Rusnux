//! Character device number registry (Linux `fs/char_dev.c`).
//!
//! I/O on a character node reaches its driver through `major:minor`, never
//! through the node's name, so a node made by `mknod` on any filesystem behaves
//! like the one `devtmpfs` created.

shared_operations! {
    use alloc::collections::BTreeMap;
    use alloc::sync::Arc;

    use rusnux_arch::IrqSafeSpinLock;

    use super::{FileOps, NodeKind, Stat, VfsError};

    /// A character node known at build time.
    #[derive(Clone, Copy, Debug)]
    pub struct CharNode {
        /// Kernel device name (`sysfs` directory name).
        pub name: &'static str,
        /// Path of the node relative to `/dev`.
        pub devname: &'static str,
        /// Class directory under `/sys/class`.
        pub class: &'static str,
        /// Major number.
        pub major: u32,
        /// Minor number.
        pub minor: u32,
        /// Default node permissions.
        pub mode: u32,
    }

    impl CharNode {
        /// Encoded `dev_t`.
        pub const fn rdev(&self) -> u64 {
            mkdev(self.major, self.minor)
        }
    }

    static CHRDEVS: IrqSafeSpinLock<BTreeMap<u64, Arc<dyn FileOps>>> =
        IrqSafeSpinLock::new(BTreeMap::new());

    pub use rusnux_linux::char_dev::mkdev;

    /// Major number of an encoded `dev_t`.
    pub const fn major(dev: u64) -> u32 {
        ((dev >> 8) & 0xfff) as u32
    }

    /// Minor number of an encoded `dev_t`.
    pub const fn minor(dev: u64) -> u32 {
        ((dev & 0xff) | ((dev >> 12) & !0xff)) as u32
    }

    /// Binds `ops` to the character device number `rdev`.
    pub fn register_chrdev(rdev: u64, ops: Arc<dyn FileOps>) -> Result<(), VfsError> {
        let mut map = CHRDEVS.lock();
        if map.contains_key(&rdev) {
            return Err(VfsError::AlreadyExists);
        }
        map.insert(rdev, ops);
        Ok(())
    }

    /// Removes the driver bound to `rdev`.
    pub fn unregister_chrdev(rdev: u64) {
        CHRDEVS.lock().remove(&rdev);
    }

    /// Returns the driver bound to `rdev`, without holding the registry lock.
    pub fn chrdev(rdev: u64) -> Option<Arc<dyn FileOps>> {
        CHRDEVS.lock().get(&rdev).cloned()
    }

    /// Looks up operations for a device node. Other nodes use their filesystem's operations.
    pub fn device_ops(stat: &Stat) -> Result<Option<Arc<dyn FileOps>>, VfsError> {
        match stat.kind {
            NodeKind::CharDevice => chrdev(stat.rdev).map(Some).ok_or(VfsError::NoDevice),
            NodeKind::BlockDevice => Err(VfsError::NoDevice),
            _ => Ok(None),
        }
    }
}

task_operations! {
    use crate::device::{device_add, Device};
    use crate::file_table::File;
    use crate::task::{request_block, WaitReason, WaitRequest};
    use crate::{uaccess, KernelSyscallRuntime};
    use alloc::sync::Arc;
    use rusnux_arch::mmu::{MemAttr, PageFlags};
    use rusnux_linux::char_dev::{CharDriver, DeviceContext};
    use rusnux_linux::sched::DeviceKey;
    use rusnux_linux_compat::errno::Errno;

    type Driver = CharDriver<KernelSyscallRuntime>;

    const DRIVERS: &[Driver] = &[rusnux_drv_android::binder::rust_binder_main::driver::<
        KernelSyscallRuntime,
    >()];

    pub(crate) fn lookup(path: &str) -> Option<(&'static Driver, u32)> {
        DRIVERS
            .iter()
            .find_map(|driver| (driver.lookup)(path).map(|id| (driver, id)))
    }

    pub(crate) fn unmap(key: DeviceKey, pid: i32) {
        if let Some(driver) = DRIVERS.iter().find(|driver| driver.major == key.major) {
            (driver.unmap)(key.instance, pid);
        }
    }

    /// Releases per-process device state, including outstanding notifications.
    pub fn exit_devices(pid: i32) {
        for driver in DRIVERS {
            (driver.exit)(pid);
        }
    }

    impl DeviceContext for KernelSyscallRuntime {
        fn read_to_user(
            &mut self,
            buf: usize,
            count: usize,
            mut fill: impl FnMut(&mut Self, &mut [u8]) -> Result<usize, Errno>,
        ) -> Result<usize, Errno> {
            crate::read_write::read_to_user(buf, count, false, |chunk| fill(self, chunk))
        }

        fn write_from_user(
            &mut self,
            buf: usize,
            count: usize,
            mut sink: impl FnMut(&mut Self, &[u8]) -> Result<usize, Errno>,
        ) -> Result<usize, Errno> {
            crate::read_write::write_from_user(buf, count, |chunk| sink(self, chunk))
        }

        fn generic_file_llseek(
            &mut self,
            file: &File,
            offset: isize,
            whence: i32,
            size: impl FnOnce(&mut Self) -> Result<isize, Errno>,
        ) -> Result<usize, Errno> {
            crate::read_write::generic_file_llseek(file, offset, whence, || size(self))
        }

        fn copy_cstr_from_user(&self, addr: usize, dst: &mut [u8]) -> Result<usize, Errno> {
            uaccess::copy_cstr_bytes_from_user(addr, dst)
        }

        fn pid(&self) -> i32 {
            self.pid as i32
        }

        fn tid(&self) -> u64 {
            self.tid
        }

        fn euid(&self) -> u32 {
            self.cred.euid
        }

        fn unwind_on_exit(&self) -> bool {
            self.unwind_on_exit
        }

        fn fd_install(&mut self, file: Arc<File>, fd_flags: i32) -> Result<i32, Errno> {
            KernelSyscallRuntime::fd_install(self, file, fd_flags)
        }

        fn fget(&self, fd: i32) -> Result<Arc<File>, Errno> {
            KernelSyscallRuntime::fget(self, fd)
        }

        fn close_fd(&mut self, fd: i32) -> Result<(), Errno> {
            KernelSyscallRuntime::close_fd(self, fd)
        }

        fn copy_from_user(&self, src: usize, dst: &mut [u8]) -> Result<(), Errno> {
            uaccess::copy_from_user(src, dst)
        }

        fn copy_to_user(&self, dst: usize, src: &[u8]) -> Result<(), Errno> {
            uaccess::copy_to_user(dst, src)
        }

        fn zero_phys_page(&self, pa: u64) {
            crate::mmap::zero_phys_page(pa);
        }

        fn zero_phys_range(&self, pa: u64, off: usize, len: usize) {
            crate::mmap::zero_phys_range(pa, off, len);
        }

        fn copy_from_phys_page(&self, pa: u64, off: usize, dst: &mut [u8]) {
            crate::mmap::copy_from_phys_page(pa, off, dst);
        }

        fn copy_to_phys_page(&self, pa: u64, off: usize, src: &[u8]) {
            crate::mmap::copy_to_phys_page(pa, off, src);
        }

        fn readonly_user_flags(&self) -> PageFlags {
            PageFlags {
                writable: false,
                executable: false,
                user: true,
                global: false,
                attr: MemAttr::NormalWb,
            }
        }

        fn map_shared_page(&self, page_va: usize, pa: usize, flags: &PageFlags) -> Result<(), Errno> {
            crate::mmap::map_shared_page_hw(crate::mmap::map_page_cb(), page_va, pa, *flags)
        }

        fn finish_shared_map(&self, executable: bool) {
            crate::mmap::finish_shared_map_hw(crate::mmap::map_page_cb(), executable);
        }

        fn publish_device(
            &self,
            class: &'static str,
            name: &str,
            node: &str,
            major: u32,
            minor: u32,
            mode: u32,
        ) {
            let device = Device::virtual_device(class, name).with_node(node, major, minor, mode);
            if let Err(e) = device_add(device) {
                crate::log_warn!("char_dev", "{}: {:?}", name, e);
            }
        }

        fn wake_device(key: DeviceKey, tid: u64) {
            if !crate::task::wake_tid(tid) {
                crate::task::wake_by_hook(WaitReason::Device(key), 1);
            }
        }

        fn has_unmasked_pending(&self) -> bool {
            crate::signal::has_unmasked_pending(self)
        }

        fn block_on_device(&self, key: DeviceKey) {
            request_block(WaitRequest {
                reason: WaitReason::Device(key),
                deadline_ns: None,
            });
        }

        fn mac_active(&self) -> bool {
            KernelSyscallRuntime::mac_active(self)
        }

        fn target_task_sid(&self, target_pid: i32) -> u32 {
            crate::vfs::procfs::task_sid(&alloc::format!("{target_pid}"))
                .unwrap_or_else(|| self.or_kernel(0))
        }

        fn path_security(
            &mut self,
            path: &str,
            follow: bool,
        ) -> Result<Option<(u32, &'static str)>, Errno> {
            KernelSyscallRuntime::path_security(self, path, follow)
        }
    }
}
