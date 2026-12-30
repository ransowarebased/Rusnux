//! Kernel runtime adapters for `rusnux-mm`'s `mmap`, `mprotect`, and `memfd` modules.

use crate::selinux_hooks as hooks;
use crate::mm::memfd::{self as raw_memfd, MemfdHost};
use crate::mm::mmap::{self as raw_mmap, MapPageFn, MmapHost, ProtectPageFn, UnmapPageFn};
use crate::mm::mprotect::{self as raw_mprotect, MprotectHost};
use crate::mm::vmm::{AddressSpace, VmArea, VmKind, VmProt};
use crate::runtime::MmStruct;
use crate::selinux_hooks::MEMFD_OBJECT;
use crate::KernelSyscallRuntime;
use alloc::sync::Arc;
use alloc::vec::Vec;
use rusnux_arch::IrqSafeSpinLock;
use rusnux_linux_compat::errno::Errno;

pub use raw_mmap::UserPagePool;
pub(crate) use raw_mmap::{
    copy_from_phys_page, copy_to_phys_page, finish_shared_map_hw, map_page_cb, map_shared_page_hw,
    zero_phys_page, zero_phys_range,
};

pub(crate) use raw_memfd::sys_memfd_create;
pub(crate) use raw_mmap::{sys_brk, sys_mmap, sys_munmap};
pub(crate) use raw_mprotect::sys_mprotect;

impl MmapHost for KernelSyscallRuntime {
    fn brk_state(&self) -> (u64, u64, u64) {
        let mm = self.mm.lock();
        (mm.brk_base, mm.brk_cur, mm.vmm.va_limit)
    }

    fn set_brk_cur(&mut self, req: u64) {
        self.mm.lock().brk_cur = req;
    }

    fn va_limit(&self) -> u64 {
        self.mm.lock().vmm.va_limit
    }

    fn has_non_heap_overlap(&self, start: u64, end: u64) -> bool {
        self.mm
            .lock()
            .vmm
            .areas()
            .iter()
            .any(|a| a.kind != VmKind::Heap && a.overlaps(start, end))
    }

    fn has_protected_overlap(&self, start: u64, end: u64) -> bool {
        self.mm
            .lock()
            .vmm
            .areas()
            .iter()
            .any(|a| a.overlaps(start, end) && matches!(a.kind, VmKind::Kernel | VmKind::SharedMem))
    }

    fn find_free_gap(&self, aligned_len: u64) -> Option<u64> {
        let mm = self.mm.lock();
        mm.vmm
            .find_free_gap(aligned_len, rusnux_mm::PAGE_SIZE, mm.mmap_cursor)
    }

    fn set_mmap_cursor(&mut self, end: u64) {
        self.mm.lock().mmap_cursor = end;
    }

    fn add_vma(&mut self, area: VmArea) -> Result<(), Errno> {
        self.mm.lock().vmm.add_area(area).map_err(|_| Errno::ENOMEM)
    }

    fn remove_vma_range_collecting(&mut self, start: u64, end: u64) -> Vec<VmArea> {
        let mut mm = self.mm.lock();
        let removed: Vec<VmArea> = mm
            .vmm
            .areas()
            .iter()
            .filter(|a| {
                a.start >= start && a.end <= end && (a.ashmem_id.is_some() || a.device.is_some())
            })
            .cloned()
            .collect();
        mm.vmm.remove_range(start, end);
        removed
    }

    fn backed_overlap_ranges(&self, start: u64, end: u64) -> Vec<(u64, u64)> {
        self.mm
            .lock()
            .vmm
            .areas()
            .iter()
            .filter(|area| area.kind != VmKind::Reserved && area.overlaps(start, end))
            .map(|area| (start.max(area.start), end.min(area.end)))
            .collect()
    }

    fn release_pool_page(&mut self, pa: usize) {
        self.mm.lock().fallback_pool.release(pa);
    }

    fn alloc_pool_page(&mut self) -> Option<usize> {
        self.mm.lock().fallback_pool.alloc_zeroed_page()
    }

    fn is_serial_shell(&self) -> bool {
        crate::tty_io::TTY.lock().serial_shell
    }

    fn fd_security(&mut self, fd: i32) -> Result<Option<(u32, &'static str)>, Errno> {
        hooks::fd_security(self, fd)
    }

    fn mac_allow(&mut self, sid: u32, class: &str, perms: &[&str]) -> Result<(), Errno> {
        hooks::mac_allow(self, sid, class, perms)
    }

    fn mac_map(
        &mut self,
        file: Option<(u32, &'static str)>,
        shared: bool,
        write: bool,
        execute: bool,
    ) -> Result<(), Errno> {
        hooks::mac_map(self, file, shared, write, execute)
    }

    fn dec_ashmem_map(&self, id: usize) {
        if let Some(entry) = crate::ashmem_file::ASHMEM.lock().get_mut(id) {
            entry.dec_map();
        }
    }

    fn unmap_device(&self, key: rusnux_linux::sched::DeviceKey) {
        crate::runtime::unmap_device(key, self.pid as i32);
    }
}

impl MprotectHost for KernelSyscallRuntime {
    fn vma_at(&self, va: u64) -> Option<VmArea> {
        self.mm.lock().vmm.find(va).cloned()
    }

    fn mac_active(&self) -> bool {
        hooks::mac_active()
    }

    fn mac_self(&mut self, perm: &str) -> Result<(), Errno> {
        hooks::mac_self(self, perm)
    }

    fn set_vma_protection(&mut self, start: u64, end: u64, prot: VmProt) {
        self.mm.lock().vmm.set_protection(start, end, prot);
    }
}

impl MemfdHost for KernelSyscallRuntime {
    fn label_memfd(&mut self, id: usize) {
        hooks::label_memfd(self, id);
    }

    fn memfd_security(&self, id: usize) -> (u32, &'static str) {
        let object = hooks::object_security((MEMFD_OBJECT, id));
        (object.sid, object.class)
    }
}

impl KernelSyscallRuntime {
    /// Returns the high-water physical address of the active user page pool.
    pub fn pool_next_pa(&self) -> usize {
        self.mm.lock().fallback_pool.next_pa
    }

    /// Registers a callback that maps newly allocated 4 KiB pages into the active page table.
    pub fn set_map_page_cb(&mut self, cb: MapPageFn) {
        raw_mmap::set_map_page_cb(cb);
    }

    /// Registers a callback that unmaps a 4 KiB L3 user page from the active page table.
    pub fn set_unmap_page_cb(&mut self, cb: UnmapPageFn) {
        raw_mmap::set_unmap_page_cb(cb);
    }

    /// Registers a callback that updates permissions on a 4 KiB L3 user page.
    pub fn set_protect_page_cb(&mut self, cb: ProtectPageFn) {
        raw_mmap::set_protect_page_cb(cb);
    }

    /// Configures a contiguous physical pool used to back `brk` and `mmap` pages
    /// when `PMM` has no mapped frames or isn't initialized yet.
    ///
    /// # Safety
    /// Same requirements as [`UserPagePool::new`]: `[base_pa, base_pa + size)`
    /// must be valid, writable, directly addressable backing RAM that outlives
    /// `self` (and any page mappings installed from it) and is not aliased by
    /// active Rust references while managed by `self`.
    pub unsafe fn set_user_page_pool(&mut self, base_pa: usize, size: usize) {
        // SAFETY: Caller upholds `UserPagePool::new`'s contract for `[base_pa, base_pa + size)`.
        self.mm.lock().fallback_pool = unsafe { UserPagePool::new(base_pa, size) };
    }

    /// Resets heap/mmap cursors and exit status for launching a fresh EL0 process.
    /// Detaches from any shared `MmStruct` (e.g. after `vfork`).
    pub fn reset_for_process(&mut self, brk_base: u64, mmap_base: u64) {
        if Arc::strong_count(&self.mm) > 1 {
            let mut fresh = MmStruct::new();
            fresh.brk_base = brk_base;
            fresh.brk_cur = brk_base;
            fresh.mmap_cursor = mmap_base;
            self.mm = Arc::new(IrqSafeSpinLock::new(fresh));
        } else {
            let mut mm = self.mm.lock();
            mm.brk_base = brk_base;
            mm.brk_cur = brk_base;
            mm.mmap_cursor = mmap_base;
            mm.vmm = AddressSpace::new(rusnux_arch::mmu::USER_VA_LIMIT as u64);
        }
        self.exit_status = None;
    }
}
