use super::file::FdKind;
use super::namespace::vfs_to_errno;
use super::{align_up_u64, uaccess, KernelSyscallRuntime, MapPageFn};
use crate::mm::pmm::PMM;
use crate::mm::vmm::{AddressSpace, VmArea, VmKind, VmProt};
use rusnux_arch_aarch64::mmu::{PageFlags, PAGE_SIZE};
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::{MmapFlags, MmapProt};

/// Optional page-mapping pool for `brk`/`mmap` when running without external
/// dynamic page-table allocation callbacks.
pub struct UserPagePool {
    pub(crate) next_pa: usize,
    pub(crate) end_pa: usize,
}

impl UserPagePool {
    /// Creates an empty pool with zero backing memory.
    pub const fn empty() -> Self {
        Self {
            next_pa: 0,
            end_pa: 0,
        }
    }

    /// Creates a pool covering `[base_pa, base_pa + size)`.
    ///
    /// # Safety
    /// The caller must ensure `[base_pa, base_pa.saturating_add(size))` refers
    /// to valid, writable, identity-mapped (or directly addressable) backing RAM
    /// that outlives this pool (and any allocations handed out from it) and is
    /// not aliased by active Rust references while managed by the pool.
    pub const unsafe fn new(base_pa: usize, size: usize) -> Self {
        Self {
            next_pa: base_pa,
            end_pa: base_pa.saturating_add(size),
        }
    }

    /// Allocates and zeroes the next 4 KiB-aligned page from the pool, if space remains.
    pub fn alloc_zeroed_page(&mut self) -> Option<usize> {
        let aligned = (self.next_pa + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
        let end = aligned.checked_add(PAGE_SIZE)?;
        if end > self.end_pa {
            return None;
        }
        self.next_pa = end;
        // SAFETY: The caller configured `[base_pa, end_pa)` as writable,
        // identity-mapped (or directly addressable) backing RAM not aliased
        // by live Rust references, and `aligned..end` is strictly within it.
        unsafe { core::ptr::write_bytes(aligned as *mut u8, 0, PAGE_SIZE) };
        Some(aligned)
    }
}

pub(super) fn sys_brk(rt: &mut KernelSyscallRuntime, brk: usize) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    let req = brk as u64;
    if req == 0 || req < rt.brk_base {
        return Ok(rt.brk_cur as usize);
    }
    let aligned_old = align_up_u64(rt.brk_cur, PAGE_SIZE as u64);
    let aligned_new = align_up_u64(req, PAGE_SIZE as u64);
    if aligned_new > aligned_old {
        rt.map_new_user_pages(aligned_old, aligned_new, PageFlags::user_rw())?;
        let _ = rt.vmm.add_area(VmArea::new(
            aligned_old,
            aligned_new,
            VmProt::rw().union(VmProt::USER),
            VmKind::Heap,
            "[heap]",
        ));
    }
    rt.brk_cur = req;
    Ok(rt.brk_cur as usize)
}

pub(super) fn sys_mmap(
    rt: &mut KernelSyscallRuntime,
    addr: usize,
    len: usize,
    prot: u32,
    flags: u32,
    fd: i32,
    offset: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if len == 0 {
        return Err(Errno::EINVAL);
    }
    let aligned_len = align_up_u64(len as u64, PAGE_SIZE as u64);
    let mflags = MmapFlags(flags);
    let mprot = MmapProt(prot);

    let va = if addr != 0 && mflags.is_fixed() {
        if (addr & (PAGE_SIZE - 1)) != 0 {
            return Err(Errno::EINVAL);
        }
        addr as u64
    } else {
        let gap = rt
            .vmm
            .find_free_gap(aligned_len, PAGE_SIZE as u64, rt.mmap_cursor)
            .ok_or(Errno::ENOMEM)?;
        rt.mmap_cursor = gap.saturating_add(aligned_len);
        gap
    };

    let is_file_backed = !mflags.is_anonymous() && fd >= 0;
    let map_flags = PageFlags {
        writable: mprot.contains(MmapProt::WRITE),
        executable: mprot.contains(MmapProt::EXEC),
        user: true,
        global: false,
        attr: rusnux_arch_aarch64::mmu::MemAttr::NormalWb,
    };
    if !is_file_backed {
        rt.map_new_user_pages(va, va + aligned_len, map_flags)?;
    } else {
        let kind = match rt.fds.get(fd as usize).and_then(|s| s.as_ref()) {
            Some(entry) => entry.kind.clone(),
            None => return Err(Errno::EBADF),
        };
        if !matches!(
            kind,
            FdKind::Ext4File { .. } | FdKind::Memfd { .. } | FdKind::VfsFile { .. }
        ) {
            return Err(Errno::ENODEV);
        }
        if (offset & (PAGE_SIZE - 1)) != 0 {
            return Err(Errno::EINVAL);
        }
        let num_pages = (aligned_len as usize) / PAGE_SIZE;
        for p in 0..num_pages {
            let page_va = (va as usize) + p * PAGE_SIZE;
            let file_off = (offset as u64)
                .checked_add((p * PAGE_SIZE) as u64)
                .ok_or(Errno::EINVAL)?;
            let target_pa = if rt.map_page_cb.is_some() {
                rt.alloc_backing_page().ok_or(Errno::ENOMEM)?
            } else {
                uaccess::validate_user_range(page_va, PAGE_SIZE, true)?;
                // SAFETY: `validate_user_range` verified writability of this page.
                unsafe { core::ptr::write_bytes(page_va as *mut u8, 0, PAGE_SIZE) };
                page_va
            };
            // SAFETY: `target_pa` is a freshly zeroed, unaliased 4 KiB page directly
            // addressable in kernel identity mapping (or validated writable in EL1 tests).
            let dst = unsafe { core::slice::from_raw_parts_mut(target_pa as *mut u8, PAGE_SIZE) };
            let copied = match &kind {
                FdKind::Ext4File { path, .. } => {
                    let backend = rt.ro_fs.as_mut().ok_or(Errno::ENOENT)?;
                    backend.read_at(path, file_off, dst)?
                }
                FdKind::Memfd { id, .. } => rt.memfds.read(*id, file_off as usize, dst)?,
                FdKind::VfsFile { path, .. } => {
                    let vfs = rt.vfs.as_ref().ok_or(Errno::ENOSYS)?;
                    vfs.read(path, file_off, dst).map_err(vfs_to_errno)?
                }
                _ => 0,
            };
            if copied < PAGE_SIZE {
                dst[copied..].fill(0);
            }
            if let Some(cb) = rt.map_page_cb {
                rusnux_arch_aarch64::sysregs::clean_inv_dcache_range(target_pa, PAGE_SIZE);
                cb(page_va, target_pa, map_flags).map_err(|()| Errno::ENOMEM)?;
            }
        }
        if rt.map_page_cb.is_some() {
            if map_flags.executable {
                rusnux_arch_aarch64::sysregs::icache_inv_all();
            }
            rusnux_arch_aarch64::sysregs::tlbi_vmalle1is();
        }
    }

    let mut vm_prot = VmProt::USER;
    if mprot.contains(MmapProt::READ) {
        vm_prot = vm_prot.union(VmProt::READ);
    }
    if mprot.contains(MmapProt::WRITE) {
        vm_prot = vm_prot.union(VmProt::WRITE);
    }
    if mprot.contains(MmapProt::EXEC) {
        vm_prot = vm_prot.union(VmProt::EXEC);
    }
    let _ = rt.vmm.add_area(VmArea::new(
        va,
        va + aligned_len,
        vm_prot,
        VmKind::Anonymous,
        "[anon]",
    ));
    Ok(va as usize)
}

pub(super) fn sys_munmap(
    rt: &mut KernelSyscallRuntime,
    addr: usize,
    len: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if (addr & (PAGE_SIZE - 1)) != 0 || len == 0 {
        return Err(Errno::EINVAL);
    }
    let _ = rt.vmm.remove_area(addr as u64);
    Ok(0)
}

impl KernelSyscallRuntime {
    /// Returns the high-water physical address of the active user page pool.
    pub fn pool_next_pa(&self) -> usize {
        self.fallback_pool.next_pa
    }

    /// Registers a callback that maps newly allocated 4 KiB pages into the active page table.
    pub fn set_map_page_cb(&mut self, cb: MapPageFn) {
        self.map_page_cb = Some(cb);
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
        self.fallback_pool = unsafe { UserPagePool::new(base_pa, size) };
    }

    /// Resets heap/mmap cursors and exit status for launching a fresh EL0 process.
    pub fn reset_for_process(&mut self, brk_base: u64, mmap_base: u64) {
        self.brk_base = brk_base;
        self.brk_cur = brk_base;
        self.mmap_cursor = mmap_base;
        self.exit_status = None;
        self.vmm = AddressSpace::new_va39();
    }

    pub(super) fn alloc_backing_page(&mut self) -> Option<usize> {
        if let Some(pa) = self.fallback_pool.alloc_zeroed_page() {
            return Some(pa);
        }
        if self.serial_shell {
            return None;
        }
        let pa = PMM.lock().alloc_frame()? as usize;
        // SAFETY: `PMM::alloc_frame` returns a freshly allocated, unaliased
        // 4 KiB-aligned physical frame assumed writable via identity mapping.
        unsafe { core::ptr::write_bytes(pa as *mut u8, 0, PAGE_SIZE) };
        Some(pa)
    }

    pub(super) fn map_new_user_pages(
        &mut self,
        start_va: u64,
        end_va: u64,
        flags: PageFlags,
    ) -> Result<(), Errno> {
        let mut va = start_va as usize;
        while va < end_va as usize {
            let pa = match self.map_page_cb {
                Some(_) => self.alloc_backing_page().ok_or(Errno::ENOMEM)?,
                None => {
                    uaccess::validate_user_range(va, PAGE_SIZE, true)?;
                    // SAFETY: Without a remap callback, `va` was validated as
                    // non-null, non-wrapping, and (in EL0 mode) EL0-writable via
                    // `AT S1E0W` before zeroing the page.
                    unsafe { core::ptr::write_bytes(va as *mut u8, 0, PAGE_SIZE) };
                    va
                }
            };
            if let Some(cb) = self.map_page_cb {
                cb(va, pa, flags).map_err(|()| Errno::ENOMEM)?;
            }
            va += PAGE_SIZE;
        }
        Ok(())
    }
}
