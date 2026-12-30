use super::ashmem_to_errno;
use super::file::FdKind;
use super::namespace::vfs_to_errno;
use super::{align_up_u64, uaccess, KernelSyscallRuntime, MapPageFn};
use crate::global::Global;
use crate::mm::pmm::{pmm_alloc_frame_reclaim, pmm_free_frame, PMM};
use crate::mm::vmm::{AddressSpace, VmArea, VmKind, VmProt};
use crate::runtime::MmStruct;
use alloc::sync::Arc;
use alloc::vec::Vec;
use rusnux_arch_aarch64::mmu::{PageFlags, PAGE_SIZE};
use rusnux_arch_aarch64::IrqSafeSpinLock;
use rusnux_ipc::binder::MAX_TRACKED_PAGES;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::{MmapFlags, MmapProt};

/// Callback invoked when `munmap` needs to clear an L3 user PTE.
type UnmapPageFn = fn(va: usize) -> Result<Option<usize>, ()>;
/// Callback invoked when `mprotect` needs to update L3 user PTE permissions.
type ProtectPageFn = fn(va: usize, flags: PageFlags) -> Result<bool, ()>;

pub(crate) static MAP_PAGE_CB: Global<Option<MapPageFn>> = Global::new(|| None);
static UNMAP_PAGE_CB: IrqSafeSpinLock<Option<UnmapPageFn>> = IrqSafeSpinLock::new(None);
static PROTECT_PAGE_CB: IrqSafeSpinLock<Option<ProtectPageFn>> = IrqSafeSpinLock::new(None);

pub(super) fn unmap_user_page_hw(va: usize) -> Result<Option<usize>, ()> {
    let cb = *UNMAP_PAGE_CB.lock();
    match cb {
        Some(f) => f(va),
        None => Ok(None),
    }
}

pub(super) fn protect_user_page_hw(va: usize, flags: PageFlags) -> Result<bool, ()> {
    let cb = *PROTECT_PAGE_CB.lock();
    match cb {
        Some(f) => f(va, flags),
        None => Ok(false),
    }
}

pub(super) fn zero_phys_page(pa: u64) {
    // SAFETY: Callers pass a freshly allocated, unaliased 4 KiB-aligned RAM frame
    // directly writable through the kernel identity mapping.
    unsafe { core::ptr::write_bytes(pa as *mut u8, 0, PAGE_SIZE) };
}

pub(super) fn zero_phys_range(pa: u64, off: usize, len: usize) {
    let avail = PAGE_SIZE.saturating_sub(off);
    let n = len.min(avail);
    if n == 0 {
        return;
    }
    // SAFETY: Callers pass a valid 4 KiB-aligned identity-mapped RAM frame and
    // `off + n <= PAGE_SIZE`.
    unsafe { core::ptr::write_bytes((pa as usize + off) as *mut u8, 0, n) };
}

fn map_shared_page_hw(
    map_page_cb: Option<MapPageFn>,
    page_va: usize,
    pa: usize,
    map_flags: PageFlags,
) -> Result<(), Errno> {
    if let Some(cb) = map_page_cb {
        rusnux_arch_aarch64::cacheflush::clean_inv_dcache_range(pa, PAGE_SIZE);
        cb(page_va, pa, map_flags).map_err(|()| Errno::ENOMEM)?;
    }
    Ok(())
}

fn finish_shared_map_hw(map_page_cb: Option<MapPageFn>, executable: bool) {
    if map_page_cb.is_some() {
        if executable {
            rusnux_arch_aarch64::cacheflush::icache_inv_all();
        }
        rusnux_arch_aarch64::tlbflush::tlbi_vmalle1is();
    }
}

pub(super) fn copy_from_phys_page(pa: u64, off: usize, dst: &mut [u8]) {
    let avail = PAGE_SIZE.saturating_sub(off);
    let n = dst.len().min(avail);
    if n == 0 {
        return;
    }
    // SAFETY: `pa` is a valid 4 KiB-aligned identity-mapped ashmem RAM frame
    // and `off + n <= PAGE_SIZE`.
    let src = unsafe { core::slice::from_raw_parts((pa as usize + off) as *const u8, n) };
    dst[..n].copy_from_slice(src);
}

pub(super) fn copy_to_phys_page(pa: u64, off: usize, src: &[u8]) {
    let avail = PAGE_SIZE.saturating_sub(off);
    let n = src.len().min(avail);
    if n == 0 {
        return;
    }
    // SAFETY: `pa` is a valid 4 KiB-aligned identity-mapped ashmem RAM frame
    // and `off + n <= PAGE_SIZE`.
    let dst = unsafe { core::slice::from_raw_parts_mut((pa as usize + off) as *mut u8, n) };
    dst.copy_from_slice(&src[..n]);
}

/// Optional page-mapping pool for `brk`/`mmap` when running without external
/// dynamic page-table allocation callbacks.
#[derive(Clone, Debug)]
pub struct UserPagePool {
    pub(crate) start_pa: usize,
    pub(crate) next_pa: usize,
    pub(crate) end_pa: usize,
    /// Pages given back by `munmap`, reused before the pool grows.
    pub(crate) free: Vec<usize>,
}

impl UserPagePool {
    /// Creates an empty pool with zero backing memory.
    pub const fn empty() -> Self {
        Self {
            start_pa: 0,
            next_pa: 0,
            end_pa: 0,
            free: Vec::new(),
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
            start_pa: base_pa,
            next_pa: base_pa,
            end_pa: base_pa.saturating_add(size),
            free: Vec::new(),
        }
    }

    /// Returns an unmapped page to the pool. Frames the pool never handed out
    /// (image segments, shared mappings) are ignored.
    pub fn release(&mut self, pa: usize) {
        if (self.start_pa..self.next_pa).contains(&pa) && pa & (PAGE_SIZE - 1) == 0 {
            self.free.push(pa);
        }
    }

    /// Allocates and zeroes a 4 KiB-aligned page from the pool, if space remains.
    pub fn alloc_zeroed_page(&mut self) -> Option<usize> {
        let aligned = match self.free.pop() {
            Some(pa) => pa,
            None => {
                let aligned = (self.next_pa + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
                let end = aligned.checked_add(PAGE_SIZE)?;
                if end > self.end_pa {
                    return None;
                }
                self.next_pa = end;
                aligned
            }
        };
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
    let (brk_base, brk_cur, va_limit) = {
        let mm = rt.mm.lock();
        (mm.brk_base, mm.brk_cur, mm.vmm.va_limit)
    };
    if req == 0 || req < brk_base {
        return Ok(brk_cur as usize);
    }
    let aligned_old = align_up_u64(brk_cur, PAGE_SIZE as u64);
    if req > va_limit {
        return Ok(brk_cur as usize);
    }
    let aligned_new = align_up_u64(req, PAGE_SIZE as u64);
    if aligned_new > aligned_old
        && rt
            .mm
            .lock()
            .vmm
            .areas()
            .iter()
            .any(|a| a.kind != VmKind::Heap && a.overlaps(aligned_old, aligned_new))
    {
        return Ok(brk_cur as usize);
    }
    if aligned_new > aligned_old {
        rt.map_new_user_pages(aligned_old, aligned_new, PageFlags::user_rw())?;
        let _ = rt.mm.lock().vmm.add_area(VmArea::new(
            aligned_old,
            aligned_new,
            VmProt::rw().union(VmProt::USER),
            VmKind::Heap,
            "[heap]",
        ));
    }
    rt.mm.lock().brk_cur = req;
    Ok(req as usize)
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
    let va_limit = rt.mm.lock().vmm.va_limit;
    if len as u64 > va_limit {
        return Err(Errno::ENOMEM);
    }
    let aligned_len = align_up_u64(len as u64, PAGE_SIZE as u64);
    let mflags = MmapFlags(flags);
    let mprot = MmapProt(prot);

    let va = if mflags.is_fixed() {
        if addr == 0 {
            return Err(Errno::EPERM);
        }
        if (addr & (PAGE_SIZE - 1)) != 0 {
            return Err(Errno::EINVAL);
        }
        addr as u64
    } else {
        let mm = rt.mm.lock();
        mm.vmm
            .find_free_gap(aligned_len, PAGE_SIZE as u64, mm.mmap_cursor)
            .ok_or(Errno::ENOMEM)?
    };

    let end = va
        .checked_add(aligned_len)
        .filter(|&end| end <= va_limit)
        .ok_or(Errno::ENOMEM)?;
    if rt.mm.lock().vmm.areas().iter().any(|a| {
        a.overlaps(va, end) && matches!(a.kind, VmKind::Kernel | VmKind::Binder | VmKind::SharedMem)
    }) {
        return Err(Errno::EACCES);
    }
    let is_file_backed = !mflags.is_anonymous();
    if is_file_backed && fd < 0 {
        return Err(Errno::EBADF);
    }
    if is_file_backed && (offset as u64).checked_add(aligned_len).is_none() {
        return Err(Errno::EOVERFLOW);
    }
    let mapped = if is_file_backed {
        rt.fd_security(fd)?
    } else {
        None
    };
    if let Some((sid, class)) = mapped {
        rt.mac_allow(sid, class, &["map"])?;
    }
    // Device and memfd mappings have their own rules and are not mediated here.
    if mapped.is_some() || !is_file_backed {
        rt.mac_map(
            mapped,
            mflags.is_shared(),
            mprot.contains(MmapProt::WRITE),
            mprot.contains(MmapProt::EXEC),
        )?;
    }
    let map_flags = PageFlags {
        writable: mprot.contains(MmapProt::WRITE),
        executable: mprot.contains(MmapProt::EXEC),
        user: true,
        global: false,
        attr: rusnux_arch_aarch64::mmu::MemAttr::NormalWb,
    };
    let mut ashmem_meta: Option<(usize, u32)> = None;
    let mut binder_meta: Option<u32> = None;
    let map_cb = map_page_cb();
    let reserve = mflags.is_anonymous() && prot == 0 && map_cb.is_some();
    if reserve {
        // Anonymous guard regions and linker address reservations consume no frames.
        if mflags.is_fixed() {
            unmap_backed_pages(rt, va, end)?;
        }
    } else if !is_file_backed {
        rt.map_new_user_pages(va, end, map_flags)?;
    } else {
        let kind = match rt.files.lock().fds.get(fd as usize).and_then(|s| s.as_ref()) {
            Some(entry) => entry.kind.clone(),
            None => return Err(Errno::EBADF),
        };
        if (offset & (PAGE_SIZE - 1)) != 0 {
            return Err(Errno::EINVAL);
        }
        let num_pages = (aligned_len as usize) / PAGE_SIZE;
        if let FdKind::Ashmem { id, .. } = &kind {
            let mut ashmem = crate::file::ASHMEM.lock();
            let entry = ashmem.get_mut(*id).ok_or(Errno::EBADF)?;
            let region_size = entry.region.size();
            if region_size == 0 {
                return Err(Errno::EINVAL);
            }
            let page_aligned_size = align_up_u64(region_size as u64, PAGE_SIZE as u64);
            let file_end = (offset as u64)
                .checked_add(aligned_len)
                .ok_or(Errno::EINVAL)?;
            if file_end > page_aligned_size {
                return Err(Errno::EINVAL);
            }
            let prot_mask = entry.region.prot_mask() as u32;
            let req_rwx = prot & (MmapProt::READ | MmapProt::WRITE | MmapProt::EXEC);
            if (req_rwx & !prot_mask) != 0 {
                return Err(Errno::EACCES);
            }
            let start_page = offset / PAGE_SIZE;
            for p in 0..num_pages {
                let page_va = (va as usize) + p * PAGE_SIZE;
                let page_idx = start_page + p;
                let shared_pa = entry
                    .ensure_page(page_idx, pmm_alloc_frame_reclaim, zero_phys_page)
                    .map_err(ashmem_to_errno)? as usize;
                map_shared_page_hw(map_page_cb(), page_va, shared_pa, map_flags)?;
            }
            entry.inc_map();
            finish_shared_map_hw(map_page_cb(), map_flags.executable);
            ashmem_meta = Some((*id, prot_mask));
        } else if let FdKind::Binder { instance_id, .. } = &kind {
            if mprot.contains(MmapProt::WRITE) || mprot.contains(MmapProt::EXEC) {
                return Err(Errno::EPERM);
            }
            if offset != 0 || num_pages > MAX_TRACKED_PAGES {
                return Err(Errno::EINVAL);
            }
            let binder_flags = PageFlags {
                writable: false,
                executable: false,
                user: true,
                global: false,
                attr: rusnux_arch_aarch64::mmu::MemAttr::NormalWb,
            };
            let mut new_pas: Vec<u64> = Vec::with_capacity(num_pages);
            for p in 0..num_pages {
                let Some(pa) = pmm_alloc_frame_reclaim() else {
                    for allocated in new_pas {
                        let _ = pmm_free_frame(allocated);
                    }
                    return Err(Errno::ENOMEM);
                };
                zero_phys_page(pa);
                let page_va = (va as usize) + p * PAGE_SIZE;
                if let Err(e) =
                    map_shared_page_hw(map_page_cb(), page_va, pa as usize, binder_flags)
                {
                    let _ = pmm_free_frame(pa);
                    for allocated in new_pas {
                        let _ = pmm_free_frame(allocated);
                    }
                    return Err(e);
                }
                new_pas.push(pa);
            }
            let pid = rt.pid as i32;
            let mut old_pas: Vec<u64> = Vec::new();
            let attach_res = crate::binder_file::with_binder_ctx(*instance_id, |ctx| {
                if let Some(proc_state) = ctx.proc_state_mut(pid) {
                    let _ = proc_state.page_range.drain_all_pages(|pa| old_pas.push(pa));
                }
                ctx.set_mmap_arena(pid, va, aligned_len as usize)
                    .map_err(super::binder_file::binder_to_errno)?;
                if let Some(proc_state) = ctx.proc_state_mut(pid) {
                    for (p, &pa) in new_pas.iter().enumerate() {
                        if let Some(prev) = proc_state.page_range.attach_page(p, pa) {
                            old_pas.push(prev);
                        }
                    }
                }
                Ok(())
            });
            for pa in old_pas {
                let _ = pmm_free_frame(pa);
            }
            match attach_res {
                Ok(Ok(())) => {}
                Ok(Err(e)) | Err(e) => {
                    for pa in new_pas {
                        let _ = pmm_free_frame(pa);
                    }
                    return Err(e);
                }
            }
            finish_shared_map_hw(map_page_cb(), false);
            binder_meta = Some(*instance_id);
        } else {
            if !matches!(
                kind,
                FdKind::Ext4File { .. } | FdKind::Memfd { .. } | FdKind::VfsFile { .. }
            ) {
                return Err(Errno::ENODEV);
            }
            for p in 0..num_pages {
                let page_va = (va as usize) + p * PAGE_SIZE;
                let file_off = (offset as u64)
                    .checked_add((p * PAGE_SIZE) as u64)
                    .ok_or(Errno::EINVAL)?;
                let target_pa = if map_page_cb().is_some() {
                    rt.alloc_backing_page().ok_or(Errno::ENOMEM)?
                } else {
                    uaccess::validate_user_range(page_va, PAGE_SIZE, true)?;
                    // SAFETY: `validate_user_range` verified writability of this page.
                    unsafe { core::ptr::write_bytes(page_va as *mut u8, 0, PAGE_SIZE) };
                    page_va
                };
                // SAFETY: `target_pa` is a freshly zeroed, unaliased 4 KiB page directly
                // addressable in kernel identity mapping (or validated writable in EL1 tests).
                let dst =
                    unsafe { core::slice::from_raw_parts_mut(target_pa as *mut u8, PAGE_SIZE) };
                let copied = match &kind {
                    FdKind::Ext4File { path, .. } => {
                        let mut ro_fs = crate::ext4_file::RO_FS.lock();
                let backend = ro_fs.as_mut().ok_or(Errno::ENOENT)?;
                        backend.read_at(path, file_off, dst)?
                    }
                    FdKind::Memfd { id, .. } => crate::memfd::MEMFDS.lock().read(*id, file_off as usize, dst)?,
                    FdKind::VfsFile { path, .. } => {
                        let vfs = rt.vfs.as_ref().ok_or(Errno::ENOSYS)?;
                        vfs.read(path, file_off, dst).map_err(vfs_to_errno)?
                    }
                    _ => 0,
                };
                if copied < PAGE_SIZE {
                    dst[copied..].fill(0);
                }
                if let Some(cb) = map_page_cb() {
                    rusnux_arch_aarch64::cacheflush::clean_inv_dcache_range(target_pa, PAGE_SIZE);
                    cb(page_va, target_pa, map_flags).map_err(|()| Errno::ENOMEM)?;
                }
            }
            if map_page_cb().is_some() {
                if map_flags.executable {
                    rusnux_arch_aarch64::cacheflush::icache_inv_all();
                }
                rusnux_arch_aarch64::tlbflush::tlbi_vmalle1is();
            }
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
    if mflags.is_shared() {
        vm_prot = vm_prot.union(VmProt::SHARED);
    }
    let area = if let Some((id, prot_mask)) = ashmem_meta {
        if (prot_mask & MmapProt::READ) != 0 {
            vm_prot = vm_prot.union(VmProt::MAY_READ);
        }
        if (prot_mask & MmapProt::WRITE) != 0 {
            vm_prot = vm_prot.union(VmProt::MAY_WRITE);
        }
        if (prot_mask & MmapProt::EXEC) != 0 {
            vm_prot = vm_prot.union(VmProt::MAY_EXEC);
        }
        let mut a = VmArea::new(
            va,
            va + aligned_len,
            vm_prot,
            VmKind::SharedMem,
            "/dev/ashmem",
        );
        a.offset = offset as u64;
        a.ashmem_id = Some(id);
        a.prot_mask = prot_mask;
        a
    } else if let Some(instance_id) = binder_meta {
        vm_prot = vm_prot.union(VmProt::MAY_READ);
        let mut a = VmArea::new(va, va + aligned_len, vm_prot, VmKind::Binder, "/dev/binder");
        a.offset = offset as u64;
        a.binder_id = Some(instance_id);
        a.prot_mask = MmapProt::READ;
        a
    } else if is_file_backed {
        let files = rt.files.lock();
        let label = match &files.fds[fd as usize].as_ref().ok_or(Errno::EBADF)?.kind {
            FdKind::VfsFile { path, .. } | FdKind::Ext4File { path, .. } => path.as_str(),
            _ => "[memfd]",
        };
        let mut area = VmArea::new(va, end, vm_prot, VmKind::FileBacked, label);
        area.offset = offset as u64;
        area.security = mapped;
        area
    } else {
        let kind = if reserve {
            VmKind::Reserved
        } else {
            VmKind::Anonymous
        };
        VmArea::new(va, end, vm_prot, kind, "[anon]")
    };
    let mut mm = rt.mm.lock();
    if mflags.is_fixed() {
        mm.vmm.remove_range(va, end);
    } else {
        mm.mmap_cursor = end;
    }
    mm.vmm.add_area(area).map_err(|_| Errno::ENOMEM)?;
    Ok(va as usize)
}

fn unmap_backed_pages(rt: &mut KernelSyscallRuntime, start: u64, end: u64) -> Result<(), Errno> {
    let mut mm = rt.mm.lock();
    let ranges: Vec<(u64, u64)> = mm
        .vmm
        .areas()
        .iter()
        .filter(|area| area.kind != VmKind::Reserved && area.overlaps(start, end))
        .map(|area| (start.max(area.start), end.min(area.end)))
        .collect();
    for (a, b) in ranges {
        for page in (a..b).step_by(PAGE_SIZE) {
            if let Some(pa) = unmap_user_page_hw(page as usize).map_err(|()| Errno::ENOMEM)? {
                mm.fallback_pool.release(pa);
            }
        }
    }
    Ok(())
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
    let start = addr as u64;
    let va_limit = rt.mm.lock().vmm.va_limit;
    let end = start
        .checked_add(len as u64)
        .filter(|&end| end <= va_limit)
        .map(|end| align_up_u64(end, PAGE_SIZE as u64))
        .ok_or(Errno::EINVAL)?;
    unmap_backed_pages(rt, start, end)?;
    let removed: Vec<_> = {
        let mut mm = rt.mm.lock();
        let removed: Vec<_> = mm
            .vmm
            .areas()
            .iter()
            .filter(|a| {
                a.start >= start && a.end <= end && (a.ashmem_id.is_some() || a.binder_id.is_some())
            })
            .cloned()
            .collect();
        mm.vmm.remove_range(start, end);
        removed
    };
    for area in removed {
        if let Some(id) = area.ashmem_id {
            if let Some(entry) = crate::file::ASHMEM.lock().get_mut(id) {
                entry.dec_map();
            }
        }
        if let Some(id) = area.binder_id {
            crate::binder_file::binder_free_arena_pages(id, rt.pid as i32);
        }
    }
    Ok(0)
}

/// The callback installed by [`KernelSyscallRuntime::set_map_page_cb`].
pub(super) fn map_page_cb() -> Option<MapPageFn> {
    *MAP_PAGE_CB.lock()
}

impl KernelSyscallRuntime {
    /// Returns the high-water physical address of the active user page pool.
    pub fn pool_next_pa(&self) -> usize {
        self.mm.lock().fallback_pool.next_pa
    }

    /// Registers a callback that maps newly allocated 4 KiB pages into the active page table.
    pub fn set_map_page_cb(&mut self, cb: MapPageFn) {
        *MAP_PAGE_CB.lock() = Some(cb);
    }

    /// Registers a callback that unmaps a 4 KiB L3 user page from the active page table.
    pub fn set_unmap_page_cb(&mut self, cb: fn(va: usize) -> Result<Option<usize>, ()>) {
        *UNMAP_PAGE_CB.lock() = Some(cb);
    }

    /// Registers a callback that updates permissions on a 4 KiB L3 user page.
    pub fn set_protect_page_cb(&mut self, cb: fn(va: usize, flags: PageFlags) -> Result<bool, ()>) {
        *PROTECT_PAGE_CB.lock() = Some(cb);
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
            mm.vmm = AddressSpace::new_va39();
        }
        self.exit_status = None;
    }

    pub(super) fn alloc_backing_page(&mut self) -> Option<usize> {
        if let Some(pa) = self.mm.lock().fallback_pool.alloc_zeroed_page() {
            return Some(pa);
        }
        if crate::tty_io::TTY.lock().serial_shell {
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
            let pa = match map_page_cb() {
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
            if let Some(cb) = map_page_cb() {
                cb(va, pa, flags).map_err(|()| Errno::ENOMEM)?;
            }
            va += PAGE_SIZE;
        }
        Ok(())
    }
}
