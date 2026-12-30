//! Virtual memory mapping syscalls (`brk`, `mmap`, `munmap`) and user page callbacks.

use crate::pmm::PMM;
use crate::vmm::{AddressSpace, VmArea, VmKind, VmProt};
use crate::{align_up, PAGE_SIZE};
use alloc::sync::Arc;
use alloc::vec::Vec;
use rusnux_arch::mmu::{MemAttr, PageFlags};
use rusnux_arch::IrqSafeSpinLock;
use rusnux_lib::global::Global;
use rusnux_linux::fdtable::FdTable;
use rusnux_linux::fs::{File, FileContext, MmapRequest};
use rusnux_linux::uaccess;
use rusnux_uapi::errno::Errno;
use rusnux_uapi::types::{MmapFlags, MmapProt};

/// Callback invoked when `brk`/`mmap` needs to map a 4 KiB user page.
pub type MapPageFn = fn(va: usize, pa: usize, flags: PageFlags) -> Result<(), ()>;
/// Callback invoked when `munmap` needs to clear an L3 user PTE.
pub type UnmapPageFn = fn(va: usize) -> Result<Option<usize>, ()>;
/// Callback invoked when `mprotect` needs to update L3 user PTE permissions.
pub type ProtectPageFn = fn(va: usize, flags: PageFlags) -> Result<bool, ()>;

/// Registered user page-table mapping callback.
pub static MAP_PAGE_CB: Global<Option<MapPageFn>> = Global::new(|| None);
static UNMAP_PAGE_CB: IrqSafeSpinLock<Option<UnmapPageFn>> = IrqSafeSpinLock::new(None);
static PROTECT_PAGE_CB: IrqSafeSpinLock<Option<ProtectPageFn>> = IrqSafeSpinLock::new(None);

/// Returns the registered page-mapping callback, if any.
pub fn map_page_cb() -> Option<MapPageFn> {
    *MAP_PAGE_CB.lock()
}

/// Registers the page-mapping callback.
pub fn set_map_page_cb(cb: MapPageFn) {
    *MAP_PAGE_CB.lock() = Some(cb);
}

/// Registers the page-unmapping callback.
pub fn set_unmap_page_cb(cb: UnmapPageFn) {
    *UNMAP_PAGE_CB.lock() = Some(cb);
}

/// Registers the page-protection callback.
pub fn set_protect_page_cb(cb: ProtectPageFn) {
    *PROTECT_PAGE_CB.lock() = Some(cb);
}

/// Clears one L3 user PTE via the registered unmap callback.
// Preserves the `UnmapPageFn` callback ABI used by `mm/mprotect.rs` and arch callers.
#[allow(clippy::result_unit_err)]
pub fn unmap_user_page_hw(va: usize) -> Result<Option<usize>, ()> {
    let cb = *UNMAP_PAGE_CB.lock();
    match cb {
        Some(f) => f(va),
        None => Ok(None),
    }
}

/// Updates permissions on one L3 user PTE via the registered protect callback.
// Preserves the `ProtectPageFn` callback ABI used by `mm/mprotect.rs` and arch callers.
#[allow(clippy::result_unit_err)]
pub fn protect_user_page_hw(va: usize, flags: PageFlags) -> Result<bool, ()> {
    let cb = *PROTECT_PAGE_CB.lock();
    match cb {
        Some(f) => f(va, flags),
        None => Ok(false),
    }
}

/// Zeroes a freshly allocated 4 KiB identity-mapped physical RAM frame.
pub fn zero_phys_page(pa: u64) {
    // SAFETY: Callers pass a freshly allocated, unaliased 4 KiB-aligned RAM frame
    // directly writable through the kernel identity mapping.
    unsafe { core::ptr::write_bytes(pa as *mut u8, 0, PAGE_SIZE as usize) };
}

/// Zeroes `[off, off + len)` within a 4 KiB identity-mapped physical RAM frame.
pub fn zero_phys_range(pa: u64, off: usize, len: usize) {
    let avail = (PAGE_SIZE as usize).saturating_sub(off);
    let n = len.min(avail);
    if n == 0 {
        return;
    }
    // SAFETY: Callers pass a valid 4 KiB-aligned identity-mapped RAM frame and
    // `off + n <= PAGE_SIZE`.
    unsafe { core::ptr::write_bytes((pa as usize + off) as *mut u8, 0, n) };
}

/// Maps one shared physical frame into user virtual memory with cache maintenance.
pub fn map_shared_page_hw(
    map_page_cb: Option<MapPageFn>,
    page_va: usize,
    pa: usize,
    map_flags: PageFlags,
) -> Result<(), Errno> {
    if let Some(cb) = map_page_cb {
        rusnux_arch::cacheflush::clean_inv_dcache_range(pa, PAGE_SIZE as usize);
        cb(page_va, pa, map_flags).map_err(|()| Errno::ENOMEM)?;
    }
    Ok(())
}

/// Completes a batch of shared page mappings with instruction-cache and TLB invalidation.
pub fn finish_shared_map_hw(map_page_cb: Option<MapPageFn>, executable: bool) {
    if map_page_cb.is_some() {
        if executable {
            rusnux_arch::cacheflush::icache_inv_all();
        }
        rusnux_arch::tlbflush::tlb_flush_all();
    }
}

/// Copies bytes out of a 4 KiB identity-mapped physical RAM frame starting at `off`.
pub fn copy_from_phys_page(pa: u64, off: usize, dst: &mut [u8]) {
    let avail = (PAGE_SIZE as usize).saturating_sub(off);
    let n = dst.len().min(avail);
    if n == 0 {
        return;
    }
    // SAFETY: `pa` is a valid 4 KiB-aligned identity-mapped RAM frame
    // and `off + n <= PAGE_SIZE`.
    let src = unsafe { core::slice::from_raw_parts((pa as usize + off) as *const u8, n) };
    dst[..n].copy_from_slice(src);
}

/// Copies bytes into a 4 KiB identity-mapped physical RAM frame starting at `off`.
pub fn copy_to_phys_page(pa: u64, off: usize, src: &[u8]) {
    let avail = (PAGE_SIZE as usize).saturating_sub(off);
    let n = src.len().min(avail);
    if n == 0 {
        return;
    }
    // SAFETY: `pa` is a valid 4 KiB-aligned identity-mapped RAM frame
    // and `off + n <= PAGE_SIZE`.
    let dst = unsafe { core::slice::from_raw_parts_mut((pa as usize + off) as *mut u8, n) };
    dst.copy_from_slice(&src[..n]);
}

/// Optional page-mapping pool for `brk`/`mmap` when running without external
/// dynamic page-table allocation callbacks.
#[derive(Clone, Debug)]
pub struct UserPagePool {
    /// Start physical address of the backing pool.
    pub start_pa: usize,
    /// High-water mark physical address allocated so far.
    pub next_pa: usize,
    /// Exclusive end physical address of the backing pool.
    pub end_pa: usize,
    /// Pages given back by `munmap`, reused before the pool grows.
    pub free: Vec<usize>,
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
        let page_size = PAGE_SIZE as usize;
        if (self.start_pa..self.next_pa).contains(&pa) && pa & (page_size - 1) == 0 {
            self.free.push(pa);
        }
    }

    /// Allocates and zeroes a 4 KiB-aligned page from the pool, if space remains.
    pub fn alloc_zeroed_page(&mut self) -> Option<usize> {
        let page_size = PAGE_SIZE as usize;
        let aligned = match self.free.pop() {
            Some(pa) => pa,
            None => {
                let aligned = (self.next_pa + page_size - 1) & !(page_size - 1);
                let end = aligned.checked_add(page_size)?;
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
        unsafe { core::ptr::write_bytes(aligned as *mut u8, 0, page_size) };
        Some(aligned)
    }
}

/// Process address space (Linux `struct mm_struct`), shared on `CLONE_VM`.
#[derive(Clone, Debug)]
pub struct MmStruct {
    /// Virtual memory area tracker for this address space.
    pub vmm: AddressSpace,
    /// Initial page-aligned program break virtual address.
    pub brk_base: u64,
    /// Current program break virtual address.
    pub brk_cur: u64,
    /// Next candidate virtual address for non-fixed `mmap` allocations.
    pub mmap_cursor: u64,
    /// Frames backing `brk` and `mmap` pages.
    pub fallback_pool: UserPagePool,
}

impl MmStruct {
    /// Creates an empty address space with the given break and mmap cursors.
    pub const fn new(brk_base: u64, mmap_base: u64) -> Self {
        Self {
            vmm: AddressSpace::new(rusnux_arch::mmu::USER_VA_LIMIT as u64),
            brk_base,
            brk_cur: brk_base,
            mmap_cursor: mmap_base,
            fallback_pool: UserPagePool::empty(),
        }
    }

    fn has_non_heap_overlap(&self, start: u64, end: u64) -> bool {
        self.vmm
            .areas()
            .iter()
            .any(|a| a.kind != VmKind::Heap && a.overlaps(start, end))
    }

    fn has_protected_overlap(&self, start: u64, end: u64) -> bool {
        self.vmm
            .areas()
            .iter()
            .any(|a| a.overlaps(start, end) && matches!(a.kind, VmKind::Kernel | VmKind::SharedMem))
    }

    fn find_free_gap(&self, aligned_len: u64) -> Option<u64> {
        self.vmm
            .find_free_gap(aligned_len, PAGE_SIZE, self.mmap_cursor)
    }

    /// Removes the areas in `[start, end)` and returns those that carry driver
    /// mapping state.
    fn remove_range_collecting(&mut self, start: u64, end: u64) -> Vec<VmArea> {
        let removed = self
            .vmm
            .areas()
            .iter()
            .filter(|a| {
                a.start >= start && a.end <= end && (a.ashmem_id.is_some() || a.device.is_some())
            })
            .cloned()
            .collect();
        self.vmm.remove_range(start, end);
        removed
    }

    /// The parts of `[start, end)` that have frames behind them.
    fn backed_overlap_ranges(&self, start: u64, end: u64) -> Vec<(u64, u64)> {
        self.vmm
            .areas()
            .iter()
            .filter(|area| area.kind != VmKind::Reserved && area.overlaps(start, end))
            .map(|area| (start.max(area.start), end.min(area.end)))
            .collect()
    }
}

/// Kernel operations required by `brk`, `mmap`, `munmap`, and `generic_file_mmap`.
pub trait MmapHost: FdTable + FileContext<VmArea = VmArea, PageFlags = PageFlags> {
    /// The address space of the calling process.
    fn mm(&self) -> &Arc<IrqSafeSpinLock<MmStruct>>;
    /// Returns `true` when interactive serial shell mode is active.
    fn is_serial_shell(&self) -> bool;
    /// Returns the SELinux `(sid, class)` of descriptor `fd`, if MAC is active.
    fn fd_security(&mut self, fd: i32) -> Result<Option<(u32, &'static str)>, Errno>;
    /// Checks `perms` from the calling domain to `(sid, class)`.
    fn mac_allow(&mut self, sid: u32, class: &str, perms: &[&str]) -> Result<(), Errno>;
    /// Checks `mmap`/`mprotect` MAC permissions.
    fn mac_map(
        &mut self,
        file: Option<(u32, &'static str)>,
        shared: bool,
        write: bool,
        execute: bool,
    ) -> Result<(), Errno>;
    /// Decrements the mapping count on an `ashmem` region after `munmap`.
    fn dec_ashmem_map(&self, id: usize);
    /// Releases driver mapping resources after `munmap`.
    fn unmap_device(&self, key: rusnux_linux::sched::DeviceKey);
}

/// Implements `brk(2)`.
pub fn sys_brk<C: MmapHost>(cx: &mut C, brk: usize) -> Result<usize, Errno> {
    let req = brk as u64;
    let (brk_base, brk_cur, va_limit) = {
        let mm = cx.mm().lock();
        (mm.brk_base, mm.brk_cur, mm.vmm.va_limit)
    };
    if req == 0 || req < brk_base {
        return Ok(brk_cur as usize);
    }
    let aligned_old = align_up(brk_cur, PAGE_SIZE);
    if req > va_limit {
        return Ok(brk_cur as usize);
    }
    let aligned_new = align_up(req, PAGE_SIZE);
    if aligned_new > aligned_old
        && cx
            .mm()
            .lock()
            .has_non_heap_overlap(aligned_old, aligned_new)
    {
        return Ok(brk_cur as usize);
    }
    if aligned_new > aligned_old {
        map_new_user_pages(cx, aligned_old, aligned_new, PageFlags::user_rw())?;
        let _ = cx.mm().lock().vmm.add_area(VmArea::new(
            aligned_old,
            aligned_new,
            VmProt::rw().union(VmProt::USER),
            VmKind::Heap,
            "[heap]",
        ));
    }
    cx.mm().lock().brk_cur = req;
    Ok(req as usize)
}

/// Implements `mmap(2)`.
pub fn sys_mmap<C: MmapHost>(
    cx: &mut C,
    addr: usize,
    len: usize,
    prot: u32,
    flags: u32,
    fd: i32,
    offset: usize,
) -> Result<usize, Errno> {
    let page_size = PAGE_SIZE as usize;
    if len == 0 {
        return Err(Errno::EINVAL);
    }
    let va_limit = cx.mm().lock().vmm.va_limit;
    if len as u64 > va_limit {
        return Err(Errno::ENOMEM);
    }
    let aligned_len = align_up(len as u64, PAGE_SIZE);
    let mflags = MmapFlags(flags);
    let mprot = MmapProt(prot);

    let va = if mflags.is_fixed() {
        if addr == 0 {
            return Err(Errno::EPERM);
        }
        if (addr & (page_size - 1)) != 0 {
            return Err(Errno::EINVAL);
        }
        addr as u64
    } else {
        cx.mm()
            .lock()
            .find_free_gap(aligned_len)
            .ok_or(Errno::ENOMEM)?
    };

    let end = va
        .checked_add(aligned_len)
        .filter(|&end| end <= va_limit)
        .ok_or(Errno::ENOMEM)?;
    if cx.mm().lock().has_protected_overlap(va, end) {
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
        cx.fd_security(fd)?
    } else {
        None
    };
    if let Some((sid, class)) = mapped {
        cx.mac_allow(sid, class, &["map"])?;
    }
    // Device and memfd mappings have their own rules and are not mediated here.
    if mapped.is_some() || !is_file_backed {
        cx.mac_map(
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
        attr: MemAttr::NormalWb,
    };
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
    let reserve = mflags.is_anonymous() && prot == 0 && map_page_cb().is_some();
    let area = if reserve {
        // Anonymous guard regions and linker address reservations consume no frames.
        if mflags.is_fixed() {
            unmap_backed_pages(cx, va, end)?;
        }
        VmArea::new(va, end, vm_prot, VmKind::Reserved, "[anon]")
    } else if !is_file_backed {
        map_new_user_pages(cx, va, end, map_flags)?;
        VmArea::new(va, end, vm_prot, VmKind::Anonymous, "[anon]")
    } else {
        if (offset & (page_size - 1)) != 0 {
            return Err(Errno::EINVAL);
        }
        let request = MmapRequest {
            va,
            len: aligned_len,
            offset,
            prot,
            flags: map_flags,
        };
        let mut area = VmArea::new(va, end, vm_prot, VmKind::FileBacked, "[memfd]");
        area.offset = offset as u64;
        area.security = mapped;
        call_file_mmap(cx, fd, &request, &mut area)?;
        area
    };
    if mflags.is_fixed() {
        let _ = cx.mm().lock().remove_range_collecting(va, end);
    } else {
        cx.mm().lock().mmap_cursor = end;
    }
    cx.mm()
        .lock()
        .vmm
        .add_area(area)
        .map_err(|_| Errno::ENOMEM)?;
    Ok(va as usize)
}

/// Runs `mmap` of the file behind `fd`, naming the area after its path.
fn call_file_mmap<C: MmapHost>(
    cx: &mut C,
    fd: i32,
    request: &MmapRequest<PageFlags>,
    area: &mut VmArea,
) -> Result<(), Errno> {
    cx.with_file(fd, |cx, file| {
        if let Some(path) = file.f_path.as_ref() {
            let bytes = path.name.as_bytes();
            let n = bytes.len().min(area.name.len());
            area.name.fill(0);
            area.name[..n].copy_from_slice(&bytes[..n]);
            area.name_len = n;
        }
        file.f_op.mmap(file, cx, request, area)
    })
}

fn unmap_backed_pages<C: MmapHost>(cx: &mut C, start: u64, end: u64) -> Result<(), Errno> {
    let page_size = PAGE_SIZE as usize;
    let ranges = cx.mm().lock().backed_overlap_ranges(start, end);
    for (a, b) in ranges {
        for page in (a..b).step_by(page_size) {
            if let Some(pa) = unmap_user_page_hw(page as usize).map_err(|()| Errno::ENOMEM)? {
                cx.mm().lock().fallback_pool.release(pa);
            }
        }
    }
    Ok(())
}

/// Implements `munmap(2)`.
pub fn sys_munmap<C: MmapHost>(cx: &mut C, addr: usize, len: usize) -> Result<usize, Errno> {
    let page_size = PAGE_SIZE as usize;
    if (addr & (page_size - 1)) != 0 || len == 0 {
        return Err(Errno::EINVAL);
    }
    let start = addr as u64;
    let va_limit = cx.mm().lock().vmm.va_limit;
    let end = start
        .checked_add(len as u64)
        .filter(|&end| end <= va_limit)
        .map(|end| align_up(end, PAGE_SIZE))
        .ok_or(Errno::EINVAL)?;
    unmap_backed_pages(cx, start, end)?;
    let removed = cx.mm().lock().remove_range_collecting(start, end);
    for area in removed {
        if let Some(id) = area.ashmem_id {
            cx.dec_ashmem_map(id);
        }
        if let Some(key) = area.device {
            cx.unmap_device(key);
        }
    }
    Ok(0)
}

/// Allocates and zeroes a backing page from the fallback pool or PMM.
pub fn alloc_backing_page<C: MmapHost>(cx: &mut C) -> Option<usize> {
    let pooled = cx.mm().lock().fallback_pool.alloc_zeroed_page();
    if pooled.is_some() {
        return pooled;
    }
    if cx.is_serial_shell() {
        return None;
    }
    let pa = PMM.lock().alloc_frame()? as usize;
    // SAFETY: `PMM::alloc_frame` returns a freshly allocated, unaliased
    // 4 KiB-aligned physical frame assumed writable via identity mapping.
    unsafe { core::ptr::write_bytes(pa as *mut u8, 0, PAGE_SIZE as usize) };
    Some(pa)
}

/// Generic file-backed `mmap` implementation reading page-sized slices via `pread`.
pub fn generic_file_mmap<C: MmapHost>(
    cx: &mut C,
    file: &File<C>,
    request: &MmapRequest<PageFlags>,
    _vma: &mut VmArea,
) -> Result<(), Errno> {
    let page_size = PAGE_SIZE as usize;
    let num_pages = (request.len as usize) / page_size;
    for p in 0..num_pages {
        let page_va = (request.va as usize) + p * page_size;
        let file_off = (request.offset as u64)
            .checked_add((p * page_size) as u64)
            .ok_or(Errno::EINVAL)?;
        let target_pa = if map_page_cb().is_some() {
            alloc_backing_page(cx).ok_or(Errno::ENOMEM)?
        } else {
            uaccess::validate_user_range(page_va, page_size, true)?;
            // SAFETY: `validate_user_range` verified writability of this page.
            unsafe { core::ptr::write_bytes(page_va as *mut u8, 0, page_size) };
            page_va
        };
        // SAFETY: `target_pa` is a freshly zeroed, unaliased 4 KiB page directly
        // addressable in kernel identity mapping (or validated writable in kernel-mode tests).
        let dst = unsafe { core::slice::from_raw_parts_mut(target_pa as *mut u8, page_size) };
        let copied = file.f_op.pread(file, cx, file_off, dst)?;
        if copied < page_size {
            dst[copied..].fill(0);
        }
        map_shared_page_hw(map_page_cb(), page_va, target_pa, request.flags)?;
    }
    finish_shared_map_hw(map_page_cb(), request.flags.executable);
    Ok(())
}

/// Allocates, zeroes, and maps new user pages covering `[start_va, end_va)`.
pub fn map_new_user_pages<C: MmapHost>(
    cx: &mut C,
    start_va: u64,
    end_va: u64,
    flags: PageFlags,
) -> Result<(), Errno> {
    let page_size = PAGE_SIZE as usize;
    let mut va = start_va as usize;
    while va < end_va as usize {
        let pa = match map_page_cb() {
            Some(_) => alloc_backing_page(cx).ok_or(Errno::ENOMEM)?,
            None => {
                uaccess::validate_user_range(va, page_size, true)?;
                // SAFETY: Without a remap callback, `va` was validated as
                // non-null, non-wrapping, and (in EL0 mode) EL0-writable via
                // `AT S1E0W` before zeroing the page.
                unsafe { core::ptr::write_bytes(va as *mut u8, 0, page_size) };
                va
            }
        };
        if let Some(cb) = map_page_cb() {
            cb(va, pa, flags).map_err(|()| Errno::ENOMEM)?;
        }
        va += page_size;
    }
    Ok(())
}
