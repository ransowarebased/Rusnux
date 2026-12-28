use super::*;

/// Result of loading an ELF64 AArch64 image into EL0-mapped memory.
#[derive(Clone, Copy, Debug)]
pub struct LoadedUserImage {
    /// Relocated EL0 entry-point virtual address.
    pub entry: u64,
    /// 16-byte-aligned initial EL0 stack pointer (top of mapped stack).
    pub stack_top: u64,
    /// Page-aligned initial program break virtual address above loaded segments.
    pub brk_base: u64,
}

/// Parses an ELF64 AArch64 executable, copies all `PT_LOAD` segments into
/// mapped EL0 pages, maps an EL0 stack, and returns entry/stack metadata.
///
/// # Safety
/// Physical memory covering loaded segment virtual addresses (or the caller's
/// `pt` mapping targets) must be writable and must not overlap kernel code/data.
/// If `pt` allocates backing pages directly via `load_elf_user_image_with_backing`,
/// prefer that variant on machines whose RAM does not start at `0x0040_0000`
/// (such as QEMU `virt`, where RAM starts at `0x4000_0000`!).
pub unsafe fn load_elf_user_image<A: PageTableAllocator>(
    elf_bytes: &[u8],
    pt: &mut PageTableBuilder<'_, A>,
    stack_top: u64,
    stack_pages: usize,
) -> Result<LoadedUserImage, &'static str> {
    let image = Elf64Image::parse(elf_bytes).map_err(|_| "invalid ELF64 AArch64 image")?;
    let load_bias = if image.is_pie() { 0x0040_0000u64 } else { 0 };
    let mut highest_end = DEFAULT_USER_BRK_BASE;
    let mut lowest_start = u64::MAX;

    for seg in image.load_segments() {
        if seg.p_memsz == 0 {
            continue;
        }
        let seg_start = load_bias.wrapping_add(seg.p_vaddr);
        let seg_end = seg_start.wrapping_add(seg.p_memsz);
        let page_start = seg_start & !(PAGE_SIZE as u64 - 1);
        let page_end = align_up_u64(seg_end, PAGE_SIZE as u64);

        let flags = PageFlags {
            writable: (seg.p_flags & PF_W) != 0,
            executable: (seg.p_flags & PF_X) != 0,
            user: true,
            global: false,
            attr: rusnux_arch_aarch64::mmu::MemAttr::NormalWb,
        };
        let mut va = page_start as usize;
        while va < page_end as usize {
            // Identity-map ELF segment VA -> PA with requested EL0 permissions.
            pt.map_user_page(
                va,
                va,
                PageFlags {
                    writable: true, // ensure writable during copy
                    executable: flags.executable,
                    user: true,
                    global: false,
                    attr: rusnux_arch_aarch64::mmu::MemAttr::NormalWb,
                },
            )
            .map_err(|_| "failed to map ELF segment page")?;
            // SAFETY: The loader requires disjoint, writable backing for the mapped pages.
            unsafe { core::ptr::write_bytes(va as *mut u8, 0, PAGE_SIZE) };
            va += PAGE_SIZE;
        }

        if seg.p_filesz > 0 {
            let src_start = seg.p_offset as usize;
            let src_end = src_start + seg.p_filesz as usize;
            let src = elf_bytes
                .get(src_start..src_end)
                .ok_or("ELF segment out of bounds")?;
            // SAFETY: The loader requires disjoint, writable backing for the mapped pages.
            unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), seg_start as *mut u8, src.len()) };
        }

        // Tighten final page permissions if segment is read-only.
        if (seg.p_flags & PF_W) == 0 && (seg.p_flags & PF_R) != 0 {
            let mut va = page_start as usize;
            while va < page_end as usize {
                pt.map_user_page(va, va, flags)
                    .map_err(|_| "failed to finalize ELF segment perms")?;
                va += PAGE_SIZE;
            }
        }

        if page_start < lowest_start {
            lowest_start = page_start;
        }
        if page_end > highest_end {
            highest_end = page_end;
        }
    }

    // Map EL0 stack below `stack_top`.
    let stack_bytes = (stack_pages as u64) * (PAGE_SIZE as u64);
    let stack_base = stack_top.saturating_sub(stack_bytes);
    let mut sva = stack_base as usize;
    while sva < stack_top as usize {
        pt.map_user_page(sva, sva, PageFlags::user_rw())
            .map_err(|_| "failed to map user stack page")?;
        // SAFETY: The loader requires disjoint, writable backing for the mapped pages.
        unsafe { core::ptr::write_bytes(sva as *mut u8, 0, PAGE_SIZE) };
        sva += PAGE_SIZE;
    }

    let clean_start = lowest_start.min(stack_base) as usize;
    let clean_end = highest_end.max(stack_top) as usize;
    rusnux_arch_aarch64::sysregs::clean_inv_dcache_range(
        clean_start,
        clean_end.saturating_sub(clean_start),
    );
    rusnux_arch_aarch64::sysregs::icache_inv_all();
    rusnux_arch_aarch64::sysregs::tlbi_vmalle1is();

    Ok(LoadedUserImage {
        entry: image.relocated_entry(load_bias),
        stack_top: stack_top & !0xf,
        brk_base: align_up_u64(highest_end, PAGE_SIZE as u64),
    })
}

/// Parses an ELF64 AArch64 executable and maps its `PT_LOAD` segments and stack
/// to **fresh physical backing frames** obtained from `alloc_pa` (e.g. `PMM` or
/// a static DRAM pool).
///
/// This is the preferred loader when user VAs (like `0x0040_0000`) do NOT
/// correspond to physical RAM addresses (for example on QEMU `virt`, where RAM
/// starts at `0x4000_0000`!).
///
/// # Safety
/// Every PA returned by `alloc_pa` must point to writable, 4 KiB-aligned RAM
/// reachable via its identity-mapped physical address (or pre-MMU).
pub unsafe fn load_elf_user_image_with_backing<A: PageTableAllocator, F: FnMut() -> Option<usize>>(
    elf_bytes: &[u8],
    pt: &mut PageTableBuilder<'_, A>,
    stack_top: u64,
    stack_pages: usize,
    mut alloc_pa: F,
) -> Result<LoadedUserImage, &'static str> {
    let image = Elf64Image::parse(elf_bytes).map_err(|_| "invalid ELF64 AArch64 image")?;
    let load_bias = if image.is_pie() { 0x0040_0000u64 } else { 0 };
    let mut highest_end = 0u64;

    for seg in image.load_segments() {
        if seg.p_memsz == 0 {
            continue;
        }
        let seg_start = load_bias.wrapping_add(seg.p_vaddr);
        let seg_end = seg_start.wrapping_add(seg.p_memsz);
        let page_start = seg_start & !(PAGE_SIZE as u64 - 1);
        let page_end = align_up_u64(seg_end, PAGE_SIZE as u64);

        let flags = PageFlags {
            writable: (seg.p_flags & PF_W) != 0,
            executable: (seg.p_flags & PF_X) != 0,
            user: true,
            global: false,
            attr: rusnux_arch_aarch64::mmu::MemAttr::NormalWb,
        };

        let src_start = seg.p_offset as usize;
        let src_end = src_start + seg.p_filesz as usize;
        let src = if seg.p_filesz > 0 {
            elf_bytes
                .get(src_start..src_end)
                .ok_or("ELF segment out of bounds")?
        } else {
            &[]
        };

        let mut va = page_start as usize;
        while va < page_end as usize {
            let pa = alloc_pa().ok_or("out of physical pages for ELF segment")?;
            // SAFETY: The loader requires disjoint, writable backing for the mapped pages.
            unsafe { core::ptr::write_bytes(pa as *mut u8, 0, PAGE_SIZE) };

            // Copy overlapping portion of segment file data into this backing page.
            let page_va_start = va as u64;
            let page_va_end = page_va_start + PAGE_SIZE as u64;
            let file_va_start = seg_start;
            let file_va_end = seg_start.saturating_add(seg.p_filesz);
            let copy_start = page_va_start.max(file_va_start);
            let copy_end = page_va_end.min(file_va_end);
            if copy_end > copy_start {
                let dst_off = (copy_start - page_va_start) as usize;
                let src_off = (copy_start - file_va_start) as usize;
                let copy_len = (copy_end - copy_start) as usize;
                // SAFETY: The loader requires disjoint, writable backing for the mapped pages.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        src.as_ptr().add(src_off),
                        (pa as *mut u8).add(dst_off),
                        copy_len,
                    );
                }
            }

            rusnux_arch_aarch64::sysregs::clean_inv_dcache_range(pa, PAGE_SIZE);
            pt.map_user_page(va, pa, flags)
                .map_err(|_| "failed to map ELF backing page")?;
            va += PAGE_SIZE;
        }

        if page_end > highest_end {
            highest_end = page_end;
        }
    }

    // Map EL0 stack pages using fresh backing frames.
    let stack_bytes = (stack_pages as u64) * (PAGE_SIZE as u64);
    let stack_base = stack_top.saturating_sub(stack_bytes);
    let mut sva = stack_base as usize;
    while sva < stack_top as usize {
        let pa = alloc_pa().ok_or("out of physical pages for user stack")?;
        // SAFETY: The loader requires disjoint, writable backing for the mapped pages.
        unsafe { core::ptr::write_bytes(pa as *mut u8, 0, PAGE_SIZE) };
        rusnux_arch_aarch64::sysregs::clean_inv_dcache_range(pa, PAGE_SIZE);
        pt.map_user_page(sva, pa, PageFlags::user_rw())
            .map_err(|_| "failed to map user stack backing page")?;
        sva += PAGE_SIZE;
    }

    rusnux_arch_aarch64::sysregs::icache_inv_all();
    rusnux_arch_aarch64::sysregs::tlbi_vmalle1is();

    let brk_base = align_up_u64(highest_end.max(DEFAULT_USER_BRK_BASE), PAGE_SIZE as u64);
    Ok(LoadedUserImage {
        entry: image.relocated_entry(load_bias),
        stack_top: stack_top & !0xf,
        brk_base,
    })
}

/// Convenience helper: loads `elf_bytes` into EL0 pages via `pt`, resets
/// `runtime`, runs it in EL0 via [`usermode::enter_user_mode`], and returns its exit code.
///
/// # Safety
/// Same safety requirements as [`load_elf_user_image`] and [`usermode::enter_user_mode`].
/// Caller must have already installed an `SVC` handler dispatching into `runtime`.
pub unsafe fn run_elf_in_el0<A: PageTableAllocator>(
    elf_bytes: &[u8],
    pt: &mut PageTableBuilder<'_, A>,
    runtime: &mut KernelSyscallRuntime,
) -> Result<i32, &'static str> {
    // SAFETY: The loader requires disjoint, writable backing for the mapped pages.
    let loaded = unsafe {
        load_elf_user_image(elf_bytes, pt, DEFAULT_USER_STACK_TOP, DEFAULT_USER_STACK_PAGES)
    }?;
    let mmap_base = loaded.brk_base.saturating_add(0x10_0000);
    runtime.reset_for_process(loaded.brk_base, mmap_base);
    runtime.unwind_on_exit = true;
    // SAFETY: The caller guarantees executable user mappings and a valid stack.
    Ok(unsafe { usermode::enter_user_mode(loaded.entry, loaded.stack_top, 0) })
}
