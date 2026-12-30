//! ELF64 user image loading and initial stack setup.
//!
//! ELF loading with the kernel vDSO and user-mode entry.

shared_operations! {
    use crate::binfmt_elf::{
        build_initial_stack, estimate_initial_stack_bytes, Elf64Image, InitialStackLayout,
        InitialStackParams, ELF_PAGE_SIZE, PF_R, PF_W, PF_X,
    };
    use alloc::vec::Vec;
    use rusnux_arch::mmu::{PageFlags, PageTableAllocator, PageTableBuilder, PAGE_SIZE};
    use rusnux_mm::align_up as align_up_u64;
    use rusnux_mm::vmm::{AddressSpace, VmArea, VmKind, VmProt};

    /// Default initial program break virtual address (`6 MiB`).
    pub const DEFAULT_USER_BRK_BASE: u64 = 0x0060_0000;
    /// Default top virtual address of the initial EL0 stack (`8 MiB`).
    pub const DEFAULT_USER_STACK_TOP: u64 = 0x0080_0000;
    /// Default number of 4 KiB pages mapped for the initial EL0 stack.
    pub const DEFAULT_USER_STACK_PAGES: usize = 4;

    /// Default load bias applied to `ET_DYN` main executables.
    pub const DEFAULT_EXE_LOAD_BIAS: u64 = 0x0040_0000;
    /// Default load bias applied to `ET_DYN` dynamic linkers (`PT_INTERP`, e.g. `linker64`).
    pub const DEFAULT_INTERP_LOAD_BIAS: u64 = 0x2000_0000;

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

    /// Configuration for loading a dynamic (or static) ELF64 AArch64 executable
    /// with a real Linux AArch64 initial stack (`argc`, `argv`, `envp`, `auxv`).
    #[derive(Clone, Copy, Debug)]
    pub struct DynamicLoadPlan<'a> {
        /// Raw bytes of the main ELF64 executable.
        pub exe_bytes: &'a [u8],
        /// Load bias applied to `exe_bytes` if it is `ET_DYN` (ignored for `ET_EXEC`).
        pub exe_load_bias: u64,
        /// Optional raw bytes of the `PT_INTERP` dynamic linker (e.g. `/system/bin/linker64`).
        pub interp_bytes: Option<&'a [u8]>,
        /// Load bias applied to `interp_bytes` if it is `ET_DYN` (ignored for `ET_EXEC`).
        pub interp_load_bias: u64,
        /// Top virtual address of the initial EL0 stack.
        pub stack_top: u64,
        /// Number of 4 KiB pages to map for the initial EL0 stack.
        pub stack_pages: usize,
        /// Command-line argument strings (`argv`).
        pub argv: &'a [&'a str],
        /// Environment variable strings (`envp`).
        pub envp: &'a [&'a str],
        /// Executable path placed on the stack and referenced by `AT_EXECFN`.
        pub execfn: &'a str,
        /// 16 random bytes placed on the stack and referenced by `AT_RANDOM`.
        pub random: [u8; 16],
        /// Executable name for file mappings (may differ from AT_EXECFN).
        pub exe_path: &'a str,
        /// Effective user and group IDs.
        pub effective_ids: (u32, u32),
        /// Real UID written to AT_UID.
        pub uid: u32,
        /// Real GID written to AT_GID.
        pub gid: u32,
    }

    /// Result of loading a dynamic (or static) ELF64 image with a populated initial stack.
    #[derive(Clone, Debug)]
    pub struct LoadedDynamicUserImage {
        /// Summary image descriptors (`entry` is the interpreter entry when `PT_INTERP` is loaded;
        /// `stack_top` is the final 16-byte-aligned `SP` pointing at `argc`).
        pub image: LoadedUserImage,
        /// Effective load bias used for the main executable (`0` for `ET_EXEC`).
        pub exe_load_bias: u64,
        /// Relocated entry-point virtual address of the main executable (`AT_ENTRY`).
        pub exe_entry: u64,
        /// Effective load bias used for the dynamic linker (`AT_BASE`), or `0` if none.
        pub interp_base: u64,
        /// Relocated entry-point virtual address of the dynamic linker, if loaded.
        pub interp_entry: Option<u64>,
        /// Virtual address of the main executable's program header table (`AT_PHDR`).
        pub phdr_vaddr: u64,
        /// Initial virtual memory map, also used by mmap and procfs.
        pub mappings: AddressSpace,
        /// Total pages including the interpreter, vDSO and stack.
        pub mapped_pages: usize,
        /// Metadata for the populated AArch64 initial stack.
        pub stack: InitialStackLayout,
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
                attr: rusnux_arch::mmu::MemAttr::NormalWb,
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
                        attr: rusnux_arch::mmu::MemAttr::NormalWb,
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
                unsafe {
                    core::ptr::copy_nonoverlapping(src.as_ptr(), seg_start as *mut u8, src.len())
                };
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
        rusnux_arch::cacheflush::clean_inv_dcache_range(
            clean_start,
            clean_end.saturating_sub(clean_start),
        );
        rusnux_arch::cacheflush::icache_inv_all();
        rusnux_arch::tlbflush::tlbi_vmalle1is();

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
    pub unsafe fn load_elf_user_image_with_backing<
        A: PageTableAllocator,
        F: FnMut() -> Option<usize>,
    >(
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
                attr: rusnux_arch::mmu::MemAttr::NormalWb,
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

                rusnux_arch::cacheflush::clean_inv_dcache_range(pa, PAGE_SIZE);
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
            rusnux_arch::cacheflush::clean_inv_dcache_range(pa, PAGE_SIZE);
            pt.map_user_page(sva, pa, PageFlags::user_rw())
                .map_err(|_| "failed to map user stack backing page")?;
            sva += PAGE_SIZE;
        }

        rusnux_arch::cacheflush::icache_inv_all();
        rusnux_arch::tlbflush::tlbi_vmalle1is();

        let brk_base = align_up_u64(highest_end.max(DEFAULT_USER_BRK_BASE), PAGE_SIZE as u64);
        Ok(LoadedUserImage {
            entry: image.relocated_entry(load_bias),
            stack_top: stack_top & !0xf,
            brk_base,
        })
    }

    #[derive(Clone, Copy)]
    struct MappedUserPage {
        va: usize,
        pa: usize,
        flags: PageFlags,
        offset: u64,
    }

    /// Maps all `PT_LOAD` segments of `image` into fresh physical backing frames
    /// obtained from `alloc_pa`, merging any shared boundary page within the same
    /// ELF and rejecting collisions against pages already mapped in `other_pages`.
    ///
    /// Returns `(highest_page_end, mapped_pages)`.
    ///
    /// # Safety
    /// Every PA returned by `alloc_pa` must be a unique, writable, 4 KiB-aligned
    /// frame directly addressable at its PA (or pre-MMU).
    unsafe fn map_elf_segments_with_backing<F: FnMut() -> Option<usize>>(
        image: &Elf64Image<'_>,
        elf_bytes: &[u8],
        load_bias: u64,
        other_pages: &[MappedUserPage],
        alloc_pa: &mut F,
    ) -> Result<(u64, Vec<MappedUserPage>), &'static str> {
        if !image.is_page_aligned(ELF_PAGE_SIZE) {
            return Err("ELF PT_LOAD segments not page-aligned");
        }

        // Pre-size `mapped` to avoid repeated realloc/churn on ~1.5 MiB ELFs (~400 pages)
        // when running on constrained early kernel heap.
        let mut est_pages = 0usize;
        for seg in image.load_segments() {
            if seg.p_memsz == 0 {
                continue;
            }
            let seg_start = load_bias
                .checked_add(seg.p_vaddr)
                .ok_or("ELF segment VA overflow")?;
            let seg_end = seg_start
                .checked_add(seg.p_memsz)
                .ok_or("ELF segment end overflow")?;
            let page_start = seg_start & !(PAGE_SIZE as u64 - 1);
            let page_end = align_up_u64(seg_end, PAGE_SIZE as u64);
            est_pages = est_pages.saturating_add(((page_end - page_start) / PAGE_SIZE as u64) as usize);
        }

        let mut mapped: Vec<MappedUserPage> = Vec::new();
        mapped
            .try_reserve_exact(est_pages)
            .map_err(|_| "ELF mapping too large")?;
        let mut highest_end = 0u64;

        for seg in image.load_segments() {
            if seg.p_memsz == 0 {
                continue;
            }
            let seg_start = load_bias
                .checked_add(seg.p_vaddr)
                .ok_or("ELF segment VA overflow")?;
            let seg_end = seg_start
                .checked_add(seg.p_memsz)
                .ok_or("ELF segment end overflow")?;
            let page_start = seg_start & !(PAGE_SIZE as u64 - 1);
            let page_end = align_up_u64(seg_end, PAGE_SIZE as u64);

            let flags = PageFlags {
                writable: (seg.p_flags & PF_W) != 0,
                executable: (seg.p_flags & PF_X) != 0,
                user: true,
                global: false,
                attr: rusnux_arch::mmu::MemAttr::NormalWb,
            };

            let src_start = usize::try_from(seg.p_offset).map_err(|_| "ELF segment out of bounds")?;
            let src_len = usize::try_from(seg.p_filesz).map_err(|_| "ELF segment out of bounds")?;
            let src_end = src_start
                .checked_add(src_len)
                .ok_or("ELF segment out of bounds")?;
            let src = if src_len > 0 {
                elf_bytes
                    .get(src_start..src_end)
                    .ok_or("ELF segment out of bounds")?
            } else {
                &[]
            };

            let mut va = page_start as usize;
            while va < page_end as usize {
                if other_pages.iter().any(|p| p.va == va) {
                    return Err("ELF segment overlaps existing mapping");
                }
                let pa = if let Some(entry) = mapped.iter_mut().find(|p| p.va == va) {
                    entry.flags.writable |= flags.writable;
                    entry.flags.executable |= flags.executable;
                    entry.pa
                } else {
                    let pa = alloc_pa().ok_or("out of physical pages for ELF segment")?;
                    // SAFETY: Caller guarantees `alloc_pa` yields a unique, writable,
                    // 4 KiB-aligned frame directly addressable at `pa`.
                    unsafe { core::ptr::write_bytes(pa as *mut u8, 0, PAGE_SIZE) };
                    let offset = (seg.p_offset & !(ELF_PAGE_SIZE - 1)) + (va as u64 - page_start);
                    mapped.push(MappedUserPage {
                        va,
                        pa,
                        flags,
                        offset,
                    });
                    pa
                };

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
                    // SAFETY: `copy_start..copy_end` is bounded within both the 4 KiB
                    // frame at `pa` and `src` (whose length equals `seg.p_filesz`).
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            src.as_ptr().add(src_off),
                            (pa as *mut u8).add(dst_off),
                            copy_len,
                        );
                    }
                }
                va += PAGE_SIZE;
            }

            if page_end > highest_end {
                highest_end = page_end;
            }
        }

        Ok((highest_end, mapped))
    }

    // Coalesce pages after merging PT_LOAD boundary permissions.
    fn record_segments(
        map: &mut AddressSpace,
        mut pages: &[MappedUserPage],
        path: &str,
    ) -> Result<(), &'static str> {
        while let Some(first) = pages.first() {
            let mut prot = VmProt::READ.union(VmProt::USER);
            if first.flags.writable {
                prot = prot.union(VmProt::WRITE);
            }
            if first.flags.executable {
                prot = prot.union(VmProt::EXEC);
            }
            let mut n = 1;
            while let Some(next) = pages.get(n) {
                if first.va + n * PAGE_SIZE != next.va
                    || first.offset + n as u64 * ELF_PAGE_SIZE != next.offset
                    || first.flags.writable != next.flags.writable
                    || first.flags.executable != next.flags.executable
                {
                    break;
                }
                n += 1;
            }
            let mut area = VmArea::new(
                first.va as u64,
                (first.va + n * PAGE_SIZE) as u64,
                prot,
                VmKind::FileBacked,
                path,
            );
            area.offset = first.offset;
            map.add_area(area).map_err(|_| "invalid ELF mapping")?;
            pages = &pages[n..];
        }
        Ok(())
    }

    /// Loads a dynamic (or static) ELF64 AArch64 executable, optionally loads its
    /// `PT_INTERP` dynamic linker (e.g. `/system/bin/linker64`), populates a real
    /// 16-byte-aligned Linux AArch64 initial stack (`argc`, `argv`, `envp`, `auxv`),
    /// and cleans D-cache, I-cache, and TLB.
    ///
    /// When `plan.interp_bytes` is `Some(_)`, [`LoadedUserImage::entry`] is set to
    /// the interpreter's relocated entry point while the main executable's real
    /// entry point is placed in `AT_ENTRY` (and returned in
    /// [`LoadedDynamicUserImage::exe_entry`]).
    ///
    /// # Safety
    /// Every PA returned by `alloc_pa` must point to unique, writable, 4 KiB-aligned
    /// RAM directly addressable via its physical address (or pre-MMU).
    pub unsafe fn load_dynamic_elf_user_image_with_backing<
        A: PageTableAllocator,
        F: FnMut() -> Option<usize>,
    >(
        plan: &DynamicLoadPlan<'_>,
        pt: &mut PageTableBuilder<'_, A>,
        mut alloc_pa: F,
        vdso_bytes: &[u8],
    ) -> Result<LoadedDynamicUserImage, &'static str> {
        if vdso_bytes.is_empty() || vdso_bytes.len() > PAGE_SIZE {
            return Err("invalid vDSO image size");
        }
        if plan.stack_pages == 0 {
            return Err("user stack must have at least one page");
        }

        let exe_image = Elf64Image::parse(plan.exe_bytes).map_err(|_| "invalid main ELF64 image")?;
        let exe_load_bias = if exe_image.is_pie() {
            plan.exe_load_bias
        } else {
            0
        };
        exe_image
            .validate_exec(exe_load_bias, 1 << 39)
            .map_err(|_| "invalid executable mappings")?;
        if exe_image.interp().is_some() != plan.interp_bytes.is_some() {
            return Err("PT_INTERP and interpreter image disagree");
        }
        let exe_entry = exe_image.relocated_entry(exe_load_bias);
        let phdr_vaddr = exe_image.phdr_vaddr(exe_load_bias);

        // Validate interpreter requirement and parse its ELF header BEFORE allocating any pages.
        let interp_parsed = match plan.interp_bytes {
            Some(interp_bytes) => {
                let interp_image =
                    Elf64Image::parse(interp_bytes).map_err(|_| "invalid interpreter ELF64 image")?;
                let bias = if interp_image.is_pie() {
                    plan.interp_load_bias
                } else {
                    0
                };
                if interp_image.interp().is_some() || interp_image.validate_exec(bias, 1 << 39).is_err()
                {
                    return Err("invalid interpreter mappings");
                }
                Some((interp_bytes, interp_image, bias))
            }
            None => None,
        };

        // Validate stack geometry and staging size BEFORE allocating any segment pages.
        let stack_bytes = (plan.stack_pages as u64)
            .checked_mul(PAGE_SIZE as u64)
            .ok_or("user stack size overflow")?;
        let stack_top = plan.stack_top;
        let stack_base = stack_top
            .checked_sub(stack_bytes)
            .ok_or("user stack underflow")?;
        if (stack_top & (PAGE_SIZE as u64 - 1)) != 0 {
            return Err("user stack_top must be page-aligned");
        }
        // Leave a guard page between the downward-growing stack and the vDSO.
        let vdso = stack_base
            .checked_sub(2 * ELF_PAGE_SIZE)
            .ok_or("vDSO underflow")?;
        if stack_top > 1 << 39 || vdso < ELF_PAGE_SIZE {
            return Err("invalid stack address");
        }
        let staging_len = estimate_initial_stack_bytes(plan.argv, plan.envp, plan.execfn)
            .ok_or("initial stack size overflow")?;
        if staging_len as u64 > stack_bytes {
            return Err("user stack too small for argv/envp/auxv");
        }

        // SAFETY: Caller guarantees `alloc_pa` returns unique, writable, directly addressable frames.
        let (highest_exe_end, exe_pages) = unsafe {
            map_elf_segments_with_backing(
                &exe_image,
                plan.exe_bytes,
                exe_load_bias,
                &[],
                &mut alloc_pa,
            )
        }?;

        let (interp_base, interp_entry, interp_pages) = match interp_parsed {
            Some((interp_bytes, interp_image, bias)) => {
                // SAFETY: Same `alloc_pa` invariant; `exe_pages` prevents overlap with main exe.
                let (_, pages) = unsafe {
                    map_elf_segments_with_backing(
                        &interp_image,
                        interp_bytes,
                        bias,
                        &exe_pages,
                        &mut alloc_pa,
                    )
                }?;
                (bias, Some(interp_image.relocated_entry(bias)), pages)
            }
            None => (0, None, Vec::new()),
        };

        let mut mappings = AddressSpace::new_va39();
        record_segments(&mut mappings, &exe_pages, plan.exe_path)?;
        if let Some(path) = exe_image.interp() {
            record_segments(&mut mappings, &interp_pages, path)?;
        }
        if mappings.areas().iter().any(|a| a.overlaps(vdso, stack_top)) {
            return Err("ELF overlaps vDSO or stack");
        }
        mappings
            .add_area(VmArea::new(
                vdso,
                vdso + ELF_PAGE_SIZE,
                VmProt::rx().union(VmProt::USER),
                VmKind::Kernel,
                "[vdso]",
            ))
            .map_err(|_| "invalid vDSO address")?;
        mappings
            .add_area(VmArea::new(
                stack_base,
                stack_top,
                VmProt::rw().union(VmProt::USER),
                VmKind::Stack,
                "[stack]",
            ))
            .map_err(|_| "invalid stack mapping")?;
        for area in mappings.areas() {
            for va in (area.start..area.end).step_by(PAGE_SIZE) {
                if pt.translate(va as usize).is_some() {
                    return Err("user image overlaps existing page tables");
                }
            }
        }
        let vdso_pa = alloc_pa().ok_or("out of physical pages for vDSO")?;
        // SAFETY: alloc_pa supplies an exclusive page. The build checks the image fits.
        unsafe {
            core::ptr::write_bytes(vdso_pa as *mut u8, 0, PAGE_SIZE);
            core::ptr::copy_nonoverlapping(vdso_bytes.as_ptr(), vdso_pa as *mut u8, vdso_bytes.len());
        }

        let mut stack_pages_pa = Vec::new();
        stack_pages_pa
            .try_reserve_exact(plan.stack_pages)
            .map_err(|_| "user stack too large")?;
        let mut sva = stack_base as usize;
        while sva < stack_top as usize {
            let pa = alloc_pa().ok_or("out of physical pages for user stack")?;
            // SAFETY: Caller guarantees `alloc_pa` returns unique, writable, directly addressable frames.
            unsafe { core::ptr::write_bytes(pa as *mut u8, 0, PAGE_SIZE) };
            stack_pages_pa.push((sva, pa));
            sva += PAGE_SIZE;
        }

        // Build initial stack into a minimal staging buffer anchored at `stack_top`.
        let mut staging = alloc::vec![0u8; staging_len];
        let params = InitialStackParams {
            load_bias: exe_load_bias,
            interp_base,
            vdso,
            page_size: ELF_PAGE_SIZE,
            uid: u64::from(plan.uid),
            euid: u64::from(plan.effective_ids.0),
            gid: u64::from(plan.gid),
            egid: u64::from(plan.effective_ids.1),
            secure: u64::from((plan.uid, plan.gid) != plan.effective_ids),
            random: plan.random,
            execfn: plan.execfn,
        };
        let stack = build_initial_stack(
            &exe_image,
            plan.argv,
            plan.envp,
            &params,
            stack_top,
            &mut staging,
        )
        .map_err(|_| "failed to build initial user stack")?;

        // Scatter-copy staging buffer bytes into the allocated stack backing pages.
        let staging_base = stack_top - staging.len() as u64;
        for &(page_va_usize, pa) in &stack_pages_pa {
            let page_va = page_va_usize as u64;
            let page_end = page_va + PAGE_SIZE as u64;
            let copy_start = page_va.max(staging_base);
            let copy_end = page_end.min(stack_top);
            if copy_end > copy_start {
                let src_off = (copy_start - staging_base) as usize;
                let dst_off = (copy_start - page_va) as usize;
                let copy_len = (copy_end - copy_start) as usize;
                // SAFETY: Both `src_off..src_off + copy_len` and `dst_off..dst_off + copy_len`
                // are strictly within `staging` and the 4 KiB frame at `pa`, respectively.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        staging.as_ptr().add(src_off),
                        (pa as *mut u8).add(dst_off),
                        copy_len,
                    );
                }
            }
        }

        // Flush D-cache and install final page-table entries for exe, interp, and stack.
        rusnux_arch::cacheflush::clean_inv_dcache_range(vdso_pa, PAGE_SIZE);
        pt.map_user_page(vdso as usize, vdso_pa, PageFlags::user_rx())
            .map_err(|_| "failed to map vDSO")?;
        for p in exe_pages.iter().chain(interp_pages.iter()) {
            rusnux_arch::cacheflush::clean_inv_dcache_range(p.pa, PAGE_SIZE);
            pt.map_user_page(p.va, p.pa, p.flags)
                .map_err(|_| "failed to map ELF backing page")?;
        }
        for &(va, pa) in &stack_pages_pa {
            rusnux_arch::cacheflush::clean_inv_dcache_range(pa, PAGE_SIZE);
            pt.map_user_page(va, pa, PageFlags::user_rw())
                .map_err(|_| "failed to map user stack backing page")?;
        }

        rusnux_arch::cacheflush::icache_inv_all();
        rusnux_arch::tlbflush::tlbi_vmalle1is();

        let mapped_pages = exe_pages.len() + interp_pages.len() + stack_pages_pa.len() + 1;
        let brk_base = align_up_u64(highest_exe_end.max(DEFAULT_USER_BRK_BASE), PAGE_SIZE as u64);
        let entry = interp_entry.unwrap_or(exe_entry);

        Ok(LoadedDynamicUserImage {
            image: LoadedUserImage {
                entry,
                stack_top: stack.sp,
                brk_base,
            },
            exe_load_bias,
            exe_entry,
            interp_base,
            interp_entry,
            phdr_vaddr,
            mapped_pages,
            mappings,
            stack,
        })
    }
}

task_operations! {
    use crate::KernelSyscallRuntime;
    use rusnux_arch::mmu::{PageTableAllocator, PageTableBuilder};
    use rusnux_arch::usermode;
    use rusnux_fs::elf_load::{self as raw_elf, DEFAULT_USER_STACK_PAGES, DEFAULT_USER_STACK_TOP};

    use rusnux_arch::abi::VDSO;

    pub use raw_elf::{
        load_elf_user_image, load_elf_user_image_with_backing, DynamicLoadPlan, LoadedDynamicUserImage,
        LoadedUserImage, DEFAULT_EXE_LOAD_BIAS, DEFAULT_INTERP_LOAD_BIAS,
    };

    /// Loads a dynamic ELF64 user image, using the built-in vDSO.
    ///
    /// # Safety
    /// Same safety requirements as [`raw_elf::load_dynamic_elf_user_image_with_backing`].
    pub unsafe fn load_dynamic_elf_user_image_with_backing<
        A: PageTableAllocator,
        F: FnMut() -> Option<usize>,
    >(
        plan: &DynamicLoadPlan<'_>,
        pt: &mut PageTableBuilder<'_, A>,
        alloc_pa: F,
    ) -> Result<LoadedDynamicUserImage, &'static str> {
        // SAFETY: Caller upholds `raw_elf::load_dynamic_elf_user_image_with_backing`.
        unsafe { raw_elf::load_dynamic_elf_user_image_with_backing(plan, pt, alloc_pa, VDSO) }
    }

    /// Loads `elf_bytes` into EL0 pages via `pt`, resets `runtime`, runs it in EL0,
    /// and returns its exit code.
    ///
    /// # Safety
    /// Install the SVC handler for this runtime before entering userspace.
    /// Same safety requirements as [`load_elf_user_image`] and [`usermode::enter_user_mode`].
    pub unsafe fn run_elf_in_el0<A: PageTableAllocator>(
        elf_bytes: &[u8],
        pt: &mut PageTableBuilder<'_, A>,
        runtime: &mut KernelSyscallRuntime,
    ) -> Result<i32, &'static str> {
        // SAFETY: The loader requires disjoint, writable backing for the mapped pages.
        let loaded = unsafe {
            load_elf_user_image(
                elf_bytes,
                pt,
                DEFAULT_USER_STACK_TOP,
                DEFAULT_USER_STACK_PAGES,
            )
        }?;
        let mmap_base = loaded.brk_base.saturating_add(0x10_0000);
        runtime.reset_for_process(loaded.brk_base, mmap_base);
        runtime.unwind_on_exit = true;
        // SAFETY: The caller guarantees executable user mappings and a valid stack.
        Ok(unsafe { usermode::enter_user_mode(loaded.entry, loaded.stack_top, 0) })
    }
}
