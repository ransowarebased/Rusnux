//! Private TTBR0 roots for the single-core initramfs process runner.
//! Keep pages in a bounded contiguous arena so fork can rebase its own tables.
use crate::{memory::ROOT_PT_PA, platform};
use core::sync::atomic::{AtomicUsize, Ordering};
use rusnux_arch_aarch64::mmu::{
    self, PageFlags, PageTableAllocator, PageTableBuilder, TranslationTable, VaBits, PAGE_SIZE,
};
use rusnux_arch_aarch64::{sysregs, usermode};
use rusnux_kernel_core::elf::Elf64Image;
use rusnux_kernel_core::mm::pmm::PMM;
use rusnux_kernel_core::runtime::{
    self, DynamicLoadPlan, KernelSyscallRuntime, LoadedDynamicUserImage,
};
use rusnux_linux_compat::errno::Errno;

const SIZE: usize = 16 * 1024 * 1024;
const TABLES: usize = 128;
const STACK: u64 = 0x07f0_0000;
static USED: AtomicUsize = AtomicUsize::new(0);

struct Alloc {
    base: usize,
    count: usize,
}
impl PageTableAllocator for Alloc {
    fn alloc_table(&mut self) -> Option<*mut TranslationTable> {
        if self.count >= TABLES {
            return None;
        }
        let ptr = (self.base + self.count * PAGE_SIZE) as *mut TranslationTable;
        self.count += 1;
        // SAFETY: The reserved prefix of this private arena contains only aligned tables.
        unsafe { ptr.write(TranslationTable::empty()) };
        Some(ptr)
    }
}

fn map(va: usize, pa: usize, flags: PageFlags) -> Result<(), ()> {
    let base = ROOT_PT_PA.load(Ordering::Acquire);
    if !(PAGE_SIZE..0x0800_0000).contains(&va)
        || !(base + TABLES * PAGE_SIZE..base + SIZE).contains(&pa)
    {
        return Err(());
    }
    let mut a = Alloc {
        base,
        count: USED.load(Ordering::Acquire),
    };
    // SAFETY: The syscall runtime lock serializes updates to the current arena.
    let mut pt =
        unsafe { PageTableBuilder::new(base as *mut TranslationTable, VaBits::Bits39, &mut a) };
    let res = pt.map_user_page(va, pa, flags);
    USED.store(a.count, Ordering::Release);
    sysregs::dsb_ish();
    sysregs::tlbi_vmalle1is();
    res.map_err(|_| ())
}

pub(super) struct Space {
    pub(super) base: usize,
    tables: usize,
    heap: usize,
}

impl Space {
    pub(super) fn allocate() -> Result<Self, Errno> {
        let base = PMM
            .lock()
            .alloc_contiguous(SIZE / PAGE_SIZE)
            .ok_or(Errno::ENOMEM)? as usize;
        let (start, len) = platform::info().ram_window.ok_or(Errno::ENOMEM)?;
        if base < start || base + SIZE > start + len {
            return Err(Errno::ENOMEM);
        }
        Ok(Self {
            base,
            tables: 0,
            heap: 0,
        })
    }

    pub(super) fn load(
        &mut self,
        bytes: &[u8],
        path: &str,
        argv: &[&str],
        envp: &[&str],
    ) -> Result<LoadedDynamicUserImage, Errno> {
        let elf = Elf64Image::parse(bytes).map_err(|_| Errno::ENOEXEC)?;
        let segments = elf.load_segments();
        if elf.is_pie()
            || elf.interp().is_some()
            || segments.is_empty()
            || !segments.iter().any(|p| {
                p.is_executable() && (p.p_vaddr..p.p_vaddr + p.p_memsz).contains(&elf.entry())
            })
            || segments
                .iter()
                .any(|p| p.p_vaddr < PAGE_SIZE as u64 || p.p_vaddr + p.p_memsz > 0x0200_0000)
        {
            return Err(Errno::ENOEXEC);
        }
        let mut alloc = Alloc {
            base: self.base,
            count: 0,
        };
        let root = alloc.alloc_table().ok_or(Errno::ENOMEM)?;
        // SAFETY: This is a fresh root in an inactive arena.
        let mut pt = unsafe { PageTableBuilder::new(root, VaBits::Bits39, &mut alloc) };
        let mut mmio_ok = true;
        platform::for_each_mmio(|base, len| {
            if mmio_ok && pt.identity_map_mmio(base, len).is_err() {
                mmio_ok = false;
            }
        });
        if !mmio_ok {
            return Err(Errno::ENOMEM);
        }
        let (start, len) = platform::info().ram_window.ok_or(Errno::ENOMEM)?;
        pt.identity_map_ram(start, len).map_err(|_| Errno::ENOMEM)?;
        let mut random = [0; 16];
        rusnux_kernel_core::rng::fill_random(&mut random);
        let plan = DynamicLoadPlan {
            exe_bytes: bytes,
            exe_load_bias: 0,
            interp_bytes: None,
            interp_load_bias: 0,
            stack_top: STACK,
            stack_pages: 128,
            argv,
            envp,
            execfn: path,
            random,
            uid: 0,
            gid: 0,
        };
        let mut next = self.base + TABLES * PAGE_SIZE;
        // SAFETY: Every segment and stack page gets a distinct frame outside the table prefix.
        let img = unsafe {
            runtime::load_dynamic_elf_user_image_with_backing(&plan, &mut pt, || {
                if next >= self.base + SIZE {
                    return None;
                }
                let pa = next;
                next += PAGE_SIZE;
                Some(pa)
            })
        }
        .map_err(|_| Errno::ENOEXEC)?;
        self.tables = alloc.count;
        self.heap = next;
        Ok(img)
    }

    pub(super) fn install(
        &self,
        rt: &mut KernelSyscallRuntime,
        path: &str,
        img: &LoadedDynamicUserImage,
    ) {
        rt.commit_exec(path, img.image.brk_base);
        // SAFETY: Only the unused tail is handed to the active runtime.
        unsafe {
            rt.set_user_page_pool(self.heap, self.base + SIZE - self.heap);
        }
        rt.set_map_page_cb(map);
    }

    pub(super) fn copy_to(&mut self, child: &mut Self, used_end: usize) {
        self.tables = USED.load(Ordering::Acquire);
        child.tables = self.tables;
        child.heap = child.base + (self.heap - self.base);
        let tables_bytes = self.tables.saturating_mul(PAGE_SIZE).min(SIZE);
        let data_start = TABLES * PAGE_SIZE;
        let data_end = used_end
            .saturating_sub(self.base)
            .max(self.heap.saturating_sub(self.base))
            .clamp(data_start, SIZE);
        // SAFETY: Source and destination are separate PMM allocations. The child root
        // is inactive until every table and leaf has been rebased.
        unsafe {
            core::ptr::copy_nonoverlapping(
                self.base as *const u8,
                child.base as *mut u8,
                tables_bytes,
            );
            if data_end > data_start {
                core::ptr::copy_nonoverlapping(
                    (self.base + data_start) as *const u8,
                    (child.base + data_start) as *mut u8,
                    data_end - data_start,
                );
            }
            let tables =
                core::slice::from_raw_parts_mut(child.base as *mut TranslationTable, self.tables);
            for table in tables {
                for d in &mut table.entries {
                    let old = d.addr();
                    if d.is_table() && (self.base..self.base + SIZE).contains(&old) {
                        d.0 = d.0 - old as u64 + (child.base + (old - self.base)) as u64;
                    }
                }
            }
        }
    }

    pub(super) fn activate(&self) -> Result<(), Errno> {
        // SAFETY: Every constructed root has identical kernel RAM and MMIO mappings.
        unsafe {
            if mmu::is_mmu_enabled() {
                usermode::set_user_ttbr0(self.base as u64, 0);
            } else if !mmu::enable_mmu_el1(
                self.base,
                mmu::build_tcr_el1(VaBits::Bits39, 40),
                mmu::MAIR_DEFAULT,
            ) {
                return Err(Errno::EIO);
            }
        }
        sysregs::icache_inv_all();
        ROOT_PT_PA.store(self.base, Ordering::Release);
        USED.store(self.tables, Ordering::Release);
        Ok(())
    }
}
