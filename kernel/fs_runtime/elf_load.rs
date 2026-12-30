//! Task-binding runtime adapters for [`rusnux_fs::elf_load`].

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
