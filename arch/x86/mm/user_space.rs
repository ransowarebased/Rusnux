//! x86-64 user address-space dispatch for `rusnux-kernel-core`.
//!
//! Full x86-64 `CR3` paging integration with `rusnux-kernel-core` is not wired
//! yet (the standalone UEFI boot image still uses `arch/x86/mm/mod.rs`).
//! Keeping this arch-specific module separate from `arch/arm64/` lets
//! `arch/runtime.rs` dispatch cleanly by architecture.

use crate::runtime::{DynamicLoadPlan, KernelSyscallRuntime, LoadedDynamicUserImage};
use core::sync::atomic::AtomicUsize;
use rusnux_linux_compat::errno::Errno;

/// Physical address of the active user page-table root (`CR3` when wired).
pub static ROOT_PT_PA: AtomicUsize = AtomicUsize::new(0);

/// Identity mappings retained across address-space switches on the boot CPU.
pub struct UserLayout {
    /// Physical RAM base and length.
    pub ram: (usize, usize),
    /// Device windows discovered at boot, as `(base, length)` pairs.
    pub mmio: alloc::vec::Vec<(usize, usize)>,
}

pub(crate) struct Space {
    pub(crate) base: usize,
}

impl Space {
    pub(crate) fn allocate(_layout: &UserLayout) -> Result<Self, Errno> {
        Err(Errno::ENOSYS)
    }

    pub(crate) fn load(
        &mut self,
        _layout: &UserLayout,
        _plan: &DynamicLoadPlan<'_>,
    ) -> Result<LoadedDynamicUserImage, Errno> {
        Err(Errno::ENOSYS)
    }

    pub(crate) fn install(
        &self,
        _rt: &mut KernelSyscallRuntime,
        _path: &str,
        _img: &LoadedDynamicUserImage,
    ) {
    }

    #[allow(dead_code)]
    pub(crate) fn unmap(&self, _va: usize) -> Result<Option<usize>, ()> {
        Err(())
    }

    #[allow(dead_code)]
    pub(crate) fn protect(&self, _va: usize, _writable: bool, _executable: bool) -> Result<bool, ()> {
        Err(())
    }

    pub(crate) fn copy_to(&mut self, _child: &mut Self, _used_end: usize) {}

    pub(crate) fn sync_tables(&mut self) {}

    pub(crate) fn activate(&self) -> Result<(), Errno> {
        Err(Errno::ENOSYS)
    }
}
