#![no_std]
//! Unified architecture abstraction facade for `rusnux`.
//!
//! This crate is the **single** `#[cfg(target_arch = ...)]` dispatch point in
//! the kernel. Every generic crate (`kernel/`, `mm/`, `fs/`, `include/linux/`,
//! `lib/`, `drivers/`, `init/`) imports architecture primitives from here so
//! host tests (`x86_64-pc-windows-msvc`) automatically select the safe
//! `rusnux-asm-generic` fallback without executing privileged instructions.

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
use rusnux_arch_aarch64 as backend;

#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
use rusnux_arch_x86 as backend;

#[cfg(not(any(
    all(target_arch = "aarch64", target_os = "none"),
    all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))
)))]
use rusnux_asm_generic as backend;

use rusnux_uapi::errno::Errno;

pub mod abi;

#[cfg(test)]
extern crate alloc;

// Architecture code that needs the userspace ABI types, which the hardware
// crates do not depend on.
#[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
mod arm64 {
    pub(crate) mod kernel {
        pub(crate) mod signal;
    }
}
#[cfg(any(
    test,
    all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))
))]
mod x86 {
    pub(crate) mod kernel {
        pub(crate) mod process_64;
        pub(crate) mod signal_64;
    }
}
// Hosted tests build the x86-64 code next to the ARM64 code in use.
#[cfg(all(
    test,
    not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))
))]
pub use x86::kernel::{
    process_64::do_arch_prctl_64,
    signal_64::{rt_sigreturn, setup_rt_frame, MINSIGSTKSZ},
};

/// Signal frames of the selected architecture.
pub mod signal {
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
    pub use crate::arm64::kernel::signal::{rt_sigreturn, setup_rt_frame, MINSIGSTKSZ};
    #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
    pub use crate::x86::kernel::signal_64::{rt_sigreturn, setup_rt_frame, MINSIGSTKSZ};
    use rusnux_uapi::types::SigAltStack;

    /// A signal about to run its handler (Linux `struct ksignal`).
    pub struct KSignal {
        /// Signal number.
        pub sig: u32,
        /// Handler entry point.
        pub handler: usize,
        /// `sa_restorer`, valid with `SA_RESTORER`.
        pub restorer: usize,
        /// `SA_*` flags of the action.
        pub flags: usize,
        /// Stack the frame goes on.
        pub sp: u64,
        /// Lowest address the frame may use.
        pub stack_floor: u64,
        /// Alternate stack to save in the frame.
        pub uc_stack: SigAltStack,
        /// Base of the vDSO, if the process has one.
        pub vdso: Option<u64>,
    }

    /// Task state that [`rt_sigreturn`] read from the frame.
    pub struct SigReturn {
        /// Signal mask to restore.
        pub mask: u64,
        /// Alternate stack to restore.
        pub uc_stack: SigAltStack,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WxKind {
    Ram,
    Text,
}

fn map_ram_wx_ops(
    ram_base: usize,
    ram_len: usize,
    text: Option<(usize, usize)>,
    mut map: impl FnMut(WxKind, usize, usize) -> Result<(), mmu::MmuError>,
) -> Result<(), Errno> {
    let ram_end = ram_base.checked_add(ram_len).ok_or(Errno::EINVAL)?;
    let mask = mmu::PAGE_SIZE - 1;
    if (ram_base | ram_len) & mask != 0 {
        return Err(Errno::EINVAL);
    }
    let Some((text_base, text_len)) = text else {
        // Kernel targets never map RAM without an explicit read-only executable `.text` range.
        if cfg!(any(
            all(target_arch = "aarch64", target_os = "none"),
            all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))
        )) {
            return Err(Errno::EINVAL);
        }
        return map(WxKind::Ram, ram_base, ram_len).map_err(|_| Errno::ENOMEM);
    };
    if text_len == 0 {
        return Err(Errno::EINVAL);
    }
    let text_raw_end = text_base.checked_add(text_len).ok_or(Errno::EINVAL)?;
    let text_start = text_base & !mask;
    let text_end = text_raw_end.checked_add(mask).ok_or(Errno::EINVAL)? & !mask;
    if text_start < ram_base || text_end > ram_end || text_start >= text_end {
        return Err(Errno::EINVAL);
    }
    if text_start > ram_base {
        map(WxKind::Ram, ram_base, text_start - ram_base).map_err(|_| Errno::ENOMEM)?;
    }
    map(WxKind::Text, text_start, text_end - text_start).map_err(|_| Errno::ENOMEM)?;
    if ram_end > text_end {
        map(WxKind::Ram, text_end, ram_end - text_end).map_err(|_| Errno::ENOMEM)?;
    }
    Ok(())
}

/// Identity-maps the kernel's RAM, with its code read-only and executable
/// (Linux `map_kernel` and `mark_rodata_ro`).
///
/// `text` is the `(base, length)` of the code. The window is split into up to
/// three disjoint regions, because x86-64 rejects overlapping mappings with
/// different attributes. `text` is rounded outward to page boundaries, so it
/// must not share a page with writable data. Kernel targets (`aarch64` and `x86-64`) require it.
pub fn map_ram_wx<A: mmu::PageTableAllocator>(
    pt: &mut mmu::PageTableBuilder<'_, A>,
    ram_base: usize,
    ram_len: usize,
    text: Option<(usize, usize)>,
) -> Result<(), Errno> {
    map_ram_wx_ops(ram_base, ram_len, text, |kind, base, len| match kind {
        WxKind::Ram => pt.identity_map_ram(base, len),
        WxKind::Text => pt.identity_map_text(base, len),
    })
}

pub use backend::{
    arch_timer, archrandom, barrier, boot, cacheflush, context, cputype, exceptions, gic, io, irq,
    irqflags, mmu, mmu_context, once, page, pgalloc, power, processor, psci, psci_ctl, smccc, smp,
    spinlock, sync, sysreg, timer, tlbflush, usermode,
};

pub use boot::BootInfo;
pub use context::TaskContext;
pub use exceptions::{ExceptionSource, TrapFrame};
pub use gic::{Gic, InterruptController, TriggerMode, SPURIOUS_IRQ_ID};
pub use once::Once;
pub use psci::{Conduit, PsciClient, PsciError, SmcccResult};
pub use smp::{
    bring_up_secondaries, cpu_id, mpidr_affinity_key, online_cpu_count, online_cpu_mask,
    secondary_entry_addr, set_secondary_vbar, SmpReport, MAX_CPUS, ONLINE_CPU_COUNT,
    ONLINE_CPU_MASK, SECONDARY_STACK_SIZE,
};
pub use spinlock::{IrqSafeSpinLock, SpinLock};
pub use usermode::{enter_user_mode, enter_user_mode_with_spsr, exit_user_mode, set_user_ttbr0};

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub use rusnux_arm64_mm::{init as memory, paging};
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub use rusnux_arm64_process as process;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub use rusnux_arm64_traps as traps;

#[cfg(test)]
mod map_ram_wx_tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    fn record_wx(
        ram_base: usize,
        ram_len: usize,
        text: Option<(usize, usize)>,
    ) -> Result<Vec<(WxKind, usize, usize)>, Errno> {
        let mut ops = Vec::new();
        map_ram_wx_ops(ram_base, ram_len, text, |kind, base, len| {
            ops.push((kind, base, len));
            Ok(())
        })?;
        Ok(ops)
    }

    #[test]
    fn map_ram_wx_splits_disjoint_segments_around_text() {
        let ram_base = 0x1000_0000;
        let ram_len = 0x0040_0000;
        let text_base = 0x1000_2000;
        let text_len = 0x0000_5000;
        let ops = record_wx(ram_base, ram_len, Some((text_base, text_len))).unwrap();
        assert_eq!(
            ops,
            vec![
                (WxKind::Ram, 0x1000_0000, 0x0000_2000),
                (WxKind::Text, 0x1000_2000, 0x0000_5000),
                (WxKind::Ram, 0x1000_7000, 0x003f_9000),
            ]
        );
        // Contiguous and strictly non-overlapping.
        let mut cursor = ram_base;
        for &(_, base, len) in &ops {
            assert_eq!(base, cursor);
            cursor += len;
        }
        assert_eq!(cursor, ram_base + ram_len);
    }

    #[test]
    fn map_ram_wx_rounds_subpage_text_and_handles_2m_straddle() {
        let ram_base = 0x1000_0000;
        let ram_len = 0x0040_0000;
        // Straddles the 2 MiB boundary at 0x1020_0000 with unaligned edges.
        let ops = record_wx(ram_base, ram_len, Some((0x101f_f100, 0x2e00))).unwrap();
        assert_eq!(
            ops,
            vec![
                (WxKind::Ram, 0x1000_0000, 0x001f_f000),
                (WxKind::Text, 0x101f_f000, 0x0000_3000),
                (WxKind::Ram, 0x1020_2000, 0x001f_e000),
            ]
        );
    }

    #[test]
    fn map_ram_wx_handles_edges_and_rejects_invalid_ranges() {
        let ram_base = 0x1000_0000;
        let ram_len = 0x0020_0000;
        assert_eq!(
            record_wx(ram_base, ram_len, Some((ram_base, 0x4000))).unwrap(),
            vec![
                (WxKind::Text, ram_base, 0x4000),
                (WxKind::Ram, ram_base + 0x4000, ram_len - 0x4000),
            ]
        );
        assert_eq!(
            record_wx(
                ram_base,
                ram_len,
                Some((ram_base + ram_len - 0x2000, 0x2000))
            )
            .unwrap(),
            vec![
                (WxKind::Ram, ram_base, ram_len - 0x2000),
                (WxKind::Text, ram_base + ram_len - 0x2000, 0x2000),
            ]
        );
        assert_eq!(
            record_wx(ram_base, ram_len, Some((ram_base, ram_len))).unwrap(),
            vec![(WxKind::Text, ram_base, ram_len)]
        );
        assert_eq!(
            record_wx(ram_base, ram_len, Some((ram_base, 0))),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            record_wx(
                ram_base,
                ram_len,
                Some((ram_base - mmu::PAGE_SIZE, mmu::PAGE_SIZE))
            ),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            record_wx(
                ram_base,
                ram_len,
                Some((ram_base + ram_len, mmu::PAGE_SIZE))
            ),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            record_wx(ram_base, ram_len, Some((usize::MAX - 0x100, 0x200))),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            record_wx(
                ram_base + 1,
                ram_len,
                Some((ram_base + mmu::PAGE_SIZE, mmu::PAGE_SIZE))
            ),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            record_wx(ram_base, ram_len, None).unwrap(),
            vec![(WxKind::Ram, ram_base, ram_len)]
        );
    }
}
