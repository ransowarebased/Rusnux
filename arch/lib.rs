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

/// Rights of a piece of the kernel identity map.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WxKind {
    /// Writable and non-executable.
    Ram,
    /// Read-only and executable.
    Text,
    /// Read-only and non-executable.
    Rodata,
}

/// Most ranges of constants a kernel image may have.
pub const MAX_RODATA: usize = 3;

/// The parts of the kernel image that are not plain writable memory, as
/// disjoint page-aligned `(kind, start, end)` ranges in ascending order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelSegments([Option<(WxKind, usize, usize)>; 1 + MAX_RODATA]);

impl KernelSegments {
    /// Validates the `(base, length)` of the kernel code and constants.
    ///
    /// All are rounded outward to page boundaries, so none may share a page with
    /// writable data, nor with another. There may be up to [`MAX_RODATA`] ranges
    /// of constants.
    pub fn new(text: Option<(usize, usize)>, rodata: &[(usize, usize)]) -> Result<Self, Errno> {
        if rodata.len() > MAX_RODATA {
            return Err(Errno::EINVAL);
        }
        let mask = mmu::PAGE_SIZE - 1;
        let pages = |kind, (base, len): (usize, usize)| {
            let end = base.checked_add(len).and_then(|e| e.checked_add(mask));
            match end {
                Some(end) if len > 0 => Ok((kind, base & !mask, end & !mask)),
                _ => Err(Errno::EINVAL),
            }
        };
        let mut segments = [None; 1 + MAX_RODATA];
        let ranges = text.map(|t| (WxKind::Text, t)).into_iter();
        let ranges = ranges.chain(rodata.iter().map(|&r| (WxKind::Rodata, r)));
        for (slot, (kind, range)) in segments.iter_mut().zip(ranges) {
            *slot = Some(pages(kind, range)?);
        }
        segments.sort_unstable_by_key(|s| s.map(|(_, start, _)| start));
        let mut end = 0;
        for (_, start, stop) in segments.into_iter().flatten() {
            if start < end {
                return Err(Errno::EINVAL);
            }
            end = stop;
        }
        Ok(Self(segments))
    }

    /// Whether every segment lies in `[start, end)`.
    fn within(&self, start: usize, end: usize) -> bool {
        self.0
            .iter()
            .flatten()
            .all(|&(_, s, e)| s >= start && e <= end)
    }

    /// Calls `map` with the disjoint `(kind, base, length)` pieces covering
    /// `[base, base + len)` in ascending order. Segment parts outside the window
    /// are skipped.
    pub fn split<E>(
        &self,
        base: usize,
        len: usize,
        mut map: impl FnMut(WxKind, usize, usize) -> Result<(), E>,
    ) -> Result<(), E> {
        let end = base.saturating_add(len);
        let mut cursor = base;
        for &(kind, start, stop) in self.0.iter().flatten() {
            let (start, stop) = (start.max(cursor), stop.min(end));
            if start >= stop {
                continue;
            }
            if start > cursor {
                map(WxKind::Ram, cursor, start - cursor)?;
            }
            map(kind, start, stop - start)?;
            cursor = stop;
        }
        if cursor < end {
            map(WxKind::Ram, cursor, end - cursor)?;
        }
        Ok(())
    }
}

fn map_ram_wx_ops(
    ram_base: usize,
    ram_len: usize,
    text: Option<(usize, usize)>,
    rodata: &[(usize, usize)],
    map: impl FnMut(WxKind, usize, usize) -> Result<(), mmu::MmuError>,
) -> Result<(), Errno> {
    let ram_end = ram_base.checked_add(ram_len).ok_or(Errno::EINVAL)?;
    if (ram_base | ram_len) & (mmu::PAGE_SIZE - 1) != 0 {
        return Err(Errno::EINVAL);
    }
    // Kernel targets never map RAM without an explicit read-only executable `.text` range.
    if text.is_none()
        && cfg!(any(
            all(target_arch = "aarch64", target_os = "none"),
            all(
                target_arch = "x86_64",
                any(target_os = "none", target_os = "uefi")
            )
        ))
    {
        return Err(Errno::EINVAL);
    }
    let segments = KernelSegments::new(text, rodata)?;
    if !segments.within(ram_base, ram_end) {
        return Err(Errno::EINVAL);
    }
    segments
        .split(ram_base, ram_len, map)
        .map_err(|_| Errno::ENOMEM)
}

/// Identity-maps the kernel's RAM, with its code read-only and executable and
/// its constants read-only (Linux `map_kernel` and `mark_rodata_ro`).
///
/// `text` and `rodata` are the `(base, length)` of the code and of each range of
/// constants, as [`KernelSegments::new`] takes them. The window is split into
/// disjoint regions, because x86-64 rejects overlapping mappings with different
/// attributes. Kernel targets (`aarch64` and `x86-64`) require `text`.
pub fn map_ram_wx<A: mmu::PageTableAllocator>(
    pt: &mut mmu::PageTableBuilder<'_, A>,
    ram_base: usize,
    ram_len: usize,
    text: Option<(usize, usize)>,
    rodata: &[(usize, usize)],
) -> Result<(), Errno> {
    map_ram_wx_ops(
        ram_base,
        ram_len,
        text,
        rodata,
        |kind, base, len| match kind {
            WxKind::Ram => pt.identity_map_ram(base, len),
            WxKind::Text => pt.identity_map_text(base, len),
            WxKind::Rodata => pt.identity_map_rodata(base, len),
        },
    )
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
    bring_up_secondaries, broadcast_ipi_others, cpu_id, mpidr_affinity_key, online_cpu_count,
    online_cpu_mask, record_irq_on_current_cpu, record_tick_on_current_cpu, register_ipi_handler,
    secondary_entry_addr, send_ipi, set_current_task_id, set_secondary_vbar,
    smp_call_function_single, SmpReport, IPI_CALL_FUNC, IPI_RESCHEDULE, IPI_STOP, MAX_CPUS,
    ONLINE_CPU_COUNT, ONLINE_CPU_MASK, SECONDARY_STACK_SIZE,
};
pub use spinlock::{IrqSafeSpinLock, SpinLock};
pub use usermode::{
    enter_user_frame, enter_user_mode, enter_user_mode_with_spsr, exit_user_mode, set_user_ttbr0,
};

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
        map_ram_wx_ops(ram_base, ram_len, text, &[], |kind, base, len| {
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

    #[test]
    fn rodata_is_split_from_text_and_data() {
        let ram_base = 0x1000_0000;
        let ram_len = 0x0020_0000;
        let text = Some((ram_base + 0x2000, 0x3000));
        let record = |rodata: &[(usize, usize)]| {
            let mut ops = Vec::new();
            map_ram_wx_ops(ram_base, ram_len, text, rodata, |kind, base, len| {
                ops.push((kind, base, len));
                Ok(())
            })
            .map(|()| ops)
        };
        // Directly after the code, as the ARM64 image is linked.
        assert_eq!(
            record(&[(ram_base + 0x5000, 0x1800)]).unwrap(),
            vec![
                (WxKind::Ram, ram_base, 0x2000),
                (WxKind::Text, ram_base + 0x2000, 0x3000),
                (WxKind::Rodata, ram_base + 0x5000, 0x2000),
                (WxKind::Ram, ram_base + 0x7000, ram_len - 0x7000),
            ]
        );
        // Before the code, with writable memory in between.
        assert_eq!(
            record(&[(ram_base, 0x1000)]).unwrap(),
            vec![
                (WxKind::Rodata, ram_base, 0x1000),
                (WxKind::Ram, ram_base + 0x1000, 0x1000),
                (WxKind::Text, ram_base + 0x2000, 0x3000),
                (WxKind::Ram, ram_base + 0x5000, ram_len - 0x5000),
            ]
        );
        // Around the code and after the data, as x86-64 has it, in any order.
        assert_eq!(
            record(&[
                (ram_base + 0x9000, 0x2000),
                (ram_base + 0x1000, 0x1000),
                (ram_base + 0x5000, 0x1000),
            ])
            .unwrap(),
            vec![
                (WxKind::Ram, ram_base, 0x1000),
                (WxKind::Rodata, ram_base + 0x1000, 0x1000),
                (WxKind::Text, ram_base + 0x2000, 0x3000),
                (WxKind::Rodata, ram_base + 0x5000, 0x1000),
                (WxKind::Ram, ram_base + 0x6000, 0x3000),
                (WxKind::Rodata, ram_base + 0x9000, 0x2000),
                (WxKind::Ram, ram_base + 0xb000, ram_len - 0xb000),
            ]
        );
        // Sharing a page with the code or with each other, empty, outside RAM,
        // and too many.
        let page = |n: usize| (ram_base + 0x5000 + n * 0x1000, 0x1000);
        for bad in [
            &[(ram_base + 0x4800, 0x1000)][..],
            &[page(0), (ram_base + 0x5800, 0x1000)],
            &[(ram_base + 0x5000, 0)],
            &[(ram_base + ram_len, 0x1000)],
            &[page(0), page(1), page(2), page(3)],
        ] {
            assert_eq!(record(bad), Err(Errno::EINVAL), "{bad:x?}");
        }
    }

    #[test]
    fn split_clips_segments_to_the_window() {
        let segments =
            KernelSegments::new(Some((0x101f_e000, 0x4000)), &[(0x1020_2000, 0x1000)]).unwrap();
        let split = |base, len| {
            let mut ops = Vec::new();
            let done: Result<(), ()> = segments.split(base, len, |kind, base, len| {
                ops.push((kind, base, len));
                Ok(())
            });
            done.unwrap();
            ops
        };
        assert_eq!(
            split(0x1000_0000, 0x0020_0000),
            vec![
                (WxKind::Ram, 0x1000_0000, 0x001f_e000),
                (WxKind::Text, 0x101f_e000, 0x2000),
            ]
        );
        assert_eq!(
            split(0x1020_0000, 0x0020_0000),
            vec![
                (WxKind::Text, 0x1020_0000, 0x2000),
                (WxKind::Rodata, 0x1020_2000, 0x1000),
                (WxKind::Ram, 0x1020_3000, 0x001f_d000),
            ]
        );
        assert_eq!(
            split(0x1040_0000, 0x0020_0000),
            vec![(WxKind::Ram, 0x1040_0000, 0x0020_0000)]
        );
    }
}
