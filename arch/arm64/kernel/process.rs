//! Enter the first EL0 process with timer supervision and capture a stalled frame.

use crate::{board, paging::PmmPtAlloc, watchdog};
use rusnux_arch_aarch64::mmu::{PageTableBuilder, TranslationTable, VaBits};
use rusnux_arch_aarch64::{timer, usermode};
use rusnux_kernel_core::runtime::LoadedDynamicUserImage;
use rusnux_kernel_core::{log_info, log_warn};

/// # Safety
/// The caller must install the user image, stack, live root and syscall runtime, and
/// release all locks taken by the exception handlers before transferring control.
pub(super) unsafe fn run(loaded: &LoadedDynamicUserImage, root_pa: usize) -> (i32, u8, u64) {
    watchdog::begin_el0_watchdog(5);
    let vt = timer::virtual_timer_diag();
    let isp0 = board::interrupt_controller().read_ppi_pending();
    log_info!(
        "vt-pre",
        "ctl=0x{:x} tval=0x{:x} cval=0x{:x} cnt=0x{:x} isp0=0x{:x}",
        vt.ctl,
        vt.tval,
        vt.cval,
        vt.count,
        isp0
    );
    let rc = if (isp0 & (1u32 << timer::VIRTUAL_TIMER_PPI)) != 0 || (vt.ctl & (1 << 2)) != 0 {
        log_warn!(
            "el0-init",
            "skip EL0: PPI 27 stuck pending before eret (isp0=0x{:x} ctl=0x{:x})",
            isp0,
            vt.ctl
        );
        -4
    } else {
        // SAFETY: EL1 MMU is enabled, `RUNTIME` lock is dropped with `unwind_on_exit = true`,
        // `PPI 27` watchdog is armed & verified clear with EOI-before-unwind, and
        // `loaded.image.entry`/`loaded.image.stack_top` are mapped EL0-accessible outside MMIO/DDR.
        unsafe {
            usermode::enter_user_mode_with_spsr(
                loaded.image.entry,
                loaded.image.stack_top,
                0,
                usermode::SPSR_EL0T_IRQ_UNMASKED,
            )
        }
    };
    let abort_reason = watchdog::end_el0_watchdog();
    let cpacr_el1: u64;
    // SAFETY: Reading `cpacr_el1` at EL1 is side-effect-free.
    unsafe {
        core::arch::asm!("mrs {}, cpacr_el1", out(reg) cpacr_el1, options(nomem, nostack, preserves_flags));
    }

    if let Some(td) = watchdog::take_timer_storm_diag() {
        log_info!(
            "irq-d",
            "id={} ctl={:x}->{:x} isp0=0x{:x} rapid={} phys={} ppi={}",
            td.intid,
            td.ctl_pre,
            td.ctl_post,
            td.ispendr0,
            td.rapid_count,
            u8::from(td.switched_to_phys),
            watchdog::active_timer_ppi()
        );
        if td.rapid_count > 0 {
            log_info!(
                "irq-t",
                "tval=0x{:x} cval=0x{:x} cnt=0x{:x}",
                td.tval,
                td.cval,
                td.count
            );
        }
    }

    // Capture the stall before detaching the read-only backend.
    if abort_reason == watchdog::ABORT_TIMER_TIMEOUT || abort_reason == watchdog::ABORT_TIMER_STORM
    {
        if let Some(snap) = watchdog::take_el0_timeout_frame() {
            let rel =
                if snap.elr >= loaded.interp_base && snap.elr < loaded.interp_base + 0x2000_0000 {
                    snap.elr - loaded.interp_base
                } else if snap.elr >= loaded.exe_load_bias
                    && snap.elr < loaded.exe_load_bias + 0x2000_0000
                {
                    snap.elr - loaded.exe_load_bias
                } else {
                    0
                };
            log_info!(
                "stall",
                "elr=0x{:x} rel=0x{:x} spsr=0x{:x} sp0=0x{:x} esr=0x{:x} far=0x{:x}",
                snap.elr,
                rel,
                snap.spsr,
                snap.sp_el0,
                snap.esr,
                snap.far
            );
            log_info!(
                "stall-r",
                "x0=0x{:x} x1=0x{:x} x2=0x{:x} x3=0x{:x} x4=0x{:x} x5=0x{:x} x8=0x{:x}",
                snap.x[0],
                snap.x[1],
                snap.x[2],
                snap.x[3],
                snap.x[4],
                snap.x[5],
                snap.x[8]
            );
            log_info!(
                "stall-r2",
                "x6=0x{:x} x7=0x{:x} fp=0x{:x} lr=0x{:x} ticks={} cpacr=0x{:x}",
                snap.x[6],
                snap.x[7],
                snap.fp,
                snap.lr,
                watchdog::irq_tick_count(),
                cpacr_el1
            );
            // Safely inspect up to 4 instruction words at `elr` via software page-table walk.
            let mut insns = [0u32; 4];
            let mut valid = [false; 4];
            let mut dummy_alloc = PmmPtAlloc;
            // SAFETY: `root_pa` is the live, valid L1 table; `translate` is read-only.
            let pt = unsafe {
                PageTableBuilder::new(
                    root_pa as *mut TranslationTable,
                    VaBits::Bits39,
                    &mut dummy_alloc,
                )
            };
            for (i, slot) in insns.iter_mut().enumerate() {
                let va = (snap.elr & !3u64).wrapping_add((i as u64) * 4) as usize;
                if let Some(pa) = pt.translate(va) {
                    // SAFETY: `translate` returned a mapped, 4-byte-aligned NormalWb DDR PA.
                    *slot = unsafe { core::ptr::read_volatile(pa as *const u32) };
                    valid[i] = true;
                }
            }
            if valid[0] {
                log_info!(
                    "stall-i",
                    "w0={:08x} w1={:08x} w2={:08x} w3={:08x} v={}{}{}{}",
                    insns[0],
                    insns[1],
                    insns[2],
                    insns[3],
                    u8::from(valid[0]),
                    u8::from(valid[1]),
                    u8::from(valid[2]),
                    u8::from(valid[3])
                );
            } else {
                log_warn!("stall-i", "elr=0x{:x} unmapped in pt", snap.elr);
            }
        }
    }

    (rc, abort_reason, cpacr_el1)
}
