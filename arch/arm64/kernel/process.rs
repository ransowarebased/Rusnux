#![no_std]
//! Enter the first EL0 process with timer supervision and capture a stalled frame.

use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, Ordering};
use rusnux_arch_aarch64::exceptions::TrapFrame;
use rusnux_arch_aarch64::irq;
use rusnux_arch_aarch64::mmu::{
    PageFlags, PageTableAllocator, PageTableBuilder, TranslationTable, VaBits, PAGE_SIZE,
};
use rusnux_arch_aarch64::usermode;
use rusnux_arch_aarch64::{barrier, cacheflush, tlbflush};
use rusnux_arm64_mm::paging::PmmPtAlloc;

/// Minimal dynamic ELF launch geometry passed to [`run`].
#[derive(Clone, Copy, Debug)]
pub struct UserLaunchInfo {
    /// Entry point VA in EL0.
    pub entry: u64,
    /// Initial EL0 stack pointer.
    pub stack_top: u64,
    /// Base VA of the dynamic linker mapping.
    pub interp_base: u64,
    /// Base load bias of the main executable mapping.
    pub exe_load_bias: u64,
}

/// Watchdog, platform, logging, and runtime hooks registered by the kernel image.
pub struct ProcessHooks {
    /// Installs EL0 timeout-frame capture hooks into the watchdog subsystem.
    pub install_timeout_frame_hooks: fn(),
    /// Installs timer IRQ watchdog hooks.
    pub install_irq_hooks: fn(),
    /// Returns whether the platform monitors a hardware reset-button observer CPU.
    pub has_button_observer: fn() -> bool,
    /// Returns whether the platform runs the stuck-loop EL0 timeout probe.
    pub probe_el0_timeout: fn() -> bool,
    /// Returns whether all watchdog guard CPUs are live.
    pub guards_live: fn() -> bool,
    /// Signals forward progress to the watchdog supervisor.
    pub progress: fn(),
    /// Arms the EL0 watchdog timer for `timeout_ms` milliseconds.
    pub begin_el0_watchdog: fn(timeout_ms: u64) -> bool,
    /// Disarms the EL0 watchdog timer and returns its abort reason code.
    pub end_el0_watchdog: fn() -> u8,
    /// Takes the exit status recorded by the active syscall runtime, if any.
    pub take_exit_status: fn() -> Option<i32>,
    /// Logs an informational message.
    pub log_info: fn(&'static str, core::fmt::Arguments<'_>),
    /// Logs a warning message.
    pub log_warn: fn(&'static str, core::fmt::Arguments<'_>),
    /// Watchdog abort code meaning no abort occurred.
    pub abort_none: u8,
    /// Watchdog abort code for EL0 timer timeout.
    pub abort_timer_timeout: u8,
    /// Watchdog abort code for EL0 timer storm.
    pub abort_timer_storm: u8,
    /// Watchdog abort code when guard CPUs are unavailable.
    pub abort_guard_unavailable: u8,
}

static PROCESS_HOOKS: AtomicPtr<ProcessHooks> = AtomicPtr::new(core::ptr::null_mut());

/// Installs the immutable EL0 process hooks for the lifetime of the kernel.
pub fn register_hooks(hooks: &'static ProcessHooks) {
    PROCESS_HOOKS.store(core::ptr::from_ref(hooks).cast_mut(), Ordering::Release);
}

#[inline]
fn hooks() -> Option<&'static ProcessHooks> {
    let ptr = PROCESS_HOOKS.load(Ordering::Acquire);
    if ptr.is_null() {
        None
    } else {
        // SAFETY: `register_hooks` accepts only `'static` immutable hooks.
        Some(unsafe { &*ptr })
    }
}

/// Installs EL0 timeout-frame capture hooks via the registered kernel hook.
pub fn install_timeout_frame_hooks() {
    if let Some(h) = hooks() {
        (h.install_timeout_frame_hooks)();
    }
}

/// Exercise the live GIC, EL0 transition and SYS_EXIT before attaching any
/// filesystem. The test pages are reserved for this one-shot boot session.
///
/// # Safety
/// The allocator must supply fresh identity-mapped frames and the page
/// table must be active on this CPU, with the syscall runtime installed.
pub unsafe fn probe<A: PageTableAllocator>(
    pt: &mut PageTableBuilder<'_, A>,
    alloc: fn() -> Option<usize>,
    gic: rusnux_arch_aarch64::Gic,
    ppis: (u32, u32),
) -> Result<(), &'static str> {
    let h = hooks().ok_or("process hooks unavailable")?;
    (h.install_timeout_frame_hooks)();
    (h.install_irq_hooks)();
    const CODE: usize = 0x0011_0000_0000;
    const STACK: usize = CODE + PAGE_SIZE;
    const STATUS: i32 = 73;
    if (h.has_button_observer)() && !(h.guards_live)() {
        return Err("reset or button CPU stopped");
    }
    (h.progress)();
    let ok = irq::probe(gic, ppis);
    (h.log_info)(
        "recovery",
        format_args!(
            "virtual PPI={} ticks={} verified={}",
            ppis.0,
            irq::irq_tick_count(),
            ok
        ),
    );
    if !ok {
        return Err("timer IRQ delivery failed");
    }
    if pt.translate(CODE).is_some() || pt.translate(STACK).is_some() {
        return Err("probe VA occupied");
    }
    let code = alloc().ok_or("probe code allocation")?;
    let stack = alloc().ok_or("probe stack allocation")?;
    // mov x8, #93 (exit), svc #0, brk #0. QEMU also tests a stuck EL0 with b .
    let stub = [0xd280_0ba8u32, 0xd400_0001, 0xd420_0000, 0x1400_0000];
    // SAFETY: Both boot allocators supply fresh identity-mapped frames.
    unsafe {
        core::ptr::write_bytes(code as *mut u8, 0, PAGE_SIZE);
        core::ptr::write_bytes(stack as *mut u8, 0, PAGE_SIZE);
        core::ptr::copy_nonoverlapping(stub.as_ptr(), code as *mut u32, stub.len());
    }
    cacheflush::clean_dcache_range(code, PAGE_SIZE);
    pt.map_page(CODE, code, PageFlags::user_rx())
        .map_err(|_| "probe code mapping")?;
    pt.map_page(STACK, stack, PageFlags::user_rw())
        .map_err(|_| "probe stack mapping")?;
    barrier::dsb_ish();
    tlbflush::tlbi_vmalle1is();
    cacheflush::icache_inv_all();
    let enter = |entry: usize| {
        if !(h.begin_el0_watchdog)(400) {
            return Err("probe timer arm failed");
        }
        // SAFETY: Fresh RX code and RW stack above, live EL1 root, no locks held.
        let rc = unsafe {
            usermode::enter_user_mode_with_spsr(
                entry as u64,
                (STACK + PAGE_SIZE) as u64,
                STATUS as u64,
                usermode::SPSR_EL0T_IRQ_UNMASKED,
            )
        };
        Ok((rc, (h.end_el0_watchdog)()))
    };
    let result = enter(CODE)?;
    let status = (h.take_exit_status)();
    if result != (STATUS, h.abort_none) || status != Some(STATUS) {
        return Err("EL0 exit probe failed");
    }
    (h.log_info)("recovery", format_args!("EL0 SYS_EXIT verified"));
    if (h.probe_el0_timeout)() {
        if enter(CODE + 12)? != (-3, h.abort_timer_timeout) || irq::irq_tick_count() < 2 {
            return Err("EL0 timeout failed");
        }
        (h.log_info)("recovery", format_args!("EL0 timeout verified"));
    }
    Ok(())
}

/// # Safety
/// The caller must install the user image, stack, live root and syscall runtime, and
/// release all locks taken by the exception handlers before transferring control.
pub unsafe fn run(loaded: UserLaunchInfo, root_pa: usize) -> (i32, u8, u64) {
    let Some(h) = hooks() else {
        return (-4, 0, 0);
    };
    (h.install_timeout_frame_hooks)();
    // No console I/O between the final timer check and eret. A slow USB
    // transfer can otherwise consume the whole first timer interval.
    (h.progress)();
    if !(h.guards_live)() || !(h.begin_el0_watchdog)(5000) {
        (h.log_warn)(
            "el0-init",
            format_args!("skipped: reset CPU, buttons or timer unavailable"),
        );
        return (-4, h.abort_guard_unavailable, 0);
    }
    let rc = {
        // SAFETY: EL1 MMU is enabled, `RUNTIME` lock is dropped with `unwind_on_exit = true`,
        // virtual timer PPI watchdog is armed & verified clear with EOI-before-unwind, and
        // `loaded.entry`/`loaded.stack_top` are mapped EL0-accessible outside MMIO/DDR.
        unsafe {
            usermode::enter_user_mode_with_spsr(
                loaded.entry,
                loaded.stack_top,
                0,
                usermode::SPSR_EL0T_IRQ_UNMASKED,
            )
        }
    };
    let abort_reason = (h.end_el0_watchdog)();
    (h.progress)();
    let cpacr_el1: u64;
    // SAFETY: Reading `cpacr_el1` at EL1 is side-effect-free.
    unsafe {
        core::arch::asm!("mrs {}, cpacr_el1", out(reg) cpacr_el1, options(nomem, nostack, preserves_flags));
    }

    if let Some(td) = irq::take_timer_storm_diag() {
        (h.log_info)(
            "irq-d",
            format_args!(
                "id={} ctl={:x}->{:x} isp0=0x{:x} rapid={}",
                td.intid, td.ctl_pre, td.ctl_post, td.ispendr0, td.rapid_count
            ),
        );
        if td.rapid_count > 0 {
            (h.log_info)(
                "irq-t",
                format_args!(
                    "tval=0x{:x} cval=0x{:x} cnt=0x{:x}",
                    td.tval, td.cval, td.count
                ),
            );
        }
    }

    // Capture the stall before detaching the read-only backend.
    if abort_reason == h.abort_timer_timeout || abort_reason == h.abort_timer_storm {
        if let Some(snap) = take_el0_timeout_frame() {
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
            (h.log_info)(
                "stall",
                format_args!(
                    "elr=0x{:x} rel=0x{:x} spsr=0x{:x} sp0=0x{:x} esr=0x{:x} far=0x{:x}",
                    snap.elr, rel, snap.spsr, snap.sp_el0, snap.esr, snap.far
                ),
            );
            (h.log_info)(
                "stall-r",
                format_args!(
                    "x0=0x{:x} x1=0x{:x} x2=0x{:x} x3=0x{:x} x4=0x{:x} x5=0x{:x} x8=0x{:x}",
                    snap.x[0], snap.x[1], snap.x[2], snap.x[3], snap.x[4], snap.x[5], snap.x[8]
                ),
            );
            (h.log_info)(
                "stall-r2",
                format_args!(
                    "x6=0x{:x} x7=0x{:x} fp=0x{:x} lr=0x{:x} ticks={} cpacr=0x{:x}",
                    snap.x[6],
                    snap.x[7],
                    snap.fp,
                    snap.lr,
                    irq::irq_tick_count(),
                    cpacr_el1
                ),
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
                (h.log_info)(
                    "stall-i",
                    format_args!(
                        "w0={:08x} w1={:08x} w2={:08x} w3={:08x} v={}{}{}{}",
                        insns[0],
                        insns[1],
                        insns[2],
                        insns[3],
                        u8::from(valid[0]),
                        u8::from(valid[1]),
                        u8::from(valid[2]),
                        u8::from(valid[3])
                    ),
                );
            } else {
                (h.log_warn)(
                    "stall-i",
                    format_args!("elr=0x{:x} unmapped in pt", snap.elr),
                );
            }
        }
    }

    (rc, abort_reason, cpacr_el1)
}

/// Enter PID 1 with IRQ delivery matching the configured timer route.
///
/// # Safety
/// The executable and stack must be mapped in the active EL0 address space.
/// The caller must release all runtime and scheduler locks before entry.
pub unsafe fn enter_init(entry: u64, stack_top: u64, preempt_enabled: bool) -> i32 {
    let entry_spsr = if preempt_enabled {
        usermode::SPSR_EL0T_IRQ_UNMASKED
    } else {
        usermode::SPSR_EL0T_MASKED
    };

    // SAFETY: The caller installed the initial EL0 context and released the locks.
    unsafe { usermode::enter_user_mode_with_spsr(entry, stack_top, 0, entry_spsr) }
}

/// Lock-free snapshot of an EL0 trap frame captured on watchdog timeout or storm abort.
#[derive(Clone, Copy, Debug)]
struct El0FaultSnapshot {
    pub elr: u64,
    pub far: u64,
    pub esr: u64,
    pub spsr: u64,
    pub sp_el0: u64,
    pub x: [u64; 9], // x0..x8
    pub fp: u64,     // x29
    pub lr: u64,     // x30
}

// Lock-free atomic slots for capturing the preempted EL0 TrapFrame inside `on_irq`.
// Indices: 0=elr, 1=far, 2=esr, 3=spsr, 4=sp_el0, 5..14=x0..x8, 14=fp, 15=lr.
static TIMEOUT_FRAME_VALID: AtomicBool = AtomicBool::new(false);
static TIMEOUT_FRAME_REGS: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];

/// Saves a lock-free snapshot of the preempted EL0 trap frame on watchdog abort.
pub fn save_timeout_frame(frame: &TrapFrame) {
    TIMEOUT_FRAME_REGS[0].store(frame.elr, Ordering::Relaxed);
    TIMEOUT_FRAME_REGS[1].store(frame.far, Ordering::Relaxed);
    TIMEOUT_FRAME_REGS[2].store(frame.esr, Ordering::Relaxed);
    TIMEOUT_FRAME_REGS[3].store(frame.spsr, Ordering::Relaxed);
    TIMEOUT_FRAME_REGS[4].store(frame.sp_el0, Ordering::Relaxed);
    for i in 0..9 {
        TIMEOUT_FRAME_REGS[5 + i].store(frame.x[i], Ordering::Relaxed);
    }
    TIMEOUT_FRAME_REGS[14].store(frame.x[29], Ordering::Relaxed);
    TIMEOUT_FRAME_REGS[15].store(frame.x[30], Ordering::Relaxed);
    TIMEOUT_FRAME_VALID.store(true, Ordering::Release);
}

fn take_el0_timeout_frame() -> Option<El0FaultSnapshot> {
    if !TIMEOUT_FRAME_VALID.swap(false, Ordering::AcqRel) {
        return None;
    }
    let mut x = [0u64; 9];
    for (i, slot) in x.iter_mut().enumerate() {
        *slot = TIMEOUT_FRAME_REGS[5 + i].load(Ordering::Relaxed);
    }
    Some(El0FaultSnapshot {
        elr: TIMEOUT_FRAME_REGS[0].load(Ordering::Relaxed),
        far: TIMEOUT_FRAME_REGS[1].load(Ordering::Relaxed),
        esr: TIMEOUT_FRAME_REGS[2].load(Ordering::Relaxed),
        spsr: TIMEOUT_FRAME_REGS[3].load(Ordering::Relaxed),
        sp_el0: TIMEOUT_FRAME_REGS[4].load(Ordering::Relaxed),
        x,
        fp: TIMEOUT_FRAME_REGS[14].load(Ordering::Relaxed),
        lr: TIMEOUT_FRAME_REGS[15].load(Ordering::Relaxed),
    })
}

/// Clears any previously saved EL0 timeout trap frame.
pub fn clear_timeout_frame() {
    TIMEOUT_FRAME_VALID.store(false, Ordering::Release);
}
