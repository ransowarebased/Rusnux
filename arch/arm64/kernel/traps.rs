#![no_std]
//! ARM64 exception handlers bound to the kernel syscall runtime via hooks.

use core::sync::atomic::{AtomicPtr, Ordering};
use rusnux_arch_aarch64::exceptions::{ExceptionSource, TrapFrame};
use rusnux_arch_aarch64::usermode;

/// Fallback return value (`-ENOSYS`) when no SVC dispatch hook is registered.
const ENOSYS_ISIZE: isize = -38;

/// Platform, logging, watchdog, and syscall hooks registered by the kernel image.
pub struct TrapHooks {
    /// Returns whether the boot CPU is the sole owner of the syscall runtime.
    pub sole_runtime_owner: fn() -> bool,
    /// Returns whether recoverable EL0 faults route to the child runner.
    pub route_child_faults: fn() -> bool,
    /// Services the early console transport.
    pub poll_console: fn(),
    /// Records a synchronous fault with the watchdog subsystem.
    pub sync_fault: fn(),
    /// Attempts to handle a recoverable EL0 child fault.
    pub child_fault: fn(&mut TrapFrame) -> bool,
    /// Records syscall entry with the watchdog and returns the syscall counter.
    pub before_syscall: fn() -> usize,
    /// Signals forward progress to the watchdog supervisor.
    pub progress: fn(),
    /// Prints a formatted diagnostic line for lower-EL exceptions.
    pub print: fn(core::fmt::Arguments<'_>),
    /// Dispatches an EL0 SVC using the kernel syscall runtime.
    pub dispatch_svc: fn(&mut TrapFrame, sole_owner: bool) -> isize,
}

static TRAP_HOOKS: AtomicPtr<TrapHooks> = AtomicPtr::new(core::ptr::null_mut());

/// Installs the immutable ARM64 trap hooks for the lifetime of the kernel.
pub fn register_hooks(hooks: &'static TrapHooks) {
    TRAP_HOOKS.store(core::ptr::from_ref(hooks).cast_mut(), Ordering::Release);
}

#[inline]
fn hooks() -> Option<&'static TrapHooks> {
    let ptr = TRAP_HOOKS.load(Ordering::Acquire);
    if ptr.is_null() {
        None
    } else {
        // SAFETY: `register_hooks` accepts only `'static` immutable hooks.
        Some(unsafe { &*ptr })
    }
}

/// Synchronous exception handler registered with `exceptions::register_sync_handler`.
pub fn on_sync_exception(frame: &mut TrapFrame, src: ExceptionSource) {
    // An EL1 fault can interrupt a console or runtime lock holder. Never
    // attempt to log through it or unwind the interrupted kernel frame.
    if src != ExceptionSource::Lower64Sync || !usermode::is_user_mode_active() {
        panic!("fatal synchronous kernel exception");
    }
    if let Some(h) = hooks() {
        (h.print)(format_args!(
            "[EXC] SYNC {:?}: ec=0x{:02x} iss=0x{:06x} elr=0x{:016x} far=0x{:016x} spsr=0x{:x} sp0=0x{:016x}",
            src,
            frame.ec(),
            frame.iss(),
            frame.elr,
            frame.far,
            frame.spsr,
            frame.sp_el0
        ));
        (h.print)(format_args!(
            "[EXC] x0=0x{:x} x1=0x{:x} x2=0x{:x} x3=0x{:x} x4=0x{:x} x5=0x{:x} x8=0x{:x} lr=0x{:x}",
            frame.x[0],
            frame.x[1],
            frame.x[2],
            frame.x[3],
            frame.x[4],
            frame.x[5],
            frame.x[8],
            frame.x[30]
        ));
        (h.print)(format_args!(
            "[EXC] x6=0x{:x} x7=0x{:x} fp=0x{:x}",
            frame.x[6], frame.x[7], frame.x[29]
        ));
        if (h.sole_runtime_owner)() {
            (h.sync_fault)();
        } else if (h.route_child_faults)() && (h.child_fault)(frame) {
            return;
        }
    }
    // SAFETY: The lower EL vector and active return frame were checked above.
    unsafe { usermode::exit_user_mode(-1) };
}

/// SError exception handler registered with `exceptions::register_serror_handler`.
pub fn on_serror_exception(_: &mut TrapFrame, _: ExceptionSource) {
    panic!("fatal SError");
}

/// FIQ exception handler registered with `exceptions::register_fiq_handler`.
pub fn on_fiq(_: &mut TrapFrame, _: ExceptionSource) {
    panic!("unexpected FIQ");
}

/// SVC dispatch handler registered with `exceptions::register_svc_handler`.
pub fn on_svc(frame: &mut TrapFrame) -> isize {
    let Some(h) = hooks() else {
        return ENOSYS_ISIZE;
    };
    let sc_idx = (h.sole_runtime_owner)().then(h.before_syscall);
    let ret = (h.dispatch_svc)(frame, sc_idx.is_some());
    if let Some(idx) = sc_idx {
        // A completed syscall counts as progress. Timer IRQs alone never do.
        (h.progress)();
        if (idx & 0x0f) == 0 {
            (h.poll_console)();
        }
    }
    ret
}
