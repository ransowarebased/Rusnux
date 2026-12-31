#![no_std]
//! ARM64 exception handlers of the kernel (Linux `arch/arm64/kernel/traps.c`).

use rusnux_arch_aarch64::exceptions::{self, ExceptionSource, TrapFrame};
use rusnux_arch_aarch64::{irq, usermode};
use rusnux_kernel_core::{child_fault, do_syscall, kprintln, platform_ops, watchdog};

/// Installs the handlers behind the exception vectors.
pub fn trap_init() {
    watchdog::install_irq_hooks();
    exceptions::register_sync_handler(on_sync_exception);
    exceptions::register_irq_handler(irq::on_irq);
    exceptions::register_fiq_handler(on_fiq);
    exceptions::register_serror_handler(on_serror_exception);
    exceptions::register_svc_handler(on_svc);
}

/// Synchronous exception handler.
fn on_sync_exception(frame: &mut TrapFrame, src: ExceptionSource) {
    // An EL1 fault can interrupt a console or runtime lock holder. Never
    // attempt to log through it or unwind the interrupted kernel frame.
    if src != ExceptionSource::Lower64Sync || !usermode::is_user_mode_active() {
        panic!("fatal synchronous kernel exception");
    }
    kprintln!(
        "[EXC] SYNC {:?}: ec=0x{:02x} iss=0x{:06x} elr=0x{:016x} far=0x{:016x} spsr=0x{:x} sp0=0x{:016x}",
        src,
        frame.ec(),
        frame.iss(),
        frame.elr,
        frame.far,
        frame.spsr,
        frame.sp_el0
    );
    kprintln!(
        "[EXC] x0=0x{:x} x1=0x{:x} x2=0x{:x} x3=0x{:x} x4=0x{:x} x5=0x{:x} x8=0x{:x} lr=0x{:x}",
        frame.x[0],
        frame.x[1],
        frame.x[2],
        frame.x[3],
        frame.x[4],
        frame.x[5],
        frame.x[8],
        frame.x[30]
    );
    kprintln!(
        "[EXC] x6=0x{:x} x7=0x{:x} fp=0x{:x}",
        frame.x[6],
        frame.x[7],
        frame.x[29]
    );
    let platform = platform_ops::info();
    if platform.sole_runtime_owner {
        watchdog::sync_fault();
    } else if platform.route_child_faults && child_fault(frame) {
        return;
    }
    // SAFETY: The lower EL vector and active return frame were checked above.
    unsafe { usermode::exit_user_mode(-1) };
}

/// SError exception handler.
fn on_serror_exception(_: &mut TrapFrame, _: ExceptionSource) {
    panic!("fatal SError");
}

/// FIQ exception handler.
fn on_fiq(_: &mut TrapFrame, _: ExceptionSource) {
    panic!("unexpected FIQ");
}

/// Dispatches an EL0 `svc` to the shared syscall entry.
fn on_svc(frame: &mut TrapFrame) -> isize {
    let sole_owner = platform_ops::info().sole_runtime_owner;
    if !sole_owner {
        return do_syscall(frame, false);
    }
    let count = watchdog::before_syscall();
    let ret = do_syscall(frame, true);
    // A completed syscall counts as progress. Timer IRQs alone never do.
    watchdog::progress();
    if count & 0x0f == 0 {
        platform_ops::poll_console();
    }
    ret
}
