#![no_std]
//! ARM64 exception handlers bound to the kernel syscall runtime.

use rusnux_arch_aarch64::exceptions::{ExceptionSource, TrapFrame};
use rusnux_arch_aarch64::usermode;
use rusnux_kernel_core::runtime::RUNTIME;
use rusnux_kernel_core::{kprintln, platform_ops, watchdog};
use rusnux_linux_compat::dispatch::dispatch_syscall;

/// Synchronous exception handler registered with `exceptions::register_sync_handler`.
pub fn on_sync_exception(frame: &mut TrapFrame, src: ExceptionSource) {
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
    if platform_ops::info().sole_runtime_owner {
        watchdog::sync_fault();
    } else if platform_ops::info().route_child_faults && rusnux_kernel_core::child_fault(frame) {
        return;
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
    let nr = frame.svc_nr();
    let args = frame.svc_args();

    let sc_idx = platform_ops::info()
        .sole_runtime_owner
        .then(watchdog::before_syscall);

    let ret = {
        // When the boot CPU is the sole runtime owner, a contended lock here
        // would spin forever with IRQs masked inside the SVC.
        let mut guard = if sc_idx.is_some() {
            RUNTIME.try_lock().expect("recursive SVC runtime lock")
        } else {
            RUNTIME.lock()
        };
        let Some(ref mut rt) = *guard else {
            return rusnux_linux_compat::errno::Errno::ENOSYS.as_isize();
        };
        // Defer the assembly unwind until both spinlocks have been released.
        let unwind = rt.unwind_on_exit;
        rt.unwind_on_exit = false;
        let r = match rusnux_kernel_core::el0_syscall(frame, rt) {
            Some(ret) => ret,
            None => {
                let dispatched = dispatch_syscall(rt, nr, args);
                frame.set_return_val(dispatched);
                dispatched
            }
        };
        rt.unwind_on_exit = unwind;
        if let Some(status) = rt.exit_status {
            drop(guard);
            // SAFETY: The active EL0 process requested exit and all runtime locks are released.
            unsafe { usermode::exit_user_mode(status) };
        }
        if rt.trace_enabled() {
            rt.record_syscall_trace(nr, args, r);
        }
        drop(guard);
        r
    };

    if let Some(idx) = sc_idx {
        // A completed syscall counts as progress. Timer IRQs alone never do.
        watchdog::progress();
        if (idx & 0x0f) == 0 {
            platform_ops::poll_console();
        }
    }

    ret
}
