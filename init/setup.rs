//! ARM64 architecture hook wiring and exception vector handler registration.

use rusnux_arch::{exceptions, irq, memory, paging, process, traps, TrapFrame};
use rusnux_kernel_core::log::{self, LogLevel};
use rusnux_kernel_core::runtime::RUNTIME;
use rusnux_kernel_core::{kprintln, platform_ops, watchdog};
use rusnux_linux_compat::errno::Errno;

const _: () = assert!(
    memory::MAX_RAM_REGIONS == rusnux_kernel_core::mm::pmm::MAX_RAM_REGIONS
        && memory::MAX_RESERVED_REGIONS == rusnux_kernel_core::mm::pmm::MAX_RESERVED_REGIONS
);

const _: () = assert!(
    process::ABORT_NONE == watchdog::ABORT_NONE
        && process::ABORT_TIMER_TIMEOUT == watchdog::ABORT_TIMER_TIMEOUT
        && process::ABORT_TIMER_STORM == watchdog::ABORT_TIMER_STORM
        && process::ABORT_GUARD_UNAVAILABLE == watchdog::ABORT_GUARD_UNAVAILABLE
);

static TIMEOUT_FRAME_HOOKS: watchdog::TimeoutFrameHooks = watchdog::TimeoutFrameHooks {
    save: process::save_timeout_frame,
    clear: process::clear_timeout_frame,
};

static PAGING_HOOKS: paging::PagingHooks = paging::PagingHooks {
    alloc_frame: || rusnux_kernel_core::mm::pmm::PMM.lock().alloc_frame(),
    log_info: |tag, args| log::log_fmt(LogLevel::Info, tag, args),
    log_warn: |tag, args| log::log_fmt(LogLevel::Warn, tag, args),
    notify_mmu_enabled: platform_ops::notify_mmu_enabled,
    for_each_mmio: |f| platform_ops::for_each_mmio(f),
    for_each_non_cacheable: |f| platform_ops::for_each_non_cacheable(f),
};

static PROCESS_HOOKS: process::ProcessHooks = process::ProcessHooks {
    has_button_observer: || platform_ops::info().has_button_observer,
    probe_el0_timeout: || platform_ops::info().probe_el0_timeout,
    guards_live: watchdog::guards_live,
    progress: watchdog::progress,
    begin_el0_watchdog: watchdog::begin_el0_watchdog,
    end_el0_watchdog: watchdog::end_el0_watchdog,
    take_exit_status: || {
        RUNTIME
            .lock()
            .as_mut()
            .and_then(|rt| rt.exit_status.take())
    },
    log_info: |tag, args| log::log_fmt(LogLevel::Info, tag, args),
    log_warn: |tag, args| log::log_fmt(LogLevel::Warn, tag, args),
};

static TRAP_HOOKS: traps::TrapHooks = traps::TrapHooks {
    sole_runtime_owner: || platform_ops::info().sole_runtime_owner,
    route_child_faults: || platform_ops::info().route_child_faults,
    poll_console: platform_ops::poll_console,
    sync_fault: watchdog::sync_fault,
    child_fault: rusnux_kernel_core::child_fault,
    before_syscall: watchdog::before_syscall,
    progress: watchdog::progress,
    print: |args| kprintln!("{}", args),
    dispatch_svc,
};

fn dispatch_svc(frame: &mut TrapFrame, sole_owner: bool) -> isize {
    let nr = frame.svc_nr();
    let args = frame.svc_args();
    // When the boot CPU is the sole runtime owner, a contended lock here
    // would spin forever with IRQs masked inside the SVC.
    let mut guard = if sole_owner {
        RUNTIME.try_lock().expect("recursive SVC runtime lock")
    } else {
        RUNTIME.lock()
    };
    let Some(ref mut rt) = *guard else {
        return Errno::ENOSYS.as_isize();
    };
    // Defer the assembly unwind until both spinlocks have been released.
    let unwind = rt.unwind_on_exit;
    rt.unwind_on_exit = false;
    rt.current_user_sp = frame.user_stack_pointer() as u64;
    let r = match rusnux_kernel_core::el0_syscall(frame, rt) {
        Some(ret) => ret,
        None => {
            let dispatched = rusnux_linux_compat::dispatch::dispatch_syscall(rt, nr, args);
            frame.set_return_val(dispatched);
            dispatched
        }
    };
    rt.current_user_sp = 0;
    rt.unwind_on_exit = unwind;
    if let Some(status) = rt.exit_status {
        drop(guard);
        // SAFETY: The active EL0 process requested exit and all runtime locks are released.
        unsafe { rusnux_arch::usermode::exit_user_mode(status) };
    }
    if rt.trace_enabled() {
        rt.record_syscall_trace(nr, args, r);
    }
    drop(guard);
    r
}

/// Installs all ARM64 subsystem hooks, watchdog callbacks, and trap handlers.
pub(crate) fn install_arch_hooks() {
    memory::register_root_pt(&rusnux_kernel_core::ROOT_PT_PA);
    watchdog::register_timeout_frame_hooks(&TIMEOUT_FRAME_HOOKS);
    watchdog::install_irq_hooks();
    paging::register_hooks(&PAGING_HOOKS);
    process::register_hooks(&PROCESS_HOOKS);
    traps::register_hooks(&TRAP_HOOKS);

    exceptions::register_sync_handler(traps::on_sync_exception);
    exceptions::register_irq_handler(irq::on_irq);
    exceptions::register_fiq_handler(traps::on_fiq);
    exceptions::register_serror_handler(traps::on_serror_exception);
    exceptions::register_svc_handler(traps::on_svc);
}
