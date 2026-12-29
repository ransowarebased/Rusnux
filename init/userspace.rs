//! Concurrent preemptive EL0 process runner on the boot CPU.
//!
//! Manages up to [`MAX_TASKS`] EL0 tasks with full 816-byte [`TrapFrame`]
//! switching, per-task `Space` (`TTBR0_EL1`), `TPIDR_EL0`, POSIX signal state,
//! blocking wait queues (`futex`, `epoll`, `poll`, `sleep`, `wait4`, `pipe`,
//! `binder`), preemptive timer ticks, and async signal delivery / `rt_sigreturn`.

use crate::{initramfs::RamFs, user_mm::Space, watchdog, RUNTIME};
use alloc::{boxed::Box, string::String, vec::Vec};
use core::sync::atomic::{AtomicUsize, Ordering};
use rusnux_arch_aarch64::mmu::PAGE_SIZE;
use rusnux_arch_aarch64::{exceptions::TrapFrame, sysregs, timer, usermode, IrqSafeSpinLock};
use rusnux_kernel_core::runtime::{
    self, binder_unregister_pid_all, KernelSyscallRuntime, ParentState, TaskState, WaitReason,
    WaitRequest,
};
use rusnux_kernel_core::task;
use rusnux_kernel_core::vfs::{procfs, TmpFs};
use rusnux_kernel_core::{log_info, log_warn};
use rusnux_linux_compat::{errno::Errno, syscall_nr::*};

const MAX_TASKS: usize = 16;
const MAX_SHEBANG_DEPTH: usize = 4;
const DEFAULT_TIMESLICE_TICKS: u32 = 2;
const WNOHANG: i32 = 1;
const SIGKILL: i32 = 9;
const SIGSEGV: i32 = 11;
const SIGFRAME_MAGIC: u64 = 0x5255_534E_5853_4947;
const USER_VA_LIMIT: usize = 1usize << 39;

// Linux AArch64 clone(2) flags.
const CSIGNAL_MASK: usize = 0xff;
const CLONE_VM: usize = 0x0000_0100;
const CLONE_FS: usize = 0x0000_0200;
const CLONE_FILES: usize = 0x0000_0400;
const CLONE_SIGHAND: usize = 0x0000_0800;
const CLONE_VFORK: usize = 0x0000_4000;
const CLONE_THREAD: usize = 0x0001_0000;
const CLONE_SETTLS: usize = 0x0008_0000;
const CLONE_PARENT_SETTID: usize = 0x0010_0000;
const CLONE_CHILD_CLEARTID: usize = 0x0020_0000;
const CLONE_CHILD_SETTID: usize = 0x0100_0000;

/// Saved EL0 signal trampoline frame pushed onto `SP_EL0` before invoking a handler.
#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct SigFrame {
    magic: u64,
    frame: TrapFrame,
    tls: u64,
    prev_mask: u64,
}

struct UserTask {
    pid: u64,
    tid: u64,
    ppid: u64,
    sched_id: u64,
    frame: TrapFrame,
    tls: u64,
    /// `None` for the active task (owned by `Runner::active_mem`) or a `vfork` parent
    /// whose `Space` is temporarily lent to its child.
    memory: Option<Space>,
    /// `None` for the active task (owned by `KernelSyscallRuntime`).
    runtime: Option<ParentState>,
    /// Parent PID awaiting this `vfork()` child's `execve`/`_exit`.
    vfork_parent_pid: Option<u64>,
    state: TaskState,
    wait_reason: WaitReason,
    wakeup_deadline_ns: Option<u64>,
    blocked_orig_x0: u64,
    blocked_orig_elr: u64,
    blocked_initial_ret: isize,
    pending_kill: bool,
    vfork_waiting: bool,
    woke_by_timeout: bool,
    woke_by_signal: bool,
}

enum ExecBytes<'a> {
    Static(&'a [u8]),
    Owned(Vec<u8>),
}

impl ExecBytes<'_> {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Static(b) => b,
            Self::Owned(v) => v.as_slice(),
        }
    }
}

struct Runner {
    fs: RamFs,
    tasks: Vec<UserTask>,
    active_idx: usize,
    active_mem: Space,
    spare: Vec<Space>,
    trace: bool,
    preempt_enabled: bool,
}

static RUNNER: IrqSafeSpinLock<Option<Runner>> = IrqSafeSpinLock::new(None);
/// Lock-free count of `Ready` tasks other than the currently executing task.
static READY_OTHER_COUNT: AtomicUsize = AtomicUsize::new(0);

fn empty_trap_frame() -> TrapFrame {
    TrapFrame {
        x: [0; 31],
        sp_el0: 0,
        elr: 0,
        spsr: usermode::SPSR_EL0T_MASKED,
        esr: 0,
        far: 0,
        q: [0; 32],
        fpcr: 0,
        fpsr: 0,
    }
}

fn write_user_sigframe(sp: u64, sf: &SigFrame) -> bool {
    let addr = sp as usize;
    let len = core::mem::size_of::<SigFrame>();
    let Some(end) = addr.checked_add(len) else {
        return false;
    };
    if addr == 0 || end > USER_VA_LIMIT || (addr & 0xf) != 0 {
        return false;
    }
    let mut page = addr & !(PAGE_SIZE - 1);
    while page < end {
        if !sysregs::at_s1e0w_ok(page) {
            return false;
        }
        match page.checked_add(PAGE_SIZE) {
            Some(next) => page = next,
            None => return false,
        }
    }
    // SAFETY: Every 4 KiB page spanned by `[addr, end)` passed `AT S1E0W` and `addr` is 16-byte aligned.
    unsafe { core::ptr::write(addr as *mut SigFrame, *sf) };
    true
}

fn read_user_sigframe(sp: u64) -> Result<SigFrame, Errno> {
    let addr = sp as usize;
    let len = core::mem::size_of::<SigFrame>();
    let end = addr.checked_add(len).ok_or(Errno::EFAULT)?;
    if addr == 0 || end > USER_VA_LIMIT || (addr & 0xf) != 0 {
        return Err(Errno::EINVAL);
    }
    let mut page = addr & !(PAGE_SIZE - 1);
    while page < end {
        if !sysregs::at_s1e0r_ok(page) {
            return Err(Errno::EFAULT);
        }
        match page.checked_add(PAGE_SIZE) {
            Some(next) => page = next,
            None => return Err(Errno::EFAULT),
        }
    }
    // SAFETY: Every 4 KiB page spanned by `[addr, end)` passed `AT S1E0R` and `addr` is 16-byte aligned.
    Ok(unsafe { core::ptr::read(addr as *const SigFrame) })
}

fn wake_reason_matches(waiter: WaitReason, target: WaitReason) -> bool {
    match (waiter, target) {
        (
            WaitReason::Futex {
                key: wk,
                bitset: wb,
            },
            WaitReason::Futex {
                key: tk,
                bitset: tb,
            },
        ) => wk == tk && (wb & tb) != 0,
        (WaitReason::Binder { instance_id: wi }, WaitReason::Binder { instance_id: ti }) => {
            wi == ti
        }
        (
            WaitReason::Pipe {
                id: wid,
                write: wwrite,
            },
            WaitReason::Pipe {
                id: tid,
                write: twrite,
            },
        ) => wid == tid && wwrite == twrite,
        (
            WaitReason::WaitChild { target_pid: wt },
            WaitReason::WaitChild { target_pid: child },
        ) => wt <= 0 || wt == child,
        (WaitReason::Epoll { epfd: we }, WaitReason::Epoll { epfd: te }) => we == te,
        (WaitReason::Poll, WaitReason::Poll) | (WaitReason::Sleep, WaitReason::Sleep) => true,
        _ => false,
    }
}

fn wake_hook(reason: WaitReason, limit: usize) -> usize {
    let Some(mut lock) = RUNNER.try_lock() else {
        return 0;
    };
    let Some(runner) = lock.as_mut() else {
        return 0;
    };
    let max = if limit == 0 { usize::MAX } else { limit };
    let mut woken = 0usize;
    let active = runner.active_idx;
    for (idx, t) in runner.tasks.iter_mut().enumerate() {
        if woken >= max {
            break;
        }
        if idx == active || t.vfork_waiting {
            continue;
        }
        if matches!(t.state, TaskState::Blocked | TaskState::Sleeping)
            && wake_reason_matches(t.wait_reason, reason)
        {
            t.state = TaskState::Ready;
            t.wait_reason = WaitReason::None;
            t.wakeup_deadline_ns = None;
            woken += 1;
        }
    }
    if woken > 0 {
        runner.update_ready_count();
    }
    woken
}

fn wake_tid_hook(tid: u64) -> bool {
    let Some(mut lock) = RUNNER.try_lock() else {
        return false;
    };
    let Some(runner) = lock.as_mut() else {
        return false;
    };
    let active = runner.active_idx;
    for (idx, t) in runner.tasks.iter_mut().enumerate() {
        if idx == active || t.vfork_waiting {
            continue;
        }
        if t.tid == tid && matches!(t.state, TaskState::Blocked | TaskState::Sleeping) {
            t.state = TaskState::Ready;
            t.wait_reason = WaitReason::None;
            t.wakeup_deadline_ns = None;
            runner.update_ready_count();
            return true;
        }
    }
    false
}

fn runnable_hook(_current: u64) -> bool {
    READY_OTHER_COUNT.load(Ordering::Acquire) > 0
}

pub(super) fn start(
    fs: RamFs,
    trace: bool,
    preempt_gic: Option<watchdog::Gic>,
    timer_ppis: Option<(u32, u32)>,
) -> Result<i32, Errno> {
    let path = "/bin/sh";
    let bytes = fs.executable(path).ok_or(Errno::ENOENT)?;
    let mut memory = Space::allocate()?;
    let loaded = memory.load(
        bytes,
        path,
        &[path, "-i"],
        &["PATH=/bin", "HOME=/", "TERM=dumb", "PS1=rusnux# "],
    )?;
    let mut vfs = runtime::init_vfs_mounts();
    vfs.mount("/", Box::new(fs.clone()))
        .map_err(|_| Errno::EINVAL)?;
    let _ = vfs.mount("/tmp", Box::new(TmpFs::new()));
    let _ = vfs.mount("/var", Box::new(TmpFs::with_root_mode(0o755)));
    let _ = vfs.mount("/run", Box::new(TmpFs::with_root_mode(0o755)));

    let sched_id = {
        let mut lock = RUNTIME.lock();
        let rt = lock.as_mut().ok_or(Errno::EIO)?;
        rt.attach_vfs(vfs);
        rt.unwind_on_exit = true;
        memory.install(rt, path, &loaded);
        memory.activate()?;
        rt.scheduler.set_timeslice(DEFAULT_TIMESLICE_TICKS);
        let id = rt
            .scheduler
            .spawn(path, loaded.image.entry as usize, loaded.image.stack_top as usize);
        let _ = rt.scheduler.pick_next();
        id
    };

    task::register_wake_hook(wake_hook);
    task::register_wake_tid_hook(wake_tid_hook);
    task::register_runnable_hook(runnable_hook);

    procfs::publish_process(1, 0, &[path, "-i"]);

    let preempt_enabled = match (preempt_gic, timer_ppis) {
        (Some(gic), Some(ppis)) => {
            watchdog::init_preempt_route(gic, ppis)
                && watchdog::begin_el0_preempt(watchdog::DEFAULT_PREEMPT_TICK_MS)
        }
        _ => false,
    };

    let init_task = UserTask {
        pid: 1,
        tid: 1,
        ppid: 0,
        sched_id,
        frame: empty_trap_frame(),
        tls: 0,
        memory: None,
        runtime: None,
        vfork_parent_pid: None,
        state: TaskState::Running,
        wait_reason: WaitReason::None,
        wakeup_deadline_ns: None,
        blocked_orig_x0: 0,
        blocked_orig_elr: 0,
        blocked_initial_ret: 0,
        pending_kill: false,
        vfork_waiting: false,
        woke_by_timeout: false,
        woke_by_signal: false,
    };

    READY_OTHER_COUNT.store(0, Ordering::Release);
    let mut tasks = Vec::with_capacity(MAX_TASKS);
    tasks.push(init_task);
    *RUNNER.lock() = Some(Runner {
        fs,
        tasks,
        active_idx: 0,
        active_mem: memory,
        spare: Vec::new(),
        trace,
        preempt_enabled,
    });

    let entry_spsr = if preempt_enabled {
        usermode::SPSR_EL0T_IRQ_UNMASKED
    } else {
        usermode::SPSR_EL0T_MASKED
    };
    log_info!(
        "init",
        "exec {} -i ({} bytes, EL0, preempt={})",
        path,
        bytes.len(),
        preempt_enabled
    );
    // SAFETY: The active address space contains a valid static executable and initial stack.
    let rc = unsafe {
        usermode::enter_user_mode_with_spsr(
            loaded.image.entry,
            loaded.image.stack_top,
            0,
            entry_spsr,
        )
    };
    if preempt_enabled {
        watchdog::end_el0_preempt();
    }
    procfs::remove_process(1);
    *RUNNER.lock() = None;
    READY_OTHER_COUNT.store(0, Ordering::Release);
    Ok(rc)
}

fn parse_shebang(bytes: &[u8]) -> Result<Option<(String, Option<String>)>, Errno> {
    if !bytes.starts_with(b"#!") {
        return Ok(None);
    }
    let rest = &bytes[2..bytes.len().min(258)];
    let line_end = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
    let mut line = &rest[..line_end];
    while let Some(&b) = line.last() {
        if matches!(b, b'\r' | b' ' | b'\t') {
            line = &line[..line.len() - 1];
        } else {
            break;
        }
    }
    while let Some(&b) = line.first() {
        if matches!(b, b' ' | b'\t') {
            line = &line[1..];
        } else {
            break;
        }
    }
    if line.is_empty() {
        return Err(Errno::ENOEXEC);
    }
    let s = core::str::from_utf8(line).map_err(|_| Errno::ENOEXEC)?;
    let (interp, opt) = match s.find([' ', '\t']) {
        Some(idx) => {
            let arg = s[idx..].trim_start_matches([' ', '\t']);
            (&s[..idx], (!arg.is_empty()).then(|| String::from(arg)))
        }
        None => (s, None),
    };
    Ok(Some((String::from(interp), opt)))
}

fn is_ignored_default_signal(sig: i32) -> bool {
    // Include stop signals (19..=22) since our runner has no job-control stop state
    // (otherwise `killall5` calling `kill(-1, SIGSTOP)` would exit 128+19 = 147).
    matches!(sig, 17 | 18 | 19 | 20 | 21 | 22 | 23 | 28)
}

fn read_executable<'a>(
    fs: &'a RamFs,
    rt: &KernelSyscallRuntime,
    path: &str,
) -> Result<ExecBytes<'a>, Errno> {
    if let Some(bytes) = fs.executable(path) {
        return Ok(ExecBytes::Static(bytes));
    }
    rt.vfs_read_executable(path).map(ExecBytes::Owned)
}

fn apply_wakeup_result(task: &mut UserTask, frame: &mut TrapFrame) {
    let reason = task.wait_reason;
    let timed_out = task.woke_by_timeout;
    let signaled = task.woke_by_signal;
    task.wait_reason = WaitReason::None;
    task.wakeup_deadline_ns = None;
    task.woke_by_timeout = false;
    task.woke_by_signal = false;

    match reason {
        WaitReason::None => {}
        WaitReason::Sleep => {
            if signaled {
                frame.set_return_val(Errno::EINTR.as_isize());
            } else {
                frame.set_return_val(0);
            }
        }
        WaitReason::Futex { .. } => {
            if signaled {
                frame.set_return_val(Errno::EINTR.as_isize());
            } else if timed_out {
                frame.set_return_val(Errno::ETIMEDOUT.as_isize());
            } else {
                frame.set_return_val(0);
            }
        }
        WaitReason::Epoll { .. } | WaitReason::Poll => {
            if signaled {
                frame.set_return_val(Errno::EINTR.as_isize());
            } else if timed_out {
                frame.set_return_val(0);
            } else {
                frame.elr = task.blocked_orig_elr.wrapping_sub(4);
                frame.x[0] = task.blocked_orig_x0;
            }
        }
        WaitReason::WaitChild { .. } | WaitReason::Pipe { .. } => {
            if signaled {
                frame.set_return_val(Errno::EINTR.as_isize());
            } else {
                frame.elr = task.blocked_orig_elr.wrapping_sub(4);
                frame.x[0] = task.blocked_orig_x0;
            }
        }
        WaitReason::Binder { .. } => {
            if signaled {
                frame.set_return_val(Errno::EINTR.as_isize());
            } else {
                frame.set_return_val(task.blocked_initial_ret);
            }
        }
    }
}

impl Runner {
    fn spare(&mut self) -> Result<Space, Errno> {
        self.spare.pop().map_or_else(Space::allocate, Ok)
    }

    fn update_ready_count(&self) {
        let mut count = 0usize;
        for (idx, t) in self.tasks.iter().enumerate() {
            if idx != self.active_idx && t.state == TaskState::Ready {
                count += 1;
            }
        }
        READY_OTHER_COUNT.store(count, Ordering::Release);
    }

    fn sync_states_from_scheduler(&mut self, rt: &KernelSyscallRuntime) {
        let mut changed = false;
        for (idx, t) in self.tasks.iter_mut().enumerate() {
            if idx == self.active_idx || t.vfork_waiting {
                continue;
            }
            if matches!(t.state, TaskState::Blocked | TaskState::Sleeping) {
                if let Some(st) = rt.scheduler.get(t.sched_id) {
                    if st.state == TaskState::Ready {
                        t.state = TaskState::Ready;
                        changed = true;
                    }
                }
            }
        }
        if changed {
            self.update_ready_count();
        }
    }

    fn has_live_child(&self, ppid: u64, target_pid: i32) -> bool {
        self.tasks.iter().any(|t| {
            t.ppid == ppid
                && t.state != TaskState::Zombie
                && (target_pid <= 0 || t.pid == target_pid as u64)
        })
    }

    fn pick_next_ready_idx(&self) -> Option<usize> {
        let n = self.tasks.len();
        if n <= 1 {
            return None;
        }
        for offset in 1..n {
            let idx = (self.active_idx + offset) % n;
            if self.tasks[idx].state == TaskState::Ready && self.tasks[idx].memory.is_some() {
                return Some(idx);
            }
        }
        None
    }

    fn pump_wakeups(&mut self, rt: &mut KernelSyscallRuntime, now_ns: u64) {
        self.pump_wakeups_inner(rt, now_ns, Some(self.active_idx));
    }

    fn pump_wakeups_inner(
        &mut self,
        rt: &mut KernelSyscallRuntime,
        now_ns: u64,
        skip_idx: Option<usize>,
    ) {
        let mut changed = false;
        let _ = rt.check_expired_itimers(now_ns);
        let _ = rt.scheduler.wake_expired(now_ns);

        for (idx, task) in self.tasks.iter_mut().enumerate() {
            if skip_idx == Some(idx) || task.vfork_waiting {
                continue;
            }
            if !matches!(task.state, TaskState::Blocked | TaskState::Sleeping) {
                continue;
            }
            let mut wake = false;
            if let Some(st) = rt.scheduler.get(task.sched_id) {
                if st.state == TaskState::Ready {
                    wake = true;
                }
            }
            if !wake {
                if let Some(dl) = task.wakeup_deadline_ns {
                    if now_ns >= dl {
                        task.woke_by_timeout = true;
                        wake = true;
                    }
                }
            }
            if !wake
                && (task.pending_kill
                    || task
                        .runtime
                        .as_ref()
                        .is_some_and(ParentState::has_unmasked_pending_signal))
            {
                task.woke_by_signal = true;
                wake = true;
            }
            if !wake {
                match task.wait_reason {
                    WaitReason::WaitChild { target_pid } => {
                        if task
                            .runtime
                            .as_ref()
                            .is_some_and(|p| p.has_matching_zombie(target_pid))
                        {
                            wake = true;
                        }
                    }
                    WaitReason::Epoll { epfd } => {
                        if let Some(mut saved) = task.runtime.take() {
                            rt.swap_process_state(&mut saved);
                            let ready = rt.epoll_has_ready(epfd);
                            rt.swap_process_state(&mut saved);
                            task.runtime = Some(saved);
                            if ready {
                                wake = true;
                            }
                        }
                    }
                    WaitReason::Poll => {
                        // Re-check poll fds periodically on scheduler ticks until deadline.
                        wake = true;
                    }
                    _ => {}
                }
            }
            if wake {
                task.state = TaskState::Ready;
                let _ = rt.scheduler.wake_by_id(task.sched_id);
                changed = true;
            }
        }
        if changed {
            self.update_ready_count();
        }
    }

    fn earliest_deadline_ns(&self) -> Option<u64> {
        let mut best: Option<u64> = None;
        for t in &self.tasks {
            if t.vfork_waiting {
                continue;
            }
            if matches!(t.state, TaskState::Blocked | TaskState::Sleeping) {
                if let Some(dl) = t.wakeup_deadline_ns {
                    best = Some(best.map_or(dl, |cur| cur.min(dl)));
                }
            }
        }
        best
    }

    fn switch_to_idx(&mut self, rt: &mut KernelSyscallRuntime, frame: &mut TrapFrame, next: usize) {
        if next == self.active_idx {
            return;
        }
        let prev = self.active_idx;
        let next_mem = self.tasks[next]
            .memory
            .take()
            .expect("runnable task must own a Space");
        let mut next_rt = self.tasks[next]
            .runtime
            .take()
            .expect("inactive task must own a ParentState");

        // Save outgoing task's TrapFrame, TLS, Space, and runtime state.
        self.active_mem.sync_tables();
        self.tasks[prev].frame = *frame;
        self.tasks[prev].tls = sysregs::read_tpidr_el0();
        let prev_mem = core::mem::replace(&mut self.active_mem, next_mem);
        if !self.tasks[prev].vfork_waiting {
            self.tasks[prev].memory = Some(prev_mem);
        } else {
            // Unexpected case: vfork parent should only switch while its child takes active_mem.
            self.spare.push(prev_mem);
        }
        rt.swap_process_state(&mut next_rt);
        self.tasks[prev].runtime = Some(next_rt);

        // Activate incoming task's Space, TLS, and TrapFrame.
        self.active_mem
            .activate()
            .expect("activate incoming task TTBR0");
        // SAFETY: Restore the incoming task's saved TLS pointer alongside its address space.
        unsafe { sysregs::write_tpidr_el0(self.tasks[next].tls) };
        *frame = self.tasks[next].frame;
        self.tasks[next].state = TaskState::Running;
        self.active_idx = next;

        if self.tasks[next].wait_reason != WaitReason::None {
            apply_wakeup_result(&mut self.tasks[next], frame);
        }
        self.update_ready_count();
    }

    fn switch_next(&mut self, rt: &mut KernelSyscallRuntime, frame: &mut TrapFrame) -> bool {
        let Some(next) = self.pick_next_ready_idx() else {
            return false;
        };
        let prev = self.active_idx;
        if self.tasks[prev].state == TaskState::Running {
            self.tasks[prev].state = TaskState::Ready;
        }
        // Keep scheduler current_id aligned with the chosen task.
        let target_sid = self.tasks[next].sched_id;
        for _ in 0..self.tasks.len().saturating_add(2) {
            match rt.scheduler.pick_next() {
                Some(id) if id == target_sid => break,
                Some(_) => continue,
                None => break,
            }
        }
        self.switch_to_idx(rt, frame, next);
        true
    }

    fn wait_and_switch(
        &mut self,
        rt: &mut KernelSyscallRuntime,
        frame: &mut TrapFrame,
        req: WaitRequest,
        orig_x0: u64,
        orig_elr: u64,
        initial_ret: isize,
    ) {
        let cur = self.active_idx;
        let cur_sid = self.tasks[cur].sched_id;
        self.tasks[cur].wait_reason = req.reason;
        self.tasks[cur].wakeup_deadline_ns = req.deadline_ns;
        self.tasks[cur].blocked_orig_x0 = orig_x0;
        self.tasks[cur].blocked_orig_elr = orig_elr;
        self.tasks[cur].blocked_initial_ret = initial_ret;
        self.tasks[cur].woke_by_timeout = false;
        self.tasks[cur].woke_by_signal = false;
        self.tasks[cur].state = if matches!(req.reason, WaitReason::Sleep) {
            TaskState::Sleeping
        } else {
            TaskState::Blocked
        };
        let _ = rt
            .scheduler
            .block_task_with(cur_sid, req.reason, req.deadline_ns);
        self.update_ready_count();

        loop {
            let now = timer::uptime_ns();
            self.pump_wakeups(rt, now);
            if let Some(next) = self.pick_next_ready_idx() {
                let target_sid = self.tasks[next].sched_id;
                for _ in 0..self.tasks.len().saturating_add(2) {
                    match rt.scheduler.pick_next() {
                        Some(id) if id == target_sid => break,
                        Some(_) => continue,
                        None => break,
                    }
                }
                self.switch_to_idx(rt, frame, next);
                return;
            }
            if self.tasks[self.active_idx].state == TaskState::Ready {
                // Current task itself woke up while no peers were ready.
                let idx = self.active_idx;
                self.tasks[idx].state = TaskState::Running;
                let _ = rt.scheduler.pick_next();
                apply_wakeup_result(&mut self.tasks[idx], frame);
                self.update_ready_count();
                return;
            }
            let wait_us = match self.earliest_deadline_ns() {
                Some(dl) => dl.saturating_sub(now).div_ceil(1_000).clamp(1, 1_000),
                None => 1_000,
            };
            timer::delay_us(wait_us);
        }
    }

    /// Terminates the active task. Returns `Some(exit_code)` only when PID 1 itself exits.
    fn finish_current_task(
        &mut self,
        rt: &mut KernelSyscallRuntime,
        frame: &mut TrapFrame,
        wait_status: i32,
        root_exit_code: Option<i32>,
    ) -> Option<i32> {
        let cur = self.active_idx;
        let exiting_pid = rt.pid;
        let exiting_ppid = rt.ppid;

        if self.tasks.len() <= 1 || exiting_pid == 1 {
            let code = root_exit_code.unwrap_or((wait_status >> 8) & 0xff);
            rt.close_process_fds();
            binder_unregister_pid_all(exiting_pid as i32);
            rt.clear_sigactions_on_exit(exiting_pid);
            rt.clear_itimers_on_exit(exiting_pid);
            procfs::remove_process(exiting_pid);
            rt.exit_status = Some(code);
            return Some(code);
        }

        rt.close_process_fds();
        binder_unregister_pid_all(exiting_pid as i32);
        rt.clear_sigactions_on_exit(exiting_pid);
        rt.clear_itimers_on_exit(exiting_pid);
        procfs::remove_process(exiting_pid);
        rt.scheduler.exit_current(wait_status);

        let dead = self.tasks.remove(cur);

        // If this was a vfork child that exited before execve, return the shared Space to its parent.
        let mut vfork_parent_idx: Option<usize> = None;
        if let Some(vparent_pid) = dead.vfork_parent_pid {
            if let Some(pidx) = self.tasks.iter().position(|t| t.pid == vparent_pid) {
                let parent = &mut self.tasks[pidx];
                parent.vfork_waiting = false;
                parent.state = TaskState::Ready;
                parent.wait_reason = WaitReason::None;
                parent.wakeup_deadline_ns = None;
                let _ = rt.scheduler.wake_by_id(parent.sched_id);
                vfork_parent_idx = Some(pidx);
            }
        }

        // Record zombie status on parent and wake it if waiting on WaitChild.
        let _ = task::wake_child_exit(exiting_ppid, exiting_pid);
        if let Some(parent) = self.tasks.iter_mut().find(|t| t.pid == exiting_ppid) {
            if let Some(parent_rt) = parent.runtime.as_mut() {
                KernelSyscallRuntime::push_zombie_to(parent_rt, exiting_pid, wait_status);
            }
            if !parent.vfork_waiting
                && matches!(parent.state, TaskState::Blocked | TaskState::Sleeping)
            {
                if let WaitReason::WaitChild { target_pid } = parent.wait_reason {
                    if target_pid <= 0 || target_pid as u64 == exiting_pid {
                        parent.state = TaskState::Ready;
                        let _ = rt.scheduler.wake_by_id(parent.sched_id);
                    }
                }
            }
        }

        // Pick next runnable task (waiting briefly for deadlines if all peers are blocked).
        let next_idx = loop {
            if let Some(idx) = self.tasks.iter().enumerate().position(|(i, t)| {
                t.state == TaskState::Ready && (t.memory.is_some() || vfork_parent_idx == Some(i))
            }) {
                break idx;
            }
            self.pump_wakeups_inner(rt, timer::uptime_ns(), None);
            if self.tasks.iter().enumerate().any(|(i, t)| {
                t.state == TaskState::Ready && (t.memory.is_some() || vfork_parent_idx == Some(i))
            }) {
                continue;
            }
            let now = timer::uptime_ns();
            let wait_us = match self.earliest_deadline_ns() {
                Some(dl) => dl.saturating_sub(now).div_ceil(1_000).clamp(1, 1_000),
                None => 1_000,
            };
            timer::delay_us(wait_us);
        };

        if vfork_parent_idx != Some(next_idx) {
            self.active_mem.sync_tables();
            let next_mem = self.tasks[next_idx]
                .memory
                .take()
                .expect("selected next task has Space");
            let old_active = core::mem::replace(&mut self.active_mem, next_mem);
            if let Some(vp_idx) = vfork_parent_idx {
                self.tasks[vp_idx].memory = Some(old_active);
            } else {
                self.spare.push(old_active);
            }
        }
        let next_rt = self.tasks[next_idx]
            .runtime
            .take()
            .expect("selected next task has ParentState");

        rt.restore_process_state(next_rt);
        rt.exit_status = None;
        self.active_mem
            .activate()
            .expect("activate next task TTBR0");
        // SAFETY: Restore the next task's saved TLS pointer.
        unsafe { sysregs::write_tpidr_el0(self.tasks[next_idx].tls) };
        *frame = self.tasks[next_idx].frame;
        self.tasks[next_idx].state = TaskState::Running;
        self.active_idx = next_idx;
        let target_sid = self.tasks[next_idx].sched_id;
        for _ in 0..self.tasks.len().saturating_add(2) {
            match rt.scheduler.pick_next() {
                Some(id) if id == target_sid => break,
                Some(_) => continue,
                None => break,
            }
        }
        if self.tasks[next_idx].wait_reason != WaitReason::None {
            apply_wakeup_result(&mut self.tasks[next_idx], frame);
        }
        self.update_ready_count();
        None
    }

    /// Delivers pending unmasked signals to the active task before returning to EL0.
    /// Returns `Some(exit_code)` only if PID 1 itself is terminated by a fatal signal.
    fn maybe_deliver_signal(
        &mut self,
        rt: &mut KernelSyscallRuntime,
        frame: &mut TrapFrame,
    ) -> Option<i32> {
        if self.tasks[self.active_idx].pending_kill {
            self.tasks[self.active_idx].pending_kill = false;
            return self.finish_current_task(rt, frame, SIGKILL, Some(128 + SIGKILL));
        }
        if !rt.has_unmasked_pending_signal() {
            return None;
        }
        while let Some(sig) = rt.take_next_pending_signal() {
            let (kind, handler, restorer, _flags, mask) = rt.signal_disposition(sig);
            match kind {
                0 | 2 => continue, // Ignore / Stop (no job control stop state)
                1 => {
                    // Terminate default action
                    return self.finish_current_task(
                        rt,
                        frame,
                        (sig as i32) & 0x7f,
                        Some(128 + sig as i32),
                    );
                }
                3 => {
                    if handler == 0 {
                        return self.finish_current_task(
                            rt,
                            frame,
                            (sig as i32) & 0x7f,
                            Some(128 + sig as i32),
                        );
                    }
                    let sf_size = core::mem::size_of::<SigFrame>() as u64;
                    let Some(new_sp) = (frame.sp_el0 & !0xf).checked_sub(sf_size) else {
                        return self.finish_current_task(rt, frame, SIGSEGV, Some(128 + SIGSEGV));
                    };
                    let prev_mask = rt.sig_mask();
                    let sf = SigFrame {
                        magic: SIGFRAME_MAGIC,
                        frame: *frame,
                        tls: sysregs::read_tpidr_el0(),
                        prev_mask,
                    };
                    if !write_user_sigframe(new_sp, &sf) {
                        return self.finish_current_task(rt, frame, SIGSEGV, Some(128 + SIGSEGV));
                    }
                    rt.set_sig_mask(prev_mask | mask | (1u64 << (sig.saturating_sub(1))));
                    frame.sp_el0 = new_sp;
                    frame.x[0] = u64::from(sig);
                    frame.x[1] = 0;
                    frame.x[2] = 0;
                    frame.x[30] = restorer as u64;
                    frame.elr = handler as u64;
                    return None;
                }
                _ => continue,
            }
        }
        None
    }

    fn process_call(
        &mut self,
        rt: &mut KernelSyscallRuntime,
        frame: &mut TrapFrame,
    ) -> Result<isize, Errno> {
        let nr = frame.svc_nr();
        let args = frame.svc_args();
        rt.check_process_call(nr, args)?;
        match nr {
            SYS_CLONE => {
                if self.tasks.len() >= MAX_TASKS {
                    return Err(Errno::EAGAIN);
                }
                let flags = args[0];
                let stack = args[1];
                let ptid = args[2];
                let tls = args[3];
                let ctid = args[4];
                if (flags & CLONE_THREAD) != 0 {
                    return Err(Errno::EAGAIN);
                }
                let known_flags = CSIGNAL_MASK
                    | CLONE_VM
                    | CLONE_FS
                    | CLONE_FILES
                    | CLONE_SIGHAND
                    | CLONE_VFORK
                    | CLONE_SETTLS
                    | CLONE_PARENT_SETTID
                    | CLONE_CHILD_CLEARTID
                    | CLONE_CHILD_SETTID;
                if (flags & !known_flags) != 0 {
                    return Err(Errno::EINVAL);
                }
                let is_vfork = (flags & CLONE_VFORK) != 0 && (flags & CLONE_VM) != 0;
                if !is_vfork && (flags & CLONE_VM) != 0 {
                    return Err(Errno::EINVAL);
                }

                if is_vfork {
                    let parent_idx = self.active_idx;
                    let mut parent_frame = *frame;
                    let parent_tls = sysregs::read_tpidr_el0();
                    let base = self.active_mem.base;
                    // SAFETY: vfork shares the active Space with the parent until execve or _exit.
                    let parent_state = unsafe { rt.fork_process(base, base) };
                    let child_pid = rt.pid;
                    let parent_pid = rt.ppid;
                    parent_frame.x[0] = child_pid;
                    rt.copy_sigactions_on_fork(parent_pid, child_pid);
                    procfs::fork_process(child_pid, parent_pid);
                    if (flags & CLONE_PARENT_SETTID) != 0 && ptid != 0 {
                        let _ = rt.write_user_pid(ptid, child_pid);
                    }
                    if (flags & CLONE_CHILD_SETTID) != 0 && ctid != 0 {
                        let _ = rt.write_user_pid(ctid, child_pid);
                    }
                    if (flags & CLONE_CHILD_CLEARTID) != 0 && ctid != 0 {
                        rt.set_clear_child_tid(ctid);
                    }
                    if (flags & CLONE_SETTLS) != 0 {
                        // SAFETY: Child explicitly requested a new TLS base.
                        unsafe { sysregs::write_tpidr_el0(tls as u64) };
                    }
                    if stack != 0 {
                        frame.sp_el0 = stack as u64;
                    }

                    // Park parent waiting for child execve/_exit.
                    let parent_sid = self.tasks[parent_idx].sched_id;
                    self.tasks[parent_idx].frame = parent_frame;
                    self.tasks[parent_idx].tls = parent_tls;
                    self.tasks[parent_idx].memory = None;
                    self.tasks[parent_idx].runtime = Some(parent_state);
                    self.tasks[parent_idx].vfork_waiting = true;
                    self.tasks[parent_idx].state = TaskState::Blocked;
                    self.tasks[parent_idx].wait_reason = WaitReason::WaitChild {
                        target_pid: child_pid as i32,
                    };
                    let _ = rt.scheduler.block_task_with(
                        parent_sid,
                        WaitReason::WaitChild {
                            target_pid: child_pid as i32,
                        },
                        None,
                    );

                    let child_sid = rt.scheduler.spawn("vfork-child", 0, frame.sp_el0 as usize);
                    for _ in 0..self.tasks.len().saturating_add(2) {
                        match rt.scheduler.pick_next() {
                            Some(id) if id == child_sid => break,
                            Some(_) => continue,
                            None => break,
                        }
                    }
                    self.tasks.push(UserTask {
                        pid: child_pid,
                        tid: child_pid,
                        ppid: parent_pid,
                        sched_id: child_sid,
                        frame: *frame,
                        tls: sysregs::read_tpidr_el0(),
                        memory: None,
                        runtime: None,
                        vfork_parent_pid: Some(parent_pid),
                        state: TaskState::Running,
                        wait_reason: WaitReason::None,
                        wakeup_deadline_ns: None,
                        blocked_orig_x0: 0,
                        blocked_orig_elr: 0,
                        blocked_initial_ret: 0,
                        pending_kill: false,
                        vfork_waiting: false,
                        woke_by_timeout: false,
                        woke_by_signal: false,
                    });
                    self.active_idx = self.tasks.len() - 1;
                    self.update_ready_count();
                    return Ok(0);
                }

                // Private-address-space fork: copy pages, enqueue child as Ready, return child_pid to parent.
                let mut child_space = self.spare()?;
                let pool_next = rt.pool_next_pa();
                self.active_mem.copy_to(&mut child_space, pool_next);
                let parent_base = self.active_mem.base;
                let child_base = child_space.base;
                child_space.activate()?;

                // SAFETY: copy_to duplicated the active prefix including the current pool.
                let mut other_state = unsafe { rt.fork_process(parent_base, child_base) };
                let child_pid = rt.pid;
                let parent_pid = rt.ppid;
                rt.copy_sigactions_on_fork(parent_pid, child_pid);
                procfs::fork_process(child_pid, parent_pid);
                if (flags & CLONE_CHILD_SETTID) != 0 && ctid != 0 {
                    let _ = rt.write_user_pid(ctid, child_pid);
                }
                if (flags & CLONE_CHILD_CLEARTID) != 0 && ctid != 0 {
                    rt.set_clear_child_tid(ctid);
                }
                let child_tls = if (flags & CLONE_SETTLS) != 0 {
                    tls as u64
                } else {
                    sysregs::read_tpidr_el0()
                };
                let mut child_frame = *frame;
                if stack != 0 {
                    child_frame.sp_el0 = stack as u64;
                }
                child_frame.x[0] = 0;

                // Swap parent back into the active runtime and reactivate parent's TTBR0.
                rt.swap_process_state(&mut other_state);
                self.active_mem.activate()?;
                if (flags & CLONE_PARENT_SETTID) != 0 && ptid != 0 {
                    let _ = rt.write_user_pid(ptid, child_pid);
                }

                let child_sid =
                    rt.scheduler
                        .spawn("fork-child", 0, child_frame.sp_el0 as usize);
                self.tasks.push(UserTask {
                    pid: child_pid,
                    tid: child_pid,
                    ppid: parent_pid,
                    sched_id: child_sid,
                    frame: child_frame,
                    tls: child_tls,
                    memory: Some(child_space),
                    runtime: Some(other_state),
                    vfork_parent_pid: None,
                    state: TaskState::Ready,
                    wait_reason: WaitReason::None,
                    wakeup_deadline_ns: None,
                    blocked_orig_x0: 0,
                    blocked_orig_elr: 0,
                    blocked_initial_ret: 0,
                    pending_kill: false,
                    vfork_waiting: false,
                    woke_by_timeout: false,
                    woke_by_signal: false,
                });
                self.update_ready_count();
                Ok(child_pid as isize)
            }
            SYS_EXECVE => {
                let a = rt.exec_args(args)?;
                let mut exec_path = a.path;
                let mut exec_argv = a.argv;
                let env: Vec<_> = a.env.iter().map(String::as_str).collect();

                let mut bytes = read_executable(&self.fs, rt, &exec_path)?;
                for _ in 0..MAX_SHEBANG_DEPTH {
                    let Some((interp, opt_arg)) = parse_shebang(bytes.as_slice())? else {
                        break;
                    };
                    let mut next_argv = Vec::with_capacity(exec_argv.len() + 2);
                    next_argv.push(interp.clone());
                    if let Some(arg) = opt_arg {
                        next_argv.push(arg);
                    }
                    next_argv.push(exec_path.clone());
                    if exec_argv.len() > 1 {
                        next_argv.extend_from_slice(&exec_argv[1..]);
                    }
                    exec_path = interp;
                    exec_argv = next_argv;
                    bytes = read_executable(&self.fs, rt, &exec_path)?;
                }

                let argv: Vec<_> = exec_argv.iter().map(String::as_str).collect();
                let mut fresh = self.spare.pop().map_or_else(Space::allocate, Ok)?;
                let image = match fresh.load(bytes.as_slice(), &exec_path, &argv, &env) {
                    Ok(img) => img,
                    Err(e) => {
                        self.spare.push(fresh);
                        return Err(e);
                    }
                };
                self.active_mem.sync_tables();
                fresh.activate()?;
                fresh.install(rt, &exec_path, &image);
                rt.reset_sigactions_on_exec(rt.pid);
                procfs::publish_process(rt.pid, rt.ppid, &argv);
                let old_mem = core::mem::replace(&mut self.active_mem, fresh);
                if let Some(vparent_pid) = self.tasks[self.active_idx].vfork_parent_pid.take() {
                    if let Some(parent) = self.tasks.iter_mut().find(|t| t.pid == vparent_pid) {
                        parent.memory = Some(old_mem);
                        parent.vfork_waiting = false;
                        parent.state = TaskState::Ready;
                        parent.wait_reason = WaitReason::None;
                        parent.wakeup_deadline_ns = None;
                        let _ = rt.scheduler.wake_by_id(parent.sched_id);
                    } else {
                        self.spare.push(old_mem);
                    }
                    self.update_ready_count();
                } else {
                    self.spare.push(old_mem);
                }
                // SAFETY: A successful exec starts without the old image's TLS.
                unsafe { sysregs::write_tpidr_el0(0) };
                frame.x.fill(0);
                frame.q.fill(0);
                frame.fpcr = 0;
                frame.fpsr = 0;
                frame.elr = image.image.entry;
                frame.sp_el0 = image.image.stack_top;
                frame.spsr = if self.preempt_enabled {
                    usermode::SPSR_EL0T_IRQ_UNMASKED
                } else {
                    usermode::SPSR_EL0T_MASKED
                };
                Ok(0)
            }
            _ => Err(Errno::ENOSYS),
        }
    }

    fn kill_call(
        &mut self,
        rt: &mut KernelSyscallRuntime,
        frame: &mut TrapFrame,
        target: i32,
        sig: i32,
    ) -> Result<isize, Errno> {
        if !(0..=64).contains(&sig) {
            return Err(Errno::EINVAL);
        }
        let target_pid = target as u64;
        // Per POSIX kill(2), kill(-1, sig) never signals the calling process or PID 1.
        let is_broadcast = target == -1;
        let is_self = target == 0 || (target > 0 && target_pid == rt.pid);
        let is_zombie = target > 0 && rt.has_zombie(target_pid);
        let target_idx = if target > 0 && !is_self {
            self.tasks.iter().position(|t| t.pid == target_pid)
        } else {
            None
        };
        if !is_broadcast && !is_self && !is_zombie && target_idx.is_none() {
            return Err(Errno::ESRCH);
        }
        if sig == 0 || is_ignored_default_signal(sig) || is_broadcast {
            return Ok(0);
        }
        if is_self {
            if sig == SIGKILL {
                if self
                    .finish_current_task(rt, frame, SIGKILL, Some(128 + SIGKILL))
                    .is_some()
                {
                    return Ok(0);
                }
                return Ok(frame.x[0] as isize);
            }
            rt.add_sig_pending(sig as u32);
            return Ok(0);
        }
        if let Some(idx) = target_idx {
            if sig == SIGKILL {
                self.tasks[idx].pending_kill = true;
            } else if let Some(t_rt) = self.tasks[idx].runtime.as_mut() {
                t_rt.set_pending_signal(sig as u32);
            }
            if !self.tasks[idx].vfork_waiting
                && matches!(
                    self.tasks[idx].state,
                    TaskState::Blocked | TaskState::Sleeping
                )
            {
                self.tasks[idx].woke_by_signal = true;
                self.tasks[idx].state = TaskState::Ready;
                let sid = self.tasks[idx].sched_id;
                let _ = rt.scheduler.wake_by_id(sid);
                self.update_ready_count();
            }
        }
        Ok(0)
    }
}

/// Called from `traps::on_irq` on a preemptive EL0 virtual timer tick.
///
/// Uses `try_lock()` so an IRQ can never deadlock if a lock is contended.
pub(super) fn on_timer_tick(frame: &mut TrapFrame) {
    let exit_root = {
        let Some(mut rt_guard) = RUNTIME.try_lock() else {
            return;
        };
        let Some(mut runner_guard) = RUNNER.try_lock() else {
            return;
        };
        let (Some(rt), Some(runner)) = (rt_guard.as_mut(), runner_guard.as_mut()) else {
            return;
        };
        let now = timer::uptime_ns();
        runner.pump_wakeups(rt, now);
        let expired = rt.scheduler.on_timer_tick();
        if (expired || rt.scheduler.need_resched()) && runner.pick_next_ready_idx().is_some() {
            let _ = runner.switch_next(rt, frame);
        }
        runner.maybe_deliver_signal(rt, frame)
    };
    if let Some(code) = exit_root {
        // SAFETY: Both runtime and runner locks were released above, and PID 1 terminated.
        unsafe { usermode::exit_user_mode(code) };
    }
}

pub(super) fn syscall(frame: &mut TrapFrame, rt: &mut KernelSyscallRuntime) -> Option<isize> {
    let mut lock = RUNNER.lock();
    let runner = lock.as_mut()?;
    let orig_x0 = frame.x[0];
    let orig_elr = frame.elr;
    let nr = frame.svc_nr();
    let args = frame.svc_args();
    let pid = rt.pid;

    if nr == SYS_RT_SIGRETURN {
        match read_user_sigframe(frame.sp_el0) {
            Ok(sf) if sf.magic == SIGFRAME_MAGIC => {
                *frame = sf.frame;
                // SAFETY: Restore the task's TLS pointer saved prior to signal delivery.
                unsafe { sysregs::write_tpidr_el0(sf.tls) };
                rt.set_sig_mask(sf.prev_mask);
                if runner.trace {
                    log_info!("svc", "pid={} rt_sigreturn() -> {}", pid, frame.x[0] as isize);
                }
                return Some(frame.x[0] as isize);
            }
            Ok(_) => {
                let err = Errno::EINVAL.as_isize();
                frame.set_return_val(err);
                return Some(err);
            }
            Err(e) => {
                let err = e.as_isize();
                frame.set_return_val(err);
                return Some(err);
            }
        }
    }

    let mut wait_child_block: Option<i32> = None;
    let result = match nr {
        SYS_CLONE | SYS_EXECVE => runner
            .process_call(rt, frame)
            .unwrap_or_else(Errno::as_isize),
        SYS_WAIT4 => {
            let target_pid = args[0] as i32;
            let options = args[2] as i32;
            match rt.check_process_call(nr, args).and_then(|()| {
                rt.copy_out_wait_status(target_pid, args[1], options, args[3])
            }) {
                Ok(v) => v as isize,
                Err(Errno::ECHILD) if runner.has_live_child(rt.pid, target_pid) => {
                    if (options & WNOHANG) != 0 {
                        0
                    } else {
                        wait_child_block = Some(target_pid);
                        0
                    }
                }
                Err(e) => e.as_isize(),
            }
        }
        SYS_KILL => rt
            .check_process_call(nr, args)
            .and_then(|()| runner.kill_call(rt, frame, args[0] as i32, args[1] as i32))
            .unwrap_or_else(Errno::as_isize),
        SYS_TKILL => rt
            .check_process_call(nr, args)
            .and_then(|()| runner.kill_call(rt, frame, args[0] as i32, args[1] as i32))
            .unwrap_or_else(Errno::as_isize),
        SYS_TGKILL => {
            let target = if args[1] as i32 > 0 {
                args[1] as i32
            } else {
                args[0] as i32
            };
            rt.check_process_call(nr, args)
                .and_then(|()| runner.kill_call(rt, frame, target, args[2] as i32))
                .unwrap_or_else(Errno::as_isize)
        }
        _ => rusnux_linux_compat::dispatch::dispatch_syscall(rt, nr, args),
    };

    runner.sync_states_from_scheduler(rt);
    let pending_block = task::take_pending_block().or_else(|| {
        wait_child_block.map(|target_pid| WaitRequest {
            reason: WaitReason::WaitChild { target_pid },
            deadline_ns: None,
        })
    });

    if let Some(status) = rt.exit_status {
        if runner.trace {
            log_info!(
                "svc",
                "pid={} {}({:x},{:x},{:x}) -> {}",
                pid,
                syscall_name(nr),
                args[0],
                args[1],
                args[2],
                result
            );
        }
        if runner
            .finish_current_task(rt, frame, (status & 255) << 8, Some(status))
            .is_some()
        {
            return Some(result);
        }
        let _ = runner.maybe_deliver_signal(rt, frame);
        return Some(frame.x[0] as isize);
    }

    if let Some(req) = pending_block {
        if rt.has_unmasked_pending_signal() {
            let err = Errno::EINTR.as_isize();
            frame.set_return_val(err);
            let _ = runner.maybe_deliver_signal(rt, frame);
            return Some(frame.x[0] as isize);
        }
        runner.wait_and_switch(rt, frame, req, orig_x0, orig_elr, result);
        let _ = runner.maybe_deliver_signal(rt, frame);
        return Some(frame.x[0] as isize);
    }

    // Normal syscall completion: update return value only if kill_call/execve didn't already switch.
    if runner.trace {
        log_info!(
            "svc",
            "pid={} {}({:x},{:x},{:x}) -> {}",
            pid,
            syscall_name(nr),
            args[0],
            args[1],
            args[2],
            result
        );
    }
    if nr != SYS_EXECVE || result < 0 {
        frame.set_return_val(result);
    }
    runner.pump_wakeups(rt, timer::uptime_ns());
    let _ = runner.maybe_deliver_signal(rt, frame);
    Some(frame.x[0] as isize)
}

pub(super) fn child_fault(frame: &mut TrapFrame) -> bool {
    let mut lock = RUNTIME.lock();
    if let (Some(rt), Some(runner)) = (lock.as_mut(), RUNNER.lock().as_mut()) {
        let faulting_pid = rt.pid;
        if runner.tasks.len() > 1 && faulting_pid != 1 {
            let _ = runner.finish_current_task(rt, frame, SIGSEGV, None);
            log_warn!("init", "child {} faulted", faulting_pid);
            return true;
        }
    }
    false
}
