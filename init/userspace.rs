//! Child-first EL0 execution on the boot CPU. The parent sleeps until its child exits.
use crate::{initramfs::RamFs, user_mm::Space, RUNTIME};
use alloc::{boxed::Box, string::String, vec::Vec};
use rusnux_arch_aarch64::{exceptions::TrapFrame, sysregs, usermode, IrqSafeSpinLock};
use rusnux_kernel_core::vfs::{procfs, TmpFs};
use rusnux_kernel_core::{
    log_info, log_warn,
    runtime::{self, KernelSyscallRuntime, ParentState},
};
use rusnux_linux_compat::{errno::Errno, syscall_nr::*};

const MAX_FORK_DEPTH: usize = 16;
const MAX_SHEBANG_DEPTH: usize = 4;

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

struct Parent {
    frame: TrapFrame,
    tls: u64,
    runtime: ParentState,
    /// `None` while a `vfork()` child is sharing the parent's `Space` before `execve`/`_exit`.
    memory: Option<Space>,
    /// Deferred `CLONE_PARENT_SETTID` writeback for private-address-space `fork()`.
    parent_ptid: Option<(usize, u64)>,
    /// Pending `SIGKILL` delivered to this parent when it resumes.
    pending_kill: bool,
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
    memory: Space,
    parents: Vec<Parent>,
    spare: Vec<Space>,
    trace: bool,
}

static RUNNER: IrqSafeSpinLock<Option<Runner>> = IrqSafeSpinLock::new(None);

pub(super) fn start(fs: RamFs, trace: bool) -> Result<i32, Errno> {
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
    // Mount writable tmpfs for /tmp, /var, /run (ignore AlreadyExists if init_vfs_mounts did).
    let _ = vfs.mount("/tmp", Box::new(TmpFs::new()));
    let _ = vfs.mount("/var", Box::new(TmpFs::with_root_mode(0o755)));
    let _ = vfs.mount("/run", Box::new(TmpFs::with_root_mode(0o755)));
    {
        let mut lock = RUNTIME.lock();
        let rt = lock.as_mut().ok_or(Errno::EIO)?;
        rt.attach_vfs(vfs);
        rt.unwind_on_exit = false;
        memory.install(rt, path, &loaded);
        memory.activate()?;
    }
    procfs::publish_process(1, 0, &[path, "-i"]);
    *RUNNER.lock() = Some(Runner {
        fs,
        memory,
        parents: Vec::new(),
        spare: Vec::new(),
        trace,
    });
    log_info!("init", "exec {} -i ({} bytes, EL0)", path, bytes.len());
    // SAFETY: The active address space contains a valid static executable and initial stack.
    let rc = unsafe { usermode::enter_user_mode(loaded.image.entry, loaded.image.stack_top, 0) };
    procfs::remove_process(1);
    *RUNNER.lock() = None;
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

impl Runner {
    fn spare(&mut self) -> Result<Space, Errno> {
        self.spare.pop().map_or_else(Space::allocate, Ok)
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
                if self.parents.len() >= MAX_FORK_DEPTH {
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
                    let parent_frame = *frame;
                    let parent_tls = sysregs::read_tpidr_el0();
                    let base = self.memory.base;
                    // SAFETY: vfork shares the active Space with the parent until execve or _exit.
                    let parent = unsafe { rt.fork_process(base, base) };
                    let child_pid = rt.pid;
                    procfs::fork_process(child_pid, rt.ppid);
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
                    self.parents.push(Parent {
                        frame: parent_frame,
                        tls: parent_tls,
                        runtime: parent,
                        memory: None,
                        parent_ptid: None,
                        pending_kill: false,
                    });
                    return Ok(0);
                }

                // Private-address-space fork (covers musl fork() and clone(SIGCHLD, ...)).
                let parent_frame = *frame;
                let parent_tls = sysregs::read_tpidr_el0();
                let mut child = self.spare()?;
                let pool_next = rt.pool_next_pa();
                self.memory.copy_to(&mut child, pool_next);
                child.activate()?;
                // SAFETY: copy_to duplicated the active prefix including the current pool.
                let parent = unsafe { rt.fork_process(self.memory.base, child.base) };
                let child_pid = rt.pid;
                procfs::fork_process(child_pid, rt.ppid);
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
                let parent_ptid =
                    ((flags & CLONE_PARENT_SETTID) != 0 && ptid != 0).then_some((ptid, child_pid));
                self.parents.push(Parent {
                    frame: parent_frame,
                    tls: parent_tls,
                    runtime: parent,
                    memory: Some(core::mem::replace(&mut self.memory, child)),
                    parent_ptid,
                    pending_kill: false,
                });
                Ok(0)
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
                fresh.activate()?;
                fresh.install(rt, &exec_path, &image);
                procfs::publish_process(rt.pid, rt.ppid, &argv);
                let old_mem = core::mem::replace(&mut self.memory, fresh);
                if let Some(parent) = self.parents.last_mut().filter(|p| p.memory.is_none()) {
                    // Hand the shared vfork Space back to the suspended parent intact.
                    parent.memory = Some(old_mem);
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
                frame.spsr = usermode::SPSR_EL0T_MASKED;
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
        let parent_idx = if target > 0 {
            let mut found = None;
            for (idx, p) in self.parents.iter().enumerate() {
                if p.runtime.pid_value() == target_pid {
                    found = Some(idx);
                    break;
                }
            }
            found
        } else {
            None
        };
        if !is_broadcast && !is_self && !is_zombie && parent_idx.is_none() {
            return Err(Errno::ESRCH);
        }
        if sig == 0 || is_ignored_default_signal(sig) || is_broadcast {
            return Ok(0);
        }
        if is_self {
            if let Some(child) = self.resume(rt, frame, sig & 0x7f) {
                return Ok(child);
            }
            rt.exit_status = Some(128 + sig);
            return Ok(0);
        }
        if sig == 9 {
            if let Some(idx) = parent_idx {
                self.parents[idx].pending_kill = true;
            }
        }
        Ok(0)
    }

    fn resume(
        &mut self,
        rt: &mut KernelSyscallRuntime,
        frame: &mut TrapFrame,
        status: i32,
    ) -> Option<isize> {
        let mut parent = self.parents.pop()?;
        if let Some(pmem) = parent.memory {
            pmem.activate().expect("restore live parent TTBR0");
            self.spare
                .push(core::mem::replace(&mut self.memory, pmem));
        }
        // SAFETY: Restore the calling thread's saved TLS alongside its private mappings.
        unsafe { sysregs::write_tpidr_el0(parent.tls) };
        procfs::remove_process(rt.pid);
        *frame = parent.frame;
        let child = rt.reap_child(parent.runtime, status);
        if let Some((ptid, cpid)) = parent.parent_ptid.take() {
            let _ = rt.write_user_pid(ptid, cpid);
        }
        if parent.pending_kill {
            if let Some(grandchild) = self.resume(rt, frame, 9) {
                return Some(grandchild);
            }
            rt.exit_status = Some(128 + 9);
            return Some(0);
        }
        Some(child as isize)
    }
}

pub(super) fn syscall(frame: &mut TrapFrame, rt: &mut KernelSyscallRuntime) -> Option<isize> {
    let mut lock = RUNNER.lock();
    let runner = lock.as_mut()?;
    let nr = frame.svc_nr();
    let args = frame.svc_args();
    let pid = rt.pid;
    let result = match nr {
        SYS_CLONE | SYS_EXECVE => runner
            .process_call(rt, frame)
            .unwrap_or_else(Errno::as_isize),
        SYS_WAIT4 => rt
            .check_process_call(nr, args)
            .and_then(|()| {
                rt.copy_out_wait_status(args[0] as i32, args[1], args[2] as i32, args[3])
            })
            .map(|v| v as isize)
            .unwrap_or_else(Errno::as_isize),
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
    if let Some(status) = rt.exit_status {
        if let Some(child) = runner.resume(rt, frame, (status & 255) << 8) {
            return Some(child);
        }
    }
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
    Some(result)
}

pub(super) fn child_fault(frame: &mut TrapFrame) -> bool {
    let mut lock = RUNTIME.lock();
    if let (Some(rt), Some(runner)) = (lock.as_mut(), RUNNER.lock().as_mut()) {
        if let Some(pid) = runner.resume(rt, frame, 11) {
            log_warn!("init", "child {} faulted", pid);
            frame.set_return_val(pid);
            return true;
        }
    }
    false
}
