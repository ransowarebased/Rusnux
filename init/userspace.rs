//! Child-first EL0 execution on the boot CPU. The parent sleeps until its child exits.
use crate::{initramfs::RamFs, user_mm::Space, RUNTIME};
use alloc::{boxed::Box, string::String, vec::Vec};
use rusnux_arch_aarch64::{exceptions::TrapFrame, sysregs, usermode, IrqSafeSpinLock};
use rusnux_kernel_core::vfs::procfs;
use rusnux_kernel_core::{
    log_info, log_warn,
    runtime::{self, KernelSyscallRuntime, ParentState},
};
use rusnux_linux_compat::{errno::Errno, syscall_nr::*};

struct Parent {
    frame: TrapFrame,
    tls: u64,
    runtime: ParentState,
    memory: Space,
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
                // The static musl fork wrapper uses clone(SIGCHLD, NULL).
                if self.parents.len() >= 5 {
                    return Err(Errno::EAGAIN);
                }
                if args[0] != 17 || args[1] != 0 {
                    return Err(Errno::EINVAL);
                }
                let mut child = self.spare()?;
                self.memory.copy_to(&mut child);
                child.activate()?;
                // SAFETY: copy_to duplicated the entire private arena at child.base.
                let parent = unsafe { rt.fork_process(self.memory.base, child.base) };
                procfs::fork_process(rt.pid, rt.ppid);
                self.parents.push(Parent {
                    frame: *frame,
                    tls: sysregs::read_tpidr_el0(),
                    runtime: parent,
                    memory: core::mem::replace(&mut self.memory, child),
                });
                Ok(0)
            }
            SYS_EXECVE => {
                let a = rt.exec_args(args)?;
                let bytes = self.fs.executable(&a.path).ok_or(Errno::ENOENT)?;
                let argv: Vec<_> = a.argv.iter().map(String::as_str).collect();
                let env: Vec<_> = a.env.iter().map(String::as_str).collect();
                let mut fresh = self.spare()?;
                let image = match fresh.load(bytes, &a.path, &argv, &env) {
                    Ok(img) => img,
                    Err(e) => {
                        self.spare.push(fresh);
                        return Err(e);
                    }
                };
                fresh.activate()?;
                fresh.install(rt, &a.path, &image);
                procfs::publish_process(rt.pid, rt.ppid, &argv);
                self.spare.push(core::mem::replace(&mut self.memory, fresh));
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

    fn resume(
        &mut self,
        rt: &mut KernelSyscallRuntime,
        frame: &mut TrapFrame,
        status: i32,
    ) -> Option<isize> {
        let parent = self.parents.pop()?;
        parent.memory.activate().expect("restore live parent TTBR0");
        self.spare
            .push(core::mem::replace(&mut self.memory, parent.memory));
        // SAFETY: Restore the calling thread's saved TLS alongside its private mappings.
        unsafe { sysregs::write_tpidr_el0(parent.tls) };
        procfs::remove_process(rt.pid);
        *frame = parent.frame;
        Some(rt.reap_child(parent.runtime, status) as isize)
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
