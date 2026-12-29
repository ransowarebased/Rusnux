use super::namespace::vfs_to_errno;
use super::{uaccess, KernelSyscallRuntime, FD_CLOEXEC};
use crate::binfmt_script::parse_shebang;
use crate::runtime::RUNTIME;
use crate::task::{InitImage, RunQueue, TaskState, WaitReason, EL0_TIMESLICE_TICKS};
use crate::user_mm::{Space, UserLayout};
use crate::vfs::NodeKind;
use crate::vfs::{procfs, Vfs};
use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;
use rusnux_arch_aarch64::{exceptions::TrapFrame, sysregs, usermode};
use rusnux_linux_compat::errno::Errno;

/// Owned arguments copied before switching away from the calling address space.
pub struct ExecArgs {
    /// Normalized executable name.
    pub path: String,
    /// Argument vector, including `argv[0]`.
    pub argv: Vec<String>,
    /// Environment inherited by the new program.
    pub env: Vec<String>,
}

fn strings(ptr: usize) -> Result<Vec<String>, Errno> {
    let mut result = Vec::new();
    if ptr == 0 {
        return Ok(result);
    }
    let mut remaining = 65536;
    for i in 0..1024 {
        let p: usize = uaccess::read_user_val(ptr.checked_add(i * 8).ok_or(Errno::EFAULT)?)?;
        if p == 0 {
            return Ok(result);
        }
        let s = uaccess::copy_cstr_from_user(p, remaining)?;
        remaining = remaining.checked_sub(s.len() + 1).ok_or(Errno::E2BIG)?;
        result.push(s);
    }
    Err(Errno::E2BIG)
}

pub(super) fn sys_execve(
    rt: &mut KernelSyscallRuntime,
    filename: usize,
    _argv: usize,
    _envp: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    let path = rt.read_cstr(filename, 256)?;
    if let Some(hook) = rt.execve_hook {
        let code = hook(&path)?;
        return Ok(code as usize);
    }
    Err(Errno::ENOENT)
}

impl KernelSyscallRuntime {
    /// Copy the three arguments of execve using the caller's page tables.
    pub fn exec_args(&self, args: [usize; 6]) -> Result<ExecArgs, Errno> {
        let path = self.absolute(&self.read_cstr(args[0], 1024)?);
        Ok(ExecArgs {
            path,
            argv: strings(args[1])?,
            env: strings(args[2])?,
        })
    }

    /// Reads an executable regular file from the mounted VFS (fallback for writable tmpfs).
    pub fn vfs_read_executable(&self, path: &str) -> Result<Vec<u8>, Errno> {
        const MAX_EXEC_BYTES: u64 = 4 * 1024 * 1024;
        let vfs = self.vfs.as_ref().ok_or(Errno::ENOENT)?;
        let stat = vfs.stat(path).map_err(vfs_to_errno)?;
        if stat.kind != NodeKind::Regular || (stat.mode & 0o111) == 0 {
            return Err(Errno::EACCES);
        }
        if stat.size == 0 || stat.size > MAX_EXEC_BYTES {
            return Err(Errno::ENOEXEC);
        }
        let total = stat.size as usize;
        let mut buf = alloc::vec![0u8; total];
        let mut off = 0usize;
        while off < total {
            let n = vfs
                .read(path, off as u64, &mut buf[off..])
                .map_err(vfs_to_errno)?;
            if n == 0 {
                break;
            }
            off += n;
        }
        buf.truncate(off);
        Ok(buf)
    }

    /// Install a new image and honor close-on-exec.
    pub fn commit_exec(&mut self, path: &str, brk: u64) {
        for i in 0..self.fds.len() {
            if self.fds[i]
                .as_ref()
                .is_some_and(|fd| fd.fd_flags & FD_CLOEXEC != 0)
            {
                if let Some(entry) = self.fds[i].take() {
                    self.drop_fd_kind(entry.kind);
                }
            }
        }
        self.serial_shell = true;
        self.set_exec_path(path);
        self.comm.fill(0);
        let name = path.rsplit('/').next().unwrap_or("").as_bytes();
        let n = name.len().min(15);
        self.comm[..n].copy_from_slice(&name[..n]);
        self.clear_child_tid = 0;
        self.robust_list_head = 0;
        self.robust_list_len = 0;
        self.reset_for_process(brk, 0x0200_0000);
    }

    /// Configures the executable path reported by `readlinkat("/proc/self/exe", ...)`.
    pub fn set_exec_path(&mut self, path: &str) {
        self.exec_path.clear();
        self.exec_path.push_str(path);
    }

    /// Registers an optional `execve` handler for launching follow-up binaries.
    pub fn set_execve_hook(&mut self, hook: fn(path: &str) -> Result<i32, Errno>) {
        self.execve_hook = Some(hook);
    }
}

/// Install the initial static ELF and reserve PID 1 before enabling preemption.
///
/// # Safety
/// Only the boot CPU may call this once, using validated RAM and device
/// windows that keep the kernel mapped across the TTBR0 switch.
pub unsafe fn prepare_init(
    layout: UserLayout,
    vfs: Vfs,
    bytes: &[u8],
    argv: &[&str],
    envp: &[&str],
) -> Result<InitImage, Errno> {
    let path = *argv.first().ok_or(Errno::EINVAL)?;
    let mut exec_bytes: Cow<'_, [u8]> = Cow::Borrowed(bytes);
    let mut exec_argv: Vec<String> = argv.iter().map(|s| String::from(*s)).collect();
    for _ in 0..4 {
        let Some((interp, opt)) = parse_shebang(&exec_bytes)? else {
            break;
        };
        let next_bytes = vfs.static_executable(&interp).ok_or(Errno::ENOENT)?;
        let mut next_argv = Vec::with_capacity(exec_argv.len() + 2);
        next_argv.push(interp);
        if let Some(arg) = opt {
            next_argv.push(arg);
        }
        next_argv.extend(exec_argv);
        exec_bytes = Cow::Borrowed(next_bytes);
        exec_argv = next_argv;
    }
    let exec_argv_refs: Vec<&str> = exec_argv.iter().map(|s| s.as_str()).collect();
    let exec_path = *exec_argv_refs.first().ok_or(Errno::EINVAL)?;
    let mut memory = Space::allocate(&layout)?;
    let loaded = memory.load(&layout, &exec_bytes, exec_path, &exec_argv_refs, envp)?;
    let sched_id = {
        let mut lock = RUNTIME.lock();
        let rt = lock.as_mut().ok_or(Errno::EIO)?;
        rt.attach_vfs(vfs);
        rt.unwind_on_exit = true;
        memory.install(rt, exec_path, &loaded);
        memory.activate()?;
        rt.scheduler.set_timeslice(EL0_TIMESLICE_TICKS);
        let id = rt.scheduler.spawn(
            exec_path,
            loaded.image.entry as usize,
            loaded.image.stack_top as usize,
        );
        let _ = rt.scheduler.pick_next();
        id
    };

    procfs::publish_process(1, 0, &exec_argv_refs);
    let _ = path;
    Ok(InitImage {
        layout,
        memory,
        sched_id,
        entry: loaded.image.entry,
        stack_top: loaded.image.stack_top,
    })
}

fn read_executable(rt: &KernelSyscallRuntime, path: &str) -> Result<Cow<'static, [u8]>, Errno> {
    if let Some(bytes) = rt.vfs.as_ref().and_then(|fs| fs.static_executable(path)) {
        return Ok(Cow::Borrowed(bytes));
    }
    rt.vfs_read_executable(path).map(Cow::Owned)
}

impl RunQueue {
    pub(crate) fn execve(
        &mut self,
        rt: &mut KernelSyscallRuntime,
        frame: &mut TrapFrame,
    ) -> Result<isize, Errno> {
        const MAX_SHEBANG_DEPTH: usize = 4;
        let args = frame.svc_args();
        let a = rt.exec_args(args)?;
        let mut exec_path = a.path;
        let mut exec_argv = a.argv;
        let env: Vec<_> = a.env.iter().map(String::as_str).collect();

        let mut bytes = read_executable(rt, &exec_path)?;
        for _ in 0..MAX_SHEBANG_DEPTH {
            let Some((interp, opt_arg)) = parse_shebang(bytes.as_ref())? else {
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
            bytes = read_executable(rt, &exec_path)?;
        }

        let argv: Vec<_> = exec_argv.iter().map(String::as_str).collect();
        let mut fresh = self.spare()?;
        let image = match fresh.load(&self.layout, bytes.as_ref(), &exec_path, &argv, &env) {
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
}
