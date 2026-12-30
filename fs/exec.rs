shared_operations! {
    use super::namespace::vfs_to_errno;
    use crate::binfmt_elf::Elf64Image;
    use crate::binfmt_script::parse_shebang;
    use crate::{
        elf_load::{DynamicLoadPlan, DEFAULT_EXE_LOAD_BIAS},
        vfs::{NodeKind, Vfs},
    };
    use alloc::{borrow::Cow, string::String, vec::Vec};
    use rusnux_uapi::errno::Errno;
    /// Owned arguments copied before switching away from the calling address space.
    pub struct ExecArgs {
        /// Original pathname, also used for AT_EXECFN and script arguments.
        pub path: String,
        /// Argument vector, including `argv[0]`.
        pub argv: Vec<String>,
        /// Environment inherited by the new program.
        pub env: Vec<String>,
    }

    pub fn read_owned(vfs: &Vfs, path: &str) -> Result<Vec<u8>, Errno> {
        const MAX_EXEC_BYTES: u64 = 4 * 1024 * 1024;
        let stat = vfs.stat(path).map_err(vfs_to_errno)?;
        if stat.kind != NodeKind::Regular || (stat.mode & 0o111) == 0 {
            return Err(Errno::EACCES);
        }
        if stat.size == 0 || stat.size > MAX_EXEC_BYTES {
            return Err(Errno::ENOEXEC);
        }
        let total = stat.size as usize;
        let mut buf = Vec::new();
        buf.try_reserve_exact(total).map_err(|_| Errno::ENOMEM)?;
        buf.resize(total, 0);
        let mut off = 0usize;
        while off < total {
            let n = vfs
                .read(path, off as u64, &mut buf[off..])
                .map_err(vfs_to_errno)?;
            if n == 0 {
                return Err(Errno::EIO);
            }
            off += n;
        }
        Ok(buf)
    }

    pub fn read_executable(vfs: &Vfs, path: &str) -> Result<Cow<'static, [u8]>, Errno> {
        if let Some(bytes) = vfs.static_executable(path) {
            return Ok(Cow::Borrowed(bytes));
        }
        read_owned(vfs, path).map(Cow::Owned)
    }

    pub struct Executable<'a> {
        pub path: String,
        pub interpreters: Vec<String>,
        pub argv: Vec<String>,
        bytes: Cow<'a, [u8]>,
        interpreter: Option<Cow<'static, [u8]>>,
    }

    impl<'a> Executable<'a> {
        // Both PID 1 and execve resolve the entire chain before replacing any mappings.
        pub fn resolve(
            vfs: &Vfs,
            absolute: impl Fn(&str) -> String,
            filename: &str,
            mut argv: Vec<String>,
            mut bytes: Cow<'a, [u8]>,
        ) -> Result<Self, Errno> {
            let mut name = String::from(filename);
            let mut interpreters = Vec::new();
            let mut depth = 0;
            while let Some((interp, opt)) = parse_shebang(&bytes)? {
                if depth == 4 {
                    return Err(Errno::ELOOP);
                }
                depth += 1;
                interpreters.push(absolute(&interp));
                bytes = read_executable(vfs, &absolute(&interp))?;
                let mut next = Vec::with_capacity(argv.len() + 2);
                next.push(interp.clone());
                next.extend(opt);
                next.push(name);
                next.extend(argv.into_iter().skip(1));
                name = interp;
                argv = next;
            }
            if argv.is_empty() {
                argv.push(String::new());
            }
            let elf = Elf64Image::parse(&bytes).map_err(|_| Errno::ENOEXEC)?;
            let bias = if elf.is_pie() {
                DEFAULT_EXE_LOAD_BIAS
            } else {
                0
            };
            elf.validate_exec(bias, 0x0200_0000)
                .map_err(|_| Errno::ENOEXEC)?;
            let interpreter = if let Some(path) = elf.interp() {
                interpreters.push(absolute(path));
                let data = read_executable(vfs, &absolute(path))?;
                let ld = Elf64Image::parse(&data).map_err(|_| Errno::ELIBBAD)?;
                let bias = if ld.is_pie() { INTERP_BIAS } else { 0 };
                if ld.interp().is_some() || ld.validate_exec(bias, 0x0780_0000).is_err() {
                    return Err(Errno::ELIBBAD);
                }
                Some(data)
            } else {
                None
            };
            Ok(Self {
                path: absolute(&name),
                interpreters,
                argv,
                bytes,
                interpreter,
            })
        }

        pub fn plan<'b>(
            &'b self,
            random: [u8; 16],
            execfn: &'b str,
            argv: &'b [&'b str],
            envp: &'b [&'b str],
        ) -> DynamicLoadPlan<'b> {
            DynamicLoadPlan {
                exe_bytes: &self.bytes,
                exe_load_bias: DEFAULT_EXE_LOAD_BIAS,
                interp_bytes: self.interpreter.as_deref(),
                interp_load_bias: INTERP_BIAS,
                stack_top: 0x07f0_0000,
                stack_pages: 128,
                argv,
                envp,
                execfn,
                random,
                exe_path: &self.path,
                effective_ids: (0, 0),
                uid: 0,
                gid: 0,
            }
        }
    }

    // Within the private 128 MiB user window, above the normal mmap cursor.
    const INTERP_BIAS: u64 = 0x0600_0000;
}

task_operations! {
    use super::{uaccess, ExecveHookFn, KernelSyscallRuntime, FD_CLOEXEC};
    use crate::global::Global;
    use crate::runtime::RUNTIME;
    use crate::task::{InitImage, RunQueue, TaskState, WaitReason, USER_TIMESLICE_TICKS};
    use crate::user_mm::{Space, UserLayout};
    use crate::vfs::{procfs, Vfs};
    use alloc::borrow::Cow;
    use alloc::string::String;
    use alloc::vec::Vec;
    use rusnux_arch::{exceptions::TrapFrame, processor};
    use rusnux_linux_compat::errno::Errno;

    pub use rusnux_fs::exec::ExecArgs;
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
            let s = uaccess::copy_cstr_from_user(p, remaining).map_err(|e| {
                if e == Errno::ENAMETOOLONG {
                    Errno::E2BIG
                } else {
                    e
                }
            })?;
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
        let path = rt.read_cstr(filename, 256)?;
        let hook = *EXECVE_HOOK.lock();
        if let Some(hook) = hook {
            let next_sid = rt.mac_exec(&rt.absolute(&path))?;
            let code = hook(&path)?;
            rt.cred_mut().security.exec(next_sid);
            return Ok(code as usize);
        }
        Err(Errno::ENOENT)
    }

    impl KernelSyscallRuntime {
        /// Copy the three arguments of execve using the caller's page tables.
        pub fn exec_args(&self, args: [usize; 6]) -> Result<ExecArgs, Errno> {
            let path = self.read_cstr(args[0], 4096)?;
            if path.is_empty() {
                return Err(Errno::ENOENT);
            }
            Ok(ExecArgs {
                path,
                argv: strings(args[1])?,
                env: strings(args[2])?,
            })
        }

        /// Reads an executable regular file from the mounted VFS (fallback for writable tmpfs).
        pub fn vfs_read_executable(&self, path: &str) -> Result<Vec<u8>, Errno> {
            read_owned(self.vfs.as_ref().ok_or(Errno::ENOENT)?, path)
        }

        /// Install a new image and honor close-on-exec.
        pub fn commit_exec(&mut self, path: &str, brk: u64) {
            let mut to_put = alloc::vec::Vec::new();
            {
                let mut files = self.files.lock();
                for slot in files.fds.iter_mut() {
                    if slot
                        .as_ref()
                        .is_some_and(|fd| fd.fd_flags & FD_CLOEXEC != 0)
                    {
                        if let Some(entry) = slot.take() {
                            to_put.push(entry.file);
                        }
                    }
                }
            }
            for file in to_put {
                self.fput(file);
            }
            crate::tty_io::TTY.lock().serial_shell = true;
            self.set_exec_path(path);
            self.comm.fill(0);
            let name = path.rsplit('/').next().unwrap_or("").as_bytes();
            let n = name.len().min(15);
            self.comm[..n].copy_from_slice(&name[..n]);
            self.clear_child_tid = 0;
            self.robust_list_head = 0;
            self.robust_list_len = 0;
            self.sig_altstack = rusnux_linux_compat::types::SigAltStack {
                ss_flags: crate::runtime::SS_DISABLE,
                ..Default::default()
            };
            self.reset_for_process(brk, 0x0200_0000);
        }

        /// Configures the executable path reported by `readlinkat("/proc/self/exe", ...)`.
        pub fn set_exec_path(&mut self, path: &str) {
            self.exec_path.clear();
            self.exec_path.push_str(path);
        }

        /// Registers an optional `execve` handler for launching follow-up binaries.
        pub fn set_execve_hook(&mut self, hook: fn(path: &str) -> Result<i32, Errno>) {
            *EXECVE_HOOK.lock() = Some(hook);
        }
    }

    pub(crate) static EXECVE_HOOK: Global<Option<ExecveHookFn>> = Global::new(|| None);

    use rusnux_fs::exec::{read_executable, read_owned, Executable};
    fn exec_random() -> [u8; 16] {
        let mut bytes = [0; 16];
        crate::rng::fill_random(&mut bytes);
        bytes
    }
    /// Install the initial executable and reserve PID 1 before enabling preemption.
    ///
    /// # Safety
    /// Only the boot CPU may call this once, using validated RAM and device
    /// windows that keep the kernel mapped across the address space switch.
    pub unsafe fn prepare_init(
        layout: UserLayout,
        vfs: Vfs,
        bytes: &[u8],
        argv: &[&str],
        envp: &[&str],
    ) -> Result<InitImage, Errno> {
        let path = *argv.first().ok_or(Errno::EINVAL)?;
        let exe = Executable::resolve(
            &vfs,
            crate::vfs::normalize_abs,
            path,
            argv.iter().map(|s| String::from(*s)).collect(),
            Cow::Borrowed(bytes),
        )?;
        let exec_argv_refs: Vec<_> = exe.argv.iter().map(String::as_str).collect();
        let exec_path = &exe.path;
        let mut memory = Space::allocate(&layout)?;
        let loaded = memory.load(
            &layout,
            &exe.plan(exec_random(), path, &exec_argv_refs, envp),
        )?;
        let sched_id = {
            let mut lock = RUNTIME.lock();
            let rt = lock.as_mut().ok_or(Errno::EIO)?;
            rt.attach_vfs(vfs);
            rt.unwind_on_exit = true;
            memory.activate()?;
            memory.install(rt, exec_path, &loaded);
            let id = {
                let mut sched = crate::task::SCHEDULER.lock();
                sched.set_timeslice(USER_TIMESLICE_TICKS);
                let id = sched.spawn(
                    exec_path,
                    loaded.image.entry as usize,
                    loaded.image.stack_top as usize,
                );
                let _ = sched.pick_next();
                id
            };
            id
        };

        procfs::publish_process(1, 0, &exec_argv_refs, exec_path, &loaded);
        Ok(InitImage {
            layout,
            memory,
            sched_id,
            entry: loaded.image.entry,
            stack_top: loaded.image.stack_top,
        })
    }

    impl RunQueue {
        pub(crate) fn execve(
            &mut self,
            rt: &mut KernelSyscallRuntime,
            frame: &mut TrapFrame,
        ) -> Result<isize, Errno> {
            let a = rt.exec_args(frame.syscall_args())?;
            let next_sid = rt.mac_exec(&rt.absolute(&a.path))?;
            let vfs = rt.vfs.as_ref().ok_or(Errno::ENOENT)?;
            let bytes = read_executable(vfs, &rt.absolute(&a.path))?;
            let exe = Executable::resolve(vfs, |p| rt.absolute(p), &a.path, a.argv, bytes)?;
            for path in &exe.interpreters {
                rt.mac_path(path, true, &["execute"])?;
            }
            let env: Vec<_> = a.env.iter().map(String::as_str).collect();
            let argv: Vec<_> = exe.argv.iter().map(String::as_str).collect();
            let mut plan = exe.plan(exec_random(), &a.path, &argv, &env);
            plan.uid = rt.cred.uid;
            plan.gid = rt.cred.gid;
            plan.effective_ids = (rt.cred.euid, rt.cred.egid);
            let mut fresh = self.spare()?;
            let image = match fresh.load(&self.layout, &plan) {
                Ok(img) => img,
                Err(e) => {
                    self.spare.push(fresh);
                    return Err(e);
                }
            };
            self.active_mem.sync_tables();
            fresh.activate()?;
            fresh.install(rt, &exe.path, &image);
            rt.cred_mut().security.exec(next_sid);
            if let Some(task) = crate::task::SCHEDULER
                .lock()
                .get_mut(self.tasks[self.active_idx].sched_id)
            {
                task.creds.security.sid = next_sid;
            }
            rt.reset_sigactions_on_exec(rt.pid);
            procfs::publish_process(rt.pid, rt.ppid, &argv, &exe.path, &image);
            procfs::set_task_security(rt.pid, rt.cred.security);
            let old_mem = core::mem::replace(&mut self.active_mem, fresh);
            if let Some(vparent_pid) = self.tasks[self.active_idx].vfork_parent_pid.take() {
                if let Some(parent) = self.tasks.iter_mut().find(|t| t.pid == vparent_pid) {
                    parent.memory = Some(old_mem);
                    parent.vfork_waiting = false;
                    parent.state = TaskState::Ready;
                    parent.wait_reason = WaitReason::None;
                    parent.wakeup_deadline_ns = None;
                    let _ = crate::task::SCHEDULER.lock().wake_by_id(parent.sched_id);
                } else {
                    self.spare.push(old_mem);
                }
                self.update_ready_count();
            } else {
                self.spare.push(old_mem);
            }
            // The userspace runtime owns PT_TLS allocation and TP initialization.
            self.tasks[self.active_idx].tls = 0;
            // SAFETY: A successful exec starts without the old image's TLS.
            unsafe { processor::set_user_tls(0) };
            frame.reset_for_exec(
                image.image.entry,
                image.image.stack_top,
                self.preempt_enabled,
            );
            Ok(0)
        }
    }
}
