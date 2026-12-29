use super::{itimer, signal, task, uaccess, KernelSyscallRuntime};
use rusnux_arch_aarch64::usermode;
use rusnux_linux_compat::errno::Errno;

fn on_process_exit(rt: &mut KernelSyscallRuntime, status: i32) {
    rt.exit_status = Some(status);
    crate::runtime::binder_unregister_pid_all(rt.pid as i32);
    signal::clear_sigactions_on_exit(rt.pid);
    itimer::clear_itimers_on_exit(rt.pid);
    let _ = task::wake_child_exit(rt.ppid, rt.pid);
}

pub(super) fn sys_wait4(
    rt: &mut KernelSyscallRuntime,
    pid: i32,
    wstatus: usize,
    _options: i32,
    _rusage: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    let i = rt
        .zombies
        .iter()
        .position(|(p, _)| pid == -1 || pid == 0 || *p == pid as u64)
        .ok_or(Errno::ECHILD)?;
    let (child, status) = rt.zombies[i];
    if wstatus != 0 {
        uaccess::write_user_val(wstatus, status)?;
    }
    rt.zombies.remove(i);
    Ok(child as usize)
}

pub(super) fn sys_exit(rt: &mut KernelSyscallRuntime, status: i32) -> Result<usize, Errno> {
    on_process_exit(rt, status);
    if rt.unwind_on_exit && usermode::is_user_mode_active() {
        // SAFETY: `is_user_mode_active()` is true, indicating an active
        // `enter_user_mode` frame on this CPU to unwind back into EL1.
        unsafe { usermode::exit_user_mode(status) };
    }
    Ok(0)
}

pub(super) fn sys_exit_group(rt: &mut KernelSyscallRuntime, status: i32) -> Result<usize, Errno> {
    on_process_exit(rt, status);
    if rt.unwind_on_exit && usermode::is_user_mode_active() {
        // SAFETY: `is_user_mode_active()` is true, indicating an active
        // `enter_user_mode` frame on this CPU to unwind back into EL1.
        unsafe { usermode::exit_user_mode(status) };
    }
    Ok(0)
}

impl KernelSyscallRuntime {
    /// Handles `wait4(pid, wstatus, options, rusage)` for the child-first process runner.
    pub fn copy_out_wait_status(
        &mut self,
        pid: i32,
        wstatus: usize,
        options: i32,
        rusage: usize,
    ) -> Result<usize, Errno> {
        const WNOHANG: i32 = 1;
        const RUSAGE_SIZE: usize = 144;
        if self.zombies.is_empty() {
            return Err(Errno::ECHILD);
        }
        let idx = self
            .zombies
            .iter()
            .position(|(p, _)| pid <= 0 || *p == pid as u64);
        let Some(i) = idx else {
            return if (options & WNOHANG) != 0 {
                Ok(0)
            } else {
                Err(Errno::ECHILD)
            };
        };
        let (child, status) = self.zombies[i];
        if wstatus != 0 {
            uaccess::write_user_val(wstatus, status)?;
        }
        if rusage != 0 {
            let zeros = [0u8; RUSAGE_SIZE];
            uaccess::copy_to_user(rusage, &zeros)?;
        }
        self.zombies.remove(i);
        Ok(child as usize)
    }

    /// Returns `true` if `pid` matches a zombie awaiting reaping.
    pub fn has_zombie(&self, pid: u64) -> bool {
        self.zombies.iter().any(|(p, _)| *p == pid)
    }
}
