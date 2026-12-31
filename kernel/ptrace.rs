//! `ptrace(2)` is not implemented. Attach requests are still authorized, so
//! the policy answers before `ENOSYS` does.
use rusnux_security::selinux::hooks::MacHooks;
use super::KernelSyscallRuntime;
use rusnux_linux_compat::errno::Errno;

const PTRACE_TRACEME: usize = 0;
const PTRACE_ATTACH: usize = 16;
const PTRACE_SEIZE: usize = 0x4206;

pub(crate) fn sys_ptrace(
    rt: &mut KernelSyscallRuntime,
    request: usize,
    pid: i32,
) -> Result<usize, Errno> {
    if matches!(request, PTRACE_TRACEME | PTRACE_ATTACH | PTRACE_SEIZE) {
        let current = rt.cred.security.sid;
        let traceme = request == PTRACE_TRACEME;
        let other = if traceme {
            alloc::format!("{}", rt.ppid)
        } else {
            alloc::format!("{pid}")
        };
        let other = crate::vfs::procfs::task_sid(&other);
        let other = match other {
            Some(sid) => sid,
            None if traceme => crate::selinux_hooks::or_kernel(0),
            None => return Err(Errno::ESRCH),
        };
        let (tracer, tracee) = if traceme {
            (other, current)
        } else {
            (current, other)
        };
        rt.mac_ptrace(tracer, tracee)?;
    }
    Err(Errno::ENOSYS)
}
