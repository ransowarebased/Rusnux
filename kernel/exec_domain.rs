use super::KernelSyscallRuntime;
use rusnux_linux_compat::errno::Errno;

pub(super) fn sys_personality(rt: &mut KernelSyscallRuntime, persona: u64) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    let prev = rt.personality;
    if persona != u64::from(u32::MAX) && persona != u64::MAX {
        rt.personality = persona as u32;
    }
    Ok(prev as usize)
}
