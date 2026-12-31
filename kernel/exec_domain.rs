use super::KernelSyscallRuntime;

pub(super) fn sys_personality(rt: &mut KernelSyscallRuntime, persona: u64) -> usize {
    let prev = rt.personality;
    if persona != u64::from(u32::MAX) && persona != u64::MAX {
        rt.personality = persona as u32;
    }
    prev as usize
}
