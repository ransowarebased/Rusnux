//! Per-process x86-64 state set from user space.

use rusnux_arch_x86::mmu::USER_VA_LIMIT;
use rusnux_arch_x86::processor;
use rusnux_uapi::errno::Errno;

const ARCH_SET_FS: usize = 0x1002;
const ARCH_GET_FS: usize = 0x1003;

/// `arch_prctl`. `put_user` stores a value at a user address.
///
/// `ARCH_SET_GS` and `ARCH_GET_GS` are refused: the user `GS` base is not
/// switched between tasks yet.
pub fn do_arch_prctl_64(
    option: usize,
    arg: usize,
    put_user: impl FnOnce(usize, u64) -> Result<(), Errno>,
) -> Result<usize, Errno> {
    match option {
        ARCH_SET_FS if arg >= USER_VA_LIMIT => Err(Errno::EPERM),
        ARCH_SET_FS => {
            // SAFETY: `arg` is a canonical user address.
            unsafe { processor::set_user_tls(arg as u64) };
            Ok(0)
        }
        ARCH_GET_FS => put_user(arg, processor::get_user_tls()).map(|()| 0),
        _ => Err(Errno::EINVAL),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_kernel_fs_base_and_unknown_options() {
        let put = |_, _| Ok(());
        assert_eq!(do_arch_prctl_64(ARCH_SET_FS, USER_VA_LIMIT, put), Err(Errno::EPERM));
        assert_eq!(do_arch_prctl_64(0, 0, put), Err(Errno::EINVAL));
        assert_eq!(do_arch_prctl_64(ARCH_GET_FS, 0, |_, _| Err(Errno::EFAULT)), Err(Errno::EFAULT));
    }
}
