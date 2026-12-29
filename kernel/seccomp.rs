use super::{
    uaccess, KernelSyscallRuntime, MAX_SECCOMP_FILTERS, MAX_SECCOMP_INSNS, SECCOMP_FILTER_FLAG_LOG,
    SECCOMP_FILTER_FLAG_SPEC_ALLOW, SECCOMP_FILTER_FLAG_TSYNC, SECCOMP_GET_ACTION_AVAIL,
    SECCOMP_MODE_FILTER, SECCOMP_MODE_STRICT, SECCOMP_SET_MODE_FILTER, SECCOMP_SET_MODE_STRICT,
};
use alloc::boxed::Box;
use core::mem::size_of;
use rusnux_linux_compat::dispatch::SyscallHandler;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::syscall_nr::{
    SYS_EXIT, SYS_EXIT_GROUP, SYS_READ, SYS_RT_SIGRETURN, SYS_WRITE,
};
use rusnux_security::seccomp::{
    SeccompData, SeccompError, SeccompFilterStack, SockFilter, AUDIT_ARCH_AARCH64,
    SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO, SECCOMP_RET_KILL_PROCESS, SECCOMP_RET_KILL_THREAD,
    SECCOMP_RET_LOG, SECCOMP_RET_TRACE, SECCOMP_RET_TRAP, SECCOMP_RET_USER_NOTIF,
};

const SECCOMP_KNOWN_FILTER_FLAGS: u32 =
    SECCOMP_FILTER_FLAG_TSYNC | SECCOMP_FILTER_FLAG_LOG | SECCOMP_FILTER_FLAG_SPEC_ALLOW;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct SockFprog {
    pub(super) len: u16,
    pub(super) _pad: [u8; 6],
    pub(super) filter: u64,
}

const _: () = assert!(size_of::<SockFprog>() == 16);

pub(super) fn sys_seccomp(
    rt: &mut KernelSyscallRuntime,
    op: u32,
    flags: u32,
    args: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    match op {
        SECCOMP_SET_MODE_STRICT => {
            if flags != 0 || args != 0 || rt.seccomp_mode == SECCOMP_MODE_FILTER {
                return Err(Errno::EINVAL);
            }
            rt.seccomp_mode = SECCOMP_MODE_STRICT;
            Ok(0)
        }
        SECCOMP_SET_MODE_FILTER => rt.install_seccomp_filter(flags, args),
        SECCOMP_GET_ACTION_AVAIL => {
            if flags != 0 {
                return Err(Errno::EINVAL);
            }
            if args == 0 {
                return Err(Errno::EFAULT);
            }
            let action: u32 = uaccess::read_user_val(args)?;
            match action {
                SECCOMP_RET_KILL_PROCESS
                | SECCOMP_RET_KILL_THREAD
                | SECCOMP_RET_TRAP
                | SECCOMP_RET_ERRNO
                | SECCOMP_RET_USER_NOTIF
                | SECCOMP_RET_TRACE
                | SECCOMP_RET_LOG
                | SECCOMP_RET_ALLOW => Ok(0),
                _ => Err(Errno::EOPNOTSUPP),
            }
        }
        _ => Err(Errno::EINVAL),
    }
}

fn seccomp_to_errno(err: SeccompError) -> Errno {
    match err {
        SeccompError::StackFull => Errno::ENOMEM,
        _ => Errno::EINVAL,
    }
}

impl KernelSyscallRuntime {
    /// Apply normal syscall entry policy before replacing the exception frame.
    pub fn check_process_call(&mut self, nr: usize, args: [usize; 6]) -> Result<(), Errno> {
        self.on_syscall_enter(rusnux_linux_compat::dispatch::SyscallTraceEvent {
            nr,
            name: rusnux_linux_compat::syscall_nr::syscall_name(nr),
            args,
            ret: None,
        });
        self.seccomp_guard()
    }

    /// Returns the active `seccomp` mode (`0` disabled, `1` strict, `2` filter).
    pub const fn seccomp_mode(&self) -> u32 {
        self.seccomp_mode
    }

    /// Evaluates active `seccomp` policy against `(nr, args)` without mutating state.
    pub fn evaluate_seccomp(&self, nr: usize, args: [usize; 6]) -> u32 {
        match self.seccomp_mode {
            SECCOMP_MODE_STRICT => match nr {
                SYS_READ | SYS_WRITE | SYS_EXIT | SYS_EXIT_GROUP | SYS_RT_SIGRETURN => {
                    SECCOMP_RET_ALLOW
                }
                _ => SECCOMP_RET_KILL_THREAD,
            },
            SECCOMP_MODE_FILTER => {
                let Some(ref stack) = self.seccomp_stack else {
                    return SECCOMP_RET_ALLOW;
                };
                let data = SeccompData {
                    nr: nr as i32,
                    arch: AUDIT_ARCH_AARCH64,
                    instruction_pointer: 0,
                    args: [
                        args[0] as u64,
                        args[1] as u64,
                        args[2] as u64,
                        args[3] as u64,
                        args[4] as u64,
                        args[5] as u64,
                    ],
                };
                stack.evaluate(&data)
            }
            _ => SECCOMP_RET_ALLOW,
        }
    }

    pub(super) fn seccomp_guard(&self) -> Result<(), Errno> {
        if let Some(err) = self.seccomp_blocked {
            return Err(err);
        }
        Ok(())
    }

    pub(super) fn install_seccomp_filter(
        &mut self,
        flags: u32,
        fprog_ptr: usize,
    ) -> Result<usize, Errno> {
        if self.seccomp_mode == SECCOMP_MODE_STRICT {
            return Err(Errno::EINVAL);
        }
        if (flags & !SECCOMP_KNOWN_FILTER_FLAGS) != 0 {
            return Err(Errno::EINVAL);
        }
        if !self.no_new_privs && self.euid != 0 {
            return Err(Errno::EACCES);
        }
        if fprog_ptr == 0 {
            return Err(Errno::EFAULT);
        }
        let fprog: SockFprog = uaccess::read_user_val(fprog_ptr)?;
        let count = fprog.len as usize;
        if count == 0 || count > MAX_SECCOMP_INSNS || fprog.filter == 0 {
            return Err(Errno::EINVAL);
        }
        let mut insns = alloc::vec![SockFilter::default(); count];
        let byte_len = count
            .checked_mul(size_of::<SockFilter>())
            .ok_or(Errno::EINVAL)?;
        uaccess::validate_user_range(fprog.filter as usize, byte_len, false)?;
        for (i, slot) in insns.iter_mut().enumerate() {
            let addr = (fprog.filter as usize)
                .checked_add(i * size_of::<SockFilter>())
                .ok_or(Errno::EFAULT)?;
            *slot = uaccess::read_user_val(addr)?;
        }
        let stack = self.seccomp_stack.get_or_insert_with(|| {
            Box::new(SeccompFilterStack::<MAX_SECCOMP_FILTERS, MAX_SECCOMP_INSNS>::new())
        });
        stack.push_filter(&insns).map_err(seccomp_to_errno)?;
        self.seccomp_mode = SECCOMP_MODE_FILTER;
        Ok(0)
    }
}
