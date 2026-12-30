#![no_std]
//! Linux user-space ABI (`include/uapi`): errno values, `#[repr(C)]`
//! structures, ioctl encoding and flag constants. [`syscall_nr`] and [`Stat`]
//! follow `asm-generic`; [`asm_arm64`] and [`asm_x86`] hold what each
//! architecture defines itself. All are always compiled, and
//! `rusnux_arch::abi` selects the set in use.

pub mod asm_generic;
pub use asm_generic::{errno, ioctl, ioctls, poll, termbits, unistd as syscall_nr};
/// ARM64 definitions from `include/uapi/asm_arm64`.
pub mod asm_arm64 {
    pub mod fcntl;
}
/// x86-64 definitions from `include/uapi/asm_x86`.
pub mod asm_x86 {
    pub mod stat;
    pub mod unistd_64;
}
pub mod linux;
/// Sound UAPI headers (`include/uapi/sound`).
pub mod sound {
    pub mod asound;
}
pub use linux::types;

pub use errno::Errno;
pub use syscall_nr::syscall_name;
pub use types::{
    ioc, ioc_dir, ioc_nr, ioc_size, ioc_type, ior, iow, iowr, AuxvType, CloneFlags, FutexOp, IoVec,
    IoctlDir, KernelSigAction, LinuxDirent64, MmapFlags, MmapProt, Rlimit, SigAltStack, Stat,
    StatFs, Sysinfo, Timespec, Timeval, UtsName,
};

#[cfg(test)]
mod tests {
    use crate::asm_arm64::fcntl as arm64_fcntl;
    use crate::asm_generic::{fcntl, unistd as generic};
    use crate::asm_x86::{stat::Stat as X86Stat, unistd_64 as x86};
    use crate::{ioctls, Stat};

    #[test]
    fn open_flags_match_linux_abi() {
        // include/uapi/asm-generic/fcntl.h, also used by x86.
        assert_eq!(fcntl::O_DIRECT, 1 << 14);
        assert_eq!(fcntl::O_LARGEFILE, 1 << 15);
        assert_eq!(fcntl::O_DIRECTORY, 1 << 16);
        assert_eq!(fcntl::O_NOFOLLOW, 1 << 17);
        // arch/arm64/include/uapi/asm/fcntl.h
        assert_eq!(arm64_fcntl::O_DIRECTORY, 1 << 14);
        assert_eq!(arm64_fcntl::O_NOFOLLOW, 1 << 15);
        assert_eq!(arm64_fcntl::O_DIRECT, 1 << 16);
        assert_eq!(arm64_fcntl::O_LARGEFILE, 1 << 17);
        // Everything else is shared.
        assert_eq!(arm64_fcntl::O_CLOEXEC, 1 << 19);
        assert_eq!(arm64_fcntl::O_PATH, 1 << 21);
    }

    #[test]
    fn tty_ioctl_constants() {
        assert_eq!(ioctls::TCGETS, 0x5401);
        assert_eq!(ioctls::TCSETS, 0x5402);
        assert_eq!(ioctls::TCSETSW, 0x5403);
        assert_eq!(ioctls::TCSETSF, 0x5404);
        assert_eq!(ioctls::TIOCGPGRP, 0x540f);
        assert_eq!(ioctls::TIOCSPGRP, 0x5410);
        assert_eq!(ioctls::TIOCGWINSZ, 0x5413);
        assert_eq!(ioctls::TIOCSWINSZ, 0x5414);
    }

    #[test]
    fn x86_64_syscall_numbers() {
        let known = [
            (x86::SYS_READ, 0),
            (x86::SYS_STAT, 4),
            (x86::SYS_MMAP, 9),
            (x86::SYS_RT_SIGRETURN, 15),
            (x86::SYS_CLONE, 56),
            (x86::SYS_EXECVE, 59),
            (x86::SYS_ARCH_PRCTL, 158),
            (x86::SYS_FUTEX, 202),
            (x86::SYS_EXIT_GROUP, 231),
            (x86::SYS_OPENAT, 257),
            (x86::SYS_NEWFSTATAT, 262),
            (x86::SYS_RSEQ, 334),
            (x86::SYS_CLONE3, 435),
            (x86::SYS_FCHMODAT2, 452),
            (generic::SYS_FCHMODAT2, 452),
        ];
        for (nr, expected) in known {
            assert_eq!(nr, expected);
        }
        assert_eq!(x86::syscall_name(1), "write");
        assert_eq!(x86::syscall_name(335), "unknown");
    }

    #[test]
    fn x86_64_table_has_every_generic_call() {
        for name in (0..=452).map(generic::syscall_name) {
            assert!(
                name == "unknown" || (0..=452).any(|nr| x86::syscall_name(nr) == name),
                "{name}"
            );
        }
    }

    #[test]
    fn x86_64_stat_conversion() {
        let st = Stat {
            st_ino: 7,
            st_mode: 0o100_644,
            st_nlink: 2,
            st_blksize: 4096,
            st_ctime_nsec: 9,
            ..Stat::default()
        };
        let user = X86Stat::from(st);
        assert_eq!(core::mem::size_of_val(&user), 144);
        assert_eq!(
            (user.st_ino, user.st_mode, user.st_nlink),
            (7, 0o100_644, 2)
        );
        assert_eq!((user.st_blksize, user.st_ctime_nsec), (4096, 9));
    }
}
