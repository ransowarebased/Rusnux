#![no_std]
//! Linux user-space ABI (`include/uapi`): errno values, `#[repr(C)]`
//! structures, ioctl encoding and flag constants. [`syscall_nr`] and [`Stat`]
//! follow `asm-generic`; [`asm_x86`] holds the x86-64 ones. Both are always
//! compiled and `rusnux-arch` selects the pair in use.

/// Constants shared by every architecture using `asm-generic`.
pub mod asm_generic {
    pub use crate::{fcntl, ioctl, ioctls, poll, termbits};
}
#[path = "asm-generic/errno.rs"]
pub mod errno;
#[path = "asm-generic/fcntl.rs"]
pub mod fcntl;
#[path = "asm-generic/ioctl.rs"]
pub mod ioctl;
#[path = "asm-generic/ioctls.rs"]
pub mod ioctls;
#[path = "asm-generic/poll.rs"]
pub mod poll;
#[path = "asm-generic/termbits.rs"]
pub mod termbits;
#[path = "asm-generic/unistd.rs"]
pub mod syscall_nr;
/// x86-64 definitions from `include/uapi/asm-x86`.
#[path = "asm-x86"]
pub mod asm_x86 {
    pub mod stat;
    pub mod unistd_64;
}
/// Constants from `include/uapi/linux`.
pub mod linux {
    /// Android UAPI headers (`include/uapi/linux/android`).
    pub mod android {
        pub mod binder;
    }
    #[allow(missing_docs)]
    pub mod bpf;
    pub mod capability;
    pub mod sched;
    pub mod fs;
    pub mod msm_kgsl;
    pub mod prctl;
    pub mod seccomp;
    pub mod stat;
}
/// Sound UAPI headers (`include/uapi/sound`).
pub mod sound {
    pub mod asound;
}
#[path = "linux/types.rs"]
pub mod types;

pub use errno::Errno;
pub use syscall_nr::syscall_name;
pub use types::{
    ioc, ioc_dir, ioc_nr, ioc_size, ioc_type, ior, iow, iowr, AuxvType, CloneFlags, EpollEvent,
    FutexOp, IoVec, IoctlDir, KernelSigAction, LinuxDirent64, MmapFlags, MmapProt, Rlimit,
    SigAltStack, Stat, StatFs, Sysinfo, Timespec, Timeval, UtsName,
};

#[cfg(test)]
mod tests {
    use crate::asm_x86::{stat::Stat as X86Stat, unistd_64 as x86};
    use crate::{syscall_nr as generic, Stat};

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
        ];
        for (nr, expected) in known {
            assert_eq!(nr, expected);
        }
        assert_eq!(x86::syscall_name(1), "write");
        assert_eq!(x86::syscall_name(335), "unknown");
    }

    #[test]
    fn x86_64_table_has_every_generic_call() {
        for name in (0..=440).map(generic::syscall_name) {
            assert!(
                name == "unknown" || (0..=440).any(|nr| x86::syscall_name(nr) == name),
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
        assert_eq!((user.st_ino, user.st_mode, user.st_nlink), (7, 0o100_644, 2));
        assert_eq!((user.st_blksize, user.st_ctime_nsec), (4096, 9));
    }
}
