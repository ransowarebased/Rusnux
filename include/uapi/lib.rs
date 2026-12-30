#![no_std]
//! Linux user-space ABI (`include/uapi`): errno values, `#[repr(C)]`
//! structures, ioctl encoding and flag constants. System call numbers come
//! from the architecture and are re-exported as [`syscall_nr`].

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
