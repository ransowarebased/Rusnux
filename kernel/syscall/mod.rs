//! Real EL1 process and Linux AArch64 syscall runtime backed by kernel state.
//!
//! Implements [`rusnux_linux_compat::dispatch::SyscallHandler`] so EL0 binaries
//! (such as `init-smoke`) can execute real `svc #0` syscalls (`write`, `read`,
//! `openat`, `close`, `fstat`, `uname`, `getpid`/`gettid`/`getuid`, `brk`,
//! `mmap`/`munmap`/`mprotect`, `clock_gettime`, `nanosleep`, `epoll_*`,
//! `futex`, `clone`, `wait4`, `ioctl`, `exit`/`exit_group`).

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::mem::size_of;

use rusnux_arch_aarch64::mmu::{PageFlags, PageTableAllocator, PageTableBuilder, PAGE_SIZE};
use rusnux_arch_aarch64::{timer, usermode};
use rusnux_fs::{ext4::EXT4_MAX_PATH_LEN, BlockDevice, Ext4Volume, StorageError};
use rusnux_ipc::ashmem::{
    AshmemError, AshmemIoctlArg, AshmemPin, AshmemRegion, ASHMEM_GET_NAME, ASHMEM_GET_PIN_STATUS,
    ASHMEM_GET_PROT_MASK, ASHMEM_GET_SIZE, ASHMEM_NAME_LEN, ASHMEM_PIN, ASHMEM_PURGE_ALL_CACHES,
    ASHMEM_SET_NAME, ASHMEM_SET_PROT_MASK, ASHMEM_SET_SIZE, ASHMEM_UNPIN,
};
use rusnux_ipc::binder::{
    BinderContext, BinderDomain, BinderError, BinderVersion, BinderWriteRead, FlatBinderObject,
    BINDER_SET_CONTEXT_MGR, BINDER_SET_CONTEXT_MGR_EXT, BINDER_SET_MAX_THREADS, BINDER_THREAD_EXIT,
    BINDER_VERSION, BINDER_WRITE_READ,
};
use rusnux_linux_compat::dispatch::{write_default_utsname, SyscallHandler};
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::syscall_nr::{
    SYS_EXIT, SYS_EXIT_GROUP, SYS_PERSONALITY, SYS_READ, SYS_RT_SIGRETURN, SYS_UMASK, SYS_WRITE,
};
use rusnux_linux_compat::types::{
    EpollEvent, FutexOp, IoVec, MmapFlags, MmapProt, Rlimit, SigAltStack, Stat as AbiStat,
    StatFs, Sysinfo, Timespec, Timeval, UtsName,
};
use rusnux_net::inet::{InetAddr, InetSocketTable};
use rusnux_net::loopback;
use rusnux_net::netbuf::NetError;
use rusnux_net::netlink::NetlinkSocketTable;
use rusnux_security::seccomp::{
    seccomp_ret_action, seccomp_ret_data, SeccompData, SeccompError, SeccompFilterStack,
    SockFilter, AUDIT_ARCH_AARCH64, SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO,
    SECCOMP_RET_KILL_PROCESS, SECCOMP_RET_KILL_THREAD, SECCOMP_RET_LOG, SECCOMP_RET_TRACE,
    SECCOMP_RET_TRAP, SECCOMP_RET_USER_NOTIF,
};
use rusnux_security::selinux::{SelinuxError, SelinuxState, POLICYDB_EXT_HEADER_LEN};

use crate::console;
use crate::elf::{Elf64Image, PF_R, PF_W, PF_X};
use crate::mm::pmm::PMM;
use crate::mm::vmm::{AddressSpace, VmArea, VmKind, VmProt};
use crate::task::Scheduler;
use crate::vfs::{DevFs, NodeKind, ProcFs, SysFs, Vfs, VfsError};

#[path = "../../net/unix/af_unix.rs"]
mod af_unix;
mod exec;
mod handler;
mod fork;
pub use fork::{ParentState,ExecArgs};
mod memfd;
#[path = "../../fs/pipe.rs"]
mod pipe;
mod selftest;
mod uaccess;

pub use af_unix::UnixSocketTable;
pub use exec::{
    load_dynamic_elf_user_image_with_backing, load_elf_user_image,
    load_elf_user_image_with_backing, run_elf_in_el0, DynamicLoadPlan, LoadedDynamicUserImage,
    LoadedUserImage, DEFAULT_EXE_LOAD_BIAS, DEFAULT_INTERP_LOAD_BIAS,
};
use memfd::MemfdTable;
pub use pipe::PipeTable;
pub use selftest::{selftest_runtime_android, selftest_runtime_phase2, selftest_runtime_phase3};

/// Maximum number of open file descriptors per process runtime.
pub const MAX_FDS: usize = 128;
/// Maximum number of descriptors registered in a single epoll instance.
pub const MAX_EPOLL_EVENTS: usize = 16;
/// Maximum number of concurrent pending futex waiters tracked by the runtime.
pub const MAX_FUTEX_WAITERS: usize = 16;
/// Special `dirfd` sentinel indicating paths are resolved relative to the current directory.
pub const AT_FDCWD: i32 = -100;

/// Default initial program break virtual address for newly launched EL0 processes.
pub const DEFAULT_USER_BRK_BASE: u64 = 0x0060_0000;
/// Default starting virtual address for anonymous `mmap` allocations.
pub const DEFAULT_USER_MMAP_BASE: u64 = 0x0070_0000;
/// Default top virtual address of the initial EL0 user stack.
pub const DEFAULT_USER_STACK_TOP: u64 = 0x0080_0000;
/// Default number of 4 KiB pages mapped for the initial EL0 user stack.
pub const DEFAULT_USER_STACK_PAGES: usize = 4;

const CLOCK_REALTIME: i32 = 0;
const CLOCK_MONOTONIC: i32 = 1;
const CLOCK_MONOTONIC_RAW: i32 = 4;
const CLOCK_BOOTTIME: i32 = 7;

const EPOLL_CTL_ADD: i32 = 1;
const EPOLL_CTL_DEL: i32 = 2;
const EPOLL_CTL_MOD: i32 = 3;
const EPOLLIN: u32 = 0x001;
const EPOLLOUT: u32 = 0x004;

// Open / descriptor flags (Linux AArch64 ABI).
const O_ACCMODE: i32 = 0o3;
const O_RDONLY: i32 = 0o0;
const O_CREAT: i32 = 0o100;
const O_EXCL: i32 = 0o200;
const O_TRUNC: i32 = 0o1_000;
const O_APPEND: i32 = 0o2_000;
const O_DIRECTORY: i32 = 0o200_000;
const O_NOFOLLOW: i32 = 0o400_000;
const O_CLOEXEC: i32 = 0o2_000_000;
const O_NONBLOCK: i32 = 0o4_000;
const FD_CLOEXEC: i32 = 1;
const AT_SYMLINK_NOFOLLOW: i32 = 0x100;
const AT_REMOVEDIR: i32 = 0x200;
const RENAME_NOREPLACE: u32 = 1;
const UTIME_NOW: i64 = (1 << 30) - 1;
const UTIME_OMIT: i64 = (1 << 30) - 2;
const S_IFMT: u32 = 0o170_000;
const S_IFIFO: u32 = 0o010_000;
const S_IFCHR: u32 = 0o020_000;
const S_IFDIR: u32 = 0o040_000;
const S_IFBLK: u32 = 0o060_000;
const S_IFREG: u32 = 0o100_000;
const S_IFSOCK: u32 = 0o140_000;
const SIOCGIFCONF: u32 = 0x8912;

// `fcntl` commands.
const F_DUPFD: i32 = 0;
const F_GETFD: i32 = 1;
const F_SETFD: i32 = 2;
const F_GETFL: i32 = 3;
const F_SETFL: i32 = 4;
const F_GETLK: i32 = 5;
const F_SETLK: i32 = 6;
const F_SETLKW: i32 = 7;
const F_SETOWN: i32 = 8;
const F_GETOWN: i32 = 9;
const F_OFD_GETLK: i32 = 36;
const F_OFD_SETLK: i32 = 37;
const F_OFD_SETLKW: i32 = 38;
const F_DUPFD_CLOEXEC: i32 = 1030;
const F_UNLCK: i16 = 2;

// `flock` operations.
const LOCK_SH: i32 = 1;
const LOCK_EX: i32 = 2;
const LOCK_NB: i32 = 4;
const LOCK_UN: i32 = 8;

// `poll` / `ppoll` event flags (Linux AArch64 ABI).
const POLLIN: i16 = 0x0001;
const POLLOUT: i16 = 0x0004;
const POLLHUP: i16 = 0x0010;
const POLLNVAL: i16 = 0x0020;

// `ioctl` TTY / descriptor requests (Linux AArch64 ABI).
const TCGETS: u32 = 0x5401;
const TCSETS: u32 = 0x5402;
const TCSETSW: u32 = 0x5403;
const TCSETSF: u32 = 0x5404;
const TCSBRK: u32 = 0x5409;
const TCXONC: u32 = 0x540a;
const TCFLSH: u32 = 0x540b;
const TIOCSCTTY: u32 = 0x540e;
const TIOCGPGRP: u32 = 0x540f;
const TIOCSPGRP: u32 = 0x5410;
const TIOCGWINSZ: u32 = 0x5413;
const TIOCSWINSZ: u32 = 0x5414;
const FIONREAD: u32 = 0x541b;
const TIOCNOTTY: u32 = 0x5422;
const TIOCGSID: u32 = 0x5429;
const TCGETS2: u32 = 0x802c_542a;
const TCSETS2: u32 = 0x402c_542b;
const FIONCLEX: u32 = 0x5450;
const FIOCLEX: u32 = 0x5451;
const FIONBIO: u32 = 0x5421;

// `eventfd2` flags.
const EFD_SEMAPHORE: i32 = 1;
const EFD_CLOEXEC: i32 = O_CLOEXEC;
const EFD_NONBLOCK: i32 = O_NONBLOCK;
const MAX_EVENTFDS: usize = 16;

// `sigprocmask` how values.
const SIG_BLOCK: i32 = 0;
const SIG_UNBLOCK: i32 = 1;
const SIG_SETMASK: i32 = 2;

// `getpriority` / `setpriority` targets.
const PRIO_PROCESS: i32 = 0;
const PRIO_PGRP: i32 = 1;
const PRIO_USER: i32 = 2;

// `clock_nanosleep` flags.
const TIMER_ABSTIME: i32 = 1;

// `termios` flags used by console `read` / `ppoll`.
const ICRNL: u32 = 0x0100;
const ICANON: u32 = 0x0002;
const ECHO: u32 = 0x0008;

// `statx` mask.
const STATX_BASIC_STATS: u32 = 0x07ff;

// `rlimit` slots.
const RLIM_NLIMITS: usize = 16;
const RLIMIT_NOFILE_IDX: usize = RLIMIT_NOFILE as usize;
const RLIMIT_STACK_IDX: usize = RLIMIT_STACK as usize;

// `mremap` flags.
const MREMAP_MAYMOVE: u32 = 1;

// `sigaltstack` flags.
const SS_DISABLE: i32 = 2;

// `lseek` whence values.
const SEEK_SET: i32 = 0;
const SEEK_CUR: i32 = 1;
const SEEK_END: i32 = 2;

// `prctl` options.
const PR_GET_DUMPABLE: i32 = 3;
const PR_SET_DUMPABLE: i32 = 4;
const PR_SET_NAME: i32 = 15;
const PR_GET_NAME: i32 = 16;
const PR_GET_SECCOMP: i32 = 21;
const PR_SET_SECCOMP: i32 = 22;
const PR_SET_NO_NEW_PRIVS: i32 = 38;
const PR_GET_NO_NEW_PRIVS: i32 = 39;
/// Android Bionic VMA naming extension (`PR_SET_VMA`).
const PR_SET_VMA: i32 = 0x5356_4d41;

// `seccomp` modes, operations, and flags (Linux AArch64 ABI).
const SECCOMP_MODE_DISABLED: u32 = 0;
const SECCOMP_MODE_STRICT: u32 = 1;
const SECCOMP_MODE_FILTER: u32 = 2;
const SECCOMP_SET_MODE_STRICT: u32 = 0;
const SECCOMP_SET_MODE_FILTER: u32 = 1;
const SECCOMP_GET_ACTION_AVAIL: u32 = 2;
const SECCOMP_FILTER_FLAG_TSYNC: u32 = 1 << 0;
const SECCOMP_FILTER_FLAG_LOG: u32 = 1 << 1;
const SECCOMP_FILTER_FLAG_SPEC_ALLOW: u32 = 1 << 2;
const SECCOMP_KNOWN_FILTER_FLAGS: u32 =
    SECCOMP_FILTER_FLAG_TSYNC | SECCOMP_FILTER_FLAG_LOG | SECCOMP_FILTER_FLAG_SPEC_ALLOW;
/// Maximum number of stacked classic BPF seccomp filters per runtime.
pub const MAX_SECCOMP_FILTERS: usize = 8;
/// Maximum instructions per seccomp filter installed into the runtime.
pub const MAX_SECCOMP_INSNS: usize = 64;
/// Maximum number of concurrent `/dev/ashmem` instances per runtime.
pub const MAX_ASHMEM: usize = 8;
/// Maximum byte size permitted for an in-kernel ashmem backing buffer.
pub const MAX_ASHMEM_BACKING_SIZE: usize = 64 * 1024;
const MAX_BINDER_RW_BUF: usize = 4096;
const MAX_SELINUX_NODE_WRITE: usize = 256;
const SELINUX_FS_PREFIX: &str = "/sys/fs/selinux/";

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct SockFprog {
    len: u16,
    _pad: [u8; 6],
    filter: u64,
}

const _: () = assert!(size_of::<SockFprog>() == 16);

// Socket constants (`AF_UNIX`, `AF_INET`, `AF_INET6`, `AF_NETLINK`).
const AF_UNIX: i32 = 1;
const AF_INET: i32 = 2;
const AF_INET6: i32 = 10;
const AF_NETLINK: i32 = 16;
const SOCK_STREAM: i32 = 1;
const SOCK_TYPE_MASK: i32 = 0xf;
const SOCK_NONBLOCK: i32 = 0o4_000;
const SOCK_CLOEXEC: i32 = 0o2_000_000;
const POLLERR: i16 = 0x0008;

// `SYS_FTRUNCATE` on AArch64 (routed via `sys_unhandled` so `kernel/compat` stays untouched).
const SYS_FTRUNCATE_NR: usize = 46;

// `newfstatat` / `faccessat2` flags (Linux AArch64 ABI).
const AT_EMPTY_PATH: i32 = 0x1000;

// `rlimit` resource constants (Linux AArch64 ABI).
const RLIMIT_STACK: u32 = 3;
const RLIMIT_NOFILE: u32 = 7;
const DEFAULT_STACK_RLIMIT: u64 = 8 * 1024 * 1024;
const DEFAULT_NOFILE_RLIMIT: u64 = 1024;
const RLIM_INFINITY: u64 = u64::MAX;

/// Number of sticky bootstrap entries captured from the start of a trace session.
pub const SYSCALL_TRACE_HEAD: usize = 32;
/// Number of rolling tail entries captured at the end of a trace session.
pub const SYSCALL_TRACE_TAIL: usize = 32;
/// Total capacity of the compact syscall trace ring (`32` head + `32` tail).
pub const MAX_SYSCALL_TRACE: usize = SYSCALL_TRACE_HEAD + SYSCALL_TRACE_TAIL;

/// Compact syscall trace record stored inside [`KernelSyscallRuntime`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SyscallTraceEntry {
    /// AArch64 syscall number (`x8`).
    pub nr: u32,
    /// First argument (`x0`).
    pub arg0: u64,
    /// Second argument (`x1`).
    pub arg1: u64,
    /// Third argument (`x2`).
    pub arg2: u64,
    /// Signed Linux ABI return value (`>= 0` or `-errno`).
    pub ret: i64,
}

/// Summary counters for the active syscall trace buffer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SyscallTraceSummary {
    /// Total syscalls recorded since the last [`KernelSyscallRuntime::reset_trace`].
    pub total_syscalls: u64,
    /// Number of recorded calls that returned `-ENOSYS`.
    pub unhandled_count: u64,
    /// First syscall number that returned `-ENOSYS`, if any.
    pub first_unhandled_nr: Option<u32>,
    /// Number of sticky head entries currently stored (`0..=32`).
    pub head_len: usize,
    /// Number of rolling tail entries currently stored (`0..=32`).
    pub tail_len: usize,
}

struct SyscallTraceBuffer {
    head: [SyscallTraceEntry; SYSCALL_TRACE_HEAD],
    head_len: usize,
    tail: [SyscallTraceEntry; SYSCALL_TRACE_TAIL],
    tail_len: usize,
    tail_pos: usize,
    ordered: [SyscallTraceEntry; MAX_SYSCALL_TRACE],
    ordered_len: usize,
    total_syscalls: u64,
    unhandled_count: u64,
    first_unhandled_nr: Option<u32>,
}

impl SyscallTraceBuffer {
    const fn new() -> Self {
        let empty = SyscallTraceEntry {
            nr: 0,
            arg0: 0,
            arg1: 0,
            arg2: 0,
            ret: 0,
        };
        Self {
            head: [empty; SYSCALL_TRACE_HEAD],
            head_len: 0,
            tail: [empty; SYSCALL_TRACE_TAIL],
            tail_len: 0,
            tail_pos: 0,
            ordered: [empty; MAX_SYSCALL_TRACE],
            ordered_len: 0,
            total_syscalls: 0,
            unhandled_count: 0,
            first_unhandled_nr: None,
        }
    }

    fn reset(&mut self) {
        self.head_len = 0;
        self.tail_len = 0;
        self.tail_pos = 0;
        self.ordered_len = 0;
        self.total_syscalls = 0;
        self.unhandled_count = 0;
        self.first_unhandled_nr = None;
    }

    fn record(&mut self, nr: usize, args: [usize; 6], ret: isize) {
        let entry = SyscallTraceEntry {
            nr: nr as u32,
            arg0: args[0] as u64,
            arg1: args[1] as u64,
            arg2: args[2] as u64,
            ret: ret as i64,
        };
        self.total_syscalls = self.total_syscalls.saturating_add(1);
        if ret == Errno::ENOSYS.as_isize() {
            self.unhandled_count = self.unhandled_count.saturating_add(1);
            if self.first_unhandled_nr.is_none() {
                self.first_unhandled_nr = Some(nr as u32);
            }
        }
        if self.head_len < SYSCALL_TRACE_HEAD {
            self.head[self.head_len] = entry;
            self.head_len += 1;
        } else {
            self.tail[self.tail_pos] = entry;
            self.tail_pos = (self.tail_pos + 1) % SYSCALL_TRACE_TAIL;
            if self.tail_len < SYSCALL_TRACE_TAIL {
                self.tail_len += 1;
            }
        }
        self.sync_ordered();
    }

    fn sync_ordered(&mut self) {
        let mut idx = 0usize;
        let mut i = 0usize;
        while i < self.head_len {
            self.ordered[idx] = self.head[i];
            idx += 1;
            i += 1;
        }
        let start = if self.tail_len == SYSCALL_TRACE_TAIL {
            self.tail_pos
        } else {
            0
        };
        let mut j = 0usize;
        while j < self.tail_len {
            let slot = (start + j) % SYSCALL_TRACE_TAIL;
            self.ordered[idx] = self.tail[slot];
            idx += 1;
            j += 1;
        }
        self.ordered_len = idx;
    }

    fn entries(&self) -> &[SyscallTraceEntry] {
        &self.ordered[..self.ordered_len]
    }

    const fn summary(&self) -> SyscallTraceSummary {
        SyscallTraceSummary {
            total_syscalls: self.total_syscalls,
            unhandled_count: self.unhandled_count,
            first_unhandled_nr: self.first_unhandled_nr,
            head_len: self.head_len,
            tail_len: self.tail_len,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct CapUserHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct CapUserData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

// Linux capability v3 constant (kept alongside `CapUserHeader`).
const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

// Linux scheduling policy constants (`sched_*`).
const SCHED_NORMAL: i32 = 0;
const SCHED_FIFO: i32 = 1;
const SCHED_RR: i32 = 2;
const SCHED_MAX_POLICY: i32 = 6;
const DEFAULT_CPU_COUNT: usize = 8;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct SchedParam {
    sched_priority: i32,
}

const _: () = assert!(size_of::<SchedParam>() == 4);

/// Maximum number of concurrent pipes in [`PipeTable`].
pub const MAX_PIPES: usize = 32;
/// Ring buffer capacity in bytes for each pipe.
pub const PIPE_BUF_CAP: usize = 65536;
/// Maximum number of concurrent anonymous `memfd` objects.
pub const MAX_MEMFDS: usize = 8;
/// Maximum size in bytes permitted for a single `memfd` object.
pub const MAX_MEMFD_SIZE: usize = 64 * 1024;
/// Maximum number of concurrent `AF_UNIX` sockets in [`UnixSocketTable`].
pub const MAX_UNIX_SOCKS: usize = 16;
/// Per-socket receive ring buffer capacity in bytes for `AF_UNIX` stream sockets.
pub const UNIX_BUF_CAP: usize = 256;
const MAX_UNIX_PATH: usize = 108;
const MAX_ACCEPT_QUEUE: usize = 4;

/// Pluggable read-only filesystem backend for paths not owned by `/dev`, `/proc`,
/// `/sys`, or `/sys/fs/selinux` (for example `ext4` over `RomBlockDevice` or
/// `PartitionView` on SDHCI).
pub trait ReadOnlyFsBackend {
    /// Returns the regular file size in bytes if `path` exists in the backend.
    fn stat_size(&mut self, path: &str) -> Option<u64>;

    /// Reads bytes from `path` starting at `offset` into `out`, returning bytes read (`0` at EOF).
    fn read_at(&mut self, path: &str, offset: u64, out: &mut [u8]) -> Result<usize, Errno>;
}

/// Read-only [`ReadOnlyFsBackend`] adapter owning a [`BlockDevice`] formatted as `ext4`.
///
/// Works identically over `RomBlockDevice` (QEMU/selftests) and `PartitionView`
/// backed by SDHCI (real `ginkgo` hardware). Checks `inode.is_file()` before
/// reading so symlinks are never misread as inline data blocks.
pub struct Ext4RoBackend<D: BlockDevice> {
    dev: D,
    start_lba: u64,
}

impl<D: BlockDevice> Ext4RoBackend<D> {
    /// Wraps a read-only `ext4` [`BlockDevice`] starting at `start_lba`.
    pub const fn new(dev: D, start_lba: u64) -> Self {
        Self { dev, start_lba }
    }

    /// Consumes this adapter and returns the inner [`BlockDevice`].
    pub fn into_inner(self) -> D {
        self.dev
    }
}

impl<D: BlockDevice> ReadOnlyFsBackend for Ext4RoBackend<D> {
    fn stat_size(&mut self, path: &str) -> Option<u64> {
        let mut vol = Ext4Volume::mount(&mut self.dev, self.start_lba).ok()?;
        let mut resolved = [0u8; EXT4_MAX_PATH_LEN];
        let (_len, inode) = vol.resolve_path_follow(path, 8, &mut resolved).ok()?;
        if inode.is_file() {
            Some(inode.size)
        } else {
            None
        }
    }

    fn read_at(&mut self, path: &str, offset: u64, out: &mut [u8]) -> Result<usize, Errno> {
        let mut vol = Ext4Volume::mount(&mut self.dev, self.start_lba).map_err(storage_to_errno)?;
        let mut resolved = [0u8; EXT4_MAX_PATH_LEN];
        let (_len, inode) = vol
            .resolve_path_follow(path, 8, &mut resolved)
            .map_err(storage_to_errno)?;
        if inode.is_dir() {
            return Err(Errno::EISDIR);
        }
        if !inode.is_file() {
            return Err(Errno::EINVAL);
        }
        vol.read_inode_range(&inode, offset, out)
            .map_err(storage_to_errno)
    }
}

fn storage_to_errno(err: StorageError) -> Errno {
    match err {
        StorageError::NotFound => Errno::ENOENT,
        StorageError::NotADirectory => Errno::ENOTDIR,
        StorageError::IsADirectory => Errno::EISDIR,
        StorageError::NotASymlink
        | StorageError::InvalidPath
        | StorageError::InvalidMagic
        | StorageError::UnsupportedVersion
        | StorageError::UnalignedBuffer
        | StorageError::OutOfBounds => Errno::EINVAL,
        StorageError::ReadOnly => Errno::EROFS,
        StorageError::BufferTooSmall => Errno::ENOSPC,
        StorageError::TableFull => Errno::ENOMEM,
        StorageError::Timeout => Errno::ETIMEDOUT,
        StorageError::CardAbsent => Errno::ENODEV,
        StorageError::NotInitialized => Errno::ENXIO,
        StorageError::CommandError
        | StorageError::DataError
        | StorageError::BadChecksum
        | StorageError::CorruptMetadata => Errno::EIO,
    }
}

struct AshmemEntry {
    region: Box<AshmemRegion>,
    backing: Vec<u8>,
    refs: usize,
}

struct AshmemRuntimeTable {
    slots: Vec<Option<AshmemEntry>>,
}

impl AshmemRuntimeTable {
    fn new() -> Self {
        let mut slots = Vec::with_capacity(MAX_ASHMEM);
        for _ in 0..MAX_ASHMEM {
            slots.push(None);
        }
        Self { slots }
    }

    fn create(&mut self) -> Result<usize, Errno> {
        for (i, slot) in self.slots.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(AshmemEntry {
                    region: Box::new(AshmemRegion::new()),
                    backing: Vec::new(),
                    refs: 1,
                });
                return Ok(i);
            }
        }
        Err(Errno::EMFILE)
    }

    fn inc_ref(&mut self, id: usize) {
        if let Some(Some(entry)) = self.slots.get_mut(id) {
            entry.refs = entry.refs.saturating_add(1);
        }
    }

    fn close(&mut self, id: usize) {
        let drop_slot = if let Some(Some(entry)) = self.slots.get_mut(id) {
            entry.refs = entry.refs.saturating_sub(1);
            entry.refs == 0
        } else {
            false
        };
        if drop_slot {
            self.slots[id] = None;
        }
    }

    fn get(&self, id: usize) -> Option<&AshmemEntry> {
        self.slots.get(id).and_then(|s| s.as_ref())
    }

    fn get_mut(&mut self, id: usize) -> Option<&mut AshmemEntry> {
        self.slots.get_mut(id).and_then(|s| s.as_mut())
    }

    fn purge_all(&mut self) -> usize {
        let mut total = 0usize;
        for entry in self.slots.iter_mut().flatten() {
            total += entry.region.purge_unpinned();
        }
        total
    }
}

/// Callback invoked when `brk`/`mmap` needs to map a newly allocated 4 KiB page
/// into the active user page table.
pub type MapPageFn = fn(va: usize, pa: usize, flags: PageFlags) -> Result<(), ()>;

type ExecveHookFn = fn(path: &str) -> Result<i32, Errno>;

#[derive(Clone, Debug)]
struct FdEntry {
    kind: FdKind,
    fd_flags: i32,
    status_flags: i32,
}

impl FdEntry {
    fn new(kind: FdKind, fd_flags: i32, status_flags: i32) -> Self {
        Self {
            kind,
            fd_flags,
            status_flags,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct StatxTimestamp {
    tv_sec: i64,
    tv_nsec: u32,
    _reserved: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct Statx {
    stx_mask: u32,
    stx_blksize: u32,
    stx_attributes: u64,
    stx_nlink: u32,
    stx_uid: u32,
    stx_gid: u32,
    stx_mode: u16,
    _spare0: u16,
    stx_ino: u64,
    stx_size: u64,
    stx_blocks: u64,
    stx_attributes_mask: u64,
    stx_atime: StatxTimestamp,
    stx_btime: StatxTimestamp,
    stx_ctime: StatxTimestamp,
    stx_mtime: StatxTimestamp,
    stx_rdev_major: u32,
    stx_rdev_minor: u32,
    stx_dev_major: u32,
    stx_dev_minor: u32,
    stx_mnt_id: u64,
    _spare2: u64,
    _spare3: [u64; 12],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct KernelTermios {
    c_iflag: u32,
    c_oflag: u32,
    c_cflag: u32,
    c_lflag: u32,
    c_line: u8,
    c_cc: [u8; 19],
}

impl Default for KernelTermios {
    fn default() -> Self {
        let mut c_cc = [0u8; 19];
        c_cc[0] = 3;   // VINTR (^C)
        c_cc[1] = 28;  // VQUIT (^\)
        c_cc[2] = 127; // VERASE
        c_cc[3] = 21;  // VKILL (^U)
        c_cc[4] = 4;   // VEOF (^D)
        c_cc[5] = 0;   // VTIME
        c_cc[6] = 1;   // VMIN
        c_cc[8] = 17;  // VSTART (^Q)
        c_cc[9] = 19;  // VSTOP (^S)
        c_cc[10] = 26; // VSUSP (^Z)
        Self {
            c_iflag: 0x0500, // ICRNL | IXON
            c_oflag: 0x0005, // OPOST | ONLCR
            c_cflag: 0x1cb2, // B115200 | CS8 | CREAD
            c_lflag: 0x8a3b, // ISIG | ICANON | ECHO | ECHOE | ECHOK | ECHOCTL | ECHOKE | IEXTEN
            c_line: 0,
            c_cc,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct KernelTermios2 {
    base: KernelTermios,
    c_ispeed: u32,
    c_ospeed: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct WinSize {
    ws_row: u16,
    ws_col: u16,
    ws_xpixel: u16,
    ws_ypixel: u16,
}

impl Default for WinSize {
    fn default() -> Self {
        Self {
            ws_row: 24,
            ws_col: 80,
            ws_xpixel: 0,
            ws_ypixel: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct Tms {
    tms_utime: i64,
    tms_stime: i64,
    tms_cutime: i64,
    tms_cstime: i64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct Rusage {
    ru_utime: Timeval,
    ru_stime: Timeval,
    ru_maxrss: i64,
    ru_ixrss: i64,
    ru_idrss: i64,
    ru_isrss: i64,
    ru_minflt: i64,
    ru_majflt: i64,
    ru_nswap: i64,
    ru_inblock: i64,
    ru_oublock: i64,
    ru_msgsnd: i64,
    ru_msgrcv: i64,
    ru_nsignals: i64,
    ru_nvcsw: i64,
    ru_nivcsw: i64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct ItimerVal {
    it_interval: Timeval,
    it_value: Timeval,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct Flock {
    l_type: i16,
    l_whence: i16,
    _pad: i32,
    l_start: i64,
    l_len: i64,
    l_pid: i32,
    _pad2: i32,
}

const _: () = {
    assert!(size_of::<Statx>() == 256);
    assert!(size_of::<PollFd>() == 8);
    assert!(size_of::<KernelTermios>() == 36);
    assert!(size_of::<KernelTermios2>() == 44);
    assert!(size_of::<WinSize>() == 8);
    assert!(size_of::<Tms>() == 32);
    assert!(size_of::<Rusage>() == 144);
    assert!(size_of::<ItimerVal>() == 32);
    assert!(size_of::<Flock>() == 32);
};

#[derive(Clone, Copy, Debug)]
struct EventFdState {
    counter: u64,
    semaphore: bool,
    refs: usize,
}

struct PosixState {
    suid: u32,
    sgid: u32,
    fsuid: u32,
    fsgid: u32,
    groups: Vec<u32>,
    pgid: u64,
    sid: u64,
    tty_pgid: u64,
    nice: i32,
    hostname: String,
    domainname: String,
    root_dir: String,
    rlimits: [Rlimit; RLIM_NLIMITS],
    sig_mask: u64,
    sig_pending: u64,
    sig_altstack: SigAltStack,
    termios: KernelTermios,
    winsize: WinSize,
    itimers: [ItimerVal; 3],
    eventfds: Vec<Option<EventFdState>>,
    stdin_peek: Option<u8>,
}

impl PosixState {
    fn new() -> Self {
        let mut rlimits = [Rlimit {
            rlim_cur: RLIM_INFINITY,
            rlim_max: RLIM_INFINITY,
        }; RLIM_NLIMITS];
        rlimits[RLIMIT_STACK_IDX] = Rlimit {
            rlim_cur: DEFAULT_STACK_RLIMIT,
            rlim_max: RLIM_INFINITY,
        };
        rlimits[RLIMIT_NOFILE_IDX] = Rlimit {
            rlim_cur: DEFAULT_NOFILE_RLIMIT,
            rlim_max: DEFAULT_NOFILE_RLIMIT * 4,
        };
        let mut eventfds = Vec::with_capacity(MAX_EVENTFDS);
        for _ in 0..MAX_EVENTFDS {
            eventfds.push(None);
        }
        Self {
            suid: 0,
            sgid: 0,
            fsuid: 0,
            fsgid: 0,
            groups: Vec::new(),
            pgid: 1,
            sid: 1,
            tty_pgid: 1,
            nice: 0,
            hostname: String::from(rusnux_linux_compat::DEFAULT_COMPAT_NODENAME),
            domainname: String::from(rusnux_linux_compat::DEFAULT_COMPAT_DOMAIN),
            root_dir: String::from("/"),
            rlimits,
            sig_mask: 0,
            sig_pending: 0,
            sig_altstack: SigAltStack {
                ss_sp: 0,
                ss_flags: SS_DISABLE,
                _pad: 0,
                ss_size: 0,
            },
            termios: KernelTermios::default(),
            winsize: WinSize::default(),
            itimers: [ItimerVal::default(); 3],
            eventfds,
            stdin_peek: None,
        }
    }

    fn create_eventfd(&mut self, initval: u32, semaphore: bool) -> Result<usize, Errno> {
        for (i, slot) in self.eventfds.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(EventFdState {
                    counter: u64::from(initval),
                    semaphore,
                    refs: 1,
                });
                return Ok(i);
            }
        }
        Err(Errno::EMFILE)
    }

    fn inc_eventfd(&mut self, id: usize) {
        if let Some(Some(ev)) = self.eventfds.get_mut(id) {
            ev.refs = ev.refs.saturating_add(1);
        }
    }

    fn close_eventfd(&mut self, id: usize) {
        let drop_slot = if let Some(Some(ev)) = self.eventfds.get_mut(id) {
            ev.refs = ev.refs.saturating_sub(1);
            ev.refs == 0
        } else {
            false
        };
        if drop_slot {
            self.eventfds[id] = None;
        }
    }
}

#[derive(Clone, Debug)]
enum FdKind {
    Stdin,
    Stdout,
    Stderr,
    VfsFile { path: String, offset: u64 },
    Epoll { entries: Vec<EpollEntry> },
    PipeRead { id: usize },
    PipeWrite { id: usize },
    Memfd { id: usize, offset: usize },
    UnixSock { id: usize },
    NetlinkSock { id: usize },
    InetSock { id: usize },
    Binder { domain: BinderDomain, offset: usize },
    Ashmem { id: usize, offset: usize },
    SelinuxNode { name: String, offset: usize },
    Ext4File { path: String, offset: u64 },
    EventFd { id: usize },
}

/// Fixed-capacity byte ring buffer heap-allocated to keep kernel stack tiny.
struct ByteRing {
    buf: Box<[u8]>,
    head: usize,
    tail: usize,
    len: usize,
}

impl ByteRing {
    fn new(cap: usize) -> Self {
        let v = alloc::vec![0; cap];
        Self {
            buf: v.into_boxed_slice(),
            head: 0,
            tail: 0,
            len: 0,
        }
    }

    fn cap(&self) -> usize {
        self.buf.len()
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn is_full(&self) -> bool {
        self.len >= self.buf.len()
    }

    fn write(&mut self, data: &[u8]) -> usize {
        let cap = self.buf.len();
        let avail = cap.saturating_sub(self.len);
        let n = data.len().min(avail);
        for &b in &data[..n] {
            self.buf[self.tail] = b;
            self.tail = (self.tail + 1) % cap;
            self.len += 1;
        }
        n
    }

    fn read(&mut self, out: &mut [u8]) -> usize {
        let cap = self.buf.len();
        let n = out.len().min(self.len);
        for dst in &mut out[..n] {
            *dst = self.buf[self.head];
            self.head = (self.head + 1) % cap;
            self.len -= 1;
        }
        n
    }
}

#[derive(Clone, Copy, Debug)]
struct EpollEntry {
    fd: i32,
    events: u32,
    data: u64,
}

#[derive(Clone, Copy, Debug)]
struct FutexWaiter {
    uaddr: usize,
    tid: u64,
    active: bool,
}

impl FutexWaiter {
    const fn empty() -> Self {
        Self {
            uaddr: 0,
            tid: 0,
            active: false,
        }
    }
}

/// Optional page-mapping pool for `brk`/`mmap` when running without external
/// dynamic page-table allocation callbacks.
pub struct UserPagePool {
    next_pa: usize,
    end_pa: usize,
}

impl UserPagePool {
    /// Creates an empty pool with zero backing memory.
    pub const fn empty() -> Self {
        Self {
            next_pa: 0,
            end_pa: 0,
        }
    }

    /// Creates a pool covering `[base_pa, base_pa + size)`.
    ///
    /// # Safety
    /// The caller must ensure `[base_pa, base_pa.saturating_add(size))` refers
    /// to valid, writable, identity-mapped (or directly addressable) backing RAM
    /// that outlives this pool (and any allocations handed out from it) and is
    /// not aliased by active Rust references while managed by the pool.
    pub const unsafe fn new(base_pa: usize, size: usize) -> Self {
        Self {
            next_pa: base_pa,
            end_pa: base_pa.saturating_add(size),
        }
    }

    /// Allocates and zeroes the next 4 KiB-aligned page from the pool, if space remains.
    pub fn alloc_zeroed_page(&mut self) -> Option<usize> {
        let aligned = (self.next_pa + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
        let end = aligned.checked_add(PAGE_SIZE)?;
        if end > self.end_pa {
            return None;
        }
        self.next_pa = end;
        // SAFETY: The caller configured `[base_pa, end_pa)` as writable,
        // identity-mapped (or directly addressable) backing RAM not aliased
        // by live Rust references, and `aligned..end` is strictly within it.
        unsafe { core::ptr::write_bytes(aligned as *mut u8, 0, PAGE_SIZE) };
        Some(aligned)
    }
}

/// Active process context + fd/epoll/futex state serving Linux AArch64 syscalls.
pub struct KernelSyscallRuntime {
    /// Process identifier (TGID) reported by `getpid`.
    pub pid: u64,
    /// Calling thread identifier reported by `gettid`.
    pub tid: u64,
    /// Parent process identifier reported by `getppid`.
    pub ppid: u64,
    /// Real user ID.
    pub uid: u32,
    /// Effective user ID.
    pub euid: u32,
    /// Real group ID.
    pub gid: u32,
    /// Effective group ID.
    pub egid: u32,
    /// Address registered via `set_tid_address` for child-exit clearing.
    pub clear_child_tid: usize,
    /// Userspace head pointer registered via `set_robust_list`.
    pub robust_list_head: usize,
    /// Length in bytes of the robust futex list head structure.
    pub robust_list_len: usize,
    /// Initial page-aligned program break virtual address.
    pub brk_base: u64,
    /// Current program break virtual address.
    pub brk_cur: u64,
    /// Next candidate virtual address for non-fixed `mmap` allocations.
    pub mmap_cursor: u64,
    /// Exit status recorded by `exit` or `exit_group`, once terminated.
    pub exit_status: Option<i32>,
    /// When `true`, `SYS_EXIT`/`SYS_EXIT_GROUP` unwinds via `usermode::exit_user_mode`.
    /// Set to `false` in unit/self-tests running purely in EL1.
    pub unwind_on_exit: bool,
    /// Virtual memory area tracker for the active process.
    pub vmm: AddressSpace,
    /// Embedded round-robin scheduler instance.
    pub scheduler: Scheduler,
    /// Optional mounted VFS used to resolve `openat`/`fstat`/`read`/`write`/`ioctl`.
    pub vfs: Option<Vfs>,
    /// Android 11 `/sys/fs/selinux` policy and enforcement state.
    pub selinux: SelinuxState,
    /// Total number of syscalls observed via `on_syscall_enter`.
    pub syscall_count: u64,
    /// Total number of syscalls blocked by `seccomp`.
    pub seccomp_denials: u64,
    /// Number of online CPUs reported by `sched_getaffinity` (default `8`).
    pub cpu_count: usize,
    /// When `true`, callers (such as `arch/arm64/kernel/traps.rs::on_svc`) should record
    /// dispatched syscalls via [`Self::record_syscall_trace`]. Default `false`.
    pub trace_enabled: bool,
    /// Path reported by `readlinkat("/proc/self/exe", ...)`.
    exec_path: String,
    /// Process file-mode creation mask (`umask`).
    umask: u32,
    /// Process execution domain (`personality`).
    personality: u32,
    /// Lazily allocated compact syscall trace ring (keeps stack/base struct tiny).
    trace: Option<Box<SyscallTraceBuffer>>,
    comm: [u8; 16],
    dumpable: usize,
    no_new_privs: bool,
    seccomp_mode: u32,
    seccomp_stack: Option<Box<SeccompFilterStack<MAX_SECCOMP_FILTERS, MAX_SECCOMP_INSNS>>>,
    seccomp_blocked: Option<Errno>,
    fds: Vec<Option<FdEntry>>,
    pipes: PipeTable,
    memfds: MemfdTable,
    ashmem: AshmemRuntimeTable,
    binders: [Option<Box<BinderContext>>; 3],
    binders_open: [usize; 3],
    ro_fs: Option<Box<dyn ReadOnlyFsBackend + Send>>,
    unix_socks: UnixSocketTable,
    netlink_socks: NetlinkSocketTable,
    inet_socks: InetSocketTable,
    futex_waiters: [FutexWaiter; MAX_FUTEX_WAITERS],
    map_page_cb: Option<MapPageFn>,
    fallback_pool: UserPagePool,
    serial_shell:bool,
    cwd: String,
    zombies: Vec<(u64,i32)>,
    next_child_pid: u64,
    execve_hook: Option<ExecveHookFn>,
    posix: Box<PosixState>,
}

impl KernelSyscallRuntime {
    /// Creates a new runtime for PID 1 (`init`) with stdin/stdout/stderr open.
    pub fn new() -> Self {
        let mut fds = Vec::with_capacity(MAX_FDS);
        fds.push(Some(FdEntry::new(FdKind::Stdin, 0, 0)));
        fds.push(Some(FdEntry::new(FdKind::Stdout, 0, 0)));
        fds.push(Some(FdEntry::new(FdKind::Stderr, 0, 0)));
        for _ in 3..MAX_FDS {
            fds.push(None);
        }
        let mut comm = [0u8; 16];
        comm[..4].copy_from_slice(b"init");
        Self {
            pid: 1,
            tid: 1,
            ppid: 0,
            uid: 0,
            euid: 0,
            gid: 0,
            egid: 0,
            clear_child_tid: 0,
            robust_list_head: 0,
            robust_list_len: 0,
            brk_base: DEFAULT_USER_BRK_BASE,
            brk_cur: DEFAULT_USER_BRK_BASE,
            mmap_cursor: DEFAULT_USER_MMAP_BASE,
            exit_status: None,
            unwind_on_exit: true,
            vmm: AddressSpace::new_va39(),
            scheduler: Scheduler::new(),
            vfs: None,
            selinux: SelinuxState::new(),
            syscall_count: 0,
            seccomp_denials: 0,
            cpu_count: DEFAULT_CPU_COUNT,
            trace_enabled: false,
            exec_path: String::from("/system/bin/init"),
            umask: 0o022,
            personality: 0,
            trace: None,
            comm,
            dumpable: 1,
            no_new_privs: false,
            seccomp_mode: SECCOMP_MODE_DISABLED,
            seccomp_stack: None,
            seccomp_blocked: None,
            fds,
            pipes: PipeTable::new(),
            memfds: MemfdTable::new(),
            ashmem: AshmemRuntimeTable::new(),
            binders: [None, None, None],
            binders_open: [0; 3],
            ro_fs: None,
            unix_socks: UnixSocketTable::new(),
            netlink_socks: NetlinkSocketTable::new(),
            inet_socks: InetSocketTable::new(),
            futex_waiters: [FutexWaiter::empty(); MAX_FUTEX_WAITERS],
            map_page_cb: None,
            fallback_pool: UserPagePool::empty(),
            serial_shell:false,
            cwd: String::from("/"),
            zombies: Vec::new(),
            next_child_pid: 2,
            execve_hook: None,
            posix: Box::new(PosixState::new()),
        }
    }

    /// Attaches a mounted [`Vfs`] (see [`init_vfs_mounts`]).
    pub fn attach_vfs(&mut self, vfs: Vfs) {
        self.vfs = Some(vfs);
    }

    /// Attaches a pluggable read-only filesystem backend used for `O_RDONLY` paths
    /// not served by `/dev`, `/proc`, `/sys`, or `/sys/fs/selinux`.
    pub fn attach_ro_fs(&mut self, backend: Box<dyn ReadOnlyFsBackend + Send>) {
        self.ro_fs = Some(backend);
    }

    /// Detaches and returns the currently attached read-only filesystem backend, if any.
    pub fn take_ro_fs(&mut self) -> Option<Box<dyn ReadOnlyFsBackend + Send>> {
        self.ro_fs.take()
    }

    /// Configures the executable path reported by `readlinkat("/proc/self/exe", ...)`.
    pub fn set_exec_path(&mut self, path: &str) {
        self.exec_path.clear();
        self.exec_path.push_str(path);
    }

    /// Clears the syscall trace ring buffer and resets summary counters.
    pub fn reset_trace(&mut self) {
        if let Some(ref mut trace) = self.trace {
            trace.reset();
        }
    }

    /// Records a completed syscall into the sticky-head + rolling-tail trace buffer.
    pub fn record_syscall_trace(&mut self, nr: usize, args: [usize; 6], ret: isize) {
        let trace = self
            .trace
            .get_or_insert_with(|| Box::new(SyscallTraceBuffer::new()));
        trace.record(nr, args, ret);
    }

    /// Returns the ordered trace entries: first up to `32` bootstrap calls
    /// followed by the most recent up to `32` calls.
    pub fn trace_entries(&self) -> &[SyscallTraceEntry] {
        match self.trace.as_deref() {
            Some(trace) => trace.entries(),
            None => &[],
        }
    }

    /// Returns aggregate counters for the syscall trace buffer.
    pub fn trace_summary(&self) -> SyscallTraceSummary {
        match self.trace.as_deref() {
            Some(trace) => trace.summary(),
            None => SyscallTraceSummary::default(),
        }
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

    fn seccomp_guard(&self) -> Result<(), Errno> {
        if let Some(err) = self.seccomp_blocked {
            return Err(err);
        }
        Ok(())
    }

    fn binder_index(domain: BinderDomain) -> usize {
        match domain {
            BinderDomain::Binder => 0,
            BinderDomain::HwBinder => 1,
            BinderDomain::VndBinder => 2,
        }
    }

    fn parse_binder_domain(path: &str) -> Option<BinderDomain> {
        match path {
            "/dev/binder" | "/dev/binderfs/binder" => Some(BinderDomain::Binder),
            "/dev/hwbinder" | "/dev/binderfs/hwbinder" => Some(BinderDomain::HwBinder),
            "/dev/vndbinder" | "/dev/binderfs/vndbinder" => Some(BinderDomain::VndBinder),
            _ => None,
        }
    }

    fn ensure_binder_ctx(&mut self, domain: BinderDomain) -> &mut BinderContext {
        let idx = Self::binder_index(domain);
        self.binders[idx].get_or_insert_with(|| Box::new(BinderContext::new(domain)))
    }

    fn install_seccomp_filter(&mut self, flags: u32, fprog_ptr: usize) -> Result<usize, Errno> {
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

    fn selinux_node_size(&self, name: &str) -> Option<usize> {
        let mut tmp = [0u8; 128];
        match self.selinux.read_node(name, &mut tmp) {
            Ok(n) => Some(n),
            Err(SelinuxError::WriteOnlyNode) => Some(0),
            Err(_) => None,
        }
    }

    /// Registers a callback that maps newly allocated 4 KiB pages into the active page table.
    pub fn set_map_page_cb(&mut self, cb: MapPageFn) {
        self.map_page_cb = Some(cb);
    }

    /// Configures a contiguous physical pool used to back `brk` and `mmap` pages
    /// when `PMM` has no mapped frames or isn't initialized yet.
    ///
    /// # Safety
    /// Same requirements as [`UserPagePool::new`]: `[base_pa, base_pa + size)`
    /// must be valid, writable, directly addressable backing RAM that outlives
    /// `self` (and any page mappings installed from it) and is not aliased by
    /// active Rust references while managed by `self`.
    pub unsafe fn set_user_page_pool(&mut self, base_pa: usize, size: usize) {
        // SAFETY: Caller upholds `UserPagePool::new`'s contract for `[base_pa, base_pa + size)`.
        self.fallback_pool = unsafe { UserPagePool::new(base_pa, size) };
    }

    /// Registers an optional `execve` handler for launching follow-up binaries.
    pub fn set_execve_hook(&mut self, hook: fn(path: &str) -> Result<i32, Errno>) {
        self.execve_hook = Some(hook);
    }

    /// Resets heap/mmap cursors and exit status for launching a fresh EL0 process.
    pub fn reset_for_process(&mut self, brk_base: u64, mmap_base: u64) {
        self.brk_base = brk_base;
        self.brk_cur = brk_base;
        self.mmap_cursor = mmap_base;
        self.exit_status = None;
        self.vmm = AddressSpace::new_va39();
    }

    fn alloc_fd(&mut self, kind: FdKind) -> Result<i32, Errno> {
        self.alloc_fd_from(0, kind, 0, 0)
    }

    fn alloc_fd_from(
        &mut self,
        min_fd: usize,
        kind: FdKind,
        fd_flags: i32,
        status_flags: i32,
    ) -> Result<i32, Errno> {
        if min_fd >= self.fds.len() {
            return Err(Errno::EINVAL);
        }
        for i in min_fd..self.fds.len() {
            if self.fds[i].is_none() {
                self.fds[i] = Some(FdEntry::new(kind, fd_flags, status_flags));
                return Ok(i as i32);
            }
        }
        Err(Errno::EMFILE)
    }

    fn clone_fd_ref(&mut self, kind: &FdKind) -> FdKind {
        match kind {
            FdKind::PipeRead { id } => {
                self.pipes.inc_reader(*id);
                FdKind::PipeRead { id: *id }
            }
            FdKind::PipeWrite { id } => {
                self.pipes.inc_writer(*id);
                FdKind::PipeWrite { id: *id }
            }
            FdKind::Memfd { id, offset } => {
                self.memfds.inc_ref(*id);
                FdKind::Memfd {
                    id: *id,
                    offset: *offset,
                }
            }
            FdKind::UnixSock { id } => {
                self.unix_socks.inc_ref(*id);
                FdKind::UnixSock { id: *id }
            }
            FdKind::NetlinkSock { id } => {
                self.netlink_socks.inc_ref(*id);
                FdKind::NetlinkSock { id: *id }
            }
            FdKind::InetSock { id } => {
                self.inet_socks.inc_ref(*id);
                FdKind::InetSock { id: *id }
            }
            FdKind::Binder { domain, offset } => {
                let idx = Self::binder_index(*domain);
                self.binders_open[idx] = self.binders_open[idx].saturating_add(1);
                FdKind::Binder {
                    domain: *domain,
                    offset: *offset,
                }
            }
            FdKind::Ashmem { id, offset } => {
                self.ashmem.inc_ref(*id);
                FdKind::Ashmem {
                    id: *id,
                    offset: *offset,
                }
            }
            FdKind::EventFd { id } => {
                self.posix.inc_eventfd(*id);
                FdKind::EventFd { id: *id }
            }
            other => other.clone(),
        }
    }

    fn drop_fd_kind(&mut self, kind: FdKind) {
        match kind {
            FdKind::PipeRead { id } => self.pipes.close_reader(id),
            FdKind::PipeWrite { id } => self.pipes.close_writer(id),
            FdKind::Memfd { id, .. } => self.memfds.close(id),
            FdKind::UnixSock { id } => self.unix_socks.close(id),
            FdKind::NetlinkSock { id } => self.netlink_socks.close(id),
            FdKind::InetSock { id } => self.inet_socks.close(id),
            FdKind::Ashmem { id, .. } => self.ashmem.close(id),
            FdKind::EventFd { id } => self.posix.close_eventfd(id),
            FdKind::Binder { domain, .. } => {
                let idx = Self::binder_index(domain);
                self.binders_open[idx] = self.binders_open[idx].saturating_sub(1);
                if self.binders_open[idx] == 0 {
                    let pid = self.pid as i32;
                    if let Some(ref mut ctx) = self.binders[idx] {
                        let _ = ctx.unregister_process(pid);
                    }
                }
            }
            _ => {}
        }
    }

    fn read_sockaddr_un_path(&self, addr: usize, addrlen: u32) -> Result<Vec<u8>, Errno> {
        if addr == 0 || (addrlen as usize) < 3 {
            return Err(Errno::EINVAL);
        }
        let max_path = ((addrlen as usize) - 2).min(MAX_UNIX_PATH);
        let family: u16 = uaccess::read_user_val(addr)?;
        if i32::from(family) != AF_UNIX {
            return Err(Errno::EAFNOSUPPORT);
        }
        let path_addr = addr.checked_add(2).ok_or(Errno::EFAULT)?;
        let mut raw = alloc::vec![0u8; max_path];
        uaccess::copy_from_user(path_addr, &mut raw)?;
        if raw[0] == 0 {
            // Abstract namespace socket.
            Ok(raw)
        } else {
            let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            if end == 0 {
                return Err(Errno::EINVAL);
            }
            raw.truncate(end);
            Ok(raw)
        }
    }

    /// Resizes a `memfd`- or writable-VFS-backed file descriptor (mirrors Linux `ftruncate`).
    pub fn ftruncate_fd(&mut self, fd: i32, length: usize) -> Result<usize, Errno> {
        let kind = match self.fds.get(fd as usize).and_then(Option::as_ref) {
            Some(entry) => entry.kind.clone(),
            None => return Err(Errno::EBADF),
        };
        match kind {
            FdKind::Memfd { id, .. } => {
                self.memfds.truncate(id, length)?;
                Ok(0)
            }
            FdKind::VfsFile { path, .. } => {
                let vfs = self.vfs.as_ref().ok_or(Errno::ENOSYS)?;
                vfs.truncate(&path, length as u64).map_err(vfs_to_errno)?;
                Ok(0)
            }
            FdKind::Ext4File { .. } => Err(Errno::EROFS),
            _ => Err(Errno::EINVAL),
        }
    }

    fn alloc_backing_page(&mut self) -> Option<usize> {
        if let Some(pa) = self.fallback_pool.alloc_zeroed_page() {
            return Some(pa);
        }
        if self.serial_shell {return None;}
        let pa = PMM.lock().alloc_frame()? as usize;
        // SAFETY: `PMM::alloc_frame` returns a freshly allocated, unaliased
        // 4 KiB-aligned physical frame assumed writable via identity mapping.
        unsafe { core::ptr::write_bytes(pa as *mut u8, 0, PAGE_SIZE) };
        Some(pa)
    }

    fn map_new_user_pages(&mut self, start_va: u64, end_va: u64, flags: PageFlags) -> Result<(), Errno> {
        let mut va = start_va as usize;
        while va < end_va as usize {
            let pa = match self.map_page_cb {
                Some(_) => self.alloc_backing_page().ok_or(Errno::ENOMEM)?,
                None => {
                    uaccess::validate_user_range(va, PAGE_SIZE, true)?;
                    // SAFETY: Without a remap callback, `va` was validated as
                    // non-null, non-wrapping, and (in EL0 mode) EL0-writable via
                    // `AT S1E0W` before zeroing the page.
                    unsafe { core::ptr::write_bytes(va as *mut u8, 0, PAGE_SIZE) };
                    va
                }
            };
            if let Some(cb) = self.map_page_cb {
                cb(va, pa, flags).map_err(|()| Errno::ENOMEM)?;
            }
            va += PAGE_SIZE;
        }
        Ok(())
    }

    fn read_cstr(&self, ptr: usize, max_len: usize) -> Result<String, Errno> {
        uaccess::copy_cstr_from_user(ptr, max_len)
    }
}

impl Default for KernelSyscallRuntime {
    fn default() -> Self {
        Self::new()
    }
}

/// Constructs a default [`Vfs`] pre-mounted with `/dev` (including Android/MIUI
/// nodes such as `/dev/binder`, `/dev/ashmem`, `/dev/ion`, `/dev/kgsl-3d0`,
/// `/dev/qseecom`), `/proc`, and `/sys`.
pub fn init_vfs_mounts() -> Vfs {
    let mut vfs = Vfs::new();
    let mut dev = DevFs::new();
    dev.register_default_miui_nodes();
    let proc_fs = ProcFs::new();
    let mut sys = SysFs::new();
    sys.set_attr("kernel/name", "rusnux\n");
    sys.set_attr("kernel/version", "0.1.0\n");
    let _ = vfs.mount("/dev", Box::new(dev));
    let _ = vfs.mount("/proc", Box::new(proc_fs));
    let _ = vfs.mount("/sys", Box::new(sys));
    vfs
}

#[inline]
const fn align_up_u64(val: u64, align: u64) -> u64 {
    (val + align - 1) & !(align - 1)
}

fn vfs_to_errno(err: VfsError) -> Errno {
    match err {
        VfsError::NotFound => Errno::ENOENT,
        VfsError::AlreadyExists => Errno::EEXIST,
        VfsError::NotADirectory => Errno::ENOTDIR,
        VfsError::IsADirectory => Errno::EISDIR,
        VfsError::PermissionDenied => Errno::EACCES,
        VfsError::InvalidArg => Errno::EINVAL,
        VfsError::NotSupported => Errno::ENOSYS,
        VfsError::ReadOnly => Errno::EROFS,
        VfsError::IoError => Errno::EIO,
        VfsError::NoSpace => Errno::ENOSPC,
        VfsError::NotEmpty => Errno::ENOTEMPTY,
        VfsError::CrossDevice => Errno::EXDEV,
        VfsError::Loop => Errno::ELOOP,
    }
}

fn net_to_errno(err: NetError) -> Errno {
    Errno::from_code(err.errno()).unwrap_or(Errno::EINVAL)
}

fn binder_to_errno(err: BinderError) -> Errno {
    match err {
        BinderError::AlreadyHasContextMgr => Errno::EBUSY,
        BinderError::NoContextMgr => Errno::ENOENT,
        BinderError::ProcessNotFound => Errno::ESRCH,
        BinderError::ProcessAlreadyExists => Errno::EEXIST,
        BinderError::TableFull | BinderError::QueueFull => Errno::ENOMEM,
        BinderError::QueueEmpty => Errno::EAGAIN,
        BinderError::DeadObject => Errno::EPIPE,
        BinderError::InvalidHandle
        | BinderError::InvalidCommand
        | BinderError::BufferTooSmall
        | BinderError::NodeNotFound
        | BinderError::MaxThreadsInvalid
        | BinderError::NoPendingReply => Errno::EINVAL,
    }
}

fn ashmem_to_errno(err: AshmemError) -> Errno {
    match err {
        AshmemError::UnsupportedIoctl => Errno::ENOTTY,
        AshmemError::RangeTableFull | AshmemError::TableFull => Errno::ENOMEM,
        AshmemError::NotFound => Errno::EBADF,
        AshmemError::AlreadySized
        | AshmemError::NotSized
        | AshmemError::InvalidRange
        | AshmemError::InvalidProtMask
        | AshmemError::InvalidArg
        | AshmemError::NameTooLong
        | AshmemError::NoBacking => Errno::EINVAL,
    }
}

fn selinux_to_errno(err: SelinuxError) -> Errno {
    match err {
        SelinuxError::UnknownNode => Errno::ENOENT,
        SelinuxError::ReadOnlyNode | SelinuxError::WriteOnlyNode | SelinuxError::AccessDenied => {
            Errno::EACCES
        }
        SelinuxError::BufferTooSmall => Errno::ENOSPC,
        SelinuxError::EmptyPolicy
        | SelinuxError::TruncatedPolicy
        | SelinuxError::BadMagic
        | SelinuxError::BadPolicyString
        | SelinuxError::UnsupportedVersion
        | SelinuxError::InvalidValue => Errno::EINVAL,
    }
}

fn seccomp_to_errno(err: SeccompError) -> Errno {
    match err {
        SeccompError::StackFull => Errno::ENOMEM,
        _ => Errno::EINVAL,
    }
}

fn is_known_selinux_node(name: &str) -> bool {
    matches!(
        name,
        "enforce"
            | "checkreqprot"
            | "mls"
            | "policyvers"
            | "deny_unknown"
            | "status"
            | "load"
            | "access"
            | "context"
            | "create"
            | "member"
            | "relabel"
            | "user"
            | "validatetrans"
    )
}
