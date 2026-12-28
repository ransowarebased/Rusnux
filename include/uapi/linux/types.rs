//! ABI-exact `#[repr(C)]` Linux AArch64 structures, bitflags, and ioctl helpers.

use core::mem::size_of;

/// Length of each field in `struct utsname` (`__NEW_UTS_LEN + 1`).
pub const UTS_FIELD_LEN: usize = 65;

/// Linux `struct utsname` (390 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UtsName {
    /// Operating system name (NUL-terminated, e.g. `"Rusnux"`).
    pub sysname: [u8; UTS_FIELD_LEN],
    /// Network node hostname (NUL-terminated).
    pub nodename: [u8; UTS_FIELD_LEN],
    /// Kernel release string (NUL-terminated, e.g. `"4.14.190-rusnux-0.1"`).
    pub release: [u8; UTS_FIELD_LEN],
    /// Kernel build version string (NUL-terminated).
    pub version: [u8; UTS_FIELD_LEN],
    /// Hardware architecture identifier (NUL-terminated, e.g. `"aarch64"`).
    pub machine: [u8; UTS_FIELD_LEN],
    /// NIS/YP domain name (NUL-terminated).
    pub domainname: [u8; UTS_FIELD_LEN],
}

impl Default for UtsName {
    fn default() -> Self {
        Self {
            sysname: [0; UTS_FIELD_LEN],
            nodename: [0; UTS_FIELD_LEN],
            release: [0; UTS_FIELD_LEN],
            version: [0; UTS_FIELD_LEN],
            machine: [0; UTS_FIELD_LEN],
            domainname: [0; UTS_FIELD_LEN],
        }
    }
}

impl UtsName {
    /// Copy an ASCII/UTF-8 string into a fixed NUL-terminated UTS field.
    pub fn copy_field(dst: &mut [u8; UTS_FIELD_LEN], src: &str) {
        dst.fill(0);
        let bytes = src.as_bytes();
        let n = bytes.len().min(UTS_FIELD_LEN - 1);
        dst[..n].copy_from_slice(&bytes[..n]);
    }
}

/// Linux `struct timespec` (16 bytes on AArch64).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Timespec {
    /// Whole seconds component.
    pub tv_sec: i64,
    /// Nanoseconds component (`0..=999_999_999` for normalized values).
    pub tv_nsec: i64,
}

/// Linux `struct timeval` (16 bytes on AArch64).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Timeval {
    /// Whole seconds component.
    pub tv_sec: i64,
    /// Microseconds component (`0..=999_999` for normalized values).
    pub tv_usec: i64,
}

/// Linux AArch64 (`asm-generic`) `struct stat` (128 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stat {
    /// ID of the device containing the file.
    pub st_dev: u64,
    /// Inode number.
    pub st_ino: u64,
    /// File type and permission mode bits.
    pub st_mode: u32,
    /// Number of hard links.
    pub st_nlink: u32,
    /// Owning user ID.
    pub st_uid: u32,
    /// Owning group ID.
    pub st_gid: u32,
    /// Device ID (if character or block special file).
    pub st_rdev: u64,
    /// ABI padding field.
    pub __pad1: u64,
    /// Total file size in bytes.
    pub st_size: i64,
    /// Preferred block size for filesystem I/O in bytes.
    pub st_blksize: i32,
    /// ABI padding field.
    pub __pad2: i32,
    /// Number of 512-byte blocks allocated.
    pub st_blocks: i64,
    /// Last access time (seconds since Unix epoch).
    pub st_atime: i64,
    /// Last access time fractional nanoseconds.
    pub st_atime_nsec: i64,
    /// Last modification time (seconds since Unix epoch).
    pub st_mtime: i64,
    /// Last modification time fractional nanoseconds.
    pub st_mtime_nsec: i64,
    /// Last status change time (seconds since Unix epoch).
    pub st_ctime: i64,
    /// Last status change time fractional nanoseconds.
    pub st_ctime_nsec: i64,
    /// Reserved unused fields for ABI layout compatibility.
    pub __unused: [i32; 2],
}

/// Linux AArch64 `struct statfs` (120 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StatFs {
    /// Filesystem type magic constant.
    pub f_type: i64,
    /// Optimal transfer block size in bytes.
    pub f_bsize: i64,
    /// Total data blocks in filesystem.
    pub f_blocks: u64,
    /// Free blocks in filesystem.
    pub f_bfree: u64,
    /// Free blocks available to unprivileged users.
    pub f_bavail: u64,
    /// Total file nodes (inodes) in filesystem.
    pub f_files: u64,
    /// Free file nodes (inodes) in filesystem.
    pub f_ffree: u64,
    /// Filesystem identifier pair.
    pub f_fsid: [i32; 2],
    /// Maximum length of filenames in bytes.
    pub f_namelen: i64,
    /// Fragment size in bytes.
    pub f_frsize: i64,
    /// Mount flags (`ST_*`).
    pub f_flags: i64,
    /// Spare fields reserved for future use.
    pub f_spare: [i64; 4],
}

/// Linux `struct iovec` (16 bytes on AArch64).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IoVec {
    /// Starting user-space virtual address of the buffer.
    pub iov_base: usize,
    /// Number of bytes to transfer from or into `iov_base`.
    pub iov_len: usize,
}

/// Linux 64-bit `struct sysinfo` (112 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sysinfo {
    /// Seconds elapsed since boot.
    pub uptime: i64,
    /// 1-, 5-, and 15-minute load averages scaled by `1 << 16`.
    pub loads: [u64; 3],
    /// Total usable main memory size in `mem_unit` multiples.
    pub totalram: u64,
    /// Available memory size in `mem_unit` multiples.
    pub freeram: u64,
    /// Amount of shared memory in `mem_unit` multiples.
    pub sharedram: u64,
    /// Memory used by buffers in `mem_unit` multiples.
    pub bufferram: u64,
    /// Total swap space size in `mem_unit` multiples.
    pub totalswap: u64,
    /// Available swap space in `mem_unit` multiples.
    pub freeswap: u64,
    /// Number of current processes.
    pub procs: u16,
    /// Explicit padding for 64-bit ABI alignment.
    pub pad: u16,
    /// Explicit padding for 64-bit ABI alignment.
    pub __pad2: u32,
    /// Total high memory size in `mem_unit` multiples.
    pub totalhigh: u64,
    /// Available high memory size in `mem_unit` multiples.
    pub freehigh: u64,
    /// Memory unit size in bytes (typically 1 or page size).
    pub mem_unit: u32,
    /// Tail padding to preserve the 112-byte 64-bit ABI size.
    pub _f: [u8; 4],
}

/// Header of Linux `struct linux_dirent64` (19 bytes before `d_name`, 24-byte stride alignment).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinuxDirent64 {
    /// 64-bit inode number.
    pub d_ino: u64,
    /// Filesystem-specific offset to the next directory entry.
    pub d_off: i64,
    /// Size of this `linux_dirent64` record in bytes (including NUL and padding).
    pub d_reclen: u16,
    /// File type (`DT_*`).
    pub d_type: u8,
    // Followed by NUL-terminated `d_name[]` padded to 8-byte boundary.
}

impl LinuxDirent64 {
    /// Fixed header size before `d_name`.
    pub const HEADER_SIZE: usize = 19;

    /// Compute the 8-byte aligned record length for a given entry name length (excluding NUL).
    #[inline]
    pub const fn record_len(name_len: usize) -> usize {
        let raw = Self::HEADER_SIZE + name_len + 1;
        (raw + 7) & !7
    }
}

/// Linux `struct rlimit` / `struct rlimit64` (16 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rlimit {
    /// Soft limit enforced by the kernel.
    pub rlim_cur: u64,
    /// Hard ceiling for `rlim_cur` (unprivileged processes may only lower it).
    pub rlim_max: u64,
}

/// Sentinel value indicating no limit in [`Rlimit`].
pub const RLIM_INFINITY: u64 = u64::MAX;

/// Linux AArch64 `struct epoll_event` (16 bytes; naturally aligned, NOT packed unlike x86_64).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EpollEvent {
    /// Bitmask of epoll events (`EPOLL*`).
    pub events: u32,
    /// Natural 8-byte alignment padding required by the AArch64 ABI.
    pub _pad: u32,
    /// Opaque user data (`epoll_data_t`).
    pub data: u64,
}

/// Linux AArch64 kernel ABI `struct sigaction` used by `rt_sigaction` (32 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KernelSigAction {
    /// User-space signal handler address, `SIG_DFL` (0), or `SIG_IGN` (1).
    pub sa_handler: usize,
    /// Signal action flags (`SA_*`).
    pub sa_flags: usize,
    /// Signal trampoline address (when `SA_RESTORER` is set).
    pub sa_restorer: usize,
    /// Bitmask of signals blocked while executing the handler (`sigset_t`).
    pub sa_mask: u64,
}

/// Linux `stack_t` used by `sigaltstack` (24 bytes on AArch64).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SigAltStack {
    /// Base virtual address of the alternate signal stack.
    pub ss_sp: usize,
    /// Alternate stack flags (`SS_ONSTACK`, `SS_DISABLE`, `SS_AUTODISARM`).
    pub ss_flags: i32,
    /// Natural 8-byte alignment padding.
    pub _pad: i32,
    /// Size of the alternate signal stack in bytes.
    pub ss_size: usize,
}

/// Linux ELF auxiliary vector (`AT_*`) types passed to Android `linker64`.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuxvType(pub usize);

impl AuxvType {
    /// End of auxiliary vector.
    pub const AT_NULL: usize = 0;
    /// Entry should be ignored.
    pub const AT_IGNORE: usize = 1;
    /// File descriptor of the program executable.
    pub const AT_EXECFD: usize = 2;
    /// Virtual address of the program headers in memory.
    pub const AT_PHDR: usize = 3;
    /// Size of one program header entry in bytes.
    pub const AT_PHENT: usize = 4;
    /// Number of program header entries.
    pub const AT_PHNUM: usize = 5;
    /// System page size in bytes.
    pub const AT_PAGESZ: usize = 6;
    /// Base address of the ELF dynamic linker (interpreter).
    pub const AT_BASE: usize = 7;
    /// Auxiliary flags.
    pub const AT_FLAGS: usize = 8;
    /// Entry point address of the program executable.
    pub const AT_ENTRY: usize = 9;
    /// Non-zero if the program is not ELF.
    pub const AT_NOTELF: usize = 10;
    /// Real user ID.
    pub const AT_UID: usize = 11;
    /// Effective user ID.
    pub const AT_EUID: usize = 12;
    /// Real group ID.
    pub const AT_GID: usize = 13;
    /// Effective group ID.
    pub const AT_EGID: usize = 14;
    /// Pointer to NUL-terminated platform identification string.
    pub const AT_PLATFORM: usize = 15;
    /// Architecture-dependent CPU hardware capability bitmask.
    pub const AT_HWCAP: usize = 16;
    /// Frequency at which `times()` increments (ticks per second).
    pub const AT_CLKTCK: usize = 17;
    /// Non-zero if executed in secure mode (disables untrusted env vars).
    pub const AT_SECURE: usize = 23;
    /// Pointer to NUL-terminated base platform identification string.
    pub const AT_BASE_PLATFORM: usize = 24;
    /// Pointer to 16 random bytes for stack canary / ASLR initialization.
    pub const AT_RANDOM: usize = 25;
    /// Extended architecture-dependent CPU hardware capability bitmask.
    pub const AT_HWCAP2: usize = 26;
    /// Pointer to NUL-terminated executable pathname.
    pub const AT_EXECFN: usize = 31;
    /// Virtual address of the mapped vDSO ELF header.
    pub const AT_SYSINFO_EHDR: usize = 33;
}

/// Linux `clone()` flags bitmask wrapper.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CloneFlags(pub u64);

impl CloneFlags {
    /// Mask for the signal sent to the parent when the child terminates.
    pub const CSIGNAL: u64 = 0x0000_00ff;
    /// Share virtual memory address space.
    pub const CLONE_VM: u64 = 0x0000_0100;
    /// Share filesystem information (root, cwd, umask).
    pub const CLONE_FS: u64 = 0x0000_0200;
    /// Share file descriptor table.
    pub const CLONE_FILES: u64 = 0x0000_0400;
    /// Share signal handlers and blocked/pending signal dispositions.
    pub const CLONE_SIGHAND: u64 = 0x0000_0800;
    /// Return a pidfd referring to the child process.
    pub const CLONE_PIDFD: u64 = 0x0000_1000;
    /// Allow the child to be traced if the parent is traced.
    pub const CLONE_PTRACE: u64 = 0x0000_2000;
    /// Suspend parent until child calls `execve` or `_exit`.
    pub const CLONE_VFORK: u64 = 0x0000_4000;
    /// Give child the same parent as the caller.
    pub const CLONE_PARENT: u64 = 0x0000_8000;
    /// Place child in the same thread group as the caller.
    pub const CLONE_THREAD: u64 = 0x0001_0000;
    /// Create a new mount namespace.
    pub const CLONE_NEWNS: u64 = 0x0002_0000;
    /// Share System V semaphore undo adjustments.
    pub const CLONE_SYSVSEM: u64 = 0x0004_0000;
    /// Set the child's thread-local storage pointer (`TPIDR_EL0`).
    pub const CLONE_SETTLS: u64 = 0x0008_0000;
    /// Store the child TID in parent memory at `ptid`.
    pub const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
    /// Clear the child TID word and futex-wake it on child exit.
    pub const CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;
    /// Legacy unused flag (accepted and ignored by Linux).
    pub const CLONE_DETACHED: u64 = 0x0040_0000;
    /// Prevent a tracing process from forcing `CLONE_PTRACE`.
    pub const CLONE_UNTRACED: u64 = 0x0080_0000;
    /// Store the child TID in child memory at `ctid`.
    pub const CLONE_CHILD_SETTID: u64 = 0x0100_0000;
    /// Create a new cgroup namespace.
    pub const CLONE_NEWCGROUP: u64 = 0x0200_0000;
    /// Create a new UTS namespace (hostname and domainname).
    pub const CLONE_NEWUTS: u64 = 0x0400_0000;
    /// Create a new IPC namespace.
    pub const CLONE_NEWIPC: u64 = 0x0800_0000;
    /// Create a new user namespace.
    pub const CLONE_NEWUSER: u64 = 0x1000_0000;
    /// Create a new PID namespace.
    pub const CLONE_NEWPID: u64 = 0x2000_0000;
    /// Create a new network namespace.
    pub const CLONE_NEWNET: u64 = 0x4000_0000;
    /// Share the calling process's I/O context.
    pub const CLONE_IO: u64 = 0x8000_0000;

    /// Returns `true` if all bits in `flag` are set.
    #[inline]
    pub const fn contains(self, flag: u64) -> bool {
        (self.0 & flag) == flag
    }

    /// Returns the low byte exit signal (`self.0 & CSIGNAL`).
    #[inline]
    pub const fn exit_signal(self) -> u8 {
        (self.0 & Self::CSIGNAL) as u8
    }
}

/// Linux `mmap` / `mprotect` protection bits (`PROT_*`).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MmapProt(pub u32);

impl MmapProt {
    /// Pages cannot be accessed.
    pub const NONE: u32 = 0x0;
    /// Pages may be read.
    pub const READ: u32 = 0x1;
    /// Pages may be written.
    pub const WRITE: u32 = 0x2;
    /// Pages may be executed.
    pub const EXEC: u32 = 0x4;
    /// Pages may be used for atomic operations (legacy hint).
    pub const SEM: u32 = 0x8;
    /// `mprotect` flag extending change down to the start of a grows-down VMA.
    pub const GROWSDOWN: u32 = 0x0100_0000;
    /// `mprotect` flag extending change up to the end of a grows-up VMA.
    pub const GROWSUP: u32 = 0x0200_0000;

    /// Returns `true` if all bits in `flag` are set.
    #[inline]
    pub const fn contains(self, flag: u32) -> bool {
        (self.0 & flag) == flag
    }
}

/// Linux `mmap` mapping flags (`MAP_*`).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MmapFlags(pub u32);

impl MmapFlags {
    /// Share mapping updates across processes and write through to the backing file.
    pub const SHARED: u32 = 0x01;
    /// Create a private copy-on-write mapping.
    pub const PRIVATE: u32 = 0x02;
    /// Like [`Self::SHARED`], but fail with `EOPNOTSUPP` on unknown flags.
    pub const SHARED_VALIDATE: u32 = 0x03;
    /// Bitmask selecting the mapping sharing type.
    pub const TYPE_MASK: u32 = 0x0f;
    /// Map at the exact specified virtual address, replacing existing mappings.
    pub const FIXED: u32 = 0x10;
    /// Mapping is not backed by any file and is zero-initialized.
    pub const ANONYMOUS: u32 = 0x20;
    /// Stack-like mapping that expands downward on page fault.
    pub const GROWSDOWN: u32 = 0x0100;
    /// Legacy flag (ignored by Linux).
    pub const DENYWRITE: u32 = 0x0800;
    /// Legacy flag (ignored by Linux).
    pub const EXECUTABLE: u32 = 0x1000;
    /// Lock mapped pages into RAM as with `mlock`.
    pub const LOCKED: u32 = 0x2000;
    /// Do not reserve swap space for this mapping.
    pub const NORESERVE: u32 = 0x4000;
    /// Prefault page tables for the mapping.
    pub const POPULATE: u32 = 0x8000;
    /// Do not perform read-ahead when used with [`Self::POPULATE`].
    pub const NONBLOCK: u32 = 0x1_0000;
    /// Hint that the mapping is allocated for a process or thread stack.
    pub const STACK: u32 = 0x2_0000;
    /// Allocate the mapping using huge pages.
    pub const HUGETLB: u32 = 0x4_0000;
    /// Guarantee synchronous persistence of metadata on page fault (with [`Self::SHARED_VALIDATE`]).
    pub const SYNC: u32 = 0x8_0000;
    /// Like [`Self::FIXED`], but fail with `EEXIST` instead of replacing an existing mapping.
    pub const FIXED_NOREPLACE: u32 = 0x10_0000;

    /// Returns `true` if [`Self::ANONYMOUS`] is set.
    #[inline]
    pub const fn is_anonymous(self) -> bool {
        (self.0 & Self::ANONYMOUS) != 0
    }

    /// Returns `true` if the sharing type is [`Self::SHARED`].
    #[inline]
    pub const fn is_shared(self) -> bool {
        (self.0 & Self::TYPE_MASK) == Self::SHARED
    }

    /// Returns `true` if the sharing type is [`Self::PRIVATE`].
    #[inline]
    pub const fn is_private(self) -> bool {
        (self.0 & Self::TYPE_MASK) == Self::PRIVATE
    }

    /// Returns `true` if [`Self::FIXED`] is set.
    #[inline]
    pub const fn is_fixed(self) -> bool {
        (self.0 & Self::FIXED) != 0
    }
}

/// Decoded `futex(2)` operation codes (`FUTEX_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FutexOp {
    /// Raw `futex_op` integer passed from userspace.
    pub raw: u32,
}

impl FutexOp {
    /// Sleep if the futex word at `uaddr` still equals `val`.
    pub const WAIT: u32 = 0;
    /// Wake up to `val` waiters sleeping on `uaddr`.
    pub const WAKE: u32 = 1;
    /// Legacy unused futex file descriptor operation.
    pub const FD: u32 = 2;
    /// Wake up to `val` waiters on `uaddr` and requeue remaining waiters to `uaddr2`.
    pub const REQUEUE: u32 = 3;
    /// Like [`Self::REQUEUE`], after verifying `*uaddr == val3`.
    pub const CMP_REQUEUE: u32 = 4;
    /// Atomically modify `*uaddr2` and wake waiters on both `uaddr` and `uaddr2`.
    pub const WAKE_OP: u32 = 5;
    /// Lock a priority-inheritance futex.
    pub const LOCK_PI: u32 = 6;
    /// Unlock a priority-inheritance futex.
    pub const UNLOCK_PI: u32 = 7;
    /// Non-blocking attempt to lock a priority-inheritance futex.
    pub const TRYLOCK_PI: u32 = 8;
    /// Sleep on `uaddr` with an absolute timeout and waiter bitset mask.
    pub const WAIT_BITSET: u32 = 9;
    /// Wake waiters on `uaddr` matching the waiter bitset mask.
    pub const WAKE_BITSET: u32 = 10;
    /// Wait on a non-PI futex expecting to be requeued onto a PI futex.
    pub const WAIT_REQUEUE_PI: u32 = 11;
    /// Requeue waiters from a non-PI futex onto a PI futex if `*uaddr == val3`.
    pub const CMP_REQUEUE_PI: u32 = 12;

    /// Flag indicating the futex is process-private (`FUTEX_PRIVATE_FLAG`).
    pub const PRIVATE_FLAG: u32 = 128;
    /// Flag selecting `CLOCK_REALTIME` instead of `CLOCK_MONOTONIC` for timeouts.
    pub const CLOCK_REALTIME: u32 = 256;
    /// Mask stripping modifier flags to extract the base command code.
    pub const CMD_MASK: u32 = !(Self::PRIVATE_FLAG | Self::CLOCK_REALTIME);

    /// Wrap a raw `futex_op` value.
    #[inline]
    pub const fn new(raw: u32) -> Self {
        Self { raw }
    }

    /// Return the base futex command with modifier flags masked out.
    #[inline]
    pub const fn cmd(self) -> u32 {
        self.raw & Self::CMD_MASK
    }

    /// Returns `true` if [`Self::PRIVATE_FLAG`] is set.
    #[inline]
    pub const fn is_private(self) -> bool {
        (self.raw & Self::PRIVATE_FLAG) != 0
    }

    /// Returns `true` if [`Self::CLOCK_REALTIME`] is set.
    #[inline]
    pub const fn uses_realtime_clock(self) -> bool {
        (self.raw & Self::CLOCK_REALTIME) != 0
    }
}

/// Linux `asm-generic/ioctl.h` direction bits.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoctlDir {
    /// No data transfer (`_IOC_NONE`).
    None = 0,
    /// User writes data to kernel (`_IOC_WRITE`).
    Write = 1,
    /// User reads data from kernel (`_IOC_READ`).
    Read = 2,
    /// Bidirectional transfer (`_IOC_READ | _IOC_WRITE`).
    ReadWrite = 3,
}

const IOC_NRBITS: u32 = 8;
const IOC_TYPEBITS: u32 = 8;
const IOC_SIZEBITS: u32 = 14;

const IOC_NRSHIFT: u32 = 0;
const IOC_TYPESHIFT: u32 = IOC_NRSHIFT + IOC_NRBITS;
const IOC_SIZESHIFT: u32 = IOC_TYPESHIFT + IOC_TYPEBITS;
const IOC_DIRSHIFT: u32 = IOC_SIZESHIFT + IOC_SIZEBITS;

const IOC_NRMASK: u32 = (1 << IOC_NRBITS) - 1;
const IOC_TYPEMASK: u32 = (1 << IOC_TYPEBITS) - 1;
const IOC_SIZEMASK: u32 = (1 << IOC_SIZEBITS) - 1;
const IOC_DIRMASK: u32 = 0b11;

/// Compose a Linux `_IOC(dir, ty, nr, size)` request number.
#[inline]
pub const fn ioc(dir: IoctlDir, ty: u8, nr: u8, size: usize) -> u32 {
    ((dir as u32) << IOC_DIRSHIFT)
        | ((size as u32 & IOC_SIZEMASK) << IOC_SIZESHIFT)
        | ((ty as u32) << IOC_TYPESHIFT)
        | ((nr as u32) << IOC_NRSHIFT)
}

/// `_IO(ty, nr)` helper.
#[inline]
pub const fn io(ty: u8, nr: u8) -> u32 {
    ioc(IoctlDir::None, ty, nr, 0)
}

/// `_IOR(ty, nr, T)` helper.
#[inline]
pub const fn ior<T>(ty: u8, nr: u8) -> u32 {
    ioc(IoctlDir::Read, ty, nr, size_of::<T>())
}

/// `_IOW(ty, nr, T)` helper.
#[inline]
pub const fn iow<T>(ty: u8, nr: u8) -> u32 {
    ioc(IoctlDir::Write, ty, nr, size_of::<T>())
}

/// `_IOWR(ty, nr, T)` helper.
#[inline]
pub const fn iowr<T>(ty: u8, nr: u8) -> u32 {
    ioc(IoctlDir::ReadWrite, ty, nr, size_of::<T>())
}

/// `_IOC_DIR(cmd)` decoder.
#[inline]
pub const fn ioc_dir(cmd: u32) -> IoctlDir {
    match (cmd >> IOC_DIRSHIFT) & IOC_DIRMASK {
        0 => IoctlDir::None,
        1 => IoctlDir::Write,
        2 => IoctlDir::Read,
        _ => IoctlDir::ReadWrite,
    }
}

/// `_IOC_TYPE(cmd)` decoder (magic byte).
#[inline]
pub const fn ioc_type(cmd: u32) -> u8 {
    ((cmd >> IOC_TYPESHIFT) & IOC_TYPEMASK) as u8
}

/// `_IOC_NR(cmd)` decoder.
#[inline]
pub const fn ioc_nr(cmd: u32) -> u8 {
    ((cmd >> IOC_NRSHIFT) & IOC_NRMASK) as u8
}

/// `_IOC_SIZE(cmd)` decoder.
#[inline]
pub const fn ioc_size(cmd: u32) -> usize {
    ((cmd >> IOC_SIZESHIFT) & IOC_SIZEMASK) as usize
}

// Compile-time ABI size assertions for AArch64.
const _: () = {
    assert!(size_of::<UtsName>() == 390);
    assert!(size_of::<Timespec>() == 16);
    assert!(size_of::<Timeval>() == 16);
    assert!(size_of::<Stat>() == 128);
    assert!(size_of::<StatFs>() == 120);
    assert!(size_of::<IoVec>() == 16);
    assert!(size_of::<Sysinfo>() == 112);
    assert!(size_of::<Rlimit>() == 16);
    assert!(size_of::<EpollEvent>() == 16);
    assert!(size_of::<KernelSigAction>() == 32);
    assert!(size_of::<SigAltStack>() == 24);
};
