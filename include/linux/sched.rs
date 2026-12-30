//! Process state shared by the scheduler and syscall implementations.
//!
//! These types are exported through the kernel runtime API.

use rusnux_drv_android::ashmem::{AshmemError, AshmemRuntimeTable};
use crate::eventfd::EventFdState;
use crate::file::FdEntry;
use crate::futex::FutexQueue;
use crate::itimer::ItimerVal;
use crate::memfd::MemfdTable;
use crate::mm::vmm::AddressSpace;
use crate::task::Scheduler;
pub use crate::task::{WaitReason, WaitRequest};
use crate::trace::SyscallTraceBuffer;
use crate::tty_io::{KernelTermios, WinSize};
use crate::vfs::Vfs;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use rusnux_arch_aarch64::mmu::PageFlags;
use rusnux_arch_aarch64::TaskContext;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::{Rlimit, SigAltStack};
use rusnux_net::inet::InetSocketTable;
use rusnux_net::netlink::NetlinkSocketTable;
use crate::seccomp::SeccompFilterStack;
use rusnux_security::selinux::SelinuxState;

pub use crate::binder_file::binder_unregister_pid_all;
pub use crate::af_unix::UnixSocketTable;
pub use crate::elf_load::{
    load_dynamic_elf_user_image_with_backing, load_elf_user_image,
    load_elf_user_image_with_backing, run_elf_in_el0, DynamicLoadPlan, LoadedDynamicUserImage,
    LoadedUserImage, DEFAULT_EXE_LOAD_BIAS, DEFAULT_INTERP_LOAD_BIAS,
};
pub use crate::exec::ExecArgs;
pub use crate::ext4_file::{Ext4RoBackend, ReadOnlyFsBackend};
pub use crate::fcntl_flags::AT_FDCWD;
pub use crate::fork::ParentState;
pub use crate::mmap::UserPagePool;
#[cfg(not(feature = "android-ipc"))]
pub use crate::namespace::init_vfs_mounts as init_boot_vfs;
#[cfg(feature = "android-ipc")]
pub use crate::namespace::init_vfs_mounts_with_android_ipc as init_boot_vfs;
pub use crate::namespace::{init_vfs_mounts, init_vfs_mounts_with_android_ipc};
pub use crate::pipe::PipeTable;
pub use crate::sys::{compat_release, set_compat_release};
#[cfg(feature = "selftests")]
pub use crate::selinux_tests::selftest_selinux_hooks;
pub use crate::syscall_tests::{
    selftest_runtime_android, selftest_runtime_phase2, selftest_runtime_phase3,
};
pub use crate::trace::{
    SyscallTraceEntry, SyscallTraceSummary, MAX_SYSCALL_TRACE, SYSCALL_TRACE_HEAD,
    SYSCALL_TRACE_TAIL,
};

/// Maximum number of open file descriptors per process runtime.
pub const MAX_FDS: usize = 128;
/// Maximum number of descriptors registered in a single epoll instance.
pub const MAX_EPOLL_EVENTS: usize = 16;
/// Maximum number of concurrent pending futex waiters tracked by the runtime.
pub const MAX_FUTEX_WAITERS: usize = 16;

/// Default initial program break virtual address for newly launched EL0 processes.
pub const DEFAULT_USER_BRK_BASE: u64 = 0x0060_0000;
/// Default starting virtual address for anonymous `mmap` allocations.
pub const DEFAULT_USER_MMAP_BASE: u64 = 0x0070_0000;
/// Default top virtual address of the initial EL0 user stack.
pub const DEFAULT_USER_STACK_TOP: u64 = 0x0080_0000;
/// Default number of 4 KiB pages mapped for the initial EL0 user stack.
pub const DEFAULT_USER_STACK_PAGES: usize = 4;

pub(crate) const MAX_EVENTFDS: usize = 16;

// `rlimit` slots.
pub(crate) const RLIM_NLIMITS: usize = 16;
pub(crate) const RLIMIT_NOFILE_IDX: usize = RLIMIT_NOFILE as usize;
pub(crate) const RLIMIT_STACK_IDX: usize = RLIMIT_STACK as usize;

// `sigaltstack` flags.
pub(crate) const SS_DISABLE: i32 = 2;

/// Maximum number of stacked classic BPF seccomp filters per runtime.
pub const MAX_SECCOMP_FILTERS: usize = 8;
/// Maximum instructions per seccomp filter installed into the runtime.
pub const MAX_SECCOMP_INSNS: usize = 64;
/// Maximum number of concurrent `/dev/ashmem` instances per runtime.
pub const MAX_ASHMEM: usize = 8;
/// Maximum byte size permitted for an in-kernel ashmem backing buffer.
pub const MAX_ASHMEM_BACKING_SIZE: usize = 64 * 1024;
pub(crate) const SELINUX_FS_PATH: &str = "/sys/fs/selinux";

// Capability numbers, as in `include/uapi/linux/capability.h`.
pub(crate) const CAP_CHOWN: u32 = 0;
pub(crate) const CAP_SETGID: u32 = 6;
pub(crate) const CAP_SETUID: u32 = 7;
pub(crate) const CAP_SYS_CHROOT: u32 = 18;
pub(crate) const CAP_SYS_ADMIN: u32 = 21;
pub(crate) const CAP_SYS_NICE: u32 = 23;
pub(crate) const CAP_SYS_RESOURCE: u32 = 24;
pub(crate) const CAP_SYS_TIME: u32 = 25;
pub(crate) const CAP_MKNOD: u32 = 27;

// `rlimit` resource constants (Linux AArch64 ABI).
pub(crate) const RLIMIT_STACK: u32 = 3;
pub(crate) const RLIMIT_NOFILE: u32 = 7;
pub(crate) const DEFAULT_STACK_RLIMIT: u64 = 8 * 1024 * 1024;
pub(crate) const DEFAULT_NOFILE_RLIMIT: u64 = 1024;
pub(crate) use rusnux_linux_compat::types::RLIM_INFINITY;
pub(crate) const DEFAULT_CPU_COUNT: usize = 8;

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
pub(crate) const MAX_UNIX_PATH: usize = 108;
pub(crate) const MAX_ACCEPT_QUEUE: usize = 4;

/// Callback invoked when `brk`/`mmap` needs to map a newly allocated 4 KiB page
/// into the active user page table.
pub type MapPageFn = fn(va: usize, pa: usize, flags: PageFlags) -> Result<(), ()>;

type ExecveHookFn = fn(path: &str) -> Result<i32, Errno>;

pub(crate) struct PosixState {
    pub(crate) suid: u32,
    pub(crate) sgid: u32,
    pub(crate) fsuid: u32,
    pub(crate) fsgid: u32,
    pub(crate) groups: Vec<u32>,
    pub(crate) pgid: u64,
    pub(crate) sid: u64,
    pub(crate) tty_pgid: u64,
    pub(crate) nice: i32,
    pub(crate) hostname: String,
    pub(crate) domainname: String,
    pub(crate) root_dir: String,
    pub(crate) rlimits: [Rlimit; RLIM_NLIMITS],
    pub(crate) sig_mask: u64,
    pub(crate) sig_pending: u64,
    /// Mask to restore once `rt_sigsuspend` has delivered its signal.
    pub(crate) sig_suspend_saved: Option<u64>,
    pub(crate) sig_altstack: SigAltStack,
    pub(crate) termios: KernelTermios,
    pub(crate) winsize: WinSize,
    pub(crate) itimers: [ItimerVal; 3],
    pub(crate) eventfds: Vec<Option<EventFdState>>,
    pub(crate) stdin_peek: Option<u8>,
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
    /// Linux `/sys/fs/selinux` policy and enforcement state.
    pub selinux: SelinuxState,
    /// Active task SIDs. Saved on task switch separately from the shared policy.
    pub security: rusnux_security::selinux::TaskSecurity,
    /// SELinux labels of sockets and memfds, shared by all tasks.
    pub(crate) objects: crate::selinux_hooks::ObjectLabels,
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
    pub(crate) exec_path: String,
    /// Process file-mode creation mask (`umask`).
    pub(crate) umask: u32,
    /// Process execution domain (`personality`).
    pub(crate) personality: u32,
    /// Lazily allocated compact syscall trace ring (keeps stack/base struct tiny).
    pub(crate) trace: Option<Box<SyscallTraceBuffer>>,
    pub(crate) comm: [u8; 16],
    pub(crate) dumpable: usize,
    pub(crate) no_new_privs: bool,
    pub(crate) seccomp_mode: u32,
    pub(crate) seccomp_stack:
        Option<Box<SeccompFilterStack<MAX_SECCOMP_FILTERS, MAX_SECCOMP_INSNS>>>,
    pub(crate) seccomp_blocked: Option<Errno>,
    pub(crate) fds: Vec<Option<FdEntry>>,
    pub(crate) pipes: PipeTable,
    pub(crate) memfds: MemfdTable,
    pub(crate) ashmem: AshmemRuntimeTable,
    pub(crate) ro_fs: Option<Box<dyn ReadOnlyFsBackend + Send>>,
    pub(crate) unix_socks: UnixSocketTable,
    pub(crate) netlink_socks: NetlinkSocketTable,
    pub(crate) inet_socks: InetSocketTable,
    pub(crate) futex_waiters: FutexQueue,
    pub(crate) map_page_cb: Option<MapPageFn>,
    pub(crate) fallback_pool: UserPagePool,
    pub(crate) serial_shell: bool,
    pub(crate) cwd: String,
    pub(crate) zombies: Vec<(u64, i32)>,
    pub(crate) next_child_pid: u64,
    pub(crate) execve_hook: Option<ExecveHookFn>,
    pub(crate) posix: Box<PosixState>,
    /// Namespaces of the active process.
    pub(crate) ns: crate::nsproxy::NsProxy,
    /// Data of every other namespace.
    pub(crate) namespaces: crate::nsproxy::NsTables,
    /// BPF state of `AF_INET` sockets, by socket slot.
    pub(crate) inet_meta: alloc::collections::BTreeMap<usize, crate::bpf_syscall::SockMeta>,
}

/// Maps an [`AshmemError`] from `rusnux-drv-android` to a Linux [`Errno`].
pub(crate) fn ashmem_to_errno(err: AshmemError) -> Errno {
    match err {
        AshmemError::UnsupportedIoctl => Errno::ENOTTY,
        AshmemError::TableFull => Errno::EMFILE,
        AshmemError::RangeTableFull | AshmemError::NoMemory => Errno::ENOMEM,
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

/// Unique task/thread identifier.
pub type TaskId = u64;

/// Scheduling lifecycle state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskState {
    /// Runnable and waiting in the scheduler run queue.
    Ready,
    /// Currently executing on the CPU.
    Running,
    /// Waiting on a kernel event or synchronization primitive.
    Blocked,
    /// Waiting for a timer or timeout expiry.
    Sleeping,
    /// Exited and awaiting parent reap/status collection.
    Zombie,
}
pub use crate::cred::Creds;

/// Kernel/userspace schedulable task descriptor.
#[derive(Clone, Debug)]
pub struct Task {
    /// Unique task/thread identifier.
    pub id: TaskId,
    /// Parent task ID (`0` for bootstrap/kernel root tasks).
    pub parent_id: TaskId,
    /// NUL-padded UTF-8 task name buffer (`comm`).
    pub name: [u8; 32],
    /// Number of valid bytes stored in `name`.
    pub name_len: usize,
    /// Current scheduling state.
    pub state: TaskState,
    /// Scheduling priority (Linux-style default `120`).
    pub priority: u8,
    /// POSIX credentials, capabilities, and SELinux SID.
    pub creds: Creds,
    /// Saved callee-saved AArch64 context used during context switches.
    pub ctx: TaskContext,
    /// Task virtual address space descriptor.
    pub vmm: AddressSpace,
    /// Total scheduler timer ticks accumulated by this task.
    pub ticks_used: u64,
    /// Remaining ticks in the task's current preemptive timeslice.
    pub timeslice_left: u32,
    /// Exit status recorded when transitioning to [`TaskState::Zombie`].
    pub exit_code: i32,
    /// Top virtual address of the task's EL1 kernel stack.
    pub kernel_stack_top: usize,
    /// Top virtual address of the task's EL0 user stack (`0` for kernel threads).
    pub user_stack_top: usize,
    /// `true` if the task runs exclusively in EL1 without a userspace context.
    pub is_kernel_thread: bool,
    /// Current wait reason while [`Self::state`] is `Blocked` or `Sleeping`.
    pub wait_reason: WaitReason,
    /// Optional monotonic wakeup deadline in nanoseconds.
    pub wakeup_deadline_ns: Option<u64>,
    /// Set by timer preemption when this task should yield on return to EL0.
    pub need_resched: bool,
}

/// Active syscall state shared by SVC, the timer IRQ and boot code.
/// Acquire this lock before taking the EL0 run queue lock.
pub static RUNTIME: crate::arch::IrqSafeSpinLock<Option<KernelSyscallRuntime>> =
    crate::arch::IrqSafeSpinLock::new(None);
