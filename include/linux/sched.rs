//! Process state shared by the scheduler and syscall implementations.
//!
//! These types are exported through the kernel runtime API.

use crate::file::FdEntry;
use crate::itimer::ItimerVal;
use crate::mm::vmm::AddressSpace;
pub use crate::task::{WaitReason, WaitRequest};
use crate::vfs::Vfs;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use rusnux_arch_aarch64::mmu::PageFlags;
use rusnux_arch_aarch64::{IrqSafeSpinLock, TaskContext};
use rusnux_ipc::ashmem::AshmemError;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::{KernelSigAction, Rlimit, SigAltStack};
use rusnux_security::seccomp::SeccompFilterStack;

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

pub(crate) type ExecveHookFn = fn(path: &str) -> Result<i32, Errno>;

/// Per-task seccomp state (Linux `struct seccomp`).
pub struct Seccomp {
    /// Active seccomp mode (`0` disabled, `1` strict, `2` filter).
    pub mode: u32,
    /// Total number of syscalls blocked by `seccomp`.
    pub denials: u64,
    pub(crate) filter: Option<Box<SeccompFilterStack<MAX_SECCOMP_FILTERS, MAX_SECCOMP_INSNS>>>,
    pub(crate) blocked: Option<Errno>,
}

impl Seccomp {
    /// Creates a disabled seccomp state.
    pub const fn disabled() -> Self {
        Self {
            mode: 0,
            denials: 0,
            filter: None,
            blocked: None,
        }
    }

    /// Clones filter state for a child process (pending verdict is not inherited).
    pub(crate) fn clone_for_fork(&self) -> Self {
        Self {
            mode: self.mode,
            denials: 0,
            filter: self.filter.clone(),
            blocked: None,
        }
    }
}

/// Process address space descriptor (Linux `struct mm_struct`).
#[derive(Clone, Debug)]
pub struct MmStruct {
    /// Virtual memory area tracker for this address space.
    pub vmm: AddressSpace,
    /// Initial page-aligned program break virtual address.
    pub brk_base: u64,
    /// Current program break virtual address.
    pub brk_cur: u64,
    /// Next candidate virtual address for non-fixed `mmap` allocations.
    pub mmap_cursor: u64,
    pub(crate) fallback_pool: UserPagePool,
}

impl MmStruct {
    /// Creates an empty address space with default break and mmap cursors.
    pub const fn new() -> Self {
        Self {
            vmm: AddressSpace::new_va39(),
            brk_base: DEFAULT_USER_BRK_BASE,
            brk_cur: DEFAULT_USER_BRK_BASE,
            mmap_cursor: DEFAULT_USER_MMAP_BASE,
            fallback_pool: UserPagePool::empty(),
        }
    }
}

/// Process filesystem context (Linux `struct fs_struct`), shared on `CLONE_FS`.
#[derive(Clone, Debug)]
pub(crate) struct FsStruct {
    pub(crate) root_dir: String,
    pub(crate) cwd: String,
    pub(crate) umask: u32,
}

/// Process UTS namespace strings cached for the active process.
#[derive(Clone, Debug)]
pub(crate) struct UtsState {
    pub(crate) hostname: String,
    pub(crate) domainname: String,
}

/// Open file descriptor table wrapper (Linux `struct files_struct`), shared on `CLONE_FILES`.
pub(crate) struct FilesStruct {
    pub(crate) fds: Vec<Option<FdEntry>>,
}

/// Signal handler table (Linux `struct sighand_struct`), shared on `CLONE_SIGHAND`.
pub(crate) struct SighandStruct {
    pub(crate) actions: Box<[KernelSigAction; 64]>,
}

impl Clone for SighandStruct {
    fn clone(&self) -> Self {
        Self {
            actions: self.actions.clone(),
        }
    }
}

impl SighandStruct {
    pub(crate) fn new() -> Self {
        Self {
            actions: Box::new([KernelSigAction::default(); 64]),
        }
    }
}

/// Thread-group signal and resource state (Linux `struct signal_struct`).
#[derive(Clone)]
pub(crate) struct SignalStruct {
    pub(crate) pgid: u64,
    pub(crate) sid: u64,
    pub(crate) rlimits: [Rlimit; RLIM_NLIMITS],
    pub(crate) itimers: [ItimerVal; 3],
}

/// Active task descriptor and subsystem pointers serving Linux AArch64 syscalls
/// (Linux `struct task_struct`).
///
/// The lightweight [`Task`] entry in `SCHEDULER` mirrors this task's identity
/// and `cred.security.sid`.
pub struct KernelSyscallRuntime {
    /// Process identifier (TGID) reported by `getpid`.
    pub pid: u64,
    /// Calling thread identifier reported by `gettid`.
    pub tid: u64,
    /// Parent process identifier reported by `getppid`.
    pub ppid: u64,
    /// Task credentials, capabilities, supplementary groups and SELinux SIDs.
    /// Shared via `Arc` and replaced copy-on-write on mutation.
    pub cred: Arc<Cred>,
    /// Address registered via `set_tid_address` for child-exit clearing.
    pub clear_child_tid: usize,
    /// Userspace head pointer registered via `set_robust_list`.
    pub robust_list_head: usize,
    /// Length in bytes of the robust futex list head structure.
    pub robust_list_len: usize,
    /// Exit status recorded by `exit` or `exit_group`, once terminated.
    pub exit_status: Option<i32>,
    /// When `true`, `SYS_EXIT`/`SYS_EXIT_GROUP` unwinds via `usermode::exit_user_mode`.
    /// Set to `false` in unit/self-tests running purely in EL1.
    pub unwind_on_exit: bool,
    /// Process address space (Linux `struct mm_struct`), shared on `CLONE_VM`.
    pub mm: Arc<IrqSafeSpinLock<MmStruct>>,
    /// Optional mounted VFS for the active mount namespace.
    pub vfs: Option<Vfs>,
    /// Per-task seccomp state (Linux `struct seccomp`).
    pub seccomp: Seccomp,
    /// Path reported by `readlinkat("/proc/self/exe", ...)`.
    pub(crate) exec_path: String,
    /// Process execution domain (`personality`).
    pub(crate) personality: u32,
    pub(crate) comm: [u8; 16],
    pub(crate) dumpable: usize,
    pub(crate) no_new_privs: bool,
    pub(crate) nice: i32,
    /// Open file descriptor table (Linux `struct files_struct`), shared on `CLONE_FILES`.
    pub(crate) files: Arc<IrqSafeSpinLock<FilesStruct>>,
    /// Filesystem context (Linux `struct fs_struct`), shared on `CLONE_FS`.
    pub(crate) fs: Arc<IrqSafeSpinLock<FsStruct>>,
    pub(crate) zombies: Vec<(u64, i32)>,
    /// Per-thread blocked signal mask.
    pub(crate) sig_mask: u64,
    /// Per-thread pending signals.
    pub(crate) sig_pending: u64,
    /// Mask to restore once `rt_sigsuspend` has delivered its signal.
    pub(crate) sig_suspend_saved: Option<u64>,
    /// Per-thread alternate signal stack.
    pub(crate) sig_altstack: SigAltStack,
    /// Thread-group signal/rlimit/itimer state (Linux `struct signal_struct`).
    pub(crate) signal: Arc<IrqSafeSpinLock<SignalStruct>>,
    /// Signal handler table (Linux `struct sighand_struct`), shared on `CLONE_SIGHAND`.
    pub(crate) sighand: Arc<IrqSafeSpinLock<SighandStruct>>,
    /// Cached UTS namespace strings for the active process.
    pub(crate) uts: UtsState,
    /// Namespaces of the active process.
    pub(crate) ns: crate::nsproxy::NsProxy,
}

/// Maps an [`AshmemError`] from `rusnux-ipc` to a Linux [`Errno`].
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
pub use crate::cred::{Cred, Creds};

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
