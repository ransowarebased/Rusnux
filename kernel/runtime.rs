//! Process state shared by the scheduler and syscall implementations.
//!
//! These types are exported through the kernel runtime API.

use crate::file::FdEntry;
use crate::file_table::alloc_file;
use crate::itimer::ItimerVal;
use crate::mm::vmm::AddressSpace;
use crate::seccomp::SeccompFilterStack;
pub use crate::task::{WaitReason, WaitRequest};
use crate::tty_io::{TtyInput, TtyOutput};
use crate::vfs::Vfs;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use rusnux_arch::mmu::PageFlags;
use rusnux_arch::{IrqSafeSpinLock, TaskContext};
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::{KernelSigAction, Rlimit, SigAltStack};

pub use crate::char_dev::exit_devices;
pub use crate::elf_load::{
    load_dynamic_elf_user_image_with_backing, load_elf_user_image,
    load_elf_user_image_with_backing, run_elf_in_el0, DynamicLoadPlan, LoadedDynamicUserImage,
    LoadedUserImage, DEFAULT_EXE_LOAD_BIAS, DEFAULT_INTERP_LOAD_BIAS,
};
pub use crate::entry::SyscallEntry;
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
pub use rusnux_fs::elf_load::{DEFAULT_USER_BRK_BASE, DEFAULT_USER_STACK_PAGES, DEFAULT_USER_STACK_TOP};
pub use crate::sys::{compat_release, set_compat_release};
pub use crate::trace::{
    SyscallTraceEntry, SyscallTraceSummary, MAX_SYSCALL_TRACE, SYSCALL_TRACE_HEAD,
    SYSCALL_TRACE_TAIL,
};
pub use rusnux_net::af_unix::UnixSocketTable;

/// Maximum number of open file descriptors per process runtime.
pub const MAX_FDS: usize = 128;
/// Maximum number of descriptors registered in a single epoll instance.
pub const MAX_EPOLL_EVENTS: usize = 16;
/// Maximum number of concurrent pending futex waiters tracked by the runtime.
pub const MAX_FUTEX_WAITERS: usize = 16;

/// Default starting virtual address for anonymous `mmap` allocations.
pub const DEFAULT_USER_MMAP_BASE: u64 = 0x0070_0000;

pub(crate) const MAX_EVENTFDS: usize = 16;

// `rlimit` slots.
pub(crate) const RLIM_NLIMITS: usize = 16;
pub(crate) const RLIMIT_NOFILE_IDX: usize = RLIMIT_NOFILE as usize;
pub(crate) const RLIMIT_STACK_IDX: usize = RLIMIT_STACK as usize;

/// Maximum number of stacked classic BPF seccomp filters per runtime.
pub const MAX_SECCOMP_FILTERS: usize = 8;
/// Maximum instructions per seccomp filter installed into the runtime.
pub const MAX_SECCOMP_INSNS: usize = 64;
pub use rusnux_drv_android::ashmem::{MAX_ASHMEM, MAX_ASHMEM_BACKING_SIZE};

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

/// Stack size resource selector for getrlimit and setrlimit.
pub const RLIMIT_STACK: u32 = 3;
/// Open file descriptor limit selector.
pub const RLIMIT_NOFILE: u32 = 7;
/// Initial soft stack limit in bytes.
pub const DEFAULT_STACK_RLIMIT: u64 = 8 * 1024 * 1024;
/// Initial soft file descriptor limit.
pub const DEFAULT_NOFILE_RLIMIT: u64 = 1024;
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
}

impl Seccomp {
    /// Creates a disabled seccomp state.
    pub const fn disabled() -> Self {
        Self {
            mode: 0,
            denials: 0,
            filter: None,
        }
    }

    /// Clones filter state for a child process.
    pub(crate) fn clone_for_fork(&self) -> Self {
        Self {
            mode: self.mode,
            denials: 0,
            filter: self.filter.clone(),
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

impl Default for MmStruct {
    fn default() -> Self {
        Self::new()
    }
}

impl MmStruct {
    /// Creates an empty address space with default break and mmap cursors.
    pub const fn new() -> Self {
        Self {
            vmm: AddressSpace::new(rusnux_arch::mmu::USER_VA_LIMIT as u64),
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

/// Active task descriptor and subsystem pointers serving Linux ABI syscalls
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
    /// Mask to restore once a call with a temporary one has delivered its
    /// signal (Linux `saved_sigmask`).
    pub(crate) sig_suspend_saved: Option<u64>,
    /// When a restarted `poll` or `select` ends (Linux `restart_block.poll`).
    pub(crate) poll_end_ns: Option<u64>,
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

pub use crate::cred::{Cred, Creds};
pub use rusnux_linux::sched::{TaskId, TaskState};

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
    /// Saved architecture context used during context switches.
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

impl SignalStruct {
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
        Self {
            pgid: 1,
            sid: 1,
            rlimits,
            itimers: [ItimerVal::default(); 3],
        }
    }
}

impl KernelSyscallRuntime {
    /// Creates a new runtime for PID 1 (`init`) with stdin/stdout/stderr open.
    pub fn new() -> Self {
        let mut fds = Vec::with_capacity(MAX_FDS);
        fds.push(Some(FdEntry {
            file: alloc_file(TtyInput, None, 0),
            fd_flags: 0,
        }));
        fds.push(Some(FdEntry {
            file: alloc_file(TtyOutput, None, 0),
            fd_flags: 0,
        }));
        fds.push(Some(FdEntry {
            file: alloc_file(TtyOutput, None, 0),
            fd_flags: 0,
        }));
        for _ in 3..MAX_FDS {
            fds.push(None);
        }
        let mut comm = [0u8; 16];
        comm[..4].copy_from_slice(b"init");
        Self {
            pid: 1,
            tid: 1,
            ppid: 0,
            cred: Arc::new(Cred::root()),
            clear_child_tid: 0,
            robust_list_head: 0,
            robust_list_len: 0,
            exit_status: None,
            unwind_on_exit: true,
            mm: Arc::new(IrqSafeSpinLock::new(MmStruct::new())),
            vfs: None,
            seccomp: Seccomp::disabled(),
            exec_path: String::from("/init"),
            personality: 0,
            comm,
            dumpable: 1,
            no_new_privs: false,
            nice: 0,
            files: Arc::new(IrqSafeSpinLock::new(FilesStruct { fds })),
            fs: Arc::new(IrqSafeSpinLock::new(FsStruct {
                root_dir: String::from("/"),
                cwd: String::from("/"),
                umask: 0o022,
            })),
            zombies: Vec::new(),
            sig_mask: 0,
            sig_pending: 0,
            sig_suspend_saved: None,
            poll_end_ns: None,
            sig_altstack: crate::signal::NO_ALTSTACK,
            signal: Arc::new(IrqSafeSpinLock::new(SignalStruct::new())),
            sighand: Arc::new(IrqSafeSpinLock::new(SighandStruct::new())),
            uts: UtsState {
                hostname: String::from(rusnux_linux_compat::DEFAULT_COMPAT_NODENAME),
                domainname: String::from(rusnux_linux_compat::DEFAULT_COMPAT_DOMAIN),
            },
            ns: crate::nsproxy::NsProxy::INIT,
        }
    }
}

impl Default for KernelSyscallRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl rusnux_linux::fs::FileContext for KernelSyscallRuntime {
    type VmArea = crate::mm::vmm::VmArea;
    type PageFlags = crate::arch::mmu::PageFlags;
}
