//! Process state shared by the scheduler and syscall implementations.
//!
//! These types are exported through the kernel runtime API.

use crate::device::{device_add, Device};
use crate::itimer::ItimerVal;
use crate::mm::vmm::AddressSpace;
use crate::seccomp::SeccompFilterStack;
use crate::task;
pub use crate::task::{WaitReason, WaitRequest};
use crate::tty_io::{TtyInput, TtyOutput};
use crate::vfs::devtmpfs;
use crate::vfs::procfs::{self, ProcFs};
use crate::vfs::Vfs;
use crate::vfs::{Filesystem, ASHMEM_CHAR_RDEV};
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use rusnux_arch::mmu::MemAttr;
use rusnux_arch::mmu::PageFlags;
use rusnux_arch::{IrqSafeSpinLock, TaskContext};
use rusnux_fs::exec::{ExecveHookFn, EXECVE_HOOK};
use rusnux_fs::ext4_file::RO_FS;
pub(crate) use rusnux_fs::fs_struct::FsStruct;
use rusnux_fs::internal::Current;
use rusnux_fs::proc_attr::ProcAttrHost;
use rusnux_fs::vfs_file::VfsFile;
use rusnux_linux::char_dev::{CharDriver, DeviceContext};
use rusnux_linux::fdtable::{FdEntry, FdTable, FilesStruct};
use rusnux_linux::file::alloc_file;
use rusnux_linux::fs::FileOperations;
use rusnux_linux::sched::DeviceKey;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::{KernelSigAction, Rlimit, SigAltStack};
use rusnux_security::selinux::TaskSecurity;
use rusnux_tty::ConsoleFile;

pub use crate::entry::SyscallEntry;
pub use crate::fcntl_flags::AT_FDCWD;
pub use crate::fork::run_elf_in_el0;
pub use crate::fork::ParentState;
pub use crate::mmap::UserPagePool;
pub use crate::sys::{compat_release, set_compat_release};
pub use crate::trace::{
    SyscallTraceEntry, SyscallTraceSummary, MAX_SYSCALL_TRACE, SYSCALL_TRACE_HEAD,
    SYSCALL_TRACE_TAIL,
};
#[cfg(not(feature = "android-ipc"))]
pub use init_vfs_mounts as init_boot_vfs;
#[cfg(feature = "android-ipc")]
pub use init_vfs_mounts_with_android_ipc as init_boot_vfs;
pub use rusnux_fs::elf_load::{
    load_dynamic_elf_user_image_with_backing, load_elf_user_image,
    load_elf_user_image_with_backing, DynamicLoadPlan, LoadedDynamicUserImage, LoadedUserImage,
    DEFAULT_EXE_LOAD_BIAS, DEFAULT_INTERP_LOAD_BIAS,
};
pub use rusnux_fs::elf_load::{
    DEFAULT_USER_BRK_BASE, DEFAULT_USER_STACK_PAGES, DEFAULT_USER_STACK_TOP,
};
pub use rusnux_fs::eventpoll::MAX_EPOLL_EVENTS;
pub use rusnux_fs::exec::ExecArgs;
pub use rusnux_fs::ext4_file::{Ext4RoBackend, ReadOnlyFsBackend};
pub use rusnux_fs::pipe::{MAX_PIPES, PIPE_BUF_CAP};
pub use rusnux_net::af_unix::UnixSocketTable;

/// Maximum number of open file descriptors per process runtime.
pub const MAX_FDS: usize = 128;
/// Maximum number of concurrent pending futex waiters tracked by the runtime.
pub const MAX_FUTEX_WAITERS: usize = 16;

/// Default starting virtual address for anonymous `mmap` allocations.
pub const DEFAULT_USER_MMAP_BASE: u64 = 0x0070_0000;

// `rlimit` slots.
pub(crate) const RLIM_NLIMITS: usize = 16;
pub(crate) const RLIMIT_NOFILE_IDX: usize = RLIMIT_NOFILE as usize;
pub(crate) const RLIMIT_STACK_IDX: usize = RLIMIT_STACK as usize;

/// Maximum number of stacked classic BPF seccomp filters per runtime.
pub const MAX_SECCOMP_FILTERS: usize = 8;
/// Maximum instructions per seccomp filter installed into the runtime.
pub const MAX_SECCOMP_INSNS: usize = 64;
pub use rusnux_drv_android::ashmem::{MAX_ASHMEM, MAX_ASHMEM_BACKING_SIZE};

pub(crate) use rusnux_uapi::linux::capability::{
    CAP_SETGID, CAP_SETUID, CAP_SYS_ADMIN, CAP_SYS_NICE, CAP_SYS_RESOURCE, CAP_SYS_TIME,
};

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

/// Table of the anonymous pipes of the kernel.
pub type PipeTable = rusnux_fs::pipe::PipeTable<MAX_PIPES, PIPE_BUF_CAP>;

pub(crate) type File = rusnux_linux::fs::File<KernelSyscallRuntime>;
/// A counted reference to an open file. Drop it with `fput`.
pub(crate) type FileRef = Arc<File>;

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

/// Process UTS namespace strings cached for the active process.
#[derive(Clone, Debug)]
pub(crate) struct UtsState {
    pub(crate) hostname: String,
    pub(crate) domainname: String,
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
    pub(crate) files: Arc<IrqSafeSpinLock<FilesStruct<Self>>>,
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

impl FdTable for KernelSyscallRuntime {
    fn files(&self) -> &Arc<IrqSafeSpinLock<FilesStruct<Self>>> {
        &self.files
    }
}

impl Current for KernelSyscallRuntime {
    fn tid(&self) -> u64 {
        self.tid
    }

    fn fs(&self) -> &Arc<IrqSafeSpinLock<FsStruct>> {
        &self.fs
    }

    fn vfs(&self) -> Option<&Vfs> {
        self.vfs.as_ref()
    }

    fn vfs_mut(&mut self) -> Option<&mut Vfs> {
        self.vfs.as_mut()
    }

    fn exec_path(&self) -> &str {
        &self.exec_path
    }

    fn proc_maps(&self) -> String {
        self.mm.lock().vmm.format_proc_maps()
    }

    fn security_mut(&mut self) -> &mut TaskSecurity {
        &mut self.cred_mut().security
    }

    fn unshare_files(&mut self) {
        if Arc::strong_count(&self.files) > 1 {
            self.copy_files();
        }
    }

    fn signal_pending(&self) -> bool {
        crate::signal::has_unmasked_pending(self)
    }

    fn set_user_sigmask(&mut self, mask: usize, size: usize) -> Result<(), Errno> {
        self.set_temporary_sigmask(mask, size)
    }

    fn restore_saved_sigmask_unless(&mut self, interrupted: bool) {
        self.restore_temporary_sigmask_unless(interrupted);
    }

    fn poll_end_ns(&mut self) -> &mut Option<u64> {
        &mut self.poll_end_ns
    }

    fn may_block(&self) -> bool {
        self.unwind_on_exit
    }

    fn other_task_runnable(&self) -> bool {
        task::has_other_runnable_task(self.tid)
    }

    fn other_task_queued(&self) -> bool {
        task::SCHEDULER.lock().has_runnable_other(self.tid)
    }

    fn request_block(&self, request: WaitRequest) {
        task::request_block(request);
    }

    fn block_now(&self, reason: WaitReason) {
        let _ = task::SCHEDULER
            .lock()
            .block_task_with(self.tid, reason, None);
    }

    fn wake_pipe(&self, id: usize, write: bool, userspace: bool) {
        if userspace {
            let _ = task::wake_pipe_waiters(id, write);
        }
        let _ = task::SCHEDULER.lock().wake_matching(
            |t| matches!(t.wait_reason, WaitReason::Pipe { id: wid, write: ww } if wid == id && ww == write),
        );
    }

    fn poll_console(&self) {
        let _ = crate::tty_io::stdin_has_byte();
    }

    fn cdev_lookup(path: &str) -> Option<(&'static CharDriver<Self>, u32)> {
        CHAR_DRIVERS
            .iter()
            .find_map(|driver| (driver.lookup)(path).map(|id| (driver, id)))
    }

    fn open_misc(
        &mut self,
        rdev: u64,
        fd_flags: i32,
        status_flags: i32,
    ) -> Option<Result<usize, Errno>> {
        (rdev == ASHMEM_CHAR_RDEV)
            .then(|| crate::ashmem_file::open_ashmem(self, fd_flags, status_flags))
    }

    fn console_file_ops(&self, path: &str) -> Option<Box<dyn FileOperations<Self>>> {
        crate::tty_io::is_console_node(self, path)
            .then(|| Box::new(ConsoleFile(VfsFile)) as Box<dyn FileOperations<Self>>)
    }

    fn open_ns_file(&mut self, path: &str) -> Option<Result<FileRef, Errno>> {
        crate::nsproxy::open_ns_file(self, path)
    }

    fn ns_file_id(&self, path: &str) -> Option<Result<u32, Errno>> {
        crate::nsproxy::ns_file_id(self, path)
    }

    fn get_tree(&mut self, fstype: &str, options: &str) -> Result<Box<dyn Filesystem>, Errno> {
        Ok(match fstype {
            "proc" => Box::new(crate::nsproxy::new_proc_view(
                ProcFs::new(),
                self.ns.pid_children,
            )),
            "bpf" => crate::bpf_syscall::BpfFs::boxed(),
            "cgroup2" => crate::cgroupfs::cgroup2_get_tree(self.ns.cgroup),
            "cgroup" => crate::cgroupfs::cgroup1_get_tree(options)?,
            "devtmpfs" => devtmpfs::system_fs(),
            _ => return Err(Errno::ENODEV),
        })
    }
}

impl ProcAttrHost for KernelSyscallRuntime {
    fn set_task_security(&mut self, security: TaskSecurity) {
        self.cred_mut().security = security;
        if let Some(task) = task::SCHEDULER.lock().current_mut() {
            task.creds.security.sid = security.sid;
        }
        procfs::set_task_security(self.pid, security);
    }
}

/// Character drivers above the VFS.
const CHAR_DRIVERS: &[CharDriver<KernelSyscallRuntime>] =
    &[rusnux_drv_android::binder::rust_binder_main::driver::<
        KernelSyscallRuntime,
    >()];

/// Releases the mappings a character driver made for process `pid`.
pub(crate) fn unmap_device(key: DeviceKey, pid: i32) {
    if let Some(driver) = CHAR_DRIVERS.iter().find(|driver| driver.major == key.major) {
        (driver.unmap)(key.instance, pid);
    }
}

/// Releases per-process device state, including outstanding notifications.
pub fn exit_devices(pid: i32) {
    for driver in CHAR_DRIVERS {
        (driver.exit)(pid);
    }
}

impl DeviceContext for KernelSyscallRuntime {
    fn pid(&self) -> i32 {
        self.pid as i32
    }

    fn tid(&self) -> u64 {
        self.tid
    }

    fn euid(&self) -> u32 {
        self.cred.euid
    }

    fn unwind_on_exit(&self) -> bool {
        self.unwind_on_exit
    }

    fn zero_phys_page(&self, pa: u64) {
        crate::mmap::zero_phys_page(pa);
    }

    fn zero_phys_range(&self, pa: u64, off: usize, len: usize) {
        crate::mmap::zero_phys_range(pa, off, len);
    }

    fn copy_from_phys_page(&self, pa: u64, off: usize, dst: &mut [u8]) {
        crate::mmap::copy_from_phys_page(pa, off, dst);
    }

    fn copy_to_phys_page(&self, pa: u64, off: usize, src: &[u8]) {
        crate::mmap::copy_to_phys_page(pa, off, src);
    }

    fn readonly_user_flags(&self) -> PageFlags {
        PageFlags {
            writable: false,
            executable: false,
            user: true,
            global: false,
            attr: MemAttr::NormalWb,
        }
    }

    fn map_shared_page(&self, page_va: usize, pa: usize, flags: &PageFlags) -> Result<(), Errno> {
        crate::mmap::map_shared_page_hw(crate::mmap::map_page_cb(), page_va, pa, *flags)
    }

    fn finish_shared_map(&self, executable: bool) {
        crate::mmap::finish_shared_map_hw(crate::mmap::map_page_cb(), executable);
    }

    fn publish_device(
        &self,
        class: &'static str,
        name: &str,
        node: &str,
        major: u32,
        minor: u32,
        mode: u32,
    ) {
        let device = Device::virtual_device(class, name).with_node(node, major, minor, mode);
        if let Err(e) = device_add(device) {
            crate::log_warn!("char_dev", "{}: {:?}", name, e);
        }
    }

    fn wake_device(key: DeviceKey, tid: u64) {
        if !task::wake_tid(tid) {
            task::wake_by_hook(WaitReason::Device(key), 1);
        }
    }

    fn has_unmasked_pending(&self) -> bool {
        crate::signal::has_unmasked_pending(self)
    }

    fn block_on_device(&self, key: DeviceKey) {
        task::request_block(WaitRequest {
            reason: WaitReason::Device(key),
            deadline_ns: None,
        });
    }

    fn target_task_sid(&self, target_pid: i32) -> u32 {
        procfs::task_sid(&alloc::format!("{target_pid}"))
            .unwrap_or_else(|| rusnux_security::selinux::hooks::or_kernel(0))
    }
}

/// Constructs a default generic [`Vfs`] pre-mounted with core Unix/Linux
/// `/dev` nodes (`devtmpfs`), `/proc`, and `/sys`.
///
/// Optional subsystems (such as Android IPC `/dev/binderfs/*` and `/dev/ashmem`)
/// and vendor device nodes are registered separately by the active driver or
/// boot profile (see [`init_vfs_mounts_with_android_ipc`]).
pub fn init_vfs_mounts() -> Vfs {
    crate::device::driver_init();
    mount_default_vfs()
}

/// Constructs a [`Vfs`] pre-mounted with core generic `/dev` nodes plus
/// optional Android IPC nodes (`/dev/binderfs/{binder,hwbinder,vndbinder}` and
/// `/dev/ashmem`), `/proc`, and `/sys`.
pub fn init_vfs_mounts_with_android_ipc() -> Vfs {
    crate::device::android_ipc_init();
    mount_default_vfs()
}

fn mount_default_vfs() -> Vfs {
    let proc_fs = crate::nsproxy::new_proc_view(ProcFs::new(), crate::nsproxy::INIT_PID_NS);
    rusnux_fs::namespace::mnt_init(devtmpfs::system_fs(), Box::new(proc_fs))
}

impl KernelSyscallRuntime {
    /// Attaches a mounted [`Vfs`] (see [`init_vfs_mounts`]).
    pub fn attach_vfs(&mut self, vfs: Vfs) {
        self.vfs = Some(vfs);
    }

    /// Attaches a pluggable read-only filesystem backend used for `O_RDONLY` paths
    /// not served by `/dev`, `/proc`, `/sys`, or `/sys/fs/selinux`.
    pub fn attach_ro_fs(&mut self, backend: Box<dyn ReadOnlyFsBackend + Send>) {
        *RO_FS.lock() = Some(backend);
    }

    /// Detaches and returns the currently attached read-only filesystem backend, if any.
    pub fn take_ro_fs(&mut self) -> Option<Box<dyn ReadOnlyFsBackend + Send>> {
        RO_FS.lock().take()
    }

    /// Configures the executable path reported by `readlinkat("/proc/self/exe", ...)`.
    pub fn set_exec_path(&mut self, path: &str) {
        self.exec_path.clear();
        self.exec_path.push_str(path);
    }

    /// Registers an optional `execve` handler for launching follow-up binaries.
    pub fn set_execve_hook(&mut self, hook: ExecveHookFn) {
        *EXECVE_HOOK.lock() = Some(hook);
    }
}
