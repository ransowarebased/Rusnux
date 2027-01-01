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
use rusnux_bpf::inode::BpfFs;
use rusnux_bpf::syscall::{BpfHost, RunEnv};
use rusnux_cgroup::CGROUPS;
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
use rusnux_linux::vfs::NodeKind;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::Stat;
use rusnux_linux_compat::types::{KernelSigAction, Rlimit, SigAltStack};
use rusnux_net::filter::SockMeta;
use rusnux_net::socket::{NetHost, SocketLabel};
use rusnux_of::kobj::OfKobjOps;
use rusnux_security::selinux::hooks::{self, ObjectSecurity};
use rusnux_security::selinux::selinuxfs_vfs::selinux_to_errno;
use rusnux_security::selinux::TaskSecurity;
use rusnux_tty::ConsoleFile;
use rusnux_tty::TtyHost;

pub use crate::entry::SyscallEntry;
pub use crate::fcntl_flags::AT_FDCWD;
pub use crate::fork::ParentState;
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
    load_dynamic_elf_user_image_with_backing, load_elf_user_image_with_backing, DynamicLoadPlan,
    LoadedDynamicUserImage, LoadedUserImage, DEFAULT_EXE_LOAD_BIAS, DEFAULT_INTERP_LOAD_BIAS,
};
pub use rusnux_fs::elf_load::{
    DEFAULT_USER_BRK_BASE, DEFAULT_USER_STACK_PAGES, DEFAULT_USER_STACK_TOP,
};
pub use rusnux_fs::eventpoll::MAX_EPOLL_EVENTS;
pub use rusnux_fs::exec::ExecArgs;
pub use rusnux_fs::ext4_file::{Ext4RoBackend, ReadOnlyFsBackend};
pub use rusnux_fs::pipe::{MAX_PIPES, PIPE_BUF_CAP};
pub use rusnux_mm::mmap::{MmStruct, UserPagePool};
pub use rusnux_net::af_unix::UnixSocketTable;

/// Maximum number of open file descriptors per process runtime.
pub const MAX_FDS: usize = 128;
/// Default starting virtual address for anonymous `mmap` allocations.
pub const DEFAULT_USER_MMAP_BASE: u64 = (rusnux_arch::mmu::USER_WINDOW_BASE as u64) + 0x0070_0000;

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
    /// Set while a system call of a run queue task is served: only then can
    /// [`task::request_block`] put the caller to sleep.
    pub may_block: bool,
    /// User stack pointer captured from the active trap frame on syscall entry
    /// (`0` outside trap-frame syscall dispatch).
    pub current_user_sp: u64,
    /// Registered `rseq(2)` descriptor address (`0` when unregistered).
    pub rseq_addr: usize,
    /// Signature word registered with `rseq(2)`.
    pub rseq_sig: u32,
    /// Allowed logical CPU bitmask (`sched_getaffinity` / `sched_setaffinity`).
    pub(crate) cpu_mask: u64,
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
/// Acquire this lock before taking the EL0 run queue lock. It is held for whole
/// syscalls and does not mask interrupts: the timer IRQ only tries to take it.
pub static RUNTIME: crate::arch::SpinLock<Option<KernelSyscallRuntime>> =
    crate::arch::SpinLock::new(None);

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
            may_block: false,
            current_user_sp: 0,
            rseq_addr: 0,
            rseq_sig: 0,
            cpu_mask: u64::MAX,
            mm: Arc::new(IrqSafeSpinLock::new(MmStruct::new(
                DEFAULT_USER_BRK_BASE,
                DEFAULT_USER_MMAP_BASE,
            ))),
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
        self.may_block
    }

    fn request_block(&self, request: WaitRequest) {
        task::request_block(request);
    }

    fn wake_up(&self, reason: WaitReason) {
        task::wake_up(reason, usize::MAX);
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
            "bpf" => BpfFs::boxed(),
            "cgroup2" => {
                let root = crate::nsproxy::NS_TABLES.lock().cgroup_root(self.ns.cgroup);
                rusnux_cgroup::cgroup2_get_tree(root, rusnux_bpf::cgroup::offline)
            }
            "cgroup" => rusnux_cgroup::cgroup1_get_tree(options, rusnux_bpf::cgroup::offline)?,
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

impl BpfHost for KernelSyscallRuntime {
    fn egid(&self) -> u32 {
        self.cred.egid
    }
}

impl NetHost for KernelSyscallRuntime {
    fn pid(&self) -> u64 {
        self.pid
    }

    fn mac_active(&self) -> bool {
        hooks::mac_active()
    }

    fn mac_allow(&mut self, target: u32, class: &str, perms: &[&str]) -> Result<(), Errno> {
        hooks::mac_allow(self, target, class, perms)
    }

    fn mac_fd(&mut self, fd: i32, perms: &[&str]) -> Result<(), Errno> {
        hooks::mac_fd(self, fd, perms)
    }

    fn get_object_label(&self, key: (u8, usize)) -> SocketLabel {
        let obj = hooks::object_security(key);
        SocketLabel {
            sid: obj.sid,
            class: obj.class,
            peer: obj.peer,
        }
    }

    fn set_object_label(&self, key: (u8, usize), label: SocketLabel) {
        hooks::OBJECT_LABELS.lock().insert(
            key,
            ObjectSecurity {
                sid: label.sid,
                class: label.class,
                peer: label.peer,
            },
        );
    }

    fn mac_socket_create(
        &mut self,
        domain: i32,
        kind: i32,
        protocol: i32,
    ) -> Result<SocketLabel, Errno> {
        let obj = hooks::mac_socket_create(self, domain, kind, protocol)?;
        Ok(SocketLabel {
            sid: obj.sid,
            class: obj.class,
            peer: obj.peer,
        })
    }

    fn mac_socket(&mut self, key: (u8, usize), perm: &str) -> Result<(), Errno> {
        hooks::mac_socket(self, key, perm)
    }

    fn mac_netlink_send(&mut self, id: usize, data: &[u8]) -> Result<(), Errno> {
        hooks::mac_netlink_send(self, id, data)
    }

    fn sid_to_context(&self, sid: u32) -> Result<Vec<u8>, Errno> {
        hooks::SELINUX
            .lock()
            .sid_to_context(sid)
            .map_err(selinux_to_errno)
    }

    fn bpf_sock_create(&mut self, domain: i32, sock_type: i32, protocol: i32) -> Result<(), Errno> {
        rusnux_bpf::cgroup::run_sock_create(RunEnv::current(self), domain, sock_type, protocol)
    }

    fn sk_owner(&self) -> (u64, u64, u32) {
        (
            crate::entry::syscall_count(),
            CGROUPS.lock().v2_node(self.pid),
            self.cred.euid,
        )
    }

    fn bpf_prog_get(&mut self, fd: i32) -> Result<u32, Errno> {
        rusnux_bpf::syscall::socket_filter_get(self, fd)
    }

    fn bpf_prog_put(&mut self, id: u32) {
        rusnux_bpf::syscall::prog_put(id);
    }

    fn bpf_skb_egress(&self, sk: &SockMeta, data: &[u8]) -> Result<(), Errno> {
        let env = RunEnv {
            cgroup: sk.cgroup,
            cookie: sk.cookie,
            sock_uid: sk.uid,
            ..RunEnv::current(self)
        };
        rusnux_bpf::cgroup::run_egress(env, data)
    }

    fn bpf_deliver_len(sk: &SockMeta, data: &[u8]) -> usize {
        let env = RunEnv {
            cgroup: sk.cgroup,
            cookie: sk.cookie,
            sock_uid: sk.uid,
            ..RunEnv::default()
        };
        if !rusnux_bpf::cgroup::run_ingress(env, data) {
            return 0;
        }
        sk.filter.map_or(data.len(), |prog| {
            rusnux_bpf::syscall::sk_filter(prog, env, data)
        })
    }
}

impl TtyHost for KernelSyscallRuntime {
    fn user_mode_active(&self) -> bool {
        rusnux_arch::usermode::is_user_mode_active()
    }

    fn session_id(&self) -> u64 {
        self.signal.lock().sid
    }

    fn vfs_node_rdev(&self, path: &str) -> Option<(NodeKind, u64)> {
        self.vfs
            .as_ref()
            .and_then(|vfs| vfs.stat(path).ok())
            .map(|st| (st.kind, st.rdev))
    }

    fn tty_stat(&self, fd: i32, stat: &mut Stat) {
        if let Some(vst) = self.vfs.as_ref().and_then(|v| v.stat("/dev/console").ok()) {
            stat.st_ino = vst.ino;
            stat.st_mode = 0o020_000 | (vst.mode & 0o7777);
            stat.st_rdev = vst.rdev;
        } else {
            stat.st_ino = u64::try_from(fd).map_or(0, |f| f + 1);
            stat.st_mode = 0o020_666; // S_IFCHR | 0666
            stat.st_rdev = 0x0501; // /dev/console (5, 1)
        }
    }
}

struct KernelOfKobjOps;

impl OfKobjOps for KernelOfKobjOps {
    fn driver_init(&self) {
        crate::device::driver_init();
    }
    fn add_device(
        &self,
        name: String,
        parent: String,
        bus: &'static str,
        env: Vec<String>,
    ) -> Option<String> {
        device_add(Device {
            name,
            parent,
            subsystem: crate::device::Subsystem::Bus(bus),
            node: None,
            env,
        })
        .ok()
    }
    fn create_blob(&self, path: &str, mode: u32, data: &'static [u8]) {
        let _ = crate::vfs::sysfs::create_blob(path, mode, data);
    }
    fn create_attr(&self, path: &str, value: &str) {
        let _ = crate::vfs::sysfs::create_attr(path, value);
    }
    fn create_link(&self, path: &str, target: &str) {
        let _ = crate::vfs::sysfs::create_link(path, target);
    }
    fn create_dt_dir(&self, path: &str, dt: crate::fdt::FdtNode<'static>) {
        let _ = crate::vfs::sysfs::create_dt_dir(path, dt);
    }
}

/// Publishes the firmware device tree under `/sys`. Only the first call has an effect.
pub fn publish_firmware_tree(blob: &'static [u8]) {
    rusnux_of::kobj::publish_firmware_tree(blob, &KernelOfKobjOps);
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

    fn may_block(&self) -> bool {
        self.may_block
    }

    fn zero_phys_page(&self, pa: u64) {
        rusnux_mm::mmap::zero_phys_page(pa);
    }

    fn zero_phys_range(&self, pa: u64, off: usize, len: usize) {
        rusnux_mm::mmap::zero_phys_range(pa, off, len);
    }

    fn copy_from_phys_page(&self, pa: u64, off: usize, dst: &mut [u8]) {
        rusnux_mm::mmap::copy_from_phys_page(pa, off, dst);
    }

    fn copy_to_phys_page(&self, pa: u64, off: usize, src: &[u8]) {
        rusnux_mm::mmap::copy_to_phys_page(pa, off, src);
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
        rusnux_mm::mmap::map_shared_page_hw(rusnux_mm::mmap::map_page_cb(), page_va, pa, *flags)
    }

    fn finish_shared_map(&self, executable: bool) {
        rusnux_mm::mmap::finish_shared_map_hw(rusnux_mm::mmap::map_page_cb(), executable);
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
        task::wake_up(WaitReason::Device { key, tid }, 1);
    }

    fn has_unmasked_pending(&self) -> bool {
        crate::signal::has_unmasked_pending(self)
    }

    fn block_on_device(&self, key: DeviceKey) {
        task::request_block(WaitRequest {
            reason: WaitReason::Device { key, tid: self.tid },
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
