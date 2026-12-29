//! Shared process state and module wiring for Linux AArch64 syscalls.
//!
//! The ABI adapter lives in `arch/arm64/kernel/sys.rs`. Subsystems share private
//! state through this module without introducing reverse crate dependencies.

use self::ashmem_file::AshmemRuntimeTable;
use self::file::{FdEntry, FdKind};
use self::futex::FutexWaiter;
use self::itimer::ItimerVal;
use self::shmem::MemfdTable;
use self::trace::SyscallTraceBuffer;
use self::tty_io::{KernelTermios, WinSize};
use crate::mm::vmm::AddressSpace;
use crate::task::Scheduler;
use crate::vfs::Vfs;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use rusnux_arch_aarch64::mmu::{PageFlags, PAGE_SIZE};
use rusnux_ipc::binder::BinderContext;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::{Rlimit, SigAltStack};
use rusnux_net::inet::InetSocketTable;
use rusnux_net::netbuf::NetError;
use rusnux_net::netlink::NetlinkSocketTable;
use rusnux_security::seccomp::SeccompFilterStack;
use rusnux_security::selinux::SelinuxState;

#[path = "../../arch/arm64/include/asm/uaccess.rs"]
mod uaccess;
#[path = "../../block/ioprio.rs"]
mod ioprio;
#[path = "../../drivers/android/ashmem_file.rs"]
mod ashmem_file;
#[path = "../../drivers/android/binder_file.rs"]
mod binder_file;
#[path = "../../drivers/char/getrandom.rs"]
mod getrandom;
#[path = "../../drivers/tty/tty_io.rs"]
mod tty_io;
#[path = "../../fs/dcache.rs"]
mod dcache;
#[path = "../../fs/elf_load.rs"]
mod elf_load;
#[path = "../../fs/eventfd.rs"]
mod eventfd;
#[path = "../../fs/eventpoll.rs"]
mod eventpoll;
#[path = "../../fs/exec.rs"]
mod exec;
#[path = "../../fs/ext4/file.rs"]
mod ext4_file;
#[path = "../../fs/fcntl.rs"]
mod fcntl;
#[path = "../../fs/file.rs"]
mod file;
#[path = "../../fs/ioctl.rs"]
mod ioctl;
#[path = "../../fs/locks.rs"]
mod locks;
#[path = "../../fs/namei.rs"]
mod namei;
#[path = "../../fs/namespace.rs"]
mod namespace;
#[path = "../../fs/open.rs"]
mod open;
#[path = "../../fs/pipe.rs"]
mod pipe;
#[path = "../../fs/read_write.rs"]
mod read_write;
#[path = "../../fs/readdir.rs"]
mod readdir;
#[path = "../../fs/select.rs"]
mod select;
#[path = "../../fs/stat.rs"]
mod stat;
#[path = "../../fs/statfs.rs"]
mod statfs;
#[path = "../../fs/sync.rs"]
mod sync;
#[path = "../../fs/utimes.rs"]
mod utimes;
#[path = "../../fs/xattr.rs"]
mod xattr;
#[path = "../../kernel/capability.rs"]
mod capability;
#[path = "../../tools/testing/selftests/syscalls/runtime.rs"]
mod selftest;
#[path = "../../arch/arm64/kernel/sys.rs"]
mod syscalls;
#[path = "../../kernel/entry/syscall-common.rs"]
mod entry;
#[path = "../../kernel/exec_domain.rs"]
mod exec_domain;
#[path = "../../kernel/exit.rs"]
mod exit;
#[path = "../../kernel/fork.rs"]
mod fork;
#[path = "../../kernel/futex.rs"]
mod futex;
#[path = "../../kernel/groups.rs"]
mod groups;
#[path = "../../kernel/printk/syslog.rs"]
mod syslog;
#[path = "../../kernel/sched/syscalls.rs"]
mod sched;
#[path = "../../kernel/seccomp.rs"]
mod seccomp;
#[path = "../../kernel/signal.rs"]
mod signal;
#[path = "../../kernel/sys.rs"]
mod sys;
#[path = "../../kernel/time/hrtimer.rs"]
mod hrtimer;
#[path = "../../kernel/time/itimer.rs"]
mod itimer;
#[path = "../../kernel/time/posix-timers.rs"]
mod posix_timers;
#[path = "../../kernel/time/time.rs"]
mod time;
#[path = "../../kernel/trace/trace_syscalls.rs"]
mod trace;
#[path = "../../mm/fadvise.rs"]
mod fadvise;
#[path = "../../mm/madvise.rs"]
mod madvise;
#[path = "../../mm/mlock.rs"]
mod mlock;
#[path = "../../mm/mmap_syscalls.rs"]
mod mmap;
#[path = "../../mm/mprotect.rs"]
mod mprotect;
#[path = "../../mm/mremap.rs"]
mod mremap;
#[path = "../../mm/msync.rs"]
mod msync;
#[path = "../../mm/readahead.rs"]
mod readahead;
#[path = "../../mm/shmem.rs"]
mod shmem;
#[path = "../../net/socket.rs"]
mod socket;
#[path = "../../net/unix/af_unix.rs"]
mod af_unix;
#[path = "../../security/selinux/selinuxfs.rs"]
mod selinuxfs;

pub use af_unix::UnixSocketTable;
pub use elf_load::{
    load_dynamic_elf_user_image_with_backing, load_elf_user_image,
    load_elf_user_image_with_backing, run_elf_in_el0, DynamicLoadPlan, LoadedDynamicUserImage,
    LoadedUserImage, DEFAULT_EXE_LOAD_BIAS, DEFAULT_INTERP_LOAD_BIAS,
};
pub use exec::ExecArgs;
pub use ext4_file::{Ext4RoBackend, ReadOnlyFsBackend};
pub use fork::ParentState;
pub use namespace::init_vfs_mounts;
pub use pipe::PipeTable;
pub use selftest::{selftest_runtime_android, selftest_runtime_phase2, selftest_runtime_phase3};
pub use trace::{
    SyscallTraceEntry, SyscallTraceSummary, MAX_SYSCALL_TRACE, SYSCALL_TRACE_HEAD,
    SYSCALL_TRACE_TAIL,
};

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

const O_RDONLY: i32 = 0o0;
const O_APPEND: i32 = 0o2_000;
const O_CLOEXEC: i32 = 0o2_000_000;
const O_NONBLOCK: i32 = 0o4_000;
const FD_CLOEXEC: i32 = 1;
const AT_SYMLINK_NOFOLLOW: i32 = 0x100;
const S_IFIFO: u32 = 0o010_000;
const S_IFCHR: u32 = 0o020_000;
const S_IFREG: u32 = 0o100_000;
const S_IFSOCK: u32 = 0o140_000;

const F_GETFD: i32 = 1;
const F_SETFD: i32 = 2;
const F_GETFL: i32 = 3;
const F_SETFL: i32 = 4;
const F_DUPFD_CLOEXEC: i32 = 1030;

const POLLHUP: i16 = 0x0010;

const FIONREAD: u32 = 0x541b;
const FIONCLEX: u32 = 0x5450;
const FIOCLEX: u32 = 0x5451;
const FIONBIO: u32 = 0x5421;

const MAX_EVENTFDS: usize = 16;

// `termios` flags used by console `read` / `ppoll`.
const ICRNL: u32 = 0x0100;
const ICANON: u32 = 0x0002;
const ECHO: u32 = 0x0008;

// `rlimit` slots.
const RLIM_NLIMITS: usize = 16;
const RLIMIT_NOFILE_IDX: usize = RLIMIT_NOFILE as usize;
const RLIMIT_STACK_IDX: usize = RLIMIT_STACK as usize;

// `sigaltstack` flags.
const SS_DISABLE: i32 = 2;

// `lseek` whence values.
const SEEK_SET: i32 = 0;
const SEEK_CUR: i32 = 1;
const SEEK_END: i32 = 2;

const PR_SET_NAME: i32 = 15;
const PR_GET_NAME: i32 = 16;
const PR_GET_SECCOMP: i32 = 21;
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
/// Maximum number of stacked classic BPF seccomp filters per runtime.
pub const MAX_SECCOMP_FILTERS: usize = 8;
/// Maximum instructions per seccomp filter installed into the runtime.
pub const MAX_SECCOMP_INSNS: usize = 64;
/// Maximum number of concurrent `/dev/ashmem` instances per runtime.
pub const MAX_ASHMEM: usize = 8;
/// Maximum byte size permitted for an in-kernel ashmem backing buffer.
pub const MAX_ASHMEM_BACKING_SIZE: usize = 64 * 1024;
const SELINUX_FS_PREFIX: &str = "/sys/fs/selinux/";

// Socket constants (`AF_UNIX`, `AF_INET`, `AF_INET6`, `AF_NETLINK`).
const AF_UNIX: i32 = 1;
const AF_INET: i32 = 2;
const AF_INET6: i32 = 10;
const AF_NETLINK: i32 = 16;
const SOCK_STREAM: i32 = 1;
const SOCK_CLOEXEC: i32 = 0o2_000_000;
const POLLERR: i16 = 0x0008;

// `newfstatat` / `faccessat2` flags (Linux AArch64 ABI).
const AT_EMPTY_PATH: i32 = 0x1000;

// `rlimit` resource constants (Linux AArch64 ABI).
const RLIMIT_STACK: u32 = 3;
const RLIMIT_NOFILE: u32 = 7;
const DEFAULT_STACK_RLIMIT: u64 = 8 * 1024 * 1024;
const DEFAULT_NOFILE_RLIMIT: u64 = 1024;
const RLIM_INFINITY: u64 = u64::MAX;
const DEFAULT_CPU_COUNT: usize = 8;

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

/// Callback invoked when `brk`/`mmap` needs to map a newly allocated 4 KiB page
/// into the active user page table.
pub type MapPageFn = fn(va: usize, pa: usize, flags: PageFlags) -> Result<(), ()>;

type ExecveHookFn = fn(path: &str) -> Result<i32, Errno>;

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
    serial_shell: bool,
    cwd: String,
    zombies: Vec<(u64, i32)>,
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
            serial_shell: false,
            cwd: String::from("/"),
            zombies: Vec::new(),
            next_child_pid: 2,
            execve_hook: None,
            posix: Box::new(PosixState::new()),
        }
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

#[inline]
const fn align_up_u64(val: u64, align: u64) -> u64 {
    (val + align - 1) & !(align - 1)
}

fn net_to_errno(err: NetError) -> Errno {
    Errno::from_code(err.errno()).unwrap_or(Errno::EINVAL)
}
