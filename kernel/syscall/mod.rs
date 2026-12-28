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
use rusnux_linux_compat::dispatch::{write_default_utsname, SyscallHandler};
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::{
    ioc_nr, ioc_type, EpollEvent, FutexOp, MmapFlags, MmapProt, Stat as AbiStat, Timespec, UtsName,
};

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
mod memfd;
#[path = "../../fs/pipe.rs"]
mod pipe;
mod selftest;
mod uaccess;

pub use af_unix::UnixSocketTable;
pub use exec::{
    load_elf_user_image, load_elf_user_image_with_backing, run_elf_in_el0, LoadedUserImage,
};
use memfd::MemfdTable;
pub use pipe::PipeTable;
pub use selftest::selftest_runtime_android;

/// Maximum number of open file descriptors per process runtime.
pub const MAX_FDS: usize = 32;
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
const O_CLOEXEC: i32 = 0o2_000_000;
const O_NONBLOCK: i32 = 0o4_000;
const FD_CLOEXEC: i32 = 1;

// `fcntl` commands.
const F_DUPFD: i32 = 0;
const F_GETFD: i32 = 1;
const F_SETFD: i32 = 2;
const F_GETFL: i32 = 3;
const F_SETFL: i32 = 4;
const F_DUPFD_CLOEXEC: i32 = 1030;

// `lseek` whence values.
const SEEK_SET: i32 = 0;
const SEEK_CUR: i32 = 1;
const SEEK_END: i32 = 2;

// `prctl` options.
const PR_GET_DUMPABLE: i32 = 3;
const PR_SET_DUMPABLE: i32 = 4;
const PR_SET_NAME: i32 = 15;
const PR_GET_NAME: i32 = 16;
const PR_SET_NO_NEW_PRIVS: i32 = 38;
const PR_GET_NO_NEW_PRIVS: i32 = 39;
/// Android Bionic VMA naming extension (`PR_SET_VMA`).
const PR_SET_VMA: i32 = 0x5356_4d41;

// Socket constants (`AF_UNIX` / `SOCK_STREAM`).
const AF_UNIX: i32 = 1;
const SOCK_STREAM: i32 = 1;
const SOCK_TYPE_MASK: i32 = 0xf;
const SOCK_NONBLOCK: i32 = 0o4_000;
const SOCK_CLOEXEC: i32 = 0o2_000_000;

// `SYS_FTRUNCATE` on AArch64 (routed via `sys_unhandled` so `kernel/compat` stays untouched).
const SYS_FTRUNCATE_NR: usize = 46;

/// Maximum number of concurrent pipes in [`PipeTable`].
pub const MAX_PIPES: usize = 8;
/// Ring buffer capacity in bytes for each pipe.
pub const PIPE_BUF_CAP: usize = 256;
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

const BINDER_IOC_MAGIC: u8 = b'b';
const BINDER_VERSION_NR: u8 = 9;
const BINDER_PROTOCOL_VERSION: i32 = 8;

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
    /// Total number of syscalls observed via `on_syscall_enter`.
    pub syscall_count: u64,
    comm: [u8; 16],
    dumpable: usize,
    no_new_privs: bool,
    fds: Vec<Option<FdEntry>>,
    pipes: PipeTable,
    memfds: MemfdTable,
    unix_socks: UnixSocketTable,
    futex_waiters: [FutexWaiter; MAX_FUTEX_WAITERS],
    map_page_cb: Option<MapPageFn>,
    fallback_pool: UserPagePool,
    next_child_pid: u64,
    execve_hook: Option<ExecveHookFn>,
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
            syscall_count: 0,
            comm,
            dumpable: 1,
            no_new_privs: false,
            fds,
            pipes: PipeTable::new(),
            memfds: MemfdTable::new(),
            unix_socks: UnixSocketTable::new(),
            futex_waiters: [FutexWaiter::empty(); MAX_FUTEX_WAITERS],
            map_page_cb: None,
            fallback_pool: UserPagePool::empty(),
            next_child_pid: 2,
            execve_hook: None,
        }
    }

    /// Attaches a mounted [`Vfs`] (see [`init_vfs_mounts`]).
    pub fn attach_vfs(&mut self, vfs: Vfs) {
        self.vfs = Some(vfs);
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
            other => other.clone(),
        }
    }

    fn drop_fd_kind(&mut self, kind: FdKind) {
        match kind {
            FdKind::PipeRead { id } => self.pipes.close_reader(id),
            FdKind::PipeWrite { id } => self.pipes.close_writer(id),
            FdKind::Memfd { id, .. } => self.memfds.close(id),
            FdKind::UnixSock { id } => self.unix_socks.close(id),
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

    /// Resizes a `memfd`-backed file descriptor (mirrors Linux `ftruncate`).
    pub fn ftruncate_fd(&mut self, fd: i32, length: usize) -> Result<usize, Errno> {
        let Some(Some(entry)) = self.fds.get(fd as usize) else {
            return Err(Errno::EBADF);
        };
        match entry.kind {
            FdKind::Memfd { id, .. } => {
                self.memfds.truncate(id, length)?;
                Ok(0)
            }
            _ => Err(Errno::EINVAL),
        }
    }

    fn alloc_backing_page(&mut self) -> Option<usize> {
        if let Some(pa) = self.fallback_pool.alloc_zeroed_page() {
            return Some(pa);
        }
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
    }
}
