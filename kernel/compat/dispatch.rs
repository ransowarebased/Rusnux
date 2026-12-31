//! Decode syscall arguments from the selected UAPI and return Linux ABI results.

use crate::syscall_nr::*;
use rusnux_arch::abi::{fcntl, CLONE_BACKWARDS, HAS_LEGACY_SYSCALLS};
pub use rusnux_linux::syscalls::*;
use rusnux_uapi::asm_x86::unistd_64 as legacy;
use rusnux_uapi::errno::Errno;

/// Dispatch a syscall after the architecture has extracted its number and arguments.
///
/// Always returns a Linux-ABI `isize` (`>= 0` on success, `-errno` on error).
pub fn dispatch_syscall<H: SyscallHandler + ?Sized>(
    handler: &mut H,
    nr: usize,
    args: [usize; 6],
) -> isize {
    let event = SyscallTraceEvent {
        nr,
        name: syscall_name(nr),
        args,
        ret: None,
    };
    match handler.on_syscall_enter(event) {
        Some(ret) => ret,
        None => invoke_syscall(handler, nr, args),
    }
}

/// Run the handler for a syscall that already passed `on_syscall_enter`.
///
/// Only [`dispatch_syscall`] and entry code that ran the hook itself may call
/// this: it does not apply `seccomp`.
pub fn invoke_syscall<H: SyscallHandler + ?Sized>(
    handler: &mut H,
    nr: usize,
    args: [usize; 6],
) -> isize {
    let res = match nr {
        SYS_SETXATTR => {
            handler.sys_setxattr(args[0], args[1], args[2], args[3], args[4] as i32, true)
        }
        SYS_LSETXATTR => {
            handler.sys_setxattr(args[0], args[1], args[2], args[3], args[4] as i32, false)
        }
        SYS_FSETXATTR => {
            handler.sys_fsetxattr(args[0] as i32, args[1], args[2], args[3], args[4] as i32)
        }
        SYS_GETXATTR => handler.sys_getxattr(args[0], args[1], args[2], args[3], true),
        SYS_LGETXATTR => handler.sys_getxattr(args[0], args[1], args[2], args[3], false),
        SYS_FGETXATTR => handler.sys_fgetxattr(args[0] as i32, args[1], args[2], args[3]),
        SYS_LISTXATTR => handler.sys_listxattr(args[0], args[1], args[2], true),
        SYS_LLISTXATTR => handler.sys_listxattr(args[0], args[1], args[2], false),
        SYS_FLISTXATTR => handler.sys_flistxattr(args[0] as i32, args[1], args[2]),
        SYS_REMOVEXATTR => handler.sys_removexattr(args[0], args[1], true),
        SYS_LREMOVEXATTR => handler.sys_removexattr(args[0], args[1], false),
        SYS_FREMOVEXATTR => handler.sys_fremovexattr(args[0] as i32, args[1]),
        SYS_GETCWD => handler.sys_getcwd(args[0], args[1]),
        SYS_IOPRIO_SET => handler.sys_ioprio_set(args[0] as i32, args[1] as i32, args[2] as i32),
        SYS_IOPRIO_GET => handler.sys_ioprio_get(args[0] as i32, args[1] as i32),
        SYS_SYSLOG => handler.sys_syslog(args[0] as i32, args[1], args[2] as i32),
        SYS_ADJTIMEX => handler.sys_adjtimex(args[0]),
        SYS_FLOCK => handler.sys_flock(args[0] as i32, args[1] as i32),
        SYS_MKNODAT => handler.sys_mknodat(args[0] as i32, args[1], args[2] as u32, args[3] as u64),
        SYS_LINKAT => handler.sys_linkat(
            args[0] as i32,
            args[1],
            args[2] as i32,
            args[3],
            args[4] as i32,
        ),
        SYS_TRUNCATE => handler.sys_truncate(args[0], args[1] as isize),
        SYS_FTRUNCATE => handler.sys_ftruncate(args[0] as i32, args[1] as isize),
        SYS_FALLOCATE => handler.sys_fallocate(
            args[0] as i32,
            args[1] as i32,
            args[2] as isize,
            args[3] as isize,
        ),
        SYS_FCHDIR => handler.sys_fchdir(args[0] as i32),
        SYS_CHROOT => handler.sys_chroot(args[0]),
        SYS_PREADV => {
            handler.sys_preadv(args[0] as i32, args[1], args[2] as i32, args[3] as isize, 0)
        }
        SYS_PWRITEV => {
            handler.sys_pwritev(args[0] as i32, args[1], args[2] as i32, args[3] as isize, 0)
        }
        SYS_PREADV2 => handler.sys_preadv(
            args[0] as i32,
            args[1],
            args[2] as i32,
            args[3] as isize,
            args[5] as i32,
        ),
        SYS_PWRITEV2 => handler.sys_pwritev(
            args[0] as i32,
            args[1],
            args[2] as i32,
            args[3] as isize,
            args[5] as i32,
        ),
        SYS_SENDFILE => handler.sys_sendfile(args[0] as i32, args[1] as i32, args[2], args[3]),
        SYS_PSELECT6 => {
            handler.sys_pselect6(args[0] as i32, args[1], args[2], args[3], args[4], args[5])
        }
        SYS_COPY_FILE_RANGE => handler.sys_copy_file_range(
            args[0] as i32,
            args[1],
            args[2] as i32,
            args[3],
            args[4],
            args[5] as u32,
        ),
        SYS_STATX => handler.sys_statx(
            args[0] as i32,
            args[1],
            args[2] as i32,
            args[3] as u32,
            args[4],
        ),
        SYS_SYNC => handler.sys_sync(),
        SYS_FSYNC => handler.sys_fsync(args[0] as i32),
        SYS_FDATASYNC => handler.sys_fdatasync(args[0] as i32),
        SYS_SYNCFS => handler.sys_syncfs(args[0] as i32),
        SYS_UTIMENSAT => handler.sys_utimensat(args[0] as i32, args[1], args[2], args[3] as i32),
        SYS_PERSONALITY => handler.sys_personality(args[0] as u64),
        SYS_GETITIMER => handler.sys_getitimer(args[0] as i32, args[1]),
        SYS_SETITIMER => handler.sys_setitimer(args[0] as i32, args[1], args[2]),
        SYS_CLOCK_SETTIME => handler.sys_clock_settime(args[0] as i32, args[1]),
        SYS_CLOCK_NANOSLEEP => {
            handler.sys_clock_nanosleep(args[0] as i32, args[1] as i32, args[2], args[3])
        }
        SYS_TKILL => handler.sys_tkill(args[0] as i32, args[1] as i32),
        SYS_RT_SIGSUSPEND => handler.sys_rt_sigsuspend(args[0], args[1]),
        SYS_RT_SIGPENDING => handler.sys_rt_sigpending(args[0], args[1]),
        SYS_RT_SIGTIMEDWAIT => handler.sys_rt_sigtimedwait(args[0], args[1], args[2], args[3]),
        SYS_SETPRIORITY => handler.sys_setpriority(args[0] as i32, args[1] as i32, args[2] as i32),
        SYS_GETPRIORITY => handler.sys_getpriority(args[0] as i32, args[1] as i32),
        SYS_SETREGID => handler.sys_setregid(args[0] as u32, args[1] as u32),
        SYS_SETREUID => handler.sys_setreuid(args[0] as u32, args[1] as u32),
        SYS_SETRESUID => handler.sys_setresuid(args[0] as u32, args[1] as u32, args[2] as u32),
        SYS_GETRESUID => handler.sys_getresuid(args[0], args[1], args[2]),
        SYS_SETRESGID => handler.sys_setresgid(args[0] as u32, args[1] as u32, args[2] as u32),
        SYS_GETRESGID => handler.sys_getresgid(args[0], args[1], args[2]),
        SYS_SETFSUID => handler.sys_setfsuid(args[0] as u32),
        SYS_SETFSGID => handler.sys_setfsgid(args[0] as u32),
        SYS_TIMES => handler.sys_times(args[0]),
        SYS_SETPGID => handler.sys_setpgid(args[0] as i32, args[1] as i32),
        SYS_GETPGID => handler.sys_getpgid(args[0] as i32),
        SYS_GETSID => handler.sys_getsid(args[0] as i32),
        SYS_SETSID => handler.sys_setsid(),
        SYS_GETGROUPS => handler.sys_getgroups(args[0] as i32, args[1]),
        SYS_SETGROUPS => handler.sys_setgroups(args[0] as i32, args[1]),
        SYS_SETHOSTNAME => handler.sys_sethostname(args[0], args[1]),
        SYS_SETDOMAINNAME => handler.sys_setdomainname(args[0], args[1]),
        SYS_GETRUSAGE => handler.sys_getrusage(args[0] as i32, args[1]),
        SYS_UMASK => handler.sys_umask(args[0] as u32),
        SYS_GETCPU => handler.sys_getcpu(args[0], args[1], args[2]),
        SYS_READAHEAD => handler.sys_readahead(args[0] as i32, args[1] as isize, args[2]),
        SYS_MREMAP => handler.sys_mremap(args[0], args[1], args[2], args[3] as u32, args[4]),
        SYS_FADVISE64 => handler.sys_fadvise64(
            args[0] as i32,
            args[1] as isize,
            args[2] as isize,
            args[3] as i32,
        ),
        SYS_MSYNC => handler.sys_msync(args[0], args[1], args[2] as i32),
        SYS_MLOCK => handler.sys_mlock(args[0], args[1]),
        SYS_MUNLOCK => handler.sys_munlock(args[0], args[1]),
        SYS_MLOCKALL => handler.sys_mlockall(args[0] as i32),
        SYS_MUNLOCKALL => handler.sys_munlockall(),
        SYS_CLOSE_RANGE => handler.sys_close_range(args[0] as u32, args[1] as u32, args[2] as u32),
        SYS_EVENTFD2 => handler.sys_eventfd2(args[0] as u32, args[1] as i32),
        SYS_EPOLL_CREATE1 => handler.sys_epoll_create1(args[0] as i32),
        SYS_EPOLL_CTL => {
            handler.sys_epoll_ctl(args[0] as i32, args[1] as i32, args[2] as i32, args[3])
        }
        SYS_EPOLL_PWAIT => handler.sys_epoll_pwait(
            args[0] as i32,
            args[1],
            args[2] as i32,
            args[3] as i32,
            args[4],
            args[5],
        ),
        SYS_DUP => handler.sys_dup(args[0] as i32),
        SYS_DUP3 => handler.sys_dup3(args[0] as i32, args[1] as i32, args[2] as i32),
        SYS_FCNTL => handler.sys_fcntl(args[0] as i32, args[1] as i32, args[2]),
        SYS_INOTIFY_INIT1 => handler.sys_inotify_init1(args[0] as i32),
        SYS_INOTIFY_ADD_WATCH => {
            handler.sys_inotify_add_watch(args[0] as i32, args[1], args[2] as u32)
        }
        SYS_INOTIFY_RM_WATCH => handler.sys_inotify_rm_watch(args[0] as i32, args[1] as i32),
        SYS_IOCTL => handler.sys_ioctl(args[0] as i32, args[1] as u32, args[2]),
        SYS_MKDIRAT => handler.sys_mkdirat(args[0] as i32, args[1], args[2] as u32),
        SYS_UNLINKAT => handler.sys_unlinkat(args[0] as i32, args[1], args[2] as i32),
        SYS_SYMLINKAT => handler.sys_symlinkat(args[0], args[1] as i32, args[2]),
        SYS_RENAMEAT => handler.sys_renameat2(args[0] as i32, args[1], args[2] as i32, args[3], 0),
        SYS_RENAMEAT2 => handler.sys_renameat2(
            args[0] as i32,
            args[1],
            args[2] as i32,
            args[3],
            args[4] as u32,
        ),
        SYS_UMOUNT2 => handler.sys_umount2(args[0], args[1] as i32),
        SYS_MOUNT => handler.sys_mount(args[0], args[1], args[2], args[3], args[4]),
        SYS_STATFS => handler.sys_statfs(args[0], args[1]),
        SYS_FSTATFS => handler.sys_fstatfs(args[0] as i32, args[1]),
        SYS_FACCESSAT => handler.sys_faccessat(args[0] as i32, args[1], args[2] as i32, 0),
        SYS_FACCESSAT2 => {
            handler.sys_faccessat(args[0] as i32, args[1], args[2] as i32, args[3] as i32)
        }
        SYS_CHDIR => handler.sys_chdir(args[0]),
        SYS_FCHMOD => handler.sys_fchmod(args[0] as i32, args[1] as u32),
        SYS_FCHMODAT => handler.sys_fchmodat(args[0] as i32, args[1], args[2] as u32),
        SYS_FCHMODAT2 => {
            handler.sys_fchmodat2(args[0] as i32, args[1], args[2] as u32, args[3] as i32)
        }
        SYS_FCHOWNAT => handler.sys_fchownat(
            args[0] as i32,
            args[1],
            args[2] as u32,
            args[3] as u32,
            args[4] as i32,
        ),
        SYS_FCHOWN => handler.sys_fchown(args[0] as i32, args[1] as u32, args[2] as u32),
        SYS_OPENAT => handler.sys_openat(args[0] as i32, args[1], args[2] as i32, args[3] as u32),
        SYS_CLOSE => handler.sys_close(args[0] as i32),
        SYS_PIPE2 => handler.sys_pipe2(args[0], args[1] as i32),
        SYS_GETDENTS64 => handler.sys_getdents64(args[0] as i32, args[1], args[2]),
        SYS_LSEEK => handler.sys_lseek(args[0] as i32, args[1] as isize, args[2] as i32),
        SYS_READ => handler.sys_read(args[0] as i32, args[1], args[2]),
        SYS_WRITE => handler.sys_write(args[0] as i32, args[1], args[2]),
        SYS_READV => handler.sys_readv(args[0] as i32, args[1], args[2] as i32),
        SYS_WRITEV => handler.sys_writev(args[0] as i32, args[1], args[2] as i32),
        SYS_PREAD64 => handler.sys_pread64(args[0] as i32, args[1], args[2], args[3] as isize),
        SYS_PWRITE64 => handler.sys_pwrite64(args[0] as i32, args[1], args[2], args[3] as isize),
        SYS_PPOLL => handler.sys_ppoll(args[0], args[1], args[2], args[3], args[4]),
        SYS_SIGNALFD4 => handler.sys_signalfd4(args[0] as i32, args[1], args[2], args[3] as i32),
        SYS_READLINKAT => handler.sys_readlinkat(args[0] as i32, args[1], args[2], args[3]),
        SYS_NEWFSTATAT => handler.sys_newfstatat(args[0] as i32, args[1], args[2], args[3] as i32),
        SYS_FSTAT => handler.sys_fstat(args[0] as i32, args[1]),
        SYS_TIMERFD_CREATE => handler.sys_timerfd_create(args[0] as i32, args[1] as i32),
        SYS_TIMERFD_SETTIME => {
            handler.sys_timerfd_settime(args[0] as i32, args[1] as i32, args[2], args[3])
        }
        SYS_TIMERFD_GETTIME => handler.sys_timerfd_gettime(args[0] as i32, args[1]),
        SYS_MEMFD_CREATE => handler.sys_memfd_create(args[0], args[1] as u32),
        SYS_CAPGET => handler.sys_capget(args[0], args[1]),
        SYS_CAPSET => handler.sys_capset(args[0], args[1]),
        SYS_EXIT => handler.sys_exit(args[0] as i32),
        SYS_EXIT_GROUP => handler.sys_exit_group(args[0] as i32),
        SYS_SET_TID_ADDRESS => handler.sys_set_tid_address(args[0]),
        SYS_FUTEX => handler.sys_futex(
            args[0],
            args[1] as u32,
            args[2] as u32,
            args[3],
            args[4],
            args[5] as u32,
        ),
        SYS_SET_ROBUST_LIST => handler.sys_set_robust_list(args[0], args[1]),
        SYS_GET_ROBUST_LIST => handler.sys_get_robust_list(args[0] as i32, args[1], args[2]),
        SYS_NANOSLEEP => handler.sys_nanosleep(args[0], args[1]),
        SYS_CLOCK_GETTIME => handler.sys_clock_gettime(args[0] as i32, args[1]),
        SYS_CLOCK_GETRES => handler.sys_clock_getres(args[0] as i32, args[1]),
        SYS_GETTIMEOFDAY => handler.sys_gettimeofday(args[0], args[1]),
        SYS_SCHED_SETPARAM => handler.sys_sched_setparam(args[0] as i32, args[1]),
        SYS_SCHED_SETSCHEDULER => {
            handler.sys_sched_setscheduler(args[0] as i32, args[1] as i32, args[2])
        }
        SYS_SCHED_GETSCHEDULER => handler.sys_sched_getscheduler(args[0] as i32),
        SYS_SCHED_GETPARAM => handler.sys_sched_getparam(args[0] as i32, args[1]),
        SYS_SCHED_SETAFFINITY => handler.sys_sched_setaffinity(args[0] as i32, args[1], args[2]),
        SYS_SCHED_GETAFFINITY => handler.sys_sched_getaffinity(args[0] as i32, args[1], args[2]),
        SYS_SCHED_YIELD => handler.sys_sched_yield(),
        SYS_SCHED_GET_PRIORITY_MAX => handler.sys_sched_get_priority_max(args[0] as i32),
        SYS_SCHED_GET_PRIORITY_MIN => handler.sys_sched_get_priority_min(args[0] as i32),
        SYS_SCHED_RR_GET_INTERVAL => handler.sys_sched_rr_get_interval(args[0] as i32, args[1]),
        SYS_KILL => handler.sys_kill(args[0] as i32, args[1] as i32),
        SYS_TGKILL => handler.sys_tgkill(args[0] as i32, args[1] as i32, args[2] as i32),
        SYS_SIGALTSTACK => handler.sys_sigaltstack(args[0], args[1]),
        SYS_RT_SIGACTION => handler.sys_rt_sigaction(args[0] as i32, args[1], args[2], args[3]),
        SYS_RT_SIGPROCMASK => handler.sys_rt_sigprocmask(args[0] as i32, args[1], args[2], args[3]),
        SYS_RT_SIGRETURN => handler.sys_rt_sigreturn(),
        SYS_REBOOT => handler.sys_reboot(args[0] as u32, args[1] as u32, args[2] as u32, args[3]),
        SYS_SETGID => handler.sys_setgid(args[0] as u32),
        SYS_SETUID => handler.sys_setuid(args[0] as u32),
        SYS_UNAME => handler.sys_uname(args[0]),
        SYS_GETRLIMIT => handler.sys_getrlimit(args[0] as u32, args[1]),
        SYS_SETRLIMIT => handler.sys_setrlimit(args[0] as u32, args[1]),
        SYS_PRCTL => handler.sys_prctl(args[0] as i32, args[1], args[2], args[3], args[4]),
        SYS_GETPID => handler.sys_getpid(),
        SYS_GETPPID => handler.sys_getppid(),
        SYS_GETUID => handler.sys_getuid(),
        SYS_GETEUID => handler.sys_geteuid(),
        SYS_GETGID => handler.sys_getgid(),
        SYS_GETEGID => handler.sys_getegid(),
        SYS_GETTID => handler.sys_gettid(),
        SYS_SYSINFO => handler.sys_sysinfo(args[0]),
        SYS_CLONE => {
            let (tls, ctid) = if CLONE_BACKWARDS {
                (args[3], args[4])
            } else {
                (args[4], args[3])
            };
            handler.sys_clone(args[0], args[1], args[2], tls, ctid)
        }
        SYS_CLONE3 => handler.sys_clone3(args[0], args[1]),
        SYS_EXECVE => handler.sys_execve(args[0], args[1], args[2]),
        SYS_WAIT4 => handler.sys_wait4(args[0] as i32, args[1], args[2] as i32, args[3]),
        SYS_PRLIMIT64 => handler.sys_prlimit64(args[0] as i32, args[1] as u32, args[2], args[3]),
        SYS_SECCOMP => handler.sys_seccomp(args[0] as u32, args[1] as u32, args[2]),
        SYS_GETRANDOM => handler.sys_getrandom(args[0], args[1], args[2] as u32),
        SYS_BPF => handler.sys_bpf(args[0] as i32, args[1], args[2] as u32),
        SYS_UNSHARE => handler.sys_unshare(args[0]),
        SYS_SETNS => handler.sys_setns(args[0] as i32, args[1] as i32),
        SYS_RSEQ => handler.sys_rseq(args[0], args[1] as u32, args[2] as i32, args[3] as u32),
        SYS_BRK => handler.sys_brk(args[0]),
        SYS_MMAP => handler.sys_mmap(
            args[0],
            args[1],
            args[2] as u32,
            args[3] as u32,
            args[4] as i32,
            args[5],
        ),
        SYS_MUNMAP => handler.sys_munmap(args[0], args[1]),
        SYS_MPROTECT => handler.sys_mprotect(args[0], args[1], args[2] as u32),
        SYS_MADVISE => handler.sys_madvise(args[0], args[1], args[2] as i32),
        SYS_SOCKET => handler.sys_socket(args[0] as i32, args[1] as i32, args[2] as i32),
        SYS_SOCKETPAIR => {
            handler.sys_socketpair(args[0] as i32, args[1] as i32, args[2] as i32, args[3])
        }
        SYS_BIND => handler.sys_bind(args[0] as i32, args[1], args[2] as u32),
        SYS_LISTEN => handler.sys_listen(args[0] as i32, args[1] as i32),
        SYS_ACCEPT => handler.sys_accept4(args[0] as i32, args[1], args[2], 0),
        SYS_ACCEPT4 => handler.sys_accept4(args[0] as i32, args[1], args[2], args[3] as i32),
        SYS_CONNECT => handler.sys_connect(args[0] as i32, args[1], args[2] as u32),
        SYS_GETSOCKNAME => handler.sys_getsockname(args[0] as i32, args[1], args[2]),
        SYS_GETPEERNAME => handler.sys_getpeername(args[0] as i32, args[1], args[2]),
        SYS_SENDTO => handler.sys_sendto(
            args[0] as i32,
            args[1],
            args[2],
            args[3] as i32,
            args[4],
            args[5] as u32,
        ),
        SYS_RECVFROM => handler.sys_recvfrom(
            args[0] as i32,
            args[1],
            args[2],
            args[3] as i32,
            args[4],
            args[5],
        ),
        SYS_SETSOCKOPT => handler.sys_setsockopt(
            args[0] as i32,
            args[1] as i32,
            args[2] as i32,
            args[3],
            args[4] as u32,
        ),
        SYS_GETSOCKOPT => handler.sys_getsockopt(
            args[0] as i32,
            args[1] as i32,
            args[2] as i32,
            args[3],
            args[4],
        ),
        SYS_SHUTDOWN => handler.sys_shutdown(args[0] as i32, args[1] as i32),
        SYS_SENDMSG => handler.sys_sendmsg(args[0] as i32, args[1], args[2] as i32),
        SYS_RECVMSG => handler.sys_recvmsg(args[0] as i32, args[1], args[2] as i32),
        _ if HAS_LEGACY_SYSCALLS => invoke_legacy(handler, nr, args),
        _ => handler.sys_unhandled(nr, args),
    };

    let ret = match res {
        Ok(val) => val as isize,
        Err(err) => err.as_isize(),
    };

    handler.on_syscall_exit(SyscallTraceEvent {
        nr,
        name: syscall_name(nr),
        args,
        ret: Some(ret),
    });

    ret
}

/// Calls that only the x86-64 table has. Linux forwards most of them to the
/// call that replaced them.
fn invoke_legacy<H: SyscallHandler + ?Sized>(
    handler: &mut H,
    nr: usize,
    args: [usize; 6],
) -> Result<usize, Errno> {
    use fcntl::{AT_FDCWD, AT_REMOVEDIR, AT_SYMLINK_NOFOLLOW, O_CREAT, O_TRUNC, O_WRONLY};

    match nr {
        legacy::SYS_OPEN => handler.sys_openat(AT_FDCWD, args[0], args[1] as i32, args[2] as u32),
        legacy::SYS_CREAT => handler.sys_openat(
            AT_FDCWD,
            args[0],
            O_CREAT | O_WRONLY | O_TRUNC,
            args[1] as u32,
        ),
        legacy::SYS_STAT => handler.sys_newfstatat(AT_FDCWD, args[0], args[1], 0),
        legacy::SYS_LSTAT => {
            handler.sys_newfstatat(AT_FDCWD, args[0], args[1], AT_SYMLINK_NOFOLLOW)
        }
        legacy::SYS_ACCESS => handler.sys_faccessat(AT_FDCWD, args[0], args[1] as i32, 0),
        legacy::SYS_PIPE => handler.sys_pipe2(args[0], 0),
        legacy::SYS_DUP2 => handler.sys_dup2(args[0] as i32, args[1] as i32),
        legacy::SYS_POLL => handler.sys_poll(args[0], args[1] as u32 as usize, args[2] as i32),
        legacy::SYS_MKDIR => handler.sys_mkdirat(AT_FDCWD, args[0], args[1] as u32),
        legacy::SYS_RMDIR => handler.sys_unlinkat(AT_FDCWD, args[0], AT_REMOVEDIR),
        legacy::SYS_UNLINK => handler.sys_unlinkat(AT_FDCWD, args[0], 0),
        legacy::SYS_RENAME => handler.sys_renameat2(AT_FDCWD, args[0], AT_FDCWD, args[1], 0),
        legacy::SYS_LINK => handler.sys_linkat(AT_FDCWD, args[0], AT_FDCWD, args[1], 0),
        legacy::SYS_SYMLINK => handler.sys_symlinkat(args[0], AT_FDCWD, args[1]),
        legacy::SYS_READLINK => handler.sys_readlinkat(AT_FDCWD, args[0], args[1], args[2]),
        legacy::SYS_CHMOD => handler.sys_fchmodat(AT_FDCWD, args[0], args[1] as u32),
        legacy::SYS_CHOWN => {
            handler.sys_fchownat(AT_FDCWD, args[0], args[1] as u32, args[2] as u32, 0)
        }
        legacy::SYS_LCHOWN => handler.sys_fchownat(
            AT_FDCWD,
            args[0],
            args[1] as u32,
            args[2] as u32,
            AT_SYMLINK_NOFOLLOW,
        ),
        legacy::SYS_EPOLL_CREATE if (args[0] as i32) <= 0 => Err(Errno::EINVAL),
        legacy::SYS_EPOLL_CREATE => handler.sys_epoll_create1(0),
        legacy::SYS_EVENTFD => handler.sys_eventfd2(args[0] as u32, 0),
        legacy::SYS_INOTIFY_INIT => handler.sys_inotify_init1(0),
        legacy::SYS_GETPGRP => handler.sys_getpgid(0),
        legacy::SYS_FORK => handler.sys_fork(),
        legacy::SYS_VFORK => handler.sys_vfork(),
        legacy::SYS_ARCH_PRCTL => handler.sys_arch_prctl(args[0], args[1]),
        _ => handler.sys_unhandled(nr, args),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate alloc;
    use alloc::{vec, vec::Vec};
    use rusnux_uapi::asm_generic::fcntl::{
        AT_FDCWD, AT_REMOVEDIR, AT_SYMLINK_NOFOLLOW, O_CREAT, O_TRUNC, O_WRONLY,
    };

    /// Records the handler a syscall reached and its arguments.
    #[derive(Default)]
    struct Spy {
        call: (&'static str, Vec<usize>),
    }

    macro_rules! spy {
        ($($name:ident($($arg:ident: $ty:ty),*);)*) => {
            impl SyscallHandler for Spy {
                $(fn $name(&mut self, $($arg: $ty),*) -> Result<usize, Errno> {
                    self.call = (stringify!($name), vec![$($arg as usize),*]);
                    Ok(0)
                })*

                fn sys_unhandled(&mut self, nr: usize, _: [usize; 6]) -> Result<usize, Errno> {
                    self.call = ("sys_unhandled", vec![nr]);
                    Err(Errno::ENOSYS)
                }
            }
        };
    }

    spy! {
        sys_openat(dirfd: i32, path: usize, flags: i32, mode: u32);
        sys_newfstatat(dirfd: i32, path: usize, buf: usize, flags: i32);
        sys_faccessat(dirfd: i32, path: usize, mode: i32, flags: i32);
        sys_pipe2(fds: usize, flags: i32);
        sys_dup2(old: i32, new: i32);
        sys_poll(fds: usize, nfds: usize, timeout: i32);
        sys_mkdirat(dirfd: i32, path: usize, mode: u32);
        sys_unlinkat(dirfd: i32, path: usize, flags: i32);
        sys_renameat2(old_dirfd: i32, old: usize, new_dirfd: i32, new: usize, flags: u32);
        sys_linkat(old_dirfd: i32, old: usize, new_dirfd: i32, new: usize, flags: i32);
        sys_symlinkat(target: usize, dirfd: i32, link: usize);
        sys_readlinkat(dirfd: i32, path: usize, buf: usize, size: usize);
        sys_fchmodat(dirfd: i32, path: usize, mode: u32);
        sys_fchmodat2(dirfd: i32, path: usize, mode: u32, flags: i32);
        sys_fchownat(dirfd: i32, path: usize, owner: u32, group: u32, flags: i32);
        sys_epoll_create1(flags: i32);
        sys_eventfd2(initval: u32, flags: i32);
        sys_inotify_init1(flags: i32);
        sys_getpgid(pid: i32);
        sys_fork();
        sys_vfork();
        sys_arch_prctl(option: usize, arg: usize);
    }

    #[test]
    fn legacy_calls_reach_their_replacements() {
        let cwd = AT_FDCWD as usize;
        let nofollow = AT_SYMLINK_NOFOLLOW as usize;
        let creat = (O_CREAT | O_WRONLY | O_TRUNC) as usize;
        // Number, the first three arguments, handler and what it got.
        let cases: &[(usize, [usize; 3], &str, &[usize])] = &[
            (legacy::SYS_OPEN, [1, 2, 3], "sys_openat", &[cwd, 1, 2, 3]),
            (
                legacy::SYS_CREAT,
                [1, 2, 0],
                "sys_openat",
                &[cwd, 1, creat, 2],
            ),
            (
                legacy::SYS_STAT,
                [1, 2, 0],
                "sys_newfstatat",
                &[cwd, 1, 2, 0],
            ),
            (
                legacy::SYS_LSTAT,
                [1, 2, 0],
                "sys_newfstatat",
                &[cwd, 1, 2, nofollow],
            ),
            (
                legacy::SYS_ACCESS,
                [1, 4, 0],
                "sys_faccessat",
                &[cwd, 1, 4, 0],
            ),
            (legacy::SYS_PIPE, [1, 0, 0], "sys_pipe2", &[1, 0]),
            (legacy::SYS_DUP2, [3, 3, 0], "sys_dup2", &[3, 3]),
            (legacy::SYS_POLL, [1, 2, 100], "sys_poll", &[1, 2, 100]),
            (legacy::SYS_MKDIR, [1, 2, 0], "sys_mkdirat", &[cwd, 1, 2]),
            (
                legacy::SYS_RMDIR,
                [1, 0, 0],
                "sys_unlinkat",
                &[cwd, 1, AT_REMOVEDIR as usize],
            ),
            (legacy::SYS_UNLINK, [1, 0, 0], "sys_unlinkat", &[cwd, 1, 0]),
            (
                legacy::SYS_RENAME,
                [1, 2, 0],
                "sys_renameat2",
                &[cwd, 1, cwd, 2, 0],
            ),
            (
                legacy::SYS_LINK,
                [1, 2, 0],
                "sys_linkat",
                &[cwd, 1, cwd, 2, 0],
            ),
            (
                legacy::SYS_SYMLINK,
                [1, 2, 0],
                "sys_symlinkat",
                &[1, cwd, 2],
            ),
            (
                legacy::SYS_READLINK,
                [1, 2, 3],
                "sys_readlinkat",
                &[cwd, 1, 2, 3],
            ),
            (legacy::SYS_CHMOD, [1, 2, 0], "sys_fchmodat", &[cwd, 1, 2]),
            (
                legacy::SYS_CHOWN,
                [1, 2, 3],
                "sys_fchownat",
                &[cwd, 1, 2, 3, 0],
            ),
            (
                legacy::SYS_LCHOWN,
                [1, 2, 3],
                "sys_fchownat",
                &[cwd, 1, 2, 3, nofollow],
            ),
            (
                legacy::SYS_EPOLL_CREATE,
                [8, 0, 0],
                "sys_epoll_create1",
                &[0],
            ),
            (legacy::SYS_EVENTFD, [7, 0, 0], "sys_eventfd2", &[7, 0]),
            (
                legacy::SYS_INOTIFY_INIT,
                [0, 0, 0],
                "sys_inotify_init1",
                &[0],
            ),
            (legacy::SYS_GETPGRP, [0, 0, 0], "sys_getpgid", &[0]),
            (legacy::SYS_FORK, [0, 0, 0], "sys_fork", &[]),
            (legacy::SYS_VFORK, [0, 0, 0], "sys_vfork", &[]),
            (legacy::SYS_ARCH_PRCTL, [1, 2, 0], "sys_arch_prctl", &[1, 2]),
        ];
        for &(nr, [a, b, c], name, args) in cases {
            let mut spy = Spy::default();
            assert_eq!(
                invoke_legacy(&mut spy, nr, [a, b, c, 0, 0, 0]),
                Ok(0),
                "{name}"
            );
            assert_eq!(spy.call, (name, args.to_vec()), "call {nr}");
        }
    }

    #[test]
    fn bad_and_unknown_legacy_calls() {
        let mut spy = Spy::default();
        for size in [0, -1i32 as usize] {
            let args = [size, 0, 0, 0, 0, 0];
            assert_eq!(
                invoke_legacy(&mut spy, legacy::SYS_EPOLL_CREATE, args),
                Err(Errno::EINVAL)
            );
        }
        assert_eq!(spy.call.0, "");
        assert_eq!(invoke_legacy(&mut spy, 9999, [0; 6]), Err(Errno::ENOSYS));
        assert_eq!(spy.call, ("sys_unhandled", vec![9999]));
    }

    #[test]
    fn fchmodat2_takes_flags() {
        let mut spy = Spy::default();
        assert_eq!(
            invoke_syscall(&mut spy, SYS_FCHMODAT2, [7, 1, 2, 0x100, 0, 0]),
            0
        );
        assert_eq!(spy.call, ("sys_fchmodat2", vec![7, 1, 2, 0x100]));
    }
}
