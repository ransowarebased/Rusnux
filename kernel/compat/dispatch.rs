//! Trait-based AArch64 Linux syscall dispatcher with default `uname` and trace hooks.

use crate::errno::Errno;
use crate::syscall_nr::*;
use crate::types::UtsName;

/// Default `utsname.sysname` reported by [`write_default_utsname`].
pub const DEFAULT_COMPAT_SYSNAME: &str = "Rusnux";
/// Default `utsname.nodename` (hostname) reported by [`write_default_utsname`].
pub const DEFAULT_COMPAT_NODENAME: &str = "rusnux";
/// Reports a Linux-4.14-compatible ABI version string so bionic/MIUI version checks succeed,
/// while unmistakably identifying `rusnux`.
pub const DEFAULT_COMPAT_RELEASE: &str = "4.14.190-rusnux-0.1";
/// Default `utsname.version` build banner reported by [`write_default_utsname`].
pub const DEFAULT_COMPAT_VERSION: &str = "#1 SMP PREEMPT Rusnux AArch64";
/// Default `utsname.machine` architecture string reported by [`write_default_utsname`].
pub const DEFAULT_COMPAT_MACHINE: &str = "aarch64";
/// Default `utsname.domainname` reported by [`write_default_utsname`].
pub const DEFAULT_COMPAT_DOMAIN: &str = "localdomain";

/// Event passed to optional syscall tracing hooks.
#[derive(Clone, Copy, Debug)]
pub struct SyscallTraceEvent {
    /// AArch64 syscall number (`x8`).
    pub nr: usize,
    /// Human-readable syscall name from [`crate::syscall_nr::syscall_name`].
    pub name: &'static str,
    /// Raw syscall register arguments (`x0..=x5`).
    pub args: [usize; 6],
    /// Return value on exit (`None` on enter, `Some(-errno)` on failure).
    pub ret: Option<isize>,
}

/// Write the default `Rusnux` `utsname` structure into `out`.
pub fn write_default_utsname(out: &mut UtsName) {
    UtsName::copy_field(&mut out.sysname, DEFAULT_COMPAT_SYSNAME);
    UtsName::copy_field(&mut out.nodename, DEFAULT_COMPAT_NODENAME);
    UtsName::copy_field(&mut out.release, DEFAULT_COMPAT_RELEASE);
    UtsName::copy_field(&mut out.version, DEFAULT_COMPAT_VERSION);
    UtsName::copy_field(&mut out.machine, DEFAULT_COMPAT_MACHINE);
    UtsName::copy_field(&mut out.domainname, DEFAULT_COMPAT_DOMAIN);
}

/// Kernel backend trait invoked by [`dispatch_syscall`].
///
/// Every syscall defaults to `Err(Errno::ENOSYS)` except `uname`, which fills
/// `UtsName` with the `Rusnux` identity string when `buf_ptr != 0` and
/// [`SyscallHandler::write_user_utsname`] is implemented (or returns `ENOSYS`
/// if user memory access is not wired yet).
pub trait SyscallHandler {
    /// Optional hook called before executing a syscall.
    fn on_syscall_enter(&mut self, _event: SyscallTraceEvent) {}

    /// Optional hook called after executing a syscall.
    fn on_syscall_exit(&mut self, _event: SyscallTraceEvent) {}

    /// Copy a `UtsName` buffer to user memory at `user_ptr`.
    /// Default returns `EFAULT` if null or `ENOSYS` if unimplemented.
    fn write_user_utsname(&mut self, user_ptr: usize, uts: &UtsName) -> Result<(), Errno> {
        let _ = uts;
        if user_ptr == 0 {
            Err(Errno::EFAULT)
        } else {
            Err(Errno::ENOSYS)
        }
    }

    // ---- File & VFS ----
    /// Handle `getcwd(buf, size)`: write current working directory path into `buf`.
    fn sys_getcwd(&mut self, _buf: usize, _size: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `eventfd2(initval, flags)`: create an event counter file descriptor.
    fn sys_eventfd2(&mut self, _initval: u32, _flags: i32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `epoll_create1(flags)`: create an epoll instance file descriptor.
    fn sys_epoll_create1(&mut self, _flags: i32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `epoll_ctl(epfd, op, fd, event)`: add, modify, or delete an interest entry.
    fn sys_epoll_ctl(&mut self, _epfd: i32, _op: i32, _fd: i32, _event: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `epoll_pwait(epfd, events, maxevents, timeout, sigmask, sigsetsize)`: wait for epoll events.
    fn sys_epoll_pwait(&mut self, _epfd: i32, _events: usize, _maxevents: i32, _timeout: i32, _sigmask: usize, _sigsetsize: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `dup(oldfd)`: duplicate a file descriptor to the lowest unused number.
    fn sys_dup(&mut self, _oldfd: i32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `dup3(oldfd, newfd, flags)`: duplicate `oldfd` onto `newfd` with flags.
    fn sys_dup3(&mut self, _oldfd: i32, _newfd: i32, _flags: i32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `fcntl(fd, cmd, arg)`: perform control operations on a file descriptor.
    fn sys_fcntl(&mut self, _fd: i32, _cmd: i32, _arg: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `inotify_init1(flags)`: create an inotify event queue descriptor.
    fn sys_inotify_init1(&mut self, _flags: i32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `inotify_add_watch(fd, pathname, mask)`: add or update a watch on `pathname`.
    fn sys_inotify_add_watch(&mut self, _fd: i32, _pathname: usize, _mask: u32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `inotify_rm_watch(fd, wd)`: remove an inotify watch descriptor.
    fn sys_inotify_rm_watch(&mut self, _fd: i32, _wd: i32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `ioctl(fd, cmd, arg)`: execute a device-specific I/O control request.
    fn sys_ioctl(&mut self, _fd: i32, _cmd: u32, _arg: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `mkdirat(dirfd, pathname, mode)`: create a directory relative to `dirfd`.
    fn sys_mkdirat(&mut self, _dirfd: i32, _pathname: usize, _mode: u32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `unlinkat(dirfd, pathname, flags)`: remove a file or empty directory.
    fn sys_unlinkat(&mut self, _dirfd: i32, _pathname: usize, _flags: i32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `symlinkat(target, newdirfd, linkpath)`: create a symbolic link.
    fn sys_symlinkat(&mut self, _target: usize, _newdirfd: i32, _linkpath: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `renameat` (with `flags = 0`) and `renameat2(olddirfd, oldpath, newdirfd, newpath, flags)`.
    fn sys_renameat2(&mut self, _olddirfd: i32, _oldpath: usize, _newdirfd: i32, _newpath: usize, _flags: u32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `umount2(target, flags)`: unmount the filesystem at `target`.
    fn sys_umount2(&mut self, _target: usize, _flags: i32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `mount(source, target, fstype, flags, data)`: mount a filesystem.
    fn sys_mount(&mut self, _source: usize, _target: usize, _fstype: usize, _flags: usize, _data: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `statfs(path, buf)`: query filesystem statistics by pathname.
    fn sys_statfs(&mut self, _path: usize, _buf: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `fstatfs(fd, buf)`: query filesystem statistics by open descriptor.
    fn sys_fstatfs(&mut self, _fd: i32, _buf: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `faccessat` (with `flags = 0`) and `faccessat2(dirfd, pathname, mode, flags)`.
    fn sys_faccessat(&mut self, _dirfd: i32, _pathname: usize, _mode: i32, _flags: i32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `chdir(path)`: change the calling process's working directory.
    fn sys_chdir(&mut self, _path: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `fchmod(fd, mode)`: change permission bits of an open file.
    fn sys_fchmod(&mut self, _fd: i32, _mode: u32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `fchmodat(dirfd, pathname, mode, flags)`: change permission bits relative to `dirfd`.
    fn sys_fchmodat(&mut self, _dirfd: i32, _pathname: usize, _mode: u32, _flags: i32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `fchownat(dirfd, pathname, owner, group, flags)`: change ownership relative to `dirfd`.
    fn sys_fchownat(&mut self, _dirfd: i32, _pathname: usize, _owner: u32, _group: u32, _flags: i32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `fchown(fd, owner, group)`: change ownership of an open file.
    fn sys_fchown(&mut self, _fd: i32, _owner: u32, _group: u32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `openat(dirfd, pathname, flags, mode)`: open or create a file relative to `dirfd`.
    fn sys_openat(&mut self, _dirfd: i32, _pathname: usize, _flags: i32, _mode: u32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `close(fd)`: close an open file descriptor.
    fn sys_close(&mut self, _fd: i32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `pipe2(pipefd, flags)`: create a unidirectional pipe pair with flags.
    fn sys_pipe2(&mut self, _pipefd: usize, _flags: i32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `getdents64(fd, dirp, count)`: read `linux_dirent64` directory entries.
    fn sys_getdents64(&mut self, _fd: i32, _dirp: usize, _count: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `lseek(fd, offset, whence)`: reposition a file descriptor offset.
    fn sys_lseek(&mut self, _fd: i32, _offset: isize, _whence: i32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `read(fd, buf, count)`: read up to `count` bytes from `fd`.
    fn sys_read(&mut self, _fd: i32, _buf: usize, _count: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `write(fd, buf, count)`: write up to `count` bytes to `fd`.
    fn sys_write(&mut self, _fd: i32, _buf: usize, _count: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `readv(fd, iov, iovcnt)`: scatter-read from `fd` into `iov` buffers.
    fn sys_readv(&mut self, _fd: i32, _iov: usize, _iovcnt: i32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `writev(fd, iov, iovcnt)`: gather-write from `iov` buffers to `fd`.
    fn sys_writev(&mut self, _fd: i32, _iov: usize, _iovcnt: i32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `pread64(fd, buf, count, offset)`: read from `fd` at `offset` without changing position.
    fn sys_pread64(&mut self, _fd: i32, _buf: usize, _count: usize, _offset: isize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `pwrite64(fd, buf, count, offset)`: write to `fd` at `offset` without changing position.
    fn sys_pwrite64(&mut self, _fd: i32, _buf: usize, _count: usize, _offset: isize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `ppoll(fds, nfds, tmo_p, sigmask, sigsetsize)`: poll descriptors with timeout and signal mask.
    fn sys_ppoll(&mut self, _fds: usize, _nfds: usize, _tmo_p: usize, _sigmask: usize, _sigsetsize: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `signalfd4(ufd, user_mask, sizemask, flags)`: create or update a signal file descriptor.
    fn sys_signalfd4(&mut self, _ufd: i32, _user_mask: usize, _sizemask: usize, _flags: i32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `readlinkat(dirfd, pathname, buf, bufsiz)`: read the target of a symbolic link.
    fn sys_readlinkat(&mut self, _dirfd: i32, _pathname: usize, _buf: usize, _bufsiz: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `newfstatat(dirfd, pathname, statbuf, flags)`: retrieve file metadata relative to `dirfd`.
    fn sys_newfstatat(&mut self, _dirfd: i32, _pathname: usize, _statbuf: usize, _flags: i32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `fstat(fd, statbuf)`: retrieve metadata for an open file descriptor.
    fn sys_fstat(&mut self, _fd: i32, _statbuf: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `timerfd_create(clockid, flags)`: create a timer file descriptor.
    fn sys_timerfd_create(&mut self, _clockid: i32, _flags: i32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `timerfd_settime(fd, flags, new_value, old_value)`: arm or disarm a timerfd.
    fn sys_timerfd_settime(&mut self, _fd: i32, _flags: i32, _new_value: usize, _old_value: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `timerfd_gettime(fd, curr_value)`: query remaining time on a timerfd.
    fn sys_timerfd_gettime(&mut self, _fd: i32, _curr_value: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `memfd_create(name, flags)`: create an anonymous memory-backed file descriptor.
    fn sys_memfd_create(&mut self, _name: usize, _flags: u32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }

    // ---- Process, Thread, Signals & Credentials ----
    /// Handle `capget(hdrp, datap)`: read process capability sets.
    fn sys_capget(&mut self, _hdrp: usize, _datap: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `capset(hdrp, datap)`: update process capability sets.
    fn sys_capset(&mut self, _hdrp: usize, _datap: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `exit(status)`: terminate the calling thread with exit status `status`.
    fn sys_exit(&mut self, _status: i32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `exit_group(status)`: terminate all threads in the calling thread group.
    fn sys_exit_group(&mut self, _status: i32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `set_tid_address(tidptr)`: register `clear_child_tid` pointer and return caller TID.
    fn sys_set_tid_address(&mut self, _tidptr: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `futex(uaddr, op, val, timeout, uaddr2, val3)`: fast userspace locking primitive.
    fn sys_futex(&mut self, _uaddr: usize, _op: u32, _val: u32, _timeout: usize, _uaddr2: usize, _val3: u32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `set_robust_list(head, len)`: register the calling thread's robust futex list.
    fn sys_set_robust_list(&mut self, _head: usize, _len: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `get_robust_list(pid, head_ptr, len_ptr)`: query a thread's robust futex list.
    fn sys_get_robust_list(&mut self, _pid: i32, _head_ptr: usize, _len_ptr: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `nanosleep(req, rem)`: sleep for a relative duration specified by `timespec`.
    fn sys_nanosleep(&mut self, _req: usize, _rem: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `clock_gettime(clockid, tp)`: read the current value of `clockid`.
    fn sys_clock_gettime(&mut self, _clockid: i32, _tp: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `clock_getres(clockid, tp)`: query the resolution of `clockid`.
    fn sys_clock_getres(&mut self, _clockid: i32, _tp: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `gettimeofday(tv, tz)`: read wall-clock time into `timeval` (and legacy `timezone`).
    fn sys_gettimeofday(&mut self, _tv: usize, _tz: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `sched_yield()`: yield the CPU to another runnable thread.
    fn sys_sched_yield(&mut self) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `sched_setparam(pid, param)`: set scheduling parameters for thread `pid`.
    fn sys_sched_setparam(&mut self, _pid: i32, _param: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `sched_setscheduler(pid, policy, param)`: set scheduling policy and parameters.
    fn sys_sched_setscheduler(&mut self, _pid: i32, _policy: i32, _param: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `sched_getscheduler(pid)`: query scheduling policy for thread `pid`.
    fn sys_sched_getscheduler(&mut self, _pid: i32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `sched_getparam(pid, param)`: query scheduling parameters for thread `pid`.
    fn sys_sched_getparam(&mut self, _pid: i32, _param: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `sched_get_priority_max(policy)`: return maximum static priority for `policy`.
    fn sys_sched_get_priority_max(&mut self, _policy: i32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `sched_get_priority_min(policy)`: return minimum static priority for `policy`.
    fn sys_sched_get_priority_min(&mut self, _policy: i32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `sched_rr_get_interval(pid, interval)`: query round-robin quantum for thread `pid`.
    fn sys_sched_rr_get_interval(&mut self, _pid: i32, _interval: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `sched_getaffinity(pid, len, mask)`: read the CPU affinity mask of thread `pid`.
    fn sys_sched_getaffinity(&mut self, _pid: i32, _len: usize, _mask: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `sched_setaffinity(pid, len, mask)`: set the CPU affinity mask of thread `pid`.
    fn sys_sched_setaffinity(&mut self, _pid: i32, _len: usize, _mask: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `kill(pid, sig)`: send signal `sig` to process or process group `pid`.
    fn sys_kill(&mut self, _pid: i32, _sig: i32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `tgkill(tgid, tid, sig)`: send signal `sig` to thread `tid` in thread group `tgid`.
    fn sys_tgkill(&mut self, _tgid: i32, _tid: i32, _sig: i32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `sigaltstack(ss, old_ss)`: get or set the alternate signal stack (`stack_t`).
    fn sys_sigaltstack(&mut self, _ss: usize, _old_ss: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `rt_sigaction(sig, act, oldact, sigsetsize)`: inspect or update a signal handler.
    fn sys_rt_sigaction(&mut self, _sig: i32, _act: usize, _oldact: usize, _sigsetsize: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `rt_sigprocmask(how, set, oldset, sigsetsize)`: examine or modify blocked signals.
    fn sys_rt_sigprocmask(&mut self, _how: i32, _set: usize, _oldset: usize, _sigsetsize: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `rt_sigreturn()`: restore execution context after returning from a signal handler.
    fn sys_rt_sigreturn(&mut self) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `reboot(magic1, magic2, cmd, arg)`: reboot, halt, or power off the system.
    fn sys_reboot(&mut self, _magic1: u32, _magic2: u32, _cmd: u32, _arg: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `setgid(gid)`: set group identity of the calling process.
    fn sys_setgid(&mut self, _gid: u32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `setuid(uid)`: set user identity of the calling process.
    fn sys_setuid(&mut self, _uid: u32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `uname(buf)`: fill `buf` via [`write_default_utsname`] and [`Self::write_user_utsname`].
    fn sys_uname(&mut self, buf: usize) -> Result<usize, Errno> {
        let mut uts = UtsName::default();
        write_default_utsname(&mut uts);
        self.write_user_utsname(buf, &uts)?;
        Ok(0)
    }
    /// Handle `getrlimit(resource, rlim)`: read resource soft and hard limits.
    fn sys_getrlimit(&mut self, _resource: u32, _rlim: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `setrlimit(resource, rlim)`: set resource soft and hard limits.
    fn sys_setrlimit(&mut self, _resource: u32, _rlim: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `prctl(option, arg2, arg3, arg4, arg5)`: control process/thread attributes.
    fn sys_prctl(&mut self, _option: i32, _arg2: usize, _arg3: usize, _arg4: usize, _arg5: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `getpid()`: return the calling thread group ID (PID).
    fn sys_getpid(&mut self) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `getppid()`: return the parent process ID.
    fn sys_getppid(&mut self) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `getuid()`: return the real user ID.
    fn sys_getuid(&mut self) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `geteuid()`: return the effective user ID.
    fn sys_geteuid(&mut self) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `getgid()`: return the real group ID.
    fn sys_getgid(&mut self) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `getegid()`: return the effective group ID.
    fn sys_getegid(&mut self) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `gettid()`: return the calling thread ID (TID).
    fn sys_gettid(&mut self) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `sysinfo(info)`: populate `struct sysinfo` with uptime, load, and RAM counters.
    fn sys_sysinfo(&mut self, _info: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `clone(flags, stack, ptid, tls, ctid)`: create a child process or thread.
    fn sys_clone(&mut self, _flags: usize, _stack: usize, _ptid: usize, _tls: usize, _ctid: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `clone3(uargs, size)`: create a child process or thread using `struct clone_args`.
    fn sys_clone3(&mut self, _uargs: usize, _size: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `execve(filename, argv, envp)`: execute a new program image.
    fn sys_execve(&mut self, _filename: usize, _argv: usize, _envp: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `wait4(pid, wstatus, options, rusage)`: wait for child state changes.
    fn sys_wait4(&mut self, _pid: i32, _wstatus: usize, _options: i32, _rusage: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `prlimit64(pid, resource, new_limit, old_limit)`: get/set 64-bit resource limits.
    fn sys_prlimit64(&mut self, _pid: i32, _resource: u32, _new_limit: usize, _old_limit: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `seccomp(op, flags, args)`: install or configure seccomp filtering.
    fn sys_seccomp(&mut self, _op: u32, _flags: u32, _args: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `getrandom(buf, buflen, flags)`: fill `buf` with cryptographically secure random bytes.
    fn sys_getrandom(&mut self, _buf: usize, _buflen: usize, _flags: u32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `bpf(cmd, attr, size)`: perform an eBPF command.
    fn sys_bpf(&mut self, _cmd: i32, _attr: usize, _size: u32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }

    // ---- Memory ----
    /// Handle `brk(brk)`: query or adjust the process program break.
    fn sys_brk(&mut self, _brk: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `mmap(addr, len, prot, flags, fd, offset)`: create a virtual memory mapping.
    fn sys_mmap(&mut self, _addr: usize, _len: usize, _prot: u32, _flags: u32, _fd: i32, _offset: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `munmap(addr, len)`: unmap virtual memory pages in `[addr, addr + len)`.
    fn sys_munmap(&mut self, _addr: usize, _len: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `mprotect(addr, len, prot)`: change access protections on mapped pages.
    fn sys_mprotect(&mut self, _addr: usize, _len: usize, _prot: u32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `madvise(addr, len, advice)`: provide paging advice for a memory range.
    fn sys_madvise(&mut self, _addr: usize, _len: usize, _advice: i32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }

    // ---- Networking & Sockets ----
    /// Handle `socket(domain, ty, protocol)`: create a communication socket descriptor.
    fn sys_socket(&mut self, _domain: i32, _ty: i32, _protocol: i32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `socketpair(domain, ty, protocol, sv)`: create a pair of connected sockets.
    fn sys_socketpair(&mut self, _domain: i32, _ty: i32, _protocol: i32, _sv: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `bind(sockfd, addr, addrlen)`: bind a socket to a local address.
    fn sys_bind(&mut self, _sockfd: i32, _addr: usize, _addrlen: u32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `listen(sockfd, backlog)`: mark a socket as passive to accept connections.
    fn sys_listen(&mut self, _sockfd: i32, _backlog: i32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `accept` (with `flags = 0`) and `accept4(sockfd, addr, addrlen, flags)`.
    fn sys_accept4(&mut self, _sockfd: i32, _addr: usize, _addrlen: usize, _flags: i32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `connect(sockfd, addr, addrlen)`: connect a socket to a peer address.
    fn sys_connect(&mut self, _sockfd: i32, _addr: usize, _addrlen: u32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `getsockname(sockfd, addr, addrlen)`: retrieve a socket's bound local address.
    fn sys_getsockname(&mut self, _sockfd: i32, _addr: usize, _addrlen: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `getpeername(sockfd, addr, addrlen)`: retrieve a connected socket's peer address.
    fn sys_getpeername(&mut self, _sockfd: i32, _addr: usize, _addrlen: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `sendto(sockfd, buf, len, flags, dest_addr, addrlen)`: send bytes on a socket.
    fn sys_sendto(&mut self, _sockfd: i32, _buf: usize, _len: usize, _flags: i32, _dest_addr: usize, _addrlen: u32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `recvfrom(sockfd, buf, len, flags, src_addr, addrlen)`: receive bytes from a socket.
    fn sys_recvfrom(&mut self, _sockfd: i32, _buf: usize, _len: usize, _flags: i32, _src_addr: usize, _addrlen: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `setsockopt(sockfd, level, optname, optval, optlen)`: set a socket option.
    fn sys_setsockopt(&mut self, _sockfd: i32, _level: i32, _optname: i32, _optval: usize, _optlen: u32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `getsockopt(sockfd, level, optname, optval, optlen)`: get a socket option.
    fn sys_getsockopt(&mut self, _sockfd: i32, _level: i32, _optname: i32, _optval: usize, _optlen: usize) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `shutdown(sockfd, how)`: shut down part or all of a full-duplex connection.
    fn sys_shutdown(&mut self, _sockfd: i32, _how: i32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `sendmsg(sockfd, msg, flags)`: transmit a message with optional ancillary data.
    fn sys_sendmsg(&mut self, _sockfd: i32, _msg: usize, _flags: i32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }
    /// Handle `recvmsg(sockfd, msg, flags)`: receive a message with optional ancillary data.
    fn sys_recvmsg(&mut self, _sockfd: i32, _msg: usize, _flags: i32) -> Result<usize, Errno> { Err(Errno::ENOSYS) }

    /// Catch-all for any syscall number not explicitly decoded above.
    fn sys_unhandled(&mut self, _nr: usize, _args: [usize; 6]) -> Result<usize, Errno> {
        Err(Errno::ENOSYS)
    }
}

/// Dispatch an AArch64 Linux syscall (`x8 = nr`, `x0..x5 = args`).
///
/// Always returns a Linux-ABI `isize` (`>= 0` on success, `-errno` on error).
pub fn dispatch_syscall<H: SyscallHandler + ?Sized>(
    handler: &mut H,
    nr: usize,
    args: [usize; 6],
) -> isize {
    let name = syscall_name(nr);
    handler.on_syscall_enter(SyscallTraceEvent {
        nr,
        name,
        args,
        ret: None,
    });

    let res = match nr {
        SYS_GETCWD => handler.sys_getcwd(args[0], args[1]),
        SYS_EVENTFD2 => handler.sys_eventfd2(args[0] as u32, args[1] as i32),
        SYS_EPOLL_CREATE1 => handler.sys_epoll_create1(args[0] as i32),
        SYS_EPOLL_CTL => handler.sys_epoll_ctl(args[0] as i32, args[1] as i32, args[2] as i32, args[3]),
        SYS_EPOLL_PWAIT => handler.sys_epoll_pwait(
            args[0] as i32, args[1], args[2] as i32, args[3] as i32, args[4], args[5],
        ),
        SYS_DUP => handler.sys_dup(args[0] as i32),
        SYS_DUP3 => handler.sys_dup3(args[0] as i32, args[1] as i32, args[2] as i32),
        SYS_FCNTL => handler.sys_fcntl(args[0] as i32, args[1] as i32, args[2]),
        SYS_INOTIFY_INIT1 => handler.sys_inotify_init1(args[0] as i32),
        SYS_INOTIFY_ADD_WATCH => handler.sys_inotify_add_watch(args[0] as i32, args[1], args[2] as u32),
        SYS_INOTIFY_RM_WATCH => handler.sys_inotify_rm_watch(args[0] as i32, args[1] as i32),
        SYS_IOCTL => handler.sys_ioctl(args[0] as i32, args[1] as u32, args[2]),
        SYS_MKDIRAT => handler.sys_mkdirat(args[0] as i32, args[1], args[2] as u32),
        SYS_UNLINKAT => handler.sys_unlinkat(args[0] as i32, args[1], args[2] as i32),
        SYS_SYMLINKAT => handler.sys_symlinkat(args[0], args[1] as i32, args[2]),
        SYS_RENAMEAT => handler.sys_renameat2(args[0] as i32, args[1], args[2] as i32, args[3], 0),
        SYS_RENAMEAT2 => handler.sys_renameat2(
            args[0] as i32, args[1], args[2] as i32, args[3], args[4] as u32,
        ),
        SYS_UMOUNT2 => handler.sys_umount2(args[0], args[1] as i32),
        SYS_MOUNT => handler.sys_mount(args[0], args[1], args[2], args[3], args[4]),
        SYS_STATFS => handler.sys_statfs(args[0], args[1]),
        SYS_FSTATFS => handler.sys_fstatfs(args[0] as i32, args[1]),
        SYS_FACCESSAT => handler.sys_faccessat(args[0] as i32, args[1], args[2] as i32, 0),
        SYS_FACCESSAT2 => handler.sys_faccessat(args[0] as i32, args[1], args[2] as i32, args[3] as i32),
        SYS_CHDIR => handler.sys_chdir(args[0]),
        SYS_FCHMOD => handler.sys_fchmod(args[0] as i32, args[1] as u32),
        SYS_FCHMODAT => handler.sys_fchmodat(args[0] as i32, args[1], args[2] as u32, args[3] as i32),
        SYS_FCHOWNAT => handler.sys_fchownat(
            args[0] as i32, args[1], args[2] as u32, args[3] as u32, args[4] as i32,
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
        SYS_TIMERFD_SETTIME => handler.sys_timerfd_settime(args[0] as i32, args[1] as i32, args[2], args[3]),
        SYS_TIMERFD_GETTIME => handler.sys_timerfd_gettime(args[0] as i32, args[1]),
        SYS_MEMFD_CREATE => handler.sys_memfd_create(args[0], args[1] as u32),
        SYS_CAPGET => handler.sys_capget(args[0], args[1]),
        SYS_CAPSET => handler.sys_capset(args[0], args[1]),
        SYS_EXIT => handler.sys_exit(args[0] as i32),
        SYS_EXIT_GROUP => handler.sys_exit_group(args[0] as i32),
        SYS_SET_TID_ADDRESS => handler.sys_set_tid_address(args[0]),
        SYS_FUTEX => handler.sys_futex(
            args[0], args[1] as u32, args[2] as u32, args[3], args[4], args[5] as u32,
        ),
        SYS_SET_ROBUST_LIST => handler.sys_set_robust_list(args[0], args[1]),
        SYS_GET_ROBUST_LIST => handler.sys_get_robust_list(args[0] as i32, args[1], args[2]),
        SYS_NANOSLEEP => handler.sys_nanosleep(args[0], args[1]),
        SYS_CLOCK_GETTIME => handler.sys_clock_gettime(args[0] as i32, args[1]),
        SYS_CLOCK_GETRES => handler.sys_clock_getres(args[0] as i32, args[1]),
        SYS_GETTIMEOFDAY => handler.sys_gettimeofday(args[0], args[1]),
        SYS_SCHED_SETPARAM => handler.sys_sched_setparam(args[0] as i32, args[1]),
        SYS_SCHED_SETSCHEDULER => handler.sys_sched_setscheduler(args[0] as i32, args[1] as i32, args[2]),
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
        SYS_CLONE => handler.sys_clone(args[0], args[1], args[2], args[3], args[4]),
        SYS_CLONE3 => handler.sys_clone3(args[0], args[1]),
        SYS_EXECVE => handler.sys_execve(args[0], args[1], args[2]),
        SYS_WAIT4 => handler.sys_wait4(args[0] as i32, args[1], args[2] as i32, args[3]),
        SYS_PRLIMIT64 => handler.sys_prlimit64(args[0] as i32, args[1] as u32, args[2], args[3]),
        SYS_SECCOMP => handler.sys_seccomp(args[0] as u32, args[1] as u32, args[2]),
        SYS_GETRANDOM => handler.sys_getrandom(args[0], args[1], args[2] as u32),
        SYS_BPF => handler.sys_bpf(args[0] as i32, args[1], args[2] as u32),
        SYS_BRK => handler.sys_brk(args[0]),
        SYS_MMAP => handler.sys_mmap(args[0], args[1], args[2] as u32, args[3] as u32, args[4] as i32, args[5]),
        SYS_MUNMAP => handler.sys_munmap(args[0], args[1]),
        SYS_MPROTECT => handler.sys_mprotect(args[0], args[1], args[2] as u32),
        SYS_MADVISE => handler.sys_madvise(args[0], args[1], args[2] as i32),
        SYS_SOCKET => handler.sys_socket(args[0] as i32, args[1] as i32, args[2] as i32),
        SYS_SOCKETPAIR => handler.sys_socketpair(args[0] as i32, args[1] as i32, args[2] as i32, args[3]),
        SYS_BIND => handler.sys_bind(args[0] as i32, args[1], args[2] as u32),
        SYS_LISTEN => handler.sys_listen(args[0] as i32, args[1] as i32),
        SYS_ACCEPT => handler.sys_accept4(args[0] as i32, args[1], args[2], 0),
        SYS_ACCEPT4 => handler.sys_accept4(args[0] as i32, args[1], args[2], args[3] as i32),
        SYS_CONNECT => handler.sys_connect(args[0] as i32, args[1], args[2] as u32),
        SYS_GETSOCKNAME => handler.sys_getsockname(args[0] as i32, args[1], args[2]),
        SYS_GETPEERNAME => handler.sys_getpeername(args[0] as i32, args[1], args[2]),
        SYS_SENDTO => handler.sys_sendto(args[0] as i32, args[1], args[2], args[3] as i32, args[4], args[5] as u32),
        SYS_RECVFROM => handler.sys_recvfrom(args[0] as i32, args[1], args[2], args[3] as i32, args[4], args[5]),
        SYS_SETSOCKOPT => handler.sys_setsockopt(args[0] as i32, args[1] as i32, args[2] as i32, args[3], args[4] as u32),
        SYS_GETSOCKOPT => handler.sys_getsockopt(args[0] as i32, args[1] as i32, args[2] as i32, args[3], args[4]),
        SYS_SHUTDOWN => handler.sys_shutdown(args[0] as i32, args[1] as i32),
        SYS_SENDMSG => handler.sys_sendmsg(args[0] as i32, args[1], args[2] as i32),
        SYS_RECVMSG => handler.sys_recvmsg(args[0] as i32, args[1], args[2] as i32),
        _ => handler.sys_unhandled(nr, args),
    };

    let ret = match res {
        Ok(val) => val as isize,
        Err(err) => err.as_isize(),
    };

    handler.on_syscall_exit(SyscallTraceEvent {
        nr,
        name,
        args,
        ret: Some(ret),
    });

    ret
}
