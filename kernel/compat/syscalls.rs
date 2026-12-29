//! Typed binding between the Linux ABI and the subsystem implementations.
//!
//! The dispatcher owns register decoding and default ENOSYS handlers. Keep
//! entry policy and fallback handling here, and individual calls in their
//! owning modules. Each binding forwards the named arguments in order.

use super::{uaccess, KernelSyscallRuntime, SECCOMP_MODE_DISABLED};
use rusnux_arch_aarch64::usermode;
use rusnux_linux_compat::dispatch::SyscallHandler;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::syscall_nr::{SYS_FTRUNCATE, SYS_PERSONALITY, SYS_UMASK};
use rusnux_linux_compat::types::UtsName;
use rusnux_security::seccomp::{
    seccomp_ret_action, seccomp_ret_data, SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO, SECCOMP_RET_LOG,
    SECCOMP_RET_TRACE, SECCOMP_RET_TRAP, SECCOMP_RET_USER_NOTIF,
};

macro_rules! forward {
    ($($module:ident::$name:ident($($arg:ident: $ty:ty),* $(,)?);)*) => {
        $(
            #[inline]
            fn $name(&mut self, $($arg: $ty),*) -> Result<usize, Errno> {
                super::$module::$name(self, $($arg),*)
            }
        )*
    };
}

impl SyscallHandler for KernelSyscallRuntime {
    fn on_syscall_enter(&mut self, event: rusnux_linux_compat::dispatch::SyscallTraceEvent) {
        self.syscall_count = self.syscall_count.saturating_add(1);
        self.seccomp_blocked = None;
        if self.seccomp_mode != SECCOMP_MODE_DISABLED {
            let verdict = self.evaluate_seccomp(event.nr, event.args);
            match seccomp_ret_action(verdict) {
                SECCOMP_RET_ALLOW | SECCOMP_RET_LOG => {}
                SECCOMP_RET_ERRNO => {
                    self.seccomp_denials = self.seccomp_denials.saturating_add(1);
                    let code = seccomp_ret_data(verdict) as i32;
                    self.seccomp_blocked = Some(Errno::from_code(code).unwrap_or(Errno::EPERM));
                }
                SECCOMP_RET_TRAP => {
                    self.seccomp_denials = self.seccomp_denials.saturating_add(1);
                    self.seccomp_blocked = Some(Errno::EPERM);
                }
                SECCOMP_RET_TRACE | SECCOMP_RET_USER_NOTIF => {
                    self.seccomp_denials = self.seccomp_denials.saturating_add(1);
                    self.seccomp_blocked = Some(Errno::ENOSYS);
                }
                _ => {
                    // Covers SECCOMP_RET_KILL_PROCESS, SECCOMP_RET_KILL_THREAD, and fail-closed errors.
                    self.seccomp_denials = self.seccomp_denials.saturating_add(1);
                    self.exit_status = Some(128 + 31);
                    self.seccomp_blocked = Some(Errno::EPERM);
                    if self.unwind_on_exit && usermode::is_user_mode_active() {
                        // SAFETY: `is_user_mode_active()` is true, so an active
                        // `enter_user_mode` frame exists on this CPU to unwind.
                        unsafe { usermode::exit_user_mode(128 + 31) };
                    }
                }
            }
        }
    }

    fn on_syscall_exit(&mut self, _event: rusnux_linux_compat::dispatch::SyscallTraceEvent) {
        self.seccomp_blocked = None;
    }

    fn write_user_utsname(&mut self, user_ptr: usize, uts: &UtsName) -> Result<(), Errno> {
        uaccess::write_user_val(user_ptr, *uts)
    }

    fn sys_unhandled(&mut self, nr: usize, args: [usize; 6]) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        match nr {
            SYS_FTRUNCATE => self.sys_ftruncate(args[0] as i32, args[1] as isize),
            SYS_UMASK => self.sys_umask(args[0] as u32),
            SYS_PERSONALITY => self.sys_personality(args[0] as u64),
            _ => Err(Errno::ENOSYS),
        }
    }

    forward! {
        ioprio::sys_ioprio_get(_which: i32, _who: i32);
        ioprio::sys_ioprio_set(_which: i32, _who: i32, _ioprio: i32);

        getrandom::sys_getrandom(buf: usize, buflen: usize, _flags: u32);

        dcache::sys_getcwd(buf: usize, size: usize);

        eventfd::sys_eventfd2(initval: u32, flags: i32);

        eventpoll::sys_epoll_create1(_flags: i32);
        eventpoll::sys_epoll_ctl(epfd: i32, op: i32, fd: i32, event: usize);
        eventpoll::sys_epoll_pwait(
            epfd: i32,
            events: usize,
            maxevents: i32,
            timeout: i32,
            _sigmask: usize,
            _sigsetsize: usize,
        );

        exec::sys_execve(filename: usize, _argv: usize, _envp: usize);

        fcntl::sys_fcntl(fd: i32, cmd: i32, arg: usize);

        file::sys_dup(oldfd: i32);
        file::sys_dup3(oldfd: i32, newfd: i32, flags: i32);

        ioctl::sys_ioctl(fd: i32, cmd: u32, arg: usize);

        locks::sys_flock(fd: i32, operation: i32);

        namei::sys_linkat(
            olddirfd: i32,
            oldpath: usize,
            newdirfd: i32,
            newpath: usize,
            _flags: i32,
        );
        namei::sys_mkdirat(dirfd: i32, pathname: usize, mode: u32);
        namei::sys_mknodat(dirfd: i32, pathname: usize, mode: u32, dev: u64);
        namei::sys_renameat2(
            olddirfd: i32,
            oldpath: usize,
            newdirfd: i32,
            newpath: usize,
            flags: u32,
        );
        namei::sys_symlinkat(target: usize, newdirfd: i32, linkpath: usize);
        namei::sys_unlinkat(dirfd: i32, pathname: usize, flags: i32);

        open::sys_chdir(ptr: usize);
        open::sys_chroot(ptr: usize);
        open::sys_close(fd: i32);
        open::sys_close_range(first: u32, last: u32, flags: u32);
        open::sys_faccessat(dirfd: i32, pathname: usize, _mode: i32, _flags: i32);
        open::sys_fallocate(fd: i32, mode: i32, offset: isize, len: isize);
        open::sys_fchdir(fd: i32);
        open::sys_fchmod(fd: i32, mode: u32);
        open::sys_fchmodat(dirfd: i32, pathname: usize, mode: u32, _flags: i32);
        open::sys_fchown(fd: i32, owner: u32, group: u32);
        open::sys_fchownat(dirfd: i32, pathname: usize, owner: u32, group: u32, flags: i32);
        open::sys_ftruncate(fd: i32, length: isize);
        open::sys_openat(dirfd: i32, pathname: usize, flags: i32, mode: u32);
        open::sys_truncate(path: usize, length: isize);

        pipe::sys_pipe2(pipefd: usize, flags: i32);

        read_write::sys_copy_file_range(
            fd_in: i32,
            off_in: usize,
            fd_out: i32,
            off_out: usize,
            len: usize,
            flags: u32,
        );
        read_write::sys_lseek(fd: i32, offset: isize, whence: i32);
        read_write::sys_pread64(fd: i32, buf: usize, count: usize, offset: isize);
        read_write::sys_preadv(fd: i32, iov: usize, iovcnt: i32, offset: isize, _flags: i32);
        read_write::sys_pwrite64(fd: i32, buf: usize, count: usize, offset: isize);
        read_write::sys_pwritev(fd: i32, iov: usize, iovcnt: i32, offset: isize, _flags: i32);
        read_write::sys_read(fd: i32, buf: usize, count: usize);
        read_write::sys_readv(fd: i32, iov: usize, iovcnt: i32);
        read_write::sys_sendfile(out_fd: i32, in_fd: i32, offset: usize, count: usize);
        read_write::sys_write(fd: i32, buf: usize, count: usize);
        read_write::sys_writev(fd: i32, iov: usize, iovcnt: i32);

        readdir::sys_getdents64(fd: i32, dirp: usize, count: usize);

        select::sys_ppoll(fds: usize, nfds: usize, tmo_p: usize, sigmask: usize, sigsetsize: usize);
        select::sys_pselect6(
            nfds: i32,
            readfds: usize,
            writefds: usize,
            exceptfds: usize,
            timeout: usize,
            _sigmask: usize,
        );

        stat::sys_fstat(fd: i32, statbuf: usize);
        stat::sys_newfstatat(dirfd: i32, pathname: usize, statbuf: usize, flags: i32);
        stat::sys_readlinkat(dirfd: i32, pathname: usize, buf: usize, bufsiz: usize);
        stat::sys_statx(dirfd: i32, pathname: usize, flags: i32, _mask: u32, statxbuf: usize);

        statfs::sys_fstatfs(fd: i32, buf: usize);
        statfs::sys_statfs(path: usize, buf: usize);

        sync::sys_fdatasync(fd: i32);
        sync::sys_fsync(fd: i32);
        sync::sys_sync();
        sync::sys_syncfs(fd: i32);

        utimes::sys_utimensat(dirfd: i32, pathname: usize, times: usize, flags: i32);

        xattr::sys_fgetxattr(fd: i32, name: usize, _value: usize, _size: usize);
        xattr::sys_flistxattr(fd: i32, _list: usize, _size: usize);
        xattr::sys_fremovexattr(fd: i32, name: usize);
        xattr::sys_fsetxattr(fd: i32, name: usize, _value: usize, _size: usize, _flags: i32);
        xattr::sys_getxattr(path: usize, name: usize, _value: usize, _size: usize, _follow: bool);
        xattr::sys_listxattr(path: usize, _list: usize, _size: usize, _follow: bool);
        xattr::sys_removexattr(path: usize, name: usize, _follow: bool);
        xattr::sys_setxattr(
            path: usize,
            name: usize,
            _value: usize,
            _size: usize,
            _flags: i32,
            _follow: bool,
        );

        capability::sys_capget(hdrp: usize, datap: usize);
        capability::sys_capset(hdrp: usize, datap: usize);

        exec_domain::sys_personality(persona: u64);

        exit::sys_exit(status: i32);
        exit::sys_exit_group(status: i32);
        exit::sys_wait4(pid: i32, wstatus: usize, _options: i32, _rusage: usize);

        fork::sys_clone(_flags: usize, stack: usize, ptid: usize, _tls: usize, ctid: usize);
        fork::sys_set_tid_address(tidptr: usize);

        futex::sys_futex(
            uaddr: usize,
            op: u32,
            val: u32,
            _timeout: usize,
            _uaddr2: usize,
            _val3: u32,
        );
        futex::sys_set_robust_list(head: usize, len: usize);

        groups::sys_getgroups(size: i32, list: usize);
        groups::sys_setgroups(size: i32, list: usize);

        syslog::sys_syslog(ty: i32, _bufp: usize, _len: i32);

        sched::sys_sched_get_priority_max(policy: i32);
        sched::sys_sched_get_priority_min(policy: i32);
        sched::sys_sched_getaffinity(_pid: i32, len: usize, mask: usize);
        sched::sys_sched_getparam(_pid: i32, param: usize);
        sched::sys_sched_getscheduler(_pid: i32);
        sched::sys_sched_rr_get_interval(_pid: i32, interval: usize);
        sched::sys_sched_setaffinity(_pid: i32, _len: usize, _mask: usize);
        sched::sys_sched_setparam(_pid: i32, _param: usize);
        sched::sys_sched_setscheduler(_pid: i32, policy: i32, _param: usize);
        sched::sys_sched_yield();

        seccomp::sys_seccomp(op: u32, flags: u32, args: usize);

        signal::sys_rt_sigaction(_sig: i32, _act: usize, oldact: usize, _sigsetsize: usize);
        signal::sys_rt_sigpending(set: usize, sigsetsize: usize);
        signal::sys_rt_sigprocmask(how: i32, set: usize, oldset: usize, sigsetsize: usize);
        signal::sys_rt_sigsuspend(mask: usize, sigsetsize: usize);
        signal::sys_rt_sigtimedwait(set: usize, _info: usize, _timeout: usize, sigsetsize: usize);
        signal::sys_sigaltstack(ss: usize, old_ss: usize);
        signal::sys_tkill(tid: i32, sig: i32);

        sys::sys_getcpu(cpu: usize, node: usize, _tcache: usize);
        sys::sys_getegid();
        sys::sys_geteuid();
        sys::sys_getgid();
        sys::sys_getpgid(pid: i32);
        sys::sys_getpid();
        sys::sys_getppid();
        sys::sys_getpriority(which: i32, _who: i32);
        sys::sys_getresgid(rgid: usize, egid: usize, sgid: usize);
        sys::sys_getresuid(ruid: usize, euid: usize, suid: usize);
        sys::sys_getrlimit(resource: u32, rlim: usize);
        sys::sys_getrusage(who: i32, usage: usize);
        sys::sys_getsid(pid: i32);
        sys::sys_gettid();
        sys::sys_getuid();
        sys::sys_prctl(option: i32, arg2: usize, arg3: usize, _arg4: usize, _arg5: usize);
        sys::sys_prlimit64(pid: i32, resource: u32, new_limit: usize, old_limit: usize);
        sys::sys_setdomainname(name: usize, len: usize);
        sys::sys_setfsgid(fsgid: u32);
        sys::sys_setfsuid(fsuid: u32);
        sys::sys_setgid(gid: u32);
        sys::sys_sethostname(name: usize, len: usize);
        sys::sys_setpgid(pid: i32, pgid: i32);
        sys::sys_setpriority(which: i32, _who: i32, prio: i32);
        sys::sys_setregid(rgid: u32, egid: u32);
        sys::sys_setresgid(rgid: u32, egid: u32, sgid: u32);
        sys::sys_setresuid(ruid: u32, euid: u32, suid: u32);
        sys::sys_setreuid(ruid: u32, euid: u32);
        sys::sys_setrlimit(resource: u32, rlim: usize);
        sys::sys_setsid();
        sys::sys_setuid(uid: u32);
        sys::sys_sysinfo(info: usize);
        sys::sys_times(buf: usize);
        sys::sys_umask(mask: u32);
        sys::sys_uname(buf: usize);

        hrtimer::sys_nanosleep(req: usize, rem: usize);

        itimer::sys_getitimer(which: i32, curr_value: usize);
        itimer::sys_setitimer(which: i32, new_value: usize, old_value: usize);

        posix_timers::sys_clock_getres(_clockid: i32, tp: usize);
        posix_timers::sys_clock_gettime(clockid: i32, tp: usize);
        posix_timers::sys_clock_nanosleep(clockid: i32, flags: i32, req: usize, rem: usize);
        posix_timers::sys_clock_settime(clockid: i32, tp: usize);

        time::sys_adjtimex(buf: usize);
        time::sys_gettimeofday(tv: usize, tz: usize);

        fadvise::sys_fadvise64(fd: i32, _offset: isize, _len: isize, _advice: i32);

        madvise::sys_madvise(_addr: usize, _len: usize, _advice: i32);

        mlock::sys_mlock(_addr: usize, _len: usize);
        mlock::sys_mlockall(_flags: i32);
        mlock::sys_munlock(_addr: usize, _len: usize);
        mlock::sys_munlockall();

        mmap::sys_brk(brk: usize);
        mmap::sys_mmap(addr: usize, len: usize, prot: u32, flags: u32, fd: i32, offset: usize);
        mmap::sys_munmap(addr: usize, len: usize);

        mprotect::sys_mprotect(addr: usize, len: usize, prot: u32);

        mremap::sys_mremap(
            old_addr: usize,
            old_size: usize,
            new_size: usize,
            flags: u32,
            _new_addr: usize,
        );

        msync::sys_msync(addr: usize, _length: usize, _flags: i32);

        readahead::sys_readahead(fd: i32, _offset: isize, _count: usize);

        shmem::sys_memfd_create(name: usize, flags: u32);

        socket::sys_accept4(sockfd: i32, addr: usize, addrlen: usize, flags: i32);
        socket::sys_bind(sockfd: i32, addr: usize, addrlen: u32);
        socket::sys_connect(sockfd: i32, addr: usize, addrlen: u32);
        socket::sys_getpeername(sockfd: i32, addr: usize, addrlen: usize);
        socket::sys_getsockname(sockfd: i32, addr: usize, addrlen: usize);
        socket::sys_getsockopt(sockfd: i32, level: i32, optname: i32, optval: usize, optlen: usize);
        socket::sys_listen(sockfd: i32, backlog: i32);
        socket::sys_recvfrom(
            sockfd: i32,
            buf: usize,
            len: usize,
            flags: i32,
            src_addr: usize,
            addrlen: usize,
        );
        socket::sys_recvmsg(sockfd: i32, msg: usize, flags: i32);
        socket::sys_sendmsg(sockfd: i32, msg: usize, flags: i32);
        socket::sys_sendto(
            sockfd: i32,
            buf: usize,
            len: usize,
            flags: i32,
            dest_addr: usize,
            addrlen: u32,
        );
        socket::sys_setsockopt(sockfd: i32, level: i32, optname: i32, optval: usize, optlen: u32);
        socket::sys_shutdown(sockfd: i32, how: i32);
        socket::sys_socket(domain: i32, ty: i32, protocol: i32);
        socket::sys_socketpair(domain: i32, ty: i32, _protocol: i32, sv: usize);
    }
}
