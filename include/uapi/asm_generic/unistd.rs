//! Complete AArch64 (`asm-generic` / `arm64`) Linux syscall number table.
//!
//! Note: On AArch64, legacy non-`*at` syscalls such as `open`, `stat`,
//! `chmod`, `chown`, `unlink`, `mkdir`, `rename`, `symlink`, and `readlink`
//! do not exist in the kernel ABI; libc implementations translate them to
//! `openat`, `newfstatat`, `fchmodat`, `fchownat`, `unlinkat`, `mkdirat`,
//! `renameat2`, `symlinkat`, and `readlinkat`.

/// `io_setup(nr_events, ctx_idp)` — create an asynchronous I/O context.
pub const SYS_IO_SETUP: usize = 0;
/// `io_destroy(ctx_id)` — destroy an asynchronous I/O context.
pub const SYS_IO_DESTROY: usize = 1;
/// `io_submit(ctx_id, nr, iocbpp)` — submit asynchronous I/O control blocks.
pub const SYS_IO_SUBMIT: usize = 2;
/// `io_cancel(ctx_id, iocb, result)` — cancel a pending asynchronous I/O operation.
pub const SYS_IO_CANCEL: usize = 3;
/// `io_getevents(ctx_id, min_nr, nr, events, timeout)` — read completed AIO events.
pub const SYS_IO_GETEVENTS: usize = 4;
/// `setxattr(path, name, value, size, flags)` — set an extended attribute on a file.
pub const SYS_SETXATTR: usize = 5;
/// `lsetxattr(path, name, value, size, flags)` — set an extended attribute without following symlinks.
pub const SYS_LSETXATTR: usize = 6;
/// `fsetxattr(fd, name, value, size, flags)` — set an extended attribute on an open descriptor.
pub const SYS_FSETXATTR: usize = 7;
/// `getxattr(path, name, value, size)` — retrieve an extended attribute value.
pub const SYS_GETXATTR: usize = 8;
/// `lgetxattr(path, name, value, size)` — retrieve an extended attribute without following symlinks.
pub const SYS_LGETXATTR: usize = 9;
/// `fgetxattr(fd, name, value, size)` — retrieve an extended attribute from an open descriptor.
pub const SYS_FGETXATTR: usize = 10;
/// `listxattr(path, list, size)` — list extended attribute names for a path.
pub const SYS_LISTXATTR: usize = 11;
/// `llistxattr(path, list, size)` — list extended attribute names without following symlinks.
pub const SYS_LLISTXATTR: usize = 12;
/// `flistxattr(fd, list, size)` — list extended attribute names for an open descriptor.
pub const SYS_FLISTXATTR: usize = 13;
/// `removexattr(path, name)` — remove an extended attribute from a path.
pub const SYS_REMOVEXATTR: usize = 14;
/// `lremovexattr(path, name)` — remove an extended attribute without following symlinks.
pub const SYS_LREMOVEXATTR: usize = 15;
/// `fremovexattr(fd, name)` — remove an extended attribute from an open descriptor.
pub const SYS_FREMOVEXATTR: usize = 16;
/// `getcwd(buf, size)` — get the current working directory pathname.
pub const SYS_GETCWD: usize = 17;
/// `lookup_dcookie(cookie, buffer, len)` — return a directory entry path for a cookie.
pub const SYS_LOOKUP_DCOOKIE: usize = 18;
/// `eventfd2(initval, flags)` — create a file descriptor for event notification.
pub const SYS_EVENTFD2: usize = 19;
/// `epoll_create1(flags)` — open an epoll file descriptor.
pub const SYS_EPOLL_CREATE1: usize = 20;
/// `epoll_ctl(epfd, op, fd, event)` — control an epoll instance's interest list.
pub const SYS_EPOLL_CTL: usize = 21;
/// `epoll_pwait(epfd, events, maxevents, timeout, sigmask, sigsetsize)` — wait for epoll events with signal mask.
pub const SYS_EPOLL_PWAIT: usize = 22;
/// `dup(oldfd)` — duplicate a file descriptor to the lowest free number.
pub const SYS_DUP: usize = 23;
/// `dup3(oldfd, newfd, flags)` — duplicate a file descriptor to `newfd` with flags.
pub const SYS_DUP3: usize = 24;
/// `fcntl(fd, cmd, arg)` — manipulate file descriptor flags, locks, and status.
pub const SYS_FCNTL: usize = 25;
/// `inotify_init1(flags)` — initialize an inotify event queue descriptor.
pub const SYS_INOTIFY_INIT1: usize = 26;
/// `inotify_add_watch(fd, pathname, mask)` — add or modify an inotify watch.
pub const SYS_INOTIFY_ADD_WATCH: usize = 27;
/// `inotify_rm_watch(fd, wd)` — remove an existing inotify watch.
pub const SYS_INOTIFY_RM_WATCH: usize = 28;
/// `ioctl(fd, request, arg)` — perform a device-specific I/O control operation.
pub const SYS_IOCTL: usize = 29;
/// `ioprio_set(which, who, ioprio)` — set I/O scheduling class and priority.
pub const SYS_IOPRIO_SET: usize = 30;
/// `ioprio_get(which, who)` — get I/O scheduling class and priority.
pub const SYS_IOPRIO_GET: usize = 31;
/// `flock(fd, operation)` — apply or remove an advisory lock on an open file.
pub const SYS_FLOCK: usize = 32;
/// `mknodat(dirfd, pathname, mode, dev)` — create a special or regular filesystem node.
pub const SYS_MKNODAT: usize = 33;
/// `mkdirat(dirfd, pathname, mode)` — create a directory relative to `dirfd`.
pub const SYS_MKDIRAT: usize = 34;
/// `unlinkat(dirfd, pathname, flags)` — remove a directory entry or empty directory.
pub const SYS_UNLINKAT: usize = 35;
/// `symlinkat(target, newdirfd, linkpath)` — create a symbolic link relative to `newdirfd`.
pub const SYS_SYMLINKAT: usize = 36;
/// `linkat(olddirfd, oldpath, newdirfd, newpath, flags)` — create a hard link.
pub const SYS_LINKAT: usize = 37;
/// `renameat(olddirfd, oldpath, newdirfd, newpath)` — rename or move a directory entry.
pub const SYS_RENAMEAT: usize = 38;
/// `umount2(target, flags)` — unmount a filesystem with flags.
pub const SYS_UMOUNT2: usize = 39;
/// `mount(source, target, filesystemtype, mountflags, data)` — mount a filesystem.
pub const SYS_MOUNT: usize = 40;
/// `pivot_root(new_root, put_old)` — change the root mount of the calling namespace.
pub const SYS_PIVOT_ROOT: usize = 41;
/// `nfsservctl(cmd, argp, resp)` — legacy NFS daemon control interface (removed in modern Linux).
pub const SYS_NFSSERVCTL: usize = 42;
/// `statfs(path, buf)` — retrieve filesystem statistics for `path`.
pub const SYS_STATFS: usize = 43;
/// `fstatfs(fd, buf)` — retrieve filesystem statistics for an open descriptor.
pub const SYS_FSTATFS: usize = 44;
/// `truncate(path, length)` — resize a file specified by path.
pub const SYS_TRUNCATE: usize = 45;
/// `ftruncate(fd, length)` — resize an open file descriptor.
pub const SYS_FTRUNCATE: usize = 46;
/// `fallocate(fd, mode, offset, len)` — manipulate allocated space for a file range.
pub const SYS_FALLOCATE: usize = 47;
/// `faccessat(dirfd, pathname, mode)` — check user permissions for a path relative to `dirfd`.
pub const SYS_FACCESSAT: usize = 48;
/// `chdir(path)` — change the calling process's current working directory.
pub const SYS_CHDIR: usize = 49;
/// `fchdir(fd)` — change current working directory to the directory open on `fd`.
pub const SYS_FCHDIR: usize = 50;
/// `chroot(path)` — change the calling process's root directory.
pub const SYS_CHROOT: usize = 51;
/// `fchmod(fd, mode)` — change permission bits of an open file.
pub const SYS_FCHMOD: usize = 52;
/// `fchmodat(dirfd, pathname, mode, flags)` — change permission bits relative to `dirfd`.
pub const SYS_FCHMODAT: usize = 53;
/// `fchownat(dirfd, pathname, owner, group, flags)` — change file ownership relative to `dirfd`.
pub const SYS_FCHOWNAT: usize = 54;
/// `fchown(fd, owner, group)` — change ownership of an open file.
pub const SYS_FCHOWN: usize = 55;
/// `openat(dirfd, pathname, flags, mode)` — open or create a file relative to `dirfd`.
pub const SYS_OPENAT: usize = 56;
/// `close(fd)` — close an open file descriptor.
pub const SYS_CLOSE: usize = 57;
/// `vhangup()` — simulate a hangup on the controlling terminal.
pub const SYS_VHANGUP: usize = 58;
/// `pipe2(pipefd, flags)` — create a pipe pair with descriptor flags.
pub const SYS_PIPE2: usize = 59;
/// `quotactl(cmd, special, id, addr)` — manipulate disk quota limits.
pub const SYS_QUOTACTL: usize = 60;
/// `getdents64(fd, dirp, count)` — read `linux_dirent64` directory entries.
pub const SYS_GETDENTS64: usize = 61;
/// `lseek(fd, offset, whence)` — reposition a file descriptor's read/write offset.
pub const SYS_LSEEK: usize = 62;
/// `read(fd, buf, count)` — read bytes from a file descriptor into `buf`.
pub const SYS_READ: usize = 63;
/// `write(fd, buf, count)` — write bytes from `buf` to a file descriptor.
pub const SYS_WRITE: usize = 64;
/// `readv(fd, iov, iovcnt)` — scatter-read from a file descriptor into multiple buffers.
pub const SYS_READV: usize = 65;
/// `writev(fd, iov, iovcnt)` — gather-write from multiple buffers to a file descriptor.
pub const SYS_WRITEV: usize = 66;
/// `pread64(fd, buf, count, offset)` — read at a fixed offset without updating file position.
pub const SYS_PREAD64: usize = 67;
/// `pwrite64(fd, buf, count, offset)` — write at a fixed offset without updating file position.
pub const SYS_PWRITE64: usize = 68;
/// `preadv(fd, iov, iovcnt, offset)` — scatter-read at a fixed offset.
pub const SYS_PREADV: usize = 69;
/// `pwritev(fd, iov, iovcnt, offset)` — gather-write at a fixed offset.
pub const SYS_PWRITEV: usize = 70;
/// `sendfile(out_fd, in_fd, offset, count)` — transfer bytes directly between file descriptors.
pub const SYS_SENDFILE: usize = 71;
/// `pselect6(nfds, readfds, writefds, exceptfds, timeout, sigmask)` — synchronous I/O multiplexing with signal mask.
pub const SYS_PSELECT6: usize = 72;
/// `ppoll(fds, nfds, tmo_p, sigmask, sigsetsize)` — wait for descriptor events with nanosecond timeout and signal mask.
pub const SYS_PPOLL: usize = 73;
/// `signalfd4(ufd, mask, sizemask, flags)` — create or update a signal-receiving file descriptor.
pub const SYS_SIGNALFD4: usize = 74;
/// `vmsplice(fd, iov, nr_segs, flags)` — splice user pages into or out of a pipe.
pub const SYS_VMSPLICE: usize = 75;
/// `splice(fd_in, off_in, fd_out, off_out, len, flags)` — move data between a pipe and another descriptor.
pub const SYS_SPLICE: usize = 76;
/// `tee(fd_in, fd_out, len, flags)` — duplicate data between two pipes without consuming it.
pub const SYS_TEE: usize = 77;
/// `readlinkat(dirfd, pathname, buf, bufsiz)` — read the target of a symbolic link.
pub const SYS_READLINKAT: usize = 78;
/// `newfstatat(dirfd, pathname, statbuf, flags)` — retrieve `struct stat` relative to `dirfd`.
pub const SYS_NEWFSTATAT: usize = 79;
/// `fstat(fd, statbuf)` — retrieve `struct stat` for an open file descriptor.
pub const SYS_FSTAT: usize = 80;
/// `sync()` — flush all dirty filesystem buffers to storage.
pub const SYS_SYNC: usize = 81;
/// `fsync(fd)` — flush a file's data and metadata to storage.
pub const SYS_FSYNC: usize = 82;
/// `fdatasync(fd)` — flush a file's data (and essential metadata) to storage.
pub const SYS_FDATASYNC: usize = 83;
/// `sync_file_range(fd, offset, nbytes, flags)` — synchronize a byte range of a file with storage.
pub const SYS_SYNC_FILE_RANGE: usize = 84;
/// `timerfd_create(clockid, flags)` — create a timer notification file descriptor.
pub const SYS_TIMERFD_CREATE: usize = 85;
/// `timerfd_settime(fd, flags, new_value, old_value)` — arm or disarm a timerfd.
pub const SYS_TIMERFD_SETTIME: usize = 86;
/// `timerfd_gettime(fd, curr_value)` — query remaining time on a timerfd.
pub const SYS_TIMERFD_GETTIME: usize = 87;
/// `utimensat(dirfd, pathname, times, flags)` — update file timestamps with nanosecond precision.
pub const SYS_UTIMENSAT: usize = 88;
/// `acct(filename)` — enable or disable process accounting.
pub const SYS_ACCT: usize = 89;
/// `capget(hdrp, datap)` — read Linux capability sets.
pub const SYS_CAPGET: usize = 90;
/// `capset(hdrp, datap)` — modify Linux capability sets.
pub const SYS_CAPSET: usize = 91;
/// `personality(persona)` — set or query the process execution domain.
pub const SYS_PERSONALITY: usize = 92;
/// `exit(status)` — terminate the calling thread.
pub const SYS_EXIT: usize = 93;
/// `exit_group(status)` — terminate all threads in the calling thread group.
pub const SYS_EXIT_GROUP: usize = 94;
/// `waitid(idtype, id, infop, options, rusage)` — wait for a child state change.
pub const SYS_WAITID: usize = 95;
/// `set_tid_address(tidptr)` — set the `clear_child_tid` pointer and return caller TID.
pub const SYS_SET_TID_ADDRESS: usize = 96;
/// `unshare(flags)` — disassociate parts of the calling process execution context.
pub const SYS_UNSHARE: usize = 97;
/// `futex(uaddr, op, val, timeout, uaddr2, val3)` — fast userspace locking and wait queues.
pub const SYS_FUTEX: usize = 98;
/// `set_robust_list(head, len)` — register the thread's robust futex list head.
pub const SYS_SET_ROBUST_LIST: usize = 99;
/// `get_robust_list(pid, head_ptr, len_ptr)` — retrieve a thread's robust futex list head.
pub const SYS_GET_ROBUST_LIST: usize = 100;
/// `nanosleep(req, rem)` — suspend execution for a relative duration.
pub const SYS_NANOSLEEP: usize = 101;
/// `getitimer(which, curr_value)` — read an interval timer value.
pub const SYS_GETITIMER: usize = 102;
/// `setitimer(which, new_value, old_value)` — arm or disarm an interval timer.
pub const SYS_SETITIMER: usize = 103;
/// `kexec_load(entry, nr_segments, segments, flags)` — load a new kernel image for reboot.
pub const SYS_KEXEC_LOAD: usize = 104;
/// `init_module(module_image, len, param_values)` — load a kernel module from memory.
pub const SYS_INIT_MODULE: usize = 105;
/// `delete_module(name, flags)` — unload a kernel module.
pub const SYS_DELETE_MODULE: usize = 106;
/// `timer_create(clockid, sevp, timerid)` — create a POSIX per-process interval timer.
pub const SYS_TIMER_CREATE: usize = 107;
/// `timer_gettime(timerid, curr_value)` — fetch remaining time of a POSIX timer.
pub const SYS_TIMER_GETTIME: usize = 108;
/// `timer_getoverrun(timerid)` — retrieve overrun count for a POSIX timer.
pub const SYS_TIMER_GETOVERRUN: usize = 109;
/// `timer_settime(timerid, flags, new_value, old_value)` — arm or disarm a POSIX timer.
pub const SYS_TIMER_SETTIME: usize = 110;
/// `timer_delete(timerid)` — delete a POSIX per-process timer.
pub const SYS_TIMER_DELETE: usize = 111;
/// `clock_settime(clockid, tp)` — set the time of the specified clock.
pub const SYS_CLOCK_SETTIME: usize = 112;
/// `clock_gettime(clockid, tp)` — read the time of the specified clock.
pub const SYS_CLOCK_GETTIME: usize = 113;
/// `clock_getres(clockid, res)` — retrieve the resolution of the specified clock.
pub const SYS_CLOCK_GETRES: usize = 114;
/// `clock_nanosleep(clockid, flags, request, remain)` — high-resolution sleep on a chosen clock.
pub const SYS_CLOCK_NANOSLEEP: usize = 115;
/// `syslog(type, bufp, len)` — read or control the kernel printk ring buffer.
pub const SYS_SYSLOG: usize = 116;
/// `ptrace(request, pid, addr, data)` — inspect and trace another process.
pub const SYS_PTRACE: usize = 117;
/// `sched_setparam(pid, param)` — set scheduling parameters for a thread.
pub const SYS_SCHED_SETPARAM: usize = 118;
/// `sched_setscheduler(pid, policy, param)` — set scheduling policy and parameters.
pub const SYS_SCHED_SETSCHEDULER: usize = 119;
/// `sched_getscheduler(pid)` — query scheduling policy for a thread.
pub const SYS_SCHED_GETSCHEDULER: usize = 120;
/// `sched_getparam(pid, param)` — query scheduling parameters for a thread.
pub const SYS_SCHED_GETPARAM: usize = 121;
/// `sched_setaffinity(pid, cpusetsize, mask)` — set a thread's CPU affinity mask.
pub const SYS_SCHED_SETAFFINITY: usize = 122;
/// `sched_getaffinity(pid, cpusetsize, mask)` — retrieve a thread's CPU affinity mask.
pub const SYS_SCHED_GETAFFINITY: usize = 123;
/// `sched_yield()` — relinquish the processor voluntarily.
pub const SYS_SCHED_YIELD: usize = 124;
/// `sched_get_priority_max(policy)` — return maximum static priority for a scheduling policy.
pub const SYS_SCHED_GET_PRIORITY_MAX: usize = 125;
/// `sched_get_priority_min(policy)` — return minimum static priority for a scheduling policy.
pub const SYS_SCHED_GET_PRIORITY_MIN: usize = 126;
/// `sched_rr_get_interval(pid, tp)` — get the round-robin time quantum for a thread.
pub const SYS_SCHED_RR_GET_INTERVAL: usize = 127;
/// `restart_syscall()` — resume an interrupted restartable syscall.
pub const SYS_RESTART_SYSCALL: usize = 128;
/// `kill(pid, sig)` — send a signal to a process or process group.
pub const SYS_KILL: usize = 129;
/// `tkill(tid, sig)` — send a signal to a specific thread (deprecated in favor of `tgkill`).
pub const SYS_TKILL: usize = 130;
/// `tgkill(tgid, tid, sig)` — send a signal to thread `tid` within thread group `tgid`.
pub const SYS_TGKILL: usize = 131;
/// `sigaltstack(ss, old_ss)` — get or set the alternate signal stack.
pub const SYS_SIGALTSTACK: usize = 132;
/// `rt_sigsuspend(mask, sigsetsize)` — temporarily replace signal mask and wait for a signal.
pub const SYS_RT_SIGSUSPEND: usize = 133;
/// `rt_sigaction(signum, act, oldact, sigsetsize)` — examine or change a signal action.
pub const SYS_RT_SIGACTION: usize = 134;
/// `rt_sigprocmask(how, set, oldset, sigsetsize)` — examine or change blocked signals.
pub const SYS_RT_SIGPROCMASK: usize = 135;
/// `rt_sigpending(set, sigsetsize)` — retrieve the set of pending blocked signals.
pub const SYS_RT_SIGPENDING: usize = 136;
/// `rt_sigtimedwait(set, info, timeout, sigsetsize)` — synchronously wait for a queued signal.
pub const SYS_RT_SIGTIMEDWAIT: usize = 137;
/// `rt_sigqueueinfo(tgid, sig, info)` — queue a signal with metadata to a process.
pub const SYS_RT_SIGQUEUEINFO: usize = 138;
/// `rt_sigreturn()` — return from a signal handler and restore thread context.
pub const SYS_RT_SIGRETURN: usize = 139;
/// `setpriority(which, who, prio)` — set scheduling nice value.
pub const SYS_SETPRIORITY: usize = 140;
/// `getpriority(which, who)` — get scheduling nice value.
pub const SYS_GETPRIORITY: usize = 141;
/// `reboot(magic, magic2, cmd, arg)` — reboot, halt, or enable/disable Ctrl-Alt-Del.
pub const SYS_REBOOT: usize = 142;
/// `setregid(rgid, egid)` — set real and effective group IDs.
pub const SYS_SETREGID: usize = 143;
/// `setgid(gid)` — set group identity of the calling process.
pub const SYS_SETGID: usize = 144;
/// `setreuid(ruid, euid)` — set real and effective user IDs.
pub const SYS_SETREUID: usize = 145;
/// `setuid(uid)` — set user identity of the calling process.
pub const SYS_SETUID: usize = 146;
/// `setresuid(ruid, euid, suid)` — set real, effective, and saved set-user-IDs.
pub const SYS_SETRESUID: usize = 147;
/// `getresuid(ruid, euid, suid)` — retrieve real, effective, and saved set-user-IDs.
pub const SYS_GETRESUID: usize = 148;
/// `setresgid(rgid, egid, sgid)` — set real, effective, and saved set-group-IDs.
pub const SYS_SETRESGID: usize = 149;
/// `getresgid(rgid, egid, sgid)` — retrieve real, effective, and saved set-group-IDs.
pub const SYS_GETRESGID: usize = 150;
/// `setfsuid(fsuid)` — set filesystem user ID used for permission checks.
pub const SYS_SETFSUID: usize = 151;
/// `setfsgid(fsgid)` — set filesystem group ID used for permission checks.
pub const SYS_SETFSGID: usize = 152;
/// `times(buf)` — retrieve process and waited-for child CPU times.
pub const SYS_TIMES: usize = 153;
/// `setpgid(pid, pgid)` — set process group ID.
pub const SYS_SETPGID: usize = 154;
/// `getpgid(pid)` — retrieve process group ID.
pub const SYS_GETPGID: usize = 155;
/// `getsid(pid)` — retrieve session ID.
pub const SYS_GETSID: usize = 156;
/// `setsid()` — create a new session and become its leader.
pub const SYS_SETSID: usize = 157;
/// `getgroups(size, list)` — get supplementary group IDs.
pub const SYS_GETGROUPS: usize = 158;
/// `setgroups(size, list)` — set supplementary group IDs.
pub const SYS_SETGROUPS: usize = 159;
/// `uname(buf)` — retrieve system name, release, version, and architecture strings.
pub const SYS_UNAME: usize = 160;
/// `sethostname(name, len)` — set the UTS hostname.
pub const SYS_SETHOSTNAME: usize = 161;
/// `setdomainname(name, len)` — set the UTS NIS/YP domain name.
pub const SYS_SETDOMAINNAME: usize = 162;
/// `getrlimit(resource, rlim)` — get resource soft and hard limits.
pub const SYS_GETRLIMIT: usize = 163;
/// `setrlimit(resource, rlim)` — set resource soft and hard limits.
pub const SYS_SETRLIMIT: usize = 164;
/// `getrusage(who, usage)` — retrieve resource usage statistics.
pub const SYS_GETRUSAGE: usize = 165;
/// `umask(mask)` — set the file mode creation mask and return the previous value.
pub const SYS_UMASK: usize = 166;
/// `prctl(option, arg2, arg3, arg4, arg5)` — perform process/thread control operations.
pub const SYS_PRCTL: usize = 167;
/// `getcpu(cpu, node, tcache)` — determine the CPU and NUMA node executing the caller.
pub const SYS_GETCPU: usize = 168;
/// `gettimeofday(tv, tz)` — get wall-clock time and legacy timezone.
pub const SYS_GETTIMEOFDAY: usize = 169;
/// `settimeofday(tv, tz)` — set wall-clock time and legacy timezone.
pub const SYS_SETTIMEOFDAY: usize = 170;
/// `adjtimex(buf)` — read or adjust kernel NTP clock discipline parameters.
pub const SYS_ADJTIMEX: usize = 171;
/// `getpid()` — return the calling process ID (thread group ID).
pub const SYS_GETPID: usize = 172;
/// `getppid()` — return the parent process ID.
pub const SYS_GETPPID: usize = 173;
/// `getuid()` — return the real user ID.
pub const SYS_GETUID: usize = 174;
/// `geteuid()` — return the effective user ID.
pub const SYS_GETEUID: usize = 175;
/// `getgid()` — return the real group ID.
pub const SYS_GETGID: usize = 176;
/// `getegid()` — return the effective group ID.
pub const SYS_GETEGID: usize = 177;
/// `gettid()` — return the calling thread ID.
pub const SYS_GETTID: usize = 178;
/// `sysinfo(info)` — retrieve system uptime, load averages, and memory statistics.
pub const SYS_SYSINFO: usize = 179;
/// `mq_open(name, oflag, mode, attr)` — open or create a POSIX message queue.
pub const SYS_MQ_OPEN: usize = 180;
/// `mq_unlink(name)` — remove a POSIX message queue name.
pub const SYS_MQ_UNLINK: usize = 181;
/// `mq_timedsend(mqdes, msg_ptr, msg_len, msg_prio, abs_timeout)` — send to a message queue with timeout.
pub const SYS_MQ_TIMEDSEND: usize = 182;
/// `mq_timedreceive(mqdes, msg_ptr, msg_len, msg_prio, abs_timeout)` — receive from a message queue with timeout.
pub const SYS_MQ_TIMEDRECEIVE: usize = 183;
/// `mq_notify(mqdes, sevp)` — register for notification when a message arrives.
pub const SYS_MQ_NOTIFY: usize = 184;
/// `mq_getsetattr(mqdes, newattr, oldattr)` — get or set POSIX message queue attributes.
pub const SYS_MQ_GETSETATTR: usize = 185;
/// `msgget(key, msgflg)` — get a System V message queue identifier.
pub const SYS_MSGGET: usize = 186;
/// `msgctl(msqid, cmd, buf)` — perform System V message queue control operations.
pub const SYS_MSGCTL: usize = 187;
/// `msgrcv(msqid, msgp, msgsz, msgtyp, msgflg)` — receive a System V message.
pub const SYS_MSGRCV: usize = 188;
/// `msgsnd(msqid, msgp, msgsz, msgflg)` — send a System V message.
pub const SYS_MSGSND: usize = 189;
/// `semget(key, nsems, semflg)` — get a System V semaphore set identifier.
pub const SYS_SEMGET: usize = 190;
/// `semctl(semid, semnum, cmd, arg)` — perform System V semaphore control operations.
pub const SYS_SEMCTL: usize = 191;
/// `semtimedop(semid, sops, nsops, timeout)` — perform System V semaphore operations with timeout.
pub const SYS_SEMTIMEDOP: usize = 192;
/// `semop(semid, sops, nsops)` — perform System V semaphore operations.
pub const SYS_SEMOP: usize = 193;
/// `shmget(key, size, shmflg)` — allocate or open a System V shared memory segment.
pub const SYS_SHMGET: usize = 194;
/// `shmctl(shmid, cmd, buf)` — perform System V shared memory control operations.
pub const SYS_SHMCTL: usize = 195;
/// `shmat(shmid, shmaddr, shmflg)` — attach a System V shared memory segment.
pub const SYS_SHMAT: usize = 196;
/// `shmdt(shmaddr)` — detach a System V shared memory segment.
pub const SYS_SHMDT: usize = 197;
/// `socket(domain, type, protocol)` — create a communication endpoint socket.
pub const SYS_SOCKET: usize = 198;
/// `socketpair(domain, type, protocol, sv)` — create a pair of connected sockets.
pub const SYS_SOCKETPAIR: usize = 199;
/// `bind(sockfd, addr, addrlen)` — bind a local address to a socket.
pub const SYS_BIND: usize = 200;
/// `listen(sockfd, backlog)` — listen for incoming connections on a socket.
pub const SYS_LISTEN: usize = 201;
/// `accept(sockfd, addr, addrlen)` — accept a connection on a listening socket.
pub const SYS_ACCEPT: usize = 202;
/// `connect(sockfd, addr, addrlen)` — initiate a connection on a socket.
pub const SYS_CONNECT: usize = 203;
/// `getsockname(sockfd, addr, addrlen)` — retrieve the local address bound to a socket.
pub const SYS_GETSOCKNAME: usize = 204;
/// `getpeername(sockfd, addr, addrlen)` — retrieve the remote peer address of a socket.
pub const SYS_GETPEERNAME: usize = 205;
/// `sendto(sockfd, buf, len, flags, dest_addr, addrlen)` — send data on a socket.
pub const SYS_SENDTO: usize = 206;
/// `recvfrom(sockfd, buf, len, flags, src_addr, addrlen)` — receive data from a socket.
pub const SYS_RECVFROM: usize = 207;
/// `setsockopt(sockfd, level, optname, optval, optlen)` — set an option on a socket.
pub const SYS_SETSOCKOPT: usize = 208;
/// `getsockopt(sockfd, level, optname, optval, optlen)` — get an option from a socket.
pub const SYS_GETSOCKOPT: usize = 209;
/// `shutdown(sockfd, how)` — shut down send and/or receive on a socket.
pub const SYS_SHUTDOWN: usize = 210;
/// `sendmsg(sockfd, msg, flags)` — send a message with scatter/gather buffers and control data.
pub const SYS_SENDMSG: usize = 211;
/// `recvmsg(sockfd, msg, flags)` — receive a message with scatter/gather buffers and control data.
pub const SYS_RECVMSG: usize = 212;
/// `readahead(fd, offset, count)` — initiate page-cache read-ahead on a file range.
pub const SYS_READAHEAD: usize = 213;
/// `brk(addr)` — query or change the end of the process data segment.
pub const SYS_BRK: usize = 214;
/// `munmap(addr, length)` — unmap a range of virtual memory pages.
pub const SYS_MUNMAP: usize = 215;
/// `mremap(old_address, old_size, new_size, flags, new_address)` — resize or move a virtual mapping.
pub const SYS_MREMAP: usize = 216;
/// `add_key(type, description, payload, plen, keyring)` — add a key to the kernel keyring.
pub const SYS_ADD_KEY: usize = 217;
/// `request_key(type, description, callout_info, dest_keyring)` — request a key from the kernel.
pub const SYS_REQUEST_KEY: usize = 218;
/// `keyctl(operation, arg2, arg3, arg4, arg5)` — manipulate the kernel key management facility.
pub const SYS_KEYCTL: usize = 219;
/// `clone(flags, stack, ptid, tls, ctid)` — create a child process or thread.
pub const SYS_CLONE: usize = 220;
/// `execve(pathname, argv, envp)` — replace the current process image with a new executable.
pub const SYS_EXECVE: usize = 221;
/// `mmap(addr, length, prot, flags, fd, offset)` — map files or anonymous memory into virtual address space.
pub const SYS_MMAP: usize = 222;
/// `fadvise64(fd, offset, len, advice)` — declare an expected file access pattern.
pub const SYS_FADVISE64: usize = 223;
/// `swapon(path, swapflags)` — enable a swap file or device.
pub const SYS_SWAPON: usize = 224;
/// `swapoff(path)` — disable a swap file or device.
pub const SYS_SWAPOFF: usize = 225;
/// `mprotect(addr, len, prot)` — set protection bits on a virtual memory range.
pub const SYS_MPROTECT: usize = 226;
/// `msync(addr, length, flags)` — synchronize a file-backed mapping with storage.
pub const SYS_MSYNC: usize = 227;
/// `mlock(addr, len)` — lock pages in RAM to prevent paging out.
pub const SYS_MLOCK: usize = 228;
/// `munlock(addr, len)` — unlock previously locked memory pages.
pub const SYS_MUNLOCK: usize = 229;
/// `mlockall(flags)` — lock all current and/or future pages of the process in RAM.
pub const SYS_MLOCKALL: usize = 230;
/// `munlockall()` — unlock all pages of the calling process.
pub const SYS_MUNLOCKALL: usize = 231;
/// `mincore(addr, length, vec)` — determine which pages in a range are resident in RAM.
pub const SYS_MINCORE: usize = 232;
/// `madvise(addr, length, advice)` — give the kernel advice about virtual memory usage.
pub const SYS_MADVISE: usize = 233;
/// `remap_file_pages(addr, size, prot, pgoff, flags)` — legacy nonlinear file mapping (deprecated).
pub const SYS_REMAP_FILE_PAGES: usize = 234;
/// `mbind(addr, len, mode, nodemask, maxnode, flags)` — set NUMA memory policy for a range.
pub const SYS_MBIND: usize = 235;
/// `get_mempolicy(mode, nodemask, maxnode, addr, flags)` — retrieve NUMA memory policy.
pub const SYS_GET_MEMPOLICY: usize = 236;
/// `set_mempolicy(mode, nodemask, maxnode)` — set default thread NUMA memory policy.
pub const SYS_SET_MEMPOLICY: usize = 237;
/// `migrate_pages(pid, maxnode, old_nodes, new_nodes)` — move a process's pages between NUMA nodes.
pub const SYS_MIGRATE_PAGES: usize = 238;
/// `move_pages(pid, count, pages, nodes, status, flags)` — move individual pages to NUMA nodes.
pub const SYS_MOVE_PAGES: usize = 239;
/// `rt_tgsigqueueinfo(tgid, tid, sig, info)` — queue a signal with metadata to a specific thread.
pub const SYS_RT_TGSIGQUEUEINFO: usize = 240;
/// `perf_event_open(attr, pid, cpu, group_fd, flags)` — open a performance monitoring counter descriptor.
pub const SYS_PERF_EVENT_OPEN: usize = 241;
/// `accept4(sockfd, addr, addrlen, flags)` — accept a connection and apply socket flags atomically.
pub const SYS_ACCEPT4: usize = 242;
/// `recvmmsg(sockfd, msgvec, vlen, flags, timeout)` — receive multiple messages on a socket.
pub const SYS_RECVMMSG: usize = 243;
/// `wait4(pid, wstatus, options, rusage)` — wait for a child process to change state and collect usage.
pub const SYS_WAIT4: usize = 260;
/// `prlimit64(pid, resource, new_limit, old_limit)` — get and/or set 64-bit resource limits for a process.
pub const SYS_PRLIMIT64: usize = 261;
/// `fanotify_init(flags, event_f_flags)` — create and initialize a fanotify group.
pub const SYS_FANOTIFY_INIT: usize = 262;
/// `fanotify_mark(fanotify_fd, flags, mask, dirfd, pathname)` — add, remove, or modify a fanotify mark.
pub const SYS_FANOTIFY_MARK: usize = 263;
/// `name_to_handle_at(dirfd, pathname, handle, mount_id, flags)` — obtain a persistent file handle.
pub const SYS_NAME_TO_HANDLE_AT: usize = 264;
/// `open_by_handle_at(mount_fd, handle, flags)` — open a file via a persistent file handle.
pub const SYS_OPEN_BY_HANDLE_AT: usize = 265;
/// `clock_adjtime(clk_id, buf)` — tune a specific kernel clock.
pub const SYS_CLOCK_ADJTIME: usize = 266;
/// `syncfs(fd)` — flush all dirty data and metadata for the filesystem containing `fd`.
pub const SYS_SYNCFS: usize = 267;
/// `setns(fd, nstype)` — reassociate the calling thread with a namespace.
pub const SYS_SETNS: usize = 268;
/// `sendmmsg(sockfd, msgvec, vlen, flags)` — send multiple messages on a socket.
pub const SYS_SENDMMSG: usize = 269;
/// `process_vm_readv(pid, local_iov, liovcnt, remote_iov, riovcnt, flags)` — read another process's memory.
pub const SYS_PROCESS_VM_READV: usize = 270;
/// `process_vm_writev(pid, local_iov, liovcnt, remote_iov, riovcnt, flags)` — write another process's memory.
pub const SYS_PROCESS_VM_WRITEV: usize = 271;
/// `kcmp(pid1, pid2, type, idx1, idx2)` — compare whether two processes share a kernel resource.
pub const SYS_KCMP: usize = 272;
/// `finit_module(fd, param_values, flags)` — load a kernel module from an open file descriptor.
pub const SYS_FINIT_MODULE: usize = 273;
/// `sched_setattr(pid, attr, flags)` — set extended scheduling policy and attributes.
pub const SYS_SCHED_SETATTR: usize = 274;
/// `sched_getattr(pid, attr, size, flags)` — retrieve extended scheduling policy and attributes.
pub const SYS_SCHED_GETATTR: usize = 275;
/// `renameat2(olddirfd, oldpath, newdirfd, newpath, flags)` — rename a file with flags (e.g. `RENAME_NOREPLACE`).
pub const SYS_RENAMEAT2: usize = 276;
/// `seccomp(operation, flags, args)` — configure secure computing mode and BPF filters.
pub const SYS_SECCOMP: usize = 277;
/// `getrandom(buf, buflen, flags)` — fill a buffer with cryptographically secure random bytes.
pub const SYS_GETRANDOM: usize = 278;
/// `memfd_create(name, flags)` — create an anonymous RAM-backed file descriptor.
pub const SYS_MEMFD_CREATE: usize = 279;
/// `bpf(cmd, attr, size)` — perform an eBPF object or program operation.
pub const SYS_BPF: usize = 280;
/// `execveat(dirfd, pathname, argv, envp, flags)` — execute a program relative to `dirfd`.
pub const SYS_EXECVEAT: usize = 281;
/// `userfaultfd(flags)` — create a file descriptor for handling page faults in userspace.
pub const SYS_USERFAULTFD: usize = 282;
/// `membarrier(cmd, flags, cpu_id)` — issue memory barriers across threads of a process.
pub const SYS_MEMBARRIER: usize = 283;
/// `mlock2(addr, len, flags)` — lock pages in RAM with extended flags (e.g. `MLOCK_ONFAULT`).
pub const SYS_MLOCK2: usize = 284;
/// `copy_file_range(fd_in, off_in, fd_out, off_out, len, flags)` — copy data between two files in-kernel.
pub const SYS_COPY_FILE_RANGE: usize = 285;
/// `preadv2(fd, iov, iovcnt, offset, flags)` — scatter-read at an offset with per-call flags.
pub const SYS_PREADV2: usize = 286;
/// `pwritev2(fd, iov, iovcnt, offset, flags)` — gather-write at an offset with per-call flags.
pub const SYS_PWRITEV2: usize = 287;
/// `pkey_mprotect(addr, len, prot, pkey)` — set page protections and memory protection key.
pub const SYS_PKEY_MPROTECT: usize = 288;
/// `pkey_alloc(flags, access_rights)` — allocate a memory protection key.
pub const SYS_PKEY_ALLOC: usize = 289;
/// `pkey_free(pkey)` — free a memory protection key.
pub const SYS_PKEY_FREE: usize = 290;
/// `statx(dirfd, pathname, flags, mask, statxbuf)` — retrieve extended file metadata.
pub const SYS_STATX: usize = 291;
/// `io_pgetevents(ctx_id, min_nr, nr, events, timeout, usig)` — read AIO events with signal mask.
pub const SYS_IO_PGETEVENTS: usize = 292;
/// `rseq(rseq, rseq_len, flags, sig)` — register a restartable sequences ABI structure.
pub const SYS_RSEQ: usize = 293;
/// `kexec_file_load(kernel_fd, initrd_fd, cmdline_len, cmdline, flags)` — load a kernel image from file descriptors.
pub const SYS_KEXEC_FILE_LOAD: usize = 294;
/// `pidfd_send_signal(pidfd, sig, info, flags)` — send a signal to the process identified by `pidfd`.
pub const SYS_PIDFD_SEND_SIGNAL: usize = 424;
/// `io_uring_setup(entries, params)` — set up an `io_uring` submission/completion ring pair.
pub const SYS_IO_URING_SETUP: usize = 425;
/// `io_uring_enter(fd, to_submit, min_complete, flags, argp, argsz)` — submit and/or wait for `io_uring` work.
pub const SYS_IO_URING_ENTER: usize = 426;
/// `io_uring_register(fd, opcode, arg, nr_args)` — register buffers or files with an `io_uring` instance.
pub const SYS_IO_URING_REGISTER: usize = 427;
/// `open_tree(dfd, filename, flags)` — open a mount or mount tree as a file descriptor.
pub const SYS_OPEN_TREE: usize = 428;
/// `move_mount(from_dfd, from_pathname, to_dfd, to_pathname, flags)` — attach or move a mount.
pub const SYS_MOVE_MOUNT: usize = 429;
/// `fsopen(fs_name, flags)` — create a filesystem configuration context.
pub const SYS_FSOPEN: usize = 430;
/// `fsconfig(fd, cmd, key, value, aux)` — configure a filesystem context created by `fsopen`.
pub const SYS_FSCONFIG: usize = 431;
/// `fsmount(fs_fd, flags, attr_flags)` — create a detached mount object from a configured context.
pub const SYS_FSMOUNT: usize = 432;
/// `fspick(dfd, path, flags)` — open an existing superblock for reconfiguration.
pub const SYS_FSPICK: usize = 433;
/// `pidfd_open(pid, flags)` — obtain a file descriptor referring to process `pid`.
pub const SYS_PIDFD_OPEN: usize = 434;
/// `clone3(cl_args, size)` — create a child process or thread using an extensible `clone_args` struct.
pub const SYS_CLONE3: usize = 435;
/// `close_range(first, last, flags)` — close or unshare all file descriptors in `[first, last]`.
pub const SYS_CLOSE_RANGE: usize = 436;
/// `openat2(dirfd, pathname, how, size)` — open a file with extensible path resolution restrictions.
pub const SYS_OPENAT2: usize = 437;
/// `pidfd_getfd(pidfd, targetfd, flags)` — duplicate a file descriptor from another process.
pub const SYS_PIDFD_GETFD: usize = 438;
/// `faccessat2(dirfd, pathname, mode, flags)` — check file accessibility with flags (e.g. `AT_EACCESS`).
pub const SYS_FACCESSAT2: usize = 439;
/// `process_madvise(pidfd, iovec, vlen, advice, flags)` — give paging advice for another process's mappings.
pub const SYS_PROCESS_MADVISE: usize = 440;
/// `fchmodat2(dirfd, pathname, mode, flags)` — change permission bits relative to `dirfd` with flags.
pub const SYS_FCHMODAT2: usize = 452;

/// Human-readable name for an AArch64 Linux syscall number.
pub const fn syscall_name(nr: usize) -> &'static str {
    if nr <= SYS_GETUID {
        syscall_name_low(nr)
    } else {
        syscall_name_high(nr)
    }
}

const fn syscall_name_low(nr: usize) -> &'static str {
    match nr {
        SYS_IO_SETUP => "io_setup",
        SYS_IO_DESTROY => "io_destroy",
        SYS_IO_SUBMIT => "io_submit",
        SYS_IO_CANCEL => "io_cancel",
        SYS_IO_GETEVENTS => "io_getevents",
        SYS_SETXATTR => "setxattr",
        SYS_LSETXATTR => "lsetxattr",
        SYS_FSETXATTR => "fsetxattr",
        SYS_GETXATTR => "getxattr",
        SYS_LGETXATTR => "lgetxattr",
        SYS_FGETXATTR => "fgetxattr",
        SYS_LISTXATTR => "listxattr",
        SYS_LLISTXATTR => "llistxattr",
        SYS_FLISTXATTR => "flistxattr",
        SYS_REMOVEXATTR => "removexattr",
        SYS_LREMOVEXATTR => "lremovexattr",
        SYS_FREMOVEXATTR => "fremovexattr",
        SYS_GETCWD => "getcwd",
        SYS_LOOKUP_DCOOKIE => "lookup_dcookie",
        SYS_EVENTFD2 => "eventfd2",
        SYS_EPOLL_CREATE1 => "epoll_create1",
        SYS_EPOLL_CTL => "epoll_ctl",
        SYS_EPOLL_PWAIT => "epoll_pwait",
        SYS_DUP => "dup",
        SYS_DUP3 => "dup3",
        SYS_FCNTL => "fcntl",
        SYS_INOTIFY_INIT1 => "inotify_init1",
        SYS_INOTIFY_ADD_WATCH => "inotify_add_watch",
        SYS_INOTIFY_RM_WATCH => "inotify_rm_watch",
        SYS_IOCTL => "ioctl",
        SYS_IOPRIO_SET => "ioprio_set",
        SYS_IOPRIO_GET => "ioprio_get",
        SYS_FLOCK => "flock",
        SYS_MKNODAT => "mknodat",
        SYS_MKDIRAT => "mkdirat",
        SYS_UNLINKAT => "unlinkat",
        SYS_SYMLINKAT => "symlinkat",
        SYS_LINKAT => "linkat",
        SYS_RENAMEAT => "renameat",
        SYS_UMOUNT2 => "umount2",
        SYS_MOUNT => "mount",
        SYS_PIVOT_ROOT => "pivot_root",
        SYS_NFSSERVCTL => "nfsservctl",
        SYS_STATFS => "statfs",
        SYS_FSTATFS => "fstatfs",
        SYS_TRUNCATE => "truncate",
        SYS_FTRUNCATE => "ftruncate",
        SYS_FALLOCATE => "fallocate",
        SYS_FACCESSAT => "faccessat",
        SYS_CHDIR => "chdir",
        SYS_FCHDIR => "fchdir",
        SYS_CHROOT => "chroot",
        SYS_FCHMOD => "fchmod",
        SYS_FCHMODAT => "fchmodat",
        SYS_FCHOWNAT => "fchownat",
        SYS_FCHOWN => "fchown",
        SYS_OPENAT => "openat",
        SYS_CLOSE => "close",
        SYS_VHANGUP => "vhangup",
        SYS_PIPE2 => "pipe2",
        SYS_QUOTACTL => "quotactl",
        SYS_GETDENTS64 => "getdents64",
        SYS_LSEEK => "lseek",
        SYS_READ => "read",
        SYS_WRITE => "write",
        SYS_READV => "readv",
        SYS_WRITEV => "writev",
        SYS_PREAD64 => "pread64",
        SYS_PWRITE64 => "pwrite64",
        SYS_PREADV => "preadv",
        SYS_PWRITEV => "pwritev",
        SYS_SENDFILE => "sendfile",
        SYS_PSELECT6 => "pselect6",
        SYS_PPOLL => "ppoll",
        SYS_SIGNALFD4 => "signalfd4",
        SYS_VMSPLICE => "vmsplice",
        SYS_SPLICE => "splice",
        SYS_TEE => "tee",
        SYS_READLINKAT => "readlinkat",
        SYS_NEWFSTATAT => "newfstatat",
        SYS_FSTAT => "fstat",
        SYS_SYNC => "sync",
        SYS_FSYNC => "fsync",
        SYS_FDATASYNC => "fdatasync",
        SYS_SYNC_FILE_RANGE => "sync_file_range",
        SYS_TIMERFD_CREATE => "timerfd_create",
        SYS_TIMERFD_SETTIME => "timerfd_settime",
        SYS_TIMERFD_GETTIME => "timerfd_gettime",
        SYS_UTIMENSAT => "utimensat",
        SYS_ACCT => "acct",
        SYS_CAPGET => "capget",
        SYS_CAPSET => "capset",
        SYS_PERSONALITY => "personality",
        SYS_EXIT => "exit",
        SYS_EXIT_GROUP => "exit_group",
        SYS_WAITID => "waitid",
        SYS_SET_TID_ADDRESS => "set_tid_address",
        SYS_UNSHARE => "unshare",
        SYS_FUTEX => "futex",
        SYS_SET_ROBUST_LIST => "set_robust_list",
        SYS_GET_ROBUST_LIST => "get_robust_list",
        SYS_NANOSLEEP => "nanosleep",
        SYS_GETITIMER => "getitimer",
        SYS_SETITIMER => "setitimer",
        SYS_KEXEC_LOAD => "kexec_load",
        SYS_INIT_MODULE => "init_module",
        SYS_DELETE_MODULE => "delete_module",
        SYS_TIMER_CREATE => "timer_create",
        SYS_TIMER_GETTIME => "timer_gettime",
        SYS_TIMER_GETOVERRUN => "timer_getoverrun",
        SYS_TIMER_SETTIME => "timer_settime",
        SYS_TIMER_DELETE => "timer_delete",
        SYS_CLOCK_SETTIME => "clock_settime",
        SYS_CLOCK_GETTIME => "clock_gettime",
        SYS_CLOCK_GETRES => "clock_getres",
        SYS_CLOCK_NANOSLEEP => "clock_nanosleep",
        SYS_SYSLOG => "syslog",
        SYS_PTRACE => "ptrace",
        SYS_SCHED_SETPARAM => "sched_setparam",
        SYS_SCHED_SETSCHEDULER => "sched_setscheduler",
        SYS_SCHED_GETSCHEDULER => "sched_getscheduler",
        SYS_SCHED_GETPARAM => "sched_getparam",
        SYS_SCHED_SETAFFINITY => "sched_setaffinity",
        SYS_SCHED_GETAFFINITY => "sched_getaffinity",
        SYS_SCHED_YIELD => "sched_yield",
        SYS_SCHED_GET_PRIORITY_MAX => "sched_get_priority_max",
        SYS_SCHED_GET_PRIORITY_MIN => "sched_get_priority_min",
        SYS_SCHED_RR_GET_INTERVAL => "sched_rr_get_interval",
        SYS_RESTART_SYSCALL => "restart_syscall",
        SYS_KILL => "kill",
        SYS_TKILL => "tkill",
        SYS_TGKILL => "tgkill",
        SYS_SIGALTSTACK => "sigaltstack",
        SYS_RT_SIGSUSPEND => "rt_sigsuspend",
        SYS_RT_SIGACTION => "rt_sigaction",
        SYS_RT_SIGPROCMASK => "rt_sigprocmask",
        SYS_RT_SIGPENDING => "rt_sigpending",
        SYS_RT_SIGTIMEDWAIT => "rt_sigtimedwait",
        SYS_RT_SIGQUEUEINFO => "rt_sigqueueinfo",
        SYS_RT_SIGRETURN => "rt_sigreturn",
        SYS_SETPRIORITY => "setpriority",
        SYS_GETPRIORITY => "getpriority",
        SYS_REBOOT => "reboot",
        SYS_SETREGID => "setregid",
        SYS_SETGID => "setgid",
        SYS_SETREUID => "setreuid",
        SYS_SETUID => "setuid",
        SYS_SETRESUID => "setresuid",
        SYS_GETRESUID => "getresuid",
        SYS_SETRESGID => "setresgid",
        SYS_GETRESGID => "getresgid",
        SYS_SETFSUID => "setfsuid",
        SYS_SETFSGID => "setfsgid",
        SYS_TIMES => "times",
        SYS_SETPGID => "setpgid",
        SYS_GETPGID => "getpgid",
        SYS_GETSID => "getsid",
        SYS_SETSID => "setsid",
        SYS_GETGROUPS => "getgroups",
        SYS_SETGROUPS => "setgroups",
        SYS_UNAME => "uname",
        SYS_SETHOSTNAME => "sethostname",
        SYS_SETDOMAINNAME => "setdomainname",
        SYS_GETRLIMIT => "getrlimit",
        SYS_SETRLIMIT => "setrlimit",
        SYS_GETRUSAGE => "getrusage",
        SYS_UMASK => "umask",
        SYS_PRCTL => "prctl",
        SYS_GETCPU => "getcpu",
        SYS_GETTIMEOFDAY => "gettimeofday",
        SYS_SETTIMEOFDAY => "settimeofday",
        SYS_ADJTIMEX => "adjtimex",
        SYS_GETPID => "getpid",
        SYS_GETPPID => "getppid",
        SYS_GETUID => "getuid",
        _ => "unknown",
    }
}

const fn syscall_name_high(nr: usize) -> &'static str {
    match nr {
        SYS_GETEUID => "geteuid",
        SYS_GETGID => "getgid",
        SYS_GETEGID => "getegid",
        SYS_GETTID => "gettid",
        SYS_SYSINFO => "sysinfo",
        SYS_MQ_OPEN => "mq_open",
        SYS_MQ_UNLINK => "mq_unlink",
        SYS_MQ_TIMEDSEND => "mq_timedsend",
        SYS_MQ_TIMEDRECEIVE => "mq_timedreceive",
        SYS_MQ_NOTIFY => "mq_notify",
        SYS_MQ_GETSETATTR => "mq_getsetattr",
        SYS_MSGGET => "msgget",
        SYS_MSGCTL => "msgctl",
        SYS_MSGRCV => "msgrcv",
        SYS_MSGSND => "msgsnd",
        SYS_SEMGET => "semget",
        SYS_SEMCTL => "semctl",
        SYS_SEMTIMEDOP => "semtimedop",
        SYS_SEMOP => "semop",
        SYS_SHMGET => "shmget",
        SYS_SHMCTL => "shmctl",
        SYS_SHMAT => "shmat",
        SYS_SHMDT => "shmdt",
        SYS_SOCKET => "socket",
        SYS_SOCKETPAIR => "socketpair",
        SYS_BIND => "bind",
        SYS_LISTEN => "listen",
        SYS_ACCEPT => "accept",
        SYS_CONNECT => "connect",
        SYS_GETSOCKNAME => "getsockname",
        SYS_GETPEERNAME => "getpeername",
        SYS_SENDTO => "sendto",
        SYS_RECVFROM => "recvfrom",
        SYS_SETSOCKOPT => "setsockopt",
        SYS_GETSOCKOPT => "getsockopt",
        SYS_SHUTDOWN => "shutdown",
        SYS_SENDMSG => "sendmsg",
        SYS_RECVMSG => "recvmsg",
        SYS_READAHEAD => "readahead",
        SYS_BRK => "brk",
        SYS_MUNMAP => "munmap",
        SYS_MREMAP => "mremap",
        SYS_ADD_KEY => "add_key",
        SYS_REQUEST_KEY => "request_key",
        SYS_KEYCTL => "keyctl",
        SYS_CLONE => "clone",
        SYS_EXECVE => "execve",
        SYS_MMAP => "mmap",
        SYS_FADVISE64 => "fadvise64",
        SYS_SWAPON => "swapon",
        SYS_SWAPOFF => "swapoff",
        SYS_MPROTECT => "mprotect",
        SYS_MSYNC => "msync",
        SYS_MLOCK => "mlock",
        SYS_MUNLOCK => "munlock",
        SYS_MLOCKALL => "mlockall",
        SYS_MUNLOCKALL => "munlockall",
        SYS_MINCORE => "mincore",
        SYS_MADVISE => "madvise",
        SYS_REMAP_FILE_PAGES => "remap_file_pages",
        SYS_MBIND => "mbind",
        SYS_GET_MEMPOLICY => "get_mempolicy",
        SYS_SET_MEMPOLICY => "set_mempolicy",
        SYS_MIGRATE_PAGES => "migrate_pages",
        SYS_MOVE_PAGES => "move_pages",
        SYS_RT_TGSIGQUEUEINFO => "rt_tgsigqueueinfo",
        SYS_PERF_EVENT_OPEN => "perf_event_open",
        SYS_ACCEPT4 => "accept4",
        SYS_RECVMMSG => "recvmmsg",
        SYS_WAIT4 => "wait4",
        SYS_PRLIMIT64 => "prlimit64",
        SYS_FANOTIFY_INIT => "fanotify_init",
        SYS_FANOTIFY_MARK => "fanotify_mark",
        SYS_NAME_TO_HANDLE_AT => "name_to_handle_at",
        SYS_OPEN_BY_HANDLE_AT => "open_by_handle_at",
        SYS_CLOCK_ADJTIME => "clock_adjtime",
        SYS_SYNCFS => "syncfs",
        SYS_SETNS => "setns",
        SYS_SENDMMSG => "sendmmsg",
        SYS_PROCESS_VM_READV => "process_vm_readv",
        SYS_PROCESS_VM_WRITEV => "process_vm_writev",
        SYS_KCMP => "kcmp",
        SYS_FINIT_MODULE => "finit_module",
        SYS_SCHED_SETATTR => "sched_setattr",
        SYS_SCHED_GETATTR => "sched_getattr",
        SYS_RENAMEAT2 => "renameat2",
        SYS_SECCOMP => "seccomp",
        SYS_GETRANDOM => "getrandom",
        SYS_MEMFD_CREATE => "memfd_create",
        SYS_BPF => "bpf",
        SYS_EXECVEAT => "execveat",
        SYS_USERFAULTFD => "userfaultfd",
        SYS_MEMBARRIER => "membarrier",
        SYS_MLOCK2 => "mlock2",
        SYS_COPY_FILE_RANGE => "copy_file_range",
        SYS_PREADV2 => "preadv2",
        SYS_PWRITEV2 => "pwritev2",
        SYS_PKEY_MPROTECT => "pkey_mprotect",
        SYS_PKEY_ALLOC => "pkey_alloc",
        SYS_PKEY_FREE => "pkey_free",
        SYS_STATX => "statx",
        SYS_IO_PGETEVENTS => "io_pgetevents",
        SYS_RSEQ => "rseq",
        SYS_KEXEC_FILE_LOAD => "kexec_file_load",
        SYS_PIDFD_SEND_SIGNAL => "pidfd_send_signal",
        SYS_IO_URING_SETUP => "io_uring_setup",
        SYS_IO_URING_ENTER => "io_uring_enter",
        SYS_IO_URING_REGISTER => "io_uring_register",
        SYS_OPEN_TREE => "open_tree",
        SYS_MOVE_MOUNT => "move_mount",
        SYS_FSOPEN => "fsopen",
        SYS_FSCONFIG => "fsconfig",
        SYS_FSMOUNT => "fsmount",
        SYS_FSPICK => "fspick",
        SYS_PIDFD_OPEN => "pidfd_open",
        SYS_CLONE3 => "clone3",
        SYS_CLOSE_RANGE => "close_range",
        SYS_OPENAT2 => "openat2",
        SYS_PIDFD_GETFD => "pidfd_getfd",
        SYS_FACCESSAT2 => "faccessat2",
        SYS_PROCESS_MADVISE => "process_madvise",
        SYS_FCHMODAT2 => "fchmodat2",
        _ => "unknown",
    }
}
