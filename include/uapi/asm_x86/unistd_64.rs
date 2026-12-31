//! x86-64 Linux system call number table.
//!
//! Covers 0..=334, 424..=440, and 452 (`fchmodat2`). Unlike AArch64, x86-64
//! also keeps the legacy non-`*at` calls (`open`, `stat`, `fork`, ...).

/// `read(fd, buf, count)` — read bytes from a file descriptor into `buf`.
pub const SYS_READ: usize = 0;
/// `write(fd, buf, count)` — write bytes from `buf` to a file descriptor.
pub const SYS_WRITE: usize = 1;
/// `open(path, flags, mode)` — open or create a file.
pub const SYS_OPEN: usize = 2;
/// `close(fd)` — close an open file descriptor.
pub const SYS_CLOSE: usize = 3;
/// `stat(path, statbuf)` — get file status, following symlinks.
pub const SYS_STAT: usize = 4;
/// `fstat(fd, statbuf)` — retrieve `struct stat` for an open file descriptor.
pub const SYS_FSTAT: usize = 5;
/// `lstat(path, statbuf)` — get file status without following symlinks.
pub const SYS_LSTAT: usize = 6;
/// `poll(fds, nfds, timeout_ms)` — wait for events on descriptors.
pub const SYS_POLL: usize = 7;
/// `lseek(fd, offset, whence)` — reposition a file descriptor's read/write offset.
pub const SYS_LSEEK: usize = 8;
/// `mmap(addr, length, prot, flags, fd, offset)` — map files or anonymous memory into virtual address space.
pub const SYS_MMAP: usize = 9;
/// `mprotect(addr, len, prot)` — set protection bits on a virtual memory range.
pub const SYS_MPROTECT: usize = 10;
/// `munmap(addr, length)` — unmap a range of virtual memory pages.
pub const SYS_MUNMAP: usize = 11;
/// `brk(addr)` — query or change the end of the process data segment.
pub const SYS_BRK: usize = 12;
/// `rt_sigaction(signum, act, oldact, sigsetsize)` — examine or change a signal action.
pub const SYS_RT_SIGACTION: usize = 13;
/// `rt_sigprocmask(how, set, oldset, sigsetsize)` — examine or change blocked signals.
pub const SYS_RT_SIGPROCMASK: usize = 14;
/// `rt_sigreturn()` — return from a signal handler and restore thread context.
pub const SYS_RT_SIGRETURN: usize = 15;
/// `ioctl(fd, request, arg)` — perform a device-specific I/O control operation.
pub const SYS_IOCTL: usize = 16;
/// `pread64(fd, buf, count, offset)` — read at a fixed offset without updating file position.
pub const SYS_PREAD64: usize = 17;
/// `pwrite64(fd, buf, count, offset)` — write at a fixed offset without updating file position.
pub const SYS_PWRITE64: usize = 18;
/// `readv(fd, iov, iovcnt)` — scatter-read from a file descriptor into multiple buffers.
pub const SYS_READV: usize = 19;
/// `writev(fd, iov, iovcnt)` — gather-write from multiple buffers to a file descriptor.
pub const SYS_WRITEV: usize = 20;
/// `access(path, mode)` — check file accessibility.
pub const SYS_ACCESS: usize = 21;
/// `pipe(pipefd)` — create a pipe.
pub const SYS_PIPE: usize = 22;
/// `select(nfds, readfds, writefds, exceptfds, timeout)` — synchronous I/O multiplexing.
pub const SYS_SELECT: usize = 23;
/// `sched_yield()` — relinquish the processor voluntarily.
pub const SYS_SCHED_YIELD: usize = 24;
/// `mremap(old_address, old_size, new_size, flags, new_address)` — resize or move a virtual mapping.
pub const SYS_MREMAP: usize = 25;
/// `msync(addr, length, flags)` — synchronize a file-backed mapping with storage.
pub const SYS_MSYNC: usize = 26;
/// `mincore(addr, length, vec)` — determine which pages in a range are resident in RAM.
pub const SYS_MINCORE: usize = 27;
/// `madvise(addr, length, advice)` — give the kernel advice about virtual memory usage.
pub const SYS_MADVISE: usize = 28;
/// `shmget(key, size, shmflg)` — allocate or open a System V shared memory segment.
pub const SYS_SHMGET: usize = 29;
/// `shmat(shmid, shmaddr, shmflg)` — attach a System V shared memory segment.
pub const SYS_SHMAT: usize = 30;
/// `shmctl(shmid, cmd, buf)` — perform System V shared memory control operations.
pub const SYS_SHMCTL: usize = 31;
/// `dup(oldfd)` — duplicate a file descriptor to the lowest free number.
pub const SYS_DUP: usize = 32;
/// `dup2(oldfd, newfd)` — duplicate a descriptor onto a chosen number.
pub const SYS_DUP2: usize = 33;
/// `pause()` — sleep until a signal is delivered.
pub const SYS_PAUSE: usize = 34;
/// `nanosleep(req, rem)` — suspend execution for a relative duration.
pub const SYS_NANOSLEEP: usize = 35;
/// `getitimer(which, curr_value)` — read an interval timer value.
pub const SYS_GETITIMER: usize = 36;
/// `alarm(seconds)` — schedule `SIGALRM`.
pub const SYS_ALARM: usize = 37;
/// `setitimer(which, new_value, old_value)` — arm or disarm an interval timer.
pub const SYS_SETITIMER: usize = 38;
/// `getpid()` — return the calling process ID (thread group ID).
pub const SYS_GETPID: usize = 39;
/// `sendfile(out_fd, in_fd, offset, count)` — transfer bytes directly between file descriptors.
pub const SYS_SENDFILE: usize = 40;
/// `socket(domain, type, protocol)` — create a communication endpoint socket.
pub const SYS_SOCKET: usize = 41;
/// `connect(sockfd, addr, addrlen)` — initiate a connection on a socket.
pub const SYS_CONNECT: usize = 42;
/// `accept(sockfd, addr, addrlen)` — accept a connection on a listening socket.
pub const SYS_ACCEPT: usize = 43;
/// `sendto(sockfd, buf, len, flags, dest_addr, addrlen)` — send data on a socket.
pub const SYS_SENDTO: usize = 44;
/// `recvfrom(sockfd, buf, len, flags, src_addr, addrlen)` — receive data from a socket.
pub const SYS_RECVFROM: usize = 45;
/// `sendmsg(sockfd, msg, flags)` — send a message with scatter/gather buffers and control data.
pub const SYS_SENDMSG: usize = 46;
/// `recvmsg(sockfd, msg, flags)` — receive a message with scatter/gather buffers and control data.
pub const SYS_RECVMSG: usize = 47;
/// `shutdown(sockfd, how)` — shut down send and/or receive on a socket.
pub const SYS_SHUTDOWN: usize = 48;
/// `bind(sockfd, addr, addrlen)` — bind a local address to a socket.
pub const SYS_BIND: usize = 49;
/// `listen(sockfd, backlog)` — listen for incoming connections on a socket.
pub const SYS_LISTEN: usize = 50;
/// `getsockname(sockfd, addr, addrlen)` — retrieve the local address bound to a socket.
pub const SYS_GETSOCKNAME: usize = 51;
/// `getpeername(sockfd, addr, addrlen)` — retrieve the remote peer address of a socket.
pub const SYS_GETPEERNAME: usize = 52;
/// `socketpair(domain, type, protocol, sv)` — create a pair of connected sockets.
pub const SYS_SOCKETPAIR: usize = 53;
/// `setsockopt(sockfd, level, optname, optval, optlen)` — set an option on a socket.
pub const SYS_SETSOCKOPT: usize = 54;
/// `getsockopt(sockfd, level, optname, optval, optlen)` — get an option from a socket.
pub const SYS_GETSOCKOPT: usize = 55;
/// `clone(flags, stack, ptid, ctid, tls)` — create a child process or thread. The last two
/// arguments are swapped relative to AArch64.
pub const SYS_CLONE: usize = 56;
/// `fork()` — create a child process.
pub const SYS_FORK: usize = 57;
/// `vfork()` — create a child that borrows the parent's address space until exec or exit.
pub const SYS_VFORK: usize = 58;
/// `execve(pathname, argv, envp)` — replace the current process image with a new executable.
pub const SYS_EXECVE: usize = 59;
/// `exit(status)` — terminate the calling thread.
pub const SYS_EXIT: usize = 60;
/// `wait4(pid, wstatus, options, rusage)` — wait for a child process to change state and collect usage.
pub const SYS_WAIT4: usize = 61;
/// `kill(pid, sig)` — send a signal to a process or process group.
pub const SYS_KILL: usize = 62;
/// `uname(buf)` — retrieve system name, release, version, and architecture strings.
pub const SYS_UNAME: usize = 63;
/// `semget(key, nsems, semflg)` — get a System V semaphore set identifier.
pub const SYS_SEMGET: usize = 64;
/// `semop(semid, sops, nsops)` — perform System V semaphore operations.
pub const SYS_SEMOP: usize = 65;
/// `semctl(semid, semnum, cmd, arg)` — perform System V semaphore control operations.
pub const SYS_SEMCTL: usize = 66;
/// `shmdt(shmaddr)` — detach a System V shared memory segment.
pub const SYS_SHMDT: usize = 67;
/// `msgget(key, msgflg)` — get a System V message queue identifier.
pub const SYS_MSGGET: usize = 68;
/// `msgsnd(msqid, msgp, msgsz, msgflg)` — send a System V message.
pub const SYS_MSGSND: usize = 69;
/// `msgrcv(msqid, msgp, msgsz, msgtyp, msgflg)` — receive a System V message.
pub const SYS_MSGRCV: usize = 70;
/// `msgctl(msqid, cmd, buf)` — perform System V message queue control operations.
pub const SYS_MSGCTL: usize = 71;
/// `fcntl(fd, cmd, arg)` — manipulate file descriptor flags, locks, and status.
pub const SYS_FCNTL: usize = 72;
/// `flock(fd, operation)` — apply or remove an advisory lock on an open file.
pub const SYS_FLOCK: usize = 73;
/// `fsync(fd)` — flush a file's data and metadata to storage.
pub const SYS_FSYNC: usize = 74;
/// `fdatasync(fd)` — flush a file's data (and essential metadata) to storage.
pub const SYS_FDATASYNC: usize = 75;
/// `truncate(path, length)` — resize a file specified by path.
pub const SYS_TRUNCATE: usize = 76;
/// `ftruncate(fd, length)` — resize an open file descriptor.
pub const SYS_FTRUNCATE: usize = 77;
/// `getdents(fd, dirp, count)` — read directory entries in the legacy layout.
pub const SYS_GETDENTS: usize = 78;
/// `getcwd(buf, size)` — get the current working directory pathname.
pub const SYS_GETCWD: usize = 79;
/// `chdir(path)` — change the calling process's current working directory.
pub const SYS_CHDIR: usize = 80;
/// `fchdir(fd)` — change current working directory to the directory open on `fd`.
pub const SYS_FCHDIR: usize = 81;
/// `rename(oldpath, newpath)` — rename a file.
pub const SYS_RENAME: usize = 82;
/// `mkdir(path, mode)` — create a directory.
pub const SYS_MKDIR: usize = 83;
/// `rmdir(path)` — remove an empty directory.
pub const SYS_RMDIR: usize = 84;
/// `creat(path, mode)` — create or truncate a file.
pub const SYS_CREAT: usize = 85;
/// `link(oldpath, newpath)` — create a hard link.
pub const SYS_LINK: usize = 86;
/// `unlink(path)` — remove a directory entry.
pub const SYS_UNLINK: usize = 87;
/// `symlink(target, linkpath)` — create a symbolic link.
pub const SYS_SYMLINK: usize = 88;
/// `readlink(path, buf, bufsiz)` — read a symbolic link target.
pub const SYS_READLINK: usize = 89;
/// `chmod(path, mode)` — change file mode bits.
pub const SYS_CHMOD: usize = 90;
/// `fchmod(fd, mode)` — change permission bits of an open file.
pub const SYS_FCHMOD: usize = 91;
/// `chown(path, owner, group)` — change file ownership.
pub const SYS_CHOWN: usize = 92;
/// `fchown(fd, owner, group)` — change ownership of an open file.
pub const SYS_FCHOWN: usize = 93;
/// `lchown(path, owner, group)` — change ownership without following symlinks.
pub const SYS_LCHOWN: usize = 94;
/// `umask(mask)` — set the file mode creation mask and return the previous value.
pub const SYS_UMASK: usize = 95;
/// `gettimeofday(tv, tz)` — get wall-clock time and legacy timezone.
pub const SYS_GETTIMEOFDAY: usize = 96;
/// `getrlimit(resource, rlim)` — get resource soft and hard limits.
pub const SYS_GETRLIMIT: usize = 97;
/// `getrusage(who, usage)` — retrieve resource usage statistics.
pub const SYS_GETRUSAGE: usize = 98;
/// `sysinfo(info)` — retrieve system uptime, load averages, and memory statistics.
pub const SYS_SYSINFO: usize = 99;
/// `times(buf)` — retrieve process and waited-for child CPU times.
pub const SYS_TIMES: usize = 100;
/// `ptrace(request, pid, addr, data)` — inspect and trace another process.
pub const SYS_PTRACE: usize = 101;
/// `getuid()` — return the real user ID.
pub const SYS_GETUID: usize = 102;
/// `syslog(type, bufp, len)` — read or control the kernel printk ring buffer.
pub const SYS_SYSLOG: usize = 103;
/// `getgid()` — return the real group ID.
pub const SYS_GETGID: usize = 104;
/// `setuid(uid)` — set user identity of the calling process.
pub const SYS_SETUID: usize = 105;
/// `setgid(gid)` — set group identity of the calling process.
pub const SYS_SETGID: usize = 106;
/// `geteuid()` — return the effective user ID.
pub const SYS_GETEUID: usize = 107;
/// `getegid()` — return the effective group ID.
pub const SYS_GETEGID: usize = 108;
/// `setpgid(pid, pgid)` — set process group ID.
pub const SYS_SETPGID: usize = 109;
/// `getppid()` — return the parent process ID.
pub const SYS_GETPPID: usize = 110;
/// `getpgrp()` — get the calling process's group ID.
pub const SYS_GETPGRP: usize = 111;
/// `setsid()` — create a new session and become its leader.
pub const SYS_SETSID: usize = 112;
/// `setreuid(ruid, euid)` — set real and effective user IDs.
pub const SYS_SETREUID: usize = 113;
/// `setregid(rgid, egid)` — set real and effective group IDs.
pub const SYS_SETREGID: usize = 114;
/// `getgroups(size, list)` — get supplementary group IDs.
pub const SYS_GETGROUPS: usize = 115;
/// `setgroups(size, list)` — set supplementary group IDs.
pub const SYS_SETGROUPS: usize = 116;
/// `setresuid(ruid, euid, suid)` — set real, effective, and saved set-user-IDs.
pub const SYS_SETRESUID: usize = 117;
/// `getresuid(ruid, euid, suid)` — retrieve real, effective, and saved set-user-IDs.
pub const SYS_GETRESUID: usize = 118;
/// `setresgid(rgid, egid, sgid)` — set real, effective, and saved set-group-IDs.
pub const SYS_SETRESGID: usize = 119;
/// `getresgid(rgid, egid, sgid)` — retrieve real, effective, and saved set-group-IDs.
pub const SYS_GETRESGID: usize = 120;
/// `getpgid(pid)` — retrieve process group ID.
pub const SYS_GETPGID: usize = 121;
/// `setfsuid(fsuid)` — set filesystem user ID used for permission checks.
pub const SYS_SETFSUID: usize = 122;
/// `setfsgid(fsgid)` — set filesystem group ID used for permission checks.
pub const SYS_SETFSGID: usize = 123;
/// `getsid(pid)` — retrieve session ID.
pub const SYS_GETSID: usize = 124;
/// `capget(hdrp, datap)` — read Linux capability sets.
pub const SYS_CAPGET: usize = 125;
/// `capset(hdrp, datap)` — modify Linux capability sets.
pub const SYS_CAPSET: usize = 126;
/// `rt_sigpending(set, sigsetsize)` — retrieve the set of pending blocked signals.
pub const SYS_RT_SIGPENDING: usize = 127;
/// `rt_sigtimedwait(set, info, timeout, sigsetsize)` — synchronously wait for a queued signal.
pub const SYS_RT_SIGTIMEDWAIT: usize = 128;
/// `rt_sigqueueinfo(tgid, sig, info)` — queue a signal with metadata to a process.
pub const SYS_RT_SIGQUEUEINFO: usize = 129;
/// `rt_sigsuspend(mask, sigsetsize)` — temporarily replace signal mask and wait for a signal.
pub const SYS_RT_SIGSUSPEND: usize = 130;
/// `sigaltstack(ss, old_ss)` — get or set the alternate signal stack.
pub const SYS_SIGALTSTACK: usize = 131;
/// `utime(path, times)` — set access and modification times.
pub const SYS_UTIME: usize = 132;
/// `mknod(path, mode, dev)` — create a filesystem node.
pub const SYS_MKNOD: usize = 133;
/// `uselib(library)` — obsolete shared library loader.
pub const SYS_USELIB: usize = 134;
/// `personality(persona)` — set or query the process execution domain.
pub const SYS_PERSONALITY: usize = 135;
/// `ustat(dev, ubuf)` — obsolete filesystem statistics.
pub const SYS_USTAT: usize = 136;
/// `statfs(path, buf)` — retrieve filesystem statistics for `path`.
pub const SYS_STATFS: usize = 137;
/// `fstatfs(fd, buf)` — retrieve filesystem statistics for an open descriptor.
pub const SYS_FSTATFS: usize = 138;
/// `sysfs(option, arg1, arg2)` — obsolete filesystem type query.
pub const SYS_SYSFS: usize = 139;
/// `getpriority(which, who)` — get scheduling nice value.
pub const SYS_GETPRIORITY: usize = 140;
/// `setpriority(which, who, prio)` — set scheduling nice value.
pub const SYS_SETPRIORITY: usize = 141;
/// `sched_setparam(pid, param)` — set scheduling parameters for a thread.
pub const SYS_SCHED_SETPARAM: usize = 142;
/// `sched_getparam(pid, param)` — query scheduling parameters for a thread.
pub const SYS_SCHED_GETPARAM: usize = 143;
/// `sched_setscheduler(pid, policy, param)` — set scheduling policy and parameters.
pub const SYS_SCHED_SETSCHEDULER: usize = 144;
/// `sched_getscheduler(pid)` — query scheduling policy for a thread.
pub const SYS_SCHED_GETSCHEDULER: usize = 145;
/// `sched_get_priority_max(policy)` — return maximum static priority for a scheduling policy.
pub const SYS_SCHED_GET_PRIORITY_MAX: usize = 146;
/// `sched_get_priority_min(policy)` — return minimum static priority for a scheduling policy.
pub const SYS_SCHED_GET_PRIORITY_MIN: usize = 147;
/// `sched_rr_get_interval(pid, tp)` — get the round-robin time quantum for a thread.
pub const SYS_SCHED_RR_GET_INTERVAL: usize = 148;
/// `mlock(addr, len)` — lock pages in RAM to prevent paging out.
pub const SYS_MLOCK: usize = 149;
/// `munlock(addr, len)` — unlock previously locked memory pages.
pub const SYS_MUNLOCK: usize = 150;
/// `mlockall(flags)` — lock all current and/or future pages of the process in RAM.
pub const SYS_MLOCKALL: usize = 151;
/// `munlockall()` — unlock all pages of the calling process.
pub const SYS_MUNLOCKALL: usize = 152;
/// `vhangup()` — simulate a hangup on the controlling terminal.
pub const SYS_VHANGUP: usize = 153;
/// `modify_ldt(func, ptr, bytecount)` — read or write the local descriptor table.
pub const SYS_MODIFY_LDT: usize = 154;
/// `pivot_root(new_root, put_old)` — change the root mount of the calling namespace.
pub const SYS_PIVOT_ROOT: usize = 155;
/// `_sysctl(args)` — removed binary sysctl interface.
pub const SYS__SYSCTL: usize = 156;
/// `prctl(option, arg2, arg3, arg4, arg5)` — perform process/thread control operations.
pub const SYS_PRCTL: usize = 157;
/// `arch_prctl(code, addr)` — set architecture thread state such as the FS and GS bases.
pub const SYS_ARCH_PRCTL: usize = 158;
/// `adjtimex(buf)` — read or adjust kernel NTP clock discipline parameters.
pub const SYS_ADJTIMEX: usize = 159;
/// `setrlimit(resource, rlim)` — set resource soft and hard limits.
pub const SYS_SETRLIMIT: usize = 160;
/// `chroot(path)` — change the calling process's root directory.
pub const SYS_CHROOT: usize = 161;
/// `sync()` — flush all dirty filesystem buffers to storage.
pub const SYS_SYNC: usize = 162;
/// `acct(filename)` — enable or disable process accounting.
pub const SYS_ACCT: usize = 163;
/// `settimeofday(tv, tz)` — set wall-clock time and legacy timezone.
pub const SYS_SETTIMEOFDAY: usize = 164;
/// `mount(source, target, filesystemtype, mountflags, data)` — mount a filesystem.
pub const SYS_MOUNT: usize = 165;
/// `umount2(target, flags)` — unmount a filesystem with flags.
pub const SYS_UMOUNT2: usize = 166;
/// `swapon(path, swapflags)` — enable a swap file or device.
pub const SYS_SWAPON: usize = 167;
/// `swapoff(path)` — disable a swap file or device.
pub const SYS_SWAPOFF: usize = 168;
/// `reboot(magic, magic2, cmd, arg)` — reboot, halt, or enable/disable Ctrl-Alt-Del.
pub const SYS_REBOOT: usize = 169;
/// `sethostname(name, len)` — set the UTS hostname.
pub const SYS_SETHOSTNAME: usize = 170;
/// `setdomainname(name, len)` — set the UTS NIS/YP domain name.
pub const SYS_SETDOMAINNAME: usize = 171;
/// `iopl(level)` — change the I/O privilege level.
pub const SYS_IOPL: usize = 172;
/// `ioperm(from, num, turn_on)` — set I/O port permissions.
pub const SYS_IOPERM: usize = 173;
/// `create_module` — removed; reserved number.
pub const SYS_CREATE_MODULE: usize = 174;
/// `init_module(module_image, len, param_values)` — load a kernel module from memory.
pub const SYS_INIT_MODULE: usize = 175;
/// `delete_module(name, flags)` — unload a kernel module.
pub const SYS_DELETE_MODULE: usize = 176;
/// `get_kernel_syms` — removed; reserved number.
pub const SYS_GET_KERNEL_SYMS: usize = 177;
/// `query_module` — removed; reserved number.
pub const SYS_QUERY_MODULE: usize = 178;
/// `quotactl(cmd, special, id, addr)` — manipulate disk quota limits.
pub const SYS_QUOTACTL: usize = 179;
/// `nfsservctl(cmd, argp, resp)` — legacy NFS daemon control interface (removed in modern Linux).
pub const SYS_NFSSERVCTL: usize = 180;
/// `getpmsg` — unimplemented STREAMS call.
pub const SYS_GETPMSG: usize = 181;
/// `putpmsg` — unimplemented STREAMS call.
pub const SYS_PUTPMSG: usize = 182;
/// `afs_syscall` — unimplemented; reserved number.
pub const SYS_AFS_SYSCALL: usize = 183;
/// `tuxcall` — unimplemented; reserved number.
pub const SYS_TUXCALL: usize = 184;
/// `security` — unimplemented; reserved number.
pub const SYS_SECURITY: usize = 185;
/// `gettid()` — return the calling thread ID.
pub const SYS_GETTID: usize = 186;
/// `readahead(fd, offset, count)` — initiate page-cache read-ahead on a file range.
pub const SYS_READAHEAD: usize = 187;
/// `setxattr(path, name, value, size, flags)` — set an extended attribute on a file.
pub const SYS_SETXATTR: usize = 188;
/// `lsetxattr(path, name, value, size, flags)` — set an extended attribute without following symlinks.
pub const SYS_LSETXATTR: usize = 189;
/// `fsetxattr(fd, name, value, size, flags)` — set an extended attribute on an open descriptor.
pub const SYS_FSETXATTR: usize = 190;
/// `getxattr(path, name, value, size)` — retrieve an extended attribute value.
pub const SYS_GETXATTR: usize = 191;
/// `lgetxattr(path, name, value, size)` — retrieve an extended attribute without following symlinks.
pub const SYS_LGETXATTR: usize = 192;
/// `fgetxattr(fd, name, value, size)` — retrieve an extended attribute from an open descriptor.
pub const SYS_FGETXATTR: usize = 193;
/// `listxattr(path, list, size)` — list extended attribute names for a path.
pub const SYS_LISTXATTR: usize = 194;
/// `llistxattr(path, list, size)` — list extended attribute names without following symlinks.
pub const SYS_LLISTXATTR: usize = 195;
/// `flistxattr(fd, list, size)` — list extended attribute names for an open descriptor.
pub const SYS_FLISTXATTR: usize = 196;
/// `removexattr(path, name)` — remove an extended attribute from a path.
pub const SYS_REMOVEXATTR: usize = 197;
/// `lremovexattr(path, name)` — remove an extended attribute without following symlinks.
pub const SYS_LREMOVEXATTR: usize = 198;
/// `fremovexattr(fd, name)` — remove an extended attribute from an open descriptor.
pub const SYS_FREMOVEXATTR: usize = 199;
/// `tkill(tid, sig)` — send a signal to a specific thread (deprecated in favor of `tgkill`).
pub const SYS_TKILL: usize = 200;
/// `time(tloc)` — get seconds since the Unix epoch.
pub const SYS_TIME: usize = 201;
/// `futex(uaddr, op, val, timeout, uaddr2, val3)` — fast userspace locking and wait queues.
pub const SYS_FUTEX: usize = 202;
/// `sched_setaffinity(pid, cpusetsize, mask)` — set a thread's CPU affinity mask.
pub const SYS_SCHED_SETAFFINITY: usize = 203;
/// `sched_getaffinity(pid, cpusetsize, mask)` — retrieve a thread's CPU affinity mask.
pub const SYS_SCHED_GETAFFINITY: usize = 204;
/// `set_thread_area(u_info)` — set a thread-local storage descriptor (32-bit interface).
pub const SYS_SET_THREAD_AREA: usize = 205;
/// `io_setup(nr_events, ctx_idp)` — create an asynchronous I/O context.
pub const SYS_IO_SETUP: usize = 206;
/// `io_destroy(ctx_id)` — destroy an asynchronous I/O context.
pub const SYS_IO_DESTROY: usize = 207;
/// `io_getevents(ctx_id, min_nr, nr, events, timeout)` — read completed AIO events.
pub const SYS_IO_GETEVENTS: usize = 208;
/// `io_submit(ctx_id, nr, iocbpp)` — submit asynchronous I/O control blocks.
pub const SYS_IO_SUBMIT: usize = 209;
/// `io_cancel(ctx_id, iocb, result)` — cancel a pending asynchronous I/O operation.
pub const SYS_IO_CANCEL: usize = 210;
/// `get_thread_area(u_info)` — get a thread-local storage descriptor (32-bit interface).
pub const SYS_GET_THREAD_AREA: usize = 211;
/// `lookup_dcookie(cookie, buffer, len)` — return a directory entry path for a cookie.
pub const SYS_LOOKUP_DCOOKIE: usize = 212;
/// `epoll_create(size)` — create an epoll instance.
pub const SYS_EPOLL_CREATE: usize = 213;
/// `epoll_ctl_old` — unimplemented; reserved number.
pub const SYS_EPOLL_CTL_OLD: usize = 214;
/// `epoll_wait_old` — unimplemented; reserved number.
pub const SYS_EPOLL_WAIT_OLD: usize = 215;
/// `remap_file_pages(addr, size, prot, pgoff, flags)` — legacy nonlinear file mapping (deprecated).
pub const SYS_REMAP_FILE_PAGES: usize = 216;
/// `getdents64(fd, dirp, count)` — read `linux_dirent64` directory entries.
pub const SYS_GETDENTS64: usize = 217;
/// `set_tid_address(tidptr)` — set the `clear_child_tid` pointer and return caller TID.
pub const SYS_SET_TID_ADDRESS: usize = 218;
/// `restart_syscall()` — resume an interrupted restartable syscall.
pub const SYS_RESTART_SYSCALL: usize = 219;
/// `semtimedop(semid, sops, nsops, timeout)` — perform System V semaphore operations with timeout.
pub const SYS_SEMTIMEDOP: usize = 220;
/// `fadvise64(fd, offset, len, advice)` — declare an expected file access pattern.
pub const SYS_FADVISE64: usize = 221;
/// `timer_create(clockid, sevp, timerid)` — create a POSIX per-process interval timer.
pub const SYS_TIMER_CREATE: usize = 222;
/// `timer_settime(timerid, flags, new_value, old_value)` — arm or disarm a POSIX timer.
pub const SYS_TIMER_SETTIME: usize = 223;
/// `timer_gettime(timerid, curr_value)` — fetch remaining time of a POSIX timer.
pub const SYS_TIMER_GETTIME: usize = 224;
/// `timer_getoverrun(timerid)` — retrieve overrun count for a POSIX timer.
pub const SYS_TIMER_GETOVERRUN: usize = 225;
/// `timer_delete(timerid)` — delete a POSIX per-process timer.
pub const SYS_TIMER_DELETE: usize = 226;
/// `clock_settime(clockid, tp)` — set the time of the specified clock.
pub const SYS_CLOCK_SETTIME: usize = 227;
/// `clock_gettime(clockid, tp)` — read the time of the specified clock.
pub const SYS_CLOCK_GETTIME: usize = 228;
/// `clock_getres(clockid, res)` — retrieve the resolution of the specified clock.
pub const SYS_CLOCK_GETRES: usize = 229;
/// `clock_nanosleep(clockid, flags, request, remain)` — high-resolution sleep on a chosen clock.
pub const SYS_CLOCK_NANOSLEEP: usize = 230;
/// `exit_group(status)` — terminate all threads in the calling thread group.
pub const SYS_EXIT_GROUP: usize = 231;
/// `epoll_wait(epfd, events, maxevents, timeout_ms)` — wait for epoll events.
pub const SYS_EPOLL_WAIT: usize = 232;
/// `epoll_ctl(epfd, op, fd, event)` — control an epoll instance's interest list.
pub const SYS_EPOLL_CTL: usize = 233;
/// `tgkill(tgid, tid, sig)` — send a signal to thread `tid` within thread group `tgid`.
pub const SYS_TGKILL: usize = 234;
/// `utimes(path, times)` — set access and modification times with microseconds.
pub const SYS_UTIMES: usize = 235;
/// `vserver` — unimplemented; reserved number.
pub const SYS_VSERVER: usize = 236;
/// `mbind(addr, len, mode, nodemask, maxnode, flags)` — set NUMA memory policy for a range.
pub const SYS_MBIND: usize = 237;
/// `set_mempolicy(mode, nodemask, maxnode)` — set default thread NUMA memory policy.
pub const SYS_SET_MEMPOLICY: usize = 238;
/// `get_mempolicy(mode, nodemask, maxnode, addr, flags)` — retrieve NUMA memory policy.
pub const SYS_GET_MEMPOLICY: usize = 239;
/// `mq_open(name, oflag, mode, attr)` — open or create a POSIX message queue.
pub const SYS_MQ_OPEN: usize = 240;
/// `mq_unlink(name)` — remove a POSIX message queue name.
pub const SYS_MQ_UNLINK: usize = 241;
/// `mq_timedsend(mqdes, msg_ptr, msg_len, msg_prio, abs_timeout)` — send to a message queue with timeout.
pub const SYS_MQ_TIMEDSEND: usize = 242;
/// `mq_timedreceive(mqdes, msg_ptr, msg_len, msg_prio, abs_timeout)` — receive from a message queue with timeout.
pub const SYS_MQ_TIMEDRECEIVE: usize = 243;
/// `mq_notify(mqdes, sevp)` — register for notification when a message arrives.
pub const SYS_MQ_NOTIFY: usize = 244;
/// `mq_getsetattr(mqdes, newattr, oldattr)` — get or set POSIX message queue attributes.
pub const SYS_MQ_GETSETATTR: usize = 245;
/// `kexec_load(entry, nr_segments, segments, flags)` — load a new kernel image for reboot.
pub const SYS_KEXEC_LOAD: usize = 246;
/// `waitid(idtype, id, infop, options, rusage)` — wait for a child state change.
pub const SYS_WAITID: usize = 247;
/// `add_key(type, description, payload, plen, keyring)` — add a key to the kernel keyring.
pub const SYS_ADD_KEY: usize = 248;
/// `request_key(type, description, callout_info, dest_keyring)` — request a key from the kernel.
pub const SYS_REQUEST_KEY: usize = 249;
/// `keyctl(operation, arg2, arg3, arg4, arg5)` — manipulate the kernel key management facility.
pub const SYS_KEYCTL: usize = 250;
/// `ioprio_set(which, who, ioprio)` — set I/O scheduling class and priority.
pub const SYS_IOPRIO_SET: usize = 251;
/// `ioprio_get(which, who)` — get I/O scheduling class and priority.
pub const SYS_IOPRIO_GET: usize = 252;
/// `inotify_init()` — create an inotify instance.
pub const SYS_INOTIFY_INIT: usize = 253;
/// `inotify_add_watch(fd, pathname, mask)` — add or modify an inotify watch.
pub const SYS_INOTIFY_ADD_WATCH: usize = 254;
/// `inotify_rm_watch(fd, wd)` — remove an existing inotify watch.
pub const SYS_INOTIFY_RM_WATCH: usize = 255;
/// `migrate_pages(pid, maxnode, old_nodes, new_nodes)` — move a process's pages between NUMA nodes.
pub const SYS_MIGRATE_PAGES: usize = 256;
/// `openat(dirfd, pathname, flags, mode)` — open or create a file relative to `dirfd`.
pub const SYS_OPENAT: usize = 257;
/// `mkdirat(dirfd, pathname, mode)` — create a directory relative to `dirfd`.
pub const SYS_MKDIRAT: usize = 258;
/// `mknodat(dirfd, pathname, mode, dev)` — create a special or regular filesystem node.
pub const SYS_MKNODAT: usize = 259;
/// `fchownat(dirfd, pathname, owner, group, flags)` — change file ownership relative to `dirfd`.
pub const SYS_FCHOWNAT: usize = 260;
/// `futimesat(dirfd, path, times)` — set file times relative to a directory.
pub const SYS_FUTIMESAT: usize = 261;
/// `newfstatat(dirfd, pathname, statbuf, flags)` — retrieve `struct stat` relative to `dirfd`.
pub const SYS_NEWFSTATAT: usize = 262;
/// `unlinkat(dirfd, pathname, flags)` — remove a directory entry or empty directory.
pub const SYS_UNLINKAT: usize = 263;
/// `renameat(olddirfd, oldpath, newdirfd, newpath)` — rename or move a directory entry.
pub const SYS_RENAMEAT: usize = 264;
/// `linkat(olddirfd, oldpath, newdirfd, newpath, flags)` — create a hard link.
pub const SYS_LINKAT: usize = 265;
/// `symlinkat(target, newdirfd, linkpath)` — create a symbolic link relative to `newdirfd`.
pub const SYS_SYMLINKAT: usize = 266;
/// `readlinkat(dirfd, pathname, buf, bufsiz)` — read the target of a symbolic link.
pub const SYS_READLINKAT: usize = 267;
/// `fchmodat(dirfd, pathname, mode, flags)` — change permission bits relative to `dirfd`.
pub const SYS_FCHMODAT: usize = 268;
/// `faccessat(dirfd, pathname, mode)` — check user permissions for a path relative to `dirfd`.
pub const SYS_FACCESSAT: usize = 269;
/// `pselect6(nfds, readfds, writefds, exceptfds, timeout, sigmask)` — synchronous I/O multiplexing with signal mask.
pub const SYS_PSELECT6: usize = 270;
/// `ppoll(fds, nfds, tmo_p, sigmask, sigsetsize)` — wait for descriptor events with nanosecond timeout and signal mask.
pub const SYS_PPOLL: usize = 271;
/// `unshare(flags)` — disassociate parts of the calling process execution context.
pub const SYS_UNSHARE: usize = 272;
/// `set_robust_list(head, len)` — register the thread's robust futex list head.
pub const SYS_SET_ROBUST_LIST: usize = 273;
/// `get_robust_list(pid, head_ptr, len_ptr)` — retrieve a thread's robust futex list head.
pub const SYS_GET_ROBUST_LIST: usize = 274;
/// `splice(fd_in, off_in, fd_out, off_out, len, flags)` — move data between a pipe and another descriptor.
pub const SYS_SPLICE: usize = 275;
/// `tee(fd_in, fd_out, len, flags)` — duplicate data between two pipes without consuming it.
pub const SYS_TEE: usize = 276;
/// `sync_file_range(fd, offset, nbytes, flags)` — synchronize a byte range of a file with storage.
pub const SYS_SYNC_FILE_RANGE: usize = 277;
/// `vmsplice(fd, iov, nr_segs, flags)` — splice user pages into or out of a pipe.
pub const SYS_VMSPLICE: usize = 278;
/// `move_pages(pid, count, pages, nodes, status, flags)` — move individual pages to NUMA nodes.
pub const SYS_MOVE_PAGES: usize = 279;
/// `utimensat(dirfd, pathname, times, flags)` — update file timestamps with nanosecond precision.
pub const SYS_UTIMENSAT: usize = 280;
/// `epoll_pwait(epfd, events, maxevents, timeout, sigmask, sigsetsize)` — wait for epoll events with signal mask.
pub const SYS_EPOLL_PWAIT: usize = 281;
/// `signalfd(fd, mask, sizemask)` — receive signals through a descriptor.
pub const SYS_SIGNALFD: usize = 282;
/// `timerfd_create(clockid, flags)` — create a timer notification file descriptor.
pub const SYS_TIMERFD_CREATE: usize = 283;
/// `eventfd(initval)` — create an event notification descriptor.
pub const SYS_EVENTFD: usize = 284;
/// `fallocate(fd, mode, offset, len)` — manipulate allocated space for a file range.
pub const SYS_FALLOCATE: usize = 285;
/// `timerfd_settime(fd, flags, new_value, old_value)` — arm or disarm a timerfd.
pub const SYS_TIMERFD_SETTIME: usize = 286;
/// `timerfd_gettime(fd, curr_value)` — query remaining time on a timerfd.
pub const SYS_TIMERFD_GETTIME: usize = 287;
/// `accept4(sockfd, addr, addrlen, flags)` — accept a connection and apply socket flags atomically.
pub const SYS_ACCEPT4: usize = 288;
/// `signalfd4(ufd, mask, sizemask, flags)` — create or update a signal-receiving file descriptor.
pub const SYS_SIGNALFD4: usize = 289;
/// `eventfd2(initval, flags)` — create a file descriptor for event notification.
pub const SYS_EVENTFD2: usize = 290;
/// `epoll_create1(flags)` — open an epoll file descriptor.
pub const SYS_EPOLL_CREATE1: usize = 291;
/// `dup3(oldfd, newfd, flags)` — duplicate a file descriptor to `newfd` with flags.
pub const SYS_DUP3: usize = 292;
/// `pipe2(pipefd, flags)` — create a pipe pair with descriptor flags.
pub const SYS_PIPE2: usize = 293;
/// `inotify_init1(flags)` — initialize an inotify event queue descriptor.
pub const SYS_INOTIFY_INIT1: usize = 294;
/// `preadv(fd, iov, iovcnt, offset)` — scatter-read at a fixed offset.
pub const SYS_PREADV: usize = 295;
/// `pwritev(fd, iov, iovcnt, offset)` — gather-write at a fixed offset.
pub const SYS_PWRITEV: usize = 296;
/// `rt_tgsigqueueinfo(tgid, tid, sig, info)` — queue a signal with metadata to a specific thread.
pub const SYS_RT_TGSIGQUEUEINFO: usize = 297;
/// `perf_event_open(attr, pid, cpu, group_fd, flags)` — open a performance monitoring counter descriptor.
pub const SYS_PERF_EVENT_OPEN: usize = 298;
/// `recvmmsg(sockfd, msgvec, vlen, flags, timeout)` — receive multiple messages on a socket.
pub const SYS_RECVMMSG: usize = 299;
/// `fanotify_init(flags, event_f_flags)` — create and initialize a fanotify group.
pub const SYS_FANOTIFY_INIT: usize = 300;
/// `fanotify_mark(fanotify_fd, flags, mask, dirfd, pathname)` — add, remove, or modify a fanotify mark.
pub const SYS_FANOTIFY_MARK: usize = 301;
/// `prlimit64(pid, resource, new_limit, old_limit)` — get and/or set 64-bit resource limits for a process.
pub const SYS_PRLIMIT64: usize = 302;
/// `name_to_handle_at(dirfd, pathname, handle, mount_id, flags)` — obtain a persistent file handle.
pub const SYS_NAME_TO_HANDLE_AT: usize = 303;
/// `open_by_handle_at(mount_fd, handle, flags)` — open a file via a persistent file handle.
pub const SYS_OPEN_BY_HANDLE_AT: usize = 304;
/// `clock_adjtime(clk_id, buf)` — tune a specific kernel clock.
pub const SYS_CLOCK_ADJTIME: usize = 305;
/// `syncfs(fd)` — flush all dirty data and metadata for the filesystem containing `fd`.
pub const SYS_SYNCFS: usize = 306;
/// `sendmmsg(sockfd, msgvec, vlen, flags)` — send multiple messages on a socket.
pub const SYS_SENDMMSG: usize = 307;
/// `setns(fd, nstype)` — reassociate the calling thread with a namespace.
pub const SYS_SETNS: usize = 308;
/// `getcpu(cpu, node, tcache)` — determine the CPU and NUMA node executing the caller.
pub const SYS_GETCPU: usize = 309;
/// `process_vm_readv(pid, local_iov, liovcnt, remote_iov, riovcnt, flags)` — read another process's memory.
pub const SYS_PROCESS_VM_READV: usize = 310;
/// `process_vm_writev(pid, local_iov, liovcnt, remote_iov, riovcnt, flags)` — write another process's memory.
pub const SYS_PROCESS_VM_WRITEV: usize = 311;
/// `kcmp(pid1, pid2, type, idx1, idx2)` — compare whether two processes share a kernel resource.
pub const SYS_KCMP: usize = 312;
/// `finit_module(fd, param_values, flags)` — load a kernel module from an open file descriptor.
pub const SYS_FINIT_MODULE: usize = 313;
/// `sched_setattr(pid, attr, flags)` — set extended scheduling policy and attributes.
pub const SYS_SCHED_SETATTR: usize = 314;
/// `sched_getattr(pid, attr, size, flags)` — retrieve extended scheduling policy and attributes.
pub const SYS_SCHED_GETATTR: usize = 315;
/// `renameat2(olddirfd, oldpath, newdirfd, newpath, flags)` — rename a file with flags (e.g. `RENAME_NOREPLACE`).
pub const SYS_RENAMEAT2: usize = 316;
/// `seccomp(operation, flags, args)` — configure secure computing mode and BPF filters.
pub const SYS_SECCOMP: usize = 317;
/// `getrandom(buf, buflen, flags)` — fill a buffer with cryptographically secure random bytes.
pub const SYS_GETRANDOM: usize = 318;
/// `memfd_create(name, flags)` — create an anonymous RAM-backed file descriptor.
pub const SYS_MEMFD_CREATE: usize = 319;
/// `kexec_file_load(kernel_fd, initrd_fd, cmdline_len, cmdline, flags)` — load a kernel image from file descriptors.
pub const SYS_KEXEC_FILE_LOAD: usize = 320;
/// `bpf(cmd, attr, size)` — perform an eBPF object or program operation.
pub const SYS_BPF: usize = 321;
/// `execveat(dirfd, pathname, argv, envp, flags)` — execute a program relative to `dirfd`.
pub const SYS_EXECVEAT: usize = 322;
/// `userfaultfd(flags)` — create a file descriptor for handling page faults in userspace.
pub const SYS_USERFAULTFD: usize = 323;
/// `membarrier(cmd, flags, cpu_id)` — issue memory barriers across threads of a process.
pub const SYS_MEMBARRIER: usize = 324;
/// `mlock2(addr, len, flags)` — lock pages in RAM with extended flags (e.g. `MLOCK_ONFAULT`).
pub const SYS_MLOCK2: usize = 325;
/// `copy_file_range(fd_in, off_in, fd_out, off_out, len, flags)` — copy data between two files in-kernel.
pub const SYS_COPY_FILE_RANGE: usize = 326;
/// `preadv2(fd, iov, iovcnt, offset, flags)` — scatter-read at an offset with per-call flags.
pub const SYS_PREADV2: usize = 327;
/// `pwritev2(fd, iov, iovcnt, offset, flags)` — gather-write at an offset with per-call flags.
pub const SYS_PWRITEV2: usize = 328;
/// `pkey_mprotect(addr, len, prot, pkey)` — set page protections and memory protection key.
pub const SYS_PKEY_MPROTECT: usize = 329;
/// `pkey_alloc(flags, access_rights)` — allocate a memory protection key.
pub const SYS_PKEY_ALLOC: usize = 330;
/// `pkey_free(pkey)` — free a memory protection key.
pub const SYS_PKEY_FREE: usize = 331;
/// `statx(dirfd, pathname, flags, mask, statxbuf)` — retrieve extended file metadata.
pub const SYS_STATX: usize = 332;
/// `io_pgetevents(ctx_id, min_nr, nr, events, timeout, usig)` — read AIO events with signal mask.
pub const SYS_IO_PGETEVENTS: usize = 333;
/// `rseq(rseq, rseq_len, flags, sig)` — register a restartable sequences ABI structure.
pub const SYS_RSEQ: usize = 334;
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

/// Human-readable name for an x86-64 Linux syscall number.
pub const fn syscall_name(nr: usize) -> &'static str {
    if nr <= SYS_QUOTACTL {
        syscall_name_low(nr)
    } else {
        syscall_name_high(nr)
    }
}

const fn syscall_name_low(nr: usize) -> &'static str {
    match nr {
        SYS_READ => "read",
        SYS_WRITE => "write",
        SYS_OPEN => "open",
        SYS_CLOSE => "close",
        SYS_STAT => "stat",
        SYS_FSTAT => "fstat",
        SYS_LSTAT => "lstat",
        SYS_POLL => "poll",
        SYS_LSEEK => "lseek",
        SYS_MMAP => "mmap",
        SYS_MPROTECT => "mprotect",
        SYS_MUNMAP => "munmap",
        SYS_BRK => "brk",
        SYS_RT_SIGACTION => "rt_sigaction",
        SYS_RT_SIGPROCMASK => "rt_sigprocmask",
        SYS_RT_SIGRETURN => "rt_sigreturn",
        SYS_IOCTL => "ioctl",
        SYS_PREAD64 => "pread64",
        SYS_PWRITE64 => "pwrite64",
        SYS_READV => "readv",
        SYS_WRITEV => "writev",
        SYS_ACCESS => "access",
        SYS_PIPE => "pipe",
        SYS_SELECT => "select",
        SYS_SCHED_YIELD => "sched_yield",
        SYS_MREMAP => "mremap",
        SYS_MSYNC => "msync",
        SYS_MINCORE => "mincore",
        SYS_MADVISE => "madvise",
        SYS_SHMGET => "shmget",
        SYS_SHMAT => "shmat",
        SYS_SHMCTL => "shmctl",
        SYS_DUP => "dup",
        SYS_DUP2 => "dup2",
        SYS_PAUSE => "pause",
        SYS_NANOSLEEP => "nanosleep",
        SYS_GETITIMER => "getitimer",
        SYS_ALARM => "alarm",
        SYS_SETITIMER => "setitimer",
        SYS_GETPID => "getpid",
        SYS_SENDFILE => "sendfile",
        SYS_SOCKET => "socket",
        SYS_CONNECT => "connect",
        SYS_ACCEPT => "accept",
        SYS_SENDTO => "sendto",
        SYS_RECVFROM => "recvfrom",
        SYS_SENDMSG => "sendmsg",
        SYS_RECVMSG => "recvmsg",
        SYS_SHUTDOWN => "shutdown",
        SYS_BIND => "bind",
        SYS_LISTEN => "listen",
        SYS_GETSOCKNAME => "getsockname",
        SYS_GETPEERNAME => "getpeername",
        SYS_SOCKETPAIR => "socketpair",
        SYS_SETSOCKOPT => "setsockopt",
        SYS_GETSOCKOPT => "getsockopt",
        SYS_CLONE => "clone",
        SYS_FORK => "fork",
        SYS_VFORK => "vfork",
        SYS_EXECVE => "execve",
        SYS_EXIT => "exit",
        SYS_WAIT4 => "wait4",
        SYS_KILL => "kill",
        SYS_UNAME => "uname",
        SYS_SEMGET => "semget",
        SYS_SEMOP => "semop",
        SYS_SEMCTL => "semctl",
        SYS_SHMDT => "shmdt",
        SYS_MSGGET => "msgget",
        SYS_MSGSND => "msgsnd",
        SYS_MSGRCV => "msgrcv",
        SYS_MSGCTL => "msgctl",
        SYS_FCNTL => "fcntl",
        SYS_FLOCK => "flock",
        SYS_FSYNC => "fsync",
        SYS_FDATASYNC => "fdatasync",
        SYS_TRUNCATE => "truncate",
        SYS_FTRUNCATE => "ftruncate",
        SYS_GETDENTS => "getdents",
        SYS_GETCWD => "getcwd",
        SYS_CHDIR => "chdir",
        SYS_FCHDIR => "fchdir",
        SYS_RENAME => "rename",
        SYS_MKDIR => "mkdir",
        SYS_RMDIR => "rmdir",
        SYS_CREAT => "creat",
        SYS_LINK => "link",
        SYS_UNLINK => "unlink",
        SYS_SYMLINK => "symlink",
        SYS_READLINK => "readlink",
        SYS_CHMOD => "chmod",
        SYS_FCHMOD => "fchmod",
        SYS_CHOWN => "chown",
        SYS_FCHOWN => "fchown",
        SYS_LCHOWN => "lchown",
        SYS_UMASK => "umask",
        SYS_GETTIMEOFDAY => "gettimeofday",
        SYS_GETRLIMIT => "getrlimit",
        SYS_GETRUSAGE => "getrusage",
        SYS_SYSINFO => "sysinfo",
        SYS_TIMES => "times",
        SYS_PTRACE => "ptrace",
        SYS_GETUID => "getuid",
        SYS_SYSLOG => "syslog",
        SYS_GETGID => "getgid",
        SYS_SETUID => "setuid",
        SYS_SETGID => "setgid",
        SYS_GETEUID => "geteuid",
        SYS_GETEGID => "getegid",
        SYS_SETPGID => "setpgid",
        SYS_GETPPID => "getppid",
        SYS_GETPGRP => "getpgrp",
        SYS_SETSID => "setsid",
        SYS_SETREUID => "setreuid",
        SYS_SETREGID => "setregid",
        SYS_GETGROUPS => "getgroups",
        SYS_SETGROUPS => "setgroups",
        SYS_SETRESUID => "setresuid",
        SYS_GETRESUID => "getresuid",
        SYS_SETRESGID => "setresgid",
        SYS_GETRESGID => "getresgid",
        SYS_GETPGID => "getpgid",
        SYS_SETFSUID => "setfsuid",
        SYS_SETFSGID => "setfsgid",
        SYS_GETSID => "getsid",
        SYS_CAPGET => "capget",
        SYS_CAPSET => "capset",
        SYS_RT_SIGPENDING => "rt_sigpending",
        SYS_RT_SIGTIMEDWAIT => "rt_sigtimedwait",
        SYS_RT_SIGQUEUEINFO => "rt_sigqueueinfo",
        SYS_RT_SIGSUSPEND => "rt_sigsuspend",
        SYS_SIGALTSTACK => "sigaltstack",
        SYS_UTIME => "utime",
        SYS_MKNOD => "mknod",
        SYS_USELIB => "uselib",
        SYS_PERSONALITY => "personality",
        SYS_USTAT => "ustat",
        SYS_STATFS => "statfs",
        SYS_FSTATFS => "fstatfs",
        SYS_SYSFS => "sysfs",
        SYS_GETPRIORITY => "getpriority",
        SYS_SETPRIORITY => "setpriority",
        SYS_SCHED_SETPARAM => "sched_setparam",
        SYS_SCHED_GETPARAM => "sched_getparam",
        SYS_SCHED_SETSCHEDULER => "sched_setscheduler",
        SYS_SCHED_GETSCHEDULER => "sched_getscheduler",
        SYS_SCHED_GET_PRIORITY_MAX => "sched_get_priority_max",
        SYS_SCHED_GET_PRIORITY_MIN => "sched_get_priority_min",
        SYS_SCHED_RR_GET_INTERVAL => "sched_rr_get_interval",
        SYS_MLOCK => "mlock",
        SYS_MUNLOCK => "munlock",
        SYS_MLOCKALL => "mlockall",
        SYS_MUNLOCKALL => "munlockall",
        SYS_VHANGUP => "vhangup",
        SYS_MODIFY_LDT => "modify_ldt",
        SYS_PIVOT_ROOT => "pivot_root",
        SYS__SYSCTL => "_sysctl",
        SYS_PRCTL => "prctl",
        SYS_ARCH_PRCTL => "arch_prctl",
        SYS_ADJTIMEX => "adjtimex",
        SYS_SETRLIMIT => "setrlimit",
        SYS_CHROOT => "chroot",
        SYS_SYNC => "sync",
        SYS_ACCT => "acct",
        SYS_SETTIMEOFDAY => "settimeofday",
        SYS_MOUNT => "mount",
        SYS_UMOUNT2 => "umount2",
        SYS_SWAPON => "swapon",
        SYS_SWAPOFF => "swapoff",
        SYS_REBOOT => "reboot",
        SYS_SETHOSTNAME => "sethostname",
        SYS_SETDOMAINNAME => "setdomainname",
        SYS_IOPL => "iopl",
        SYS_IOPERM => "ioperm",
        SYS_CREATE_MODULE => "create_module",
        SYS_INIT_MODULE => "init_module",
        SYS_DELETE_MODULE => "delete_module",
        SYS_GET_KERNEL_SYMS => "get_kernel_syms",
        SYS_QUERY_MODULE => "query_module",
        SYS_QUOTACTL => "quotactl",
        _ => "unknown",
    }
}

const fn syscall_name_high(nr: usize) -> &'static str {
    match nr {
        SYS_NFSSERVCTL => "nfsservctl",
        SYS_GETPMSG => "getpmsg",
        SYS_PUTPMSG => "putpmsg",
        SYS_AFS_SYSCALL => "afs_syscall",
        SYS_TUXCALL => "tuxcall",
        SYS_SECURITY => "security",
        SYS_GETTID => "gettid",
        SYS_READAHEAD => "readahead",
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
        SYS_TKILL => "tkill",
        SYS_TIME => "time",
        SYS_FUTEX => "futex",
        SYS_SCHED_SETAFFINITY => "sched_setaffinity",
        SYS_SCHED_GETAFFINITY => "sched_getaffinity",
        SYS_SET_THREAD_AREA => "set_thread_area",
        SYS_IO_SETUP => "io_setup",
        SYS_IO_DESTROY => "io_destroy",
        SYS_IO_GETEVENTS => "io_getevents",
        SYS_IO_SUBMIT => "io_submit",
        SYS_IO_CANCEL => "io_cancel",
        SYS_GET_THREAD_AREA => "get_thread_area",
        SYS_LOOKUP_DCOOKIE => "lookup_dcookie",
        SYS_EPOLL_CREATE => "epoll_create",
        SYS_EPOLL_CTL_OLD => "epoll_ctl_old",
        SYS_EPOLL_WAIT_OLD => "epoll_wait_old",
        SYS_REMAP_FILE_PAGES => "remap_file_pages",
        SYS_GETDENTS64 => "getdents64",
        SYS_SET_TID_ADDRESS => "set_tid_address",
        SYS_RESTART_SYSCALL => "restart_syscall",
        SYS_SEMTIMEDOP => "semtimedop",
        SYS_FADVISE64 => "fadvise64",
        SYS_TIMER_CREATE => "timer_create",
        SYS_TIMER_SETTIME => "timer_settime",
        SYS_TIMER_GETTIME => "timer_gettime",
        SYS_TIMER_GETOVERRUN => "timer_getoverrun",
        SYS_TIMER_DELETE => "timer_delete",
        SYS_CLOCK_SETTIME => "clock_settime",
        SYS_CLOCK_GETTIME => "clock_gettime",
        SYS_CLOCK_GETRES => "clock_getres",
        SYS_CLOCK_NANOSLEEP => "clock_nanosleep",
        SYS_EXIT_GROUP => "exit_group",
        SYS_EPOLL_WAIT => "epoll_wait",
        SYS_EPOLL_CTL => "epoll_ctl",
        SYS_TGKILL => "tgkill",
        SYS_UTIMES => "utimes",
        SYS_VSERVER => "vserver",
        SYS_MBIND => "mbind",
        SYS_SET_MEMPOLICY => "set_mempolicy",
        SYS_GET_MEMPOLICY => "get_mempolicy",
        SYS_MQ_OPEN => "mq_open",
        SYS_MQ_UNLINK => "mq_unlink",
        SYS_MQ_TIMEDSEND => "mq_timedsend",
        SYS_MQ_TIMEDRECEIVE => "mq_timedreceive",
        SYS_MQ_NOTIFY => "mq_notify",
        SYS_MQ_GETSETATTR => "mq_getsetattr",
        SYS_KEXEC_LOAD => "kexec_load",
        SYS_WAITID => "waitid",
        SYS_ADD_KEY => "add_key",
        SYS_REQUEST_KEY => "request_key",
        SYS_KEYCTL => "keyctl",
        SYS_IOPRIO_SET => "ioprio_set",
        SYS_IOPRIO_GET => "ioprio_get",
        SYS_INOTIFY_INIT => "inotify_init",
        SYS_INOTIFY_ADD_WATCH => "inotify_add_watch",
        SYS_INOTIFY_RM_WATCH => "inotify_rm_watch",
        SYS_MIGRATE_PAGES => "migrate_pages",
        SYS_OPENAT => "openat",
        SYS_MKDIRAT => "mkdirat",
        SYS_MKNODAT => "mknodat",
        SYS_FCHOWNAT => "fchownat",
        SYS_FUTIMESAT => "futimesat",
        SYS_NEWFSTATAT => "newfstatat",
        SYS_UNLINKAT => "unlinkat",
        SYS_RENAMEAT => "renameat",
        SYS_LINKAT => "linkat",
        SYS_SYMLINKAT => "symlinkat",
        SYS_READLINKAT => "readlinkat",
        SYS_FCHMODAT => "fchmodat",
        SYS_FACCESSAT => "faccessat",
        SYS_PSELECT6 => "pselect6",
        SYS_PPOLL => "ppoll",
        SYS_UNSHARE => "unshare",
        SYS_SET_ROBUST_LIST => "set_robust_list",
        SYS_GET_ROBUST_LIST => "get_robust_list",
        SYS_SPLICE => "splice",
        SYS_TEE => "tee",
        SYS_SYNC_FILE_RANGE => "sync_file_range",
        SYS_VMSPLICE => "vmsplice",
        SYS_MOVE_PAGES => "move_pages",
        SYS_UTIMENSAT => "utimensat",
        SYS_EPOLL_PWAIT => "epoll_pwait",
        SYS_SIGNALFD => "signalfd",
        SYS_TIMERFD_CREATE => "timerfd_create",
        SYS_EVENTFD => "eventfd",
        SYS_FALLOCATE => "fallocate",
        SYS_TIMERFD_SETTIME => "timerfd_settime",
        SYS_TIMERFD_GETTIME => "timerfd_gettime",
        SYS_ACCEPT4 => "accept4",
        SYS_SIGNALFD4 => "signalfd4",
        SYS_EVENTFD2 => "eventfd2",
        SYS_EPOLL_CREATE1 => "epoll_create1",
        SYS_DUP3 => "dup3",
        SYS_PIPE2 => "pipe2",
        SYS_INOTIFY_INIT1 => "inotify_init1",
        SYS_PREADV => "preadv",
        SYS_PWRITEV => "pwritev",
        SYS_RT_TGSIGQUEUEINFO => "rt_tgsigqueueinfo",
        SYS_PERF_EVENT_OPEN => "perf_event_open",
        SYS_RECVMMSG => "recvmmsg",
        SYS_FANOTIFY_INIT => "fanotify_init",
        SYS_FANOTIFY_MARK => "fanotify_mark",
        SYS_PRLIMIT64 => "prlimit64",
        SYS_NAME_TO_HANDLE_AT => "name_to_handle_at",
        SYS_OPEN_BY_HANDLE_AT => "open_by_handle_at",
        SYS_CLOCK_ADJTIME => "clock_adjtime",
        SYS_SYNCFS => "syncfs",
        SYS_SENDMMSG => "sendmmsg",
        SYS_SETNS => "setns",
        SYS_GETCPU => "getcpu",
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
        SYS_KEXEC_FILE_LOAD => "kexec_file_load",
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
