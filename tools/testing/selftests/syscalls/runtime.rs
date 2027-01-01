use alloc::boxed::Box;
use rusnux_arch::abi::EpollEvent;
use rusnux_arch::mmu::PAGE_SIZE;
use rusnux_drv_android::ashmem::{
    AshmemPin, ASHMEM_GET_NAME, ASHMEM_GET_PIN_STATUS, ASHMEM_GET_PROT_MASK, ASHMEM_GET_SIZE,
    ASHMEM_NAME_LEN, ASHMEM_PIN, ASHMEM_SET_NAME, ASHMEM_SET_PROT_MASK, ASHMEM_SET_SIZE,
    ASHMEM_UNPIN,
};
use rusnux_drv_android::binder::{
    BinderHandleCookie, BinderTransactionData, BinderVersion, BinderWriteRead, BinderfsDevice,
    FlatBinderObject, BC_ACQUIRE, BC_FREE_BUFFER, BC_REQUEST_DEATH_NOTIFICATION, BC_TRANSACTION,
    BINDER_CTL_ADD, BINDER_SET_CONTEXT_MGR, BINDER_SET_MAX_THREADS, BINDER_THREAD_EXIT,
    BINDER_TYPE_BINDER, BINDER_TYPE_HANDLE, BINDER_VERSION, BINDER_WRITE_READ, BR_DEAD_BINDER,
    BR_TRANSACTION, BR_TRANSACTION_COMPLETE, TF_CLEAR_BUF,
};
use rusnux_kernel_core::runtime::{
    init_vfs_mounts, init_vfs_mounts_with_android_ipc, KernelSyscallRuntime, ReadOnlyFsBackend,
    DEFAULT_NOFILE_RLIMIT, DEFAULT_STACK_RLIMIT, DEFAULT_USER_BRK_BASE, MAX_SYSCALL_TRACE,
    RLIMIT_NOFILE, RLIMIT_STACK, SYSCALL_TRACE_HEAD,
};
use rusnux_kernel_core::seccomp::SockFprog;
use rusnux_kernel_core::seccomp::{SockFilter, SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO};
use rusnux_kernel_core::task;
use rusnux_kernel_core::selftest::{ashmem_id, ashmem_map_count, file_refs, reclaim_ashmem};
use rusnux_linux::sched::{WaitReason, WaitRequest};
use rusnux_linux::socket::{AF_UNIX, SOCK_CLOEXEC, SOCK_STREAM};
use rusnux_linux_compat::dispatch::SyscallHandler;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::{IoVec, MmapFlags, MmapProt, Rlimit, Stat as AbiStat, Timespec};
use rusnux_arch::abi::fcntl::{
    AT_EMPTY_PATH, AT_FDCWD, FD_CLOEXEC, F_DUPFD_CLOEXEC, F_GETFD, F_GETFL, F_SETFD, F_SETFL,
    O_CLOEXEC, O_NONBLOCK,
};
use rusnux_uapi::linux::capability::{CapUserData, CapUserHeader, LINUX_CAPABILITY_VERSION_3};
use rusnux_uapi::linux::eventpoll::{EPOLLIN, EPOLL_CTL_ADD, EPOLL_CTL_MOD};
use rusnux_uapi::linux::fs::{SEEK_CUR, SEEK_END, SEEK_SET};
use rusnux_uapi::linux::prctl::{
    PR_GET_NAME, PR_GET_NO_NEW_PRIVS, PR_GET_SECCOMP, PR_SET_NAME, PR_SET_NO_NEW_PRIVS, PR_SET_VMA,
};
use rusnux_uapi::linux::sched::{SchedParam, SCHED_FIFO, SCHED_NORMAL, SCHED_RR};
use rusnux_uapi::linux::seccomp::{
    SECCOMP_GET_ACTION_AVAIL, SECCOMP_MODE_FILTER, SECCOMP_MODE_STRICT, SECCOMP_SET_MODE_FILTER,
    SECCOMP_SET_MODE_STRICT,
};

/// Converts a descriptor returned by a syscall into an `i32` fd, rejecting out-of-range values.
fn to_fd(fd: usize) -> Option<i32> {
    i32::try_from(fd).ok()
}

fn open_fd(rt: &mut KernelSyscallRuntime, path: &[u8], flags: i32) -> Option<i32> {
    rt.sys_openat(AT_FDCWD, path.as_ptr() as usize, flags, 0)
        .ok()
        .and_then(to_fd)
}

/// Self-test verifying runtime syscall primitives (< 4 KiB stack):
/// `pipe2` R/W + `EAGAIN` + `EPIPE`, `dup3`, `fcntl`, `memfd_create` + `ftruncate` + `lseek`,
/// `socketpair` bidirectional echo, `bind`/`listen`/`connect`/`accept4`, `getrandom`,
/// `prctl` (`PR_SET_NAME`/`PR_GET_NAME`/`PR_SET_NO_NEW_PRIVS`/`PR_SET_VMA`), and `brk`.
pub fn selftest_runtime_android() -> bool {
    let _isolated = rusnux_kernel_core::selftest::isolate_subsystems();
    let mut rt = Box::new(KernelSyscallRuntime::new());
    rt.unwind_on_exit = false;

    // 1. pipe2 R/W + EAGAIN + EPIPE
    let mut pfds = [-1i32; 2];
    if rt
        .sys_pipe2(
            core::ptr::from_mut(&mut pfds) as usize,
            O_CLOEXEC | O_NONBLOCK,
        )
        .is_err()
    {
        return false;
    }
    let mut rbuf = [0u8; 16];
    if rt.sys_read(pfds[0], rbuf.as_mut_ptr() as usize, rbuf.len()) != Err(Errno::EAGAIN) {
        return false;
    }
    let msg = b"pipe-ok";
    if rt.sys_write(pfds[1], msg.as_ptr() as usize, msg.len()) != Ok(msg.len()) {
        return false;
    }
    if rt.sys_read(pfds[0], rbuf.as_mut_ptr() as usize, rbuf.len()) != Ok(msg.len())
        || &rbuf[..msg.len()] != msg
    {
        return false;
    }

    // 2. dup3 + fcntl (F_GETFD, F_SETFD, F_GETFL, F_SETFL, F_DUPFD_CLOEXEC)
    if rt.sys_fcntl(pfds[0], F_GETFD, 0) != Ok(FD_CLOEXEC as usize) {
        return false;
    }
    if rt.sys_fcntl(pfds[0], F_GETFL, 0) != Ok(O_NONBLOCK as usize) {
        return false;
    }
    if rt.sys_fcntl(pfds[0], F_SETFD, 0).is_err() || rt.sys_fcntl(pfds[0], F_GETFD, 0) != Ok(0) {
        return false;
    }
    if rt.sys_fcntl(pfds[0], F_SETFL, 0).is_err() || rt.sys_fcntl(pfds[0], F_GETFL, 0) != Ok(0) {
        return false;
    }
    let dup_fd = match rt.sys_fcntl(pfds[1], F_DUPFD_CLOEXEC, 10) {
        Ok(fd) if fd >= 10 => match to_fd(fd) {
            Some(fd) => fd,
            None => return false,
        },
        _ => return false,
    };
    if rt.sys_fcntl(dup_fd, F_GETFD, 0) != Ok(FD_CLOEXEC as usize) {
        return false;
    }
    let dup3_fd = 15u8;
    if rt.sys_dup3(pfds[0], i32::from(dup3_fd), O_CLOEXEC) != Ok(usize::from(dup3_fd)) {
        return false;
    }
    // Closing both read ends must trigger EPIPE on write.
    let _ = rt.sys_close(pfds[0]);
    let _ = rt.sys_close(i32::from(dup3_fd));
    if rt.sys_write(pfds[1], msg.as_ptr() as usize, msg.len()) != Err(Errno::EPIPE) {
        return false;
    }
    let _ = rt.sys_close(pfds[1]);
    let _ = rt.sys_close(dup_fd);

    // 3. memfd_create + ftruncate + write + lseek + read
    let mname = b"android-ashmem\0";
    let Some(mfd) = rt.sys_memfd_create(mname.as_ptr() as usize, 1).ok().and_then(to_fd) else {
        return false;
    };
    if rt.sys_ftruncate(mfd, 128) != Ok(0) {
        return false;
    }
    let mdata = b"memfd-data";
    if rt.sys_write(mfd, mdata.as_ptr() as usize, mdata.len()) != Ok(mdata.len()) {
        return false;
    }
    if rt.sys_lseek(mfd, 0, SEEK_SET) != Ok(0) {
        return false;
    }
    if rt.sys_read(mfd, rbuf.as_mut_ptr() as usize, mdata.len()) != Ok(mdata.len())
        || &rbuf[..mdata.len()] != mdata
    {
        return false;
    }
    if rt.sys_lseek(mfd, 0, SEEK_END) != Ok(128) {
        return false;
    }
    let _ = rt.sys_close(mfd);

    // 4. socketpair bidirectional echo
    let mut sv = [-1i32; 2];
    if rt
        .sys_socketpair(
            AF_UNIX,
            SOCK_STREAM | SOCK_CLOEXEC,
            0,
            core::ptr::from_mut(&mut sv) as usize,
        )
        .is_err()
    {
        return false;
    }
    let ping = b"ping";
    let pong = b"pong";
    if rt.sys_sendto(sv[0], ping.as_ptr() as usize, ping.len(), 0, 0, 0) != Ok(ping.len())
        || rt.sys_recvfrom(sv[1], rbuf.as_mut_ptr() as usize, ping.len(), 0, 0, 0) != Ok(ping.len())
        || &rbuf[..ping.len()] != ping
    {
        return false;
    }
    if rt.sys_sendto(sv[1], pong.as_ptr() as usize, pong.len(), 0, 0, 0) != Ok(pong.len())
        || rt.sys_recvfrom(sv[0], rbuf.as_mut_ptr() as usize, pong.len(), 0, 0, 0) != Ok(pong.len())
        || &rbuf[..pong.len()] != pong
    {
        return false;
    }
    let _ = rt.sys_close(sv[0]);
    let _ = rt.sys_close(sv[1]);

    // 4b. bind / listen / connect / accept4
    let mut addr = [0u8; 16];
    addr[0..2].copy_from_slice(&(AF_UNIX as u16).to_ne_bytes());
    addr[2] = 0; // abstract socket "\0logd"
    addr[3..7].copy_from_slice(b"logd");
    let Some(srv) = rt.sys_socket(AF_UNIX, SOCK_STREAM, 0).ok().and_then(to_fd) else {
        return false;
    };
    let Some(cli) = rt.sys_socket(AF_UNIX, SOCK_STREAM, 0).ok().and_then(to_fd) else {
        return false;
    };
    if rt.sys_bind(srv, addr.as_ptr() as usize, 7).is_err()
        || rt.sys_listen(srv, 2).is_err()
        || rt.sys_connect(cli, addr.as_ptr() as usize, 7).is_err()
    {
        return false;
    }
    let Some(acc) = rt.sys_accept4(srv, 0, 0, SOCK_CLOEXEC).ok().and_then(to_fd) else {
        return false;
    };
    if rt.sys_write(cli, ping.as_ptr() as usize, ping.len()) != Ok(ping.len())
        || rt.sys_read(acc, rbuf.as_mut_ptr() as usize, ping.len()) != Ok(ping.len())
        || &rbuf[..ping.len()] != ping
    {
        return false;
    }
    let _ = rt.sys_close(acc);
    let _ = rt.sys_close(cli);
    let _ = rt.sys_close(srv);

    // 5. getrandom non-zero
    let mut rnd = [0u8; 16];
    if rt.sys_getrandom(rnd.as_mut_ptr() as usize, rnd.len(), 0) != Ok(rnd.len())
        || rnd.iter().all(|&b| b == 0)
    {
        return false;
    }

    // 6. prctl name round-trip + NO_NEW_PRIVS + Android PR_SET_VMA
    let name = b"servicemanager\0";
    if rt.sys_prctl(PR_SET_NAME, name.as_ptr() as usize, 0, 0, 0) != Ok(0) {
        return false;
    }
    let mut got_name = [0u8; 16];
    if rt.sys_prctl(PR_GET_NAME, got_name.as_mut_ptr() as usize, 0, 0, 0) != Ok(0)
        || &got_name[..14] != b"servicemanager"
    {
        return false;
    }
    if rt.sys_prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != Ok(0)
        || rt.sys_prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != Ok(1)
        || rt.sys_prctl(PR_SET_VMA, 0, 0, 0, 0) != Ok(0)
    {
        return false;
    }

    // 7. brk query & pool-backed growth (heap-allocated pool to keep stack < 4 KiB)
    let mut pool = alloc::vec![0u8; PAGE_SIZE * 2];
    let pool_start = pool.as_mut_ptr() as usize;
    let pool_end = pool_start + pool.len();
    let pool_base = (pool_start + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
    if pool_base + PAGE_SIZE <= pool_end {
        // SAFETY: `pool_base..pool_base + PAGE_SIZE` lies strictly inside the
        // live heap allocation `pool` (writable and identity-mapped in EL1),
        // `pool` is not accessed again before returning, and no reference/mapping
        // derived from `pool_base` escapes this function (`map_page_cb` is a no-op
        // and `UserPagePool` does not access memory on drop).
        unsafe { rt.set_user_page_pool(pool_base, PAGE_SIZE) };
        rt.set_map_page_cb(|_va, _pa, _flags| Ok(()));
        let cur = match rt.sys_brk(0) {
            Ok(v) => v,
            Err(_) => return false,
        };
        if rt.sys_brk(cur + PAGE_SIZE) != Ok(cur + PAGE_SIZE) {
            return false;
        }
    } else if rt.sys_brk(0) != Ok(DEFAULT_USER_BRK_BASE as usize) {
        return false;
    }

    runtime_events()
}

/// `epoll` keys items by file and descriptor and refuses files without a poll
/// operation, blocking `eventfd` calls sleep, and a restarted `epoll_pwait`
/// keeps its deadline.
fn runtime_events() -> bool {
    let mut rt = Box::new(KernelSyscallRuntime::new());
    rt.unwind_on_exit = false;
    rt.attach_vfs(init_vfs_mounts());
    epoll_keys(&mut rt) && epoll_refuses_files(&mut rt) && eventfd_blocks(&mut rt)
}

fn epoll_ctl(rt: &mut KernelSyscallRuntime, epfd: i32, op: i32, fd: i32) -> Result<usize, Errno> {
    let data = u64::try_from(fd).map_err(|_| Errno::EBADF)?;
    let event = EpollEvent::new(EPOLLIN, data);
    rt.sys_epoll_ctl(epfd, op, fd, core::ptr::from_ref(&event) as usize)
}

/// Ready items now: how many, and the data of the first.
fn epoll_now(rt: &mut KernelSyscallRuntime, epfd: i32) -> Option<(usize, u64)> {
    let mut out = [EpollEvent::default(); 4];
    let maxevents = i32::try_from(out.len()).ok()?;
    let ready = rt
        .sys_epoll_pwait(epfd, out.as_mut_ptr() as usize, maxevents, 0, 0, 8)
        .ok()?;
    let data = out[0].data;
    Some((ready, data))
}

fn epoll_keys(rt: &mut KernelSyscallRuntime) -> bool {
    let (mut old, mut new) = ([-1i32; 2], [-1i32; 2]);
    let Some(epfd) = rt.sys_epoll_create1(0).ok().and_then(to_fd) else {
        return false;
    };
    if rt.sys_pipe2(core::ptr::from_mut(&mut old) as usize, O_NONBLOCK) != Ok(0)
        || epoll_ctl(rt, epfd, EPOLL_CTL_ADD, old[0]) != Ok(0)
    {
        return false;
    }
    // A duplicate keeps the file, and with it the item, past `close`.
    let Some(dup) = rt.sys_fcntl(old[0], F_DUPFD_CLOEXEC, 20).ok().and_then(to_fd) else {
        return false;
    };
    let byte = 1u8;
    let Ok(old_data) = u64::try_from(old[0]) else {
        return false;
    };
    if rt.sys_close(old[0]) != Ok(0)
        || rt.sys_write(old[1], core::ptr::from_ref(&byte) as usize, 1) != Ok(1)
        || epoll_now(rt, epfd) != Some((1, old_data))
    {
        return false;
    }
    // The freed number names another file, which can be added under it.
    if rt.sys_pipe2(core::ptr::from_mut(&mut new) as usize, O_NONBLOCK) != Ok(0)
        || new[0] != old[0]
        || epoll_ctl(rt, epfd, EPOLL_CTL_MOD, new[0]) != Err(Errno::ENOENT)
        || epoll_ctl(rt, epfd, EPOLL_CTL_ADD, new[0]) != Ok(0)
        || epoll_ctl(rt, epfd, EPOLL_CTL_ADD, new[0]) != Err(Errno::EEXIST)
    {
        return false;
    }
    // The last close releases the file and drops its item.
    rt.sys_close(dup) == Ok(0) && epoll_now(rt, epfd) == Some((0, 0))
}

fn epoll_refuses_files(rt: &mut KernelSyscallRuntime) -> bool {
    let Some(epfd) = rt.sys_epoll_create1(0).ok().and_then(to_fd) else {
        return false;
    };
    for path in [b"/proc/version\0".as_slice(), b"/proc\0"] {
        let Some(fd) = open_fd(rt, path, 0) else {
            return false;
        };
        if epoll_ctl(rt, epfd, EPOLL_CTL_ADD, fd) != Err(Errno::EPERM) {
            return false;
        }
    }
    true
}

fn eventfd_blocks(rt: &mut KernelSyscallRuntime) -> bool {
    let mut value = 0u64;
    let out = core::ptr::from_mut(&mut value) as usize;
    let Some(nonblock) = rt.sys_eventfd2(0, O_NONBLOCK).ok().and_then(to_fd) else {
        return false;
    };
    let Some(fd) = rt.sys_eventfd2(0, 0).ok().and_then(to_fd) else {
        return false;
    };
    let prev_may_block = rt.may_block;
    rt.may_block = true;
    let ok = (|| {
        let blocked = |write: bool| {
            matches!(
                task::take_pending_block(),
                Some(WaitRequest { reason: WaitReason::EventFd { write: end, .. }, .. }) if end == write
            )
        };
        let _ = task::take_pending_block();
        if rt.sys_read(nonblock, out, 8) != Err(Errno::EAGAIN)
            || task::take_pending_block().is_some()
            || rt.sys_read(fd, out, 8) != Err(Errno::EAGAIN)
            || !blocked(false)
        {
            return false;
        }
        let (most, one) = (u64::MAX - 1, 1u64);
        if rt.sys_write(fd, core::ptr::from_ref(&most) as usize, 8) != Ok(8)
            || rt.sys_write(fd, core::ptr::from_ref(&one) as usize, 8) != Err(Errno::EAGAIN)
            || !blocked(true)
            || rt.sys_read(fd, out, 8) != Ok(8)
            || value != most
        {
            return false;
        }

        // The restart of a timed `epoll_pwait` waits for the same deadline.
        let Some(epfd) = rt.sys_epoll_create1(0).ok().and_then(to_fd) else {
            return false;
        };
        let mut event = [EpollEvent::default(); 1];
        let mut deadline = || {
            let events = event.as_mut_ptr() as usize;
            rt.sys_epoll_pwait(epfd, events, 1, 10_000, 0, 8).ok()?;
            task::take_pending_block()?.deadline_ns
        };
        let first = deadline();
        first.is_some() && deadline() == first
    })();
    rt.may_block = prev_may_block;
    ok
}

/// Exercises `/dev/binder` and `/dev/hwbinder` domain isolation and core ioctls.
fn phase2_binder_domains(rt: &mut KernelSyscallRuntime) -> bool {
    use rusnux_drv_android::binder::{BC_ENTER_LOOPER, BINDER_CURRENT_PROTOCOL_VERSION};

    let bpath = b"/dev/binder\0";
    let Some(bfd) = open_fd(rt, bpath, 0) else {
        return false;
    };
    let mut bver = BinderVersion {
        protocol_version: 0,
    };
    if rt.sys_ioctl(bfd, BINDER_VERSION, core::ptr::from_mut(&mut bver) as usize) != Ok(0)
        || bver.protocol_version != BINDER_CURRENT_PROTOCOL_VERSION
    {
        return false;
    }
    let max_threads: u32 = 8;
    if rt.sys_ioctl(
        bfd,
        BINDER_SET_MAX_THREADS,
        core::ptr::from_ref(&max_threads) as usize,
    ) != Ok(0)
        || rt.sys_ioctl(bfd, BINDER_SET_CONTEXT_MGR, 0) != Ok(0)
        || rt.sys_ioctl(bfd, BINDER_SET_CONTEXT_MGR, 0) != Err(Errno::EBUSY)
    {
        return false;
    }
    let enter_looper = BC_ENTER_LOOPER.to_le_bytes();
    let mut bwr = BinderWriteRead {
        write_size: enter_looper.len() as u64,
        write_consumed: 0,
        write_buffer: enter_looper.as_ptr() as u64,
        read_size: 0,
        read_consumed: 0,
        read_buffer: 0,
    };
    if rt.sys_ioctl(
        bfd,
        BINDER_WRITE_READ,
        core::ptr::from_mut(&mut bwr) as usize,
    ) != Ok(0)
        || bwr.write_consumed != enter_looper.len() as u64
        || rt.sys_ioctl(bfd, BINDER_THREAD_EXIT, 0) != Ok(0)
        || rt.sys_lseek(bfd, 0, SEEK_SET) != Err(Errno::ESPIPE)
    {
        return false;
    }
    let Some(hwfd) = open_fd(rt, b"/dev/hwbinder\0", 0) else {
        return false;
    };
    if rt.sys_ioctl(hwfd, BINDER_SET_CONTEXT_MGR, 0) != Ok(0) {
        return false;
    }
    let _ = rt.sys_close(hwfd);
    let _ = rt.sys_close(bfd);
    true
}

fn phase2_binder_ctl_add(rt: &mut KernelSyscallRuntime) -> bool {
    let Some(ctl_bfd) = open_fd(rt, b"/dev/binder\0", 0) else {
        return false;
    };
    let mut dev = BinderfsDevice::default();
    let dyn_name = b"mybinder";
    dev.name[..dyn_name.len()].copy_from_slice(dyn_name);
    if rt.sys_ioctl(
        ctl_bfd,
        BINDER_CTL_ADD,
        core::ptr::from_mut(&mut dev) as usize,
    ) != Ok(0)
        || dev.major == 0
    {
        return false;
    }
    // Duplicate dynamic name and static name must both fail EEXIST.
    if rt.sys_ioctl(
        ctl_bfd,
        BINDER_CTL_ADD,
        core::ptr::from_mut(&mut dev) as usize,
    ) != Err(Errno::EEXIST)
    {
        return false;
    }
    let mut dup_static = BinderfsDevice::default();
    dup_static.name[..6].copy_from_slice(b"binder");
    if rt.sys_ioctl(
        ctl_bfd,
        BINDER_CTL_ADD,
        core::ptr::from_mut(&mut dup_static) as usize,
    ) != Err(Errno::EEXIST)
    {
        return false;
    }
    let myb_path = b"/dev/binderfs/mybinder\0";
    let mut myb_stat = AbiStat::default();
    if rt.sys_newfstatat(
        AT_FDCWD,
        myb_path.as_ptr() as usize,
        core::ptr::from_mut(&mut myb_stat) as usize,
        0,
    ) != Ok(0)
        || (myb_stat.st_mode & 0o170_000) != 0o020_000
    {
        return false;
    }
    let Some(myb_fd) = open_fd(rt, myb_path, 0) else {
        return false;
    };
    let Some(bfs_entries) = rt
        .vfs
        .as_ref()
        .and_then(|v| v.readdir("/dev/binderfs").ok())
    else {
        return false;
    };
    if !bfs_entries.iter().any(|e| e.name == "mybinder") {
        return false;
    }
    let _ = rt.sys_close(myb_fd);
    let _ = rt.sys_close(ctl_bfd);
    true
}

fn phase2_binder_register_death(rt_cli: &mut KernelSyscallRuntime, cli_fd: i32, cookie: u64) -> bool {
    let hc = BinderHandleCookie { handle: 0, cookie };
    let mut death_cmd = alloc::vec![0u8; 8 + 4 + core::mem::size_of::<BinderHandleCookie>()];
    death_cmd[0..4].copy_from_slice(&BC_ACQUIRE.to_le_bytes());
    death_cmd[4..8].copy_from_slice(&0u32.to_le_bytes());
    death_cmd[8..12].copy_from_slice(&BC_REQUEST_DEATH_NOTIFICATION.to_le_bytes());
    // SAFETY: `hc` is a plain-old-data `#[repr(C)]` struct copied into an exact-size byte slice.
    let hc_bytes = unsafe {
        core::slice::from_raw_parts(
            core::ptr::from_ref(&hc).cast::<u8>(),
            core::mem::size_of::<BinderHandleCookie>(),
        )
    };
    death_cmd[12..].copy_from_slice(hc_bytes);
    let mut reg_bwr = BinderWriteRead {
        write_size: death_cmd.len() as u64,
        write_consumed: 0,
        write_buffer: death_cmd.as_ptr() as u64,
        read_size: 0,
        read_consumed: 0,
        read_buffer: 0,
    };
    rt_cli.sys_ioctl(
        cli_fd,
        BINDER_WRITE_READ,
        core::ptr::from_mut(&mut reg_bwr) as usize,
    ) == Ok(0)
}

fn phase2_binder_send_and_verify(
    rt_cli: &mut KernelSyscallRuntime,
    cli_fd: i32,
    rt_srv: &mut KernelSyscallRuntime,
    srv_fd: i32,
    srv_va: usize,
    srv_pa: usize,
) -> bool {
    // Non-8-byte-aligned payload (FlatBinderObject + 1 byte = 25 bytes) plus offsets table.
    let fbo_sz = core::mem::size_of::<FlatBinderObject>();
    let fbo = FlatBinderObject {
        hdr: rusnux_drv_android::binder::BinderObjectHeader {
            obj_type: BINDER_TYPE_BINDER,
        },
        flags: 0,
        binder_or_handle: 0x1122_3344_5566_7788,
        cookie: 0xAABB_CCDD,
    };
    let mut sender_payload = alloc::vec![0u8; fbo_sz + 1];
    // SAFETY: `fbo` is a plain-old-data `#[repr(C)]` struct copied into `sender_payload[..fbo_sz]`.
    let fbo_bytes =
        unsafe { core::slice::from_raw_parts(core::ptr::from_ref(&fbo).cast::<u8>(), fbo_sz) };
    sender_payload[..fbo_sz].copy_from_slice(fbo_bytes);
    sender_payload[fbo_sz] = 0x5A;
    let sender_copy = sender_payload.clone();
    let sender_offsets: [u64; 1] = [0];
    let txn = BinderTransactionData {
        target: 0,
        cookie: 0,
        code: 0x42,
        flags: TF_CLEAR_BUF,
        sender_pid: 0,
        sender_euid: 0,
        data_size: sender_copy.len() as u64,
        offsets_size: 8,
        data_buffer: sender_copy.as_ptr() as u64,
        data_offsets: sender_offsets.as_ptr() as u64,
    };
    let mut tx_cmd = alloc::vec![0u8; 4 + core::mem::size_of::<BinderTransactionData>()];
    tx_cmd[0..4].copy_from_slice(&BC_TRANSACTION.to_le_bytes());
    // SAFETY: `txn` is a plain-old-data `#[repr(C)]` struct copied into an exact-size byte slice.
    let txn_bytes = unsafe {
        core::slice::from_raw_parts(
            core::ptr::from_ref(&txn).cast::<u8>(),
            core::mem::size_of::<BinderTransactionData>(),
        )
    };
    tx_cmd[4..].copy_from_slice(txn_bytes);
    let mut cli_rbuf = [0u8; 64];
    let mut cli_bwr = BinderWriteRead {
        write_size: tx_cmd.len() as u64,
        write_consumed: 0,
        write_buffer: tx_cmd.as_ptr() as u64,
        read_size: cli_rbuf.len() as u64,
        read_consumed: 0,
        read_buffer: cli_rbuf.as_mut_ptr() as u64,
    };
    if rt_cli.sys_ioctl(
        cli_fd,
        BINDER_WRITE_READ,
        core::ptr::from_mut(&mut cli_bwr) as usize,
    ) != Ok(0)
        || cli_bwr.write_consumed != tx_cmd.len() as u64
        || cli_bwr.read_consumed < 4
        || u32::from_le_bytes([cli_rbuf[0], cli_rbuf[1], cli_rbuf[2], cli_rbuf[3]])
            != BR_TRANSACTION_COMPLETE
        || sender_copy != sender_payload
    {
        return false;
    }

    // Server receives BR_TRANSACTION pointing into server's RO PMM arena.
    let mut srv_rbuf = [0u8; 128];
    let mut srv_bwr = BinderWriteRead {
        write_size: 0,
        write_consumed: 0,
        write_buffer: 0,
        read_size: srv_rbuf.len() as u64,
        read_consumed: 0,
        read_buffer: srv_rbuf.as_mut_ptr() as u64,
    };
    if rt_srv.sys_ioctl(
        srv_fd,
        BINDER_WRITE_READ,
        core::ptr::from_mut(&mut srv_bwr) as usize,
    ) != Ok(0)
        || srv_bwr.read_consumed as usize != 4 + core::mem::size_of::<BinderTransactionData>()
        || u32::from_le_bytes([srv_rbuf[0], srv_rbuf[1], srv_rbuf[2], srv_rbuf[3]])
            != BR_TRANSACTION
    {
        return false;
    }
    // SAFETY: `srv_rbuf[4..4+size_of::<BinderTransactionData>()]` holds the decoded ABI struct.
    let rx_txn: BinderTransactionData = unsafe {
        core::ptr::read_unaligned(srv_rbuf[4..].as_ptr().cast::<BinderTransactionData>())
    };
    let aligned_off_start = (sender_payload.len() + 7) & !7;
    if rx_txn.data_buffer < srv_va as u64
        || rx_txn.data_buffer >= (srv_va + PAGE_SIZE) as u64
        || rx_txn.data_size != sender_payload.len() as u64
        || (rx_txn.data_buffer % 8) != 0
        || rx_txn.offsets_size != 8
        || (rx_txn.data_offsets % 8) != 0
        || rx_txn.data_offsets != rx_txn.data_buffer + aligned_off_start as u64
    {
        return false;
    }
    let rx_off = (rx_txn.data_buffer - srv_va as u64) as usize;
    let mut got_payload = alloc::vec![0u8; sender_payload.len()];
    rusnux_kernel_core::mm::mmap::copy_from_phys_page(srv_pa as u64, rx_off, &mut got_payload);
    let rx_obj_type = u32::from_le_bytes([
        got_payload[0],
        got_payload[1],
        got_payload[2],
        got_payload[3],
    ]);
    let mut got_offset_bytes = [0u8; 8];
    rusnux_kernel_core::mm::mmap::copy_from_phys_page(
        srv_pa as u64,
        rx_off + aligned_off_start,
        &mut got_offset_bytes,
    );
    if rx_obj_type != BINDER_TYPE_HANDLE
        || got_payload[fbo_sz] != 0x5A
        || u64::from_le_bytes(got_offset_bytes) != 0
    {
        return false;
    }

    // BC_FREE_BUFFER with TF_CLEAR_BUF zeroes the payload in the server's PMM frame.
    let mut free_cmd = [0u8; 12];
    free_cmd[0..4].copy_from_slice(&BC_FREE_BUFFER.to_le_bytes());
    free_cmd[4..12].copy_from_slice(&rx_txn.data_buffer.to_le_bytes());
    let mut free_bwr = BinderWriteRead {
        write_size: free_cmd.len() as u64,
        write_consumed: 0,
        write_buffer: free_cmd.as_ptr() as u64,
        read_size: 0,
        read_consumed: 0,
        read_buffer: 0,
    };
    if rt_srv.sys_ioctl(
        srv_fd,
        BINDER_WRITE_READ,
        core::ptr::from_mut(&mut free_bwr) as usize,
    ) != Ok(0)
    {
        return false;
    }
    let mut zero_check = alloc::vec![0xFFu8; sender_payload.len()];
    rusnux_kernel_core::mm::mmap::copy_from_phys_page(srv_pa as u64, rx_off, &mut zero_check);
    zero_check.iter().all(|&b| b == 0)
}

fn phase2_binder_ipc() -> bool {
    use core::sync::atomic::{AtomicUsize, Ordering};
    use rusnux_arch::mmu::PageFlags;

    static LAST_BINDER_PA: AtomicUsize = AtomicUsize::new(0);
    static LAST_BINDER_WRITABLE: AtomicUsize = AtomicUsize::new(1);
    fn record_binder_map(_va: usize, pa: usize, flags: PageFlags) -> Result<(), ()> {
        if pa == 0 {
            return Err(());
        }
        LAST_BINDER_PA.store(pa, Ordering::Release);
        LAST_BINDER_WRITABLE.store(usize::from(flags.writable), Ordering::Release);
        Ok(())
    }

    let bpath = b"/dev/binder\0";
    let mut rt_srv = Box::new(KernelSyscallRuntime::new());
    rt_srv.unwind_on_exit = false;
    rt_srv.pid = 10;
    rt_srv.tid = 10;
    rt_srv.attach_vfs(init_vfs_mounts());
    rt_srv.set_map_page_cb(record_binder_map);

    let mut rt_cli = Box::new(KernelSyscallRuntime::new());
    rt_cli.unwind_on_exit = false;
    rt_cli.pid = 20;
    rt_cli.tid = 20;
    rt_cli.attach_vfs(init_vfs_mounts());

    let (Some(srv_fd), Some(cli_fd)) = (open_fd(&mut rt_srv, bpath, 0), open_fd(&mut rt_cli, bpath, 0)) else {
        return false;
    };
    if rt_srv.sys_mmap(0, PAGE_SIZE, MmapProt::READ | MmapProt::WRITE, MmapFlags::SHARED, srv_fd, 0)
        != Err(Errno::EPERM)
        || rt_srv.sys_mmap(0, PAGE_SIZE, MmapProt::READ | MmapProt::EXEC, MmapFlags::SHARED, srv_fd, 0)
            != Err(Errno::EPERM)
    {
        return false;
    }
    LAST_BINDER_PA.store(0, Ordering::Release);
    LAST_BINDER_WRITABLE.store(1, Ordering::Release);
    let Ok(srv_va) = rt_srv.sys_mmap(0, PAGE_SIZE, MmapProt::READ, MmapFlags::SHARED, srv_fd, 0) else {
        return false;
    };
    let srv_pa = LAST_BINDER_PA.load(Ordering::Acquire);
    if srv_pa == 0
        || LAST_BINDER_WRITABLE.load(Ordering::Acquire) != 0
        || rt_srv.sys_mprotect(srv_va, PAGE_SIZE, MmapProt::READ | MmapProt::WRITE)
            != Err(Errno::EACCES)
        || rt_srv.sys_mprotect(srv_va, PAGE_SIZE, MmapProt::READ | MmapProt::EXEC)
            != Err(Errno::EACCES)
        || rt_srv.sys_ioctl(srv_fd, BINDER_SET_CONTEXT_MGR, 0) != Ok(0)
    {
        return false;
    }

    let death_cookie: u64 = 0xDEAD_BEEF_1234_5678;
    if !phase2_binder_register_death(&mut rt_cli, cli_fd, death_cookie)
        || !phase2_binder_send_and_verify(&mut rt_cli, cli_fd, &mut rt_srv, srv_fd, srv_va, srv_pa)
        || rt_srv.sys_munmap(srv_va, PAGE_SIZE) != Ok(0)
    {
        return false;
    }
    let still_attached =
        rusnux_drv_android::binder::rust_binder_main::with_binder_ctx(0, |ctx| {
            ctx.proc_state(10)
                .map(|p| p.page_range.attached_page_count())
                .unwrap_or(0)
        });
    if still_attached != Ok(0) {
        return false;
    }

    rusnux_kernel_core::runtime::exit_devices(10);
    let mut death_rbuf = [0u8; 32];
    let mut death_bwr = BinderWriteRead {
        write_size: 0,
        write_consumed: 0,
        write_buffer: 0,
        read_size: death_rbuf.len() as u64,
        read_consumed: 0,
        read_buffer: death_rbuf.as_mut_ptr() as u64,
    };
    if rt_cli.sys_ioctl(
        cli_fd,
        BINDER_WRITE_READ,
        core::ptr::from_mut(&mut death_bwr) as usize,
    ) != Ok(0)
        || death_bwr.read_consumed != 12
        || u32::from_le_bytes([death_rbuf[0], death_rbuf[1], death_rbuf[2], death_rbuf[3]])
            != BR_DEAD_BINDER
        || u64::from_le_bytes(death_rbuf[4..12].try_into().unwrap_or([0; 8])) != death_cookie
    {
        return false;
    }
    let _ = rt_srv.sys_close(srv_fd);
    let _ = rt_cli.sys_close(cli_fd);
    true
}

fn phase2_ashmem_basic(rt: &mut KernelSyscallRuntime) -> Option<(i32, usize)> {
    use rusnux_drv_android::ashmem::{ASHMEM_IS_PINNED, ASHMEM_IS_UNPINNED, ASHMEM_NOT_PURGED};

    let afd = open_fd(rt, b"/dev/ashmem\0", 0)?;
    let id = ashmem_id(rt, afd)?;
    let mut aname = [0u8; ASHMEM_NAME_LEN];
    let src_name = b"rusnux-phase2\0";
    aname[..src_name.len()].copy_from_slice(src_name);
    let mut got_aname = [0u8; ASHMEM_NAME_LEN];
    if rt.sys_ioctl(afd, ASHMEM_SET_NAME, aname.as_ptr() as usize) != Ok(0)
        || rt.sys_ioctl(afd, ASHMEM_GET_NAME, got_aname.as_mut_ptr() as usize) != Ok(0)
        || &got_aname[..13] != b"rusnux-phase2"
        || rt.sys_ioctl(afd, ASHMEM_SET_SIZE, 8192) != Ok(0)
        || rt.sys_ioctl(afd, ASHMEM_GET_SIZE, 0) != Ok(8192)
        || rt.sys_ioctl(afd, ASHMEM_SET_PROT_MASK, 3) != Ok(0)
        || rt.sys_ioctl(afd, ASHMEM_GET_PROT_MASK, 0) != Ok(3)
        // Widening prot_mask (3 -> 7) must be rejected.
        || rt.sys_ioctl(afd, ASHMEM_SET_PROT_MASK, 7) != Err(Errno::EINVAL)
    {
        return None;
    }
    let pin = AshmemPin {
        offset: 0,
        len: 4096,
    };
    let apayload = b"ashmem-ok";
    let mut rbuf = [0u8; 32];
    if rt.sys_ioctl(afd, ASHMEM_UNPIN, core::ptr::from_ref(&pin) as usize)
        != Ok(ASHMEM_NOT_PURGED as usize)
        || rt.sys_ioctl(
            afd,
            ASHMEM_GET_PIN_STATUS,
            core::ptr::from_ref(&pin) as usize,
        ) != Ok(ASHMEM_IS_UNPINNED as usize)
        || rt.sys_ioctl(afd, ASHMEM_PIN, core::ptr::from_ref(&pin) as usize)
            != Ok(ASHMEM_NOT_PURGED as usize)
        || rt.sys_ioctl(
            afd,
            ASHMEM_GET_PIN_STATUS,
            core::ptr::from_ref(&pin) as usize,
        ) != Ok(ASHMEM_IS_PINNED as usize)
        || rt.sys_write(afd, apayload.as_ptr() as usize, apayload.len()) != Ok(apayload.len())
        || rt.sys_lseek(afd, 0, SEEK_SET) != Ok(0)
        || rt.sys_read(afd, rbuf.as_mut_ptr() as usize, apayload.len()) != Ok(apayload.len())
        || &rbuf[..apayload.len()] != apayload
    {
        return None;
    }
    Some((afd, id))
}

fn phase2_ashmem_mmap(rt: &mut KernelSyscallRuntime, afd: i32, ashmem_id: usize) -> bool {
    use core::sync::atomic::{AtomicUsize, Ordering};
    use rusnux_arch::mmu::PageFlags;

    static LAST_MAP_PA: AtomicUsize = AtomicUsize::new(0);
    fn record_map_pa(_va: usize, pa: usize, _flags: PageFlags) -> Result<(), ()> {
        if pa == 0 {
            return Err(());
        }
        LAST_MAP_PA.store(pa, Ordering::Release);
        Ok(())
    }

    let apath = b"/dev/ashmem\0";
    let apayload = b"ashmem-ok";
    let mut aname = [0u8; ASHMEM_NAME_LEN];
    let src_name = b"rusnux-phase2\0";
    aname[..src_name.len()].copy_from_slice(src_name);

    LAST_MAP_PA.store(0, Ordering::Release);
    rt.set_map_page_cb(record_map_pa);

    // Requesting EXEC when prot_mask is R|W (3) must fail EACCES.
    if rt.sys_mmap(
        0,
        PAGE_SIZE,
        MmapProt::READ | MmapProt::WRITE | MmapProt::EXEC,
        MmapFlags::SHARED,
        afd,
        0,
    ) != Err(Errno::EACCES)
    {
        return false;
    }
    let Ok(va1) = rt.sys_mmap(
        0,
        PAGE_SIZE,
        MmapProt::READ | MmapProt::WRITE,
        MmapFlags::SHARED,
        afd,
        0,
    ) else {
        return false;
    };
    let pa1 = LAST_MAP_PA.load(Ordering::Acquire);
    if pa1 == 0
        || ashmem_map_count(ashmem_id) != Some(1)
        // SET_NAME and SET_SIZE must fail after the region has been mapped.
        || rt.sys_ioctl(afd, ASHMEM_SET_NAME, aname.as_ptr() as usize) != Err(Errno::EINVAL)
        || rt.sys_ioctl(afd, ASHMEM_SET_SIZE, 4096) != Err(Errno::EINVAL)
    {
        return false;
    }
    let Ok(va2) = rt.sys_mmap(
        0,
        PAGE_SIZE,
        MmapProt::READ | MmapProt::WRITE,
        MmapFlags::SHARED,
        afd,
        0,
    ) else {
        return false;
    };
    let pa2 = LAST_MAP_PA.load(Ordering::Acquire);
    if va2 == va1 || pa2 != pa1 || ashmem_map_count(ashmem_id) != Some(2) {
        return false;
    }
    let mut snap = [0u8; 9];
    rusnux_kernel_core::mm::mmap::copy_from_phys_page(pa1 as u64, 0, &mut snap);
    if &snap != apayload
        || rt.sys_mprotect(va1, PAGE_SIZE, MmapProt::READ) != Ok(0)
        || rt.sys_mprotect(
            va1,
            PAGE_SIZE,
            MmapProt::READ | MmapProt::WRITE | MmapProt::EXEC,
        ) != Err(Errno::EACCES)
        || rt.sys_munmap(va1, PAGE_SIZE) != Ok(0)
        || ashmem_map_count(ashmem_id) != Some(1)
        || rt.sys_munmap(va2, PAGE_SIZE) != Ok(0)
        || ashmem_map_count(ashmem_id) != Some(0)
    {
        return false;
    }
    // Region narrowed to PROT_READ before mmap must reject RW mmap and RW mprotect.
    let Some(afd_ro) = open_fd(rt, apath, 0) else {
        return false;
    };
    if rt.sys_ioctl(afd_ro, ASHMEM_SET_SIZE, PAGE_SIZE) != Ok(0)
        || rt.sys_ioctl(afd_ro, ASHMEM_SET_PROT_MASK, MmapProt::READ as usize) != Ok(0)
        || rt.sys_mmap(
            0,
            PAGE_SIZE,
            MmapProt::READ | MmapProt::WRITE,
            MmapFlags::SHARED,
            afd_ro,
            0,
        ) != Err(Errno::EACCES)
    {
        return false;
    }
    let Ok(va_ro) = rt.sys_mmap(0, PAGE_SIZE, MmapProt::READ, MmapFlags::SHARED, afd_ro, 0) else {
        return false;
    };
    if rt.sys_mprotect(va_ro, PAGE_SIZE, MmapProt::READ | MmapProt::WRITE) != Err(Errno::EACCES)
        || rt.sys_munmap(va_ro, PAGE_SIZE) != Ok(0)
    {
        return false;
    }
    let _ = rt.sys_close(afd_ro);
    true
}

fn phase2_ashmem_scm_rights(rt: &mut KernelSyscallRuntime, afd: i32, ashmem_id: usize) -> bool {
    use rusnux_net::af_unix::{CmsgHdr, MSG_CMSG_CLOEXEC, MSG_CTRUNC, SCM_RIGHTS, SOL_SOCKET};

    let scm_data = b"scm-ashmem";
    let mut rbuf = [0u8; 32];
    if rt.sys_lseek(afd, 0, SEEK_SET) != Ok(0)
        || rt.sys_write(afd, scm_data.as_ptr() as usize, scm_data.len()) != Ok(scm_data.len())
    {
        return false;
    }
    let mut sv = [-1i32; 2];
    if rt
        .sys_socketpair(
            AF_UNIX,
            SOCK_STREAM | SOCK_CLOEXEC,
            0,
            core::ptr::from_mut(&mut sv) as usize,
        )
        .is_err()
    {
        return false;
    }
    let tag = b"fd";
    let send_iov = IoVec {
        iov_base: tag.as_ptr() as usize,
        iov_len: tag.len(),
    };
    let mut send_cmsg = [0u8; 24];
    let shdr_cmsg = CmsgHdr {
        cmsg_len: core::mem::size_of::<CmsgHdr>() + core::mem::size_of::<i32>(),
        cmsg_level: SOL_SOCKET,
        cmsg_type: SCM_RIGHTS,
    };
    send_cmsg[0..8].copy_from_slice(&shdr_cmsg.cmsg_len.to_ne_bytes());
    send_cmsg[8..12].copy_from_slice(&shdr_cmsg.cmsg_level.to_ne_bytes());
    send_cmsg[12..16].copy_from_slice(&shdr_cmsg.cmsg_type.to_ne_bytes());
    send_cmsg[16..20].copy_from_slice(&afd.to_ne_bytes());

    let mut send_msg = [0u8; 56];
    send_msg[16..24].copy_from_slice(&(core::ptr::from_ref(&send_iov) as u64).to_ne_bytes());
    send_msg[24..32].copy_from_slice(&1u64.to_ne_bytes());
    send_msg[32..40].copy_from_slice(&(send_cmsg.as_ptr() as u64).to_ne_bytes());
    send_msg[40..48].copy_from_slice(&(send_cmsg.len() as u64).to_ne_bytes());

    if rt.sys_sendmsg(sv[0], send_msg.as_ptr() as usize, 0) != Ok(tag.len())
        || file_refs(rt, afd) != Some(2)
    {
        return false;
    }

    let mut recv_tag = [0u8; 2];
    let recv_iov = IoVec {
        iov_base: recv_tag.as_mut_ptr() as usize,
        iov_len: recv_tag.len(),
    };
    let mut recv_cmsg = [0u8; 24];
    let mut recv_msg = [0u8; 56];
    recv_msg[16..24].copy_from_slice(&(core::ptr::from_ref(&recv_iov) as u64).to_ne_bytes());
    recv_msg[24..32].copy_from_slice(&1u64.to_ne_bytes());
    recv_msg[32..40].copy_from_slice(&(recv_cmsg.as_mut_ptr() as u64).to_ne_bytes());
    recv_msg[40..48].copy_from_slice(&(recv_cmsg.len() as u64).to_ne_bytes());

    if rt.sys_recvmsg(sv[1], recv_msg.as_mut_ptr() as usize, MSG_CMSG_CLOEXEC) != Ok(tag.len())
        || &recv_tag != tag
    {
        return false;
    }
    let r_controllen = u64::from_ne_bytes(recv_msg[40..48].try_into().unwrap_or([0; 8]));
    let r_cmsg_len = usize::from_ne_bytes(recv_cmsg[0..8].try_into().unwrap_or([0; 8]));
    let r_cmsg_level = i32::from_ne_bytes(recv_cmsg[8..12].try_into().unwrap_or([0; 4]));
    let r_cmsg_type = i32::from_ne_bytes(recv_cmsg[12..16].try_into().unwrap_or([0; 4]));
    let recv_fd = i32::from_ne_bytes(recv_cmsg[16..20].try_into().unwrap_or([0; 4]));
    if r_controllen < 20
        || r_cmsg_len != 20
        || r_cmsg_level != SOL_SOCKET
        || r_cmsg_type != SCM_RIGHTS
        || recv_fd < 3
        || recv_fd == afd
        || rt.sys_fcntl(recv_fd, F_GETFD, 0) != Ok(FD_CLOEXEC as usize)
        || file_refs(rt, afd) != Some(2)
        || rt.sys_lseek(recv_fd, 0, SEEK_SET) != Ok(0)
        || rt.sys_read(recv_fd, rbuf.as_mut_ptr() as usize, scm_data.len()) != Ok(scm_data.len())
        || &rbuf[..scm_data.len()] != scm_data
    {
        return false;
    }

    // Truncated control buffer sets MSG_CTRUNC and drops the unreceived FD ref cleanly.
    if rt.sys_sendmsg(sv[0], send_msg.as_ptr() as usize, 0) != Ok(tag.len())
        || file_refs(rt, afd) != Some(3)
    {
        return false;
    }
    let mut trunc_msg = [0u8; 56];
    trunc_msg[16..24].copy_from_slice(&(core::ptr::from_ref(&recv_iov) as u64).to_ne_bytes());
    trunc_msg[24..32].copy_from_slice(&1u64.to_ne_bytes());
    trunc_msg[32..40].copy_from_slice(&(recv_cmsg.as_mut_ptr() as u64).to_ne_bytes());
    trunc_msg[40..48].copy_from_slice(&8u64.to_ne_bytes());
    if rt.sys_recvmsg(sv[1], trunc_msg.as_mut_ptr() as usize, 0) != Ok(tag.len()) {
        return false;
    }
    let trunc_clen = u64::from_ne_bytes(trunc_msg[40..48].try_into().unwrap_or([0; 8]));
    let trunc_flags = i32::from_ne_bytes(trunc_msg[48..52].try_into().unwrap_or([0; 4]));
    if trunc_clen != 0 || (trunc_flags & MSG_CTRUNC) == 0 || file_refs(rt, afd) != Some(2) {
        return false;
    }

    // Closing original fd leaves receiver alive; closing receiver frees ashmem entry.
    let _ = rt.sys_close(afd);
    if file_refs(rt, recv_fd) != Some(1)
        || rt.sys_lseek(recv_fd, 0, SEEK_SET) != Ok(0)
        || rt.sys_read(recv_fd, rbuf.as_mut_ptr() as usize, scm_data.len()) != Ok(scm_data.len())
        || &rbuf[..scm_data.len()] != scm_data
    {
        return false;
    }
    let _ = rt.sys_close(recv_fd);
    if ashmem_map_count(ashmem_id).is_some() {
        return false;
    }
    let _ = rt.sys_close(sv[0]);
    let _ = rt.sys_close(sv[1]);
    true
}

fn phase2_selinux_and_rofs(rt: &mut KernelSyscallRuntime, expected_prop: &[u8]) -> bool {
    use rusnux_security::selinux::SELINUX_STATUS_LEN;

    let mut sbuf = [0u8; 32];
    let Some(efd) = open_fd(rt, b"/sys/fs/selinux/enforce\0", 0) else {
        return false;
    };
    if rt.sys_read(efd, sbuf.as_mut_ptr() as usize, sbuf.len()) != Ok(1) || sbuf[0] != b'0' {
        return false;
    }
    let one = b"1\n";
    if rt.sys_write(efd, one.as_ptr() as usize, one.len()) != Ok(one.len())
        || rt.sys_lseek(efd, 0, SEEK_SET) != Ok(0)
        || rt.sys_read(efd, sbuf.as_mut_ptr() as usize, sbuf.len()) != Ok(1)
        || sbuf[0] != b'1'
    {
        return false;
    }
    let zero = b"0";
    let _ = rt.sys_write(efd, zero.as_ptr() as usize, zero.len());
    let _ = rt.sys_close(efd);

    let Some(pvfd) = open_fd(rt, b"/sys/fs/selinux/policyvers\0", 0) else {
        return false;
    };
    if rt.sys_read(pvfd, sbuf.as_mut_ptr() as usize, sbuf.len()) != Ok(2) || &sbuf[..2] != b"30" {
        return false;
    }
    let _ = rt.sys_close(pvfd);

    let Some(stfd) = open_fd(rt, b"/sys/fs/selinux/status\0", 0) else {
        return false;
    };
    if rt.sys_read(stfd, sbuf.as_mut_ptr() as usize, sbuf.len()) != Ok(SELINUX_STATUS_LEN) {
        return false;
    }
    let _ = rt.sys_close(stfd);

    let Some(lfd) = open_fd(rt, b"/sys/fs/selinux/load\0", 0) else {
        return false;
    };
    if rt.sys_read(lfd, sbuf.as_mut_ptr() as usize, 4) != Err(Errno::EACCES) {
        return false;
    }
    let _ = rt.sys_close(lfd);

    // Mock ReadOnlyFsBackend
    let bp_path = b"/system/build.prop\0";
    if rt.sys_openat(AT_FDCWD, bp_path.as_ptr() as usize, 1, 0) != Err(Errno::EROFS) {
        return false;
    }
    let Some(bpfd) = open_fd(rt, bp_path, 0) else {
        return false;
    };
    let mut bp_stat = AbiStat::default();
    let expected_len = expected_prop.len();
    let mut bp_buf = [0u8; 32];
    if rt.sys_fstat(bpfd, core::ptr::from_mut(&mut bp_stat) as usize) != Ok(0)
        || i64::try_from(expected_len).ok() != Some(bp_stat.st_size)
        || rt.sys_read(bpfd, bp_buf.as_mut_ptr() as usize, bp_buf.len()) != Ok(expected_len)
        || &bp_buf[..expected_len] != expected_prop
        || rt.sys_write(bpfd, bp_buf.as_ptr() as usize, 1) != Err(Errno::EROFS)
        || rt.sys_lseek(bpfd, 0, SEEK_END) != Ok(expected_len)
    {
        return false;
    }
    let _ = rt.sys_close(bpfd);
    true
}

fn phase2_seccomp(rt: &mut KernelSyscallRuntime) -> bool {
    use rusnux_kernel_core::runtime::SyscallEntry;
    use rusnux_kernel_core::seccomp::{
        BPF_ABS, BPF_JEQ, BPF_JMP, BPF_K, BPF_LD, BPF_RET, BPF_W, SECCOMP_RET_TRAP,
    };
    use rusnux_linux_compat::dispatch::dispatch_syscall;
    use rusnux_linux_compat::syscall_nr::{
        SYS_CLOSE, SYS_EXIT, SYS_EXIT_GROUP, SYS_GETPID, SYS_OPENAT, SYS_RT_SIGRETURN,
    };

    let Ok(eperm) = u32::try_from(Errno::EPERM.code()) else {
        return false;
    };
    let action_ok = SECCOMP_RET_ERRNO;
    let action_bad: u32 = 0x1234_0000;
    if rt.sys_seccomp(
        SECCOMP_GET_ACTION_AVAIL,
        0,
        core::ptr::from_ref(&action_ok) as usize,
    ) != Ok(0)
        || rt.sys_seccomp(
            SECCOMP_GET_ACTION_AVAIL,
            0,
            core::ptr::from_ref(&action_bad) as usize,
        ) != Err(Errno::EOPNOTSUPP)
    {
        return false;
    }
    let prog = [
        SockFilter::stmt(BPF_LD | BPF_W | BPF_ABS, 0),
        SockFilter::jump(BPF_JMP | BPF_JEQ | BPF_K, SYS_GETPID as u32, 0, 1),
        SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | eperm),
        SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    ];
    let fprog = SockFprog {
        len: prog.len() as u16,
        _pad: [0; 6],
        filter: prog.as_ptr() as u64,
    };
    if rt.sys_prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != Ok(0)
        || rt.sys_seccomp(
            SECCOMP_SET_MODE_FILTER,
            0,
            core::ptr::from_ref(&fprog) as usize,
        ) != Ok(0)
        || rt.sys_prctl(PR_GET_SECCOMP, 0, 0, 0, 0) != Ok(SECCOMP_MODE_FILTER as usize)
        || dispatch_syscall(&mut *rt, SYS_GETPID, [0; 6]) != Errno::EPERM.as_isize()
        || rt.seccomp.denials != 1
    {
        return false;
    }

    // SECCOMP_SET_MODE_STRICT on a second fresh runtime.
    let bpath = b"/dev/binder\0";
    let mut rt_strict = Box::new(KernelSyscallRuntime::new());
    rt_strict.unwind_on_exit = false;
    if rt_strict.sys_seccomp(SECCOMP_SET_MODE_STRICT, 0, 0) != Ok(0)
        || rt_strict.sys_prctl(PR_GET_SECCOMP, 0, 0, 0, 0) != Ok(SECCOMP_MODE_STRICT as usize)
        || dispatch_syscall(
            &mut *rt_strict,
            SYS_OPENAT,
            [
                (AT_FDCWD as isize).cast_unsigned(),
                bpath.as_ptr() as usize,
                0,
                0,
                0,
                0,
            ],
        ) != Errno::EPERM.as_isize()
        || rt_strict.exit_status != Some(128 + 9)
        || rusnux_kernel_core::selftest::enter_syscall(&mut rt_strict, SYS_EXIT, [0; 6])
            != SyscallEntry::Run
        || rusnux_kernel_core::selftest::enter_syscall(&mut rt_strict, SYS_RT_SIGRETURN, [0; 6])
            != SyscallEntry::Run
        || rusnux_kernel_core::selftest::enter_syscall(&mut rt_strict, SYS_EXIT_GROUP, [0; 6])
            != SyscallEntry::Kill(9)
    {
        return false;
    }

    // A refused call never reaches its handler, `rt_sigreturn` included.
    let mut rt_deny = Box::new(KernelSyscallRuntime::new());
    rt_deny.unwind_on_exit = false;
    let Some(efd) = rt_deny.sys_eventfd2(0, 0).ok().and_then(to_fd) else {
        return false;
    };
    let Ok(efd_arg) = usize::try_from(efd) else {
        return false;
    };
    let deny = [
        SockFilter::stmt(BPF_LD | BPF_W | BPF_ABS, 0),
        SockFilter::jump(BPF_JMP | BPF_JEQ | BPF_K, SYS_CLOSE as u32, 0, 1),
        SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO),
        SockFilter::jump(BPF_JMP | BPF_JEQ | BPF_K, SYS_RT_SIGRETURN as u32, 0, 1),
        SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | eperm),
        SockFilter::jump(BPF_JMP | BPF_JEQ | BPF_K, SYS_GETPID as u32, 0, 1),
        SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    ];
    let deny_prog = SockFprog {
        len: deny.len() as u16,
        _pad: [0; 6],
        filter: deny.as_ptr() as u64,
    };
    if rt_deny.sys_prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != Ok(0)
        || rt_deny.sys_seccomp(
            SECCOMP_SET_MODE_FILTER,
            0,
            core::ptr::from_ref(&deny_prog) as usize,
        ) != Ok(0)
        || dispatch_syscall(&mut *rt_deny, SYS_CLOSE, [efd_arg, 0, 0, 0, 0, 0]) != 0
        || rt_deny.sys_close(efd) != Ok(0)
        || dispatch_syscall(&mut *rt_deny, SYS_RT_SIGRETURN, [0; 6]) != Errno::EPERM.as_isize()
        || rusnux_kernel_core::selftest::enter_syscall(&mut rt_deny, SYS_RT_SIGRETURN, [0; 6])
            != SyscallEntry::Skip(Errno::EPERM.as_isize())
    {
        return false;
    }
    rt_deny.set_sig_mask(u64::MAX);
    dispatch_syscall(&mut *rt_deny, SYS_GETPID, [7, 0, 0, 0, 0, 0]) == 7
        && rt_deny.take_next_pending_signal() == Some(31)
        && rt_deny.seccomp.denials == 4
}

/// Phase-2 self-test verifying wired Android/security/ext4 syscall paths
/// using fresh heap-allocated runtimes (keeps stack usage < 4 KiB):
/// - `/dev/binder` & `/dev/hwbinder` (`BINDER_VERSION`, `BINDER_SET_MAX_THREADS`,
///   `BINDER_SET_CONTEXT_MGR`, `BINDER_WRITE_READ`, `BINDER_THREAD_EXIT`)
/// - `/dev/ashmem` (`SET_NAME`/`GET_NAME`, `SET_SIZE`/`GET_SIZE`, `PROT_MASK`,
///   `UNPIN`/`GET_PIN_STATUS`/`PIN`, `write`/`lseek`/`read`)
/// - `/sys/fs/selinux/{enforce,policyvers,status,load}`
/// - `sys_seccomp` (`GET_ACTION_AVAIL`, `SET_MODE_FILTER`, `SET_MODE_STRICT`)
/// - Pluggable [`ReadOnlyFsBackend`] (`O_RDONLY` open/stat/read/lseek, write `EROFS`)
pub fn selftest_runtime_phase2() -> bool {
    use rusnux_drv_android::ashmem::{ASHMEM_NOT_PURGED, ASHMEM_WAS_PURGED};

    const BUILD_PROP_FIXTURE: &[u8] = b"ro.product.device=rusnux-test\n";

    struct MockRoFs;
    impl ReadOnlyFsBackend for MockRoFs {
        fn stat_size(&mut self, path: &str) -> Option<u64> {
            (path == "/system/build.prop").then_some(BUILD_PROP_FIXTURE.len() as u64)
        }

        fn read_at(&mut self, path: &str, offset: u64, out: &mut [u8]) -> Result<usize, Errno> {
            if path != "/system/build.prop" {
                return Err(Errno::ENOENT);
            }
            let off = offset as usize;
            if off >= BUILD_PROP_FIXTURE.len() {
                return Ok(0);
            }
            let n = out.len().min(BUILD_PROP_FIXTURE.len() - off);
            out[..n].copy_from_slice(&BUILD_PROP_FIXTURE[off..off + n]);
            Ok(n)
        }
    }

    let mut rt = Box::new(KernelSyscallRuntime::new());
    rt.unwind_on_exit = false;
    rt.attach_vfs(init_vfs_mounts_with_android_ipc());
    rt.attach_ro_fs(Box::new(MockRoFs));

    if !phase2_binder_domains(&mut rt)
        || !phase2_binder_ctl_add(&mut rt)
        || !phase2_binder_ipc()
    {
        return false;
    }
    let Some((afd, ashmem_id)) = phase2_ashmem_basic(&mut rt) else {
        return false;
    };
    if !phase2_ashmem_mmap(&mut rt, afd, ashmem_id) {
        return false;
    }
    let pin = AshmemPin {
        offset: 0,
        len: 4096,
    };
    let mut rbuf = [0u8; 32];
    if rt.sys_ioctl(afd, ASHMEM_UNPIN, core::ptr::from_ref(&pin) as usize)
        != Ok(ASHMEM_NOT_PURGED as usize)
        || !reclaim_ashmem()
        || rt.sys_ioctl(afd, ASHMEM_PIN, core::ptr::from_ref(&pin) as usize)
            != Ok(ASHMEM_WAS_PURGED as usize)
        || rt.sys_lseek(afd, 0, SEEK_SET) != Ok(0)
        || rt.sys_read(afd, rbuf.as_mut_ptr() as usize, 9) != Ok(9)
        || rbuf[..9].iter().any(|&b| b != 0)
    {
        return false;
    }
    phase2_ashmem_scm_rights(&mut rt, afd, ashmem_id)
        && phase2_selinux_and_rofs(&mut rt, BUILD_PROP_FIXTURE)
        && phase2_seccomp(&mut rt)
}

/// Verifies the syscall trace ring sticky head, rolling tail, and unhandled summary.
fn phase3_trace_ring(rt: &mut KernelSyscallRuntime) -> bool {
    use rusnux_linux_compat::syscall_nr::SYS_GETPID;

    rt.reset_trace();
    for i in 0..40usize {
        let nr = if i == 3 {
            999
        } else if i == 35 {
            998
        } else {
            SYS_GETPID
        };
        let Ok(ret) = isize::try_from(i) else {
            return false;
        };
        let ret = if nr >= 900 {
            Errno::ENOSYS.as_isize()
        } else {
            ret
        };
        rt.record_syscall_trace(nr, [i, i + 1, i + 2, 0, 0, 0], ret);
    }
    let summary = rt.trace_summary();
    let entries = rt.trace_entries();
    if summary.total_syscalls != 40
        || summary.unhandled_count != 2
        || summary.first_unhandled_nr != Some(999)
        || summary.head_len != SYSCALL_TRACE_HEAD
        || summary.tail_len != 8
        || entries.len() != SYSCALL_TRACE_HEAD + 8
        || entries[0].arg0 != 0
        || entries[3].nr != 999
        || entries[39].arg0 != 39
    {
        return false;
    }
    for i in 40..80usize {
        let Ok(ret) = isize::try_from(i) else {
            return false;
        };
        rt.record_syscall_trace(SYS_GETPID, [i, 0, 0, 0, 0, 0], ret);
    }
    let entries2 = rt.trace_entries();
    if entries2.len() != MAX_SYSCALL_TRACE
        || entries2[0].arg0 != 0
        || entries2[MAX_SYSCALL_TRACE - 1].arg0 != 79
    {
        return false;
    }
    rt.reset_trace();
    rt.trace_entries().is_empty() && rt.trace_summary().total_syscalls == 0
}

fn phase3_io_and_mmap(rt: &mut KernelSyscallRuntime) -> bool {
    let mname = b"phase3-iov\0";
    let Some(mfd) = rt.sys_memfd_create(mname.as_ptr() as usize, 0).ok().and_then(to_fd) else {
        return false;
    };
    let part1 = b"hello-";
    let part2 = b"bionic";
    let iov = [
        IoVec {
            iov_base: part1.as_ptr() as usize,
            iov_len: part1.len(),
        },
        IoVec {
            iov_base: part2.as_ptr() as usize,
            iov_len: part2.len(),
        },
    ];
    let mut pbuf = [0u8; 6];
    if rt.sys_writev(mfd, iov.as_ptr() as usize, 2) != Ok(12)
        || rt.sys_lseek(mfd, 0, SEEK_CUR) != Ok(12)
        || rt.sys_pread64(mfd, pbuf.as_mut_ptr() as usize, 6, 6) != Ok(6)
        || &pbuf != b"bionic"
        || rt.sys_lseek(mfd, 0, SEEK_CUR) != Ok(12)
    {
        return false;
    }
    let _ = rt.sys_close(mfd);

    // faccessat, newfstatat (path + AT_EMPTY_PATH), pread64 on Ext4File.
    let lib_path = b"/system/lib64/libtest.so\0";
    let missing_path = b"/system/lib64/nope.so\0";
    let mut st = AbiStat::default();
    if rt.sys_faccessat(AT_FDCWD, lib_path.as_ptr() as usize, 0, 0) != Ok(0)
        || rt.sys_faccessat(AT_FDCWD, missing_path.as_ptr() as usize, 0, 0) != Err(Errno::ENOENT)
        || rt.sys_newfstatat(
            AT_FDCWD,
            lib_path.as_ptr() as usize,
            core::ptr::from_mut(&mut st) as usize,
            0,
        ) != Ok(0)
        || st.st_size != 17
    {
        return false;
    }
    let Some(lfd) = open_fd(rt, lib_path, 0) else {
        return false;
    };
    let empty = b"\0";
    let mut st2 = AbiStat::default();
    let mut lbuf = [0u8; 7];
    let exe_link = b"/proc/self/exe\0";
    let mut rl_buf = [0u8; 64];
    if rt.sys_newfstatat(
        lfd,
        empty.as_ptr() as usize,
        core::ptr::from_mut(&mut st2) as usize,
        AT_EMPTY_PATH,
    ) != Ok(0)
        || st2.st_size != 17
        || rt.sys_pread64(lfd, lbuf.as_mut_ptr() as usize, 7, 6) != Ok(7)
        || &lbuf != b"LIB-PAY"
        || rt.sys_readlinkat(
            AT_FDCWD,
            exe_link.as_ptr() as usize,
            rl_buf.as_mut_ptr() as usize,
            rl_buf.len(),
        ) != Ok("/system/bin/init".len())
        || &rl_buf[.."/system/bin/init".len()] != b"/system/bin/init"
        || rt.sys_readlinkat(
            AT_FDCWD,
            lib_path.as_ptr() as usize,
            rl_buf.as_mut_ptr() as usize,
            rl_buf.len(),
        ) != Err(Errno::EINVAL)
    {
        return false;
    }

    // MAP_FIXED + file-backed mmap using an aligned heap buffer (safe in EL1 tests).
    let mut backing = alloc::vec![0u8; PAGE_SIZE * 2];
    let bstart = backing.as_mut_ptr() as usize;
    let map_va = (bstart + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
    if map_va + PAGE_SIZE <= bstart + backing.len() {
        let Ok(mapped) = rt.sys_mmap(
            map_va,
            PAGE_SIZE,
            MmapProt::READ | MmapProt::WRITE,
            MmapFlags::PRIVATE | MmapFlags::FIXED,
            lfd,
            0,
        ) else {
            return false;
        };
        if mapped != map_va {
            return false;
        }
        // SAFETY: `mapped..mapped + PAGE_SIZE` lies strictly within `backing`.
        let slice = unsafe { core::slice::from_raw_parts(mapped as *const u8, 17) };
        if slice != b"ELF64-LIB-PAYLOAD" {
            return false;
        }
    }
    let _ = rt.sys_close(lfd);
    true
}

fn phase3_misc_and_sched(rt: &mut KernelSyscallRuntime) -> bool {
    use rusnux_linux_compat::syscall_nr::{SYS_PERSONALITY, SYS_UMASK};
    use rusnux_linux_compat::types::KernelSigAction;

    let mut old_act = KernelSigAction::default();
    let mut old_mask = [0xAAu8; 8];
    let mut cap_hdr = CapUserHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut cap_data = [CapUserData::default(); 2];
    let mut rlim = Rlimit::default();
    let mut rlim2 = Rlimit::default();
    if rt.sys_madvise(0x1000, PAGE_SIZE, 4) != Ok(0)
        || rt.sys_rt_sigaction(11, 0, core::ptr::from_mut(&mut old_act) as usize, 8) != Ok(0)
        || rt.sys_rt_sigprocmask(0, 0, old_mask.as_mut_ptr() as usize, 8) != Ok(0)
        || old_mask != [0u8; 8]
        || rt.sys_sigaltstack(0, 0) != Ok(0)
        || rt.sys_capget(
            core::ptr::from_mut(&mut cap_hdr) as usize,
            core::ptr::from_mut(&mut cap_data) as usize,
        ) != Ok(0)
        || cap_data[0].effective != u32::MAX
        || rt.sys_getrlimit(RLIMIT_STACK, core::ptr::from_mut(&mut rlim) as usize) != Ok(0)
        || rlim.rlim_cur != DEFAULT_STACK_RLIMIT
        || rt.sys_prlimit64(
            0,
            RLIMIT_NOFILE,
            0,
            core::ptr::from_mut(&mut rlim2) as usize,
        ) != Ok(0)
        || rlim2.rlim_cur != DEFAULT_NOFILE_RLIMIT
        || rt.sys_unhandled(SYS_UMASK, [0o077, 0, 0, 0, 0, 0]) != Ok(0o022)
        || rt.sys_unhandled(SYS_UMASK, [0o022, 0, 0, 0, 0, 0]) != Ok(0o077)
        || rt.sys_unhandled(SYS_PERSONALITY, [usize::MAX, 0, 0, 0, 0, 0]) != Ok(0)
    {
        return false;
    }

    let mut sp = SchedParam { sched_priority: 7 };
    let mut mask_buf = [0xAAu8; 16];
    let mut rr_ts = Timespec::default();
    let expected_mask = {
        let m = rusnux_arch::smp::online_cpu_mask();
        if m == 0 { 1 } else { m }
    };
    let zero_mask = 0u64.to_le_bytes();
    let mut got_cpu = u32::MAX;
    let mut got_node = u32::MAX;
    rt.sys_sched_getscheduler(0) == Ok(SCHED_NORMAL as usize)
        && rt.sys_sched_setscheduler(0, SCHED_NORMAL, 0) == Ok(0)
        && rt.sys_sched_setscheduler(0, 99, 0) == Err(Errno::EINVAL)
        && rt.sys_sched_getparam(0, core::ptr::from_mut(&mut sp) as usize) == Ok(0)
        && sp.sched_priority == 0
        && rt.sys_sched_setparam(0, 0) == Ok(0)
        && rt.sys_sched_get_priority_max(SCHED_FIFO) == Ok(99)
        && rt.sys_sched_get_priority_max(SCHED_NORMAL) == Ok(0)
        && rt.sys_sched_get_priority_min(SCHED_RR) == Ok(1)
        && rt.sys_sched_get_priority_min(SCHED_NORMAL) == Ok(0)
        && rt.sys_sched_getaffinity(0, 4, mask_buf.as_mut_ptr() as usize) == Err(Errno::EINVAL)
        && rt.sys_sched_getaffinity(0, 16, mask_buf.as_mut_ptr() as usize) == Ok(8)
        && u64::from_le_bytes(mask_buf[..8].try_into().unwrap_or([0; 8])) == expected_mask
        && mask_buf[8..16] == [0u8; 8]
        && rt.sys_sched_setaffinity(0, 8, zero_mask.as_ptr() as usize) == Err(Errno::EINVAL)
        && rt.sys_sched_setaffinity(0, 8, mask_buf.as_ptr() as usize) == Ok(0)
        && rt.sys_getcpu(
            core::ptr::from_mut(&mut got_cpu) as usize,
            core::ptr::from_mut(&mut got_node) as usize,
            0,
        ) == Ok(0)
        && usize::try_from(got_cpu).ok() == Some(rusnux_arch::smp::cpu_id())
        && got_node == 0
        && rt.sys_sched_yield() == Ok(0)
        && rt.sys_sched_rr_get_interval(0, core::ptr::from_mut(&mut rr_ts) as usize) == Ok(0)
        && rr_ts.tv_sec == 0
        && rr_ts.tv_nsec == 10_000_000
}

/// Phase-3 self-test verifying:
/// - Syscall trace ring buffer (sticky first 32 + rolling last 32 + unhandled tracking)
/// - `writev`, `pread64`, `newfstatat` (including `AT_EMPTY_PATH`), `faccessat`, `readlinkat`
/// - `MAP_FIXED` anonymous + file-backed `mmap` over a mock [`ReadOnlyFsBackend`]
/// - `madvise`, `rt_sigaction`, `rt_sigprocmask`, `sigaltstack`, `capget`, `getrlimit`, `prlimit64`
/// - `umask` and `personality` via `sys_unhandled`
pub fn selftest_runtime_phase3() -> bool {
    let _isolated = rusnux_kernel_core::selftest::isolate_subsystems();

    struct MockLibFs;
    impl ReadOnlyFsBackend for MockLibFs {
        fn stat_size(&mut self, path: &str) -> Option<u64> {
            match path {
                "/system/lib64/libtest.so" => Some(b"ELF64-LIB-PAYLOAD".len() as u64),
                "/system/bin/init" => Some(16),
                _ => None,
            }
        }

        fn read_at(&mut self, path: &str, offset: u64, out: &mut [u8]) -> Result<usize, Errno> {
            if path != "/system/lib64/libtest.so" {
                return Err(Errno::ENOENT);
            }
            let data = b"ELF64-LIB-PAYLOAD";
            let off = offset as usize;
            if off >= data.len() {
                return Ok(0);
            }
            let n = out.len().min(data.len() - off);
            out[..n].copy_from_slice(&data[off..off + n]);
            Ok(n)
        }
    }

    let mut rt = Box::new(KernelSyscallRuntime::new());
    rt.unwind_on_exit = false;
    rt.attach_vfs(init_vfs_mounts());
    rt.attach_ro_fs(Box::new(MockLibFs));
    rt.set_exec_path("/system/bin/init");

    phase3_trace_ring(&mut rt) && phase3_io_and_mmap(&mut rt) && phase3_misc_and_sched(&mut rt)
}
