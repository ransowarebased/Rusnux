use super::*;

/// Self-test verifying Android 11 runtime syscall primitives (< 4 KiB stack):
/// `pipe2` R/W + `EAGAIN` + `EPIPE`, `dup3`, `fcntl`, `memfd_create` + `ftruncate` + `lseek`,
/// `socketpair` bidirectional echo, `bind`/`listen`/`connect`/`accept4`, `getrandom`,
/// `prctl` (`PR_SET_NAME`/`PR_GET_NAME`/`PR_SET_NO_NEW_PRIVS`/`PR_SET_VMA`), and `brk`.
pub fn selftest_runtime_android() -> bool {
    let mut rt = Box::new(KernelSyscallRuntime::new());
    rt.unwind_on_exit = false;

    // 1. pipe2 R/W + EAGAIN + EPIPE
    let mut pfds = [-1i32; 2];
    if rt
        .sys_pipe2(core::ptr::from_mut(&mut pfds) as usize, O_CLOEXEC | O_NONBLOCK)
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
        Ok(fd) if fd >= 10 => fd as i32,
        _ => return false,
    };
    if rt.sys_fcntl(dup_fd, F_GETFD, 0) != Ok(FD_CLOEXEC as usize) {
        return false;
    }
    let dup3_fd = 15i32;
    if rt.sys_dup3(pfds[0], dup3_fd, O_CLOEXEC) != Ok(dup3_fd as usize) {
        return false;
    }
    // Closing both read ends must trigger EPIPE on write.
    let _ = rt.sys_close(pfds[0]);
    let _ = rt.sys_close(dup3_fd);
    if rt.sys_write(pfds[1], msg.as_ptr() as usize, msg.len()) != Err(Errno::EPIPE) {
        return false;
    }
    let _ = rt.sys_close(pfds[1]);
    let _ = rt.sys_close(dup_fd);

    // 3. memfd_create + ftruncate + write + lseek + read
    let mname = b"android-ashmem\0";
    let mfd = match rt.sys_memfd_create(mname.as_ptr() as usize, 1) {
        Ok(fd) => fd as i32,
        Err(_) => return false,
    };
    if rt.ftruncate_fd(mfd, 128) != Ok(0) {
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
    let srv = match rt.sys_socket(AF_UNIX, SOCK_STREAM, 0) {
        Ok(fd) => fd as i32,
        Err(_) => return false,
    };
    let cli = match rt.sys_socket(AF_UNIX, SOCK_STREAM, 0) {
        Ok(fd) => fd as i32,
        Err(_) => return false,
    };
    if rt.sys_bind(srv, addr.as_ptr() as usize, 7).is_err()
        || rt.sys_listen(srv, 2).is_err()
        || rt.sys_connect(cli, addr.as_ptr() as usize, 7).is_err()
    {
        return false;
    }
    let acc = match rt.sys_accept4(srv, 0, 0, SOCK_CLOEXEC) {
        Ok(fd) => fd as i32,
        Err(_) => return false,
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

    true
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
    use rusnux_ipc::ashmem::{ASHMEM_IS_PINNED, ASHMEM_IS_UNPINNED, ASHMEM_NOT_PURGED};
    use rusnux_ipc::binder::{BC_ENTER_LOOPER, BINDER_CURRENT_PROTOCOL_VERSION};
    use rusnux_linux_compat::dispatch::dispatch_syscall;
    use rusnux_linux_compat::syscall_nr::{SYS_GETPID, SYS_OPENAT};
    use rusnux_security::seccomp::{BPF_JEQ, BPF_JMP, BPF_K, BPF_LD, BPF_RET, BPF_W, BPF_ABS};
    use rusnux_security::selinux::SELINUX_STATUS_LEN;

    struct MockRoFs;
    impl ReadOnlyFsBackend for MockRoFs {
        fn stat_size(&mut self, path: &str) -> Option<u64> {
            if path == "/system/build.prop" {
                Some(b"ro.product.device=ginkgo\n".len() as u64)
            } else {
                None
            }
        }

        fn read_at(&mut self, path: &str, offset: u64, out: &mut [u8]) -> Result<usize, Errno> {
            if path != "/system/build.prop" {
                return Err(Errno::ENOENT);
            }
            let data = b"ro.product.device=ginkgo\n";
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
    rt.attach_ro_fs(Box::new(MockRoFs));

    // 1. /dev/binder + /dev/hwbinder domain isolation
    let bpath = b"/dev/binder\0";
    let bfd = match rt.sys_openat(AT_FDCWD, bpath.as_ptr() as usize, 0, 0) {
        Ok(fd) => fd as i32,
        Err(_) => return false,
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
    {
        return false;
    }
    if rt.sys_ioctl(bfd, BINDER_SET_CONTEXT_MGR, 0) != Ok(0)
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
    if rt.sys_ioctl(bfd, BINDER_WRITE_READ, core::ptr::from_mut(&mut bwr) as usize) != Ok(0)
        || bwr.write_consumed != enter_looper.len() as u64
    {
        return false;
    }
    if rt.sys_ioctl(bfd, BINDER_THREAD_EXIT, 0) != Ok(0) {
        return false;
    }
    if rt.sys_lseek(bfd, 0, SEEK_SET) != Err(Errno::ESPIPE) {
        return false;
    }
    let hwpath = b"/dev/hwbinder\0";
    let hwfd = match rt.sys_openat(AT_FDCWD, hwpath.as_ptr() as usize, 0, 0) {
        Ok(fd) => fd as i32,
        Err(_) => return false,
    };
    if rt.sys_ioctl(hwfd, BINDER_SET_CONTEXT_MGR, 0) != Ok(0) {
        return false;
    }
    let _ = rt.sys_close(hwfd);
    let _ = rt.sys_close(bfd);

    // 2. /dev/ashmem ioctls + R/W
    let apath = b"/dev/ashmem\0";
    let afd = match rt.sys_openat(AT_FDCWD, apath.as_ptr() as usize, 0, 0) {
        Ok(fd) => fd as i32,
        Err(_) => return false,
    };
    let mut aname = [0u8; ASHMEM_NAME_LEN];
    let src_name = b"rusnux-phase2\0";
    aname[..src_name.len()].copy_from_slice(src_name);
    if rt.sys_ioctl(afd, ASHMEM_SET_NAME, aname.as_ptr() as usize) != Ok(0) {
        return false;
    }
    let mut got_aname = [0u8; ASHMEM_NAME_LEN];
    if rt.sys_ioctl(afd, ASHMEM_GET_NAME, got_aname.as_mut_ptr() as usize) != Ok(0)
        || &got_aname[..13] != b"rusnux-phase2"
    {
        return false;
    }
    if rt.sys_ioctl(afd, ASHMEM_SET_SIZE, 8192) != Ok(0)
        || rt.sys_ioctl(afd, ASHMEM_GET_SIZE, 0) != Ok(8192)
    {
        return false;
    }
    if rt.sys_ioctl(afd, ASHMEM_SET_PROT_MASK, 3) != Ok(0)
        || rt.sys_ioctl(afd, ASHMEM_GET_PROT_MASK, 0) != Ok(3)
    {
        return false;
    }
    let pin = AshmemPin {
        offset: 0,
        len: 4096,
    };
    if rt.sys_ioctl(afd, ASHMEM_UNPIN, core::ptr::from_ref(&pin) as usize)
        != Ok(ASHMEM_NOT_PURGED as usize)
        || rt.sys_ioctl(afd, ASHMEM_GET_PIN_STATUS, core::ptr::from_ref(&pin) as usize)
            != Ok(ASHMEM_IS_UNPINNED as usize)
        || rt.sys_ioctl(afd, ASHMEM_PIN, core::ptr::from_ref(&pin) as usize)
            != Ok(ASHMEM_NOT_PURGED as usize)
        || rt.sys_ioctl(afd, ASHMEM_GET_PIN_STATUS, core::ptr::from_ref(&pin) as usize)
            != Ok(ASHMEM_IS_PINNED as usize)
    {
        return false;
    }
    let apayload = b"ashmem-ok";
    let mut rbuf = [0u8; 32];
    if rt.sys_write(afd, apayload.as_ptr() as usize, apayload.len()) != Ok(apayload.len())
        || rt.sys_lseek(afd, 0, SEEK_SET) != Ok(0)
        || rt.sys_read(afd, rbuf.as_mut_ptr() as usize, apayload.len()) != Ok(apayload.len())
        || &rbuf[..apayload.len()] != apayload
    {
        return false;
    }
    let _ = rt.sys_close(afd);

    // 3. /sys/fs/selinux/{enforce,policyvers,status,load}
    let mut sbuf = [0u8; 32];
    let enf_path = b"/sys/fs/selinux/enforce\0";
    let efd = match rt.sys_openat(AT_FDCWD, enf_path.as_ptr() as usize, 0, 0) {
        Ok(fd) => fd as i32,
        Err(_) => return false,
    };
    if rt.sys_read(efd, sbuf.as_mut_ptr() as usize, sbuf.len()) != Ok(1) || sbuf[0] != b'0' {
        return false;
    }
    let one = b"1\n";
    if rt.sys_write(efd, one.as_ptr() as usize, one.len()) != Ok(one.len()) {
        return false;
    }
    if rt.sys_lseek(efd, 0, SEEK_SET) != Ok(0)
        || rt.sys_read(efd, sbuf.as_mut_ptr() as usize, sbuf.len()) != Ok(1)
        || sbuf[0] != b'1'
    {
        return false;
    }
    let zero = b"0";
    let _ = rt.sys_write(efd, zero.as_ptr() as usize, zero.len());
    let _ = rt.sys_close(efd);

    let pv_path = b"/sys/fs/selinux/policyvers\0";
    let pvfd = match rt.sys_openat(AT_FDCWD, pv_path.as_ptr() as usize, 0, 0) {
        Ok(fd) => fd as i32,
        Err(_) => return false,
    };
    if rt.sys_read(pvfd, sbuf.as_mut_ptr() as usize, sbuf.len()) != Ok(2)
        || &sbuf[..2] != b"30"
    {
        return false;
    }
    let _ = rt.sys_close(pvfd);

    let st_path = b"/sys/fs/selinux/status\0";
    let stfd = match rt.sys_openat(AT_FDCWD, st_path.as_ptr() as usize, 0, 0) {
        Ok(fd) => fd as i32,
        Err(_) => return false,
    };
    if rt.sys_read(stfd, sbuf.as_mut_ptr() as usize, sbuf.len()) != Ok(SELINUX_STATUS_LEN) {
        return false;
    }
    let _ = rt.sys_close(stfd);

    let load_path = b"/sys/fs/selinux/load\0";
    let lfd = match rt.sys_openat(AT_FDCWD, load_path.as_ptr() as usize, 0, 0) {
        Ok(fd) => fd as i32,
        Err(_) => return false,
    };
    if rt.sys_read(lfd, sbuf.as_mut_ptr() as usize, 4) != Err(Errno::EACCES) {
        return false;
    }
    let _ = rt.sys_close(lfd);

    // 4. Mock ReadOnlyFsBackend
    let bp_path = b"/system/build.prop\0";
    if rt.sys_openat(AT_FDCWD, bp_path.as_ptr() as usize, 1, 0) != Err(Errno::EROFS) {
        return false;
    }
    let bpfd = match rt.sys_openat(AT_FDCWD, bp_path.as_ptr() as usize, 0, 0) {
        Ok(fd) => fd as i32,
        Err(_) => return false,
    };
    let mut bp_stat = AbiStat::default();
    if rt.sys_fstat(bpfd, core::ptr::from_mut(&mut bp_stat) as usize) != Ok(0)
        || bp_stat.st_size != 25
    {
        return false;
    }
    let mut bp_buf = [0u8; 32];
    if rt.sys_read(bpfd, bp_buf.as_mut_ptr() as usize, bp_buf.len()) != Ok(25)
        || &bp_buf[..25] != b"ro.product.device=ginkgo\n"
    {
        return false;
    }
    if rt.sys_write(bpfd, bp_buf.as_ptr() as usize, 1) != Err(Errno::EROFS) {
        return false;
    }
    if rt.sys_lseek(bpfd, 0, SEEK_END) != Ok(25) {
        return false;
    }
    let _ = rt.sys_close(bpfd);

    // 5. sys_seccomp (GET_ACTION_AVAIL + SET_MODE_FILTER on fresh runtime)
    let action_ok = SECCOMP_RET_ERRNO;
    if rt.sys_seccomp(
        SECCOMP_GET_ACTION_AVAIL,
        0,
        core::ptr::from_ref(&action_ok) as usize,
    ) != Ok(0)
    {
        return false;
    }
    let action_bad: u32 = 0x1234_0000;
    if rt.sys_seccomp(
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
        SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | Errno::EPERM.code() as u32),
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
    {
        return false;
    }
    if dispatch_syscall(&mut *rt, SYS_GETPID, [0; 6]) != Errno::EPERM.as_isize() {
        return false;
    }
    if rt.seccomp_denials != 1 {
        return false;
    }

    // 6. SECCOMP_SET_MODE_STRICT on a second fresh runtime
    let mut rt_strict = Box::new(KernelSyscallRuntime::new());
    rt_strict.unwind_on_exit = false;
    if rt_strict.sys_seccomp(SECCOMP_SET_MODE_STRICT, 0, 0) != Ok(0)
        || rt_strict.sys_prctl(PR_GET_SECCOMP, 0, 0, 0, 0) != Ok(SECCOMP_MODE_STRICT as usize)
    {
        return false;
    }
    if dispatch_syscall(
        &mut *rt_strict,
        SYS_OPENAT,
        [AT_FDCWD as usize, bpath.as_ptr() as usize, 0, 0, 0, 0],
    ) != Errno::EPERM.as_isize()
    {
        return false;
    }

    true
}
