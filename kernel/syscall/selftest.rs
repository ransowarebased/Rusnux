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
