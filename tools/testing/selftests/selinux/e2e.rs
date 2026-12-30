//! Userspace half of `tools/testing/run-selinux.ps1`. The same static binary is
//! `/init` (the harness, in `kernel_t`) and, after an `exec`, the confined
//! subject `probe` (in `app_t`). Each case prints `R <name> <errno>`; the host
//! script compares it with the expected result and with the `avc:` lines.
#![no_std]
#![no_main]

use core::arch::{asm, global_asm};
use core::fmt::Write;

global_asm!(
    ".section .text.start",
    ".global _start",
    "_start:",
    "mov x0, sp",
    "bl rust_start",
);

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    out(b"E2E PANIC\n");
    exit(99)
}

// --- system calls -----------------------------------------------------------

fn syscall(nr: usize, args: [usize; 6]) -> isize {
    let ret: isize;
    // SAFETY: the Linux AArch64 convention; pointers passed by callers live
    // across the call.
    unsafe {
        asm!("svc #0",
            in("x8") nr,
            inlateout("x0") args[0] => ret,
            in("x1") args[1], in("x2") args[2], in("x3") args[3],
            in("x4") args[4], in("x5") args[5],
            options(nostack));
    }
    ret
}

macro_rules! sys {
    ($nr:expr $(, $arg:expr)*) => {{
        let given = [$($arg as usize),*];
        let mut args = [0usize; 6];
        args[..given.len()].copy_from_slice(&given);
        syscall($nr, args)
    }};
}

const SETXATTR: usize = 5;
const GETXATTR: usize = 8;
const DUP3: usize = 24;
const IOCTL: usize = 29;
const MKDIRAT: usize = 34;
const UNLINKAT: usize = 35;
const RENAMEAT: usize = 38;
const MOUNT: usize = 40;
const FTRUNCATE: usize = 46;
const CHROOT: usize = 51;
const OPENAT: usize = 56;
const CLOSE: usize = 57;
const PIPE2: usize = 59;
const READ: usize = 63;
const WRITE: usize = 64;
const EXIT: usize = 93;
const CLOCK_SETTIME: usize = 112;
const CLOCK_GETTIME: usize = 113;
const PTRACE: usize = 117;
const SCHED_YIELD: usize = 124;
const KILL: usize = 129;
const GETPPID: usize = 173;
const SOCKET: usize = 198;
const SOCKETPAIR: usize = 199;
const BIND: usize = 200;
const LISTEN: usize = 201;
const ACCEPT: usize = 202;
const CONNECT: usize = 203;
const SENDTO: usize = 206;
const GETSOCKOPT: usize = 209;
const SENDMSG: usize = 211;
const RECVMSG: usize = 212;
const CLONE: usize = 220;
const EXECVE: usize = 221;
const MMAP: usize = 222;
const WAIT4: usize = 260;
const MEMFD_CREATE: usize = 279;

const AT_FDCWD: isize = -100;
const O_RDONLY: usize = 0;
const O_WRONLY: usize = 1;
const O_RDWR: usize = 2;
const O_CREAT: usize = 0o100;
const EACCES: isize = 13;
const SIGCHLD: usize = 17;

fn errno(ret: isize) -> isize {
    if ret < 0 {
        -ret
    } else {
        0
    }
}

fn exit(code: i32) -> ! {
    sys!(EXIT, code);
    loop {}
}

fn open(path: &[u8], flags: usize) -> isize {
    sys!(OPENAT, AT_FDCWD, path.as_ptr(), flags, 0o755)
}

fn close(fd: isize) {
    sys!(CLOSE, fd);
}

fn read(fd: isize, buf: &mut [u8]) -> isize {
    sys!(READ, fd, buf.as_mut_ptr(), buf.len())
}

fn write(fd: isize, data: &[u8]) -> isize {
    sys!(WRITE, fd, data.as_ptr(), data.len())
}

fn out(text: &[u8]) {
    write(1, text);
}

/// Fixed line buffer so that one record reaches the console in one write.
struct Line {
    data: [u8; 256],
    len: usize,
}

impl Write for Line {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for &b in s.as_bytes() {
            if self.len < self.data.len() {
                self.data[self.len] = b;
                self.len += 1;
            }
        }
        Ok(())
    }
}

macro_rules! say {
    ($($arg:tt)*) => {{
        let mut line = Line { data: [0; 256], len: 0 };
        let _ = writeln!(line, $($arg)*);
        out(&line.data[..line.len]);
    }};
}

/// Open, then close. Returns the errno of the open.
fn try_open(path: &[u8], flags: usize) -> isize {
    let fd = open(path, flags);
    if fd >= 0 {
        close(fd);
    }
    errno(fd)
}

fn write_file(path: &[u8], data: &[u8]) -> isize {
    let fd = open(path, O_WRONLY);
    if fd < 0 {
        return errno(fd);
    }
    let n = write(fd, data);
    close(fd);
    errno(n)
}

fn read_file<'a>(path: &[u8], buf: &'a mut [u8]) -> Result<&'a [u8], isize> {
    let fd = open(path, O_RDONLY);
    if fd < 0 {
        return Err(errno(fd));
    }
    let n = read(fd, buf);
    close(fd);
    if n < 0 {
        return Err(errno(n));
    }
    Ok(&buf[..n as usize])
}

fn set_label(path: &[u8], context: &[u8]) -> isize {
    errno(sys!(
        SETXATTR,
        path.as_ptr(),
        b"security.selinux\0".as_ptr(),
        context.as_ptr(),
        context.len(),
        0
    ))
}

fn has_label(path: &[u8], context: &[u8]) -> isize {
    let mut buf = [0u8; 96];
    let n = sys!(
        GETXATTR,
        path.as_ptr(),
        b"security.selinux\0".as_ptr(),
        buf.as_mut_ptr(),
        buf.len()
    );
    if n < 0 {
        errno(n)
    } else if &buf[..n as usize] == context {
        0
    } else {
        say!(
            "label is {}",
            core::str::from_utf8(&buf[..n as usize]).unwrap_or("?")
        );
        -1
    }
}

fn fork() -> isize {
    sys!(CLONE, SIGCHLD, 0, 0, 0, 0)
}

/// Exit code of `pid`, or `128 + signal`.
fn wait(pid: isize) -> isize {
    let mut status = 0i32;
    let ret = sys!(WAIT4, pid, &mut status as *mut i32, 0, 0);
    if ret < 0 {
        return -1000 - ret;
    }
    if status & 0x7f == 0 {
        ((status >> 8) & 0xff) as isize
    } else {
        128 + (status & 0x7f) as isize
    }
}

/// Run `case` in a child and return its result, keeping the caller's state.
fn in_child(case: impl FnOnce() -> isize) -> isize {
    let pid = fork();
    if pid == 0 {
        exit(case() as i32);
    }
    if pid < 0 {
        return errno(pid);
    }
    wait(pid)
}

/// Replace the current image. Only returns on failure.
fn exec(path: &[u8], name: &[u8], argument: &[u8]) -> isize {
    let argv = [name.as_ptr(), argument.as_ptr(), core::ptr::null()];
    let envp = [core::ptr::null::<u8>()];
    errno(sys!(EXECVE, path.as_ptr(), argv.as_ptr(), envp.as_ptr()))
}

// --- sockets ----------------------------------------------------------------

const AF_UNIX: usize = 1;
const AF_INET: usize = 2;
const AF_NETLINK: usize = 16;
const SOCK_STREAM: usize = 1;
const SOCK_RAW: usize = 3;

/// Abstract `sockaddr_un`.
fn unix_address(name: &[u8]) -> ([u8; 32], usize) {
    let mut address = [0u8; 32];
    address[0] = AF_UNIX as u8;
    address[3..3 + name.len()].copy_from_slice(name);
    (address, 3 + name.len())
}

fn unix_listener(name: &[u8]) -> isize {
    let fd = sys!(SOCKET, AF_UNIX, SOCK_STREAM, 0);
    if fd < 0 {
        return fd;
    }
    let (address, len) = unix_address(name);
    let ret = sys!(BIND, fd, address.as_ptr(), len);
    if ret < 0 {
        return ret;
    }
    let ret = sys!(LISTEN, fd, 2);
    if ret < 0 {
        return ret;
    }
    fd
}

fn unix_connect(name: &[u8]) -> isize {
    let fd = sys!(SOCKET, AF_UNIX, SOCK_STREAM, 0);
    if fd < 0 {
        return errno(fd);
    }
    let (address, len) = unix_address(name);
    let ret = sys!(CONNECT, fd, address.as_ptr(), len);
    close(fd);
    errno(ret)
}

/// Listener, client and server end inside one domain; checks `SO_PEERSEC`.
fn unix_self(name: &[u8]) -> isize {
    let listener = unix_listener(name);
    if listener < 0 {
        return errno(listener);
    }
    let client = sys!(SOCKET, AF_UNIX, SOCK_STREAM, 0);
    let (address, len) = unix_address(name);
    let mut result = errno(sys!(CONNECT, client, address.as_ptr(), len));
    let server = sys!(ACCEPT, listener, 0, 0);
    if result == 0 {
        result = errno(server);
    }
    if result == 0 {
        let mut peer = [0u8; 64];
        let mut size = peer.len() as u32;
        let ret = sys!(
            GETSOCKOPT,
            client,
            1,
            31,
            peer.as_mut_ptr(),
            &mut size as *mut u32
        );
        result = errno(ret);
        if result == 0 && &peer[..size as usize] != b"u:r:app_t:s0\0" {
            result = -1;
        }
    }
    close(server);
    close(client);
    close(listener);
    result
}

/// Send one routing request of type `message`.
fn netlink(message: u16) -> isize {
    let fd = sys!(SOCKET, AF_NETLINK, SOCK_RAW, 0);
    if fd < 0 {
        return errno(fd);
    }
    let mut request = [0u8; 32];
    request[0] = 32;
    request[4..6].copy_from_slice(&message.to_le_bytes());
    request[6] = 1; // NLM_F_REQUEST
    let n = sys!(SENDTO, fd, request.as_ptr(), request.len(), 0, 0, 0);
    close(fd);
    errno(n)
}

#[repr(C)]
struct IoVec {
    base: *mut u8,
    len: usize,
}

#[repr(C)]
struct MsgHdr {
    name: usize,
    namelen: u32,
    iov: *mut IoVec,
    iovlen: usize,
    control: *mut u64,
    controllen: usize,
    flags: i32,
}

fn send_fd(socket: isize, fd: isize) -> isize {
    let mut byte = [b'f'];
    let mut iov = IoVec {
        base: byte.as_mut_ptr(),
        len: 1,
    };
    // cmsg_len = 20, SOL_SOCKET, SCM_RIGHTS, then the descriptor.
    let mut control = [20u64, 1 | (1 << 32), fd as u64];
    let message = MsgHdr {
        name: 0,
        namelen: 0,
        iov: &mut iov,
        iovlen: 1,
        control: control.as_mut_ptr(),
        controllen: 24,
        flags: 0,
    };
    errno(sys!(SENDMSG, socket, &message as *const MsgHdr, 0))
}

/// 0 when the descriptor arrived, `EACCES` when the kernel withheld it.
fn receive_fd(socket: isize) -> isize {
    let mut byte = [0u8];
    let mut iov = IoVec {
        base: byte.as_mut_ptr(),
        len: 1,
    };
    let mut control = [0u64; 3];
    let mut message = MsgHdr {
        name: 0,
        namelen: 0,
        iov: &mut iov,
        iovlen: 1,
        control: control.as_mut_ptr(),
        controllen: 24,
        flags: 0,
    };
    let n = sys!(RECVMSG, socket, &mut message as *mut MsgHdr, 0);
    if n < 0 {
        return errno(n);
    }
    if message.controllen >= 20 {
        close((control[2] as u32) as isize);
        0
    } else {
        EACCES
    }
}

// --- binder -----------------------------------------------------------------

const BINDER_SET_CONTEXT_MGR: usize = 0x4004_6207;
const BINDER_WRITE_READ: usize = 0xc030_6201;
const BC_TRANSACTION: u32 = 0x4040_6300;
const BR_TRANSACTION_COMPLETE: u32 = 0x7206;
const BR_FAILED_REPLY: u32 = 0x7211;

fn context_manager(device: &[u8]) -> isize {
    let fd = open(device, O_RDWR);
    if fd < 0 {
        return errno(fd);
    }
    let ret = sys!(IOCTL, fd, BINDER_SET_CONTEXT_MGR, 0);
    if ret < 0 {
        close(fd);
        return errno(ret);
    }
    // The registration lasts as long as the descriptor.
    0
}

/// One-way transaction to the context manager. 0 when the driver accepts it,
/// `EACCES` when it answers `BR_FAILED_REPLY`.
fn binder_call(device: &[u8]) -> isize {
    let fd = open(device, O_RDWR);
    if fd < 0 {
        return errno(fd);
    }
    let mut command = [0u8; 68];
    command[..4].copy_from_slice(&BC_TRANSACTION.to_le_bytes());
    // flags = TF_ONE_WAY; target handle 0; no payload.
    command[4 + 20] = 1;
    let mut answer = [0u8; 128];
    let mut request = [
        command.len() as u64,
        0,
        command.as_ptr() as u64,
        answer.len() as u64,
        0,
        answer.as_mut_ptr() as u64,
    ];
    let ret = sys!(IOCTL, fd, BINDER_WRITE_READ, request.as_mut_ptr());
    close(fd);
    if ret < 0 {
        return errno(ret);
    }
    let consumed = (request[4] as usize).min(answer.len());
    let mut position = 0;
    while position + 4 <= consumed {
        let mut word = [0u8; 4];
        word.copy_from_slice(&answer[position..position + 4]);
        match u32::from_le_bytes(word) {
            BR_TRANSACTION_COMPLETE => return 0,
            BR_FAILED_REPLY => return EACCES,
            _ => position += 4,
        }
    }
    -1
}

// --- memory -----------------------------------------------------------------

const PROT_READ: usize = 1;
const PROT_WRITE: usize = 2;
const PROT_EXEC: usize = 4;
const MAP_SHARED: usize = 1;

fn map(fd: isize, prot: usize) -> isize {
    let ret = sys!(MMAP, 0, 4096, prot, MAP_SHARED, fd, 0);
    if (-4095..0).contains(&ret) {
        -ret
    } else {
        0
    }
}

fn memfd() -> isize {
    let fd = sys!(MEMFD_CREATE, b"e2e\0".as_ptr(), 0);
    if fd >= 0 {
        sys!(FTRUNCATE, fd, 4096);
    }
    fd
}

fn ashmem() -> isize {
    const ASHMEM_SET_SIZE: usize = 0x4008_7703;
    let fd = open(b"/dev/ashmem\0", O_RDWR);
    if fd >= 0 {
        sys!(IOCTL, fd, ASHMEM_SET_SIZE, 4096);
    }
    fd
}

// --- selinuxfs, as libselinux uses it -----------------------------------------

/// Write a request and read the reply from the same descriptor.
fn ask<'a>(node: &[u8], request: &[u8], reply: &'a mut [u8]) -> Result<&'a [u8], isize> {
    let fd = open(node, O_RDWR);
    if fd < 0 {
        return Err(errno(fd));
    }
    let mut n = write(fd, request);
    if n >= 0 {
        n = read(fd, reply);
    }
    close(fd);
    if n < 0 {
        return Err(errno(n));
    }
    Ok(&reply[..n as usize])
}

/// The number in a `class/*/index` or `class/*/perms/*` node.
fn number(path: &[u8]) -> Result<u32, isize> {
    let mut text = [0u8; 16];
    Ok(parse(read_file(path, &mut text)?) as u32)
}

/// `"<source> <target> <class>"`, the request of `access` and `create`.
fn request(source: &str, target: &str, class: u32) -> Line {
    let mut line = Line {
        data: [0; 256],
        len: 0,
    };
    let _ = write!(line, "{source} {target} {class}");
    line
}

/// The allowed vector for `app_t` on a file of type `target`.
fn allowed(target: &str) -> Result<u32, isize> {
    let class = number(b"/sys/fs/selinux/class/file/index\0")?;
    let query = request("u:r:app_t:s0", target, class);
    let mut reply = [0u8; 96];
    let reply = ask(b"/sys/fs/selinux/access\0", &query.data[..query.len], &mut reply)?;
    let word = reply.split(|&b| b == b' ').next().unwrap_or(b"");
    core::str::from_utf8(word)
        .ok()
        .and_then(|w| u32::from_str_radix(w, 16).ok())
        .ok_or(-1)
}

/// The computed access vector must say what the hooks do.
fn access_vector() -> isize {
    let read = match number(b"/sys/fs/selinux/class/file/perms/read\0") {
        Ok(n) if n > 0 => 1u32 << (n - 1),
        Ok(_) => return -1,
        Err(e) => return e,
    };
    match (
        allowed("u:object_r:public_t:s0"),
        allowed("u:object_r:passed_t:s0"),
    ) {
        (Ok(public), Ok(secret)) if public & read != 0 && secret & read == 0 => 0,
        (Err(e), _) | (_, Err(e)) => e,
        _ => -1,
    }
}

fn computed_transition() -> isize {
    let class = match number(b"/sys/fs/selinux/class/process/index\0") {
        Ok(class) => class,
        Err(e) => return e,
    };
    let query = request("u:r:kernel_t:s0", "u:object_r:probe_exec_t:s0", class);
    let mut reply = [0u8; 96];
    match ask(b"/sys/fs/selinux/create\0", &query.data[..query.len], &mut reply) {
        Ok(b"u:r:app_t:s0\0" | b"u:r:app_t:s0") => 0,
        Ok(_) => -1,
        Err(e) => e,
    }
}

fn context_check() -> isize {
    let mut reply = [0u8; 96];
    let node = b"/sys/fs/selinux/context\0";
    if let Err(e) = ask(node, b"u:object_r:public_t:s0\0", &mut reply) {
        return e;
    }
    match ask(node, b"u:object_r:no_such_t:s0\0", &mut reply) {
        Err(22) => 0,
        _ => -1,
    }
}

// --- the confined subject ---------------------------------------------------

/// Descriptor number of the socket end on which the harness queued a file.
const PASSED_SOCKET: isize = 40;

fn parse(text: &[u8]) -> isize {
    text.iter()
        .take_while(|b| b.is_ascii_digit())
        .fold(0, |n, &b| n * 10 + isize::from(b - b'0'))
}

fn case(name: &str, result: isize) {
    say!("R {} {}", name, result);
}

fn begin(name: &str) {
    say!("B {}", name);
}

macro_rules! run {
    ($name:expr, $body:expr) => {{
        begin($name);
        let result = $body;
        case($name, result);
    }};
}

fn probe(harness: isize) {
    let mut buf = [0u8; 256];
    run!("domain", {
        let current = read_file(b"/proc/self/attr/current\0", &mut buf);
        match current {
            Ok(context) if context == b"u:r:app_t:s0\0" => 0,
            Ok(context) => {
                say!("current is {}", core::str::from_utf8(context).unwrap_or("?"));
                -1
            }
            Err(e) => e,
        }
    });
    run!("domain-prev", {
        match read_file(b"/proc/self/attr/prev\0", &mut buf) {
            Ok(context) if context == b"u:r:kernel_t:s0\0" => 0,
            Ok(_) => -1,
            Err(e) => e,
        }
    });

    run!("read-public", {
        match read_file(b"/tmp/e2e/public\0", &mut buf) {
            Ok(b"public\n") => 0,
            Ok(_) => -1,
            Err(e) => e,
        }
    });
    run!("write-public", try_open(b"/tmp/e2e/public\0", O_WRONLY));
    run!("read-secret", try_open(b"/tmp/e2e/secret\0", O_RDONLY));

    run!("dontaudit-denied", try_open(b"/tmp/e2e/quiet\0", O_RDONLY));
    run!("auditallow-read", try_open(b"/tmp/e2e/watched\0", O_RDONLY));

    run!(
        "rename-allowed",
        errno(sys!(
            RENAMEAT,
            AT_FDCWD,
            b"/tmp/e2e/app/old\0".as_ptr(),
            AT_FDCWD,
            b"/tmp/e2e/app/new\0".as_ptr()
        ))
    );
    run!(
        "rename-denied",
        errno(sys!(
            RENAMEAT,
            AT_FDCWD,
            b"/tmp/e2e/ro/old\0".as_ptr(),
            AT_FDCWD,
            b"/tmp/e2e/ro/new\0".as_ptr()
        ))
    );
    run!(
        "unlink-allowed",
        errno(sys!(UNLINKAT, AT_FDCWD, b"/tmp/e2e/app/victim\0".as_ptr(), 0))
    );
    run!(
        "unlink-denied",
        errno(sys!(UNLINKAT, AT_FDCWD, b"/tmp/e2e/kept/file\0".as_ptr(), 0))
    );
    run!(
        "relabel-allowed",
        match set_label(b"/tmp/e2e/app/relabel\0", b"u:object_r:app_moved_t:s0\0") {
            0 => has_label(b"/tmp/e2e/app/relabel\0", b"u:object_r:app_moved_t:s0\0"),
            e => e,
        }
    );
    run!(
        "relabel-denied",
        set_label(b"/tmp/e2e/app/pinned\0", b"u:object_r:secret_t:s0\0")
    );
    run!("fscreate", {
        let context = b"u:object_r:app_created_t:s0\0";
        match write_file(b"/proc/self/attr/fscreate\0", context) {
            0 => {
                let e = errno(open(b"/tmp/e2e/app/made\0", O_CREAT | O_WRONLY));
                write_file(b"/proc/self/attr/fscreate\0", b"\0");
                match e {
                    0 => has_label(b"/tmp/e2e/app/made\0", context),
                    e => e,
                }
            }
            e => e,
        }
    });

    run!(
        "exec-denied",
        in_child(|| exec(b"/tmp/e2e/other\0", b"exit0\0", b"\0"))
    );
    run!(
        "dyntransition-allowed",
        in_child(|| {
            match write_file(b"/proc/self/attr/current\0", b"u:r:app_sub_t:s0\0") {
                0 => {
                    let mut buf = [0u8; 64];
                    match read_file(b"/proc/self/attr/current\0", &mut buf) {
                        Ok(b"u:r:app_sub_t:s0\0") => 0,
                        Ok(_) => 98,
                        Err(e) => e,
                    }
                }
                e => e,
            }
        })
    );
    run!(
        "dyntransition-denied",
        in_child(|| write_file(b"/proc/self/attr/current\0", b"u:r:kernel_t:s0\0"))
    );
    run!(
        "setexec-denied",
        in_child(|| write_file(b"/proc/self/attr/exec\0", b"u:r:kernel_t:s0\0"))
    );
    run!("getattr-denied", {
        let mut path = Line {
            data: [0; 256],
            len: 0,
        };
        let _ = write!(path, "/proc/{harness}/attr/current\0");
        let mut context = [0u8; 64];
        match read_file(&path.data[..path.len], &mut context) {
            Ok(_) => 0,
            Err(e) => e,
        }
    });
    run!("selinuxfs-access", access_vector());
    run!("selinuxfs-create", computed_transition());
    run!("selinuxfs-context", context_check());
    run!("selinuxfs-relabel-denied", {
        let mut reply = [0u8; 96];
        let query = request("u:r:app_t:s0", "u:object_r:public_t:s0", 1);
        match ask(
            b"/sys/fs/selinux/relabel\0",
            &query.data[..query.len],
            &mut reply,
        ) {
            Ok(_) => 0,
            // Once permitted, the policy has no rule to compute a new label.
            Err(e) => e,
        }
    });
    run!("setenforce-denied", {
        let mut mode = [0u8; 4];
        match read_file(b"/sys/fs/selinux/enforce\0", &mut mode) {
            // Writing the current mode changes nothing when it is allowed.
            Ok(mode) => write_file(b"/sys/fs/selinux/enforce\0", mode),
            Err(e) => e,
        }
    });

    run!(
        "genfs-proc-denied",
        try_open(b"/proc/sys/kernel/hostname\0", O_RDONLY)
    );
    run!("genfs-proc-allowed", try_open(b"/proc/version\0", O_RDONLY));
    run!(
        "genfs-sysfs-denied",
        try_open(b"/sys/kernel/name\0", O_RDONLY)
    );
    run!(
        "genfs-sysfs-allowed",
        try_open(b"/sys/kernel/version\0", O_RDONLY)
    );
    run!(
        "fsuse-tmpfs",
        has_label(b"/tmp\0", b"u:object_r:tmpfs_t:s0\0")
    );

    run!("unix-connect-denied", unix_connect(b"e2e-harness"));
    run!("unix-self-allowed", unix_self(b"e2e-self"));
    run!("inet-denied", {
        let fd = sys!(SOCKET, AF_INET, SOCK_STREAM, 0);
        if fd >= 0 {
            close(fd);
        }
        errno(fd)
    });
    run!("netlink-read-allowed", netlink(18)); // RTM_GETLINK
    run!("netlink-write-denied", netlink(16)); // RTM_NEWLINK

    run!(
        "binder-mgr-denied",
        context_manager(b"/dev/binderfs/vndbinder\0")
    );
    run!("binder-call-denied", binder_call(b"/dev/binderfs/binder\0"));
    run!(
        "binder-call-allowed",
        binder_call(b"/dev/binderfs/hwbinder\0")
    );
    run!("fd-receive-denied", receive_fd(PASSED_SOCKET));

    run!("signull-allowed", errno(sys!(KILL, harness, 0)));
    // SIGCONT and SIGSTOP are discarded by this kernel when they get through.
    run!("signal-denied", errno(sys!(KILL, harness, 18)));
    run!("sigstop-denied", errno(sys!(KILL, harness, 19)));
    run!("sigkill-child-allowed", {
        let pid = fork();
        if pid == 0 {
            loop {
                sys!(SCHED_YIELD);
            }
        }
        match errno(sys!(KILL, pid, 9)) {
            0 => {
                if wait(pid) == 128 + 9 {
                    0
                } else {
                    -1
                }
            }
            e => e,
        }
    });
    run!("ptrace-denied", errno(sys!(PTRACE, 16, harness, 0, 0)));

    run!("capability-denied", {
        let mut time = [0u64; 2];
        sys!(CLOCK_GETTIME, 0, time.as_mut_ptr());
        errno(sys!(CLOCK_SETTIME, 0, time.as_ptr()))
    });
    run!(
        "capability-allowed",
        errno(sys!(CHROOT, b"/\0".as_ptr()))
    );
    run!(
        "mount-denied",
        errno(sys!(
            MOUNT,
            b"none\0".as_ptr(),
            b"/tmp/e2e/ro\0".as_ptr(),
            b"tmpfs\0".as_ptr(),
            0,
            0
        ))
    );

    run!("memfd-write-allowed", map(memfd(), PROT_READ | PROT_WRITE));
    run!("memfd-exec-denied", map(memfd(), PROT_READ | PROT_EXEC));
    run!("ashmem-write-allowed", map(ashmem(), PROT_READ | PROT_WRITE));
    run!("ashmem-exec-denied", map(ashmem(), PROT_READ | PROT_EXEC));
}

// --- the harness ------------------------------------------------------------

struct PolicyBlob {
    taken: core::sync::atomic::AtomicBool,
    bytes: core::cell::UnsafeCell<[u8; 2 * 1024 * 1024]>,
}

// SAFETY: `take()` hands out `&'static mut [u8]` at most once via atomic `swap`.
unsafe impl Sync for PolicyBlob {}

impl PolicyBlob {
    fn take(&self) -> Option<&'static mut [u8]> {
        if self.taken.swap(true, core::sync::atomic::Ordering::AcqRel) {
            return None;
        }
        // SAFETY: `taken` flipped from `false` to `true` atomically, guaranteeing
        // exclusive mutable access for the remainder of the process lifetime.
        Some(unsafe { &mut *self.bytes.get() })
    }
}

/// Room for a device policy (`--stock`).
static BLOB: PolicyBlob = PolicyBlob {
    taken: core::sync::atomic::AtomicBool::new(false),
    bytes: core::cell::UnsafeCell::new([0; 2 * 1024 * 1024]),
};

fn copy(from: &[u8], to: &[u8]) {
    let source = open(from, O_RDONLY);
    let target = open(to, O_CREAT | O_WRONLY);
    let mut chunk = [0u8; 4096];
    loop {
        let n = read(source, &mut chunk);
        if n <= 0 || write(target, &chunk[..n as usize]) != n {
            break;
        }
    }
    close(source);
    close(target);
}

fn create(path: &[u8], data: &[u8], context: &[u8]) {
    let fd = open(path, O_CREAT | O_WRONLY);
    write(fd, data);
    close(fd);
    must("label", set_label(path, context));
}

fn must(what: &str, result: isize) {
    if result != 0 {
        say!("E2E SETUP FAILED: {} errno={}", what, result);
        exit(1);
    }
}

fn make_dir(path: &[u8], context: &[u8]) {
    sys!(MKDIRAT, AT_FDCWD, path.as_ptr(), 0o755);
    must("label directory", set_label(path, context));
}

/// Files the cases modify, rebuilt before every run.
fn reset_files() {
    for stale in [
        &b"/tmp/e2e/app/old\0"[..],
        b"/tmp/e2e/app/new\0",
        b"/tmp/e2e/app/victim\0",
        b"/tmp/e2e/app/relabel\0",
        b"/tmp/e2e/app/pinned\0",
        b"/tmp/e2e/app/made\0",
        b"/tmp/e2e/ro/old\0",
        b"/tmp/e2e/ro/new\0",
        b"/tmp/e2e/kept/file\0",
    ] {
        sys!(UNLINKAT, AT_FDCWD, stale.as_ptr(), 0);
    }
    let app = b"u:object_r:app_data_t:s0\0";
    for path in [
        &b"/tmp/e2e/app/old\0"[..],
        b"/tmp/e2e/app/victim\0",
        b"/tmp/e2e/app/relabel\0",
        b"/tmp/e2e/app/pinned\0",
    ] {
        create(path, b"x", app);
    }
    let fixed = b"u:object_r:readonly_dir_t:s0\0";
    create(b"/tmp/e2e/ro/old\0", b"x", fixed);
    create(
        b"/tmp/e2e/kept/file\0",
        b"x",
        b"u:object_r:kept_dir_t:s0\0",
    );
}

fn setup() {
    reset_files();
    create(
        b"/tmp/e2e/public\0",
        b"public\n",
        b"u:object_r:public_t:s0\0",
    );
    create(
        b"/tmp/e2e/secret\0",
        b"secret\n",
        b"u:object_r:secret_t:s0\0",
    );
    create(
        b"/tmp/e2e/passed\0",
        b"passed\n",
        b"u:object_r:passed_t:s0\0",
    );
    create(b"/tmp/e2e/quiet\0", b"x", b"u:object_r:quiet_t:s0\0");
    create(b"/tmp/e2e/watched\0", b"x", b"u:object_r:watched_t:s0\0");
    copy(b"/init\0", b"/tmp/e2e/probe\0");
    must(
        "label probe",
        set_label(b"/tmp/e2e/probe\0", b"u:object_r:probe_exec_t:s0\0"),
    );
    copy(b"/init\0", b"/tmp/e2e/other\0");
    must(
        "label other",
        set_label(b"/tmp/e2e/other\0", b"u:object_r:other_exec_t:s0\0"),
    );
    must(
        "label ashmem",
        set_label(b"/dev/ashmem\0", b"u:object_r:ashmem_t:s0\0"),
    );
    for device in [
        &b"/dev/binderfs/binder\0"[..],
        b"/dev/binderfs/hwbinder\0",
        b"/dev/binderfs/vndbinder\0",
    ] {
        must(
            "label binder",
            set_label(device, b"u:object_r:binder_device_t:s0\0"),
        );
    }
}

/// Read a pipe until data or end of file. A blocking read can come back with
/// `EAGAIN` when this kernel finds no other task ready to run.
fn wait_pipe(fd: isize, byte: &mut [u8; 1]) {
    while read(fd, byte) == -11 {
        sys!(SCHED_YIELD);
    }
}

/// A context manager on hwbinder that the policy lets `app_t` call. It lives
/// until the returned pipe is closed.
fn service() -> (isize, isize) {
    let mut ready = [0i32; 2];
    let mut stop = [0i32; 2];
    sys!(PIPE2, ready.as_mut_ptr(), 0);
    sys!(PIPE2, stop.as_mut_ptr(), 0);
    let pid = fork();
    if pid == 0 {
        close(stop[1] as isize);
        let mut result = write_file(b"/proc/self/attr/current\0", b"u:r:svc_t:s0\0");
        if result == 0 {
            result = context_manager(b"/dev/binderfs/hwbinder\0");
        }
        write(ready[1] as isize, &[result as u8]);
        let mut byte = [0u8];
        wait_pipe(stop[0] as isize, &mut byte);
        exit(0);
    }
    close(stop[0] as isize);
    let mut byte = [0xffu8];
    wait_pipe(ready[0] as isize, &mut byte);
    must("binder service", isize::from(byte[0]));
    (pid, stop[1] as isize)
}

fn harness() {
    out(b"E2E START\n");
    let Some(blob) = BLOB.take() else {
        out(b"E2E SETUP FAILED: policy blob already taken\n");
        exit(1);
    };
    let fd = open(b"/policy\0", O_RDONLY);
    let size = read(fd, blob);
    close(fd);
    let fd = open(b"/sys/fs/selinux/load\0", O_WRONLY);
    must("open load", errno(fd));
    must("load policy", errno(write(fd, &blob[..size as usize])));
    close(fd);
    // The host script packs `/control` to weaken one rule of the policy, or to
    // run the few cases that make sense under a device's own policy.
    let mut control = [0u8; 32];
    let control = read_file(b"/control\0", &mut control).unwrap_or(b"");
    if control == b"stock" {
        return stock();
    }
    for (word, path, value) in [
        (
            &b"extra-allow"[..],
            &b"/sys/fs/selinux/booleans/control_extra_allow\0"[..],
            &b"1"[..],
        ),
        (
            b"drop-allow",
            b"/sys/fs/selinux/booleans/control_drop_allow\0",
            b"0",
        ),
    ] {
        if control == word {
            must("set boolean", write_file(path, value));
            must(
                "commit booleans",
                write_file(b"/sys/fs/selinux/commit_pending_bools\0", b"1"),
            );
            say!("E2E control applied");
        }
    }

    sys!(MKDIRAT, AT_FDCWD, b"/tmp/e2e\0".as_ptr(), 0o755);
    make_dir(b"/tmp/e2e/app\0", b"u:object_r:app_data_t:s0\0");
    make_dir(b"/tmp/e2e/ro\0", b"u:object_r:readonly_dir_t:s0\0");
    make_dir(b"/tmp/e2e/kept\0", b"u:object_r:kept_dir_t:s0\0");
    setup();

    let listener = unix_listener(b"e2e-harness");
    must("unix listener", errno(listener));
    must("binder manager", context_manager(b"/dev/binderfs/binder\0"));
    let (service_pid, service_stop) = service();

    for (name, mode) in [("enforcing", &b"1"[..]), ("permissive", b"0")] {
        // Rebuild the files while nothing is refused.
        must(
            "permissive",
            write_file(b"/sys/fs/selinux/enforce\0", b"0"),
        );
        reset_files();
        let mut pair = [0i32; 2];
        must(
            "socketpair",
            errno(sys!(SOCKETPAIR, AF_UNIX, SOCK_STREAM, 0, pair.as_mut_ptr())),
        );
        must(
            "dup",
            errno(sys!(DUP3, pair[1], PASSED_SOCKET, 0)),
        );
        let passed = open(b"/tmp/e2e/passed\0", O_RDONLY);
        must("pass fd", send_fd(pair[0] as isize, passed));
        close(passed);

        say!("E2E MODE {}", name);
        must("set mode", write_file(b"/sys/fs/selinux/enforce\0", mode));
        let pid = fork();
        if pid == 0 {
            let mut digits = Line {
                data: [0; 256],
                len: 0,
            };
            let _ = write!(digits, "{}\0", sys!(GETPPID));
            let e = exec(
                b"/tmp/e2e/probe\0",
                b"probe\0",
                &digits.data[..digits.len],
            );
            say!("E2E exec probe failed errno={}", e);
            exit(1);
        }
        let status = wait(pid);
        say!("E2E END {} status={}", name, status);
        close(pair[0] as isize);
        close(pair[1] as isize);
        close(PASSED_SOCKET);
    }

    write_file(b"/sys/fs/selinux/enforce\0", b"0");
    close(service_stop);
    wait(service_pid);
    out(b"E2E DONE\n");
}

// --- an Android device policy -------------------------------------------------

fn show_context(what: &str, path: &[u8]) {
    let mut buf = [0u8; 96];
    let n = sys!(
        GETXATTR,
        path.as_ptr(),
        b"security.selinux\0".as_ptr(),
        buf.as_mut_ptr(),
        buf.len()
    );
    let n = n.max(0) as usize;
    let context = buf[..n].strip_suffix(b"\0").unwrap_or(&buf[..n]);
    say!(
        "context of {}: {}",
        what,
        core::str::from_utf8(context).unwrap_or("?")
    );
}

fn show_domain() {
    let mut buf = [0u8; 96];
    let context = read_file(b"/proc/self/attr/current\0", &mut buf).unwrap_or(b"?");
    let context = context.strip_suffix(b"\0").unwrap_or(context);
    say!("domain: {}", core::str::from_utf8(context).unwrap_or("?"));
}

/// The policy was built for Android: act as its `shell` domain. It is entered
/// while the kernel is still permissive, which then also allows `setenforce 1`.
fn stock() {
    out(b"E2E STOCK\n");
    let data = b"u:object_r:shell_data_file:s0\0";
    must("label /tmp", set_label(b"/tmp\0", data));
    make_dir(b"/tmp/s\0", data);
    create(b"/tmp/s/allowed\0", b"x", data);
    create(
        b"/tmp/s/forbidden\0",
        b"x",
        b"u:object_r:keystore_data_file:s0\0",
    );
    show_domain();
    must(
        "enter shell",
        write_file(b"/proc/self/attr/current\0", b"u:r:shell:s0\0"),
    );
    show_domain();
    show_context("/proc/version", b"/proc/version\0");
    show_context("/proc/cmdline", b"/proc/cmdline\0");
    show_context("/sys", b"/sys\0");
    show_context("/dev/null", b"/dev/null\0");
    show_context("/tmp/s/forbidden", b"/tmp/s/forbidden\0");

    out(b"E2E MODE enforcing\n");
    must(
        "setenforce 1",
        write_file(b"/sys/fs/selinux/enforce\0", b"1"),
    );
    run!("read-allowed", try_open(b"/tmp/s/allowed\0", O_RDONLY));
    run!("read-forbidden", try_open(b"/tmp/s/forbidden\0", O_RDONLY));
    run!("capability-forbidden", {
        let mut time = [0u64; 2];
        sys!(CLOCK_GETTIME, 0, time.as_mut_ptr());
        errno(sys!(CLOCK_SETTIME, 0, time.as_ptr()))
    });
    run!(
        "setenforce-forbidden",
        write_file(b"/sys/fs/selinux/enforce\0", b"0")
    );
    out(b"E2E DONE\n");
}

#[no_mangle]
extern "C" fn rust_start(stack: *const usize) -> ! {
    // SAFETY: the kernel leaves argc, argv and a terminator on the new stack.
    let (argc, argv) = unsafe { (*stack, stack.add(1).cast::<*const u8>()) };
    let argument = |index: usize| -> &[u8] {
        if index >= argc {
            return b"";
        }
        // SAFETY: each argv entry is a NUL-terminated string on the stack.
        unsafe {
            let start = *argv.add(index);
            let mut len = 0;
            while *start.add(len) != 0 {
                len += 1;
            }
            core::slice::from_raw_parts(start, len)
        }
    };
    let name = argument(0);
    if name == b"probe" {
        probe(parse(argument(1)));
    } else if name != b"exit0" {
        harness();
    }
    exit(0)
}
