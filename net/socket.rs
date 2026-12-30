//! The socket system calls, as in Linux `net/socket.c`. Everything specific to
//! a protocol family is behind [`ProtoOps`].

use crate::af_inet::InetSocket;
use crate::af_netlink::NetlinkSocket;
use crate::af_unix::{UnixSocket, UnixSocketTable, SOL_SOCKET};
use crate::inet::{InetAddr, InetSocketTable};
use crate::loopback;
use crate::netbuf::NetError;
use crate::netlink::NetlinkSocketTable;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::size_of;
use rusnux_lib::global::Global;
use rusnux_linux::fs::{File, FileContext, FileOperations};
use rusnux_linux::net::{MsgHdr, ProtoOps};
use rusnux_linux::socket::{AF_INET, AF_INET6, AF_NETLINK, AF_UNIX, SOCK_CLOEXEC};
use rusnux_uapi::asm_generic::fcntl::FD_CLOEXEC;
use rusnux_uapi::errno::Errno;
use rusnux_uapi::types::IoVec;

/// Global netlink socket table.
pub static NETLINK_SOCKS: Global<NetlinkSocketTable> = Global::new(NetlinkSocketTable::new);
/// Global `AF_INET`/`AF_INET6` socket table.
pub static INET_SOCKS: Global<InetSocketTable> = Global::new(InetSocketTable::new);

/// Socket label namespace for `AF_UNIX`.
pub const UNIX_OBJECT: u8 = 0;
/// Socket label namespace for `AF_NETLINK`.
pub const NETLINK_OBJECT: u8 = 1;
/// Socket label namespace for `AF_INET`/`AF_INET6`.
pub const INET_OBJECT: u8 = 2;

/// Security label stored beside a socket table slot.
#[derive(Clone, Copy, Debug, Default)]
pub struct SocketLabel {
    /// Object security identifier.
    pub sid: u32,
    /// Object class name (e.g. `"unix_stream_socket"`, `"netlink_socket"`).
    pub class: &'static str,
    /// Label of the connected peer socket.
    pub peer: u32,
}

/// Kernel operations required by the socket layer and protocol families.
pub trait NetHost: FileContext {
    /// Calling process TGID (`pid`).
    fn pid(&self) -> u64;
    /// Global `AF_UNIX` socket table owned by the kernel.
    fn unix_socks(&self) -> &'static Global<UnixSocketTable<Arc<File<Self>>>>;
    /// Installs `file` into the calling process descriptor table.
    fn fd_install(&mut self, file: Arc<File<Self>>, fd_flags: i32) -> Result<i32, Errno>;
    /// Looks up an open file by descriptor number.
    fn fget(&self, fd: i32) -> Result<Arc<File<Self>>, Errno>;
    /// Drops a file reference outside subsystem locks.
    fn fput(&mut self, file: Arc<File<Self>>);
    /// Closes descriptor `fd`.
    fn close_fd(&mut self, fd: i32) -> Result<(), Errno>;
    /// Runs `f` with the open file behind descriptor `fd`.
    fn with_file<R>(
        &mut self,
        fd: i32,
        f: impl FnOnce(&mut Self, &Arc<File<Self>>) -> Result<R, Errno>,
    ) -> Result<R, Errno>;
    /// Validates a user memory range for reading or writing.
    fn validate_user_range(&self, addr: usize, len: usize, write: bool) -> Result<(), Errno>;
    /// Copies raw bytes from user memory into `dst`.
    fn copy_from_user(&self, src: usize, dst: &mut [u8]) -> Result<(), Errno>;
    /// Copies raw bytes from `src` into user memory.
    fn copy_to_user(&self, dst: usize, src: &[u8]) -> Result<(), Errno>;
    /// Copies bytes produced by `fill` to userspace memory at `buf`.
    fn read_to_user(
        &mut self,
        buf: usize,
        count: usize,
        fill: impl FnMut(&mut Self, &mut [u8]) -> Result<usize, Errno>,
    ) -> Result<usize, Errno>;
    /// Copies bytes from userspace memory at `buf` into `sink`.
    fn write_from_user(
        &mut self,
        buf: usize,
        count: usize,
        sink: impl FnMut(&mut Self, &[u8]) -> Result<usize, Errno>,
    ) -> Result<usize, Errno>;
    /// Returns `true` when MAC policy enforcement is active.
    fn mac_active(&self) -> bool;
    /// Checks `perms` from the calling domain to `(target, class)`.
    fn mac_allow(&mut self, target: u32, class: &str, perms: &[&str]) -> Result<(), Errno>;
    /// Checks `perms` against the object behind descriptor `fd`.
    fn mac_fd(&mut self, fd: i32, perms: &[&str]) -> Result<(), Errno>;
    /// Returns the security label associated with `key`.
    fn get_object_label(&self, key: (u8, usize)) -> SocketLabel;
    /// Stores the security label associated with `key`.
    fn set_object_label(&self, key: (u8, usize), label: SocketLabel);
    /// Authorizes creation of a new socket and returns its initial label.
    fn mac_socket_create(
        &mut self,
        domain: i32,
        kind: i32,
        protocol: i32,
    ) -> Result<SocketLabel, Errno>;
    /// Authorizes `perm` on the socket identified by `key`.
    fn mac_socket(&mut self, key: (u8, usize), perm: &str) -> Result<(), Errno>;
    /// Authorizes netlink send messages on socket `id`.
    fn mac_netlink_send(&mut self, id: usize, data: &[u8]) -> Result<(), Errno>;
    /// Returns the SELinux context bytes (NUL-terminated) for `sid`.
    fn sid_to_context(&self, sid: u32) -> Result<Vec<u8>, Errno>;
    /// Runs cgroup BPF `sock_create` hook.
    fn bpf_sock_create(&mut self, domain: i32, sock_type: i32, protocol: i32) -> Result<(), Errno>;
    /// Initializes BPF metadata for an `AF_INET`/`AF_INET6` socket.
    fn init_inet_meta(&mut self, id: usize);
    /// Releases BPF metadata for an `AF_INET`/`AF_INET6` socket.
    fn release_inet_meta(&mut self, id: usize);
    /// Sends bytes over `AF_INET`/`AF_INET6` through BPF egress/ingress hooks.
    fn inet_send(
        &mut self,
        id: usize,
        data: &[u8],
        dest: Option<InetAddr>,
        flags: i32,
    ) -> Result<usize, Errno>;
    /// Applies `SO_ATTACH_BPF` or `SO_DETACH_FILTER` on socket `id`.
    fn set_socket_filter(&mut self, id: usize, attach: bool, value: &[u8]) -> Result<(), Errno>;
    /// Reads the `SO_COOKIE` value for socket `id`.
    fn socket_cookie(&self, id: usize) -> u64;
}

/// Reads a `Copy` value from user memory via [`NetHost::copy_from_user`].
pub(crate) fn read_user_val<C: NetHost, T: Copy + Default>(cx: &C, addr: usize) -> Result<T, Errno> {
    let mut val = T::default();
    // SAFETY: `val` is a `#[repr(C)]` POD value whose bytes are overwritten by
    // `copy_from_user` before returning `Ok(val)`.
    let bytes = unsafe {
        core::slice::from_raw_parts_mut(core::ptr::from_mut(&mut val).cast::<u8>(), size_of::<T>())
    };
    cx.copy_from_user(addr, bytes)?;
    Ok(val)
}

/// Writes a `Copy` value to user memory via [`NetHost::copy_to_user`].
pub(crate) fn write_user_val<C: NetHost, T: Copy>(cx: &C, addr: usize, val: T) -> Result<(), Errno> {
    // SAFETY: `val` is a live `#[repr(C)]` POD value on the stack.
    let bytes = unsafe {
        core::slice::from_raw_parts(core::ptr::from_ref(&val).cast::<u8>(), size_of::<T>())
    };
    cx.copy_to_user(addr, bytes)
}

/// Maps a [`NetError`] to its Linux `errno`.
pub fn net_to_errno(err: NetError) -> Errno {
    Errno::from_code(err.errno()).unwrap_or(Errno::EINVAL)
}

const SIOCGIFCONF: u32 = 0x8912;
const SOCK_TYPE_MASK: i32 = 0xf;
const SOCK_NONBLOCK: i32 = 0o4_000;
const SO_PEERSEC: i32 = 31;

/// The socket behind `file` once `perm` of its class is allowed; descriptors
/// that are not sockets fail with `ENOTSOCK`.
fn checked_socket<'a, C: NetHost>(
    cx: &mut C,
    file: &'a File<C>,
    perm: &str,
) -> Result<&'a dyn ProtoOps<C>, Errno> {
    let socket = file.f_op.socket().ok_or(Errno::ENOTSOCK)?;
    cx.mac_socket(socket.object_key(), perm)?;
    Ok(socket)
}

/// Install a new socket; closing it again is the file's release.
pub(crate) fn install_socket<C: NetHost>(
    cx: &mut C,
    socket: impl FileOperations<C>,
    fd_flags: i32,
    status_flags: i32,
) -> Result<usize, Errno> {
    let file = Arc::new(File::new(Box::new(socket), None, status_flags));
    cx.fd_install(file, fd_flags).map(|fd| fd as usize)
}

/// Implements `socket(2)`.
pub fn sys_socket<C: NetHost>(
    cx: &mut C,
    domain: i32,
    ty: i32,
    protocol: i32,
) -> Result<usize, Errno> {
    let sock_type = ty & SOCK_TYPE_MASK;
    let fd_flags = if (ty & SOCK_CLOEXEC) != 0 {
        FD_CLOEXEC as i32
    } else {
        0
    };
    let status_flags = ty & SOCK_NONBLOCK;
    let nonblock = status_flags != 0;
    if !matches!(domain, AF_UNIX | AF_NETLINK | AF_INET | AF_INET6) {
        return Err(Errno::EAFNOSUPPORT);
    }
    let label = cx.mac_socket_create(domain, sock_type, protocol)?;
    match domain {
        AF_UNIX => {
            let socket = UnixSocket::create(cx, sock_type, label, nonblock)?;
            install_socket(cx, socket, fd_flags, status_flags)
        }
        AF_NETLINK => {
            let socket = NetlinkSocket::create(cx, sock_type, protocol, label, nonblock)?;
            install_socket(cx, socket, fd_flags, status_flags)
        }
        AF_INET | AF_INET6 => {
            let socket = InetSocket::create(cx, domain, sock_type, protocol, label, nonblock)?;
            install_socket(cx, socket, fd_flags, status_flags)
        }
        _ => Err(Errno::EAFNOSUPPORT),
    }
}

/// Implements `socketpair(2)`.
pub fn sys_socketpair<C: NetHost>(
    cx: &mut C,
    domain: i32,
    ty: i32,
    _protocol: i32,
    sv: usize,
) -> Result<usize, Errno> {
    if sv == 0 {
        return Err(Errno::EFAULT);
    }
    if domain != AF_UNIX {
        return Err(Errno::EAFNOSUPPORT);
    }
    let sock_type = ty & SOCK_TYPE_MASK;
    cx.validate_user_range(sv, size_of::<[i32; 2]>(), true)?;
    let fd_flags = if (ty & SOCK_CLOEXEC) != 0 {
        FD_CLOEXEC as i32
    } else {
        0
    };
    let status_flags = ty & SOCK_NONBLOCK;
    let label = cx.mac_socket_create(domain, sock_type, 0)?;
    let (a, b) = UnixSocket::pair(cx, sock_type, label, status_flags != 0)?;
    let first = Arc::new(File::new(Box::new(a), None, status_flags));
    let second = Arc::new(File::new(Box::new(b), None, status_flags));
    let fd0 = match cx.fd_install(first, fd_flags) {
        Ok(fd) => fd,
        Err(e) => {
            cx.fput(second);
            return Err(e);
        }
    };
    let fd1 = match cx.fd_install(second, fd_flags) {
        Ok(fd) => fd,
        Err(e) => {
            cx.close_fd(fd0)?;
            return Err(e);
        }
    };
    write_user_val(cx, sv, [fd0, fd1])?;
    Ok(0)
}

/// Implements `bind(2)`.
pub fn sys_bind<C: NetHost>(
    cx: &mut C,
    sockfd: i32,
    addr: usize,
    addrlen: u32,
) -> Result<usize, Errno> {
    cx.with_file(sockfd, |cx, file| {
        checked_socket(cx, file, "bind")?.bind(cx, addr, addrlen)
    })
}

/// Implements `listen(2)`.
pub fn sys_listen<C: NetHost>(cx: &mut C, sockfd: i32, backlog: i32) -> Result<usize, Errno> {
    cx.with_file(sockfd, |cx, file| {
        checked_socket(cx, file, "listen")?.listen(cx, backlog)
    })
}

/// Implements `connect(2)`.
pub fn sys_connect<C: NetHost>(
    cx: &mut C,
    sockfd: i32,
    addr: usize,
    addrlen: u32,
) -> Result<usize, Errno> {
    cx.with_file(sockfd, |cx, file| {
        checked_socket(cx, file, "connect")?.connect(cx, addr, addrlen)
    })
}

/// Implements `accept4(2)`.
pub fn sys_accept4<C: NetHost>(
    cx: &mut C,
    sockfd: i32,
    addr: usize,
    addrlen: usize,
    flags: i32,
) -> Result<usize, Errno> {
    cx.with_file(sockfd, |cx, file| {
        checked_socket(cx, file, "accept")?.accept(cx, addr, addrlen, flags)
    })
}

/// Descriptor and file status flags of an `accept4(2)`.
pub(crate) fn accept_flags(flags: i32) -> (i32, i32) {
    let fd_flags = if (flags & SOCK_CLOEXEC) != 0 {
        FD_CLOEXEC as i32
    } else {
        0
    };
    (fd_flags, flags & SOCK_NONBLOCK)
}

/// Implements `sendto(2)`.
pub fn sys_sendto<C: NetHost>(
    cx: &mut C,
    sockfd: i32,
    buf: usize,
    len: usize,
    flags: i32,
    dest_addr: usize,
    addrlen: u32,
) -> Result<usize, Errno> {
    if buf == 0 && len > 0 {
        return Err(Errno::EFAULT);
    }
    cx.with_file(sockfd, |cx, file| {
        let socket = file.f_op.socket().ok_or(Errno::ENOTSOCK)?;
        socket.sendto(cx, buf, len, flags, dest_addr, addrlen)
    })
}

/// Implements `recvfrom(2)`.
pub fn sys_recvfrom<C: NetHost>(
    cx: &mut C,
    sockfd: i32,
    buf: usize,
    len: usize,
    flags: i32,
    src_addr: usize,
    addrlen: usize,
) -> Result<usize, Errno> {
    if buf == 0 && len > 0 {
        return Err(Errno::EFAULT);
    }
    cx.with_file(sockfd, |cx, file| {
        checked_socket(cx, file, "read")?.recvfrom(cx, buf, len, flags, src_addr, addrlen)
    })
}

/// Implements `shutdown(2)`.
pub fn sys_shutdown<C: NetHost>(cx: &mut C, sockfd: i32, how: i32) -> Result<usize, Errno> {
    cx.with_file(sockfd, |cx, file| {
        checked_socket(cx, file, "shutdown")?.shutdown(cx, how)
    })
}

/// Implements `getsockname(2)`.
pub fn sys_getsockname<C: NetHost>(
    cx: &mut C,
    sockfd: i32,
    addr: usize,
    addrlen: usize,
) -> Result<usize, Errno> {
    if addr == 0 || addrlen == 0 {
        return Err(Errno::EFAULT);
    }
    cx.with_file(sockfd, |cx, file| {
        checked_socket(cx, file, "getattr")?.getsockname(cx, addr, addrlen)
    })
}

/// Implements `getpeername(2)`.
pub fn sys_getpeername<C: NetHost>(
    cx: &mut C,
    sockfd: i32,
    addr: usize,
    addrlen: usize,
) -> Result<usize, Errno> {
    if addr == 0 || addrlen == 0 {
        return Err(Errno::EFAULT);
    }
    cx.with_file(sockfd, |cx, file| {
        checked_socket(cx, file, "getattr")?.getpeername(cx, addr, addrlen)
    })
}

/// Implements `setsockopt(2)`.
pub fn sys_setsockopt<C: NetHost>(
    cx: &mut C,
    sockfd: i32,
    level: i32,
    optname: i32,
    optval: usize,
    optlen: u32,
) -> Result<usize, Errno> {
    cx.with_file(sockfd, |cx, file| {
        let mut val = [0u8; 32];
        let vlen = (optlen as usize).min(val.len());
        if vlen > 0 && optval != 0 {
            cx.copy_from_user(optval, &mut val[..vlen])?;
        }
        checked_socket(cx, file, "setopt")?.setsockopt(cx, level, optname, &val[..vlen])
    })
}

/// Implements `getsockopt(2)`.
pub fn sys_getsockopt<C: NetHost>(
    cx: &mut C,
    sockfd: i32,
    level: i32,
    optname: i32,
    optval: usize,
    optlen: usize,
) -> Result<usize, Errno> {
    if optlen == 0 || optval == 0 {
        return Err(Errno::EFAULT);
    }
    cx.with_file(sockfd, |cx, file| {
        let socket = file.f_op.socket();
        if let Some(socket) = socket {
            cx.mac_socket(socket.object_key(), "getopt")?;
        }
        let req_len: u32 = read_user_val(cx, optlen)?;
        if level == SOL_SOCKET && optname == SO_PEERSEC {
            return socket
                .ok_or(Errno::EOPNOTSUPP)?
                .peer_context(cx, optval, optlen, req_len as usize);
        }
        let mut out = [0u8; 32];
        let cap = (req_len as usize).min(out.len());
        let written = socket
            .ok_or(Errno::ENOTSOCK)?
            .getsockopt(cx, level, optname, &mut out[..cap])?;
        cx.copy_to_user(optval, &out[..written])?;
        write_user_val(cx, optlen, written as u32)?;
        Ok(0)
    })
}

/// The `msghdr` of `sendmsg` and `recvmsg` as copied from the user.
struct UserMsgHdr {
    raw: [u8; 56],
}

impl UserMsgHdr {
    fn copy_from_user<C: NetHost>(cx: &C, msg: usize) -> Result<Self, Errno> {
        let mut raw = [0u8; 56];
        cx.copy_from_user(msg, &mut raw)?;
        Ok(Self { raw })
    }

    fn word(&self, at: usize) -> usize {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&self.raw[at..at + 8]);
        u64::from_ne_bytes(bytes) as usize
    }

    fn fields(&self) -> MsgHdr {
        MsgHdr {
            name: self.word(0),
            namelen: u32::from_ne_bytes([self.raw[8], self.raw[9], self.raw[10], self.raw[11]]),
            control: self.word(32),
            controllen: self.word(40),
        }
    }

    fn iov(&self) -> usize {
        self.word(16)
    }

    fn iovlen(&self) -> usize {
        self.word(24)
    }
}

/// Implements `sendmsg(2)`.
pub fn sys_sendmsg<C: NetHost>(
    cx: &mut C,
    sockfd: i32,
    msg: usize,
    flags: i32,
) -> Result<usize, Errno> {
    if msg == 0 {
        return Err(Errno::EFAULT);
    }
    cx.with_file(sockfd, |cx, file| {
        let hdr = UserMsgHdr::copy_from_user(cx, msg)?;
        let mut combined = Vec::new();
        for i in 0..hdr.iovlen().min(64) {
            let addr = hdr
                .iov()
                .checked_add(i.checked_mul(size_of::<IoVec>()).ok_or(Errno::EFAULT)?)
                .ok_or(Errno::EFAULT)?;
            let vec: IoVec = read_user_val(cx, addr)?;
            if vec.iov_len > 0 {
                let start = combined.len();
                let take = vec.iov_len.min(8192usize.saturating_sub(start));
                combined.resize(start + take, 0);
                cx.copy_from_user(vec.iov_base, &mut combined[start..])?;
            }
        }
        let socket = file.f_op.socket().ok_or(Errno::ENOTSOCK)?;
        socket.sendmsg(cx, &hdr.fields(), &combined, flags)
    })
}

/// Implements `recvmsg(2)`.
pub fn sys_recvmsg<C: NetHost>(
    cx: &mut C,
    sockfd: i32,
    msg: usize,
    flags: i32,
) -> Result<usize, Errno> {
    if msg == 0 {
        return Err(Errno::EFAULT);
    }
    cx.with_file(sockfd, |cx, file| {
        let mut hdr = UserMsgHdr::copy_from_user(cx, msg)?;
        let (iov_base, iov_len) = if hdr.iovlen() == 0 {
            if !file.f_op.socket().is_some_and(|s| s.accepts_empty_iov()) {
                hdr.raw[40..52].fill(0);
                cx.copy_to_user(msg, &hdr.raw)?;
                return Ok(0);
            }
            (0usize, 0usize)
        } else {
            let vec: IoVec = read_user_val(cx, hdr.iov())?;
            if vec.iov_base == 0 && vec.iov_len > 0 {
                return Err(Errno::EFAULT);
            }
            (vec.iov_base, vec.iov_len)
        };
        let fields = hdr.fields();
        let received =
            checked_socket(cx, file, "read")?.recvmsg(cx, &fields, iov_base, iov_len, flags)?;
        hdr.raw[8..12].copy_from_slice(&received.namelen.to_ne_bytes());
        hdr.raw[40..48].copy_from_slice(&(received.controllen as u64).to_ne_bytes());
        hdr.raw[48..52].copy_from_slice(&received.flags.to_ne_bytes());
        cx.copy_to_user(msg, &hdr.raw)?;
        Ok(received.len)
    })
}

/// Handles `SIOCGIF*` interface ioctls on sockets.
pub fn socket_ioctl<C: NetHost>(cx: &C, cmd: u32, arg: usize) -> Result<usize, Errno> {
    if cmd == SIOCGIFCONF {
        if arg == 0 {
            return Err(Errno::EFAULT);
        }
        let mut ifc = [0u8; 16];
        cx.copy_from_user(arg, &mut ifc)?;
        let buf_len = i32::from_ne_bytes([ifc[0], ifc[1], ifc[2], ifc[3]]);
        let buf_ptr = u64::from_ne_bytes([
            ifc[8], ifc[9], ifc[10], ifc[11], ifc[12], ifc[13], ifc[14], ifc[15],
        ]) as usize;
        if buf_ptr == 0 || buf_len < 40 {
            ifc[0..4].copy_from_slice(&40i32.to_ne_bytes());
            cx.copy_to_user(arg, &ifc)?;
            return Ok(0);
        }
        let mut ifreq = [0u8; 40];
        loopback::fill_ifreq_lo_addr(&mut ifreq).map_err(net_to_errno)?;
        cx.copy_to_user(buf_ptr, &ifreq)?;
        ifc[0..4].copy_from_slice(&40i32.to_ne_bytes());
        cx.copy_to_user(arg, &ifc)?;
        return Ok(0);
    }
    if arg == 0 {
        return Err(Errno::EFAULT);
    }
    let mut ifreq = [0u8; 40];
    cx.copy_from_user(arg, &mut ifreq)?;
    loopback::handle_ifreq_ioctl(cmd, &mut ifreq).map_err(net_to_errno)?;
    cx.copy_to_user(arg, &ifreq)?;
    Ok(0)
}
