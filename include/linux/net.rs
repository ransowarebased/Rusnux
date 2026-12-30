//! `struct proto_ops`, as in Linux `include/linux/net.h`: the socket calls of
//! one protocol family. `net/socket.rs` checks the SELinux permission of the
//! socket before each call, except `sendto` and `sendmsg`, which the family
//! checks because netlink requires more of them.

use rusnux_linux_compat::errno::Errno;

/// The fields of a user `struct msghdr` that a family reads.
pub struct MsgHdr {
    /// `msg_name`.
    pub name: usize,
    /// `msg_namelen`.
    pub namelen: u32,
    /// `msg_control`.
    pub control: usize,
    /// `msg_controllen`.
    pub controllen: usize,
}

/// What `recvmsg` writes back.
pub struct RecvMsg {
    /// Return value of the call.
    pub len: usize,
    /// New `msg_namelen`.
    pub namelen: u32,
    /// New `msg_controllen`.
    pub controllen: usize,
    /// New `msg_flags`.
    pub flags: i32,
}

/// Socket calls. `C` is the calling context, as in `FileOperations`.
pub trait ProtoOps<C> {
    /// Slot of the socket's SELinux label.
    fn object_key(&self) -> (u8, usize);

    /// `bind(2)`.
    fn bind(&self, cx: &mut C, addr: usize, addrlen: u32) -> Result<usize, Errno>;

    /// `listen(2)`.
    fn listen(&self, _cx: &mut C, _backlog: i32) -> Result<usize, Errno> {
        Err(Errno::EOPNOTSUPP)
    }

    /// `connect(2)`.
    fn connect(&self, cx: &mut C, addr: usize, addrlen: u32) -> Result<usize, Errno>;

    /// `accept4(2)`; returns the new descriptor.
    fn accept(&self, _cx: &mut C, _addr: usize, _addrlen: usize, _flags: i32) -> Result<usize, Errno> {
        Err(Errno::EOPNOTSUPP)
    }

    /// `sendto(2)`.
    fn sendto(&self, cx: &mut C, buf: usize, len: usize, flags: i32, addr: usize, addrlen: u32) -> Result<usize, Errno>;

    /// `recvfrom(2)`, after the SELinux check.
    fn recvfrom(&self, cx: &mut C, buf: usize, len: usize, flags: i32, addr: usize, addrlen: usize) -> Result<usize, Errno>;

    /// `shutdown(2)`.
    fn shutdown(&self, cx: &mut C, how: i32) -> Result<usize, Errno>;

    /// `getsockname(2)`.
    fn getsockname(&self, cx: &mut C, addr: usize, addrlen: usize) -> Result<usize, Errno>;

    /// `getpeername(2)`.
    fn getpeername(&self, _cx: &mut C, _addr: usize, _addrlen: usize) -> Result<usize, Errno> {
        Err(Errno::ENOTCONN)
    }

    /// `setsockopt(2)` with the first bytes of the value.
    fn setsockopt(&self, cx: &mut C, level: i32, optname: i32, value: &[u8]) -> Result<usize, Errno>;

    /// `getsockopt(2)`; returns the bytes written to `out`.
    fn getsockopt(&self, cx: &mut C, level: i32, optname: i32, out: &mut [u8]) -> Result<usize, Errno>;

    /// `SO_PEERSEC`, which writes its own result to user memory.
    fn peer_context(&self, _cx: &mut C, _optval: usize, _optlen: usize, _capacity: usize) -> Result<usize, Errno> {
        Err(Errno::EOPNOTSUPP)
    }

    /// `sendmsg(2)` of the gathered `data`.
    fn sendmsg(&self, cx: &mut C, msg: &MsgHdr, data: &[u8], flags: i32) -> Result<usize, Errno>;

    /// Whether `recvmsg` without an `iovec` reaches the protocol.
    fn accepts_empty_iov(&self) -> bool {
        false
    }

    /// `recvmsg(2)` into the first `iovec`.
    fn recvmsg(&self, cx: &mut C, msg: &MsgHdr, iov_base: usize, iov_len: usize, flags: i32) -> Result<RecvMsg, Errno>;
}
