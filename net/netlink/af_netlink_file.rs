//! `AF_NETLINK` sockets: the file and protocol operations over the table in
//! `rusnux-net`, as in Linux `net/netlink/af_netlink.c`.
use super::file_table::{File, FileRef};
use super::selinux_hooks::{ObjectSecurity, NETLINK_OBJECT};
use super::socket::net_to_errno;
use super::{uaccess, KernelSyscallRuntime, AF_NETLINK, POLLHUP};
use crate::fs::{FileOperations, POLLIN, POLLOUT};
use crate::net::{MsgHdr, ProtoOps, RecvMsg};
use alloc::vec::Vec;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::Stat;

const MSG_TRUNC: i32 = 0x20;

/// The socket in slot `0` of the netlink table.
pub(super) struct NetlinkSocket(usize);

/// A `struct sockaddr_nl`.
fn sockaddr_nl(pid: u32, groups: u32) -> [u8; 12] {
    let mut raw = [0u8; 12];
    raw[0..2].copy_from_slice(&(AF_NETLINK as u16).to_ne_bytes());
    raw[4..8].copy_from_slice(&pid.to_ne_bytes());
    raw[8..12].copy_from_slice(&groups.to_ne_bytes());
    raw
}

/// Copy a `sockaddr_nl` out through a value-result length.
fn write_sockaddr_nl(addr: usize, addrlen: usize, raw: [u8; 12]) -> Result<(), Errno> {
    let cur_len: u32 = uaccess::read_user_val(addrlen)?;
    let w = (cur_len as usize).min(raw.len());
    uaccess::copy_to_user(addr, &raw[..w])?;
    uaccess::write_user_val(addrlen, raw.len() as u32)
}

impl NetlinkSocket {
    /// A new socket labelled `label`.
    pub(super) fn create(
        _rt: &mut KernelSyscallRuntime,
        sock_type: i32,
        protocol: i32,
        label: ObjectSecurity,
        nonblock: bool,
    ) -> Result<Self, Errno> {
        let id = crate::socket::NETLINK_SOCKS.lock()
            .create(sock_type, protocol as u32)
            .map_err(net_to_errno)?;
        crate::selinux_hooks::OBJECT_LABELS.lock().insert((NETLINK_OBJECT, id), label);
        if nonblock {
            let _ = crate::socket::NETLINK_SOCKS.lock().set_nonblock(id, true);
        }
        Ok(Self(id))
    }

    fn send(&self, rt: &mut KernelSyscallRuntime, buf: usize, len: usize) -> Result<usize, Errno> {
        let mut data = alloc::vec![0u8; len.min(4096)];
        uaccess::copy_from_user(buf, &mut data)?;
        rt.mac_netlink_send(self.0, &data)?;
        crate::socket::NETLINK_SOCKS.lock().send(self.0, &data).map_err(net_to_errno)
    }
}

impl FileOperations<KernelSyscallRuntime> for NetlinkSocket {
    fn read(&self, _file: &File, rt: &mut KernelSyscallRuntime, buf: usize, count: usize) -> Result<usize, Errno> {
        self.recvfrom(rt, buf, count, 0, 0, 0)
    }

    fn write(&self, _file: &File, rt: &mut KernelSyscallRuntime, buf: usize, count: usize) -> Result<usize, Errno> {
        self.send(rt, buf, count)
    }

    fn poll(&self, _file: &File, _rt: &mut KernelSyscallRuntime, requested: i16) -> i16 {
        let mut events = 0;
        if let Ok((r, w, hup)) = crate::socket::NETLINK_SOCKS.lock().poll_ready(self.0) {
            if r && (requested & POLLIN) != 0 {
                events |= POLLIN;
            }
            if w && (requested & POLLOUT) != 0 {
                events |= POLLOUT;
            }
            if hup {
                events |= POLLHUP;
            }
        }
        events
    }

    fn unlocked_ioctl(&self, _file: &File, rt: &mut KernelSyscallRuntime, cmd: u32, arg: usize) -> Result<usize, Errno> {
        rt.socket_ioctl(cmd, arg)
    }

    fn bytes_available(&self, _file: &File, _rt: &mut KernelSyscallRuntime) -> Result<usize, Errno> {
        Ok(crate::socket::NETLINK_SOCKS.lock().bytes_available(self.0).unwrap_or(0))
    }

    fn fionbio(&self, _file: &File, _rt: &mut KernelSyscallRuntime, nonblock: bool) {
        let _ = crate::socket::NETLINK_SOCKS.lock().set_nonblock(self.0, nonblock);
    }

    fn getattr(&self, _file: &File, _rt: &mut KernelSyscallRuntime, _fd: i32, stat: &mut Stat) -> Result<(), Errno> {
        stat.st_ino = 4100 + self.0 as u64;
        stat.st_mode = 0o140_777; // S_IFSOCK | 0777
        Ok(())
    }

    fn security(&self, _file: &File, rt: &mut KernelSyscallRuntime) -> Result<Option<(u32, &'static str)>, Errno> {
        let object = rt.object_security(self.object_key());
        Ok(Some((object.sid, object.class)))
    }

    fn socket(&self) -> Option<&dyn ProtoOps<KernelSyscallRuntime>> {
        Some(self)
    }

    fn release(&self, _file: &File, _rt: &mut KernelSyscallRuntime, _put: &mut Vec<FileRef>) {
        crate::socket::NETLINK_SOCKS.lock().close(self.0);
    }
}

impl ProtoOps<KernelSyscallRuntime> for NetlinkSocket {
    fn object_key(&self) -> (u8, usize) {
        (NETLINK_OBJECT, self.0)
    }

    fn bind(&self, rt: &mut KernelSyscallRuntime, addr: usize, addrlen: u32) -> Result<usize, Errno> {
        if addr == 0 || addrlen < 12 {
            return Err(Errno::EINVAL);
        }
        let mut raw = [0u8; 12];
        uaccess::copy_from_user(addr, &mut raw)?;
        let family = u16::from_ne_bytes([raw[0], raw[1]]);
        if i32::from(family) != AF_NETLINK {
            return Err(Errno::EAFNOSUPPORT);
        }
        let pid = u32::from_ne_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let groups = u32::from_ne_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let effective_pid = if pid == 0 { rt.pid as u32 } else { pid };
        crate::socket::NETLINK_SOCKS.lock()
            .bind(self.0, effective_pid, groups)
            .map_err(net_to_errno)?;
        Ok(0)
    }

    fn connect(&self, _rt: &mut KernelSyscallRuntime, _addr: usize, _addrlen: u32) -> Result<usize, Errno> {
        Ok(0)
    }

    fn sendto(
        &self,
        rt: &mut KernelSyscallRuntime,
        buf: usize,
        len: usize,
        _flags: i32,
        _dest_addr: usize,
        _addrlen: u32,
    ) -> Result<usize, Errno> {
        self.send(rt, buf, len)
    }

    fn recvfrom(
        &self,
        _rt: &mut KernelSyscallRuntime,
        buf: usize,
        len: usize,
        flags: i32,
        src_addr: usize,
        addrlen: usize,
    ) -> Result<usize, Errno> {
        uaccess::validate_user_range(buf, len, true)?;
        let mut tmp = alloc::vec![0u8; len.min(8192)];
        let (n, pid, groups) = crate::socket::NETLINK_SOCKS.lock()
            .recv(self.0, &mut tmp, flags)
            .map_err(net_to_errno)?;
        let copy_n = n.min(tmp.len());
        if copy_n > 0 {
            uaccess::copy_to_user(buf, &tmp[..copy_n])?;
        }
        if src_addr != 0 && addrlen != 0 {
            write_sockaddr_nl(src_addr, addrlen, sockaddr_nl(pid, groups))?;
        }
        Ok(n)
    }

    fn shutdown(&self, _rt: &mut KernelSyscallRuntime, _how: i32) -> Result<usize, Errno> {
        Ok(0)
    }

    fn getsockname(&self, _rt: &mut KernelSyscallRuntime, addr: usize, addrlen: usize) -> Result<usize, Errno> {
        let (pid, groups) = crate::socket::NETLINK_SOCKS.lock().getsockname(self.0).map_err(net_to_errno)?;
        write_sockaddr_nl(addr, addrlen, sockaddr_nl(pid, groups))?;
        Ok(0)
    }

    fn setsockopt(&self, _rt: &mut KernelSyscallRuntime, level: i32, optname: i32, value: &[u8]) -> Result<usize, Errno> {
        crate::socket::NETLINK_SOCKS.lock()
            .setsockopt(self.0, level, optname, value)
            .map_err(net_to_errno)?;
        Ok(0)
    }

    fn getsockopt(&self, _rt: &mut KernelSyscallRuntime, level: i32, optname: i32, out: &mut [u8]) -> Result<usize, Errno> {
        crate::socket::NETLINK_SOCKS.lock()
            .getsockopt(self.0, level, optname, out)
            .map_err(net_to_errno)
    }

    fn sendmsg(&self, rt: &mut KernelSyscallRuntime, _msg: &MsgHdr, data: &[u8], _flags: i32) -> Result<usize, Errno> {
        rt.mac_netlink_send(self.0, data)?;
        crate::socket::NETLINK_SOCKS.lock().send(self.0, data).map_err(net_to_errno)
    }

    fn recvmsg(
        &self,
        _rt: &mut KernelSyscallRuntime,
        msg: &MsgHdr,
        iov_base: usize,
        iov_len: usize,
        flags: i32,
    ) -> Result<RecvMsg, Errno> {
        let mut received = RecvMsg {
            len: 0,
            namelen: msg.namelen,
            controllen: 0,
            flags: 0,
        };
        let mut tmp = alloc::vec![0u8; iov_len.min(8192)];
        let (n, pid, groups) = crate::socket::NETLINK_SOCKS.lock()
            .recv(self.0, &mut tmp, flags)
            .map_err(net_to_errno)?;
        received.len = n;
        let copy_n = n.min(tmp.len());
        if copy_n > 0 {
            uaccess::copy_to_user(iov_base, &tmp[..copy_n])?;
        }
        if n > iov_len {
            received.flags |= MSG_TRUNC;
        }
        if msg.name != 0 {
            let raw = sockaddr_nl(pid, groups);
            let w = (msg.namelen as usize).min(raw.len());
            uaccess::copy_to_user(msg.name, &raw[..w])?;
            received.namelen = raw.len() as u32;
        }
        Ok(received)
    }
}
