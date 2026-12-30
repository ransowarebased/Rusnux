//! `AF_INET` and `AF_INET6` sockets: the file and protocol operations over the
//! loopback table in `rusnux-net`, as in Linux `net/ipv4/af_inet.c`.
use super::file_table::{File, FileRef};
use super::selinux_hooks::{ObjectSecurity, INET_OBJECT};
use super::socket::{accept_flags, install_socket, net_to_errno};
use super::{uaccess, KernelSyscallRuntime, POLLHUP};
use crate::bpf_syscall::{deliver_len, SO_ATTACH_BPF, SO_COOKIE, SO_DETACH_FILTER};
use crate::fs::{FileOperations, POLLIN, POLLOUT};
use crate::net::{MsgHdr, ProtoOps, RecvMsg};
use alloc::vec::Vec;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::Stat;
use rusnux_net::inet::InetAddr;

const SOL_SOCKET: i32 = 1;

/// A user `sockaddr_in` or `sockaddr_in6`.
fn read_sockaddr_inet(addr: usize, addrlen: u32) -> Result<InetAddr, Errno> {
    let sa_len = (addrlen as usize).min(28);
    let mut raw = [0u8; 28];
    uaccess::copy_from_user(addr, &mut raw[..sa_len])?;
    InetAddr::parse_sockaddr(&raw[..sa_len]).map_err(net_to_errno)
}

impl KernelSyscallRuntime {
    // Every AF_INET send goes through the cgroup egress and ingress programs.
    fn inet_send(
        &mut self,
        id: usize,
        data: &[u8],
        dest: Option<InetAddr>,
        flags: i32,
    ) -> Result<usize, Errno> {
        self.bpf_egress(id, data)?;
        let meta = &crate::bpf_syscall::INET_META.lock();
        crate::socket::INET_SOCKS.lock()
            .sendto_filtered(id, data, dest, flags, &mut |to, bytes| {
                deliver_len(meta.get(&to), bytes)
            })
            .map_err(net_to_errno)
    }

    fn write_sockaddr_inet(
        &self,
        addr: usize,
        addrlen: usize,
        ia: InetAddr,
    ) -> Result<(), Errno> {
        let cur_len: u32 = uaccess::read_user_val(addrlen)?;
        let mut raw = [0u8; 28];
        let total = ia.write_sockaddr(&mut raw);
        let copy_n = (cur_len as usize).min(total);
        uaccess::copy_to_user(addr, &raw[..copy_n])?;
        uaccess::write_user_val(addrlen, total as u32)?;
        Ok(())
    }
}

/// The socket in slot `0` of the loopback table.
pub(super) struct InetSocket(usize);

impl InetSocket {
    /// A new socket labelled `label`, after the cgroup's BPF programs.
    pub(super) fn create(
        rt: &mut KernelSyscallRuntime,
        domain: i32,
        sock_type: i32,
        protocol: i32,
        label: ObjectSecurity,
        nonblock: bool,
    ) -> Result<Self, Errno> {
        rt.bpf_sock_create(domain, sock_type, protocol)?;
        let id = crate::socket::INET_SOCKS.lock()
            .create(domain as u16, sock_type, protocol)
            .map_err(net_to_errno)?;
        crate::selinux_hooks::OBJECT_LABELS.lock().insert((INET_OBJECT, id), label);
        let cookie = crate::entry::syscall_count();
        rt.init_inet_meta(id, cookie);
        if nonblock {
            let _ = crate::socket::INET_SOCKS.lock().set_nonblock(id, true);
        }
        Ok(Self(id))
    }

    fn send(
        &self,
        rt: &mut KernelSyscallRuntime,
        buf: usize,
        len: usize,
        flags: i32,
        dest_addr: usize,
        addrlen: u32,
    ) -> Result<usize, Errno> {
        rt.mac_socket(self.object_key(), "write")?;
        let dest = if dest_addr != 0 && addrlen > 0 {
            Some(read_sockaddr_inet(dest_addr, addrlen)?)
        } else {
            None
        };
        let mut data = alloc::vec![0u8; len.min(4096)];
        uaccess::copy_from_user(buf, &mut data)?;
        rt.inet_send(self.0, &data, dest, flags)
    }
}

impl FileOperations<KernelSyscallRuntime> for InetSocket {
    fn read(&self, _file: &File, rt: &mut KernelSyscallRuntime, buf: usize, count: usize) -> Result<usize, Errno> {
        self.recvfrom(rt, buf, count, 0, 0, 0)
    }

    fn write(&self, _file: &File, rt: &mut KernelSyscallRuntime, buf: usize, count: usize) -> Result<usize, Errno> {
        self.send(rt, buf, count, 0, 0, 0)
    }

    fn poll(&self, _file: &File, _rt: &mut KernelSyscallRuntime, requested: i16) -> i16 {
        let mut events = 0;
        if let Ok((r, w, hup)) = crate::socket::INET_SOCKS.lock().poll_ready(self.0) {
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
        Ok(crate::socket::INET_SOCKS.lock().bytes_available(self.0).unwrap_or(0))
    }

    fn fionbio(&self, _file: &File, _rt: &mut KernelSyscallRuntime, nonblock: bool) {
        let _ = crate::socket::INET_SOCKS.lock().set_nonblock(self.0, nonblock);
    }

    fn getattr(&self, _file: &File, _rt: &mut KernelSyscallRuntime, _fd: i32, stat: &mut Stat) -> Result<(), Errno> {
        stat.st_ino = 4200 + self.0 as u64;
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

    fn release(&self, _file: &File, rt: &mut KernelSyscallRuntime, _put: &mut Vec<FileRef>) {
        crate::socket::INET_SOCKS.lock().close(self.0);
        rt.release_inet_meta(self.0);
    }
}

impl ProtoOps<KernelSyscallRuntime> for InetSocket {
    fn object_key(&self) -> (u8, usize) {
        (INET_OBJECT, self.0)
    }

    fn bind(&self, _rt: &mut KernelSyscallRuntime, addr: usize, addrlen: u32) -> Result<usize, Errno> {
        let address = read_sockaddr_inet(addr, addrlen)?;
        crate::socket::INET_SOCKS.lock().bind(self.0, address).map_err(net_to_errno)?;
        Ok(0)
    }

    fn listen(&self, _rt: &mut KernelSyscallRuntime, backlog: i32) -> Result<usize, Errno> {
        crate::socket::INET_SOCKS.lock().listen(self.0, backlog).map_err(net_to_errno)?;
        Ok(0)
    }

    fn connect(&self, _rt: &mut KernelSyscallRuntime, addr: usize, addrlen: u32) -> Result<usize, Errno> {
        let address = read_sockaddr_inet(addr, addrlen)?;
        crate::socket::INET_SOCKS.lock().connect(self.0, address).map_err(net_to_errno)?;
        Ok(0)
    }

    fn accept(&self, rt: &mut KernelSyscallRuntime, addr: usize, addrlen: usize, flags: i32) -> Result<usize, Errno> {
        let (fd_flags, status_flags) = accept_flags(flags);
        let (conn_id, peer) = crate::socket::INET_SOCKS.lock().accept_with_peer(self.0).map_err(net_to_errno)?;
        let label = rt.object_security((INET_OBJECT, self.0));
        crate::selinux_hooks::OBJECT_LABELS.lock().insert((INET_OBJECT, conn_id), label);
        if status_flags != 0 {
            let _ = crate::socket::INET_SOCKS.lock().set_nonblock(conn_id, true);
        }
        if addr != 0 && addrlen != 0 {
            if let Some(ia) = peer {
                let _ = rt.write_sockaddr_inet(addr, addrlen, ia);
            }
        }
        let cookie = crate::entry::syscall_count();
        rt.init_inet_meta(conn_id, cookie);
        install_socket(rt, InetSocket(conn_id), fd_flags, status_flags)
    }

    fn sendto(
        &self,
        rt: &mut KernelSyscallRuntime,
        buf: usize,
        len: usize,
        flags: i32,
        dest_addr: usize,
        addrlen: u32,
    ) -> Result<usize, Errno> {
        self.send(rt, buf, len, flags, dest_addr, addrlen)
    }

    fn recvfrom(
        &self,
        rt: &mut KernelSyscallRuntime,
        buf: usize,
        len: usize,
        flags: i32,
        src_addr: usize,
        addrlen: usize,
    ) -> Result<usize, Errno> {
        uaccess::validate_user_range(buf, len, true)?;
        let mut tmp = alloc::vec![0u8; len.min(4096)];
        let (n, peer) = crate::socket::INET_SOCKS.lock()
            .recvfrom(self.0, &mut tmp, flags)
            .map_err(net_to_errno)?;
        let copy_n = n.min(tmp.len());
        if copy_n > 0 {
            uaccess::copy_to_user(buf, &tmp[..copy_n])?;
        }
        if src_addr != 0 && addrlen != 0 {
            if let Some(ia) = peer {
                let _ = rt.write_sockaddr_inet(src_addr, addrlen, ia);
            }
        }
        Ok(n)
    }

    fn shutdown(&self, _rt: &mut KernelSyscallRuntime, how: i32) -> Result<usize, Errno> {
        crate::socket::INET_SOCKS.lock().shutdown(self.0, how).map_err(net_to_errno)?;
        Ok(0)
    }

    fn getsockname(&self, rt: &mut KernelSyscallRuntime, addr: usize, addrlen: usize) -> Result<usize, Errno> {
        let ia = crate::socket::INET_SOCKS.lock().getsockname(self.0).map_err(net_to_errno)?;
        rt.write_sockaddr_inet(addr, addrlen, ia)?;
        Ok(0)
    }

    fn getpeername(&self, rt: &mut KernelSyscallRuntime, addr: usize, addrlen: usize) -> Result<usize, Errno> {
        let ia = crate::socket::INET_SOCKS.lock().getpeername(self.0).map_err(net_to_errno)?;
        rt.write_sockaddr_inet(addr, addrlen, ia)?;
        Ok(0)
    }

    fn setsockopt(&self, rt: &mut KernelSyscallRuntime, level: i32, optname: i32, value: &[u8]) -> Result<usize, Errno> {
        if level == SOL_SOCKET && optname == SO_ATTACH_BPF {
            rt.set_socket_filter(self.0, true, value)?;
        } else if level == SOL_SOCKET && optname == SO_DETACH_FILTER {
            rt.set_socket_filter(self.0, false, &[])?;
        } else {
            crate::socket::INET_SOCKS.lock()
                .setsockopt(self.0, level, optname, value)
                .map_err(net_to_errno)?;
        }
        Ok(0)
    }

    fn getsockopt(&self, _rt: &mut KernelSyscallRuntime, level: i32, optname: i32, out: &mut [u8]) -> Result<usize, Errno> {
        if level == SOL_SOCKET && optname == SO_COOKIE {
            let cookie = crate::bpf_syscall::INET_META.lock().get(&self.0).map_or(0, |m| m.cookie);
            let n = out.len().min(8);
            out[..n].copy_from_slice(&cookie.to_ne_bytes()[..n]);
            return Ok(n);
        }
        crate::socket::INET_SOCKS.lock()
            .getsockopt(self.0, level, optname, out)
            .map_err(net_to_errno)
    }

    fn sendmsg(&self, rt: &mut KernelSyscallRuntime, msg: &MsgHdr, data: &[u8], flags: i32) -> Result<usize, Errno> {
        rt.mac_socket(self.object_key(), "write")?;
        let dest = if msg.name != 0 && msg.namelen > 0 {
            Some(read_sockaddr_inet(msg.name, msg.namelen)?)
        } else {
            None
        };
        rt.inet_send(self.0, data, dest, flags)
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
        let (n, peer) = crate::socket::INET_SOCKS.lock()
            .recvfrom(self.0, &mut tmp, flags)
            .map_err(net_to_errno)?;
        received.len = n;
        let copy_n = n.min(tmp.len());
        if copy_n > 0 {
            uaccess::copy_to_user(iov_base, &tmp[..copy_n])?;
        }
        if msg.name != 0 {
            if let Some(ia) = peer {
                let mut raw = [0u8; 28];
                let total = ia.write_sockaddr(&mut raw);
                let w = (msg.namelen as usize).min(total);
                uaccess::copy_to_user(msg.name, &raw[..w])?;
                received.namelen = total as u32;
            }
        }
        Ok(received)
    }
}
