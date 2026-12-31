//! `AF_INET` and `AF_INET6` sockets: the file and protocol operations over the
//! loopback table in `rusnux-net`, as in Linux `net/ipv4/af_inet.c`.

use rusnux_linux::uaccess;
use crate::inet::InetAddr;
use crate::filter;
use crate::socket::{
    accept_flags, install_socket, net_to_errno, socket_ioctl, NetHost, SocketLabel, INET_OBJECT, INET_SOCKS,
};
use alloc::sync::Arc;
use alloc::vec::Vec;
use rusnux_linux::fs::{File, FileOperations, POLLIN, POLLOUT};
use rusnux_linux::net::{MsgHdr, ProtoOps, RecvMsg};
use rusnux_uapi::asm_generic::poll::POLLHUP;
use rusnux_uapi::errno::Errno;
use rusnux_uapi::types::Stat;

const SOL_SOCKET: i32 = 1;
const SO_ATTACH_BPF: i32 = 50;
const SO_DETACH_FILTER: i32 = 27;
const SO_COOKIE: i32 = 57;

/// A user `sockaddr_in` or `sockaddr_in6`.
fn read_sockaddr_inet(addr: usize, addrlen: u32) -> Result<InetAddr, Errno> {
    let sa_len = (addrlen as usize).min(28);
    let mut raw = [0u8; 28];
    uaccess::copy_from_user(addr, &mut raw[..sa_len])?;
    InetAddr::parse_sockaddr(&raw[..sa_len]).map_err(net_to_errno)
}

fn write_sockaddr_inet(addr: usize,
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

/// The socket in slot `0` of the loopback table.
pub struct InetSocket(usize);

impl InetSocket {
    /// A new socket labelled `label`, after the cgroup's BPF programs.
    pub fn create<C: NetHost>(
        cx: &mut C,
        domain: i32,
        sock_type: i32,
        protocol: i32,
        label: SocketLabel,
        nonblock: bool,
    ) -> Result<Self, Errno> {
        cx.bpf_sock_create(domain, sock_type, protocol)?;
        let family = u16::try_from(domain).map_err(|_| Errno::EAFNOSUPPORT)?;
        let id = INET_SOCKS
            .lock()
            .create(family, sock_type, protocol)
            .map_err(net_to_errno)?;
        cx.set_object_label((INET_OBJECT, id), label);
        filter::sk_alloc(cx, id);
        if nonblock {
            let _ = INET_SOCKS.lock().set_nonblock(id, true);
        }
        Ok(Self(id))
    }

    fn send<C: NetHost>(
        &self,
        cx: &mut C,
        buf: usize,
        len: usize,
        flags: i32,
        dest_addr: usize,
        addrlen: u32,
    ) -> Result<usize, Errno> {
        cx.mac_socket((INET_OBJECT, self.0), "write")?;
        let dest = if dest_addr != 0 && addrlen > 0 {
            Some(read_sockaddr_inet(dest_addr, addrlen)?)
        } else {
            None
        };
        let mut data = alloc::vec![0u8; len.min(4096)];
        uaccess::copy_from_user(buf, &mut data)?;
        filter::sk_send(cx, self.0, &data, dest, flags)
    }
}

impl<C: NetHost> FileOperations<C> for InetSocket {
    fn read(&self, _file: &File<C>, cx: &mut C, buf: usize, count: usize) -> Result<usize, Errno> {
        self.recvfrom(cx, buf, count, 0, 0, 0)
    }

    fn write(&self, _file: &File<C>, cx: &mut C, buf: usize, count: usize) -> Result<usize, Errno> {
        self.send(cx, buf, count, 0, 0, 0)
    }

    fn poll(&self, _file: &File<C>, _cx: &mut C, requested: i16) -> i16 {
        let mut events = 0;
        if let Ok((r, w, hup)) = INET_SOCKS.lock().poll_ready(self.0) {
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

    fn unlocked_ioctl(
        &self,
        _file: &File<C>,
        _cx: &mut C,
        cmd: u32,
        arg: usize,
    ) -> Result<usize, Errno> {
        socket_ioctl(cmd, arg)
    }

    fn bytes_available(&self, _file: &File<C>, _cx: &mut C) -> Result<usize, Errno> {
        Ok(INET_SOCKS.lock().bytes_available(self.0).unwrap_or(0))
    }

    fn fionbio(&self, _file: &File<C>, _cx: &mut C, nonblock: bool) {
        let _ = INET_SOCKS.lock().set_nonblock(self.0, nonblock);
    }

    fn getattr(
        &self,
        _file: &File<C>,
        _cx: &mut C,
        _fd: i32,
        stat: &mut Stat,
    ) -> Result<(), Errno> {
        stat.st_ino = 4200 + self.0 as u64;
        stat.st_mode = 0o140_777; // S_IFSOCK | 0777
        Ok(())
    }

    fn security(&self, _file: &File<C>, cx: &mut C) -> Result<Option<(u32, &'static str)>, Errno> {
        let object = cx.get_object_label((INET_OBJECT, self.0));
        Ok(Some((object.sid, object.class)))
    }

    fn socket(&self) -> Option<&dyn ProtoOps<C>> {
        Some(self)
    }

    fn release(&self, _file: &File<C>, cx: &mut C, _put: &mut Vec<Arc<File<C>>>) {
        INET_SOCKS.lock().close(self.0);
        filter::sk_free(cx, self.0);
    }
}

impl<C: NetHost> ProtoOps<C> for InetSocket {
    fn object_key(&self) -> (u8, usize) {
        (INET_OBJECT, self.0)
    }

    fn bind(&self, _cx: &mut C, addr: usize, addrlen: u32) -> Result<usize, Errno> {
        let address = read_sockaddr_inet(addr, addrlen)?;
        INET_SOCKS
            .lock()
            .bind(self.0, address)
            .map_err(net_to_errno)?;
        Ok(0)
    }

    fn listen(&self, _cx: &mut C, backlog: i32) -> Result<usize, Errno> {
        INET_SOCKS
            .lock()
            .listen(self.0, backlog)
            .map_err(net_to_errno)?;
        Ok(0)
    }

    fn connect(&self, _cx: &mut C, addr: usize, addrlen: u32) -> Result<usize, Errno> {
        let address = read_sockaddr_inet(addr, addrlen)?;
        INET_SOCKS
            .lock()
            .connect(self.0, address)
            .map_err(net_to_errno)?;
        Ok(0)
    }

    fn accept(&self, cx: &mut C, addr: usize, addrlen: usize, flags: i32) -> Result<usize, Errno> {
        let (fd_flags, status_flags) = accept_flags(flags);
        let (conn_id, peer) = INET_SOCKS
            .lock()
            .accept_with_peer(self.0)
            .map_err(net_to_errno)?;
        let label = cx.get_object_label((INET_OBJECT, self.0));
        cx.set_object_label((INET_OBJECT, conn_id), label);
        if status_flags != 0 {
            let _ = INET_SOCKS.lock().set_nonblock(conn_id, true);
        }
        if addr != 0 && addrlen != 0 {
            if let Some(ia) = peer {
                let _ = write_sockaddr_inet(addr, addrlen, ia);
            }
        }
        filter::sk_alloc(cx, conn_id);
        install_socket(cx, InetSocket(conn_id), fd_flags, status_flags)
    }

    fn sendto(
        &self,
        cx: &mut C,
        buf: usize,
        len: usize,
        flags: i32,
        dest_addr: usize,
        addrlen: u32,
    ) -> Result<usize, Errno> {
        self.send(cx, buf, len, flags, dest_addr, addrlen)
    }

    fn recvfrom(
        &self,
        _cx: &mut C,
        buf: usize,
        len: usize,
        flags: i32,
        src_addr: usize,
        addrlen: usize,
    ) -> Result<usize, Errno> {
        uaccess::validate_user_range(buf, len, true)?;
        let mut tmp = alloc::vec![0u8; len.min(4096)];
        let (n, peer) = INET_SOCKS
            .lock()
            .recvfrom(self.0, &mut tmp, flags)
            .map_err(net_to_errno)?;
        let copy_n = n.min(tmp.len());
        if copy_n > 0 {
            uaccess::copy_to_user(buf, &tmp[..copy_n])?;
        }
        if src_addr != 0 && addrlen != 0 {
            if let Some(ia) = peer {
                let _ = write_sockaddr_inet(src_addr, addrlen, ia);
            }
        }
        Ok(n)
    }

    fn shutdown(&self, _cx: &mut C, how: i32) -> Result<usize, Errno> {
        INET_SOCKS
            .lock()
            .shutdown(self.0, how)
            .map_err(net_to_errno)?;
        Ok(0)
    }

    fn getsockname(&self, _cx: &mut C, addr: usize, addrlen: usize) -> Result<usize, Errno> {
        let ia = INET_SOCKS
            .lock()
            .getsockname(self.0)
            .map_err(net_to_errno)?;
        write_sockaddr_inet(addr, addrlen, ia)?;
        Ok(0)
    }

    fn getpeername(&self, _cx: &mut C, addr: usize, addrlen: usize) -> Result<usize, Errno> {
        let ia = INET_SOCKS
            .lock()
            .getpeername(self.0)
            .map_err(net_to_errno)?;
        write_sockaddr_inet(addr, addrlen, ia)?;
        Ok(0)
    }

    fn setsockopt(&self, cx: &mut C, level: i32, optname: i32, value: &[u8]) -> Result<usize, Errno> {
        if level == SOL_SOCKET && optname == SO_ATTACH_BPF {
            filter::sk_attach_bpf(cx, self.0, value)?;
        } else if level == SOL_SOCKET && optname == SO_DETACH_FILTER {
            filter::sk_detach_filter(cx, self.0)?;
        } else {
            INET_SOCKS
                .lock()
                .setsockopt(self.0, level, optname, value)
                .map_err(net_to_errno)?;
        }
        Ok(0)
    }

    fn getsockopt(&self, _cx: &mut C, level: i32, optname: i32, out: &mut [u8]) -> Result<usize, Errno> {
        if level == SOL_SOCKET && optname == SO_COOKIE {
            let cookie = filter::sock_cookie(self.0);
            let n = out.len().min(8);
            out[..n].copy_from_slice(&cookie.to_ne_bytes()[..n]);
            return Ok(n);
        }
        INET_SOCKS
            .lock()
            .getsockopt(self.0, level, optname, out)
            .map_err(net_to_errno)
    }

    fn sendmsg(&self, cx: &mut C, msg: &MsgHdr, data: &[u8], flags: i32) -> Result<usize, Errno> {
        cx.mac_socket((INET_OBJECT, self.0), "write")?;
        let dest = if msg.name != 0 && msg.namelen > 0 {
            Some(read_sockaddr_inet(msg.name, msg.namelen)?)
        } else {
            None
        };
        filter::sk_send(cx, self.0, data, dest, flags)
    }

    fn recvmsg(
        &self,
        _cx: &mut C,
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
        let (n, peer) = INET_SOCKS
            .lock()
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
