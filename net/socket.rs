use super::af_unix::{
    cmsg_align, CmsgHdr, MSG_CMSG_CLOEXEC, MSG_CTRUNC, SCM_MAX_FD, SCM_RIGHTS, SOL_SOCKET,
};
use crate::bpf_syscall::{deliver_len, INET_META, SO_ATTACH_BPF, SO_COOKIE, SO_DETACH_FILTER};
use crate::global::Global;
use rusnux_net::inet::InetSocketTable;
use rusnux_net::netlink::NetlinkSocketTable;

/// Global netlink socket table.
pub(crate) static NETLINK_SOCKS: Global<NetlinkSocketTable> = Global::new(NetlinkSocketTable::new);
/// Global `AF_INET`/`AF_INET6` socket table.
pub(crate) static INET_SOCKS: Global<InetSocketTable> = Global::new(InetSocketTable::new);
use super::file::FdKind;
use super::selinux_hooks::{
    ObjectSecurity, INET_OBJECT, NETLINK_OBJECT, UNIX_OBJECT,
};
use super::{
    uaccess, KernelSyscallRuntime, AF_INET, AF_INET6, AF_NETLINK, AF_UNIX, FD_CLOEXEC,
    MAX_UNIX_PATH, SOCK_CLOEXEC,
};
use alloc::vec::Vec;
use core::mem::size_of;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::IoVec;
use rusnux_net::inet::InetAddr;
use rusnux_net::loopback;
use rusnux_net::netbuf::NetError;

fn net_to_errno(err: NetError) -> Errno {
    Errno::from_code(err.errno()).unwrap_or(Errno::EINVAL)
}

const SIOCGIFCONF: u32 = 0x8912;
const SOCK_TYPE_MASK: i32 = 0xf;
const SOCK_NONBLOCK: i32 = 0o4_000;
const SO_PEERSEC: i32 = 31;

pub(super) fn sys_socket(
    rt: &mut KernelSyscallRuntime,
    domain: i32,
    ty: i32,
    protocol: i32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    let sock_type = ty & SOCK_TYPE_MASK;
    let fd_flags = if (ty & SOCK_CLOEXEC) != 0 {
        FD_CLOEXEC
    } else {
        0
    };
    let status_flags = ty & SOCK_NONBLOCK;
    let nonblock = status_flags != 0;
    if !matches!(domain, AF_UNIX | AF_NETLINK | AF_INET | AF_INET6) {
        return Err(Errno::EAFNOSUPPORT);
    }
    let label = rt.mac_socket_create(domain, sock_type, protocol)?;
    match domain {
        AF_UNIX => {
            let id = crate::af_unix::UNIX_SOCKS.lock().create_with_type(sock_type)?;
            crate::selinux_hooks::OBJECT_LABELS.lock().insert((UNIX_OBJECT, id), label);
            if nonblock {
                let _ = crate::af_unix::UNIX_SOCKS.lock().set_nonblock(id, true);
            }
            match rt.alloc_fd_from(0, FdKind::UnixSock { id }, fd_flags, status_flags) {
                Ok(fd) => Ok(fd as usize),
                Err(e) => {
                    crate::af_unix::UNIX_SOCKS.lock().close(id);
                    Err(e)
                }
            }
        }
        AF_NETLINK => {
            let id = NETLINK_SOCKS
                .lock()
                .create(sock_type, protocol as u32)
                .map_err(net_to_errno)?;
            crate::selinux_hooks::OBJECT_LABELS.lock().insert((NETLINK_OBJECT, id), label);
            if nonblock {
                let _ = NETLINK_SOCKS.lock().set_nonblock(id, true);
            }
            match rt.alloc_fd_from(0, FdKind::NetlinkSock { id }, fd_flags, status_flags) {
                Ok(fd) => Ok(fd as usize),
                Err(e) => {
                    NETLINK_SOCKS.lock().close(id);
                    Err(e)
                }
            }
        }
        AF_INET | AF_INET6 => {
            rt.bpf_sock_create(domain, sock_type, protocol)?;
            let id = INET_SOCKS
                .lock()
                .create(domain as u16, sock_type, protocol)
                .map_err(net_to_errno)?;
            crate::selinux_hooks::OBJECT_LABELS.lock().insert((INET_OBJECT, id), label);
            let cookie = crate::entry::syscall_count();
            rt.init_inet_meta(id, cookie);
            if nonblock {
                let _ = INET_SOCKS.lock().set_nonblock(id, true);
            }
            match rt.alloc_fd_from(0, FdKind::InetSock { id }, fd_flags, status_flags) {
                Ok(fd) => Ok(fd as usize),
                Err(e) => {
                    INET_SOCKS.lock().close(id);
                    Err(e)
                }
            }
        }
        _ => Err(Errno::EAFNOSUPPORT),
    }
}

pub(super) fn sys_socketpair(
    rt: &mut KernelSyscallRuntime,
    domain: i32,
    ty: i32,
    _protocol: i32,
    sv: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if sv == 0 {
        return Err(Errno::EFAULT);
    }
    if domain != AF_UNIX {
        return Err(Errno::EAFNOSUPPORT);
    }
    let sock_type = ty & SOCK_TYPE_MASK;
    uaccess::validate_user_range(sv, size_of::<[i32; 2]>(), true)?;
    let fd_flags = if (ty & SOCK_CLOEXEC) != 0 {
        FD_CLOEXEC
    } else {
        0
    };
    let status_flags = ty & SOCK_NONBLOCK;
    let nonblock = status_flags != 0;
    let label = rt.mac_socket_create(domain, sock_type, 0)?;
    let (a, b) = crate::af_unix::UNIX_SOCKS.lock().create_pair_with_type(sock_type)?;
    for id in [a, b] {
        crate::selinux_hooks::OBJECT_LABELS.lock().insert(
            (UNIX_OBJECT, id),
            ObjectSecurity {
                peer: label.sid,
                ..label
            },
        );
    }
    if nonblock {
        let _ = crate::af_unix::UNIX_SOCKS.lock().set_nonblock(a, true);
        let _ = crate::af_unix::UNIX_SOCKS.lock().set_nonblock(b, true);
    }
    let fd0 = match rt.alloc_fd_from(0, FdKind::UnixSock { id: a }, fd_flags, status_flags) {
        Ok(fd) => fd,
        Err(e) => {
            crate::af_unix::UNIX_SOCKS.lock().close(a);
            crate::af_unix::UNIX_SOCKS.lock().close(b);
            return Err(e);
        }
    };
    let fd1 = match rt.alloc_fd_from(0, FdKind::UnixSock { id: b }, fd_flags, status_flags) {
        Ok(fd) => fd,
        Err(e) => {
            rt.files.lock().fds[fd0 as usize] = None;
            crate::af_unix::UNIX_SOCKS.lock().close(a);
            crate::af_unix::UNIX_SOCKS.lock().close(b);
            return Err(e);
        }
    };
    uaccess::write_user_val(sv, [fd0, fd1])?;
    Ok(0)
}

pub(super) fn sys_bind(
    rt: &mut KernelSyscallRuntime,
    sockfd: i32,
    addr: usize,
    addrlen: u32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    let kind = match rt.files.lock().fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
        Some(entry) => entry.kind.clone(),
        None => return Err(Errno::EBADF),
    };
    rt.mac_socket(&kind, "bind")?;
    match kind {
        FdKind::UnixSock { id } => {
            let path = rt.read_sockaddr_un_path(addr, addrlen)?;
            crate::af_unix::UNIX_SOCKS.lock().bind(id, &path)?;
            Ok(0)
        }
        FdKind::NetlinkSock { id } => {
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
            NETLINK_SOCKS.lock()
                .bind(id, effective_pid, groups)
                .map_err(net_to_errno)?;
            Ok(0)
        }
        FdKind::InetSock { id } => {
            let sa_len = (addrlen as usize).min(28);
            let mut raw = [0u8; 28];
            uaccess::copy_from_user(addr, &mut raw[..sa_len])?;
            let ia = InetAddr::parse_sockaddr(&raw[..sa_len]).map_err(net_to_errno)?;
            INET_SOCKS.lock().bind(id, ia).map_err(net_to_errno)?;
            Ok(0)
        }
        _ => Err(Errno::ENOTSOCK),
    }
}

pub(super) fn sys_listen(
    rt: &mut KernelSyscallRuntime,
    sockfd: i32,
    backlog: i32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    let kind = match rt.files.lock().fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
        Some(entry) => entry.kind.clone(),
        None => return Err(Errno::EBADF),
    };
    rt.mac_socket(&kind, "listen")?;
    match kind {
        FdKind::UnixSock { id } => {
            crate::af_unix::UNIX_SOCKS.lock().listen(id, backlog)?;
            Ok(0)
        }
        FdKind::InetSock { id } => {
            INET_SOCKS.lock().listen(id, backlog).map_err(net_to_errno)?;
            Ok(0)
        }
        FdKind::NetlinkSock { .. } => Err(Errno::EOPNOTSUPP),
        _ => Err(Errno::ENOTSOCK),
    }
}

pub(super) fn sys_connect(
    rt: &mut KernelSyscallRuntime,
    sockfd: i32,
    addr: usize,
    addrlen: u32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    let kind = match rt.files.lock().fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
        Some(entry) => entry.kind.clone(),
        None => return Err(Errno::EBADF),
    };
    rt.mac_socket(&kind, "connect")?;
    match kind {
        FdKind::UnixSock { id } => {
            let path = rt.read_sockaddr_un_path(addr, addrlen)?;
            let client = rt.object_security((UNIX_OBJECT, id));
            let target = crate::af_unix::UNIX_SOCKS.lock().find_bound(&path);
            let server = target.map(|slot| rt.object_security((UNIX_OBJECT, slot)));
            let stream = client.class == "unix_stream_socket";
            if let Some(server) = server {
                if stream && rt.mac_active() {
                    rt.mac_allow(server.sid, client.class, &["connectto"])?;
                }
            }
            crate::af_unix::UNIX_SOCKS.lock().connect(id, &path)?;
            if let Some(server) = server {
                crate::selinux_hooks::OBJECT_LABELS.lock().insert(
                    (UNIX_OBJECT, id),
                    ObjectSecurity {
                        peer: server.sid,
                        ..client
                    },
                );
                // The server end of a stream takes the listener's label.
                let slot = crate::af_unix::UNIX_SOCKS
                    .lock()
                    .peer_slot(id)
                    .filter(|_| stream);
                if let Some(slot) = slot {
                    crate::selinux_hooks::OBJECT_LABELS.lock().insert(
                        (UNIX_OBJECT, slot),
                        ObjectSecurity {
                            peer: client.sid,
                            ..server
                        },
                    );
                }
            }
            Ok(0)
        }
        FdKind::NetlinkSock { .. } => Ok(0),
        FdKind::InetSock { id } => {
            let sa_len = (addrlen as usize).min(28);
            let mut raw = [0u8; 28];
            uaccess::copy_from_user(addr, &mut raw[..sa_len])?;
            let ia = InetAddr::parse_sockaddr(&raw[..sa_len]).map_err(net_to_errno)?;
            INET_SOCKS.lock().connect(id, ia).map_err(net_to_errno)?;
            Ok(0)
        }
        _ => Err(Errno::ENOTSOCK),
    }
}

pub(super) fn sys_accept4(
    rt: &mut KernelSyscallRuntime,
    sockfd: i32,
    addr: usize,
    addrlen: usize,
    flags: i32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    let kind = match rt.files.lock().fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
        Some(entry) => entry.kind.clone(),
        None => return Err(Errno::EBADF),
    };
    let fd_flags = if (flags & SOCK_CLOEXEC) != 0 {
        FD_CLOEXEC
    } else {
        0
    };
    let status_flags = flags & SOCK_NONBLOCK;
    rt.mac_socket(&kind, "accept")?;
    match kind {
        FdKind::UnixSock { id } => {
            let (conn_id, peer) = crate::af_unix::UNIX_SOCKS.lock().accept_with_peer(id)?;
            if status_flags != 0 {
                let _ = crate::af_unix::UNIX_SOCKS.lock().set_nonblock(conn_id, true);
            }
            if addr != 0 && addrlen != 0 {
                let _ = rt.write_sockaddr_un(addr, addrlen, peer.as_deref());
            }
            match rt.alloc_fd_from(0, FdKind::UnixSock { id: conn_id }, fd_flags, status_flags) {
                Ok(fd) => Ok(fd as usize),
                Err(e) => {
                    crate::af_unix::UNIX_SOCKS.lock().close(conn_id);
                    Err(e)
                }
            }
        }
        FdKind::InetSock { id } => {
            let (conn_id, peer) = INET_SOCKS.lock().accept_with_peer(id).map_err(net_to_errno)?;
            let label = rt.object_security((INET_OBJECT, id));
            crate::selinux_hooks::OBJECT_LABELS.lock().insert((INET_OBJECT, conn_id), label);
            if status_flags != 0 {
                let _ = INET_SOCKS.lock().set_nonblock(conn_id, true);
            }
            if addr != 0 && addrlen != 0 {
                if let Some(ia) = peer {
                    let _ = rt.write_sockaddr_inet(addr, addrlen, ia);
                }
            }
            let cookie = crate::entry::syscall_count();
            rt.init_inet_meta(conn_id, cookie);
            match rt.alloc_fd_from(0, FdKind::InetSock { id: conn_id }, fd_flags, status_flags) {
                Ok(fd) => Ok(fd as usize),
                Err(e) => {
                    INET_SOCKS.lock().close(conn_id);
                    Err(e)
                }
            }
        }
        FdKind::NetlinkSock { .. } => Err(Errno::EOPNOTSUPP),
        _ => Err(Errno::ENOTSOCK),
    }
}

pub(super) fn sys_sendto(
    rt: &mut KernelSyscallRuntime,
    sockfd: i32,
    buf: usize,
    len: usize,
    flags: i32,
    dest_addr: usize,
    addrlen: u32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if buf == 0 && len > 0 {
        return Err(Errno::EFAULT);
    }
    let kind = match rt.files.lock().fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
        Some(entry) => entry.kind.clone(),
        None => return Err(Errno::EBADF),
    };
    if !matches!(kind, FdKind::NetlinkSock { .. }) {
        rt.mac_socket(&kind, "write")?;
    }
    match kind {
        FdKind::UnixSock { id } => {
            let dest = if dest_addr != 0 && addrlen >= 3 {
                Some(rt.read_sockaddr_un_path(dest_addr, addrlen)?)
            } else {
                None
            };
            rt.mac_unix_sendto(id, dest.as_deref())?;
            if len == 0 {
                return crate::af_unix::UNIX_SOCKS.lock().sendto(id, &[], dest.as_deref(), flags);
            }
            uaccess::validate_user_range(buf, len, false)?;
            let mut data = alloc::vec![0u8; len.min(4096)];
            if len <= 4096 {
                uaccess::copy_from_user(buf, &mut data)?;
                return crate::af_unix::UNIX_SOCKS.lock().sendto(id, &data, dest.as_deref(), flags);
            }
            let mut total = 0usize;
            while total < len {
                let take = (len - total).min(data.len());
                uaccess::copy_from_user(buf + total, &mut data[..take])?;
                let sent = crate::af_unix::UNIX_SOCKS
                    .lock()
                    .sendto(id, &data[..take], dest.as_deref(), flags);
                match sent {
                    Ok(n) => {
                        total += n;
                        if n < take {
                            break;
                        }
                    }
                    Err(e) => return if total > 0 { Ok(total) } else { Err(e) },
                }
            }
            Ok(total)
        }
        FdKind::NetlinkSock { id } => {
            let mut data = alloc::vec![0u8; len.min(4096)];
            uaccess::copy_from_user(buf, &mut data)?;
            rt.mac_netlink_send(id, &data)?;
            NETLINK_SOCKS.lock().send(id, &data).map_err(net_to_errno)
        }
        FdKind::InetSock { id } => {
            let dest = if dest_addr != 0 && addrlen > 0 {
                let sa_len = (addrlen as usize).min(28);
                let mut raw = [0u8; 28];
                uaccess::copy_from_user(dest_addr, &mut raw[..sa_len])?;
                Some(InetAddr::parse_sockaddr(&raw[..sa_len]).map_err(net_to_errno)?)
            } else {
                None
            };
            let mut data = alloc::vec![0u8; len.min(4096)];
            uaccess::copy_from_user(buf, &mut data)?;
            rt.inet_send(id, &data, dest, flags)
        }
        _ => Err(Errno::ENOTSOCK),
    }
}

pub(super) fn sys_recvfrom(
    rt: &mut KernelSyscallRuntime,
    sockfd: i32,
    buf: usize,
    len: usize,
    flags: i32,
    src_addr: usize,
    addrlen: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if buf == 0 && len > 0 {
        return Err(Errno::EFAULT);
    }
    let kind = match rt.files.lock().fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
        Some(entry) => entry.kind.clone(),
        None => return Err(Errno::EBADF),
    };
    rt.mac_socket(&kind, "read")?;
    match kind {
        FdKind::UnixSock { id } => {
            if len == 0 {
                let (n, peer) = crate::af_unix::UNIX_SOCKS.lock().recvfrom(id, &mut [], flags)?;
                if src_addr != 0 && addrlen != 0 {
                    let _ = rt.write_sockaddr_un(src_addr, addrlen, peer.as_deref());
                }
                return Ok(n);
            }
            uaccess::validate_user_range(buf, len, true)?;
            let mut tmp = alloc::vec![0u8; len.min(4096)];
            let (n, peer) = crate::af_unix::UNIX_SOCKS.lock().recvfrom(id, &mut tmp, flags)?;
            if n > 0 {
                uaccess::copy_to_user(buf, &tmp[..n.min(len)])?;
            }
            if src_addr != 0 && addrlen != 0 {
                let _ = rt.write_sockaddr_un(src_addr, addrlen, peer.as_deref());
            }
            Ok(n)
        }
        FdKind::NetlinkSock { id } => {
            uaccess::validate_user_range(buf, len, true)?;
            let mut tmp = alloc::vec![0u8; len.min(8192)];
            let (n, pid, groups) = NETLINK_SOCKS
                .lock()
                .recv(id, &mut tmp, flags)
                .map_err(net_to_errno)?;
            let copy_n = n.min(tmp.len());
            if copy_n > 0 {
                uaccess::copy_to_user(buf, &tmp[..copy_n])?;
            }
            if src_addr != 0 && addrlen != 0 {
                let mut raw = [0u8; 12];
                raw[0..2].copy_from_slice(&(AF_NETLINK as u16).to_ne_bytes());
                raw[4..8].copy_from_slice(&pid.to_ne_bytes());
                raw[8..12].copy_from_slice(&groups.to_ne_bytes());
                let cur_len: u32 = uaccess::read_user_val(addrlen)?;
                let w = (cur_len as usize).min(raw.len());
                uaccess::copy_to_user(src_addr, &raw[..w])?;
                uaccess::write_user_val(addrlen, raw.len() as u32)?;
            }
            Ok(n)
        }
        FdKind::InetSock { id } => {
            uaccess::validate_user_range(buf, len, true)?;
            let mut tmp = alloc::vec![0u8; len.min(4096)];
            let (n, peer) = INET_SOCKS
                .lock()
                .recvfrom(id, &mut tmp, flags)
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
        _ => Err(Errno::ENOTSOCK),
    }
}

pub(super) fn sys_shutdown(
    rt: &mut KernelSyscallRuntime,
    sockfd: i32,
    how: i32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    let kind = match rt.files.lock().fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
        Some(entry) => entry.kind.clone(),
        None => return Err(Errno::EBADF),
    };
    rt.mac_socket(&kind, "shutdown")?;
    match kind {
        FdKind::UnixSock { id } => {
            crate::af_unix::UNIX_SOCKS.lock().shutdown(id, how)?;
            Ok(0)
        }
        FdKind::InetSock { id } => {
            INET_SOCKS.lock().shutdown(id, how).map_err(net_to_errno)?;
            Ok(0)
        }
        FdKind::NetlinkSock { .. } => Ok(0),
        _ => Err(Errno::ENOTSOCK),
    }
}

pub(super) fn sys_getsockname(
    rt: &mut KernelSyscallRuntime,
    sockfd: i32,
    addr: usize,
    addrlen: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if addr == 0 || addrlen == 0 {
        return Err(Errno::EFAULT);
    }
    let kind = match rt.files.lock().fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
        Some(entry) => entry.kind.clone(),
        None => return Err(Errno::EBADF),
    };
    rt.mac_socket(&kind, "getattr")?;
    match kind {
        FdKind::UnixSock { id } => {
            let path = crate::af_unix::UNIX_SOCKS.lock().getsockname(id)?;
            rt.write_sockaddr_un(addr, addrlen, path.as_deref())?;
            Ok(0)
        }
        FdKind::NetlinkSock { id } => {
            let (pid, groups) = NETLINK_SOCKS.lock().getsockname(id).map_err(net_to_errno)?;
            let mut raw = [0u8; 12];
            raw[0..2].copy_from_slice(&(AF_NETLINK as u16).to_ne_bytes());
            raw[4..8].copy_from_slice(&pid.to_ne_bytes());
            raw[8..12].copy_from_slice(&groups.to_ne_bytes());
            let cur_len: u32 = uaccess::read_user_val(addrlen)?;
            let w = (cur_len as usize).min(raw.len());
            uaccess::copy_to_user(addr, &raw[..w])?;
            uaccess::write_user_val(addrlen, raw.len() as u32)?;
            Ok(0)
        }
        FdKind::InetSock { id } => {
            let ia = INET_SOCKS.lock().getsockname(id).map_err(net_to_errno)?;
            rt.write_sockaddr_inet(addr, addrlen, ia)?;
            Ok(0)
        }
        _ => Err(Errno::ENOTSOCK),
    }
}

pub(super) fn sys_getpeername(
    rt: &mut KernelSyscallRuntime,
    sockfd: i32,
    addr: usize,
    addrlen: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if addr == 0 || addrlen == 0 {
        return Err(Errno::EFAULT);
    }
    let kind = match rt.files.lock().fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
        Some(entry) => entry.kind.clone(),
        None => return Err(Errno::EBADF),
    };
    rt.mac_socket(&kind, "getattr")?;
    match kind {
        FdKind::UnixSock { id } => {
            let peer = crate::af_unix::UNIX_SOCKS.lock().getpeername(id)?;
            rt.write_sockaddr_un(addr, addrlen, peer.as_deref())?;
            Ok(0)
        }
        FdKind::InetSock { id } => {
            let ia = INET_SOCKS.lock().getpeername(id).map_err(net_to_errno)?;
            rt.write_sockaddr_inet(addr, addrlen, ia)?;
            Ok(0)
        }
        FdKind::NetlinkSock { .. } => Err(Errno::ENOTCONN),
        _ => Err(Errno::ENOTSOCK),
    }
}

pub(super) fn sys_setsockopt(
    rt: &mut KernelSyscallRuntime,
    sockfd: i32,
    level: i32,
    optname: i32,
    optval: usize,
    optlen: u32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    let kind = match rt.files.lock().fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
        Some(entry) => entry.kind.clone(),
        None => return Err(Errno::EBADF),
    };
    let mut val = [0u8; 32];
    let vlen = (optlen as usize).min(val.len());
    if vlen > 0 && optval != 0 {
        uaccess::copy_from_user(optval, &mut val[..vlen])?;
    }
    rt.mac_socket(&kind, "setopt")?;
    match kind {
        FdKind::UnixSock { id } => {
            crate::af_unix::UNIX_SOCKS.lock().setsockopt(id, level, optname, &val[..vlen])?;
            Ok(0)
        }
        FdKind::NetlinkSock { id } => {
            NETLINK_SOCKS.lock()
                .setsockopt(id, level, optname, &val[..vlen])
                .map_err(net_to_errno)?;
            Ok(0)
        }
        FdKind::InetSock { id } if level == SOL_SOCKET && optname == SO_ATTACH_BPF => {
            rt.set_socket_filter(id, true, &val[..vlen])?;
            Ok(0)
        }
        FdKind::InetSock { id } if level == SOL_SOCKET && optname == SO_DETACH_FILTER => {
            rt.set_socket_filter(id, false, &[])?;
            Ok(0)
        }
        FdKind::InetSock { id } => {
            INET_SOCKS.lock()
                .setsockopt(id, level, optname, &val[..vlen])
                .map_err(net_to_errno)?;
            Ok(0)
        }
        _ => Err(Errno::ENOTSOCK),
    }
}

pub(super) fn sys_getsockopt(
    rt: &mut KernelSyscallRuntime,
    sockfd: i32,
    level: i32,
    optname: i32,
    optval: usize,
    optlen: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if optlen == 0 || optval == 0 {
        return Err(Errno::EFAULT);
    }
    let kind = match rt.files.lock().fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
        Some(entry) => entry.kind.clone(),
        None => return Err(Errno::EBADF),
    };
    rt.mac_socket(&kind, "getopt")?;
    let req_len: u32 = uaccess::read_user_val(optlen)?;
    if level == SOL_SOCKET && optname == SO_PEERSEC {
        return rt.peer_context(&kind, optval, optlen, req_len as usize);
    }
    let mut out = [0u8; 32];
    let cap = (req_len as usize).min(out.len());
    let written = match kind {
        FdKind::InetSock { id } if level == SOL_SOCKET && optname == SO_COOKIE => {
            let cookie = INET_META.lock().get(&id).map_or(0, |m| m.cookie);
            let n = cap.min(8);
            out[..n].copy_from_slice(&cookie.to_ne_bytes()[..n]);
            n
        }
        FdKind::UnixSock { id } => crate::af_unix::UNIX_SOCKS
            .lock()
            .getsockopt(id, level, optname, &mut out[..cap])?,
        FdKind::NetlinkSock { id } => NETLINK_SOCKS
            .lock()
            .getsockopt(id, level, optname, &mut out[..cap])
            .map_err(net_to_errno)?,
        FdKind::InetSock { id } => INET_SOCKS
            .lock()
            .getsockopt(id, level, optname, &mut out[..cap])
            .map_err(net_to_errno)?,
        _ => return Err(Errno::ENOTSOCK),
    };
    uaccess::copy_to_user(optval, &out[..written])?;
    uaccess::write_user_val(optlen, written as u32)?;
    Ok(0)
}

pub(super) fn sys_sendmsg(
    rt: &mut KernelSyscallRuntime,
    sockfd: i32,
    msg: usize,
    flags: i32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if msg == 0 {
        return Err(Errno::EFAULT);
    }
    let kind = match rt.files.lock().fds.get(sockfd as usize).and_then(Option::as_ref) {
        Some(entry) => entry.kind.clone(),
        None => return Err(Errno::EBADF),
    };
    let mut hdr = [0u8; 56];
    uaccess::copy_from_user(msg, &mut hdr)?;
    let msg_name = u64::from_ne_bytes([
        hdr[0], hdr[1], hdr[2], hdr[3], hdr[4], hdr[5], hdr[6], hdr[7],
    ]) as usize;
    let msg_namelen = u32::from_ne_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
    let msg_iov = u64::from_ne_bytes([
        hdr[16], hdr[17], hdr[18], hdr[19], hdr[20], hdr[21], hdr[22], hdr[23],
    ]) as usize;
    let msg_iovlen = u64::from_ne_bytes([
        hdr[24], hdr[25], hdr[26], hdr[27], hdr[28], hdr[29], hdr[30], hdr[31],
    ]) as usize;
    let msg_control = u64::from_ne_bytes([
        hdr[32], hdr[33], hdr[34], hdr[35], hdr[36], hdr[37], hdr[38], hdr[39],
    ]) as usize;
    let msg_controllen = u64::from_ne_bytes([
        hdr[40], hdr[41], hdr[42], hdr[43], hdr[44], hdr[45], hdr[46], hdr[47],
    ]) as usize;
    let mut combined = Vec::new();
    for i in 0..msg_iovlen.min(64) {
        let addr = msg_iov
            .checked_add(i.checked_mul(size_of::<IoVec>()).ok_or(Errno::EFAULT)?)
            .ok_or(Errno::EFAULT)?;
        let vec: IoVec = uaccess::read_user_val(addr)?;
        if vec.iov_len > 0 {
            let start = combined.len();
            let take = vec.iov_len.min(8192usize.saturating_sub(start));
            combined.resize(start + take, 0);
            uaccess::copy_from_user(vec.iov_base, &mut combined[start..])?;
        }
    }
    match kind {
        FdKind::NetlinkSock { id } => rt.mac_netlink_send(id, &combined)?,
        _ => rt.mac_socket(&kind, "write")?,
    }
    match kind {
        FdKind::UnixSock { id } => {
            let mut attached_fds = Vec::new();
            if msg_control != 0 && msg_controllen >= size_of::<CmsgHdr>() {
                if let Err(e) =
                    parse_scm_rights(rt, msg_control, msg_controllen, &mut attached_fds)
                {
                    for fd_kind in attached_fds {
                        rt.drop_fd_kind(fd_kind);
                    }
                    return Err(e);
                }
            }
            let dest = if msg_name != 0 && msg_namelen >= 3 {
                match rt.read_sockaddr_un_path(msg_name, msg_namelen) {
                    Ok(p) => Some(p),
                    Err(e) => {
                        for fd_kind in attached_fds {
                            rt.drop_fd_kind(fd_kind);
                        }
                        return Err(e);
                    }
                }
            } else {
                None
            };
            if let Err(e) = rt.mac_unix_sendto(id, dest.as_deref()) {
                for fd_kind in attached_fds {
                    rt.drop_fd_kind(fd_kind);
                }
                return Err(e);
            }
            let res = crate::af_unix::UNIX_SOCKS.lock().sendto_with_fds(
                id,
                &combined,
                dest.as_deref(),
                flags,
                &mut attached_fds,
            );
            // Drop any duplicated references if enqueue failed.
            for fd_kind in attached_fds {
                rt.drop_fd_kind(fd_kind);
            }
            res
        }
        FdKind::NetlinkSock { id } => NETLINK_SOCKS.lock().send(id, &combined).map_err(net_to_errno),
        FdKind::InetSock { id } => {
            let dest = if msg_name != 0 && msg_namelen > 0 {
                let sa_len = (msg_namelen as usize).min(28);
                let mut raw = [0u8; 28];
                uaccess::copy_from_user(msg_name, &mut raw[..sa_len])?;
                Some(InetAddr::parse_sockaddr(&raw[..sa_len]).map_err(net_to_errno)?)
            } else {
                None
            };
            rt.inet_send(id, &combined, dest, flags)
        }
        _ => Err(Errno::ENOTSOCK),
    }
}

fn parse_scm_rights(
    rt: &mut KernelSyscallRuntime,
    msg_control: usize,
    msg_controllen: usize,
    out_fds: &mut Vec<FdKind>,
) -> Result<(), Errno> {
    if msg_controllen > 4096 {
        return Err(Errno::EINVAL);
    }
    let hdr_sz = size_of::<CmsgHdr>();
    let mut offset = 0usize;
    while offset.checked_add(hdr_sz).is_some_and(|e| e <= msg_controllen) {
        let cmsg_addr = msg_control.checked_add(offset).ok_or(Errno::EFAULT)?;
        let cmsg: CmsgHdr = uaccess::read_user_val(cmsg_addr)?;
        if cmsg.cmsg_len < hdr_sz
            || offset
                .checked_add(cmsg.cmsg_len)
                .is_none_or(|e| e > msg_controllen)
        {
            return Err(Errno::EINVAL);
        }
        if cmsg.cmsg_level == SOL_SOCKET && cmsg.cmsg_type == SCM_RIGHTS {
            let payload_len = cmsg.cmsg_len - hdr_sz;
            if payload_len % size_of::<i32>() != 0 {
                return Err(Errno::EINVAL);
            }
            let fd_count = payload_len / size_of::<i32>();
            if out_fds.len().saturating_add(fd_count) > SCM_MAX_FD {
                return Err(Errno::EINVAL);
            }
            let payload_addr = cmsg_addr.checked_add(hdr_sz).ok_or(Errno::EFAULT)?;
            for k in 0..fd_count {
                let fd_ptr = payload_addr
                    .checked_add(k * size_of::<i32>())
                    .ok_or(Errno::EFAULT)?;
                let fd_num: i32 = uaccess::read_user_val(fd_ptr)?;
                let duped = rt.dup_fd_kind(fd_num)?;
                out_fds.push(duped);
            }
        }
        let step = cmsg_align(cmsg.cmsg_len);
        if step == 0 {
            break;
        }
        offset = match offset.checked_add(step) {
            Some(next) => next,
            None => break,
        };
    }
    Ok(())
}

fn encode_scm_rights(
    rt: &mut KernelSyscallRuntime,
    msg_control: usize,
    msg_controllen: usize,
    rx_fds: Vec<FdKind>,
    cloexec: bool,
    out_flags: &mut i32,
) -> Result<usize, Errno> {
    if rx_fds.is_empty() {
        return Ok(0);
    }
    let hdr_sz = size_of::<CmsgHdr>();
    if msg_control == 0 || msg_controllen < hdr_sz {
        *out_flags |= MSG_CTRUNC;
        for fd_kind in rx_fds {
            rt.drop_fd_kind(fd_kind);
        }
        return Ok(0);
    }
    let max_fit = (msg_controllen - hdr_sz) / size_of::<i32>();
    let deliver_count = rx_fds.len().min(max_fit);
    if deliver_count == 0 {
        *out_flags |= MSG_CTRUNC;
        for fd_kind in rx_fds {
            rt.drop_fd_kind(fd_kind);
        }
        return Ok(0);
    }
    if deliver_count < rx_fds.len() {
        *out_flags |= MSG_CTRUNC;
    }

    let mut installed = Vec::with_capacity(deliver_count);
    let mut iter = rx_fds.into_iter();
    for _ in 0..deliver_count {
        let Some(fd_kind) = iter.next() else {
            break;
        };
        match rt.install_transferred_fd(fd_kind, cloexec) {
            // The receiver needs access to the file it is handed.
            Ok(fd) if rt.mac_fd(fd, &["read"]).is_err() => {
                let taken = rt.files.lock().fds.get_mut(fd as usize).and_then(Option::take);
                if let Some(entry) = taken {
                    rt.drop_fd_kind(entry.kind);
                }
                *out_flags |= MSG_CTRUNC;
            }
            Ok(fd) => installed.push(fd),
            Err(_) => {
                *out_flags |= MSG_CTRUNC;
                break;
            }
        }
    }
    for leftover in iter {
        rt.drop_fd_kind(leftover);
    }
    if installed.is_empty() {
        return Ok(0);
    }

    let payload_len = installed.len() * size_of::<i32>();
    let cmsg_len = hdr_sz + payload_len;
    let aligned_len = cmsg_align(cmsg_len).min(msg_controllen);
    let mut buf = alloc::vec![0u8; aligned_len];
    let cmsg_hdr = CmsgHdr {
        cmsg_len,
        cmsg_level: SOL_SOCKET,
        cmsg_type: SCM_RIGHTS,
    };
    buf[0..8].copy_from_slice(&cmsg_hdr.cmsg_len.to_ne_bytes());
    buf[8..12].copy_from_slice(&cmsg_hdr.cmsg_level.to_ne_bytes());
    buf[12..16].copy_from_slice(&cmsg_hdr.cmsg_type.to_ne_bytes());
    for (idx, fd) in installed.iter().enumerate() {
        let off = hdr_sz + idx * size_of::<i32>();
        buf[off..off + 4].copy_from_slice(&fd.to_ne_bytes());
    }
    if let Err(e) = uaccess::copy_to_user(msg_control, &buf) {
        for fd in installed {
            let taken = rt.files.lock().fds.get_mut(fd as usize).and_then(Option::take);
            if let Some(entry) = taken {
                rt.drop_fd_kind(entry.kind);
            }
        }
        return Err(e);
    }
    Ok(aligned_len)
}

pub(super) fn sys_recvmsg(
    rt: &mut KernelSyscallRuntime,
    sockfd: i32,
    msg: usize,
    flags: i32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if msg == 0 {
        return Err(Errno::EFAULT);
    }
    let kind = match rt.files.lock().fds.get(sockfd as usize).and_then(Option::as_ref) {
        Some(entry) => entry.kind.clone(),
        None => return Err(Errno::EBADF),
    };
    let mut hdr = [0u8; 56];
    uaccess::copy_from_user(msg, &mut hdr)?;
    let msg_name = u64::from_ne_bytes([
        hdr[0], hdr[1], hdr[2], hdr[3], hdr[4], hdr[5], hdr[6], hdr[7],
    ]) as usize;
    let mut msg_namelen = u32::from_ne_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
    let msg_iov = u64::from_ne_bytes([
        hdr[16], hdr[17], hdr[18], hdr[19], hdr[20], hdr[21], hdr[22], hdr[23],
    ]) as usize;
    let msg_iovlen = u64::from_ne_bytes([
        hdr[24], hdr[25], hdr[26], hdr[27], hdr[28], hdr[29], hdr[30], hdr[31],
    ]) as usize;
    let msg_control = u64::from_ne_bytes([
        hdr[32], hdr[33], hdr[34], hdr[35], hdr[36], hdr[37], hdr[38], hdr[39],
    ]) as usize;
    let msg_controllen = u64::from_ne_bytes([
        hdr[40], hdr[41], hdr[42], hdr[43], hdr[44], hdr[45], hdr[46], hdr[47],
    ]) as usize;
    let (iov_base, iov_len) = if msg_iovlen == 0 {
        if !matches!(kind, FdKind::UnixSock { .. }) {
            hdr[40..52].fill(0);
            uaccess::copy_to_user(msg, &hdr)?;
            return Ok(0);
        }
        (0usize, 0usize)
    } else {
        let vec: IoVec = uaccess::read_user_val(msg_iov)?;
        if vec.iov_base == 0 && vec.iov_len > 0 {
            return Err(Errno::EFAULT);
        }
        (vec.iov_base, vec.iov_len)
    };
    rt.mac_socket(&kind, "read")?;
    let mut out_flags: i32 = 0;
    let mut written_controllen: usize = 0;
    let n = match kind {
        FdKind::UnixSock { id } => {
            let mut tmp = alloc::vec![0u8; iov_len.min(8192)];
            let (n, peer, rx_fds) = crate::af_unix::UNIX_SOCKS.lock().recvfrom_with_fds(id, &mut tmp, flags)?;
            let copy_n = n.min(tmp.len());
            if copy_n > 0 {
                if let Err(e) = uaccess::copy_to_user(iov_base, &tmp[..copy_n]) {
                    for fd_kind in rx_fds {
                        rt.drop_fd_kind(fd_kind);
                    }
                    return Err(e);
                }
            }
            if !rx_fds.is_empty() {
                let cloexec = (flags & MSG_CMSG_CLOEXEC) != 0;
                written_controllen = encode_scm_rights(
                    rt,
                    msg_control,
                    msg_controllen,
                    rx_fds,
                    cloexec,
                    &mut out_flags,
                )?;
            }
            if msg_name != 0 {
                let mut raw = [0u8; 110];
                raw[0..2].copy_from_slice(&(AF_UNIX as u16).to_ne_bytes());
                let total = if let Some(p) = peer.as_deref() {
                    let plen = p.len().min(MAX_UNIX_PATH);
                    raw[2..2 + plen].copy_from_slice(&p[..plen]);
                    if !p.is_empty() && p[0] != 0 && plen < MAX_UNIX_PATH {
                        2 + plen + 1
                    } else {
                        2 + plen
                    }
                } else {
                    2
                };
                let w = (msg_namelen as usize).min(total);
                uaccess::copy_to_user(msg_name, &raw[..w])?;
                msg_namelen = total as u32;
            }
            n
        }
        FdKind::NetlinkSock { id } => {
            let mut tmp = alloc::vec![0u8; iov_len.min(8192)];
            let (n, pid, groups) = NETLINK_SOCKS
                .lock()
                .recv(id, &mut tmp, flags)
                .map_err(net_to_errno)?;
            let copy_n = n.min(tmp.len());
            if copy_n > 0 {
                uaccess::copy_to_user(iov_base, &tmp[..copy_n])?;
            }
            if n > iov_len {
                out_flags |= 0x20; // MSG_TRUNC
            }
            if msg_name != 0 {
                let mut raw = [0u8; 12];
                raw[0..2].copy_from_slice(&(AF_NETLINK as u16).to_ne_bytes());
                raw[4..8].copy_from_slice(&pid.to_ne_bytes());
                raw[8..12].copy_from_slice(&groups.to_ne_bytes());
                let w = (msg_namelen as usize).min(raw.len());
                uaccess::copy_to_user(msg_name, &raw[..w])?;
                msg_namelen = raw.len() as u32;
            }
            n
        }
        FdKind::InetSock { id } => {
            let mut tmp = alloc::vec![0u8; iov_len.min(8192)];
            let (n, peer) = INET_SOCKS
                .lock()
                .recvfrom(id, &mut tmp, flags)
                .map_err(net_to_errno)?;
            let copy_n = n.min(tmp.len());
            if copy_n > 0 {
                uaccess::copy_to_user(iov_base, &tmp[..copy_n])?;
            }
            if msg_name != 0 {
                if let Some(ia) = peer {
                    let mut raw = [0u8; 28];
                    let total = ia.write_sockaddr(&mut raw);
                    let w = (msg_namelen as usize).min(total);
                    uaccess::copy_to_user(msg_name, &raw[..w])?;
                    msg_namelen = total as u32;
                }
            }
            n
        }
        _ => return Err(Errno::ENOTSOCK),
    };
    hdr[8..12].copy_from_slice(&msg_namelen.to_ne_bytes());
    hdr[40..48].copy_from_slice(&(written_controllen as u64).to_ne_bytes());
    hdr[48..52].copy_from_slice(&out_flags.to_ne_bytes());
    uaccess::copy_to_user(msg, &hdr)?;
    Ok(n)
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
        let meta = INET_META.lock();
        INET_SOCKS.lock()
            .sendto_filtered(id, data, dest, flags, &mut |to, bytes| {
                deliver_len(meta.get(&to), bytes)
            })
            .map_err(net_to_errno)
    }

    pub(super) fn write_sockaddr_un(
        &self,
        addr: usize,
        addrlen: usize,
        path: Option<&[u8]>,
    ) -> Result<(), Errno> {
        let cur_len: u32 = uaccess::read_user_val(addrlen)?;
        let mut raw = [0u8; 110];
        raw[0..2].copy_from_slice(&(AF_UNIX as u16).to_ne_bytes());
        let total = if let Some(p) = path {
            let n = p.len().min(MAX_UNIX_PATH);
            raw[2..2 + n].copy_from_slice(&p[..n]);
            if !p.is_empty() && p[0] != 0 && n < MAX_UNIX_PATH {
                2 + n + 1
            } else {
                2 + n
            }
        } else {
            2
        };
        let copy_n = (cur_len as usize).min(total);
        uaccess::copy_to_user(addr, &raw[..copy_n])?;
        uaccess::write_user_val(addrlen, total as u32)?;
        Ok(())
    }

    pub(super) fn write_sockaddr_inet(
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

    pub(super) fn socket_ioctl(&mut self, cmd: u32, arg: usize) -> Result<usize, Errno> {
        if cmd == SIOCGIFCONF {
            if arg == 0 {
                return Err(Errno::EFAULT);
            }
            let mut ifc = [0u8; 16];
            uaccess::copy_from_user(arg, &mut ifc)?;
            let buf_len = i32::from_ne_bytes([ifc[0], ifc[1], ifc[2], ifc[3]]);
            let buf_ptr = u64::from_ne_bytes([
                ifc[8], ifc[9], ifc[10], ifc[11], ifc[12], ifc[13], ifc[14], ifc[15],
            ]) as usize;
            if buf_ptr == 0 || buf_len < 40 {
                ifc[0..4].copy_from_slice(&40i32.to_ne_bytes());
                uaccess::copy_to_user(arg, &ifc)?;
                return Ok(0);
            }
            let mut ifreq = [0u8; 40];
            loopback::fill_ifreq_lo_addr(&mut ifreq).map_err(net_to_errno)?;
            uaccess::copy_to_user(buf_ptr, &ifreq)?;
            ifc[0..4].copy_from_slice(&40i32.to_ne_bytes());
            uaccess::copy_to_user(arg, &ifc)?;
            return Ok(0);
        }
        if arg == 0 {
            return Err(Errno::EFAULT);
        }
        let mut ifreq = [0u8; 40];
        uaccess::copy_from_user(arg, &mut ifreq)?;
        loopback::handle_ifreq_ioctl(cmd, &mut ifreq).map_err(net_to_errno)?;
        uaccess::copy_to_user(arg, &ifreq)?;
        Ok(0)
    }

    pub(super) fn read_sockaddr_un_path(
        &self,
        addr: usize,
        addrlen: u32,
    ) -> Result<Vec<u8>, Errno> {
        if addr == 0 || (addrlen as usize) < 3 {
            return Err(Errno::EINVAL);
        }
        let max_path = ((addrlen as usize) - 2).min(MAX_UNIX_PATH);
        let family: u16 = uaccess::read_user_val(addr)?;
        if i32::from(family) != AF_UNIX {
            return Err(Errno::EAFNOSUPPORT);
        }
        let path_addr = addr.checked_add(2).ok_or(Errno::EFAULT)?;
        let mut raw = alloc::vec![0u8; max_path];
        uaccess::copy_from_user(path_addr, &mut raw)?;
        if raw[0] == 0 {
            // Abstract namespace socket.
            Ok(raw)
        } else {
            let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            if end == 0 {
                return Err(Errno::EINVAL);
            }
            raw.truncate(end);
            Ok(raw)
        }
    }
}

impl KernelSyscallRuntime {
    /// `unix_dgram_socket { sendto }` toward the receiving socket.
    fn mac_unix_sendto(&mut self, id: usize, dest: Option<&[u8]>) -> Result<(), Errno> {
        if !self.mac_active() {
            return Ok(());
        }
        let source = self.object_security((UNIX_OBJECT, id));
        if source.class != "unix_dgram_socket" {
            return Ok(());
        }
        let slot = match dest {
            Some(path) => crate::af_unix::UNIX_SOCKS.lock().find_bound(path),
            None => crate::af_unix::UNIX_SOCKS.lock().peer_slot(id),
        };
        let Some(slot) = slot else { return Ok(()) };
        let target = self.object_security((UNIX_OBJECT, slot));
        self.mac_allow(target.sid, source.class, &["sendto"])
    }

    /// `SO_PEERSEC`: the context of the connected peer, NUL included.
    fn peer_context(
        &mut self,
        kind: &FdKind,
        optval: usize,
        optlen: usize,
        capacity: usize,
    ) -> Result<usize, Errno> {
        let FdKind::UnixSock { id } = *kind else {
            return Err(Errno::EOPNOTSUPP);
        };
        if !self.mac_active() || crate::af_unix::UNIX_SOCKS.lock().peer_slot(id).is_none() {
            return Err(Errno::EOPNOTSUPP);
        }
        let peer = self.object_security((UNIX_OBJECT, id)).peer;
        let context = crate::selinux_hooks::SELINUX.lock()
            .sid_to_context(peer)
            .map_err(super::selinuxfs::selinux_to_errno)?;
        uaccess::write_user_val(optlen, context.len() as u32)?;
        if context.len() > capacity {
            return Err(Errno::ERANGE);
        }
        uaccess::copy_to_user(optval, &context)?;
        Ok(0)
    }
}
