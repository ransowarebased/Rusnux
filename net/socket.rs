use super::file::FdKind;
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
    match domain {
        AF_UNIX => {
            let id = rt.unix_socks.create_with_type(sock_type)?;
            if nonblock {
                let _ = rt.unix_socks.set_nonblock(id, true);
            }
            match rt.alloc_fd_from(0, FdKind::UnixSock { id }, fd_flags, status_flags) {
                Ok(fd) => Ok(fd as usize),
                Err(e) => {
                    rt.unix_socks.close(id);
                    Err(e)
                }
            }
        }
        AF_NETLINK => {
            let id = rt
                .netlink_socks
                .create(sock_type, protocol as u32)
                .map_err(net_to_errno)?;
            if nonblock {
                let _ = rt.netlink_socks.set_nonblock(id, true);
            }
            match rt.alloc_fd_from(0, FdKind::NetlinkSock { id }, fd_flags, status_flags) {
                Ok(fd) => Ok(fd as usize),
                Err(e) => {
                    rt.netlink_socks.close(id);
                    Err(e)
                }
            }
        }
        AF_INET | AF_INET6 => {
            let id = rt
                .inet_socks
                .create(domain as u16, sock_type, protocol)
                .map_err(net_to_errno)?;
            if nonblock {
                let _ = rt.inet_socks.set_nonblock(id, true);
            }
            match rt.alloc_fd_from(0, FdKind::InetSock { id }, fd_flags, status_flags) {
                Ok(fd) => Ok(fd as usize),
                Err(e) => {
                    rt.inet_socks.close(id);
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
    let (a, b) = rt.unix_socks.create_pair_with_type(sock_type)?;
    if nonblock {
        let _ = rt.unix_socks.set_nonblock(a, true);
        let _ = rt.unix_socks.set_nonblock(b, true);
    }
    let fd0 = match rt.alloc_fd_from(0, FdKind::UnixSock { id: a }, fd_flags, status_flags) {
        Ok(fd) => fd,
        Err(e) => {
            rt.unix_socks.close(a);
            rt.unix_socks.close(b);
            return Err(e);
        }
    };
    let fd1 = match rt.alloc_fd_from(0, FdKind::UnixSock { id: b }, fd_flags, status_flags) {
        Ok(fd) => fd,
        Err(e) => {
            rt.fds[fd0 as usize] = None;
            rt.unix_socks.close(a);
            rt.unix_socks.close(b);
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
    let kind = match rt.fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
        Some(entry) => entry.kind.clone(),
        None => return Err(Errno::EBADF),
    };
    match kind {
        FdKind::UnixSock { id } => {
            let path = rt.read_sockaddr_un_path(addr, addrlen)?;
            rt.unix_socks.bind(id, &path)?;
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
            rt.netlink_socks
                .bind(id, effective_pid, groups)
                .map_err(net_to_errno)?;
            Ok(0)
        }
        FdKind::InetSock { id } => {
            let sa_len = (addrlen as usize).min(28);
            let mut raw = [0u8; 28];
            uaccess::copy_from_user(addr, &mut raw[..sa_len])?;
            let ia = InetAddr::parse_sockaddr(&raw[..sa_len]).map_err(net_to_errno)?;
            rt.inet_socks.bind(id, ia).map_err(net_to_errno)?;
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
    let kind = match rt.fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
        Some(entry) => entry.kind.clone(),
        None => return Err(Errno::EBADF),
    };
    match kind {
        FdKind::UnixSock { id } => {
            rt.unix_socks.listen(id, backlog)?;
            Ok(0)
        }
        FdKind::InetSock { id } => {
            rt.inet_socks.listen(id, backlog).map_err(net_to_errno)?;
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
    let kind = match rt.fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
        Some(entry) => entry.kind.clone(),
        None => return Err(Errno::EBADF),
    };
    match kind {
        FdKind::UnixSock { id } => {
            let path = rt.read_sockaddr_un_path(addr, addrlen)?;
            rt.unix_socks.connect(id, &path)?;
            Ok(0)
        }
        FdKind::NetlinkSock { .. } => Ok(0),
        FdKind::InetSock { id } => {
            let sa_len = (addrlen as usize).min(28);
            let mut raw = [0u8; 28];
            uaccess::copy_from_user(addr, &mut raw[..sa_len])?;
            let ia = InetAddr::parse_sockaddr(&raw[..sa_len]).map_err(net_to_errno)?;
            rt.inet_socks.connect(id, ia).map_err(net_to_errno)?;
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
    let kind = match rt.fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
        Some(entry) => entry.kind.clone(),
        None => return Err(Errno::EBADF),
    };
    let fd_flags = if (flags & SOCK_CLOEXEC) != 0 {
        FD_CLOEXEC
    } else {
        0
    };
    let status_flags = flags & SOCK_NONBLOCK;
    match kind {
        FdKind::UnixSock { id } => {
            let (conn_id, peer) = rt.unix_socks.accept_with_peer(id)?;
            if status_flags != 0 {
                let _ = rt.unix_socks.set_nonblock(conn_id, true);
            }
            if addr != 0 && addrlen != 0 {
                let _ = rt.write_sockaddr_un(addr, addrlen, peer.as_deref());
            }
            match rt.alloc_fd_from(0, FdKind::UnixSock { id: conn_id }, fd_flags, status_flags) {
                Ok(fd) => Ok(fd as usize),
                Err(e) => {
                    rt.unix_socks.close(conn_id);
                    Err(e)
                }
            }
        }
        FdKind::InetSock { id } => {
            let (conn_id, peer) = rt.inet_socks.accept_with_peer(id).map_err(net_to_errno)?;
            if status_flags != 0 {
                let _ = rt.inet_socks.set_nonblock(conn_id, true);
            }
            if addr != 0 && addrlen != 0 {
                if let Some(ia) = peer {
                    let _ = rt.write_sockaddr_inet(addr, addrlen, ia);
                }
            }
            match rt.alloc_fd_from(0, FdKind::InetSock { id: conn_id }, fd_flags, status_flags) {
                Ok(fd) => Ok(fd as usize),
                Err(e) => {
                    rt.inet_socks.close(conn_id);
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
    let kind = match rt.fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
        Some(entry) => entry.kind.clone(),
        None => return Err(Errno::EBADF),
    };
    match kind {
        FdKind::UnixSock { id } => {
            let dest = if dest_addr != 0 && addrlen >= 3 {
                Some(rt.read_sockaddr_un_path(dest_addr, addrlen)?)
            } else {
                None
            };
            if len == 0 {
                return rt.unix_socks.sendto(id, &[], dest.as_deref(), flags);
            }
            uaccess::validate_user_range(buf, len, false)?;
            let mut data = alloc::vec![0u8; len.min(4096)];
            if len <= 4096 {
                uaccess::copy_from_user(buf, &mut data)?;
                return rt.unix_socks.sendto(id, &data, dest.as_deref(), flags);
            }
            let mut total = 0usize;
            while total < len {
                let take = (len - total).min(data.len());
                uaccess::copy_from_user(buf + total, &mut data[..take])?;
                match rt
                    .unix_socks
                    .sendto(id, &data[..take], dest.as_deref(), flags)
                {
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
            rt.netlink_socks.send(id, &data).map_err(net_to_errno)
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
            rt.inet_socks
                .sendto(id, &data, dest, flags)
                .map_err(net_to_errno)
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
    let kind = match rt.fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
        Some(entry) => entry.kind.clone(),
        None => return Err(Errno::EBADF),
    };
    match kind {
        FdKind::UnixSock { id } => {
            if len == 0 {
                let (n, peer) = rt.unix_socks.recvfrom(id, &mut [], flags)?;
                if src_addr != 0 && addrlen != 0 {
                    let _ = rt.write_sockaddr_un(src_addr, addrlen, peer.as_deref());
                }
                return Ok(n);
            }
            uaccess::validate_user_range(buf, len, true)?;
            let mut tmp = alloc::vec![0u8; len.min(4096)];
            let (n, peer) = rt.unix_socks.recvfrom(id, &mut tmp, flags)?;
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
            let (n, pid, groups) = rt
                .netlink_socks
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
            let (n, peer) = rt
                .inet_socks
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
    let kind = match rt.fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
        Some(entry) => entry.kind.clone(),
        None => return Err(Errno::EBADF),
    };
    match kind {
        FdKind::UnixSock { id } => {
            rt.unix_socks.shutdown(id, how)?;
            Ok(0)
        }
        FdKind::InetSock { id } => {
            rt.inet_socks.shutdown(id, how).map_err(net_to_errno)?;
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
    let kind = match rt.fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
        Some(entry) => entry.kind.clone(),
        None => return Err(Errno::EBADF),
    };
    match kind {
        FdKind::UnixSock { id } => {
            let path = rt.unix_socks.getsockname(id)?;
            rt.write_sockaddr_un(addr, addrlen, path.as_deref())?;
            Ok(0)
        }
        FdKind::NetlinkSock { id } => {
            let (pid, groups) = rt.netlink_socks.getsockname(id).map_err(net_to_errno)?;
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
            let ia = rt.inet_socks.getsockname(id).map_err(net_to_errno)?;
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
    let kind = match rt.fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
        Some(entry) => entry.kind.clone(),
        None => return Err(Errno::EBADF),
    };
    match kind {
        FdKind::UnixSock { id } => {
            let peer = rt.unix_socks.getpeername(id)?;
            rt.write_sockaddr_un(addr, addrlen, peer.as_deref())?;
            Ok(0)
        }
        FdKind::InetSock { id } => {
            let ia = rt.inet_socks.getpeername(id).map_err(net_to_errno)?;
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
    let kind = match rt.fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
        Some(entry) => entry.kind.clone(),
        None => return Err(Errno::EBADF),
    };
    let mut val = [0u8; 32];
    let vlen = (optlen as usize).min(val.len());
    if vlen > 0 && optval != 0 {
        uaccess::copy_from_user(optval, &mut val[..vlen])?;
    }
    match kind {
        FdKind::UnixSock { id } => {
            rt.unix_socks.setsockopt(id, level, optname, &val[..vlen])?;
            Ok(0)
        }
        FdKind::NetlinkSock { id } => {
            rt.netlink_socks
                .setsockopt(id, level, optname, &val[..vlen])
                .map_err(net_to_errno)?;
            Ok(0)
        }
        FdKind::InetSock { id } => {
            rt.inet_socks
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
    let kind = match rt.fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
        Some(entry) => entry.kind.clone(),
        None => return Err(Errno::EBADF),
    };
    let req_len: u32 = uaccess::read_user_val(optlen)?;
    let mut out = [0u8; 32];
    let cap = (req_len as usize).min(out.len());
    let written = match kind {
        FdKind::UnixSock { id } => rt
            .unix_socks
            .getsockopt(id, level, optname, &mut out[..cap])?,
        FdKind::NetlinkSock { id } => rt
            .netlink_socks
            .getsockopt(id, level, optname, &mut out[..cap])
            .map_err(net_to_errno)?,
        FdKind::InetSock { id } => rt
            .inet_socks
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
    let kind = match rt.fds.get(sockfd as usize).and_then(Option::as_ref) {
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
        FdKind::UnixSock { id } => {
            let dest = if msg_name != 0 && msg_namelen >= 3 {
                Some(rt.read_sockaddr_un_path(msg_name, msg_namelen)?)
            } else {
                None
            };
            rt.unix_socks.sendto(id, &combined, dest.as_deref(), flags)
        }
        FdKind::NetlinkSock { id } => rt.netlink_socks.send(id, &combined).map_err(net_to_errno),
        FdKind::InetSock { id } => {
            let dest = if msg_name != 0 && msg_namelen > 0 {
                let sa_len = (msg_namelen as usize).min(28);
                let mut raw = [0u8; 28];
                uaccess::copy_from_user(msg_name, &mut raw[..sa_len])?;
                Some(InetAddr::parse_sockaddr(&raw[..sa_len]).map_err(net_to_errno)?)
            } else {
                None
            };
            rt.inet_socks
                .sendto(id, &combined, dest, flags)
                .map_err(net_to_errno)
        }
        _ => Err(Errno::ENOTSOCK),
    }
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
    let kind = match rt.fds.get(sockfd as usize).and_then(Option::as_ref) {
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
    if msg_iovlen == 0 {
        hdr[40..52].fill(0);
        uaccess::copy_to_user(msg, &hdr)?;
        return Ok(0);
    }
    let vec: IoVec = uaccess::read_user_val(msg_iov)?;
    if vec.iov_base == 0 && vec.iov_len > 0 {
        return Err(Errno::EFAULT);
    }
    let mut out_flags: i32 = 0;
    let n = match kind {
        FdKind::UnixSock { id } => {
            let mut tmp = alloc::vec![0u8; vec.iov_len.min(8192)];
            let (n, peer) = rt.unix_socks.recvfrom(id, &mut tmp, flags)?;
            let copy_n = n.min(tmp.len());
            if copy_n > 0 {
                uaccess::copy_to_user(vec.iov_base, &tmp[..copy_n])?;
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
            let mut tmp = alloc::vec![0u8; vec.iov_len.min(8192)];
            let (n, pid, groups) = rt
                .netlink_socks
                .recv(id, &mut tmp, flags)
                .map_err(net_to_errno)?;
            let copy_n = n.min(tmp.len());
            if copy_n > 0 {
                uaccess::copy_to_user(vec.iov_base, &tmp[..copy_n])?;
            }
            if n > vec.iov_len {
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
            let mut tmp = alloc::vec![0u8; vec.iov_len.min(8192)];
            let (n, peer) = rt
                .inet_socks
                .recvfrom(id, &mut tmp, flags)
                .map_err(net_to_errno)?;
            let copy_n = n.min(tmp.len());
            if copy_n > 0 {
                uaccess::copy_to_user(vec.iov_base, &tmp[..copy_n])?;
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
    hdr[40..48].fill(0); // msg_controllen = 0
    hdr[48..52].copy_from_slice(&out_flags.to_ne_bytes());
    uaccess::copy_to_user(msg, &hdr)?;
    Ok(n)
}

impl KernelSyscallRuntime {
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
