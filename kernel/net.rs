//! Kernel runtime adapter for `rusnux-net`'s socket layer (`socket`, `af_unix`,
//! `af_netlink`, `af_inet`, `scm`).

use crate::bpf_syscall::deliver_len;
use crate::file_table::{File, FileRef};
use crate::selinux_hooks::ObjectSecurity;
use crate::{uaccess, KernelSyscallRuntime};
use alloc::sync::Arc;
use alloc::vec::Vec;
use rusnux_lib::global::Global;
use rusnux_linux_compat::errno::Errno;
use rusnux_net::af_unix::UnixSocketTable;
use rusnux_net::inet::InetAddr;
use rusnux_net::socket::{self as raw, net_to_errno, NetHost, SocketLabel};

pub(crate) use raw::{INET_SOCKS, NETLINK_SOCKS};

/// Global `AF_UNIX` socket table. Drop the guard before dropping drained FDs.
pub(crate) static UNIX_SOCKS: Global<UnixSocketTable<FileRef>> = Global::new(UnixSocketTable::new);

impl NetHost for KernelSyscallRuntime {
    fn pid(&self) -> u64 {
        self.pid
    }

    fn unix_socks(&self) -> &'static Global<UnixSocketTable<FileRef>> {
        &UNIX_SOCKS
    }

    fn fd_install(&mut self, file: Arc<File>, fd_flags: i32) -> Result<i32, Errno> {
        KernelSyscallRuntime::fd_install(self, file, fd_flags)
    }

    fn fget(&self, fd: i32) -> Result<Arc<File>, Errno> {
        KernelSyscallRuntime::fget(self, fd)
    }

    fn fput(&mut self, file: Arc<File>) {
        KernelSyscallRuntime::fput(self, file);
    }

    fn close_fd(&mut self, fd: i32) -> Result<(), Errno> {
        KernelSyscallRuntime::close_fd(self, fd).map(|_| ())
    }

    fn with_file<R>(
        &mut self,
        fd: i32,
        f: impl FnOnce(&mut Self, &Arc<File>) -> Result<R, Errno>,
    ) -> Result<R, Errno> {
        KernelSyscallRuntime::with_file(self, fd, f)
    }

    fn validate_user_range(&self, addr: usize, len: usize, write: bool) -> Result<(), Errno> {
        uaccess::validate_user_range(addr, len, write)
    }

    fn copy_from_user(&self, src: usize, dst: &mut [u8]) -> Result<(), Errno> {
        uaccess::copy_from_user(src, dst)
    }

    fn copy_to_user(&self, dst: usize, src: &[u8]) -> Result<(), Errno> {
        uaccess::copy_to_user(dst, src)
    }

    fn read_to_user(
        &mut self,
        buf: usize,
        count: usize,
        mut fill: impl FnMut(&mut Self, &mut [u8]) -> Result<usize, Errno>,
    ) -> Result<usize, Errno> {
        crate::read_write::read_to_user(buf, count, false, |chunk| fill(self, chunk))
    }

    fn write_from_user(
        &mut self,
        buf: usize,
        count: usize,
        mut sink: impl FnMut(&mut Self, &[u8]) -> Result<usize, Errno>,
    ) -> Result<usize, Errno> {
        crate::read_write::write_from_user(buf, count, |chunk| sink(self, chunk))
    }

    fn mac_active(&self) -> bool {
        KernelSyscallRuntime::mac_active(self)
    }

    fn mac_allow(&mut self, target: u32, class: &str, perms: &[&str]) -> Result<(), Errno> {
        KernelSyscallRuntime::mac_allow(self, target, class, perms)
    }

    fn mac_fd(&mut self, fd: i32, perms: &[&str]) -> Result<(), Errno> {
        KernelSyscallRuntime::mac_fd(self, fd, perms)
    }

    fn get_object_label(&self, key: (u8, usize)) -> SocketLabel {
        let obj = self.object_security(key);
        SocketLabel {
            sid: obj.sid,
            class: obj.class,
            peer: obj.peer,
        }
    }

    fn set_object_label(&self, key: (u8, usize), label: SocketLabel) {
        crate::selinux_hooks::OBJECT_LABELS.lock().insert(
            key,
            ObjectSecurity {
                sid: label.sid,
                class: label.class,
                peer: label.peer,
            },
        );
    }

    fn mac_socket_create(
        &mut self,
        domain: i32,
        kind: i32,
        protocol: i32,
    ) -> Result<SocketLabel, Errno> {
        let obj = KernelSyscallRuntime::mac_socket_create(self, domain, kind, protocol)?;
        Ok(SocketLabel {
            sid: obj.sid,
            class: obj.class,
            peer: obj.peer,
        })
    }

    fn mac_socket(&mut self, key: (u8, usize), perm: &str) -> Result<(), Errno> {
        KernelSyscallRuntime::mac_socket(self, key, perm)
    }

    fn mac_netlink_send(&mut self, id: usize, data: &[u8]) -> Result<(), Errno> {
        KernelSyscallRuntime::mac_netlink_send(self, id, data)
    }

    fn sid_to_context(&self, sid: u32) -> Result<Vec<u8>, Errno> {
        crate::selinux_hooks::SELINUX
            .lock()
            .sid_to_context(sid)
            .map_err(crate::selinuxfs::selinux_to_errno)
    }

    fn bpf_sock_create(&mut self, domain: i32, sock_type: i32, protocol: i32) -> Result<(), Errno> {
        KernelSyscallRuntime::bpf_sock_create(self, domain, sock_type, protocol)
    }

    fn init_inet_meta(&mut self, id: usize) {
        let cookie = crate::entry::syscall_count();
        KernelSyscallRuntime::init_inet_meta(self, id, cookie);
    }

    fn release_inet_meta(&mut self, id: usize) {
        KernelSyscallRuntime::release_inet_meta(self, id);
    }

    fn inet_send(
        &mut self,
        id: usize,
        data: &[u8],
        dest: Option<InetAddr>,
        flags: i32,
    ) -> Result<usize, Errno> {
        self.bpf_egress(id, data)?;
        let meta = &crate::bpf_syscall::INET_META.lock();
        INET_SOCKS
            .lock()
            .sendto_filtered(id, data, dest, flags, &mut |to, bytes| {
                deliver_len(meta.get(&to), bytes)
            })
            .map_err(net_to_errno)
    }

    fn set_socket_filter(&mut self, id: usize, attach: bool, value: &[u8]) -> Result<(), Errno> {
        KernelSyscallRuntime::set_socket_filter(self, id, attach, value)
    }

    fn socket_cookie(&self, id: usize) -> u64 {
        crate::bpf_syscall::INET_META
            .lock()
            .get(&id)
            .map_or(0, |m| m.cookie)
    }
}

pub(super) fn sys_accept4(
    rt: &mut KernelSyscallRuntime,
    sockfd: i32,
    addr: usize,
    addrlen: usize,
    flags: i32,
) -> Result<usize, Errno> {
    raw::sys_accept4(rt, sockfd, addr, addrlen, flags)
}
pub(super) fn sys_bind(
    rt: &mut KernelSyscallRuntime,
    sockfd: i32,
    addr: usize,
    addrlen: u32,
) -> Result<usize, Errno> {
    raw::sys_bind(rt, sockfd, addr, addrlen)
}
pub(super) fn sys_connect(
    rt: &mut KernelSyscallRuntime,
    sockfd: i32,
    addr: usize,
    addrlen: u32,
) -> Result<usize, Errno> {
    raw::sys_connect(rt, sockfd, addr, addrlen)
}
pub(super) fn sys_getpeername(
    rt: &mut KernelSyscallRuntime,
    sockfd: i32,
    addr: usize,
    addrlen: usize,
) -> Result<usize, Errno> {
    raw::sys_getpeername(rt, sockfd, addr, addrlen)
}
pub(super) fn sys_getsockname(
    rt: &mut KernelSyscallRuntime,
    sockfd: i32,
    addr: usize,
    addrlen: usize,
) -> Result<usize, Errno> {
    raw::sys_getsockname(rt, sockfd, addr, addrlen)
}
pub(super) fn sys_getsockopt(
    rt: &mut KernelSyscallRuntime,
    sockfd: i32,
    level: i32,
    optname: i32,
    optval: usize,
    optlen: usize,
) -> Result<usize, Errno> {
    raw::sys_getsockopt(rt, sockfd, level, optname, optval, optlen)
}
pub(super) fn sys_listen(
    rt: &mut KernelSyscallRuntime,
    sockfd: i32,
    backlog: i32,
) -> Result<usize, Errno> {
    raw::sys_listen(rt, sockfd, backlog)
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
    raw::sys_recvfrom(rt, sockfd, buf, len, flags, src_addr, addrlen)
}
pub(super) fn sys_recvmsg(
    rt: &mut KernelSyscallRuntime,
    sockfd: i32,
    msg: usize,
    flags: i32,
) -> Result<usize, Errno> {
    raw::sys_recvmsg(rt, sockfd, msg, flags)
}
pub(super) fn sys_sendmsg(
    rt: &mut KernelSyscallRuntime,
    sockfd: i32,
    msg: usize,
    flags: i32,
) -> Result<usize, Errno> {
    raw::sys_sendmsg(rt, sockfd, msg, flags)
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
    raw::sys_sendto(rt, sockfd, buf, len, flags, dest_addr, addrlen)
}
pub(super) fn sys_setsockopt(
    rt: &mut KernelSyscallRuntime,
    sockfd: i32,
    level: i32,
    optname: i32,
    optval: usize,
    optlen: u32,
) -> Result<usize, Errno> {
    raw::sys_setsockopt(rt, sockfd, level, optname, optval, optlen)
}
pub(super) fn sys_shutdown(
    rt: &mut KernelSyscallRuntime,
    sockfd: i32,
    how: i32,
) -> Result<usize, Errno> {
    raw::sys_shutdown(rt, sockfd, how)
}
pub(super) fn sys_socket(
    rt: &mut KernelSyscallRuntime,
    domain: i32,
    ty: i32,
    protocol: i32,
) -> Result<usize, Errno> {
    raw::sys_socket(rt, domain, ty, protocol)
}
pub(super) fn sys_socketpair(
    rt: &mut KernelSyscallRuntime,
    domain: i32,
    ty: i32,
    protocol: i32,
    sv: usize,
) -> Result<usize, Errno> {
    raw::sys_socketpair(rt, domain, ty, protocol, sv)
}
