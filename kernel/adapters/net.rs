//! Kernel runtime adapter for `rusnux-net`'s socket layer (`socket`, `af_unix`,
//! `af_netlink`, `af_inet`, `scm`).

use crate::selinux_hooks as hooks;
use crate::bpf_syscall::deliver_len;
use crate::runtime::FileRef;
use crate::selinux_hooks::ObjectSecurity;
use crate::KernelSyscallRuntime;
use alloc::vec::Vec;
use rusnux_lib::global::Global;
use rusnux_linux_compat::errno::Errno;
use rusnux_net::af_unix::UnixSocketTable;
use rusnux_net::inet::InetAddr;
use rusnux_net::socket::{self as raw, net_to_errno, NetHost, SocketLabel};

pub(crate) use raw::{
    sys_accept4, sys_bind, sys_connect, sys_getpeername, sys_getsockname, sys_getsockopt,
    sys_listen, sys_recvfrom, sys_recvmsg, sys_sendmsg, sys_sendto, sys_setsockopt, sys_shutdown,
    sys_socket, sys_socketpair, INET_SOCKS, NETLINK_SOCKS,
};

/// Global `AF_UNIX` socket table. Drop the guard before dropping drained FDs.
pub(crate) static UNIX_SOCKS: Global<UnixSocketTable<FileRef>> = Global::new(UnixSocketTable::new);

impl NetHost for KernelSyscallRuntime {
    fn pid(&self) -> u64 {
        self.pid
    }

    fn unix_socks(&self) -> &'static Global<UnixSocketTable<FileRef>> {
        &UNIX_SOCKS
    }

    fn mac_active(&self) -> bool {
        hooks::mac_active()
    }

    fn mac_allow(&mut self, target: u32, class: &str, perms: &[&str]) -> Result<(), Errno> {
        hooks::mac_allow(self, target, class, perms)
    }

    fn mac_fd(&mut self, fd: i32, perms: &[&str]) -> Result<(), Errno> {
        hooks::mac_fd(self, fd, perms)
    }

    fn get_object_label(&self, key: (u8, usize)) -> SocketLabel {
        let obj = hooks::object_security(key);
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
        let obj = hooks::mac_socket_create(self, domain, kind, protocol)?;
        Ok(SocketLabel {
            sid: obj.sid,
            class: obj.class,
            peer: obj.peer,
        })
    }

    fn mac_socket(&mut self, key: (u8, usize), perm: &str) -> Result<(), Errno> {
        hooks::mac_socket(self, key, perm)
    }

    fn mac_netlink_send(&mut self, id: usize, data: &[u8]) -> Result<(), Errno> {
        hooks::mac_netlink_send(self, id, data)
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
