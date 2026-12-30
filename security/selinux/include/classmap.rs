//! Class and permission names the kernel derives from its own objects, as in
//! Linux `security/selinux/include/classmap.h`.

const CAPABILITIES: [&str; 32] = [
    "chown",
    "dac_override",
    "dac_read_search",
    "fowner",
    "fsetid",
    "kill",
    "setgid",
    "setuid",
    "setpcap",
    "linux_immutable",
    "net_bind_service",
    "net_broadcast",
    "net_admin",
    "net_raw",
    "ipc_lock",
    "ipc_owner",
    "sys_module",
    "sys_rawio",
    "sys_chroot",
    "sys_ptrace",
    "sys_pacct",
    "sys_admin",
    "sys_boot",
    "sys_nice",
    "sys_resource",
    "sys_time",
    "sys_tty_config",
    "mknod",
    "lease",
    "audit_write",
    "audit_control",
    "setfcap",
];

const CAPABILITIES2: [&str; 9] = [
    "mac_override",
    "mac_admin",
    "syslog",
    "wake_alarm",
    "block_suspend",
    "audit_read",
    "perfmon",
    "bpf",
    "checkpoint_restore",
];

/// Class and permission checked for Linux capability `cap`.
pub fn capability_perm(cap: u32) -> Option<(&'static str, &'static str)> {
    match cap {
        0..=31 => Some(("capability", CAPABILITIES[cap as usize])),
        _ => CAPABILITIES2
            .get(cap as usize - 32)
            .map(|&name| ("capability2", name)),
    }
}

/// Security class of a socket from its address family, type and protocol.
pub fn socket_class(domain: i32, kind: i32, protocol: i32) -> &'static str {
    const AF_UNIX: i32 = 1;
    const AF_INET: i32 = 2;
    const AF_INET6: i32 = 10;
    const AF_NETLINK: i32 = 16;
    let kind = kind & 0xf;
    match (domain, kind) {
        (AF_UNIX, 2 | 3) => "unix_dgram_socket",
        (AF_UNIX, _) => "unix_stream_socket",
        (AF_INET | AF_INET6, 1) => "tcp_socket",
        (AF_INET | AF_INET6, 2) => "udp_socket",
        (AF_INET | AF_INET6, 3) => "rawip_socket",
        (AF_NETLINK, _) => match protocol {
            0 => "netlink_route_socket",
            4 => "netlink_tcpdiag_socket",
            7 => "netlink_selinux_socket",
            9 => "netlink_audit_socket",
            15 => "netlink_kobject_uevent_socket",
            _ => "netlink_socket",
        },
        _ => "socket",
    }
}

/// Extra permission carried by one netlink request (Linux `nlmsgtab.c`).
/// `None` when the class has no per-message permissions.
pub fn netlink_message_perm(class: &str, message: u16) -> Option<&'static str> {
    match class {
        // RTM_* come in NEW, DEL, GET, SET groups of four starting at 16.
        "netlink_route_socket" if message >= 16 => Some(if (message - 16) % 4 == 2 {
            "nlmsg_read"
        } else {
            "nlmsg_write"
        }),
        "netlink_audit_socket" if message >= 1000 => Some(match message {
            1000 | 1009 | 1011 | 1012 => "nlmsg_read",
            1005 | 1100..=1199 | 2100..=2999 => "nlmsg_relay",
            _ => "nlmsg_write",
        }),
        _ => None,
    }
}
