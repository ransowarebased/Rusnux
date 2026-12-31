//! Clean-room `NETLINK_ROUTE` message handler and bounded `AF_NETLINK` socket table.
//!
//! Serves read-only loopback (`lo`, `127.0.0.1/8`, `::1/128`) dumps for
//! `RTM_GETLINK`, `RTM_GETADDR`, `RTM_GETROUTE`, `RTM_GETNEIGH`, and `RTM_GETRULE`
//! so BusyBox `ip` / `ifconfig` / `route` operate cleanly with zero panics.

use alloc::vec::Vec;

use crate::netlink::{
    nlmsg_align, NlMsgBuilder, NlMsgHdr, AF_NETLINK, NETLINK_GENERIC, NETLINK_KOBJECT_UEVENT,
    NETLINK_ROUTE, NLM_F_ACK, NLM_F_DUMP, NLM_F_MULTI, NLMSG_DONE, NLMSG_ERROR, NLMSG_NOOP,
};
use crate::loopback::{
    ARPHRD_LOOPBACK, LOOPBACK_FLAGS, LOOPBACK_IFINDEX, LOOPBACK_IPV4, LOOPBACK_IPV4_PREFIX,
    LOOPBACK_IPV6, LOOPBACK_IPV6_PREFIX, LOOPBACK_MTU, LOOPBACK_TXQLEN,
};
use crate::netbuf::NetError;

/// Maximum number of concurrent `AF_NETLINK` sockets in [`NetlinkSocketTable`].
pub const MAX_NETLINK_SOCKS: usize = 16;
/// Maximum number of queued response datagrams per Netlink socket.
pub const MAX_NETLINK_QUEUE: usize = 8;

/// `RTM_NEWLINK` message type.
pub const RTM_NEWLINK: u16 = 16;
/// `RTM_DELLINK` message type.
pub const RTM_DELLINK: u16 = 17;
/// `RTM_GETLINK` message type.
pub const RTM_GETLINK: u16 = 18;
/// `RTM_NEWADDR` message type.
pub const RTM_NEWADDR: u16 = 20;
/// `RTM_DELADDR` message type.
pub const RTM_DELADDR: u16 = 21;
/// `RTM_GETADDR` message type.
pub const RTM_GETADDR: u16 = 22;
/// `RTM_NEWROUTE` message type.
pub const RTM_NEWROUTE: u16 = 24;
/// `RTM_DELROUTE` message type.
pub const RTM_DELROUTE: u16 = 25;
/// `RTM_GETROUTE` message type.
pub const RTM_GETROUTE: u16 = 26;
/// `RTM_NEWNEIGH` message type.
pub const RTM_NEWNEIGH: u16 = 28;
/// `RTM_GETNEIGH` message type.
pub const RTM_GETNEIGH: u16 = 30;
/// `RTM_NEWRULE` message type.
pub const RTM_NEWRULE: u16 = 32;
/// `RTM_GETRULE` message type.
pub const RTM_GETRULE: u16 = 34;

// Link attributes (`IFLA_*`).
const IFLA_ADDRESS: u16 = 1;
const IFLA_BROADCAST: u16 = 2;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_QDISC: u16 = 6;
const IFLA_TXQLEN: u16 = 13;
const IFLA_OPERSTATE: u16 = 16;
const IFLA_LINKMODE: u16 = 17;
const IFLA_CARRIER: u16 = 33;
const IF_OPER_UNKNOWN: u8 = 0;

// Address attributes (`IFA_*`).
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_LABEL: u16 = 3;
const IFA_FLAGS: u16 = 8;
const IFA_F_PERMANENT: u8 = 0x80;

// Route attributes (`RTA_*`).
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_PREFSRC: u16 = 7;
const RTA_TABLE: u16 = 15;

// Routing constants.
const RT_SCOPE_HOST: u8 = 254;
const RT_TABLE_LOCAL: u8 = 255;
const RTN_LOCAL: u8 = 2;
const RTPROT_KERNEL: u8 = 2;
const RT_CLASS_LOCAL: u8 = 255;

// Address families.
const AF_UNSPEC: u8 = 0;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;

// Socket option constants.
const SOL_SOCKET: i32 = 1;
const SOL_NETLINK: i32 = 270;
const SO_REUSEADDR: i32 = 2;
const SO_TYPE: i32 = 3;
const SO_ERROR: i32 = 4;
const SO_SNDBUF: i32 = 7;
const SO_RCVBUF: i32 = 8;
const SO_PASSCRED: i32 = 16;
const SO_PROTOCOL: i32 = 38;
const SO_DOMAIN: i32 = 39;
const SOCK_DGRAM: i32 = 2;
const SOCK_RAW: i32 = 3;
const MSG_PEEK: i32 = 0x02;
const MSG_TRUNC: i32 = 0x20;
const MSG_DONTWAIT: i32 = 0x40;

const DEFAULT_NL_BUF: u32 = 65536;

/// ABI-exact `struct ifinfomsg` (16 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IfInfoMsg {
    /// Address family (`AF_UNSPEC` for generic link messages).
    pub ifi_family: u8,
    /// Alignment padding byte.
    pub ifi_pad: u8,
    /// Hardware type (`ARPHRD_*`).
    pub ifi_type: u16,
    /// Interface index.
    pub ifi_index: i32,
    /// Bitmask of `IFF_*` flags.
    pub ifi_flags: u32,
    /// Change mask (typically `0` for dumps, `0xffff_ffff` for notifications).
    pub ifi_change: u32,
}

const _: () = assert!(core::mem::size_of::<IfInfoMsg>() == 16);

impl IfInfoMsg {
    /// Encodes `self` into a 16-byte native-endian array.
    pub fn to_bytes(self) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[0] = self.ifi_family;
        b[1] = self.ifi_pad;
        b[2..4].copy_from_slice(&self.ifi_type.to_ne_bytes());
        b[4..8].copy_from_slice(&self.ifi_index.to_ne_bytes());
        b[8..12].copy_from_slice(&self.ifi_flags.to_ne_bytes());
        b[12..16].copy_from_slice(&self.ifi_change.to_ne_bytes());
        b
    }
}

/// ABI-exact `struct ifaddrmsg` (8 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IfAddrMsg {
    /// Address family (`AF_INET` or `AF_INET6`).
    pub ifa_family: u8,
    /// Prefix length in bits.
    pub ifa_prefixlen: u8,
    /// Legacy 8-bit `IFA_F_*` flags.
    pub ifa_flags: u8,
    /// Scope (`RT_SCOPE_*`).
    pub ifa_scope: u8,
    /// Interface index.
    pub ifa_index: u32,
}

const _: () = assert!(core::mem::size_of::<IfAddrMsg>() == 8);

impl IfAddrMsg {
    /// Encodes `self` into an 8-byte native-endian array.
    pub fn to_bytes(self) -> [u8; 8] {
        let mut b = [0u8; 8];
        b[0] = self.ifa_family;
        b[1] = self.ifa_prefixlen;
        b[2] = self.ifa_flags;
        b[3] = self.ifa_scope;
        b[4..8].copy_from_slice(&self.ifa_index.to_ne_bytes());
        b
    }
}

/// ABI-exact `struct rtmsg` (12 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RtMsg {
    /// Address family (`AF_INET` or `AF_INET6`).
    pub rtm_family: u8,
    /// Destination prefix length.
    pub rtm_dst_len: u8,
    /// Source prefix length.
    pub rtm_src_len: u8,
    /// Type of service.
    pub rtm_tos: u8,
    /// Routing table ID (truncated to `u8`).
    pub rtm_table: u8,
    /// Route protocol (`RTPROT_*`).
    pub rtm_protocol: u8,
    /// Route scope (`RT_SCOPE_*`).
    pub rtm_scope: u8,
    /// Route type (`RTN_*`).
    pub rtm_type: u8,
    /// Route flags (`RTM_F_*`).
    pub rtm_flags: u32,
}

const _: () = assert!(core::mem::size_of::<RtMsg>() == 12);

impl RtMsg {
    /// Encodes `self` into a 12-byte native-endian array.
    pub fn to_bytes(self) -> [u8; 12] {
        let mut b = [0u8; 12];
        b[0] = self.rtm_family;
        b[1] = self.rtm_dst_len;
        b[2] = self.rtm_src_len;
        b[3] = self.rtm_tos;
        b[4] = self.rtm_table;
        b[5] = self.rtm_protocol;
        b[6] = self.rtm_scope;
        b[7] = self.rtm_type;
        b[8..12].copy_from_slice(&self.rtm_flags.to_ne_bytes());
        b
    }
}

fn push_nlmsg_error(out: &mut Vec<u8>, seq: u32, pid: u32, err_code: i32, req_hdr: &NlMsgHdr) {
    let mut buf = [0u8; 40];
    if let Some(mut b) = NlMsgBuilder::new(&mut buf, NLMSG_ERROR, 0, seq, pid) {
        let mut payload = [0u8; 20];
        payload[0..4].copy_from_slice(&err_code.to_ne_bytes());
        req_hdr.write_to(&mut payload[4..20]);
        let _ = b.push_raw(&payload);
        let len = b.finish();
        out.extend_from_slice(&buf[..len]);
    }
}

fn push_nlmsg_done(out: &mut Vec<u8>, seq: u32, pid: u32) {
    let mut buf = [0u8; 24];
    if let Some(mut b) = NlMsgBuilder::new(&mut buf, NLMSG_DONE, NLM_F_MULTI, seq, pid) {
        let _ = b.push_raw(&0i32.to_ne_bytes());
        let len = b.finish();
        out.extend_from_slice(&buf[..len]);
    }
}

const LOOPBACK_IFINDEX_I32: i32 = {
    assert!(LOOPBACK_IFINDEX <= i32::MAX.cast_unsigned());
    LOOPBACK_IFINDEX.cast_signed()
};

fn push_lo_newlink(out: &mut Vec<u8>, flags: u16, seq: u32, pid: u32) {
    let mut buf = [0u8; 192];
    if let Some(mut b) = NlMsgBuilder::new(&mut buf, RTM_NEWLINK, flags, seq, pid) {
        let info = IfInfoMsg {
            ifi_family: AF_UNSPEC,
            ifi_pad: 0,
            ifi_type: ARPHRD_LOOPBACK,
            ifi_index: LOOPBACK_IFINDEX_I32,
            ifi_flags: LOOPBACK_FLAGS,
            ifi_change: 0,
        };
        let _ = b.push_raw(&info.to_bytes());
        let _ = b.push_attr(IFLA_IFNAME, b"lo\0");
        let _ = b.push_attr_u32(IFLA_TXQLEN, LOOPBACK_TXQLEN);
        let _ = b.push_attr_u8(IFLA_OPERSTATE, IF_OPER_UNKNOWN);
        let _ = b.push_attr_u8(IFLA_LINKMODE, 0);
        let _ = b.push_attr_u32(IFLA_MTU, LOOPBACK_MTU);
        let _ = b.push_attr(IFLA_QDISC, b"noqueue\0");
        let _ = b.push_attr_u8(IFLA_CARRIER, 1);
        let _ = b.push_attr(IFLA_ADDRESS, &[0u8; 6]);
        let _ = b.push_attr(IFLA_BROADCAST, &[0u8; 6]);
        let len = b.finish();
        out.extend_from_slice(&buf[..len]);
    }
}

fn push_lo_newaddr_v4(out: &mut Vec<u8>, flags: u16, seq: u32, pid: u32) {
    let mut buf = [0u8; 128];
    if let Some(mut b) = NlMsgBuilder::new(&mut buf, RTM_NEWADDR, flags, seq, pid) {
        let msg = IfAddrMsg {
            ifa_family: AF_INET,
            ifa_prefixlen: LOOPBACK_IPV4_PREFIX,
            ifa_flags: IFA_F_PERMANENT,
            ifa_scope: RT_SCOPE_HOST,
            ifa_index: LOOPBACK_IFINDEX,
        };
        let _ = b.push_raw(&msg.to_bytes());
        let _ = b.push_attr(IFA_ADDRESS, &LOOPBACK_IPV4);
        let _ = b.push_attr(IFA_LOCAL, &LOOPBACK_IPV4);
        let _ = b.push_attr(IFA_LABEL, b"lo\0");
        let _ = b.push_attr_u32(IFA_FLAGS, u32::from(IFA_F_PERMANENT));
        let len = b.finish();
        out.extend_from_slice(&buf[..len]);
    }
}

fn push_lo_newaddr_v6(out: &mut Vec<u8>, flags: u16, seq: u32, pid: u32) {
    let mut buf = [0u8; 128];
    if let Some(mut b) = NlMsgBuilder::new(&mut buf, RTM_NEWADDR, flags, seq, pid) {
        let msg = IfAddrMsg {
            ifa_family: AF_INET6,
            ifa_prefixlen: LOOPBACK_IPV6_PREFIX,
            ifa_flags: IFA_F_PERMANENT,
            ifa_scope: RT_SCOPE_HOST,
            ifa_index: LOOPBACK_IFINDEX,
        };
        let _ = b.push_raw(&msg.to_bytes());
        let _ = b.push_attr(IFA_ADDRESS, &LOOPBACK_IPV6);
        let _ = b.push_attr_u32(IFA_FLAGS, u32::from(IFA_F_PERMANENT));
        let len = b.finish();
        out.extend_from_slice(&buf[..len]);
    }
}

fn push_lo_route_v4(
    out: &mut Vec<u8>,
    flags: u16,
    seq: u32,
    pid: u32,
    dst: [u8; 4],
    dst_len: u8,
) {
    let mut buf = [0u8; 128];
    if let Some(mut b) = NlMsgBuilder::new(&mut buf, RTM_NEWROUTE, flags, seq, pid) {
        let msg = RtMsg {
            rtm_family: AF_INET,
            rtm_dst_len: dst_len,
            rtm_src_len: 0,
            rtm_tos: 0,
            rtm_table: RT_TABLE_LOCAL,
            rtm_protocol: RTPROT_KERNEL,
            rtm_scope: RT_SCOPE_HOST,
            rtm_type: RTN_LOCAL,
            rtm_flags: 0,
        };
        let _ = b.push_raw(&msg.to_bytes());
        let _ = b.push_attr_u32(RTA_TABLE, u32::from(RT_CLASS_LOCAL));
        let _ = b.push_attr(RTA_DST, &dst);
        let _ = b.push_attr(RTA_PREFSRC, &LOOPBACK_IPV4);
        let _ = b.push_attr_u32(RTA_OIF, LOOPBACK_IFINDEX);
        let len = b.finish();
        out.extend_from_slice(&buf[..len]);
    }
}

fn push_lo_route_v6(out: &mut Vec<u8>, flags: u16, seq: u32, pid: u32) {
    let mut buf = [0u8; 128];
    if let Some(mut b) = NlMsgBuilder::new(&mut buf, RTM_NEWROUTE, flags, seq, pid) {
        let msg = RtMsg {
            rtm_family: AF_INET6,
            rtm_dst_len: LOOPBACK_IPV6_PREFIX,
            rtm_src_len: 0,
            rtm_tos: 0,
            rtm_table: RT_TABLE_LOCAL,
            rtm_protocol: RTPROT_KERNEL,
            rtm_scope: RT_SCOPE_HOST,
            rtm_type: RTN_LOCAL,
            rtm_flags: 0,
        };
        let _ = b.push_raw(&msg.to_bytes());
        let _ = b.push_attr_u32(RTA_TABLE, u32::from(RT_CLASS_LOCAL));
        let _ = b.push_attr(RTA_DST, &LOOPBACK_IPV6);
        let _ = b.push_attr_u32(RTA_OIF, LOOPBACK_IFINDEX);
        let len = b.finish();
        out.extend_from_slice(&buf[..len]);
    }
}

fn handle_getlink(
    hdr: &NlMsgHdr,
    payload: &[u8],
    is_dump: bool,
    want_ack: bool,
    port_id: u32,
    out: &mut Vec<u8>,
) {
    let seq = hdr.nlmsg_seq;
    if is_dump {
        push_lo_newlink(out, NLM_F_MULTI, seq, port_id);
        push_nlmsg_done(out, seq, port_id);
        return;
    }
    let req_idx = if payload.len() >= 8 {
        i32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]])
    } else {
        0
    };
    if req_idx != 0 && req_idx != LOOPBACK_IFINDEX_I32 {
        push_nlmsg_error(out, seq, port_id, -NetError::NoDevice.errno(), hdr);
        return;
    }
    push_lo_newlink(out, 0, seq, port_id);
    if want_ack {
        push_nlmsg_error(out, seq, port_id, 0, hdr);
    }
}

fn handle_getaddr(
    hdr: &NlMsgHdr,
    req_family: u8,
    is_dump: bool,
    want_ack: bool,
    port_id: u32,
    out: &mut Vec<u8>,
) {
    let seq = hdr.nlmsg_seq;
    if is_dump {
        if req_family == AF_UNSPEC || req_family == AF_INET {
            push_lo_newaddr_v4(out, NLM_F_MULTI, seq, port_id);
        }
        if req_family == AF_UNSPEC || req_family == AF_INET6 {
            push_lo_newaddr_v6(out, NLM_F_MULTI, seq, port_id);
        }
        push_nlmsg_done(out, seq, port_id);
        return;
    }
    if req_family == AF_UNSPEC || req_family == AF_INET {
        push_lo_newaddr_v4(out, 0, seq, port_id);
    } else if req_family == AF_INET6 {
        push_lo_newaddr_v6(out, 0, seq, port_id);
    }
    if want_ack {
        push_nlmsg_error(out, seq, port_id, 0, hdr);
    }
}

fn handle_getroute(
    hdr: &NlMsgHdr,
    req_family: u8,
    is_dump: bool,
    want_ack: bool,
    port_id: u32,
    out: &mut Vec<u8>,
) {
    let seq = hdr.nlmsg_seq;
    if is_dump {
        if req_family == AF_UNSPEC || req_family == AF_INET {
            push_lo_route_v4(out, NLM_F_MULTI, seq, port_id, [127, 0, 0, 0], 8);
            push_lo_route_v4(out, NLM_F_MULTI, seq, port_id, [127, 0, 0, 1], 32);
        }
        if req_family == AF_UNSPEC || req_family == AF_INET6 {
            push_lo_route_v6(out, NLM_F_MULTI, seq, port_id);
        }
        push_nlmsg_done(out, seq, port_id);
        return;
    }
    if req_family == AF_UNSPEC || req_family == AF_INET {
        push_lo_route_v4(out, 0, seq, port_id, [127, 0, 0, 1], 32);
    } else if req_family == AF_INET6 {
        push_lo_route_v6(out, 0, seq, port_id);
    }
    if want_ack {
        push_nlmsg_error(out, seq, port_id, 0, hdr);
    }
}

/// Processes one or more `NETLINK_ROUTE` request messages in `req` and appends
/// the serialized Netlink reply sequence into `out`.
pub fn handle_rtnetlink_request(req: &[u8], port_id: u32, out: &mut Vec<u8>) -> Result<(), NetError> {
    if req.len() < NlMsgHdr::SIZE {
        return Err(NetError::InvalidArg);
    }
    let mut offset = 0usize;
    while offset + NlMsgHdr::SIZE <= req.len() {
        let Some((hdr, payload)) = NlMsgHdr::parse(&req[offset..]) else {
            return Err(NetError::InvalidArg);
        };
        let is_dump = (hdr.nlmsg_flags & NLM_F_DUMP) == NLM_F_DUMP;
        let want_ack = (hdr.nlmsg_flags & NLM_F_ACK) != 0;
        let seq = hdr.nlmsg_seq;
        let req_family = payload.first().copied().unwrap_or(AF_UNSPEC);

        match hdr.nlmsg_type {
            NLMSG_NOOP => {}
            RTM_GETLINK => handle_getlink(&hdr, payload, is_dump, want_ack, port_id, out),
            RTM_GETADDR => handle_getaddr(&hdr, req_family, is_dump, want_ack, port_id, out),
            RTM_GETROUTE => handle_getroute(&hdr, req_family, is_dump, want_ack, port_id, out),
            RTM_GETNEIGH | RTM_GETRULE => {
                if is_dump {
                    push_nlmsg_done(out, seq, port_id);
                } else if want_ack {
                    push_nlmsg_error(out, seq, port_id, 0, &hdr);
                }
            }
            RTM_NEWLINK | RTM_DELLINK | RTM_NEWADDR | RTM_DELADDR | RTM_NEWROUTE
            | RTM_DELROUTE => {
                push_nlmsg_error(out, seq, port_id, -NetError::PermissionDenied.errno(), &hdr);
            }
            _ => {
                push_nlmsg_error(out, seq, port_id, -NetError::NotSupported.errno(), &hdr);
            }
        }
        let step = nlmsg_align(hdr.nlmsg_len as usize);
        if step == 0 || offset + step > req.len() {
            break;
        }
        offset += step;
    }
    Ok(())
}

struct NetlinkEntry {
    protocol: u32,
    sock_type: i32,
    pid: u32,
    groups: u32,
    refs: usize,
    nonblock: bool,
    rcvbuf: u32,
    sndbuf: u32,
    passcred: bool,
    so_error: i32,
    /// Queued `(multicast group, message)` pairs.
    rx_queue: Vec<(u32, Vec<u8>)>,
}

/// Bounded in-kernel `AF_NETLINK` socket table supporting `NETLINK_ROUTE` dumps.
pub struct NetlinkSocketTable {
    slots: Vec<Option<NetlinkEntry>>,
    next_pid: u32,
}

impl Default for NetlinkSocketTable {
    fn default() -> Self {
        Self::new()
    }
}

impl NetlinkSocketTable {
    /// Allocates an empty Netlink socket table with capacity for [`MAX_NETLINK_SOCKS`].
    pub fn new() -> Self {
        let mut slots = Vec::with_capacity(MAX_NETLINK_SOCKS);
        for _ in 0..MAX_NETLINK_SOCKS {
            slots.push(None);
        }
        Self {
            slots,
            next_pid: 1000,
        }
    }

    fn alloc_pid(&mut self) -> u32 {
        let pid = self.next_pid;
        self.next_pid = self.next_pid.wrapping_add(1);
        if self.next_pid == 0 {
            self.next_pid = 1000;
        }
        pid
    }

    /// Creates a Netlink socket for `protocol` (`NETLINK_ROUTE`, `NETLINK_KOBJECT_UEVENT`,
    /// or `NETLINK_GENERIC`) and `sock_type` (`SOCK_DGRAM` or `SOCK_RAW`).
    pub fn create(&mut self, sock_type: i32, protocol: u32) -> Result<usize, NetError> {
        if sock_type != SOCK_DGRAM && sock_type != SOCK_RAW {
            return Err(NetError::ProtocolNotSupported);
        }
        if !matches!(
            protocol,
            NETLINK_ROUTE | NETLINK_KOBJECT_UEVENT | NETLINK_GENERIC
        ) {
            return Err(NetError::ProtocolNotSupported);
        }
        for (i, slot) in self.slots.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(NetlinkEntry {
                    protocol,
                    sock_type,
                    pid: 0,
                    groups: 0,
                    refs: 1,
                    nonblock: false,
                    rcvbuf: DEFAULT_NL_BUF,
                    sndbuf: DEFAULT_NL_BUF,
                    passcred: false,
                    so_error: 0,
                    rx_queue: Vec::new(),
                });
                return Ok(i);
            }
        }
        Err(NetError::TooManyFiles)
    }

    /// Increments the reference count for Netlink socket `id`.
    pub fn inc_ref(&mut self, id: usize) {
        if let Some(Some(entry)) = self.slots.get_mut(id) {
            entry.refs = entry.refs.saturating_add(1);
        }
    }

    /// Drops one reference to Netlink socket `id`, freeing the slot at zero refs.
    pub fn close(&mut self, id: usize) {
        let drop_slot = if let Some(Some(entry)) = self.slots.get_mut(id) {
            entry.refs = entry.refs.saturating_sub(1);
            entry.refs == 0
        } else {
            false
        };
        if drop_slot {
            self.slots[id] = None;
        }
    }

    /// Binds socket `id` to `(pid, groups)`. Passing `pid == 0` auto-assigns a port ID.
    pub fn bind(&mut self, id: usize, pid: u32, groups: u32) -> Result<(), NetError> {
        let auto_pid = if pid == 0 { self.alloc_pid() } else { pid };
        let Some(Some(entry)) = self.slots.get_mut(id) else {
            return Err(NetError::BadFd);
        };
        entry.pid = auto_pid;
        entry.groups = groups;
        Ok(())
    }

    /// Returns `(pid, groups)` for Netlink socket `id`.
    pub fn getsockname(&self, id: usize) -> Result<(u32, u32), NetError> {
        let Some(Some(entry)) = self.slots.get(id) else {
            return Err(NetError::BadFd);
        };
        Ok((entry.pid, entry.groups))
    }

    /// Delivers a kernel multicast message to every `protocol` socket bound to
    /// one of `groups`. A full receiver loses the message and reads `ENOBUFS`.
    pub fn broadcast(&mut self, protocol: u32, groups: u32, msg: &[u8]) {
        for entry in self.slots.iter_mut().flatten() {
            if entry.protocol != protocol || (entry.groups & groups) == 0 {
                continue;
            }
            if entry.rx_queue.len() < MAX_NETLINK_QUEUE {
                entry.rx_queue.push((groups, msg.to_vec()));
            } else {
                entry.so_error = NetError::NoBufferSpace.errno();
            }
        }
    }

    /// Submits a Netlink request frame on socket `id`. For `NETLINK_ROUTE`, replies
    /// are enqueued into the socket's receive queue immediately.
    pub fn send(&mut self, id: usize, data: &[u8]) -> Result<usize, NetError> {
        let auto_pid = self.alloc_pid();
        let Some(Some(entry)) = self.slots.get_mut(id) else {
            return Err(NetError::BadFd);
        };
        if entry.pid == 0 {
            entry.pid = auto_pid;
        }
        if entry.protocol != NETLINK_ROUTE {
            return Err(NetError::NotSupported);
        }
        if entry.rx_queue.len() >= MAX_NETLINK_QUEUE {
            return Err(NetError::QueueFull);
        }
        let mut reply = Vec::new();
        handle_rtnetlink_request(data, entry.pid, &mut reply)?;
        if !reply.is_empty() {
            entry.rx_queue.push((0, reply));
        }
        Ok(data.len())
    }

    /// Receives the next queued Netlink message into `out`, returning
    /// `(copied_or_full_len, src_pid, src_groups)`.
    ///
    /// Supports `MSG_PEEK`, `MSG_TRUNC`, and `MSG_DONTWAIT`.
    pub fn recv(
        &mut self,
        id: usize,
        out: &mut [u8],
        flags: i32,
    ) -> Result<(usize, u32, u32), NetError> {
        let Some(Some(entry)) = self.slots.get_mut(id) else {
            return Err(NetError::BadFd);
        };
        let _ = (flags & MSG_DONTWAIT) != 0;
        let Some((groups, msg)) = entry.rx_queue.first() else {
            return Err(NetError::WouldBlock);
        };
        let groups = *groups;
        let full_len = msg.len();
        let copy_len = full_len.min(out.len());
        out[..copy_len].copy_from_slice(&msg[..copy_len]);
        if (flags & MSG_PEEK) == 0 {
            entry.rx_queue.remove(0);
        }
        let ret_len = if (flags & MSG_TRUNC) != 0 {
            full_len
        } else {
            copy_len
        };
        Ok((ret_len, 0, groups))
    }

    /// Updates a `SOL_SOCKET` or `SOL_NETLINK` option on socket `id`.
    pub fn setsockopt(
        &mut self,
        id: usize,
        level: i32,
        optname: i32,
        val: &[u8],
    ) -> Result<(), NetError> {
        let Some(Some(entry)) = self.slots.get_mut(id) else {
            return Err(NetError::BadFd);
        };
        let v32 = if val.len() >= 4 {
            u32::from_ne_bytes([val[0], val[1], val[2], val[3]])
        } else {
            0
        };
        match (level, optname) {
            (SOL_SOCKET, SO_RCVBUF) => {
                if val.len() < 4 {
                    return Err(NetError::InvalidArg);
                }
                entry.rcvbuf = v32.clamp(4096, 1024 * 1024);
                Ok(())
            }
            (SOL_SOCKET, SO_SNDBUF) => {
                if val.len() < 4 {
                    return Err(NetError::InvalidArg);
                }
                entry.sndbuf = v32.clamp(4096, 1024 * 1024);
                Ok(())
            }
            (SOL_SOCKET, SO_PASSCRED) => {
                entry.passcred = v32 != 0;
                Ok(())
            }
            // Common `SOL_NETLINK` options accepted cleanly as no-ops by `iproute2`/BusyBox.
            (SOL_SOCKET, SO_REUSEADDR) | (SOL_NETLINK, 1..=12) => Ok(()),
            _ => Err(NetError::NoProtoOpt),
        }
    }

    /// Reads a `SOL_SOCKET` option from socket `id` into `out`.
    pub fn getsockopt(
        &mut self,
        id: usize,
        level: i32,
        optname: i32,
        out: &mut [u8],
    ) -> Result<usize, NetError> {
        let Some(Some(entry)) = self.slots.get_mut(id) else {
            return Err(NetError::BadFd);
        };
        if out.len() < 4 {
            return Err(NetError::InvalidArg);
        }
        let val: i32 = match (level, optname) {
            (SOL_SOCKET, SO_TYPE) => entry.sock_type,
            (SOL_SOCKET, SO_ERROR) => {
                let e = entry.so_error;
                entry.so_error = 0;
                e
            }
            (SOL_SOCKET, SO_SNDBUF) => i32::try_from(entry.sndbuf).unwrap_or(i32::MAX),
            (SOL_SOCKET, SO_RCVBUF) => i32::try_from(entry.rcvbuf).unwrap_or(i32::MAX),
            (SOL_SOCKET, SO_PASSCRED) => i32::from(entry.passcred),
            (SOL_SOCKET, SO_DOMAIN) => i32::from(AF_NETLINK),
            (SOL_SOCKET, SO_PROTOCOL) => i32::try_from(entry.protocol).unwrap_or(i32::MAX),
            _ => return Err(NetError::NoProtoOpt),
        };
        out[0..4].copy_from_slice(&val.to_ne_bytes());
        Ok(4)
    }

    /// Returns `(readable, writable, hangup)` readiness for socket `id`.
    pub fn poll_ready(&self, id: usize) -> Result<(bool, bool, bool), NetError> {
        let Some(Some(entry)) = self.slots.get(id) else {
            return Err(NetError::BadFd);
        };
        Ok((
            !entry.rx_queue.is_empty(),
            entry.rx_queue.len() < MAX_NETLINK_QUEUE,
            false,
        ))
    }

    /// Returns the byte length of the next queued Netlink message (`FIONREAD`).
    pub fn bytes_available(&self, id: usize) -> Result<usize, NetError> {
        let Some(Some(entry)) = self.slots.get(id) else {
            return Err(NetError::BadFd);
        };
        Ok(entry.rx_queue.first().map_or(0, |(_, msg)| msg.len()))
    }

    /// Updates the non-blocking flag mirrored on Netlink socket `id`.
    pub fn set_nonblock(&mut self, id: usize, nonblock: bool) -> Result<(), NetError> {
        let Some(Some(entry)) = self.slots.get_mut(id) else {
            return Err(NetError::BadFd);
        };
        entry.nonblock = nonblock;
        Ok(())
    }
}
