//! Minimal clean-room loopback-only `AF_INET` / `AF_INET6` socket table (`#![no_std]`).
//!
//! Supports `SOCK_STREAM` (loopback TCP-like byte stream) and `SOCK_DGRAM`
//! (loopback UDP-like datagrams) over `127.0.0.0/8` and `::1/128`.
//! Non-loopback destinations fail honestly with [`NetError::NetworkUnreachable`]
//! (`ENETUNREACH`), and non-loopback binds fail with [`NetError::AddressNotAvailable`]
//! (`EADDRNOTAVAIL`).

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::loopback::{
    is_loopback_ipv4, is_loopback_ipv6, is_unspecified_ipv4, is_unspecified_ipv6,
    is_v4_mapped_loopback_ipv6, LOOPBACK_IPV4, LOOPBACK_IPV6,
};
use crate::netbuf::NetError;

/// IPv4 address family (`AF_INET`).
pub const AF_INET: u16 = 2;
/// IPv6 address family (`AF_INET6`).
pub const AF_INET6: u16 = 10;
/// Stream socket type (`SOCK_STREAM`).
pub const SOCK_STREAM: i32 = 1;
/// Datagram socket type (`SOCK_DGRAM`).
pub const SOCK_DGRAM: i32 = 2;
/// Raw socket type (`SOCK_RAW`, supported strictly for loopback ICMP/ICMPv6 echo).
pub const SOCK_RAW: i32 = 3;
/// ICMPv4 protocol number (`IPPROTO_ICMP`).
pub const IPPROTO_ICMP: i32 = 1;
/// Standard TCP protocol number (`IPPROTO_TCP`).
pub const IPPROTO_TCP: i32 = 6;
/// Standard UDP protocol number (`IPPROTO_UDP`).
pub const IPPROTO_UDP: i32 = 17;
/// ICMPv6 protocol number (`IPPROTO_ICMPV6`).
pub const IPPROTO_ICMPV6: i32 = 58;

/// Maximum number of concurrent `AF_INET` / `AF_INET6` sockets.
pub const MAX_INET_SOCKS: usize = 16;
/// Per-connection receive ring capacity in bytes (lazy: allocated only when connected).
pub const INET_STREAM_BUF_CAP: usize = 2048;
/// Maximum pending incoming connections per listening socket.
pub const MAX_INET_ACCEPT_QUEUE: usize = 4;
/// Maximum queued datagrams per `SOCK_DGRAM` socket.
pub const MAX_INET_DGRAM_QUEUE: usize = 8;
/// Maximum payload size in bytes for a single loopback datagram.
pub const MAX_INET_DGRAM: usize = 2048;

/// Encoded byte length of `struct sockaddr_in`.
pub const SOCKADDR_IN_SIZE: usize = 16;
/// Encoded byte length of `struct sockaddr_in6`.
pub const SOCKADDR_IN6_SIZE: usize = 28;

// Shutdown constants.
const SHUT_RD: i32 = 0;
const SHUT_WR: i32 = 1;
const SHUT_RDWR: i32 = 2;

// Message flags.
const MSG_PEEK: i32 = 0x02;
const MSG_TRUNC: i32 = 0x20;
const MSG_DONTWAIT: i32 = 0x40;

// Socket option constants.
const SOL_SOCKET: i32 = 1;
const IPPROTO_IP: i32 = 0;
const IPPROTO_IPV6: i32 = 41;
const IPPROTO_RAW: i32 = 255;
const SO_REUSEADDR: i32 = 2;
const SO_TYPE: i32 = 3;
const SO_ERROR: i32 = 4;
const SO_BROADCAST: i32 = 6;
const SO_SNDBUF: i32 = 7;
const SO_RCVBUF: i32 = 8;
const SO_KEEPALIVE: i32 = 9;
const SO_RCVTIMEO: i32 = 20;
const SO_SNDTIMEO: i32 = 21;
const SO_TIMESTAMP: i32 = 29;
const SO_ACCEPTCONN: i32 = 30;
const SO_PROTOCOL: i32 = 38;
const SO_DOMAIN: i32 = 39;
const TCP_NODELAY: i32 = 1;
const IPV6_V6ONLY: i32 = 26;

const ICMP_ECHO: u8 = 8;
const ICMP_ECHOREPLY: u8 = 0;
const ICMP6_ECHO_REQUEST: u8 = 128;
const ICMP6_ECHO_REPLY: u8 = 129;

#[inline]
const fn is_dgram_like(sock_type: i32) -> bool {
    sock_type == SOCK_DGRAM || sock_type == SOCK_RAW
}

fn internet_checksum_fold(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn add_checksum_bytes(mut sum: u32, bytes: &[u8]) -> u32 {
    let mut i = 0;
    while i + 1 < bytes.len() {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes([bytes[i], bytes[i + 1]])));
        i += 2;
    }
    if i < bytes.len() {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes([bytes[i], 0])));
    }
    sum
}

fn build_icmpv4_reply(req: &[u8], src_ip: [u8; 4], dst_ip: [u8; 4], raw_ip: bool) -> Option<Vec<u8>> {
    if req.len() < 8 || req[0] != ICMP_ECHO || req[1] != 0 {
        return None;
    }
    let mut icmp = req.to_vec();
    icmp[0] = ICMP_ECHOREPLY;
    icmp[1] = 0;
    icmp[2] = 0;
    icmp[3] = 0;
    let csum = internet_checksum_fold(add_checksum_bytes(0, &icmp));
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());
    if !raw_ip {
        return Some(icmp);
    }
    let total_len = 20usize.saturating_add(icmp.len());
    if total_len > u16::MAX as usize {
        return None;
    }
    let mut pkt = Vec::with_capacity(total_len);
    let mut ip = [0u8; 20];
    ip[0] = 0x45; // IPv4, IHL=5 (20 bytes)
    ip[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    ip[8] = 64; // TTL
    ip[9] = IPPROTO_ICMP as u8;
    ip[12..16].copy_from_slice(&src_ip);
    ip[16..20].copy_from_slice(&dst_ip);
    let ip_csum = internet_checksum_fold(add_checksum_bytes(0, &ip));
    ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    pkt.extend_from_slice(&ip);
    pkt.extend_from_slice(&icmp);
    Some(pkt)
}

fn build_icmpv6_reply(req: &[u8], src_ip: [u8; 16], dst_ip: [u8; 16]) -> Option<Vec<u8>> {
    if req.len() < 8 || req[0] != ICMP6_ECHO_REQUEST || req[1] != 0 {
        return None;
    }
    let mut icmp = req.to_vec();
    icmp[0] = ICMP6_ECHO_REPLY;
    icmp[1] = 0;
    icmp[2] = 0;
    icmp[3] = 0;
    let mut sum = 0u32;
    sum = add_checksum_bytes(sum, &src_ip);
    sum = add_checksum_bytes(sum, &dst_ip);
    sum = add_checksum_bytes(sum, &(icmp.len() as u32).to_be_bytes());
    sum = add_checksum_bytes(sum, &[0, 0, 0, IPPROTO_ICMPV6 as u8]);
    sum = add_checksum_bytes(sum, &icmp);
    let csum = internet_checksum_fold(sum);
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());
    Some(icmp)
}

const EPHEMERAL_START: u16 = 49152;
const EPHEMERAL_END: u16 = 65535;

/// Parsed IPv4 or IPv6 socket endpoint address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InetAddr {
    /// IPv4 address and host-endian TCP/UDP port.
    V4 {
        /// Network-order IPv4 octets.
        ip: [u8; 4],
        /// Host-endian port number.
        port: u16,
    },
    /// IPv6 address and host-endian TCP/UDP port.
    V6 {
        /// Network-order IPv6 octets.
        ip: [u8; 16],
        /// Host-endian port number.
        port: u16,
    },
}

impl InetAddr {
    /// Returns the `AF_INET` or `AF_INET6` family constant.
    #[inline]
    pub const fn family(&self) -> u16 {
        match self {
            Self::V4 { .. } => AF_INET,
            Self::V6 { .. } => AF_INET6,
        }
    }

    /// Returns the host-endian port number.
    #[inline]
    pub const fn port(&self) -> u16 {
        match self {
            Self::V4 { port, .. } | Self::V6 { port, .. } => *port,
        }
    }

    /// Returns a copy of this address with `port` replaced.
    #[inline]
    pub const fn with_port(self, port: u16) -> Self {
        match self {
            Self::V4 { ip, .. } => Self::V4 { ip, port },
            Self::V6 { ip, .. } => Self::V6 { ip, port },
        }
    }

    /// Returns `true` if the IP is `0.0.0.0` or `::`.
    #[inline]
    pub const fn is_unspecified(&self) -> bool {
        match self {
            Self::V4 { ip, .. } => is_unspecified_ipv4(*ip),
            Self::V6 { ip, .. } => is_unspecified_ipv6(*ip),
        }
    }

    /// Returns `true` if the IP is bindable on this loopback-only host.
    #[inline]
    pub const fn is_local_bindable(&self) -> bool {
        match self {
            Self::V4 { ip, .. } => is_unspecified_ipv4(*ip) || is_loopback_ipv4(*ip),
            Self::V6 { ip, .. } => {
                is_unspecified_ipv6(*ip) || is_loopback_ipv6(*ip) || is_v4_mapped_loopback_ipv6(*ip)
            }
        }
    }

    /// Returns `true` if the IP is reachable via the local loopback interface.
    #[inline]
    pub const fn is_loopback_reachable(&self) -> bool {
        self.is_local_bindable()
    }

    /// Normalizes unspecified target addresses (`0.0.0.0` / `::`) to `127.0.0.1` / `::1`.
    pub const fn normalize_loopback(self) -> Self {
        match self {
            Self::V4 { ip, port } if is_unspecified_ipv4(ip) => Self::V4 {
                ip: LOOPBACK_IPV4,
                port,
            },
            Self::V6 { ip, port } if is_unspecified_ipv6(ip) => Self::V6 {
                ip: LOOPBACK_IPV6,
                port,
            },
            other => other,
        }
    }

    /// Parses a Linux `struct sockaddr_in` or `struct sockaddr_in6` byte slice.
    pub fn parse_sockaddr(bytes: &[u8]) -> Result<Self, NetError> {
        if bytes.len() < 2 {
            return Err(NetError::InvalidArg);
        }
        let family = u16::from_ne_bytes([bytes[0], bytes[1]]);
        match family {
            AF_INET => {
                if bytes.len() < SOCKADDR_IN_SIZE {
                    return Err(NetError::InvalidArg);
                }
                let port = u16::from_be_bytes([bytes[2], bytes[3]]);
                let ip = [bytes[4], bytes[5], bytes[6], bytes[7]];
                Ok(Self::V4 { ip, port })
            }
            AF_INET6 => {
                if bytes.len() < SOCKADDR_IN6_SIZE {
                    return Err(NetError::InvalidArg);
                }
                let port = u16::from_be_bytes([bytes[2], bytes[3]]);
                let mut ip = [0u8; 16];
                ip.copy_from_slice(&bytes[8..24]);
                Ok(Self::V6 { ip, port })
            }
            _ => Err(NetError::AddressFamilyNotSupported),
        }
    }

    /// Serializes `self` into a Linux `struct sockaddr_in` or `struct sockaddr_in6`.
    ///
    /// Returns the full ABI size (`16` or `28`), truncating copied bytes if `out` is smaller.
    pub fn write_sockaddr(&self, out: &mut [u8]) -> usize {
        match *self {
            Self::V4 { ip, port } => {
                let mut tmp = [0u8; SOCKADDR_IN_SIZE];
                tmp[0..2].copy_from_slice(&AF_INET.to_ne_bytes());
                tmp[2..4].copy_from_slice(&port.to_be_bytes());
                tmp[4..8].copy_from_slice(&ip);
                let n = out.len().min(SOCKADDR_IN_SIZE);
                out[..n].copy_from_slice(&tmp[..n]);
                SOCKADDR_IN_SIZE
            }
            Self::V6 { ip, port } => {
                let mut tmp = [0u8; SOCKADDR_IN6_SIZE];
                tmp[0..2].copy_from_slice(&AF_INET6.to_ne_bytes());
                tmp[2..4].copy_from_slice(&port.to_be_bytes());
                tmp[8..24].copy_from_slice(&ip);
                let n = out.len().min(SOCKADDR_IN6_SIZE);
                out[..n].copy_from_slice(&tmp[..n]);
                SOCKADDR_IN6_SIZE
            }
        }
    }
}

/// Summary of an active socket slot (used for `/proc/net/tcp`, `/proc/net/udp`, `netstat`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InetSockInfo {
    /// Address family (`AF_INET` or `AF_INET6`).
    pub family: u16,
    /// Socket type (`SOCK_STREAM` or `SOCK_DGRAM`).
    pub sock_type: i32,
    /// Bound local endpoint address.
    pub local: InetAddr,
    /// Remote peer address, if connected.
    pub peer: Option<InetAddr>,
    /// `true` if the socket is in the listening state.
    pub is_listening: bool,
}

struct InetRing {
    buf: Box<[u8]>,
    head: usize,
    tail: usize,
    len: usize,
}

impl InetRing {
    fn new(cap: usize) -> Self {
        Self {
            buf: alloc::vec![0u8; cap].into_boxed_slice(),
            head: 0,
            tail: 0,
            len: 0,
        }
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn is_full(&self) -> bool {
        self.len >= self.buf.len()
    }

    fn write(&mut self, data: &[u8]) -> usize {
        let cap = self.buf.len();
        let avail = cap.saturating_sub(self.len);
        let n = data.len().min(avail);
        for &b in &data[..n] {
            self.buf[self.tail] = b;
            self.tail = (self.tail + 1) % cap;
            self.len += 1;
        }
        n
    }

    fn read(&mut self, out: &mut [u8], peek: bool) -> usize {
        let cap = self.buf.len();
        let n = out.len().min(self.len);
        let mut idx = self.head;
        for dst in &mut out[..n] {
            *dst = self.buf[idx];
            idx = (idx + 1) % cap;
        }
        if !peek {
            self.head = idx;
            self.len -= n;
        }
        n
    }
}

struct InetDgram {
    src: InetAddr,
    data: Vec<u8>,
}

enum InetState {
    Open,
    Listening {
        accept_queue: Vec<usize>,
    },
    Connected {
        peer: Option<usize>,
        rx: InetRing,
    },
}

struct InetEntry {
    family: u16,
    sock_type: i32,
    protocol: i32,
    local: Option<InetAddr>,
    peer_addr: Option<InetAddr>,
    state: InetState,
    dgram_queue: Vec<InetDgram>,
    refs: usize,
    shut_rd: bool,
    shut_wr: bool,
    nonblock: bool,
    reuseaddr: bool,
    keepalive: bool,
    tcp_nodelay: bool,
    ipv6_v6only: bool,
    rcvbuf: u32,
    sndbuf: u32,
    so_error: i32,
    netns: u32,
}

fn addrs_match_target(listener: InetAddr, ipv6_v6only: bool, target: InetAddr) -> bool {
    if listener.port() != target.port() {
        return false;
    }
    match (listener, target) {
        (InetAddr::V4 { ip: lip, .. }, InetAddr::V4 { ip: tip, .. }) => {
            is_unspecified_ipv4(lip) || lip == tip
        }
        (InetAddr::V6 { ip: lip, .. }, InetAddr::V6 { ip: tip, .. }) => {
            is_unspecified_ipv6(lip) || lip == tip
        }
        (InetAddr::V6 { ip: lip, .. }, InetAddr::V4 { ip: tip, .. }) if !ipv6_v6only => {
            if is_unspecified_ipv6(lip) {
                true
            } else {
                is_v4_mapped_loopback_ipv6(lip)
                    && lip[12] == tip[0]
                    && lip[13] == tip[1]
                    && lip[14] == tip[2]
                    && lip[15] == tip[3]
            }
        }
        _ => false,
    }
}

/// Bounded in-kernel loopback-only `AF_INET` / `AF_INET6` socket table.
pub struct InetSocketTable {
    slots: Vec<Option<InetEntry>>,
    next_ephemeral: u16,
    netns: u32,
}

impl Default for InetSocketTable {
    fn default() -> Self {
        Self::new()
    }
}

impl InetSocketTable {
    /// Allocates an empty socket table with capacity for [`MAX_INET_SOCKS`].
    pub fn new() -> Self {
        let mut slots = Vec::with_capacity(MAX_INET_SOCKS);
        for _ in 0..MAX_INET_SOCKS {
            slots.push(None);
        }
        Self {
            slots,
            next_ephemeral: EPHEMERAL_START,
            netns: 0,
        }
    }

    /// Selects the network namespace new sockets are created in. Ports,
    /// listeners and datagram targets are matched within one namespace.
    pub fn set_netns(&mut self, netns: u32) {
        self.netns = netns;
    }

    fn netns_of(&self, id: usize) -> u32 {
        self.slots
            .get(id)
            .and_then(Option::as_ref)
            .map_or(self.netns, |e| e.netns)
    }

    /// Whether slot `id` still holds a socket.
    pub fn is_open(&self, id: usize) -> bool {
        matches!(self.slots.get(id), Some(Some(_)))
    }

    fn alloc_ephemeral_port(&mut self, sock_type: i32) -> u16 {
        let span = (EPHEMERAL_END - EPHEMERAL_START) as usize + 1;
        for _ in 0..span {
            let port = self.next_ephemeral;
            self.next_ephemeral = if port == EPHEMERAL_END {
                EPHEMERAL_START
            } else {
                port + 1
            };
            let in_use = self.slots.iter().flatten().any(|e| {
                e.sock_type == sock_type && e.local.is_some_and(|a| a.port() == port)
            });
            if !in_use {
                return port;
            }
        }
        EPHEMERAL_START
    }

    fn alloc_slot(&mut self, entry: InetEntry) -> Result<usize, NetError> {
        for (i, slot) in self.slots.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(entry);
                return Ok(i);
            }
        }
        Err(NetError::TooManyFiles)
    }

    /// Creates a new `AF_INET` or `AF_INET6` socket (`SOCK_STREAM`, `SOCK_DGRAM`,
    /// or loopback-only ICMP/ICMPv6 `SOCK_DGRAM`/`SOCK_RAW`).
    pub fn create(&mut self, family: u16, sock_type: i32, protocol: i32) -> Result<usize, NetError> {
        if family != AF_INET && family != AF_INET6 {
            return Err(NetError::AddressFamilyNotSupported);
        }
        let resolved_proto = match (family, sock_type, protocol) {
            (_, SOCK_STREAM, 0) | (_, SOCK_STREAM, IPPROTO_TCP) => IPPROTO_TCP,
            (_, SOCK_DGRAM, 0) | (_, SOCK_DGRAM, IPPROTO_UDP) => IPPROTO_UDP,
            (AF_INET, SOCK_DGRAM | SOCK_RAW, IPPROTO_ICMP) => IPPROTO_ICMP,
            (AF_INET6, SOCK_DGRAM | SOCK_RAW, IPPROTO_ICMPV6) => IPPROTO_ICMPV6,
            _ => return Err(NetError::ProtocolNotSupported),
        };
        self.alloc_slot(InetEntry {
            family,
            sock_type,
            protocol: resolved_proto,
            local: None,
            peer_addr: None,
            state: InetState::Open,
            dgram_queue: Vec::new(),
            refs: 1,
            shut_rd: false,
            shut_wr: false,
            nonblock: false,
            reuseaddr: false,
            keepalive: false,
            tcp_nodelay: false,
            ipv6_v6only: false,
            rcvbuf: INET_STREAM_BUF_CAP as u32,
            sndbuf: INET_STREAM_BUF_CAP as u32,
            so_error: 0,
            netns: self.netns,
        })
    }

    /// Increments the reference count for socket `id`.
    pub fn inc_ref(&mut self, id: usize) {
        if let Some(Some(e)) = self.slots.get_mut(id) {
            e.refs = e.refs.saturating_add(1);
        }
    }

    /// Drops one reference to socket `id`, detaching peers and pending accepted sockets at zero refs.
    pub fn close(&mut self, id: usize) {
        let mut peer_to_detach: Option<usize> = None;
        let mut pending: Vec<usize> = Vec::new();
        let drop_slot = if let Some(Some(e)) = self.slots.get_mut(id) {
            e.refs = e.refs.saturating_sub(1);
            if e.refs == 0 {
                match &mut e.state {
                    InetState::Connected { peer, .. } => peer_to_detach = *peer,
                    InetState::Listening { accept_queue } => {
                        pending = core::mem::take(accept_queue);
                    }
                    InetState::Open => {}
                }
                true
            } else {
                false
            }
        } else {
            false
        };
        if drop_slot {
            self.slots[id] = None;
            if let Some(pid) = peer_to_detach {
                if let Some(Some(InetEntry {
                    state: InetState::Connected { peer, .. },
                    ..
                })) = self.slots.get_mut(pid)
                {
                    *peer = None;
                }
            }
            for child in pending {
                self.close(child);
            }
        }
    }

    /// Binds socket `id` to a loopback or unspecified address (`port == 0` picks an ephemeral port).
    pub fn bind(&mut self, id: usize, addr: InetAddr) -> Result<(), NetError> {
        let (family, sock_type, reuse) = match self.slots.get(id) {
            Some(Some(e)) => {
                if e.local.is_some() {
                    return Err(NetError::InvalidArg);
                }
                (e.family, e.sock_type, e.reuseaddr)
            }
            _ => return Err(NetError::BadFd),
        };
        if addr.family() != family {
            return Err(NetError::InvalidArg);
        }
        if !addr.is_local_bindable() {
            return Err(NetError::AddressNotAvailable);
        }
        let port = if addr.port() == 0 {
            self.alloc_ephemeral_port(sock_type)
        } else {
            addr.port()
        };
        let bound_addr = addr.with_port(port);
        let netns = self.netns_of(id);
        for (i, slot) in self.slots.iter().enumerate() {
            if i == id {
                continue;
            }
            if let Some(other) = slot {
                if other.sock_type != sock_type || other.netns != netns {
                    continue;
                }
                if let Some(oa) = other.local {
                    if oa.port() == port && oa.family() == family && !(reuse && other.reuseaddr) {
                        return Err(NetError::AddressInUse);
                    }
                }
            }
        }
        if let Some(Some(e)) = self.slots.get_mut(id) {
            e.local = Some(bound_addr);
        }
        Ok(())
    }

    /// Transitions a `SOCK_STREAM` socket into the listening state.
    pub fn listen(&mut self, id: usize, _backlog: i32) -> Result<(), NetError> {
        let (sock_type, family, need_bind) = match self.slots.get(id) {
            Some(Some(e)) => (e.sock_type, e.family, e.local.is_none()),
            _ => return Err(NetError::BadFd),
        };
        if sock_type != SOCK_STREAM {
            return Err(NetError::NotSupported);
        }
        if need_bind {
            let port = self.alloc_ephemeral_port(SOCK_STREAM);
            let auto = match family {
                AF_INET => InetAddr::V4 {
                    ip: [0, 0, 0, 0],
                    port,
                },
                _ => InetAddr::V6 { ip: [0; 16], port },
            };
            if let Some(Some(e)) = self.slots.get_mut(id) {
                e.local = Some(auto);
            }
        }
        let Some(Some(e)) = self.slots.get_mut(id) else {
            return Err(NetError::BadFd);
        };
        match e.state {
            InetState::Open => {
                e.state = InetState::Listening {
                    accept_queue: Vec::new(),
                };
                Ok(())
            }
            InetState::Listening { .. } => Ok(()),
            InetState::Connected { .. } => Err(NetError::InvalidArg),
        }
    }

    /// Connects a socket to a loopback endpoint. Non-loopback destinations return
    /// [`NetError::NetworkUnreachable`] (`ENETUNREACH`).
    pub fn connect(&mut self, client_id: usize, addr: InetAddr) -> Result<(), NetError> {
        let (family, sock_type, need_bind) = match self.slots.get(client_id) {
            Some(Some(e)) => {
                if matches!(e.state, InetState::Connected { .. }) {
                    return Err(NetError::AlreadyConnected);
                }
                if matches!(e.state, InetState::Listening { .. }) {
                    return Err(NetError::InvalidArg);
                }
                (e.family, e.sock_type, e.local.is_none())
            }
            _ => return Err(NetError::BadFd),
        };
        if addr.family() != family {
            return Err(NetError::AddressFamilyNotSupported);
        }
        if !addr.is_loopback_reachable() {
            return Err(NetError::NetworkUnreachable);
        }
        let target = addr.normalize_loopback();
        if need_bind {
            let port = self.alloc_ephemeral_port(sock_type);
            let local = match family {
                AF_INET => InetAddr::V4 {
                    ip: LOOPBACK_IPV4,
                    port,
                },
                _ => InetAddr::V6 {
                    ip: LOOPBACK_IPV6,
                    port,
                },
            };
            if let Some(Some(e)) = self.slots.get_mut(client_id) {
                e.local = Some(local);
            }
        }
        if is_dgram_like(sock_type) {
            if let Some(Some(e)) = self.slots.get_mut(client_id) {
                e.peer_addr = Some(target);
            }
            return Ok(());
        }

        // Find matching listening `SOCK_STREAM` socket on loopback.
        let netns = self.netns_of(client_id);
        let listener_id = self
            .slots
            .iter()
            .position(|slot| match slot {
                Some(e) if e.sock_type == SOCK_STREAM && e.netns == netns => {
                    if let (InetState::Listening { .. }, Some(la)) = (&e.state, e.local) {
                        addrs_match_target(la, e.ipv6_v6only, target)
                    } else {
                        false
                    }
                }
                _ => false,
            })
            .ok_or(NetError::ConnectionRefused)?;

        let qfull = matches!(
            self.slots.get(listener_id),
            Some(Some(InetEntry {
                state: InetState::Listening { accept_queue },
                ..
            })) if accept_queue.len() >= MAX_INET_ACCEPT_QUEUE
        );
        if qfull {
            return Err(NetError::WouldBlock);
        }

        let client_local = self
            .slots
            .get(client_id)
            .and_then(|s| s.as_ref())
            .and_then(|e| e.local);
        let (srv_family, srv_proto, srv_v6only, srv_rcvbuf, srv_sndbuf) =
            match self.slots.get(listener_id).and_then(|s| s.as_ref()) {
                Some(l) => (l.family, l.protocol, l.ipv6_v6only, l.rcvbuf, l.sndbuf),
                None => return Err(NetError::ConnectionRefused),
            };
        let srv_local = match srv_family {
            AF_INET => InetAddr::V4 {
                ip: LOOPBACK_IPV4,
                port: target.port(),
            },
            _ => InetAddr::V6 {
                ip: LOOPBACK_IPV6,
                port: target.port(),
            },
        };
        let server_id = self.alloc_slot(InetEntry {
            family: srv_family,
            sock_type: SOCK_STREAM,
            protocol: srv_proto,
            local: Some(srv_local),
            peer_addr: client_local,
            state: InetState::Connected {
                peer: Some(client_id),
                rx: InetRing::new(INET_STREAM_BUF_CAP),
            },
            dgram_queue: Vec::new(),
            refs: 1,
            shut_rd: false,
            shut_wr: false,
            nonblock: false,
            reuseaddr: false,
            keepalive: false,
            tcp_nodelay: false,
            ipv6_v6only: srv_v6only,
            rcvbuf: srv_rcvbuf,
            sndbuf: srv_sndbuf,
            so_error: 0,
            netns,
        })?;
        if let Some(Some(c)) = self.slots.get_mut(client_id) {
            c.peer_addr = Some(target);
            c.state = InetState::Connected {
                peer: Some(server_id),
                rx: InetRing::new(INET_STREAM_BUF_CAP),
            };
        }
        if let Some(Some(InetEntry {
            state: InetState::Listening { accept_queue },
            ..
        })) = self.slots.get_mut(listener_id)
        {
            accept_queue.push(server_id);
        }
        Ok(())
    }

    /// Dequeues the oldest pending connection from listener `listener_id`.
    pub fn accept(&mut self, listener_id: usize) -> Result<usize, NetError> {
        self.accept_with_peer(listener_id).map(|(id, _)| id)
    }

    /// Dequeues the oldest pending connection and returns `(conn_id, peer_addr)`.
    pub fn accept_with_peer(
        &mut self,
        listener_id: usize,
    ) -> Result<(usize, Option<InetAddr>), NetError> {
        let conn_id = {
            let Some(Some(e)) = self.slots.get_mut(listener_id) else {
                return Err(NetError::BadFd);
            };
            if e.sock_type != SOCK_STREAM {
                return Err(NetError::NotSupported);
            }
            let InetState::Listening { accept_queue } = &mut e.state else {
                return Err(NetError::InvalidArg);
            };
            if accept_queue.is_empty() {
                return Err(NetError::WouldBlock);
            }
            accept_queue.remove(0)
        };
        let peer = self
            .slots
            .get(conn_id)
            .and_then(|s| s.as_ref())
            .and_then(|e| e.peer_addr);
        Ok((conn_id, peer))
    }

    /// Sends bytes on socket `id` (optionally to `dest` for `SOCK_DGRAM`).
    pub fn sendto(
        &mut self,
        id: usize,
        data: &[u8],
        dest: Option<InetAddr>,
        flags: i32,
    ) -> Result<usize, NetError> {
        self.sendto_filtered(id, data, dest, flags, &mut |_, _| usize::MAX)
    }

    /// [`Self::sendto`] with a receive filter for datagrams: `filter(receiver,
    /// data)` returns how many bytes to deliver, 0 to drop.
    pub fn sendto_filtered(
        &mut self,
        id: usize,
        data: &[u8],
        dest: Option<InetAddr>,
        flags: i32,
        filter: &mut dyn FnMut(usize, &[u8]) -> usize,
    ) -> Result<usize, NetError> {
        let _ = (flags & MSG_DONTWAIT) != 0;
        let (family, sock_type, protocol, shut_wr, peer_slot, peer_addr, src_addr) =
            match self.slots.get(id) {
                Some(Some(e)) => {
                    let peer_slot = match &e.state {
                        InetState::Connected { peer, .. } => *peer,
                        _ => None,
                    };
                    (
                        e.family,
                        e.sock_type,
                        e.protocol,
                        e.shut_wr,
                        peer_slot,
                        e.peer_addr,
                        e.local,
                    )
                }
                _ => return Err(NetError::BadFd),
            };
        if shut_wr {
            return Err(NetError::BrokenPipe);
        }
        if is_dgram_like(sock_type) {
            let target = dest.or(peer_addr).ok_or(NetError::DestAddressRequired)?;
            if !target.is_loopback_reachable() {
                return Err(NetError::NetworkUnreachable);
            }
            if data.len() > MAX_INET_DGRAM {
                return Err(NetError::MessageTooLong);
            }
            let target_norm = target.normalize_loopback();
            // Loopback ICMP / ICMPv6 echo responder (`ping` / `ping6`).
            if (family == AF_INET && protocol == IPPROTO_ICMP)
                || (family == AF_INET6 && protocol == IPPROTO_ICMPV6)
            {
                let reply = match target_norm {
                    InetAddr::V4 { ip, .. } => {
                        build_icmpv4_reply(data, ip, LOOPBACK_IPV4, sock_type == SOCK_RAW)
                    }
                    InetAddr::V6 { ip, .. } => build_icmpv6_reply(data, ip, LOOPBACK_IPV6),
                };
                if let Some(pkt) = reply {
                    if let Some(Some(e)) = self.slots.get_mut(id) {
                        if e.dgram_queue.len() >= MAX_INET_DGRAM_QUEUE {
                            return Err(NetError::WouldBlock);
                        }
                        e.dgram_queue.push(InetDgram {
                            src: target_norm,
                            data: pkt,
                        });
                    }
                }
                return Ok(data.len());
            }
            let src = src_addr.unwrap_or(match target_norm {
                InetAddr::V4 { .. } => InetAddr::V4 {
                    ip: LOOPBACK_IPV4,
                    port: 0,
                },
                InetAddr::V6 { .. } => InetAddr::V6 {
                    ip: LOOPBACK_IPV6,
                    port: 0,
                },
            });
            let netns = self.netns_of(id);
            let dst_id = self.slots.iter().position(|slot| match slot {
                Some(e) if e.sock_type == SOCK_DGRAM && e.netns == netns => {
                    if let Some(la) = e.local {
                        addrs_match_target(la, e.ipv6_v6only, target_norm)
                    } else {
                        false
                    }
                }
                _ => false,
            });
            if let Some(did) = dst_id {
                let keep = filter(did, data).min(data.len());
                if keep == 0 {
                    // Dropped by the receiver's filter; the sender is not told.
                    return Ok(data.len());
                }
                if let Some(Some(dst)) = self.slots.get_mut(did) {
                    if dst.dgram_queue.len() >= MAX_INET_DGRAM_QUEUE {
                        return Err(NetError::WouldBlock);
                    }
                    dst.dgram_queue.push(InetDgram {
                        src,
                        data: data[..keep].to_vec(),
                    });
                }
            }
            return Ok(data.len());
        }

        // SOCK_STREAM send.
        if !matches!(
            self.slots.get(id),
            Some(Some(InetEntry {
                state: InetState::Connected { .. },
                ..
            }))
        ) {
            return Err(NetError::NotConnected);
        }
        let peer_id = peer_slot.ok_or(NetError::BrokenPipe)?;
        let Some(Some(InetEntry {
            state: InetState::Connected { rx, .. },
            ..
        })) = self.slots.get_mut(peer_id)
        else {
            return Err(NetError::BrokenPipe);
        };
        if data.is_empty() {
            return Ok(0);
        }
        if rx.is_full() {
            return Err(NetError::WouldBlock);
        }
        Ok(rx.write(data))
    }

    /// Receives bytes from socket `id`, returning `(bytes_or_full_len, sender_addr)`.
    pub fn recvfrom(
        &mut self,
        id: usize,
        out: &mut [u8],
        flags: i32,
    ) -> Result<(usize, Option<InetAddr>), NetError> {
        let peek = (flags & MSG_PEEK) != 0;
        let trunc = (flags & MSG_TRUNC) != 0;
        let _ = (flags & MSG_DONTWAIT) != 0;

        let (sock_type, shut_rd, peer_slot) = match self.slots.get(id) {
            Some(Some(e)) => {
                let peer_slot = match &e.state {
                    InetState::Connected { peer, .. } => *peer,
                    _ => None,
                };
                (e.sock_type, e.shut_rd, peer_slot)
            }
            _ => return Err(NetError::BadFd),
        };
        if shut_rd {
            return Ok((0, None));
        }
        let peer_shut_wr = peer_slot
            .and_then(|pid| self.slots.get(pid))
            .and_then(|s| s.as_ref())
            .is_some_and(|p| p.shut_wr);

        let Some(Some(e)) = self.slots.get_mut(id) else {
            return Err(NetError::BadFd);
        };
        if is_dgram_like(sock_type) {
            let Some(dg) = e.dgram_queue.first() else {
                return Err(NetError::WouldBlock);
            };
            let full_len = dg.data.len();
            let copy_len = full_len.min(out.len());
            out[..copy_len].copy_from_slice(&dg.data[..copy_len]);
            let src = dg.src;
            if !peek {
                e.dgram_queue.remove(0);
            }
            return Ok((if trunc { full_len } else { copy_len }, Some(src)));
        }

        let peer_addr = e.peer_addr;
        let InetState::Connected { peer, rx } = &mut e.state else {
            return Err(NetError::NotConnected);
        };
        if out.is_empty() {
            return Ok((0, peer_addr));
        }
        if rx.is_empty() {
            return if peer.is_none() || peer_shut_wr {
                Ok((0, peer_addr))
            } else {
                Err(NetError::WouldBlock)
            };
        }
        Ok((rx.read(out, peek), peer_addr))
    }

    /// Shuts down read, write, or both halves of socket `id`.
    pub fn shutdown(&mut self, id: usize, how: i32) -> Result<(), NetError> {
        if !matches!(how, SHUT_RD | SHUT_WR | SHUT_RDWR) {
            return Err(NetError::InvalidArg);
        }
        let Some(Some(e)) = self.slots.get_mut(id) else {
            return Err(NetError::BadFd);
        };
        if e.sock_type == SOCK_STREAM && !matches!(e.state, InetState::Connected { .. }) {
            return Err(NetError::NotConnected);
        }
        if how == SHUT_RD || how == SHUT_RDWR {
            e.shut_rd = true;
        }
        if how == SHUT_WR || how == SHUT_RDWR {
            e.shut_wr = true;
        }
        Ok(())
    }

    /// Returns the local bound endpoint address for socket `id`.
    pub fn getsockname(&self, id: usize) -> Result<InetAddr, NetError> {
        let Some(Some(e)) = self.slots.get(id) else {
            return Err(NetError::BadFd);
        };
        Ok(e.local.unwrap_or(match e.family {
            AF_INET => InetAddr::V4 {
                ip: [0, 0, 0, 0],
                port: 0,
            },
            _ => InetAddr::V6 {
                ip: [0; 16],
                port: 0,
            },
        }))
    }

    /// Returns the connected remote peer address for socket `id`.
    pub fn getpeername(&self, id: usize) -> Result<InetAddr, NetError> {
        let Some(Some(e)) = self.slots.get(id) else {
            return Err(NetError::BadFd);
        };
        e.peer_addr.ok_or(NetError::NotConnected)
    }

    /// Updates a `SOL_SOCKET`, `IPPROTO_TCP`, or `IPPROTO_IPV6` option on socket `id`.
    pub fn setsockopt(
        &mut self,
        id: usize,
        level: i32,
        optname: i32,
        val: &[u8],
    ) -> Result<(), NetError> {
        let Some(Some(e)) = self.slots.get_mut(id) else {
            return Err(NetError::BadFd);
        };
        if matches!(
            (level, optname),
            (SOL_SOCKET, SO_RCVTIMEO | SO_SNDTIMEO)
                | (IPPROTO_IP, _)
                | (IPPROTO_IPV6, _)
                | (IPPROTO_ICMPV6, _)
                | (IPPROTO_RAW, _)
        ) && optname != IPV6_V6ONLY
        {
            return Ok(());
        }
        let v32 = if val.len() >= 4 {
            u32::from_ne_bytes([val[0], val[1], val[2], val[3]])
        } else {
            return Err(NetError::InvalidArg);
        };
        match (level, optname) {
            (SOL_SOCKET, SO_REUSEADDR) => e.reuseaddr = v32 != 0,
            (SOL_SOCKET, SO_BROADCAST | SO_TIMESTAMP) => {}
            (SOL_SOCKET, SO_KEEPALIVE) => e.keepalive = v32 != 0,
            (SOL_SOCKET, SO_RCVBUF) => e.rcvbuf = v32.clamp(256, 1024 * 1024),
            (SOL_SOCKET, SO_SNDBUF) => e.sndbuf = v32.clamp(256, 1024 * 1024),
            (IPPROTO_TCP, TCP_NODELAY) => e.tcp_nodelay = v32 != 0,
            (IPPROTO_IPV6, IPV6_V6ONLY) => e.ipv6_v6only = v32 != 0,
            _ => return Err(NetError::NoProtoOpt),
        }
        Ok(())
    }

    /// Reads a `SOL_SOCKET`, `IPPROTO_TCP`, or `IPPROTO_IPV6` option into `out`.
    pub fn getsockopt(
        &mut self,
        id: usize,
        level: i32,
        optname: i32,
        out: &mut [u8],
    ) -> Result<usize, NetError> {
        let Some(Some(e)) = self.slots.get_mut(id) else {
            return Err(NetError::BadFd);
        };
        if out.len() < 4 {
            return Err(NetError::InvalidArg);
        }
        let val: i32 = match (level, optname) {
            (SOL_SOCKET, SO_REUSEADDR) => i32::from(e.reuseaddr),
            (SOL_SOCKET, SO_TYPE) => e.sock_type,
            (SOL_SOCKET, SO_ERROR) => {
                let err = e.so_error;
                e.so_error = 0;
                err
            }
            (SOL_SOCKET, SO_SNDBUF) => i32::try_from(e.sndbuf).unwrap_or(i32::MAX),
            (SOL_SOCKET, SO_RCVBUF) => i32::try_from(e.rcvbuf).unwrap_or(i32::MAX),
            (SOL_SOCKET, SO_KEEPALIVE) => i32::from(e.keepalive),
            (SOL_SOCKET, SO_ACCEPTCONN) => i32::from(matches!(e.state, InetState::Listening { .. })),
            (SOL_SOCKET, SO_PROTOCOL) => e.protocol,
            (SOL_SOCKET, SO_DOMAIN) => i32::from(e.family),
            (IPPROTO_TCP, TCP_NODELAY) => i32::from(e.tcp_nodelay),
            (IPPROTO_IPV6, IPV6_V6ONLY) => i32::from(e.ipv6_v6only),
            _ => return Err(NetError::NoProtoOpt),
        };
        out[0..4].copy_from_slice(&val.to_ne_bytes());
        Ok(4)
    }

    /// Returns `(readable, writable, hangup)` readiness for socket `id`.
    pub fn poll_ready(&self, id: usize) -> Result<(bool, bool, bool), NetError> {
        let Some(Some(e)) = self.slots.get(id) else {
            return Err(NetError::BadFd);
        };
        if is_dgram_like(e.sock_type) {
            return Ok((!e.dgram_queue.is_empty() || e.shut_rd, !e.shut_wr, false));
        }
        match &e.state {
            InetState::Open => Ok((false, false, false)),
            InetState::Listening { accept_queue } => Ok((!accept_queue.is_empty(), false, false)),
            InetState::Connected { peer, rx } => {
                let peer_info = peer
                    .and_then(|pid| self.slots.get(pid))
                    .and_then(|s| s.as_ref());
                let peer_shut_wr = peer_info.is_some_and(|p| p.shut_wr);
                let peer_full = match peer_info {
                    Some(InetEntry {
                        state: InetState::Connected { rx: prx, .. },
                        ..
                    }) => prx.is_full(),
                    _ => true,
                };
                let readable = !rx.is_empty() || peer.is_none() || peer_shut_wr || e.shut_rd;
                let writable = peer.is_some() && !e.shut_wr && !peer_full;
                let hangup = peer.is_none() || (e.shut_rd && e.shut_wr);
                Ok((readable, writable, hangup))
            }
        }
    }

    /// Returns the number of readable bytes buffered for `FIONREAD`.
    pub fn bytes_available(&self, id: usize) -> Result<usize, NetError> {
        let Some(Some(e)) = self.slots.get(id) else {
            return Err(NetError::BadFd);
        };
        if is_dgram_like(e.sock_type) {
            return Ok(e.dgram_queue.first().map_or(0, |d| d.data.len()));
        }
        match &e.state {
            InetState::Connected { rx, .. } => Ok(rx.len),
            _ => Ok(0),
        }
    }

    /// Updates the non-blocking flag mirrored on socket `id`.
    pub fn set_nonblock(&mut self, id: usize, nonblock: bool) -> Result<(), NetError> {
        let Some(Some(e)) = self.slots.get_mut(id) else {
            return Err(NetError::BadFd);
        };
        e.nonblock = nonblock;
        Ok(())
    }

    /// Returns a snapshot of all bound or connected sockets (for `netstat` / `/proc/net/*`).
    pub fn active_sockets(&self) -> Vec<InetSockInfo> {
        let mut list = Vec::new();
        for e in self.slots.iter().flatten() {
            if let Some(local) = e.local {
                list.push(InetSockInfo {
                    family: e.family,
                    sock_type: e.sock_type,
                    local,
                    peer: e.peer_addr,
                    is_listening: matches!(e.state, InetState::Listening { .. }),
                });
            }
        }
        list
    }
}
