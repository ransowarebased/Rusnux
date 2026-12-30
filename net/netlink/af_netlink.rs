//! Linux `AF_NETLINK` message header & attribute builder/parser (`no_std`).
//!
//! Used by network managers, device managers, wireless daemons, and CLI tools.

#[path = "../core/rtnetlink.rs"]
pub mod route;

pub use route::{
    handle_rtnetlink_request, IfAddrMsg, IfInfoMsg, NetlinkSocketTable, RtMsg, MAX_NETLINK_SOCKS,
    RTM_DELADDR, RTM_DELLINK, RTM_DELROUTE, RTM_GETADDR, RTM_GETLINK, RTM_GETNEIGH, RTM_GETROUTE,
    RTM_GETRULE, RTM_NEWADDR, RTM_NEWLINK, RTM_NEWNEIGH, RTM_NEWROUTE, RTM_NEWRULE,
};

/// Netlink socket address family (`AF_NETLINK`).
pub const AF_NETLINK: u16 = 16;

/// Routing and link configuration Netlink protocol (`NETLINK_ROUTE`).
pub const NETLINK_ROUTE: u32 = 0;
/// Netfilter subsystem Netlink protocol (`NETLINK_NETFILTER`).
pub const NETLINK_NETFILTER: u32 = 12;
/// Kernel object uevent broadcast protocol (`NETLINK_KOBJECT_UEVENT`).
pub const NETLINK_KOBJECT_UEVENT: u32 = 15;
/// Generic Netlink protocol family (`NETLINK_GENERIC`, e.g., `nl80211`).
pub const NETLINK_GENERIC: u32 = 16;

/// Marks a request message (`NLM_F_REQUEST`).
pub const NLM_F_REQUEST: u16 = 0x01;
/// Indicates a multipart message terminated by [`NLMSG_DONE`] (`NLM_F_MULTI`).
pub const NLM_F_MULTI: u16 = 0x02;
/// Requests an acknowledgement error packet (`NLM_F_ACK`).
pub const NLM_F_ACK: u16 = 0x04;
/// Requests that the request message be echoed back (`NLM_F_ECHO`).
pub const NLM_F_ECHO: u16 = 0x08;
/// Convenience mask for dump requests (`NLM_F_ROOT | NLM_F_MATCH`).
pub const NLM_F_DUMP: u16 = 0x300;

/// No-op message to be ignored (`NLMSG_NOOP`).
pub const NLMSG_NOOP: u16 = 0x1;
/// Error/acknowledgement response message (`NLMSG_ERROR`).
pub const NLMSG_ERROR: u16 = 0x2;
/// Terminates a multipart message sequence (`NLMSG_DONE`).
pub const NLMSG_DONE: u16 = 0x3;
/// Indicates lost data due to buffer overrun (`NLMSG_OVERRUN`).
pub const NLMSG_OVERRUN: u16 = 0x4;

/// Byte alignment granularity for Netlink message headers and payloads.
pub const NLMSG_ALIGNTO: usize = 4;
/// Byte alignment granularity for Netlink attributes (`nlattr`).
pub const NLA_ALIGNTO: usize = 4;

/// Rounds `len` up to the next [`NLMSG_ALIGNTO`]-byte boundary.
#[inline]
pub const fn nlmsg_align(len: usize) -> usize {
    (len + NLMSG_ALIGNTO - 1) & !(NLMSG_ALIGNTO - 1)
}

/// Rounds `len` up to the next [`NLA_ALIGNTO`]-byte boundary.
#[inline]
pub const fn nla_align(len: usize) -> usize {
    (len + NLA_ALIGNTO - 1) & !(NLA_ALIGNTO - 1)
}

/// ABI-exact `struct nlmsghdr` (16 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NlMsgHdr {
    /// Total message length in bytes, including this header.
    pub nlmsg_len: u32,
    /// Message content type or control code (e.g., `NLMSG_*`).
    pub nlmsg_type: u16,
    /// Bitmask of `NLM_F_*` flags.
    pub nlmsg_flags: u16,
    /// Caller-assigned sequence number.
    pub nlmsg_seq: u32,
    /// Sending port ID (`0` for the kernel).
    pub nlmsg_pid: u32,
}

impl NlMsgHdr {
    /// Encoded size of [`NlMsgHdr`] in bytes (`16`).
    pub const SIZE: usize = core::mem::size_of::<Self>();

    /// Parses a native-endian Netlink header and returns `(header, payload)`.
    pub fn parse(bytes: &[u8]) -> Option<(Self, &[u8])> {
        if bytes.len() < Self::SIZE {
            return None;
        }
        let hdr = Self {
            nlmsg_len: u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            nlmsg_type: u16::from_ne_bytes([bytes[4], bytes[5]]),
            nlmsg_flags: u16::from_ne_bytes([bytes[6], bytes[7]]),
            nlmsg_seq: u32::from_ne_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            nlmsg_pid: u32::from_ne_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
        };
        let total = hdr.nlmsg_len as usize;
        if total < Self::SIZE || total > bytes.len() {
            return None;
        }
        Some((hdr, &bytes[Self::SIZE..total]))
    }

    /// Serializes this header into the first [`Self::SIZE`] bytes of `out`.
    pub fn write_to(&self, out: &mut [u8]) -> bool {
        if out.len() < Self::SIZE {
            return false;
        }
        out[0..4].copy_from_slice(&self.nlmsg_len.to_ne_bytes());
        out[4..6].copy_from_slice(&self.nlmsg_type.to_ne_bytes());
        out[6..8].copy_from_slice(&self.nlmsg_flags.to_ne_bytes());
        out[8..12].copy_from_slice(&self.nlmsg_seq.to_ne_bytes());
        out[12..16].copy_from_slice(&self.nlmsg_pid.to_ne_bytes());
        true
    }
}

/// ABI-exact `struct nlattr` (4 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NlAttr {
    /// Total attribute length in bytes, including this header (unpadded).
    pub nla_len: u16,
    /// Attribute type code and `NLA_F_*` modifier bits.
    pub nla_type: u16,
}

impl NlAttr {
    /// Encoded size of [`NlAttr`] in bytes (`4`).
    pub const SIZE: usize = core::mem::size_of::<Self>();
    /// Mask extracting the attribute type ID without flag bits (`NLA_TYPE_MASK`).
    pub const TYPE_MASK: u16 = 0x3fff;
}

/// Zero-alloc iterator over Netlink attributes in a message payload.
pub struct NlAttrIter<'a> {
    buf: &'a [u8],
}

impl<'a> NlAttrIter<'a> {
    /// Creates an iterator starting at the beginning of `payload`.
    pub const fn new(payload: &'a [u8]) -> Self {
        Self { buf: payload }
    }
}

impl<'a> Iterator for NlAttrIter<'a> {
    type Item = (NlAttr, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.buf.len() < NlAttr::SIZE {
            return None;
        }
        let nla_len = u16::from_ne_bytes([self.buf[0], self.buf[1]]);
        let nla_type = u16::from_ne_bytes([self.buf[2], self.buf[3]]);
        let len = nla_len as usize;
        if len < NlAttr::SIZE || len > self.buf.len() {
            return None;
        }
        let payload = &self.buf[NlAttr::SIZE..len];
        let step = nla_align(len).min(self.buf.len());
        self.buf = &self.buf[step..];
        Some((NlAttr { nla_len, nla_type }, payload))
    }
}

/// Builds a Netlink message directly into a caller-provided byte slice.
pub struct NlMsgBuilder<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> NlMsgBuilder<'a> {
    /// Initializes a Netlink message header at the start of `buf`.
    pub fn new(buf: &'a mut [u8], msg_type: u16, flags: u16, seq: u32, pid: u32) -> Option<Self> {
        if buf.len() < NlMsgHdr::SIZE {
            return None;
        }
        let hdr = NlMsgHdr {
            nlmsg_len: NlMsgHdr::SIZE as u32,
            nlmsg_type: msg_type,
            nlmsg_flags: flags,
            nlmsg_seq: seq,
            nlmsg_pid: pid,
        };
        hdr.write_to(buf);
        Some(Self {
            buf,
            pos: NlMsgHdr::SIZE,
        })
    }

    /// Appends raw payload bytes, zero-padding to [`NLMSG_ALIGNTO`].
    pub fn push_raw(&mut self, payload: &[u8]) -> bool {
        let aligned = nlmsg_align(payload.len());
        if self.pos + aligned > self.buf.len() {
            return false;
        }
        self.buf[self.pos..self.pos + payload.len()].copy_from_slice(payload);
        for b in &mut self.buf[self.pos + payload.len()..self.pos + aligned] {
            *b = 0;
        }
        self.pos += aligned;
        true
    }

    /// Appends a [`NlAttr`] with `attr_type` and `payload`, zero-padding to [`NLA_ALIGNTO`].
    pub fn push_attr(&mut self, attr_type: u16, payload: &[u8]) -> bool {
        let total = NlAttr::SIZE + payload.len();
        let aligned = nla_align(total);
        if self.pos + aligned > self.buf.len() {
            return false;
        }
        self.buf[self.pos..self.pos + 2].copy_from_slice(&(total as u16).to_ne_bytes());
        self.buf[self.pos + 2..self.pos + 4].copy_from_slice(&attr_type.to_ne_bytes());
        self.buf[self.pos + NlAttr::SIZE..self.pos + total].copy_from_slice(payload);
        for b in &mut self.buf[self.pos + total..self.pos + aligned] {
            *b = 0;
        }
        self.pos += aligned;
        true
    }

    /// Appends a native-endian `u32` Netlink attribute.
    pub fn push_attr_u32(&mut self, attr_type: u16, val: u32) -> bool {
        self.push_attr(attr_type, &val.to_ne_bytes())
    }

    /// Appends a single `u8` Netlink attribute.
    pub fn push_attr_u8(&mut self, attr_type: u16, val: u8) -> bool {
        self.push_attr(attr_type, &[val])
    }

    /// Writes the final `nlmsg_len` into the header and returns the total encoded byte count.
    pub fn finish(self) -> usize {
        self.buf[0..4].copy_from_slice(&(self.pos as u32).to_ne_bytes());
        self.pos
    }
}
