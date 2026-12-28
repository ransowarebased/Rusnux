#![no_std]
//! Pure-software networking & socket protocol layer (`rusnux-net`):
//! - `netbuf`: fixed-capacity packet buffer & `NetDevice` trait
//! - `netlink`: `AF_NETLINK` message header & attribute builder/parser

#[path = "core/netbuf.rs"]
pub mod netbuf;
pub mod netlink;

pub use netbuf::{NetBuf, NetDevice, NetError, DEFAULT_MTU};
pub use netlink::{
    NlAttr, NlAttrIter, NlMsgBuilder, NlMsgHdr, AF_NETLINK, NETLINK_GENERIC,
    NETLINK_KOBJECT_UEVENT, NETLINK_ROUTE,
};
