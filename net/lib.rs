#![no_std]
//! Pure-software networking & socket protocol layer (`rusnux-net`):
//! - `netbuf`: fixed-capacity packet buffer, [`NetError`], & [`NetDevice`] trait
//! - `loopback`: minimal `lo` (`127.0.0.1/8`, `::1/128`) interface & `SIOCGIF*` handlers
//! - `netlink`: `AF_NETLINK` message header/attribute codec & `NETLINK_ROUTE` table
//! - `inet`: loopback-only `AF_INET` / `AF_INET6` `SOCK_STREAM` / `SOCK_DGRAM` table

extern crate alloc;

#[cfg(target_arch = "aarch64")]
#[path = "ipv4/af_inet_file.rs"]
pub mod af_inet;
#[cfg(target_arch = "aarch64")]
#[path = "netlink/af_netlink_file.rs"]
pub mod af_netlink;
#[cfg(target_arch = "aarch64")]
#[path = "unix/af_unix.rs"]
pub mod af_unix;
#[path = "ipv4/af_inet.rs"]
pub mod inet;
pub use rusnux_drv_net::loopback;
#[path = "core/rtnetlink.rs"]
pub mod rtnetlink;
#[cfg(target_arch = "aarch64")]
#[path = "core/scm.rs"]
pub mod scm;
#[cfg(target_arch = "aarch64")]
pub mod socket;
#[path = "core/skbuff.rs"]
pub mod netbuf;
#[path = "netlink/af_netlink.rs"]
pub mod netlink;

pub use inet::{
    InetAddr, InetSockInfo, InetSocketTable, AF_INET, AF_INET6, INET_STREAM_BUF_CAP, IPPROTO_ICMP,
    IPPROTO_ICMPV6, IPPROTO_TCP, IPPROTO_UDP, MAX_INET_SOCKS, SOCKADDR_IN6_SIZE, SOCKADDR_IN_SIZE,
    SOCK_RAW,
};
pub use loopback::{
    fill_ifreq_lo_addr, handle_ifreq_ioctl, is_loopback_ipv4, is_loopback_ipv6,
    is_unspecified_ipv4, is_unspecified_ipv6, is_v4_mapped_loopback_ipv6, loopback_interface,
    NetIfInfo, ARPHRD_LOOPBACK, IFF_BROADCAST, IFF_LOOPBACK, IFF_LOWER_UP, IFF_RUNNING, IFF_UP,
    IFNAMSIZ, IFREQ_SIZE, LOOPBACK_FLAGS, LOOPBACK_IFINDEX, LOOPBACK_IPV4, LOOPBACK_IPV4_NETMASK,
    LOOPBACK_IPV4_PREFIX, LOOPBACK_IPV6, LOOPBACK_IPV6_PREFIX, LOOPBACK_MTU, LOOPBACK_NAME,
    LOOPBACK_TXQLEN, PROC_NET_DEV, PROC_NET_IF_INET6, PROC_NET_ROUTE, SIOCGIFADDR, SIOCGIFBRDADDR,
    SIOCGIFCONF, SIOCGIFFLAGS, SIOCGIFHWADDR, SIOCGIFINDEX, SIOCGIFMTU, SIOCGIFNAME,
    SIOCGIFNETMASK, SIOCGIFTXQLEN, SIOCSIFFLAGS, PROC_NET_ARP,
};
pub use netbuf::{NetBuf, NetDevice, NetError, DEFAULT_MTU, MAX_PACKET_SIZE};
pub use netlink::{
    handle_rtnetlink_request, IfAddrMsg, IfInfoMsg, NetlinkSocketTable, NlAttr, NlAttrIter,
    NlMsgBuilder, NlMsgHdr, RtMsg, AF_NETLINK, MAX_NETLINK_SOCKS, NETLINK_GENERIC,
    NETLINK_KOBJECT_UEVENT, NETLINK_ROUTE, RTM_GETADDR, RTM_GETLINK, RTM_GETNEIGH, RTM_GETROUTE,
    RTM_GETRULE, RTM_NEWADDR, RTM_NEWLINK, RTM_NEWROUTE,
};

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;
    use netlink::{NLM_F_DUMP, NLM_F_REQUEST, NLMSG_DONE, NLMSG_ERROR};

    #[test]
    fn loopback_ifreq_ioctls() {
        let mut ifreq = [0u8; IFREQ_SIZE];
        ifreq[0..2].copy_from_slice(b"lo");
        handle_ifreq_ioctl(SIOCGIFFLAGS, &mut ifreq).unwrap();
        let flags = u16::from_ne_bytes([ifreq[16], ifreq[17]]);
        assert_eq!(u32::from(flags), LOOPBACK_FLAGS & 0xffff);

        handle_ifreq_ioctl(SIOCGIFADDR, &mut ifreq).unwrap();
        assert_eq!(&ifreq[20..24], &[127, 0, 0, 1]);

        handle_ifreq_ioctl(SIOCGIFNETMASK, &mut ifreq).unwrap();
        assert_eq!(&ifreq[20..24], &[255, 0, 0, 0]);

        handle_ifreq_ioctl(SIOCGIFMTU, &mut ifreq).unwrap();
        assert_eq!(u32::from_ne_bytes(ifreq[16..20].try_into().unwrap()), 65536);

        handle_ifreq_ioctl(SIOCGIFINDEX, &mut ifreq).unwrap();
        assert_eq!(u32::from_ne_bytes(ifreq[16..20].try_into().unwrap()), 1);

        let mut bad = [0u8; IFREQ_SIZE];
        bad[0..4].copy_from_slice(b"eth0");
        assert_eq!(handle_ifreq_ioctl(SIOCGIFFLAGS, &mut bad), Err(NetError::NoDevice));

        let mut by_idx = [0u8; IFREQ_SIZE];
        by_idx[16..20].copy_from_slice(&1u32.to_ne_bytes());
        handle_ifreq_ioctl(SIOCGIFNAME, &mut by_idx).unwrap();
        assert_eq!(&by_idx[0..3], b"lo\0");
    }

    #[test]
    fn netlink_route_dumps_and_peek_trunc() {
        let mut nl = NetlinkSocketTable::new();
        let id = nl.create(3 /* SOCK_RAW */, NETLINK_ROUTE).unwrap();
        nl.bind(id, 0, 0).unwrap();
        let (pid, _) = nl.getsockname(id).unwrap();
        assert_ne!(pid, 0);

        for req_type in [RTM_GETLINK, RTM_GETADDR, RTM_GETROUTE, RTM_GETNEIGH, RTM_GETRULE] {
            let mut req = [0u8; 32];
            let mut b = NlMsgBuilder::new(&mut req, req_type, NLM_F_REQUEST | NLM_F_DUMP, 7, 0)
                .unwrap();
            let _ = b.push_raw(&[0u8; 16]);
            let len = b.finish();
            assert_eq!(nl.send(id, &req[..len]), Ok(len));

            let mut small = [0u8; 16];
            let (full_len, src_pid, _) = nl.recv(id, &mut small, 0x02 | 0x20).unwrap();
            assert_eq!(src_pid, 0);
            assert!(full_len >= NlMsgHdr::SIZE);

            let mut buf = vec![0u8; full_len];
            let (got, _, _) = nl.recv(id, &mut buf, 0).unwrap();
            assert_eq!(got, full_len);

            let mut off = 0;
            let mut saw_done = false;
            let mut saw_reply = false;
            while off + NlMsgHdr::SIZE <= buf.len() {
                let (hdr, _) = NlMsgHdr::parse(&buf[off..]).unwrap();
                if hdr.nlmsg_type == NLMSG_DONE {
                    saw_done = true;
                } else if req_type == RTM_GETLINK && hdr.nlmsg_type == RTM_NEWLINK {
                    saw_reply = true;
                } else if req_type == RTM_GETADDR && hdr.nlmsg_type == RTM_NEWADDR {
                    saw_reply = true;
                } else if req_type == RTM_GETROUTE && hdr.nlmsg_type == RTM_NEWROUTE {
                    saw_reply = true;
                }
                off += netlink::nlmsg_align(hdr.nlmsg_len as usize);
            }
            assert!(saw_done);
            if matches!(req_type, RTM_GETLINK | RTM_GETADDR | RTM_GETROUTE) {
                assert!(saw_reply);
            }
        }

        // Write attempt returns NLMSG_ERROR(-EPERM).
        let mut req = [0u8; 32];
        let mut b = NlMsgBuilder::new(&mut req, RTM_NEWLINK, NLM_F_REQUEST, 9, 0).unwrap();
        let _ = b.push_raw(&[0u8; 16]);
        let len = b.finish();
        nl.send(id, &req[..len]).unwrap();
        let mut resp = Vec::new();
        resp.resize(64, 0);
        let (n, _, _) = nl.recv(id, &mut resp, 0).unwrap();
        let (hdr, payload) = NlMsgHdr::parse(&resp[..n]).unwrap();
        assert_eq!(hdr.nlmsg_type, NLMSG_ERROR);
        assert_eq!(i32::from_ne_bytes(payload[0..4].try_into().unwrap()), -1);
        nl.close(id);
    }

    #[test]
    fn inet_loopback_tcp_udp_and_errors() {
        let mut tbl = InetSocketTable::new();
        let srv = tbl.create(AF_INET, inet::SOCK_STREAM, 0).unwrap();
        let cli = tbl.create(AF_INET, inet::SOCK_STREAM, 0).unwrap();

        // External host => ENETUNREACH.
        let ext = InetAddr::V4 {
            ip: [8, 8, 8, 8],
            port: 53,
        };
        assert_eq!(tbl.connect(cli, ext), Err(NetError::NetworkUnreachable));
        assert_eq!(tbl.bind(srv, ext), Err(NetError::AddressNotAvailable));

        // No listener => ECONNREFUSED.
        let local_addr = InetAddr::V4 {
            ip: [127, 0, 0, 1],
            port: 12345,
        };
        assert_eq!(tbl.connect(cli, local_addr), Err(NetError::ConnectionRefused));

        // Bind/listen/connect/accept/echo/shutdown EOF.
        tbl.bind(srv, local_addr).unwrap();
        tbl.listen(srv, 2).unwrap();
        tbl.connect(cli, local_addr).unwrap();
        let (acc, peer) = tbl.accept_with_peer(srv).unwrap();
        assert_eq!(peer.unwrap().family(), AF_INET);
        assert_eq!(tbl.sendto(cli, b"hello", None, 0), Ok(5));
        assert_eq!(tbl.bytes_available(acc), Ok(5));
        let mut buf = [0u8; 16];
        assert_eq!(tbl.recvfrom(acc, &mut buf, 0x02).unwrap().0, 5); // MSG_PEEK
        assert_eq!(&buf[..5], b"hello");
        assert_eq!(tbl.recvfrom(acc, &mut buf, 0).unwrap().0, 5);
        tbl.shutdown(cli, 1 /* SHUT_WR */).unwrap();
        assert_eq!(tbl.recvfrom(acc, &mut buf, 0).unwrap().0, 0); // EOF
        assert_eq!(tbl.sendto(cli, b"x", None, 0), Err(NetError::BrokenPipe));

        // UDP loopback + dual-stack IPv6 listener test.
        let u1 = tbl.create(AF_INET6, inet::SOCK_DGRAM, 0).unwrap();
        let u2 = tbl.create(AF_INET, inet::SOCK_DGRAM, 0).unwrap();
        tbl.bind(u1, InetAddr::V6 { ip: [0; 16], port: 23456 }).unwrap();
        let (n, _) = (
            tbl.sendto(
                u2,
                b"dgram",
                Some(InetAddr::V4 { ip: [127, 0, 0, 1], port: 23456 }),
                0,
            )
            .unwrap(),
            (),
        );
        assert_eq!(n, 5);
        let (rn, src) = tbl.recvfrom(u1, &mut buf, 0).unwrap();
        assert_eq!(&buf[..rn], b"dgram");
        assert!(src.is_some());

        for id in [acc, cli, srv, u1, u2] {
            tbl.close(id);
        }
    }

    #[test]
    fn inet_loopback_icmp_and_icmpv6_echo() {
        let mut tbl = InetSocketTable::new();
        let p4 = tbl.create(AF_INET, SOCK_RAW, IPPROTO_ICMP).unwrap();
        let ext4 = InetAddr::V4 { ip: [8, 8, 8, 8], port: 0 };
        let lo4 = InetAddr::V4 { ip: [127, 0, 0, 1], port: 0 };
        let mut req = [0u8; 16];
        req[0] = 8; // ICMP_ECHO
        req[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        req[6..8].copy_from_slice(&0x0001u16.to_be_bytes());
        req[8..12].copy_from_slice(b"ping");
        assert_eq!(tbl.sendto(p4, &req, Some(ext4), 0), Err(NetError::NetworkUnreachable));
        assert_eq!(tbl.sendto(p4, &req, Some(lo4), 0), Ok(16));
        let mut out = [0u8; 64];
        let (n, src) = tbl.recvfrom(p4, &mut out, 0).unwrap();
        assert_eq!(n, 36); // 20B IPv4 + 16B ICMP
        assert_eq!(src, Some(lo4));
        assert_eq!(out[0], 0x45);
        assert_eq!(out[9], IPPROTO_ICMP as u8);
        assert_eq!(out[20], 0); // ICMP_ECHOREPLY
        assert_eq!(&out[28..32], b"ping");

        let p6 = tbl.create(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6).unwrap();
        let lo6 = InetAddr::V6 { ip: LOOPBACK_IPV6, port: 0 };
        req[0] = 128; // ICMP6_ECHO_REQUEST
        assert_eq!(tbl.sendto(p6, &req, Some(lo6), 0), Ok(16));
        let (n6, src6) = tbl.recvfrom(p6, &mut out, 0).unwrap();
        assert_eq!(n6, 16);
        assert_eq!(src6, Some(lo6));
        assert_eq!(out[0], 129); // ICMP6_ECHO_REPLY
        assert_eq!(&out[8..12], b"ping");

        tbl.close(p4);
        tbl.close(p6);
    }
}
