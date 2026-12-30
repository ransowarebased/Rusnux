//! Minimal clean-room loopback interface (`lo`) metadata, address helpers, and
//! Linux `SIOCGIF*` `struct ifreq` ioctl handlers (`#![no_std]`).

use rusnux_linux::net_error::NetError;

/// Interface index assigned to the loopback device (`lo`).
pub const LOOPBACK_IFINDEX: u32 = 1;
/// Canonical interface name for the loopback device.
pub const LOOPBACK_NAME: &str = "lo";
/// Loopback interface MTU in bytes.
pub const LOOPBACK_MTU: u32 = 65536;
/// Default transmit queue length reported for `lo`.
pub const LOOPBACK_TXQLEN: u32 = 1000;
/// Loopback IPv4 address (`127.0.0.1`).
pub const LOOPBACK_IPV4: [u8; 4] = [127, 0, 0, 1];
/// Loopback IPv4 prefix length (`/8`).
pub const LOOPBACK_IPV4_PREFIX: u8 = 8;
/// Loopback IPv4 subnet mask (`255.0.0.0`).
pub const LOOPBACK_IPV4_NETMASK: [u8; 4] = [255, 0, 0, 0];
/// Loopback IPv6 address (`::1`).
pub const LOOPBACK_IPV6: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
/// Loopback IPv6 prefix length (`/128`).
pub const LOOPBACK_IPV6_PREFIX: u8 = 128;

/// Interface is administratively up (`IFF_UP`).
pub const IFF_UP: u32 = 0x1;
/// Interface supports broadcast (`IFF_BROADCAST`).
pub const IFF_BROADCAST: u32 = 0x2;
/// Interface is a loopback device (`IFF_LOOPBACK`).
pub const IFF_LOOPBACK: u32 = 0x8;
/// Resources allocated and link is running (`IFF_RUNNING`).
pub const IFF_RUNNING: u32 = 0x40;
/// Driver signals L1 up (`IFF_LOWER_UP`).
pub const IFF_LOWER_UP: u32 = 0x1_0000;
/// Combined interface flags reported for `lo`.
pub const LOOPBACK_FLAGS: u32 = IFF_UP | IFF_LOOPBACK | IFF_RUNNING | IFF_LOWER_UP;

/// ARP hardware type for loopback devices (`ARPHRD_LOOPBACK`).
pub const ARPHRD_LOOPBACK: u16 = 772;

/// IPv4 address family (`AF_INET`).
const AF_INET: u16 = 2;

/// Length of `ifr_name` inside Linux `struct ifreq` (`IFNAMSIZ`).
pub const IFNAMSIZ: usize = 16;
/// Total size in bytes of Linux AArch64 `struct ifreq`.
pub const IFREQ_SIZE: usize = 40;

/// Get interface name by `ifr_ifindex` (`SIOCGIFNAME`).
pub const SIOCGIFNAME: u32 = 0x8910;
/// Get interface list (`SIOCGIFCONF`).
pub const SIOCGIFCONF: u32 = 0x8912;
/// Get interface flags (`SIOCGIFFLAGS`).
pub const SIOCGIFFLAGS: u32 = 0x8913;
/// Set interface flags (`SIOCSIFFLAGS`).
pub const SIOCSIFFLAGS: u32 = 0x8914;
/// Get IPv4 interface address (`SIOCGIFADDR`).
pub const SIOCGIFADDR: u32 = 0x8915;
/// Get IPv4 broadcast address (`SIOCGIFBRDADDR`).
pub const SIOCGIFBRDADDR: u32 = 0x8919;
/// Get IPv4 subnet mask (`SIOCGIFNETMASK`).
pub const SIOCGIFNETMASK: u32 = 0x891b;
/// Get interface MTU (`SIOCGIFMTU`).
pub const SIOCGIFMTU: u32 = 0x8921;
/// Get hardware address (`SIOCGIFHWADDR`).
pub const SIOCGIFHWADDR: u32 = 0x8927;
/// Get interface index (`SIOCGIFINDEX`).
pub const SIOCGIFINDEX: u32 = 0x8933;
/// Get transmit queue length (`SIOCGIFTXQLEN`).
pub const SIOCGIFTXQLEN: u32 = 0x8942;

/// Static snapshot describing a kernel network interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetIfInfo {
    /// Interface index (`1` for `lo`).
    pub index: u32,
    /// Interface name (e.g., `"lo"`).
    pub name: &'static str,
    /// Bitmask of `IFF_*` flags.
    pub flags: u32,
    /// Maximum transmission unit in bytes.
    pub mtu: u32,
    /// ARP hardware address family (`ARPHRD_*`).
    pub hw_type: u16,
    /// Six-byte link-layer address (all zeroes for `lo`).
    pub mac: [u8; 6],
    /// Assigned IPv4 address.
    pub ipv4: [u8; 4],
    /// IPv4 CIDR prefix length.
    pub ipv4_prefix: u8,
    /// IPv4 netmask matching `ipv4_prefix`.
    pub ipv4_netmask: [u8; 4],
    /// Assigned IPv6 address.
    pub ipv6: [u8; 16],
    /// IPv6 CIDR prefix length.
    pub ipv6_prefix: u8,
    /// Transmit queue length.
    pub txqlen: u32,
}

/// Returns the descriptor for the built-in loopback interface (`lo`).
pub const fn loopback_interface() -> NetIfInfo {
    NetIfInfo {
        index: LOOPBACK_IFINDEX,
        name: LOOPBACK_NAME,
        flags: LOOPBACK_FLAGS,
        mtu: LOOPBACK_MTU,
        hw_type: ARPHRD_LOOPBACK,
        mac: [0; 6],
        ipv4: LOOPBACK_IPV4,
        ipv4_prefix: LOOPBACK_IPV4_PREFIX,
        ipv4_netmask: LOOPBACK_IPV4_NETMASK,
        ipv6: LOOPBACK_IPV6,
        ipv6_prefix: LOOPBACK_IPV6_PREFIX,
        txqlen: LOOPBACK_TXQLEN,
    }
}

/// Returns `true` if `ip` lies in `127.0.0.0/8`.
#[inline]
pub const fn is_loopback_ipv4(ip: [u8; 4]) -> bool {
    ip[0] == 127
}

/// Returns `true` if `ip` is `0.0.0.0`.
#[inline]
pub const fn is_unspecified_ipv4(ip: [u8; 4]) -> bool {
    ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] == 0
}

/// Returns `true` if `ip` is `::1`.
#[inline]
pub const fn is_loopback_ipv6(ip: [u8; 16]) -> bool {
    ip[0] == 0
        && ip[1] == 0
        && ip[2] == 0
        && ip[3] == 0
        && ip[4] == 0
        && ip[5] == 0
        && ip[6] == 0
        && ip[7] == 0
        && ip[8] == 0
        && ip[9] == 0
        && ip[10] == 0
        && ip[11] == 0
        && ip[12] == 0
        && ip[13] == 0
        && ip[14] == 0
        && ip[15] == 1
}

/// Returns `true` if `ip` is `::`.
#[inline]
pub const fn is_unspecified_ipv6(ip: [u8; 16]) -> bool {
    ip[0] == 0
        && ip[1] == 0
        && ip[2] == 0
        && ip[3] == 0
        && ip[4] == 0
        && ip[5] == 0
        && ip[6] == 0
        && ip[7] == 0
        && ip[8] == 0
        && ip[9] == 0
        && ip[10] == 0
        && ip[11] == 0
        && ip[12] == 0
        && ip[13] == 0
        && ip[14] == 0
        && ip[15] == 0
}

/// Returns `true` if `ip` is an IPv4-mapped loopback address (`::ffff:127.0.0.0/8`).
#[inline]
pub const fn is_v4_mapped_loopback_ipv6(ip: [u8; 16]) -> bool {
    ip[0] == 0
        && ip[1] == 0
        && ip[2] == 0
        && ip[3] == 0
        && ip[4] == 0
        && ip[5] == 0
        && ip[6] == 0
        && ip[7] == 0
        && ip[8] == 0
        && ip[9] == 0
        && ip[10] == 0xff
        && ip[11] == 0xff
        && ip[12] == 127
}

fn ifreq_name(ifreq: &[u8]) -> &[u8] {
    let end = ifreq[..IFNAMSIZ]
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(IFNAMSIZ);
    &ifreq[..end]
}

fn write_sockaddr_in(dst: &mut [u8], ip: [u8; 4]) {
    dst[0..16].fill(0);
    dst[0..2].copy_from_slice(&AF_INET.to_ne_bytes());
    dst[4..8].copy_from_slice(&ip);
}

/// Handles a Linux `SIOCGIF*` / `SIOCSIFFLAGS` ioctl against an AArch64 40-byte
/// `struct ifreq` buffer containing the interface name (or `ifr_ifindex`).
pub fn handle_ifreq_ioctl(cmd: u32, ifreq: &mut [u8]) -> Result<(), NetError> {
    if ifreq.len() < IFREQ_SIZE {
        return Err(NetError::InvalidArg);
    }
    let lo = loopback_interface();
    if cmd == SIOCGIFNAME {
        let idx = u32::from_ne_bytes([ifreq[16], ifreq[17], ifreq[18], ifreq[19]]);
        if idx != lo.index {
            return Err(NetError::NoDevice);
        }
        ifreq[..IFNAMSIZ].fill(0);
        let nb = lo.name.as_bytes();
        ifreq[..nb.len()].copy_from_slice(nb);
        return Ok(());
    }
    if ifreq_name(ifreq) != lo.name.as_bytes() {
        return Err(NetError::NoDevice);
    }
    match cmd {
        SIOCGIFFLAGS => {
            let flags = (lo.flags & 0xffff) as u16;
            ifreq[16..18].copy_from_slice(&flags.to_ne_bytes());
            Ok(())
        }
        SIOCSIFFLAGS => {
            // Loopback stays administratively up; accept no-op flag updates cleanly.
            Ok(())
        }
        SIOCGIFADDR => {
            write_sockaddr_in(&mut ifreq[16..32], lo.ipv4);
            Ok(())
        }
        SIOCGIFNETMASK => {
            write_sockaddr_in(&mut ifreq[16..32], lo.ipv4_netmask);
            Ok(())
        }
        SIOCGIFBRDADDR => {
            write_sockaddr_in(&mut ifreq[16..32], [0, 0, 0, 0]);
            Ok(())
        }
        SIOCGIFMTU => {
            ifreq[16..20].copy_from_slice(&lo.mtu.to_ne_bytes());
            Ok(())
        }
        SIOCGIFHWADDR => {
            ifreq[16..32].fill(0);
            ifreq[16..18].copy_from_slice(&lo.hw_type.to_ne_bytes());
            Ok(())
        }
        SIOCGIFINDEX => {
            ifreq[16..20].copy_from_slice(&lo.index.to_ne_bytes());
            Ok(())
        }
        SIOCGIFTXQLEN => {
            ifreq[16..20].copy_from_slice(&lo.txqlen.to_ne_bytes());
            Ok(())
        }
        _ => Err(NetError::NotSupported),
    }
}

/// Formats a single `lo` `struct ifreq` entry for `SIOCGIFCONF`.
pub fn fill_ifreq_lo_addr(ifreq: &mut [u8]) -> Result<(), NetError> {
    if ifreq.len() < IFREQ_SIZE {
        return Err(NetError::BufferTooSmall);
    }
    ifreq[..IFREQ_SIZE].fill(0);
    let nb = LOOPBACK_NAME.as_bytes();
    ifreq[..nb.len()].copy_from_slice(nb);
    write_sockaddr_in(&mut ifreq[16..32], LOOPBACK_IPV4);
    Ok(())
}

/// Contents of `/proc/net/dev` reporting the built-in loopback interface.
pub const PROC_NET_DEV: &str = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:       0       0    0    0    0     0          0         0        0       0    0    0    0     0       0          0
";

/// Contents of `/proc/net/route` (empty routing table with standard header).
pub const PROC_NET_ROUTE: &str =
    "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n";

/// Contents of `/proc/net/if_inet6` reporting `::1/128` on `lo`.
pub const PROC_NET_IF_INET6: &str =
    "00000000000000000000000000000001 01 80 10 80       lo\n";

/// Contents of `/proc/net/arp` (empty ARP cache with standard header).
pub const PROC_NET_ARP: &str =
    "IP address       HW type     Flags       HW address            Mask     Device\n";
