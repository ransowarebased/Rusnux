// Socket constants (`AF_UNIX`, `AF_INET`, `AF_INET6`, `AF_NETLINK`).
pub(crate) const AF_UNIX: i32 = 1;
pub(crate) const AF_INET: i32 = 2;
pub(crate) const AF_INET6: i32 = 10;
pub(crate) const AF_NETLINK: i32 = 16;
pub(crate) const SOCK_STREAM: i32 = 1;
pub(crate) const SOCK_CLOEXEC: i32 = 0o2_000_000;
