//! Shared network error codes used by both `net/` and `drivers/net/`.

/// Error codes returned by `NetBuf`, `NetDevice`, loopback, and socket protocol operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetError {
    /// Destination buffer or remaining headroom/tailroom is insufficient.
    BufferTooSmall,
    /// Requested length exceeds the available packet bytes.
    InvalidLength,
    /// Network interface link is currently down (`ENETDOWN`).
    LinkDown,
    /// Transmit or receive queue has reached capacity (`ENOBUFS`).
    QueueFull,
    /// Operation cannot complete immediately without blocking (`EAGAIN`).
    WouldBlock,
    /// Requested operation is unsupported by the device or protocol (`EOPNOTSUPP`).
    NotSupported,
    /// Permission denied (`EPERM`).
    PermissionDenied,
    /// Invalid file descriptor or socket slot (`EBADF`).
    BadFd,
    /// Invalid argument (`EINVAL`).
    InvalidArg,
    /// Invalid userspace/buffer address (`EFAULT`).
    Fault,
    /// Too many open sockets (`EMFILE`).
    TooManyFiles,
    /// Descriptor does not refer to a socket (`ENOTSOCK`).
    NotSocket,
    /// Destination address required (`EDESTADDRREQ`).
    DestAddressRequired,
    /// Message too long for the socket/protocol (`EMSGSIZE`).
    MessageTooLong,
    /// Protocol option not available (`ENOPROTOOPT`).
    NoProtoOpt,
    /// Protocol not supported (`EPROTONOSUPPORT`).
    ProtocolNotSupported,
    /// Address family not supported (`EAFNOSUPPORT`).
    AddressFamilyNotSupported,
    /// Address already in use (`EADDRINUSE`).
    AddressInUse,
    /// Cannot assign requested address (`EADDRNOTAVAIL`).
    AddressNotAvailable,
    /// Network is unreachable (`ENETUNREACH`).
    NetworkUnreachable,
    /// Connection reset by peer (`ECONNRESET`).
    ConnectionReset,
    /// No buffer space available (`ENOBUFS`).
    NoBufferSpace,
    /// Socket is already connected (`EISCONN`).
    AlreadyConnected,
    /// Socket is not connected (`ENOTCONN`).
    NotConnected,
    /// Cannot send after transport endpoint shutdown (`ESHUTDOWN`).
    Shutdown,
    /// Connection refused (`ECONNREFUSED`).
    ConnectionRefused,
    /// Broken pipe / peer closed (`EPIPE`).
    BrokenPipe,
    /// No such device (`ENODEV`).
    NoDevice,
}

impl NetError {
    /// Maps this error to its positive Linux AArch64 (`asm-generic`) errno value.
    #[inline]
    pub const fn errno(self) -> i32 {
        match self {
            Self::PermissionDenied => 1,           // EPERM
            Self::BadFd => 9,                      // EBADF
            Self::WouldBlock => 11,                // EAGAIN
            Self::Fault => 14,                     // EFAULT
            Self::NoDevice => 19,                  // ENODEV
            Self::InvalidArg | Self::InvalidLength => 22, // EINVAL
            Self::TooManyFiles => 24,              // EMFILE
            Self::BrokenPipe => 32,                // EPIPE
            Self::NotSocket => 88,                 // ENOTSOCK
            Self::DestAddressRequired => 89,       // EDESTADDRREQ
            Self::MessageTooLong => 90,            // EMSGSIZE
            Self::NoProtoOpt => 92,                // ENOPROTOOPT
            Self::ProtocolNotSupported => 93,      // EPROTONOSUPPORT
            Self::NotSupported => 95,              // EOPNOTSUPP
            Self::AddressFamilyNotSupported => 97, // EAFNOSUPPORT
            Self::AddressInUse => 98,              // EADDRINUSE
            Self::AddressNotAvailable => 99,       // EADDRNOTAVAIL
            Self::LinkDown => 100,                 // ENETDOWN
            Self::NetworkUnreachable => 101,       // ENETUNREACH
            Self::ConnectionReset => 104,          // ECONNRESET
            Self::QueueFull | Self::NoBufferSpace | Self::BufferTooSmall => 105, // ENOBUFS
            Self::AlreadyConnected => 106,         // EISCONN
            Self::NotConnected => 107,             // ENOTCONN
            Self::Shutdown => 108,                 // ESHUTDOWN
            Self::ConnectionRefused => 111,        // ECONNREFUSED
        }
    }

    /// Returns the negative Linux AArch64 syscall error return (`-errno`).
    #[inline]
    pub const fn as_isize(self) -> isize {
        -(self.errno() as isize)
    }
}
