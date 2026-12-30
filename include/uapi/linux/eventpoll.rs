//! `epoll` constants and `struct epoll_event`, as in Linux
//! `include/uapi/linux/eventpoll.h`.

/// `epoll_create1` flag, the value of `O_CLOEXEC`.
pub const EPOLL_CLOEXEC: i32 = 0o2_000_000;

/// `epoll_ctl`: add a descriptor to the interest list.
pub const EPOLL_CTL_ADD: i32 = 1;
/// `epoll_ctl`: remove a descriptor.
pub const EPOLL_CTL_DEL: i32 = 2;
/// `epoll_ctl`: change the events of a descriptor.
pub const EPOLL_CTL_MOD: i32 = 3;

/// Readable.
pub const EPOLLIN: u32 = 0x001;
/// Urgent data.
pub const EPOLLPRI: u32 = 0x002;
/// Writable.
pub const EPOLLOUT: u32 = 0x004;
/// Error, reported even if not asked for.
pub const EPOLLERR: u32 = 0x008;
/// Hang up, reported even if not asked for.
pub const EPOLLHUP: u32 = 0x010;

/// `struct epoll_event` with natural alignment, 16 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EpollEvent {
    /// Bitmask of `EPOLL*` events.
    pub events: u32,
    /// Padding before `data`.
    pub _pad: u32,
    /// Opaque user data (`epoll_data_t`).
    pub data: u64,
}

impl EpollEvent {
    /// An event with its padding cleared.
    pub const fn new(events: u32, data: u64) -> Self {
        Self {
            events,
            _pad: 0,
            data,
        }
    }
}

/// `struct epoll_event` as x86-64 packs it, 12 bytes.
#[repr(C, packed)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EpollEventPacked {
    /// Bitmask of `EPOLL*` events.
    pub events: u32,
    /// Opaque user data (`epoll_data_t`).
    pub data: u64,
}

impl EpollEventPacked {
    /// An event in the packed layout.
    pub const fn new(events: u32, data: u64) -> Self {
        Self { events, data }
    }
}

const _: () = {
    assert!(core::mem::size_of::<EpollEvent>() == 16);
    assert!(core::mem::size_of::<EpollEventPacked>() == 12);
};

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};

    #[test]
    fn epoll_event_layouts() {
        assert_eq!(size_of::<EpollEvent>(), 16);
        assert_eq!(offset_of!(EpollEvent, data), 8);
        assert_eq!(size_of::<EpollEventPacked>(), 12);
        assert_eq!(offset_of!(EpollEventPacked, data), 4);
    }
}
