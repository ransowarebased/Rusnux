use core::mem::size_of;
// `poll` / `ppoll` event flags (Linux AArch64 ABI).
pub const POLLNVAL: i16 = 0x0020;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct PollFd {
    pub fd: i32,
    pub events: i16,
    pub revents: i16,
}

const _: () = {
    assert!(size_of::<PollFd>() == 8);
};

impl PollFd {
    pub fn update(&mut self, poll: impl FnOnce(i32, i16) -> i16) {
        self.revents = if self.fd < 0 {
            0
        } else {
            poll(self.fd, self.events)
        };
    }
}
