//! Fixed-size log storage protected by the printk state lock.

use super::LOG_RING_SIZE;

pub(super) struct RingBuffer {
    buf: [u8; LOG_RING_SIZE],
    head: usize,
    len: usize,
}

impl RingBuffer {
    pub(super) const fn new() -> Self {
        Self {
            buf: [0; LOG_RING_SIZE],
            head: 0,
            len: 0,
        }
    }

    pub(super) fn push_bytes(&mut self, data: &[u8]) {
        for &b in data {
            self.buf[self.head] = b;
            self.head = (self.head + 1) % LOG_RING_SIZE;
            if self.len < LOG_RING_SIZE {
                self.len += 1;
            }
        }
    }

    pub(super) fn copy_out(&self, out: &mut [u8]) -> usize {
        let count = self.len.min(out.len());
        let start = (self.head + LOG_RING_SIZE - self.len) % LOG_RING_SIZE;
        for i in 0..count {
            out[i] = self.buf[(start + i) % LOG_RING_SIZE];
        }
        count
    }

    pub(super) fn len(&self) -> usize {
        self.len
    }

    pub(super) fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
    }
}
