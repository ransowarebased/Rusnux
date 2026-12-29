use alloc::boxed::Box;

/// Fixed-capacity byte ring buffer heap-allocated to keep kernel stack tiny.
pub(crate) struct ByteRing {
    buf: Box<[u8]>,
    head: usize,
    tail: usize,
    len: usize,
}

impl ByteRing {
    pub(crate) fn new(cap: usize) -> Self {
        let v = alloc::vec![0; cap];
        Self {
            buf: v.into_boxed_slice(),
            head: 0,
            tail: 0,
            len: 0,
        }
    }

    pub(crate) fn cap(&self) -> usize {
        self.buf.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(crate) fn is_full(&self) -> bool {
        self.len >= self.buf.len()
    }

    pub(crate) fn write(&mut self, data: &[u8]) -> usize {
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

    pub(crate) fn read(&mut self, out: &mut [u8]) -> usize {
        let cap = self.buf.len();
        let n = out.len().min(self.len);
        for dst in &mut out[..n] {
            *dst = self.buf[self.head];
            self.head = (self.head + 1) % cap;
            self.len -= 1;
        }
        n
    }
}
