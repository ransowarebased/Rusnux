//! Fixed-capacity `no_std` FIFO ring buffer.

/// Fixed-capacity `no_std` FIFO ring buffer storing up to `N` elements of type `T`.
pub struct RingBuf<T: Copy, const N: usize> {
    buf: [Option<T>; N],
    head: usize,
    tail: usize,
    len: usize,
}

impl<T: Copy, const N: usize> Default for RingBuf<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Copy, const N: usize> RingBuf<T, N> {
    /// Creates an empty ring buffer with capacity `N`.
    pub const fn new() -> Self {
        Self {
            buf: [None; N],
            head: 0,
            tail: 0,
            len: 0,
        }
    }

    /// Returns the number of elements currently stored.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the buffer contains no elements.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` if the buffer has reached capacity `N`.
    pub const fn is_full(&self) -> bool {
        self.len == N
    }

    /// Returns the fixed buffer capacity `N`.
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Enqueues `item` at the tail, returning `Err(item)` if full or `N == 0`.
    pub fn push(&mut self, item: T) -> Result<(), T> {
        if N == 0 || self.len == N {
            return Err(item);
        }
        self.buf[self.tail] = Some(item);
        self.tail = (self.tail + 1) % N;
        self.len += 1;
        Ok(())
    }

    /// Pushes `item` back onto the head, returning `Err(item)` if full or `N == 0`.
    pub fn push_front(&mut self, item: T) -> Result<(), T> {
        if N == 0 || self.len == N {
            return Err(item);
        }
        self.head = if self.head == 0 { N - 1 } else { self.head - 1 };
        self.buf[self.head] = Some(item);
        self.len += 1;
        Ok(())
    }

    /// Dequeues the oldest element from the head, or returns `None` when empty.
    pub fn pop(&mut self) -> Option<T> {
        if self.len == 0 {
            return None;
        }
        let item = self.buf[self.head].take();
        self.head = (self.head + 1) % N;
        self.len -= 1;
        item
    }

    /// Returns a shared reference to the oldest element without removing it.
    pub fn peek(&self) -> Option<&T> {
        if self.len == 0 {
            return None;
        }
        self.buf[self.head].as_ref()
    }

    /// Removes all elements and resets head, tail, and length to zero.
    pub fn clear(&mut self) {
        self.buf.fill(None);
        self.head = 0;
        self.tail = 0;
        self.len = 0;
    }
}
