//! Adreno 6xx Command Processor (CP) ringbuffer (`RPTR` / `WPTR`) state machine.

/// Default dword count for an Adreno CP ringbuffer (must be power of two).
pub const DEFAULT_CP_RB_DWORDS: usize = 8192;

/// Error returned when creating or reserving space in a [`CpRingBuffer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RingBufferError {
    /// Ringbuffer size is zero or not a power of two.
    NotPowerOfTwo,
    /// Not enough free dwords remain to reserve the requested packet.
    Full,
    /// Requested packet length equals or exceeds the ringbuffer capacity.
    TooLarge,
    /// Ringbuffer base GPU address is not 256-byte aligned.
    UnalignedAddress,
}

/// Manages software `wptr` / `rptr` tracking for an Adreno CP ringbuffer.
///
/// Register offsets are supplied via [`crate::kgsl::AdrenoProfile`] (`cp_rb_rptr_offset`,
/// `cp_rb_rptr_addr_lo`, `cp_rb_rptr_addr_hi`).
/// TODO(re): confirm `CP_RB_BASE`, `CP_RB_BASE_HI`, `CP_RB_CNTL`, and `CP_RB_WPTR` offsets.
pub struct CpRingBuffer {
    base_gpu_addr: u64,
    size_dwords: usize,
    wptr: u32,
    rptr: u32,
    last_timestamp: u32,
}

impl CpRingBuffer {
    /// Creates a new ringbuffer descriptor at `base_gpu_addr` with `size_dwords` capacity.
    ///
    /// Returns [`RingBufferError::NotPowerOfTwo`] if `size_dwords` is zero or not a power of
    /// two, or [`RingBufferError::UnalignedAddress`] if `base_gpu_addr` is not 256-byte aligned.
    pub const fn new(base_gpu_addr: u64, size_dwords: usize) -> Result<Self, RingBufferError> {
        if size_dwords == 0 || !size_dwords.is_power_of_two() {
            return Err(RingBufferError::NotPowerOfTwo);
        }
        if (base_gpu_addr & 0xff) != 0 {
            return Err(RingBufferError::UnalignedAddress);
        }
        Ok(Self {
            base_gpu_addr,
            size_dwords,
            wptr: 0,
            rptr: 0,
            last_timestamp: 0,
        })
    }

    /// Returns the base GPU virtual address of the ringbuffer.
    pub const fn base_gpu_addr(&self) -> u64 {
        self.base_gpu_addr
    }

    /// Returns the ringbuffer capacity in 32-bit dwords.
    pub const fn size_dwords(&self) -> usize {
        self.size_dwords
    }

    /// Returns the current software write pointer (`WPTR`), in dwords.
    pub const fn wptr(&self) -> u32 {
        self.wptr
    }

    /// Returns the cached hardware read pointer (`RPTR`), in dwords.
    pub const fn rptr(&self) -> u32 {
        self.rptr
    }

    /// Returns the timestamp assigned to the most recently reserved packet.
    pub const fn last_timestamp(&self) -> u32 {
        self.last_timestamp
    }

    /// Updates cached `rptr` read from hardware or shadow memory.
    pub fn sync_rptr(&mut self, hw_rptr: u32) {
        self.rptr = hw_rptr & ((self.size_dwords - 1) as u32);
    }

    /// Returns the number of dwords currently available for reservation (one slot kept empty).
    pub const fn free_dwords(&self) -> usize {
        let mask = self.size_dwords - 1;
        let used = (self.wptr as usize).wrapping_sub(self.rptr as usize) & mask;
        mask - used
    }

    /// Advances `wptr` by `dwords` for a command packet submission, returning `(old_wptr, new_wptr, ts)`.
    pub fn reserve_packet(&mut self, dwords: usize) -> Result<(u32, u32, u32), RingBufferError> {
        if dwords >= self.size_dwords {
            return Err(RingBufferError::TooLarge);
        }
        if dwords > self.free_dwords() {
            return Err(RingBufferError::Full);
        }
        let old = self.wptr;
        let mask = (self.size_dwords - 1) as u32;
        self.wptr = self.wptr.wrapping_add(dwords as u32) & mask;
        self.last_timestamp = self.last_timestamp.wrapping_add(1);
        Ok((old, self.wptr, self.last_timestamp))
    }

    /// Returns `true` when `wptr` equals the cached `rptr`.
    pub const fn is_idle(&self) -> bool {
        self.wptr == self.rptr
    }
}
