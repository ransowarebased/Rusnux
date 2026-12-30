//! Persistent circular console buffer compatible with `pstore`/`ramoops`.
//!
//! The header uses signature `0x4347_4244` (`"DBGC"`)
//! matching the `persistent_ram_buffer` wire layout so warm-reboot dumps from
//! bootloaders, recovery environments, or memory reads can inspect early boot logs directly.

use core::ptr::{read_volatile, write_volatile};

use rusnux_drv_console::{ConsoleDriver, ConsoleError};

/// Little-endian `"DBGC"` persistent RAM buffer signature.
pub const RAMOOPS_CONSOLE_SIG: u32 = 0x4347_4244;

/// On-RAM header preceding the circular byte buffer.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RamoopsHeader {
    /// Magic signature (`RAMOOPS_CONSOLE_SIG` = `0x4347_4244` / `"DBGC"`).
    pub sig: u32,
    /// Write cursor offset inside `data[]` (`0..capacity`).
    pub start: u32,
    /// Valid bytes stored in `data[]` (`0..=capacity`).
    pub size: u32,
}

impl RamoopsHeader {
    /// Size of [`RamoopsHeader`] in bytes.
    pub const SIZE: usize = core::mem::size_of::<Self>();
}

/// Persistent circular RAM console compatible with `pstore`/`ramoops`.
pub struct RamoopsConsole {
    base: usize,
    total_size: usize,
    capacity: usize,
    preserve_existing: bool,
    initialized: bool,
}

impl RamoopsConsole {
    /// Create a ramoops console over `[base, base + total_size)`.
    /// If `preserve_existing` is true and a valid `"DBGC"` header is found,
    /// new writes append to the existing ring so previous boot logs are kept.
    ///
    /// # Safety
    /// `[base, base + total_size)` must be valid, mapped, writable RAM aligned to
    /// `align_of::<RamoopsHeader>()`, with no conflicting unsynchronized writer while this
    /// console is used.
    pub const unsafe fn new(base: usize, total_size: usize, preserve_existing: bool) -> Self {
        let capacity = total_size.saturating_sub(RamoopsHeader::SIZE);
        Self {
            base,
            total_size,
            capacity,
            preserve_existing,
            initialized: false,
        }
    }

    /// Returns the base address of the ramoops buffer, including the header.
    pub fn base(&self) -> usize {
        self.base
    }

    /// Returns the start address of the circular data area immediately after the header.
    pub const fn data_base(&self) -> usize {
        self.base + RamoopsHeader::SIZE
    }

    /// Returns the total region size in bytes, including [`RamoopsHeader::SIZE`].
    pub const fn total_size(&self) -> usize {
        self.total_size
    }

    /// Returns the usable ring buffer capacity in bytes (excluding the header).
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    #[inline]
    fn header_ptr(&self) -> *mut RamoopsHeader {
        self.base as *mut RamoopsHeader
    }

    /// Performs a volatile read of the on-RAM [`RamoopsHeader`].
    pub fn read_header(&self) -> RamoopsHeader {
        // SAFETY: Upheld by the `unsafe fn` constructor contract: `[base, base + total_size)` is
        // mapped writable RAM aligned to `align_of::<RamoopsHeader>()` (and `init()` checks size).
        unsafe { read_volatile(self.header_ptr()) }
    }

    fn write_header(&self, hdr: RamoopsHeader) {
        // SAFETY: Upheld by the `unsafe fn` constructor contract: `[base, base + total_size)` is
        // mapped writable RAM aligned to `align_of::<RamoopsHeader>()` with no conflicting writer.
        unsafe { write_volatile(self.header_ptr(), hdr) }
    }

    /// Resets the ring header to an empty buffer with [`RAMOOPS_CONSOLE_SIG`] and marks the
    /// console initialized.
    pub fn clear(&mut self) {
        self.write_header(RamoopsHeader {
            sig: RAMOOPS_CONSOLE_SIG,
            start: 0,
            size: 0,
        });
        self.initialized = true;
    }

    /// Cleans the header and the last `len` bytes written starting at `prev_start`
    /// out of the data cache so warm resets can observe them.
    pub fn clean_written(&self, prev_start: usize, len: usize) {
        #[cfg(target_arch = "aarch64")]
        {
            use rusnux_arch_aarch64::cacheflush;
            if self.base == 0 || self.total_size <= RamoopsHeader::SIZE {
                return;
            }
            cacheflush::clean_dcache_range(self.base, RamoopsHeader::SIZE.max(64));
            if self.capacity == 0 || len == 0 {
                return;
            }
            let data = self.data_base();
            let written = len.min(self.capacity);
            let off = prev_start % self.capacity;
            let first = written.min(self.capacity - off);
            cacheflush::clean_dcache_range(data + off, first);
            if written > first {
                cacheflush::clean_dcache_range(data, written - first);
            }
        }
        #[cfg(not(target_arch = "aarch64"))]
        let _ = (prev_start, len);
    }

    /// Appends `s`, flushes ordering barriers, and cleans the touched cache lines.
    pub fn write_str_clean(&mut self, s: &str) {
        let prev_start = self.read_header().start as usize;
        self.write_str(s);
        self.flush();
        self.clean_written(prev_start, s.len());
    }

    /// Flushes ordering barriers and cleans the ring header cache line.
    pub fn flush_clean(&mut self) {
        self.flush();
        #[cfg(target_arch = "aarch64")]
        if self.base != 0 {
            rusnux_arch_aarch64::cacheflush::clean_dcache_range(
                self.base,
                RamoopsHeader::SIZE.max(64),
            );
        }
    }

    /// Copy the live ring contents in chronological order into `out`.
    /// Returns the number of bytes copied.
    pub fn dump_to(&self, out: &mut [u8]) -> usize {
        let hdr = self.read_header();
        if hdr.sig != RAMOOPS_CONSOLE_SIG || self.capacity == 0 {
            return 0;
        }
        let valid = (hdr.size as usize).min(self.capacity);
        let start = (hdr.start as usize) % self.capacity;
        let to_copy = valid.min(out.len());
        let first_idx = if valid == self.capacity {
            (start + (valid - to_copy)) % self.capacity
        } else {
            valid - to_copy
        };

        let data = self.data_base();
        for (i, dst) in out[..to_copy].iter_mut().enumerate() {
            let idx = (first_idx + i) % self.capacity;
            // SAFETY: `idx < self.capacity`, so `data + idx` lies within the caller-guaranteed
            // mapped region `[base + RamoopsHeader::SIZE, base + total_size)`.
            *dst = unsafe { read_volatile((data + idx) as *const u8) };
        }
        to_copy
    }
}

impl ConsoleDriver for RamoopsConsole {
    fn init(&mut self) -> Result<(), ConsoleError> {
        if self.base == 0 || self.total_size <= RamoopsHeader::SIZE {
            return Err(ConsoleError::InvalidConfig);
        }
        let hdr = self.read_header();
        let valid = hdr.sig == RAMOOPS_CONSOLE_SIG
            && (hdr.start as usize) < self.capacity
            && (hdr.size as usize) <= self.capacity;
        if !(self.preserve_existing && valid) {
            self.clear();
        } else {
            self.initialized = true;
        }
        Ok(())
    }

    fn write_byte(&mut self, byte: u8) {
        if !self.initialized || self.capacity == 0 {
            return;
        }
        let mut hdr = self.read_header();
        if hdr.sig != RAMOOPS_CONSOLE_SIG {
            hdr = RamoopsHeader {
                sig: RAMOOPS_CONSOLE_SIG,
                start: 0,
                size: 0,
            };
        }
        let idx = (hdr.start as usize) % self.capacity;
        // SAFETY: `idx < self.capacity`, so `data_base() + idx` lies within the caller-guaranteed
        // mapped writable ramoops region `[base + RamoopsHeader::SIZE, base + total_size)`.
        unsafe { write_volatile((self.data_base() + idx) as *mut u8, byte) };

        let next = (idx + 1) % self.capacity;
        hdr.start = next as u32;
        if (hdr.size as usize) < self.capacity {
            hdr.size += 1;
        }
        self.write_header(hdr);
    }

    fn write_str(&mut self, s: &str) {
        for b in s.bytes() {
            self.write_byte(b);
        }
    }

    fn read_byte(&mut self) -> Option<u8> {
        // Ramoops is an output/diagnostic ring; use `dump_to()` to inspect contents.
        None
    }

    fn flush(&mut self) {
        // Ensure prior stores to persistent RAM complete before reset/panic.
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    }
}
