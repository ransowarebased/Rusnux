//! 32-bit device register windows, abstracted so drivers can be tested on the host.

use core::ptr::{read_volatile, write_volatile};

/// A window of 32-bit device registers addressed by byte offset.
pub trait RegisterIo {
    /// Reads the register at byte offset `offset`.
    fn read(&self, offset: usize) -> u32;

    /// Writes `value` to the register at byte offset `offset`.
    fn write(&mut self, offset: usize, value: u32);

    /// Orders earlier memory and register writes before the next register write.
    fn barrier(&mut self) {}

    /// Read-modify-write: clears `clear`, then sets `set`.
    fn update(&mut self, offset: usize, clear: u32, set: u32) {
        let value = self.read(offset);
        self.write(offset, (value & !clear) | set);
    }

    /// Polls until `register & mask == want`, pausing with `pause` between reads.
    fn poll(&self, offset: usize, mask: u32, want: u32, tries: u32, pause: fn()) -> bool {
        for _ in 0..tries {
            if self.read(offset) & mask == want {
                return true;
            }
            pause();
        }
        false
    }
}

/// Memory-mapped register window. Out-of-window accesses read as all ones and
/// drop writes, so a bad catalog offset cannot reach a neighbouring device.
#[derive(Debug)]
pub struct Mmio {
    base: usize,
    size: usize,
}

impl Mmio {
    /// Binds the window `[base, base + size)`.
    ///
    /// # Safety
    /// The range must be mapped as device memory for as long as the value is used,
    /// and no other context may drive the same registers concurrently.
    pub const unsafe fn new(base: usize, size: usize) -> Self {
        Self { base, size }
    }

    fn address(&self, offset: usize) -> Option<usize> {
        (offset.is_multiple_of(4) && offset.checked_add(4)? <= self.size)
            .then(|| self.base.checked_add(offset))?
    }
}

impl RegisterIo for Mmio {
    fn read(&self, offset: usize) -> u32 {
        match self.address(offset) {
            // SAFETY: `address` keeps the aligned access inside the window that
            // the constructor's contract says is mapped.
            Some(addr) => unsafe { read_volatile(addr as *const u32) },
            None => u32::MAX,
        }
    }

    fn write(&mut self, offset: usize, value: u32) {
        if let Some(addr) = self.address(offset) {
            // SAFETY: as in `read`; `&mut self` serialises writers of this handle.
            unsafe { write_volatile(addr as *mut u32, value) };
        }
    }

    fn barrier(&mut self) {
        #[cfg(target_arch = "aarch64")]
        // SAFETY: `dsb sy` only orders memory accesses.
        unsafe {
            core::arch::asm!("dsb sy", options(nostack, preserves_flags));
        }
    }
}

/// Sparse register file for host tests; unwritten registers read as zero.
#[cfg(any(test, feature = "testing"))]
#[derive(Debug, Default)]
pub struct FakeIo {
    /// Register values by byte offset.
    pub regs: std::collections::BTreeMap<usize, u32>,
    /// Every write, in order.
    pub log: std::vec::Vec<(usize, u32)>,
}

#[cfg(any(test, feature = "testing"))]
impl RegisterIo for FakeIo {
    fn read(&self, offset: usize) -> u32 {
        self.regs.get(&offset).copied().unwrap_or(0)
    }

    fn write(&mut self, offset: usize, value: u32) {
        self.log.push((offset, value));
        self.regs.insert(offset, value);
    }
}
