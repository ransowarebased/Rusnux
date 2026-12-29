//! Physical frame allocator (4 KiB granule) with `reserved-memory` exclusion.
//!
//! Tracks usable RAM spans and firmware/device reserved regions declared in
//! the platform device tree (e.g. hypervisor, shared memory, modem, TEE,
//! splash framebuffer, `ramoops`, and the kernel image itself). Does **not**
//! dereference managed physical frames so it stays safe even before full RAM
//! mapping or in self-tests.

use rusnux_arch_aarch64::IrqSafeSpinLock;

use super::{align_down, align_up, PAGE_SIZE};

/// Maximum number of disjoint physical RAM regions tracked by [`FrameAllocator`].
pub const MAX_RAM_REGIONS: usize = 16;
/// Maximum number of reserved physical memory ranges tracked by [`FrameAllocator`].
pub const MAX_RESERVED_REGIONS: usize = 64;
const FREE_STACK_CAP: usize = 1024;

/// Half-open physical address interval `[base, base + size)`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PhysRegion {
    /// Starting physical byte address.
    pub base: u64,
    /// Length of the region in bytes.
    pub size: u64,
}

impl PhysRegion {
    /// Creates a physical region covering `[base, base + size)`.
    pub const fn new(base: u64, size: u64) -> Self {
        Self { base, size }
    }

    /// Returns the exclusive end address (saturating on `u64` overflow).
    pub const fn end(&self) -> u64 {
        self.base.saturating_add(self.size)
    }

    /// Returns `true` if `self` and `other` share at least one byte.
    pub const fn overlaps(&self, other: &Self) -> bool {
        self.base < other.end() && other.base < self.end()
    }
}

/// Summary statistics reported by [`FrameAllocator::stats`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PmmStats {
    /// Total bytes across all registered usable RAM regions.
    pub total_ram_bytes: u64,
    /// Sum of bytes across all registered reserved regions.
    pub reserved_bytes: u64,
    /// Number of 4 KiB frames currently allocated.
    pub allocated_frames: u64,
    /// Number of freed frames held in the recycling stack.
    pub freed_frames_cached: usize,
    /// Number of registered RAM regions.
    pub ram_region_count: usize,
    /// Number of registered reserved regions.
    pub reserved_region_count: usize,
}

/// Range-based physical frame allocator with reserved-region skipping and a
/// recycled-frame stack.
pub struct FrameAllocator {
    ram: [PhysRegion; MAX_RAM_REGIONS],
    ram_count: usize,
    reserved: [PhysRegion; MAX_RESERVED_REGIONS],
    reserved_count: usize,
    cursor_region: usize,
    cursor_addr: u64,
    free_stack: [u64; FREE_STACK_CAP],
    free_top: usize,
    allocated_frames: u64,
}

impl FrameAllocator {
    /// Creates an empty physical frame allocator with no registered RAM or reserved ranges.
    pub const fn new() -> Self {
        Self {
            ram: [PhysRegion::new(0, 0); MAX_RAM_REGIONS],
            ram_count: 0,
            reserved: [PhysRegion::new(0, 0); MAX_RESERVED_REGIONS],
            reserved_count: 0,
            cursor_region: 0,
            cursor_addr: 0,
            free_stack: [0; FREE_STACK_CAP],
            free_top: 0,
            allocated_frames: 0,
        }
    }

    /// Registers a usable physical RAM range. Returns `false` if table is full.
    pub fn add_ram_region(&mut self, base: u64, size: u64) -> bool {
        if size == 0 || self.ram_count >= MAX_RAM_REGIONS {
            return false;
        }
        let aligned_base = align_up(base, PAGE_SIZE);
        let end = align_down(base.saturating_add(size), PAGE_SIZE);
        if end <= aligned_base {
            return false;
        }
        self.ram[self.ram_count] = PhysRegion::new(aligned_base, end - aligned_base);
        if self.ram_count == 0 {
            self.cursor_region = 0;
            self.cursor_addr = aligned_base;
        }
        self.ram_count += 1;
        true
    }

    /// Marks `[base, base + size)` as reserved (page-aligned outward).
    pub fn reserve_region(&mut self, base: u64, size: u64) -> bool {
        if size == 0 || self.reserved_count >= MAX_RESERVED_REGIONS {
            return false;
        }
        let aligned_base = align_down(base, PAGE_SIZE);
        let end = align_up(base.saturating_add(size), PAGE_SIZE);
        if end <= aligned_base {
            return false;
        }
        self.reserved[self.reserved_count] = PhysRegion::new(aligned_base, end - aligned_base);
        self.reserved_count += 1;
        true
    }

    /// Returns the first reserved region overlapping `[base, base + size)`, if any.
    fn overlapping_reserved(&self, base: u64, size: u64) -> Option<PhysRegion> {
        let query = PhysRegion::new(base, size);
        self.reserved[..self.reserved_count]
            .iter()
            .copied()
            .find(|r| r.overlaps(&query))
    }

    /// True if `[base, base + size)` overlaps any registered reserved region.
    pub fn is_reserved(&self, base: u64, size: u64) -> bool {
        self.overlapping_reserved(base, size).is_some()
    }

    /// True if `[base, base + size)` falls fully within some RAM region and
    /// does not intersect any reserved region.
    pub fn is_usable(&self, base: u64, size: u64) -> bool {
        if size == 0 || self.is_reserved(base, size) {
            return false;
        }
        let end = base.saturating_add(size);
        self.ram[..self.ram_count]
            .iter()
            .any(|r| base >= r.base && end <= r.end())
    }

    /// Allocates a single 4 KiB physical frame.
    pub fn alloc_frame(&mut self) -> Option<u64> {
        // Pop recycled frame if available and still non-reserved.
        while self.free_top > 0 {
            self.free_top -= 1;
            let pa = self.free_stack[self.free_top];
            if !self.is_reserved(pa, PAGE_SIZE) {
                self.allocated_frames += 1;
                return Some(pa);
            }
        }
        self.alloc_contiguous(1)
    }

    /// Allocates `count` contiguous 4 KiB physical frames from RAM regions.
    pub fn alloc_contiguous(&mut self, count: usize) -> Option<u64> {
        if count == 0 {
            return None;
        }
        let req_bytes = (count as u64).checked_mul(PAGE_SIZE)?;
        while self.cursor_region < self.ram_count {
            let region = self.ram[self.cursor_region];
            if self.cursor_addr < region.base {
                self.cursor_addr = region.base;
            }
            if self.cursor_addr.saturating_add(req_bytes) > region.end() {
                self.cursor_region += 1;
                if self.cursor_region < self.ram_count {
                    self.cursor_addr = self.ram[self.cursor_region].base;
                }
                continue;
            }
            if let Some(res) = self.overlapping_reserved(self.cursor_addr, req_bytes) {
                self.cursor_addr = align_up(res.end(), PAGE_SIZE);
                continue;
            }
            let pa = self.cursor_addr;
            self.cursor_addr = pa.saturating_add(req_bytes);
            self.allocated_frames += count as u64;
            return Some(pa);
        }
        None
    }

    /// Returns a previously allocated 4 KiB frame to the free cache.
    pub fn free_frame(&mut self, pa: u64) -> bool {
        if (pa & (PAGE_SIZE - 1)) != 0 || self.is_reserved(pa, PAGE_SIZE) {
            return false;
        }
        if self.free_top < FREE_STACK_CAP {
            self.free_stack[self.free_top] = pa;
            self.free_top += 1;
            self.allocated_frames = self.allocated_frames.saturating_sub(1);
            return true;
        }
        false
    }

    /// Returns the total size in bytes across all registered usable RAM regions.
    pub fn total_ram_bytes(&self) -> u64 {
        let mut total = 0u64;
        for r in &self.ram[..self.ram_count] {
            total = total.saturating_add(r.size);
        }
        total
    }

    /// Returns the total size in bytes across all registered reserved regions.
    pub fn reserved_bytes(&self) -> u64 {
        let mut total = 0u64;
        for r in &self.reserved[..self.reserved_count] {
            total = total.saturating_add(r.size);
        }
        total
    }

    /// Returns a snapshot of allocator counters and region counts.
    pub fn stats(&self) -> PmmStats {
        PmmStats {
            total_ram_bytes: self.total_ram_bytes(),
            reserved_bytes: self.reserved_bytes(),
            allocated_frames: self.allocated_frames,
            freed_frames_cached: self.free_top,
            ram_region_count: self.ram_count,
            reserved_region_count: self.reserved_count,
        }
    }
}

impl Default for FrameAllocator {
    fn default() -> Self {
        Self::new()
    }
}

/// Global physical frame allocator instance.
pub static PMM: IrqSafeSpinLock<FrameAllocator> = IrqSafeSpinLock::new(FrameAllocator::new());
