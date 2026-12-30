//! Clean `no_std` coalescing free-list kernel heap implementing `GlobalAlloc`.

use core::alloc::{GlobalAlloc, Layout};
use core::mem;
use core::ptr::{self, NonNull};

use rusnux_arch_aarch64::IrqSafeSpinLock;

#[repr(C)]
struct FreeNode {
    size: usize,
    next: Option<NonNull<FreeNode>>,
}

#[repr(C)]
struct AllocHeader {
    /// Total byte span of the allocation starting at the header address,
    /// including [`HEADER_SIZE`], the requested payload (rounded to [`MIN_ALIGN`]),
    /// and any absorbed trailing fragment smaller than [`MIN_BLOCK_SIZE`].
    size: usize,
}

const MIN_BLOCK_SIZE: usize = mem::size_of::<FreeNode>();
const MIN_ALIGN: usize = mem::align_of::<FreeNode>();
const HEADER_SIZE: usize = mem::size_of::<AllocHeader>();

const _: () = assert!(MIN_ALIGN.is_power_of_two());
const _: () = assert!(mem::align_of::<AllocHeader>() <= MIN_ALIGN);
const _: () = assert!(HEADER_SIZE.is_multiple_of(MIN_ALIGN));
const _: () = assert!(MIN_BLOCK_SIZE >= HEADER_SIZE);
const _: () = assert!(MIN_BLOCK_SIZE.is_multiple_of(MIN_ALIGN));

/// Allocator utilization and fragmentation counters for [`LinkedListHeap`] / [`KernelHeap`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeapStats {
    /// Total usable bytes contributed by initialized/added regions.
    pub total_bytes: usize,
    /// Bytes currently accounted as allocated.
    pub used_bytes: usize,
    /// Sum of all free-list block sizes currently available.
    pub free_bytes: usize,
    /// High-water mark of [`Self::used_bytes`] observed since initialization.
    pub peak_used_bytes: usize,
    /// Cumulative number of successful allocations.
    pub alloc_count: usize,
    /// Cumulative number of deallocations.
    pub free_count: usize,
    /// Number of disjoint blocks currently on the free list.
    pub free_blocks: usize,
}

#[inline]
const fn align_up_checked(val: usize, align: usize) -> Option<usize> {
    let mask = align - 1;
    match val.checked_add(mask) {
        Some(v) => Some(v & !mask),
        None => None,
    }
}

/// Address-sorted singly-linked free-list allocator with full neighbor coalescing.
pub struct LinkedListHeap {
    head: Option<NonNull<FreeNode>>,
    total_bytes: usize,
    used_bytes: usize,
    peak_used_bytes: usize,
    alloc_count: usize,
    free_count: usize,
}

// SAFETY: Callers synchronize access (e.g., via `IrqSafeSpinLock` in `KernelHeap`).
unsafe impl Send for LinkedListHeap {}

impl LinkedListHeap {
    /// Creates an empty heap with no backing memory regions.
    pub const fn empty() -> Self {
        Self {
            head: None,
            total_bytes: 0,
            used_bytes: 0,
            peak_used_bytes: 0,
            alloc_count: 0,
            free_count: 0,
        }
    }

    /// Initializes the heap over `[start, start + size)`.
    ///
    /// # Safety
    /// The memory region must be valid, writable, uniquely owned by this heap,
    /// and remain valid for the heap's entire lifetime.
    pub unsafe fn init(&mut self, start: *mut u8, size: usize) {
        self.head = None;
        self.total_bytes = 0;
        self.used_bytes = 0;
        self.peak_used_bytes = 0;
        self.alloc_count = 0;
        self.free_count = 0;
        // SAFETY: The caller hands the allocator an exclusively owned region.
        unsafe { self.add_region(start, size) };
    }

    /// Adds a contiguous backing region into the free list.
    ///
    /// # Safety
    /// Same safety contract as [`Self::init`]; must not overlap existing regions.
    pub unsafe fn add_region(&mut self, start: *mut u8, size: usize) {
        let raw_addr = start as usize;
        let Some(aligned_addr) = align_up_checked(raw_addr, MIN_ALIGN) else {
            return;
        };
        let padding = aligned_addr.saturating_sub(raw_addr);
        if size <= padding {
            return;
        }
        let usable = (size - padding) & !(MIN_ALIGN - 1);
        if usable < MIN_BLOCK_SIZE || aligned_addr.checked_add(usable).is_none() {
            return;
        }
        self.total_bytes = self.total_bytes.saturating_add(usable);
        // SAFETY: The caller hands the allocator an exclusively owned region.
        unsafe { self.insert_free_block(aligned_addr, usable) };
    }

    fn normalized_layout(layout: Layout) -> Option<(usize, usize)> {
        let align = layout.align().max(MIN_ALIGN);
        if !align.is_power_of_two() {
            return None;
        }
        let min_payload = layout.size().max(MIN_BLOCK_SIZE - HEADER_SIZE);
        let size = align_up_checked(min_payload, MIN_ALIGN)?;
        if size.checked_add(HEADER_SIZE)? < MIN_BLOCK_SIZE {
            return None;
        }
        Some((size, align))
    }

    /// Allocates memory matching `layout`.
    pub fn allocate(&mut self, layout: Layout) -> Option<NonNull<u8>> {
        let (size, align) = Self::normalized_layout(layout)?;
        let mut prev: Option<NonNull<FreeNode>> = None;
        let mut curr = self.head;

        while let Some(node_ptr) = curr {
            let node_addr = node_ptr.as_ptr() as usize;
            // SAFETY: Every node reachable from `self.head` is a live, aligned `FreeNode`
            // residing in exclusively owned heap memory while the caller holds exclusive `&mut self`.
            let (node_size, node_next) = unsafe {
                let node = node_ptr.as_ref();
                (node.size, node.next)
            };

            let Some(node_end) = node_addr.checked_add(node_size) else {
                prev = curr;
                curr = node_next;
                continue;
            };

            let Some(header_end_min) = node_addr.checked_add(HEADER_SIZE) else {
                prev = curr;
                curr = node_next;
                continue;
            };
            let Some(initial_start) = align_up_checked(header_end_min, align) else {
                prev = curr;
                curr = node_next;
                continue;
            };
            let Some(initial_header) = initial_start.checked_sub(HEADER_SIZE) else {
                prev = curr;
                curr = node_next;
                continue;
            };
            let front_pad = initial_header.saturating_sub(node_addr);

            // If front padding is non-zero but smaller than a FreeNode, skip
            // to the next aligned offset that leaves room for a free header.
            let (actual_start, header_addr, actual_front_pad) =
                if front_pad != 0 && front_pad < MIN_BLOCK_SIZE {
                    let Some(bumped_min) = node_addr
                        .checked_add(MIN_BLOCK_SIZE)
                        .and_then(|v| v.checked_add(HEADER_SIZE))
                    else {
                        prev = curr;
                        curr = node_next;
                        continue;
                    };
                    let Some(bumped_start) = align_up_checked(bumped_min, align) else {
                        prev = curr;
                        curr = node_next;
                        continue;
                    };
                    let Some(bumped_header) = bumped_start.checked_sub(HEADER_SIZE) else {
                        prev = curr;
                        curr = node_next;
                        continue;
                    };
                    (bumped_start, bumped_header, bumped_header - node_addr)
                } else {
                    (initial_start, initial_header, front_pad)
                };

            let Some(alloc_end) = actual_start.checked_add(size) else {
                prev = curr;
                curr = node_next;
                continue;
            };

            if alloc_end <= node_end {
                let back_pad = node_end - alloc_end;

                // Unlink the original node.
                match prev {
                    Some(mut p) => {
                        // SAFETY: `prev` is a live, aligned `FreeNode` in the same free list,
                        // distinct from `curr` and exclusively borrowed through `&mut self`.
                        unsafe { p.as_mut().next = node_next };
                    }
                    None => self.head = node_next,
                }

                // Return front padding (if any) back to the free list.
                if actual_front_pad >= MIN_BLOCK_SIZE {
                    // SAFETY: `[node_addr, node_addr + actual_front_pad)` is a disjoint subrange
                    // of the just-unlinked free block and is properly aligned for `FreeNode`.
                    unsafe { self.insert_free_block(node_addr, actual_front_pad) };
                }

                // Return trailing padding (if large enough) back to free list;
                // otherwise absorb tiny remainder into this allocation's recorded header size.
                let charged_size = if back_pad >= MIN_BLOCK_SIZE {
                    // SAFETY: `[alloc_end, alloc_end + back_pad)` is a disjoint subrange
                    // of the just-unlinked free block and is properly aligned for `FreeNode`.
                    unsafe { self.insert_free_block(alloc_end, back_pad) };
                    alloc_end - header_addr
                } else {
                    node_end - header_addr
                };

                // SAFETY: `header_addr` is aligned to `MIN_ALIGN >= align_of::<AllocHeader>()`
                // and `[header_addr, actual_start)` lies exclusively inside this allocated block.
                unsafe {
                    ptr::write(header_addr as *mut AllocHeader, AllocHeader { size: charged_size });
                }

                self.used_bytes = self.used_bytes.saturating_add(charged_size);
                if self.used_bytes > self.peak_used_bytes {
                    self.peak_used_bytes = self.used_bytes;
                }
                self.alloc_count = self.alloc_count.saturating_add(1);
                return NonNull::new(actual_start as *mut u8);
            }

            prev = curr;
            curr = node_next;
        }
        None
    }

    /// Returns a previously allocated block to the free list and coalesces neighbors.
    ///
    /// # Safety
    /// `ptr` and `layout` must match an active allocation from this heap.
    pub unsafe fn deallocate(&mut self, ptr: NonNull<u8>, layout: Layout) {
        let Some((min_payload, _)) = Self::normalized_layout(layout) else {
            return;
        };
        let Some(header_addr) = (ptr.as_ptr() as usize).checked_sub(HEADER_SIZE) else {
            return;
        };
        if !header_addr.is_multiple_of(MIN_ALIGN) {
            return;
        }
        // SAFETY: `ptr` comes from an active allocation created by `allocate`, which
        // wrote an initialized `AllocHeader` immediately before `ptr` at `header_addr`.
        let charged_size = unsafe { ptr::read(header_addr as *const AllocHeader).size };
        let Some(min_charged) = min_payload.checked_add(HEADER_SIZE) else {
            return;
        };
        if charged_size < min_charged
            || charged_size < MIN_BLOCK_SIZE
            || !charged_size.is_multiple_of(MIN_ALIGN)
            || header_addr.checked_add(charged_size).is_none()
        {
            return;
        }
        self.used_bytes = self.used_bytes.saturating_sub(charged_size);
        self.free_count = self.free_count.saturating_add(1);
        // SAFETY: `[header_addr, header_addr + charged_size)` is the exact exclusive span
        // removed from the free list when `ptr` was allocated.
        unsafe { self.insert_free_block(header_addr, charged_size) };
    }

    /// Inserts `[addr, addr + size)` into the address-ordered free list and
    /// merges immediately adjacent predecessor and successor blocks.
    ///
    /// # Safety
    /// `[addr, addr + size)` must be valid, writable, non-overlapping with any live
    /// allocation or existing free-list node, and when `size >= MIN_BLOCK_SIZE`,
    /// `addr` must be aligned to `MIN_ALIGN`.
    unsafe fn insert_free_block(&mut self, addr: usize, mut size: usize) {
        if size < MIN_BLOCK_SIZE {
            return;
        }

        let mut prev: Option<NonNull<FreeNode>> = None;
        let mut curr = self.head;

        while let Some(node_ptr) = curr {
            let node_addr = node_ptr.as_ptr() as usize;
            if node_addr > addr {
                break;
            }
            prev = curr;
            // SAFETY: The locked free list contains live, aligned FreeNode entries.
            curr = unsafe { node_ptr.as_ref().next };
        }

        // Coalesce with successor if directly adjacent.
        if let Some(next_ptr) = curr {
            let next_addr = next_ptr.as_ptr() as usize;
            // SAFETY: The locked free list contains live, aligned FreeNode entries.
            let (next_size, next_next) = unsafe {
                let n = next_ptr.as_ref();
                (n.size, n.next)
            };
            if addr.checked_add(size) == Some(next_addr) {
                if let Some(merged) = size.checked_add(next_size) {
                    size = merged;
                    curr = next_next;
                }
            }
        }

        // Coalesce with predecessor if directly adjacent.
        if let Some(mut prev_ptr) = prev {
            let prev_addr = prev_ptr.as_ptr() as usize;
            // SAFETY: The locked free list contains live, aligned FreeNode entries.
            let prev_size = unsafe { prev_ptr.as_ref().size };
            if prev_addr.checked_add(prev_size) == Some(addr) {
                if let Some(merged) = prev_size.checked_add(size) {
                    // SAFETY: The locked free list contains live, aligned FreeNode entries.
                    unsafe {
                        prev_ptr.as_mut().size = merged;
                        prev_ptr.as_mut().next = curr;
                    }
                    return;
                }
            }
            let new_ptr = addr as *mut FreeNode;
            // SAFETY: The aligned free region has room for the new list node.
            unsafe {
                ptr::write(new_ptr, FreeNode { size, next: curr });
                prev_ptr.as_mut().next = NonNull::new(new_ptr);
            }
        } else {
            let new_ptr = addr as *mut FreeNode;
            // SAFETY: The aligned free region has room for the new list node.
            unsafe { ptr::write(new_ptr, FreeNode { size, next: curr }) };
            self.head = NonNull::new(new_ptr);
        }
    }

    /// Returns allocator utilization and fragmentation metrics.
    pub fn stats(&self) -> HeapStats {
        let mut free_bytes = 0usize;
        let mut free_blocks = 0usize;
        let mut curr = self.head;
        while let Some(node_ptr) = curr {
            // SAFETY: Every node reachable from `self.head` is a live, aligned `FreeNode`
            // and `&self` prevents concurrent mutation.
            let n = unsafe { node_ptr.as_ref() };
            free_bytes = free_bytes.saturating_add(n.size);
            free_blocks = free_blocks.saturating_add(1);
            curr = n.next;
        }
        HeapStats {
            total_bytes: self.total_bytes,
            used_bytes: self.used_bytes,
            free_bytes,
            peak_used_bytes: self.peak_used_bytes,
            alloc_count: self.alloc_count,
            free_count: self.free_count,
            free_blocks,
        }
    }
}

/// Thread-safe and IRQ-safe [`GlobalAlloc`] wrapper around [`LinkedListHeap`].
pub struct KernelHeap {
    inner: IrqSafeSpinLock<LinkedListHeap>,
}

impl KernelHeap {
    /// Creates an uninitialized kernel heap protected by an IRQ-safe spinlock.
    pub const fn empty() -> Self {
        Self {
            inner: IrqSafeSpinLock::new(LinkedListHeap::empty()),
        }
    }

    /// Initializes the heap over `[start, start + size)`.
    ///
    /// # Safety
    /// Caller guarantees `[start, start + size)` is valid writable memory exclusively
    /// owned by this heap and remains valid for the heap's lifetime.
    pub unsafe fn init(&self, start: *mut u8, size: usize) {
        // SAFETY: The caller hands the allocator an exclusively owned region.
        unsafe { self.inner.lock().init(start, size) };
    }

    /// Adds a contiguous backing memory region to the heap free list.
    ///
    /// # Safety
    /// Same safety contract as [`LinkedListHeap::add_region`].
    pub unsafe fn add_region(&self, start: *mut u8, size: usize) {
        // SAFETY: The caller hands the allocator an exclusively owned region.
        unsafe { self.inner.lock().add_region(start, size) };
    }

    /// Returns a snapshot of allocator utilization and fragmentation metrics.
    pub fn stats(&self) -> HeapStats {
        self.inner.lock().stats()
    }
}

// SAFETY: `KernelHeap` serializes all access to the inner `LinkedListHeap` via
// `IrqSafeSpinLock`, preventing data races across CPUs and interrupt contexts.
unsafe impl GlobalAlloc for KernelHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        match self.inner.lock().allocate(layout) {
            Some(ptr) => ptr.as_ptr(),
            None => ptr::null_mut(),
        }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if let Some(nn) = NonNull::new(ptr) {
            // SAFETY: GlobalAlloc requires the same live allocation and layout on free.
            unsafe { self.inner.lock().deallocate(nn, layout) };
        }
    }
}

/// Convenience global heap instance. Enable feature `global-alloc` to wire it
/// as `#[global_allocator]`, or declare your own in the board crate.
#[cfg(feature = "global-alloc")]
#[global_allocator]
pub static GLOBAL_HEAP: KernelHeap = KernelHeap::empty();
