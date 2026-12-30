//! Virtual memory area tracker (`VmArea`, `AddressSpace`) for kernel and
//! future userspace process address spaces (also formats `/proc/self/maps`).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use super::{align_up, PAGE_SIZE};

/// Protection and mapping attributes for a virtual memory area.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmProt(pub u32);

impl VmProt {
    /// No access permissions (`PROT_NONE`).
    pub const NONE: Self = Self(0);
    /// Read permission (`PROT_READ`).
    pub const READ: Self = Self(1 << 0);
    /// Write permission (`PROT_WRITE`).
    pub const WRITE: Self = Self(1 << 1);
    /// Execute permission (`PROT_EXEC`).
    pub const EXEC: Self = Self(1 << 2);
    /// Accessible from unprivileged userspace (EL0).
    pub const USER: Self = Self(1 << 3);
    /// Device / MMIO memory attribute (non-cacheable, ordered).
    pub const DEVICE: Self = Self(1 << 4);
    /// Normal non-cacheable memory attribute.
    pub const NOCACHE: Self = Self(1 << 5);
    /// Shared mapping (`MAP_SHARED`, displayed as `'s'` in `/proc/<pid>/maps`).
    pub const SHARED: Self = Self(1 << 6);
    /// Maximum allowed read permission ceiling (`VM_MAYREAD`).
    pub const MAY_READ: Self = Self(1 << 7);
    /// Maximum allowed write permission ceiling (`VM_MAYWRITE`).
    pub const MAY_WRITE: Self = Self(1 << 8);
    /// Maximum allowed execute permission ceiling (`VM_MAYEXEC`).
    pub const MAY_EXEC: Self = Self(1 << 9);

    /// Returns `true` if all bits in `other` are set in `self`.
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns the bitwise union of `self` and `other`.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Convenience read-write permission set (`READ | WRITE`).
    pub const fn rw() -> Self {
        Self(Self::READ.0 | Self::WRITE.0)
    }

    /// Convenience read-execute permission set (`READ | EXEC`).
    pub const fn rx() -> Self {
        Self(Self::READ.0 | Self::EXEC.0)
    }

    /// Convenience read-write-execute permission set (`READ | WRITE | EXEC`).
    pub const fn rwx() -> Self {
        Self(Self::READ.0 | Self::WRITE.0 | Self::EXEC.0)
    }

    /// Formats the protection bits as a 4-character `/proc/<pid>/maps` string (`rwxp`/`rwxs`).
    pub fn perm_chars(self) -> [char; 4] {
        [
            if self.contains(Self::READ) { 'r' } else { '-' },
            if self.contains(Self::WRITE) { 'w' } else { '-' },
            if self.contains(Self::EXEC) { 'x' } else { '-' },
            if self.contains(Self::SHARED) {
                's'
            } else {
                'p'
            },
        ]
    }
}

/// Classification of the backing store or role of a [`VmArea`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmKind {
    /// Zero-initialized anonymous memory mapping (`MAP_ANONYMOUS`).
    Anonymous,
    /// Anonymous PROT_NONE reservation without backing frames.
    Reserved,
    /// Mapping backed by a regular file.
    FileBacked,
    /// Memory-mapped hardware peripheral register range.
    Mmio,
    /// Kernel image or kernel-owned internal mapping.
    Kernel,
    /// Thread or process stack region.
    Stack,
    /// Process heap (`brk`) region.
    Heap,
    /// Android Binder IPC shared transaction buffer.
    Binder,
    /// Explicit shared memory segment (e.g. `ashmem` / `memfd`).
    SharedMem,
}

/// Error returned by [`AddressSpace`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmmError {
    /// Start or end address is not aligned to [`PAGE_SIZE`].
    Unaligned,
    /// Range has `end <= start`.
    EmptyRange,
    /// Range overlaps an existing [`VmArea`].
    Overlap,
    /// No [`VmArea`] matched the requested start address.
    NotFound,
    /// Range extends past [`AddressSpace::va_limit`].
    OutOfAddressSpace,
}

/// A single contiguous virtual memory mapping descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VmArea {
    /// Inclusive starting virtual address.
    pub start: u64,
    /// Exclusive ending virtual address.
    pub end: u64,
    /// Access permissions and memory attributes.
    pub prot: VmProt,
    /// Backing kind/role of the mapping.
    pub kind: VmKind,
    /// Byte offset into the backing file or object (0 for anonymous mappings).
    pub offset: u64,
    /// Backing `ashmem` runtime slot ID when `kind == VmKind::SharedMem`.
    pub ashmem_id: Option<usize>,
    /// Backing Binder instance ID when `kind == VmKind::Binder`.
    pub binder_id: Option<u32>,
    /// Allowed protection bitmask captured at `mmap` time for `ashmem` enforcement.
    pub prot_mask: u32,
    /// UTF-8 label buffer displayed in `/proc/<pid>/maps`.
    pub name: [u8; 32],
    /// Number of valid bytes stored in [`Self::name`].
    pub name_len: usize,
    /// SELinux SID and object class of the backing inode, captured at `mmap`.
    pub security: Option<(u32, &'static str)>,
}

impl VmArea {
    /// Creates a new [`VmArea`], truncating `label` to at most 32 bytes.
    pub fn new(start: u64, end: u64, prot: VmProt, kind: VmKind, label: &str) -> Self {
        let mut name = [0u8; 32];
        let b = label.as_bytes();
        let n = b.len().min(name.len());
        name[..n].copy_from_slice(&b[..n]);
        Self {
            start,
            end,
            prot,
            kind,
            offset: 0,
            ashmem_id: None,
            binder_id: None,
            prot_mask: 0,
            name,
            name_len: n,
            security: None,
        }
    }

    /// Returns the human-readable mapping label slice.
    pub fn label(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len]).unwrap_or("")
    }

    /// Returns the size of the mapping in bytes (saturating at 0).
    pub const fn size(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    /// Returns `true` if `self` overlaps the half-open range `[start, end)`.
    pub const fn overlaps(&self, start: u64, end: u64) -> bool {
        self.start < end && start < self.end
    }
}

/// Sorted, non-overlapping set of virtual memory areas for one address space.
#[derive(Clone, Debug)]
pub struct AddressSpace {
    /// Exclusive upper virtual address bound for mappings in this space.
    pub va_limit: u64,
    areas: Vec<VmArea>,
}

impl AddressSpace {
    /// Creates an empty address space (default `VA_BITS = 39` user limit).
    pub const fn new(va_limit: u64) -> Self {
        Self {
            va_limit,
            areas: Vec::new(),
        }
    }

    /// Creates an empty address space with the AArch64 `VA_BITS = 39` limit (`512 GiB`).
    pub const fn new_va39() -> Self {
        Self::new(1u64 << 39)
    }

    /// Returns all mapped virtual memory areas sorted by start address.
    pub fn areas(&self) -> &[VmArea] {
        &self.areas
    }

    /// Inserts a non-overlapping page-aligned [`VmArea`].
    pub fn add_area(&mut self, area: VmArea) -> Result<(), VmmError> {
        if area.end <= area.start {
            return Err(VmmError::EmptyRange);
        }
        if (area.start & (PAGE_SIZE - 1)) != 0 || (area.end & (PAGE_SIZE - 1)) != 0 {
            return Err(VmmError::Unaligned);
        }
        if area.end > self.va_limit {
            return Err(VmmError::OutOfAddressSpace);
        }
        let mut insert_idx = self.areas.len();
        for (i, existing) in self.areas.iter().enumerate() {
            if existing.overlaps(area.start, area.end) {
                return Err(VmmError::Overlap);
            }
            if existing.start > area.start && insert_idx == self.areas.len() {
                insert_idx = i;
            }
        }
        self.areas.insert(insert_idx, area);
        Ok(())
    }

    /// Removes the area starting at exact address `start`.
    pub fn remove_area(&mut self, start: u64) -> Result<VmArea, VmmError> {
        let pos = self
            .areas
            .iter()
            .position(|a| a.start == start)
            .ok_or(VmmError::NotFound)?;
        Ok(self.areas.remove(pos))
    }

    /// Looks up the area containing virtual address `va`.
    pub fn find(&self, va: u64) -> Option<&VmArea> {
        self.areas.iter().find(|a| va >= a.start && va < a.end)
    }

    /// Finds the lowest free gap >= `len` aligned to `align` starting at `hint`.
    pub fn find_free_gap(&self, len: u64, align: u64, hint: u64) -> Option<u64> {
        if len == 0 {
            return None;
        }
        let eff_align = align.max(PAGE_SIZE);
        let mut candidate = align_up(hint, eff_align);
        for area in &self.areas {
            if area.end <= candidate {
                continue;
            }
            if candidate.checked_add(len)? <= area.start {
                return Some(candidate);
            }
            candidate = align_up(area.end, eff_align);
        }
        if candidate.checked_add(len)? <= self.va_limit {
            Some(candidate)
        } else {
            None
        }
    }

    /// Split a VMA at a page boundary, preserving file offsets.
    pub fn split_at(&mut self, addr: u64) {
        debug_assert_eq!(addr & (PAGE_SIZE - 1), 0);
        if let Some(i) = self
            .areas
            .iter()
            .position(|a| a.start < addr && addr < a.end)
        {
            let mut tail = self.areas[i].clone();
            self.areas[i].end = addr;
            if tail.kind == VmKind::FileBacked {
                tail.offset += addr - tail.start;
            }
            tail.start = addr;
            self.areas.insert(i + 1, tail);
        }
    }

    /// Drop the covered portions of existing mappings.
    pub fn remove_range(&mut self, start: u64, end: u64) {
        self.split_at(start);
        self.split_at(end);
        self.areas.retain(|a| !a.overlaps(start, end));
    }

    /// Update permissions on an isolated range after installing the PTEs.
    pub fn set_protection(&mut self, start: u64, end: u64, prot: VmProt) {
        self.split_at(start);
        self.split_at(end);
        let rwx = VmProt::rwx().0;
        for area in self.areas.iter_mut().filter(|a| a.overlaps(start, end)) {
            area.prot = VmProt((area.prot.0 & !rwx) | (prot.0 & rwx));
            if area.kind == VmKind::Reserved && prot.0 & rwx != 0 {
                area.kind = VmKind::Anonymous;
            }
        }
    }

    /// Updates protection bits for the area containing `start`.
    pub fn protect(&mut self, start: u64, prot: VmProt) -> Result<(), VmmError> {
        let area = self
            .areas
            .iter_mut()
            .find(|a| a.start == start)
            .ok_or(VmmError::NotFound)?;
        area.prot = prot;
        Ok(())
    }

    /// Formats mappings in Linux `/proc/<pid>/maps` style.
    pub fn format_proc_maps(&self) -> String {
        let mut out = String::new();
        for a in &self.areas {
            let p = a.prot.perm_chars();
            let _ = writeln!(
                out,
                "{:012x}-{:012x} {}{}{}{} {:08x} 00:00 0 {}",
                a.start,
                a.end,
                p[0],
                p[1],
                p[2],
                p[3],
                a.offset,
                a.label()
            );
        }
        out
    }
}

impl Default for AddressSpace {
    fn default() -> Self {
        Self::new_va39()
    }
}
