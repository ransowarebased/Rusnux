//! ARM LPAE stage-1 page tables for an IOMMU: 4 KiB granule, 39-bit VA,
//! three levels (L1 → L2 → L3), 4 KiB leaf pages.

/// Leaf and table page size.
pub const PAGE_SIZE: u64 = 4096;
/// Input address width covered by three levels.
pub const VA_BITS: u32 = 39;

const DESC_TABLE_OR_PAGE: u64 = 0b11;
const DESC_ATTR_NORMAL_NC: u64 = 0 << 2;
const DESC_ATTR_NORMAL_WB: u64 = 1 << 2;
const DESC_AP_UNPRIV: u64 = 1 << 6;
const DESC_AP_READ_ONLY: u64 = 1 << 7;
const DESC_SH_OUTER: u64 = 2 << 8;
const DESC_SH_INNER: u64 = 3 << 8;
const DESC_AF: u64 = 1 << 10;
const DESC_NG: u64 = 1 << 11;
const DESC_PXN: u64 = 1 << 53;
const DESC_UXN: u64 = 1 << 54;
const DESC_ADDR: u64 = 0x0000_FFFF_FFFF_F000;

/// Access rights of one mapping.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Prot {
    /// The device may not write.
    pub read_only: bool,
    /// The device may fetch instructions.
    pub exec: bool,
    /// Write-back cacheable instead of non-cacheable.
    pub cached: bool,
}

/// Error returned by [`IoPageTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PgtableError {
    /// Address or length is unaligned, empty or out of range.
    InvalidRange,
    /// A page in the range is already mapped.
    AlreadyMapped,
    /// No page left for a translation table.
    NoMemory,
}

/// Memory holding translation tables, addressed by physical address.
pub trait TablePages {
    /// Returns a zeroed, page-aligned table page.
    fn alloc_table(&mut self) -> Option<u64>;
    /// Reads entry `index` (`0..512`) of the table at `table`.
    fn read_entry(&self, table: u64, index: usize) -> u64;
    /// Writes entry `index`, visible to the SMMU's table walker.
    fn write_entry(&mut self, table: u64, index: usize, value: u64);
}

/// One address space.
pub struct IoPageTable<P> {
    pages: P,
    root: u64,
}

const fn index(va: u64, level: u32) -> usize {
    ((va >> (12 + 9 * (3 - level))) & 0x1FF) as usize
}

fn valid_range(va: u64, len: u64) -> bool {
    len != 0
        && (va | len).is_multiple_of(PAGE_SIZE)
        && va.checked_add(len).is_some_and(|end| end <= 1 << VA_BITS)
}

impl<P: TablePages> IoPageTable<P> {
    /// Creates an empty address space.
    pub fn new(mut pages: P) -> Result<Self, PgtableError> {
        let root = pages.alloc_table().ok_or(PgtableError::NoMemory)?;
        Ok(Self { pages, root })
    }

    /// Physical address for `TTBR0`.
    pub const fn root(&self) -> u64 {
        self.root
    }

    /// Returns the L3 table covering `va`, creating levels when `create` is set.
    fn leaf_table(&mut self, va: u64, create: bool) -> Option<u64> {
        let mut table = self.root;
        for level in 1..3 {
            let slot = index(va, level);
            let mut entry = self.pages.read_entry(table, slot);
            if entry == 0 {
                if !create {
                    return None;
                }
                entry = self.pages.alloc_table()? | DESC_TABLE_OR_PAGE;
                self.pages.write_entry(table, slot, entry);
            }
            table = entry & DESC_ADDR;
        }
        Some(table)
    }

    /// Returns the physical address `va` translates to.
    pub fn translate(&mut self, va: u64) -> Option<u64> {
        if va >> VA_BITS != 0 {
            return None;
        }
        let table = self.leaf_table(va, false)?;
        let entry = self.pages.read_entry(table, index(va, 3));
        (entry != 0).then_some((entry & DESC_ADDR) | (va & (PAGE_SIZE - 1)))
    }

    /// Maps `len` bytes at `va` to `pa`. Nothing stays mapped on failure.
    pub fn map(&mut self, va: u64, pa: u64, len: u64, prot: Prot) -> Result<(), PgtableError> {
        if !valid_range(va, len) || !pa.is_multiple_of(PAGE_SIZE) || pa & !DESC_ADDR != 0 {
            return Err(PgtableError::InvalidRange);
        }
        let mut flags = DESC_TABLE_OR_PAGE | DESC_AF | DESC_NG | DESC_AP_UNPRIV | DESC_PXN;
        flags |= if prot.cached {
            DESC_ATTR_NORMAL_WB | DESC_SH_INNER
        } else {
            DESC_ATTR_NORMAL_NC | DESC_SH_OUTER
        };
        if prot.read_only {
            flags |= DESC_AP_READ_ONLY;
        }
        if !prot.exec {
            flags |= DESC_UXN;
        }
        for offset in (0..len).step_by(PAGE_SIZE as usize) {
            let at = va + offset;
            let result = match self.leaf_table(at, true) {
                None => Err(PgtableError::NoMemory),
                Some(table) if self.pages.read_entry(table, index(at, 3)) != 0 => {
                    Err(PgtableError::AlreadyMapped)
                }
                Some(table) => {
                    self.pages
                        .write_entry(table, index(at, 3), (pa + offset) | flags);
                    Ok(())
                }
            };
            if let Err(error) = result {
                if offset != 0 {
                    let _ = self.unmap(va, offset);
                }
                return Err(error);
            }
        }
        Ok(())
    }

    /// Clears the leaf entries of a range. The caller then invalidates the TLB.
    pub fn unmap(&mut self, va: u64, len: u64) -> Result<(), PgtableError> {
        if !valid_range(va, len) {
            return Err(PgtableError::InvalidRange);
        }
        for offset in (0..len).step_by(PAGE_SIZE as usize) {
            let at = va + offset;
            if let Some(table) = self.leaf_table(at, false) {
                self.pages.write_entry(table, index(at, 3), 0);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) struct FakeTables {
    tables: std::vec::Vec<[u64; 512]>,
    limit: usize,
}

#[cfg(test)]
impl FakeTables {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            tables: std::vec::Vec::new(),
            limit,
        }
    }
}

#[cfg(test)]
impl TablePages for FakeTables {
    fn alloc_table(&mut self) -> Option<u64> {
        (self.tables.len() < self.limit).then(|| {
            self.tables.push([0; 512]);
            self.tables.len() as u64 * PAGE_SIZE
        })
    }
    fn read_entry(&self, table: u64, index: usize) -> u64 {
        self.tables[(table / PAGE_SIZE - 1) as usize][index]
    }
    fn write_entry(&mut self, table: u64, index: usize, value: u64) {
        self.tables[(table / PAGE_SIZE - 1) as usize][index] = value;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_across_an_l2_boundary_and_unmaps() {
        let mut pt = IoPageTable::new(FakeTables::new(8)).unwrap();
        let va = 0x1F_F000;
        pt.map(va, 0x9000_0000, 0x2000, Prot::default()).unwrap();
        assert_eq!(pt.translate(va + 0x1004), Some(0x9000_1004));
        assert_eq!(
            pt.map(va + 0x1000, 0xA000_0000, 0x1000, Prot::default()),
            Err(PgtableError::AlreadyMapped)
        );
        pt.unmap(va, 0x2000).unwrap();
        assert_eq!(pt.translate(va), None);
    }

    #[test]
    fn failed_map_leaves_nothing_behind() {
        // Root, one L2 and one L3: the second 2 MiB region needs a fourth page.
        let mut pt = IoPageTable::new(FakeTables::new(3)).unwrap();
        assert_eq!(
            pt.map(0x1F_F000, 0x9000_0000, 0x2000, Prot::default()),
            Err(PgtableError::NoMemory)
        );
        assert_eq!(pt.translate(0x1F_F000), None);
    }
}
