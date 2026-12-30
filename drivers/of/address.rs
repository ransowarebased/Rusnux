//! Translate resources on active buses before any device accesses.
use super::fdt::{Fdt, FdtNode, MemRange, MAX_DEPTH};

fn cells(raw: &mut &[u8], count: u32) -> Option<u64> {
    if !(1..=2).contains(&count) {
        return None;
    }
    let mut value = 0u64;
    for _ in 0..count {
        value = (value << 32) | u64::from(u32::from_be_bytes(raw.get(..4)?.try_into().ok()?));
        *raw = &raw[4..];
    }
    Some(value)
}

/// Translate a complete resource through each enclosing bus. The root is physical.
fn translate(mut r: MemRange, parents: &[FdtNode<'_>]) -> Option<MemRange> {
    if r.size == 0 {
        return None;
    }
    for pair in parents.windows(2).rev() {
        let bus = pair[1];
        let mut raw = bus.ranges_bytes()?;
        if raw.is_empty() {
            continue;
        }
        let (ac, pc, sc) = (
            bus.address_cells(),
            pair[0].address_cells(),
            bus.size_cells(),
        );
        if ![ac, pc, sc].iter().all(|c| (1..=2).contains(c))
            || !raw.len().is_multiple_of(((ac + pc + sc) * 4) as usize)
        {
            return None;
        }
        let mut mapped = None;
        while !raw.is_empty() {
            let start = cells(&mut raw, ac)?;
            let dest = cells(&mut raw, pc)?;
            let len = cells(&mut raw, sc)?;
            start.checked_add(len)?;
            dest.checked_add(len)?;
            if let Some(off) = r.base.checked_sub(start) {
                if off.checked_add(r.size)? <= len {
                    mapped = Some(dest.checked_add(off)?);
                    break;
                }
            }
        }
        r.base = mapped?;
    }
    r.base.checked_add(r.size)?;
    Some(r)
}

/// Node and enclosing buses, valid for the duration of the walk.
#[derive(Clone, Copy)]
pub struct Device<'a, 'b> {
    /// Enabled node.
    pub node: FdtNode<'a>,
    parents: &'b [FdtNode<'a>],
}

impl<'a> Fdt<'a> {
    /// Walk enabled devices, skipping whole subtrees below unavailable buses.
    pub fn devices(&'a self, mut visit: impl FnMut(Device<'a, '_>)) {
        let Some(root) = self.find_node("/") else {
            return;
        };
        let mut buses = [root; MAX_DEPTH];
        let mut active = [false; MAX_DEPTH];
        self.for_each_node(|node| {
            let d = node.depth;
            if d >= MAX_DEPTH {
                return;
            }
            buses[d] = node;
            active[d] = (d == 0 || active[d - 1]) && node.available();
            if d != 0 && active[d] {
                visit(Device {
                    node,
                    parents: &buses[..d],
                });
            }
        });
    }
}

impl<'a> Device<'a, '_> {
    /// Direct parent bus.
    pub fn parent(self) -> FdtNode<'a> {
        self.parents[self.parents.len() - 1]
    }

    /// Resolve an MMIO register belonging to the enclosing controller.
    pub fn parent_reg(self, index: usize) -> Option<MemRange> {
        let (node, parents) = self.parents.split_last()?;
        if parents.is_empty() {
            return None;
        }
        Device {
            node: *node,
            parents,
        }
        .reg(index)
    }

    /// Resolve an indexed reg tuple, rejecting partial tuples and overflowing ranges.
    pub fn reg(self, index: usize) -> Option<MemRange> {
        let p = self.parent();
        let (ac, sc) = (p.address_cells(), p.size_cells());
        if !(1..=2).contains(&ac) || !(1..=2).contains(&sc) {
            return None;
        }
        let stride = 4 * (ac + sc) as usize;
        let data = self.node.property("reg")?.value;
        if !data.len().is_multiple_of(stride) {
            return None;
        }
        let mut reg = data.chunks_exact(stride).nth(index)?;
        let base = cells(&mut reg, ac)?;
        let size = cells(&mut reg, sc)?;
        translate(MemRange { base, size }, self.parents)
    }

    /// Resolve an indexed reg tuple and validate minimum size, alignment, and address width.
    pub fn checked_reg(self, index: usize, min_size: u64, addr_bits: u32) -> Option<MemRange> {
        self.reg(index)?.checked_mmio(min_size, addr_bits)
    }

    /// Match named registers in firmware order. Use the supplied index only for unnamed arrays.
    pub fn named_reg(self, name: &str, default: usize) -> Option<MemRange> {
        self.reg(self.index("reg-names", name, default)?)
    }

    /// Match named registers and validate minimum size, alignment, and address width.
    pub fn checked_named_reg(
        self,
        name: &str,
        default: usize,
        min_size: u64,
        addr_bits: u32,
    ) -> Option<MemRange> {
        self.named_reg(name, default)?
            .checked_mmio(min_size, addr_bits)
    }

    fn index(self, key: &str, name: &str, default: usize) -> Option<usize> {
        let Some(prop) = self.node.property(key) else {
            return Some(default);
        };
        prop.value
            .strip_suffix(&[0])?
            .split(|b| *b == 0)
            .position(|s| s == name.as_bytes())
    }

    /// Return the controller phandle and relative SPI number for a three-cell ARM interrupt.
    pub fn spi(self, name: &str) -> Option<(u32, u32)> {
        let index = self.index("interrupt-names", name, 0)?;
        let (controller, kind, number) = self.gic_interrupt(index)?;
        (kind == 0 && number < 988).then_some((controller, number))
    }

    /// Return the controller and absolute GIC INTID for a three-cell PPI.
    pub fn ppi(self, index: usize) -> Option<(u32, u32)> {
        let (controller, kind, number) = self.gic_interrupt(index)?;
        (kind == 1 && number < 16).then(|| (controller, 16 + number))
    }

    fn gic_interrupt(self, index: usize) -> Option<(u32, u32, u32)> {
        let (controller, mut spec) = if let Some(ext) = self.node.property("interrupts-extended") {
            if !ext.value.len().is_multiple_of(16) {
                return None;
            }
            let mut entry = ext.value.chunks_exact(16).nth(index)?;
            (cells(&mut entry, 1)? as u32, entry)
        } else {
            let parent = core::iter::once(&self.node)
                .chain(self.parents.iter().rev())
                .find_map(|n| n.u32_prop("interrupt-parent"))?;
            let ints = self.node.interrupts_bytes()?;
            if !ints.len().is_multiple_of(12) {
                return None;
            }
            (parent, ints.chunks_exact(12).nth(index)?)
        };
        let kind = cells(&mut spec, 1)?;
        let number = cells(&mut spec, 1)?;
        (controller != 0).then_some((controller, kind as u32, number as u32))
    }
}
