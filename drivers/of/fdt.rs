//! Pure-Rust, read-only Flattened Device Tree (FDT/DTB) parser (`no_std`).
//!
//! Validates the big-endian `0xd00dfeed` header and walks the structure block
//! iteratively (zero recursion) to extract nodes, properties, `reg`, `ranges`,
//! `interrupts`, `memory`, `reserved-memory`, `chosen/bootargs`, and `psci/method`.

pub use crate::address;

/// Big-endian magic value (`0xd00dfeed`) identifying a Flattened Device Tree header.
pub const FDT_MAGIC: u32 = 0xd00d_feed;

const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_NOP: u32 = 4;

pub(crate) const MAX_DEPTH: usize = 16;

/// Errors returned when validating or parsing an FDT blob.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FdtError {
    /// Provided raw DTB pointer was null.
    NullPointer,
    /// Input buffer is shorter than the minimum 40-byte FDT header.
    BufferTooSmall,
    /// Header magic did not match [`FDT_MAGIC`].
    BadMagic,
    /// Header format version is older than version 16.
    UnsupportedVersion,
    /// A header offset or block size extends beyond `totalsize` or the input slice.
    OutOfBounds,
}

/// Physical address range decoded from a devicetree `reg` property.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemRange {
    /// Starting physical address in bytes.
    pub base: u64,
    /// Length of the range in bytes.
    pub size: u64,
}

impl MemRange {
    /// Validates that this range is non-zero, 4-byte aligned, at least `min_size`
    /// bytes long, and fits within `addr_bits` of physical address space.
    pub fn checked_mmio(self, min_size: u64, addr_bits: u32) -> Option<Self> {
        let limit = 1u64.checked_shl(addr_bits)?;
        (self.base != 0
            && self.base.is_multiple_of(4)
            && self.size >= min_size
            && self.base.checked_add(self.size)? <= limit)
            .then_some(self)
    }
}

/// Reserved memory region parsed from `mem_rsvmap` or `/reserved-memory/*`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReservedMemRange<'a> {
    /// Node name from `/reserved-memory`, or `"rsvmap"` for header reserve-map entries.
    pub name: &'a str,
    /// Starting physical address in bytes.
    pub base: u64,
    /// Length of the reserved region in bytes.
    pub size: u64,
    /// `true` if the entry originates from `mem_rsvmap` or carries the `no-map` property.
    pub no_map: bool,
}

/// Validated, read-only handle to a Flattened Device Tree (DTB) blob.
#[derive(Clone, Copy, Debug)]
pub struct Fdt<'a> {
    data: &'a [u8],
    totalsize: usize,
    off_dt_struct: usize,
    off_dt_strings: usize,
    off_mem_rsvmap: usize,
    size_dt_strings: usize,
    size_dt_struct: usize,
    version: u32,
}

/// Borrowed name/value view of a single FDT property.
#[derive(Clone, Copy, Debug)]
pub struct FdtProp<'a> {
    /// Property name resolved from the DTB strings block.
    pub name: &'a str,
    /// Raw property payload bytes (big-endian cells or NUL-terminated strings).
    pub value: &'a [u8],
}

impl<'a> FdtProp<'a> {
    /// Interprets the property value as UTF-8 text truncated at the first NUL byte.
    pub fn as_str(&self) -> Option<&'a str> {
        let trimmed = match self.value.iter().position(|&b| b == 0) {
            Some(pos) => &self.value[..pos],
            None => self.value,
        };
        core::str::from_utf8(trimmed).ok()
    }

    /// Reads the leading big-endian `u32` cell from the property value.
    pub fn as_u32(&self) -> Option<u32> {
        read_be_u32(self.value, 0)
    }

    /// Reads the leading two big-endian cells as a `u64`.
    pub fn as_u64(&self) -> Option<u64> {
        read_be_u64(self.value, 0)
    }

    /// True if a NUL-separated string list property (such as `compatible`) contains `target`.
    pub fn str_list_contains(&self, target: &str) -> bool {
        let target_b = target.as_bytes();
        let mut start = 0usize;
        while start < self.value.len() {
            let end = self.value[start..]
                .iter()
                .position(|&b| b == 0)
                .map(|p| start + p)
                .unwrap_or(self.value.len());
            if &self.value[start..end] == target_b {
                return true;
            }
            start = end + 1;
        }
        false
    }
}

/// View into a single FDT node inside the structure block.
#[derive(Clone, Copy, Debug)]
pub struct FdtNode<'a> {
    fdt: &'a Fdt<'a>,
    /// Offset of the first token *after* the node name inside the struct block.
    props_offset: usize,
    /// Node name including any `@unit-address` suffix (`""` for the root node).
    pub name: &'a str,
    /// Nesting depth relative to the root node (`0`).
    pub depth: usize,
}

impl<'a> FdtNode<'a> {
    /// Iterates direct properties belonging to this node (does not descend into children).
    pub fn for_each_prop<F: FnMut(FdtProp<'a>)>(&self, mut f: F) {
        let mut pos = self.props_offset;
        let struct_end = self.fdt.off_dt_struct + self.fdt.size_dt_struct;
        while pos + 4 <= struct_end {
            let Some(token) = read_be_u32(self.fdt.data, pos) else {
                break;
            };
            pos += 4;
            match token {
                FDT_PROP => {
                    let (Some(len), Some(nameoff)) = (
                        read_be_u32(self.fdt.data, pos),
                        read_be_u32(self.fdt.data, pos + 4),
                    ) else {
                        break;
                    };
                    pos += 8;
                    let len = len as usize;
                    if pos.saturating_add(len) > struct_end {
                        break;
                    }
                    let value = &self.fdt.data[pos..pos + len];
                    let prop_name = self.fdt.string_at(nameoff as usize).unwrap_or("");
                    f(FdtProp {
                        name: prop_name,
                        value,
                    });
                    pos = align4(pos + len);
                }
                FDT_NOP => continue,
                // `FDT_BEGIN_NODE`, `FDT_END_NODE`, `FDT_END`, or unknown token ends property list.
                _ => break,
            }
        }
    }

    /// Returns the first direct property named `name`, if present.
    pub fn property(&self, name: &str) -> Option<FdtProp<'a>> {
        let mut found = None;
        self.for_each_prop(|p| {
            if found.is_none() && p.name == name {
                found = Some(p);
            }
        });
        found
    }

    /// Returns `true` if this node declares a direct property named `name`.
    pub fn has_property(&self, name: &str) -> bool {
        self.property(name).is_some()
    }

    /// Reads direct string property `name`.
    pub fn str_prop(&self, name: &str) -> Option<&'a str> {
        self.property(name)?.as_str()
    }

    /// Reads direct single-cell big-endian `u32` property `name`.
    pub fn u32_prop(&self, name: &str) -> Option<u32> {
        self.property(name)?.as_u32()
    }

    /// Reads direct two-cell big-endian `u64` property `name`.
    pub fn u64_prop(&self, name: &str) -> Option<u64> {
        self.property(name)?.as_u64()
    }

    /// Returns the non-zero, non-sentinel phandle of this node, if present.
    pub fn phandle(&self) -> Option<u32> {
        self.u32_prop("phandle")
            .or_else(|| self.u32_prop("linux,phandle"))
            .filter(|&p| p != 0 && p != u32::MAX)
    }

    /// Reads up to `out.len()` big-endian `u32` cells from property `name`.
    /// Returns `None` if the property is missing or has zero complete cells.
    pub fn read_u32_array(&self, name: &str, out: &mut [u32]) -> Option<usize> {
        let raw = self.property(name)?.value;
        let mut count = 0usize;
        for cell in raw.chunks_exact(4).take(out.len()) {
            out[count] = u32::from_be_bytes([cell[0], cell[1], cell[2], cell[3]]);
            count += 1;
        }
        (count != 0).then_some(count)
    }

    /// Returns a bitmask with bit `n` set whenever the `n`th entry (up to 32)
    /// of string-list property `name` equals `wanted`.
    pub fn str_list_mask(&self, name: &str, wanted: &str) -> Option<u32> {
        let raw = self.property(name)?.value;
        Some(
            raw.split(|&b| b == 0)
                .take(32)
                .enumerate()
                .filter(|(_, s)| *s == wanted.as_bytes())
                .fold(0u32, |mask, (i, _)| mask | (1u32 << i)),
        )
    }

    /// Returns the first string in the node's `compatible` property, if present.
    pub fn compatible(&self) -> Option<&'a str> {
        self.str_prop("compatible")
    }

    /// Returns `true` if the node's `compatible` string list contains `compat`.
    pub fn is_compatible(&self, compat: &str) -> bool {
        self.property("compatible")
            .map(|p| p.str_list_contains(compat))
            .unwrap_or(false)
    }

    /// Returns `#address-cells` for this node, defaulting to `2` per the Devicetree spec.
    pub fn address_cells(&self) -> u32 {
        self.u32_prop("#address-cells").unwrap_or(2)
    }

    /// Returns `#size-cells` for this node, defaulting to `1` per the Devicetree spec.
    pub fn size_cells(&self) -> u32 {
        self.u32_prop("#size-cells").unwrap_or(1)
    }

    /// Returns `#interrupt-cells` if declared on this node.
    pub fn interrupt_cells(&self) -> Option<u32> {
        self.u32_prop("#interrupt-cells")
    }

    /// A missing status denotes an available node.
    pub fn available(&self) -> bool {
        !self.has_property("status") || matches!(self.str_prop("status"), Some("okay" | "ok"))
    }

    /// Reads `(base, size)` pairs from the `reg` property into `out`.
    pub fn read_reg(&self, addr_cells: u32, size_cells: u32, out: &mut [MemRange]) -> usize {
        let Some(prop) = self.property("reg") else {
            return 0;
        };
        if addr_cells > 2 || size_cells > 2 {
            return 0;
        }
        let entry_bytes = ((addr_cells + size_cells) as usize) * 4;
        if entry_bytes == 0 {
            return 0;
        }
        let mut count = 0usize;
        let mut off = 0usize;
        while off + entry_bytes <= prop.value.len() && count < out.len() {
            let base = read_cells(prop.value, off, addr_cells).unwrap_or(0);
            let size =
                read_cells(prop.value, off + (addr_cells as usize) * 4, size_cells).unwrap_or(0);
            out[count] = MemRange { base, size };
            count += 1;
            off += entry_bytes;
        }
        count
    }

    /// Raw bytes of the `ranges` property if present.
    pub fn ranges_bytes(&self) -> Option<&'a [u8]> {
        self.property("ranges").map(|p| p.value)
    }

    /// Raw bytes of the `interrupts` property if present.
    pub fn interrupts_bytes(&self) -> Option<&'a [u8]> {
        self.property("interrupts").map(|p| p.value)
    }

    /// Reads `interrupts` as big-endian `u32` cells into `out`.
    pub fn read_interrupt_cells(&self, out: &mut [u32]) -> usize {
        let Some(bytes) = self.interrupts_bytes() else {
            return 0;
        };
        let mut count = 0usize;
        let mut off = 0usize;
        while off + 4 <= bytes.len() && count < out.len() {
            out[count] = read_be_u32(bytes, off).unwrap_or(0);
            count += 1;
            off += 4;
        }
        count
    }
}

impl<'a> Fdt<'a> {
    /// Parses an FDT blob from a raw physical/virtual pointer.
    ///
    /// # Safety
    /// If `ptr` is non-null, it must point to at least 40 readable bytes (and
    /// to `totalsize` bytes if the header magic matches `0xd00dfeed`).
    pub unsafe fn from_raw(ptr: *const u8) -> Result<Self, FdtError> {
        if ptr.is_null() {
            return Err(FdtError::NullPointer);
        }
        // SAFETY: The caller guarantees readable storage for the DTB.
        let hdr = unsafe { core::slice::from_raw_parts(ptr, 40) };
        if read_be_u32(hdr, 0) != Some(FDT_MAGIC) {
            return Err(FdtError::BadMagic);
        }
        let totalsize = read_be_u32(hdr, 4).ok_or(FdtError::BufferTooSmall)? as usize;
        if totalsize < 40 {
            return Err(FdtError::BufferTooSmall);
        }
        // SAFETY: The caller guarantees readable storage for the DTB.
        let bytes = unsafe { core::slice::from_raw_parts(ptr, totalsize) };
        Self::from_bytes(bytes)
    }

    /// Parses and validates an FDT blob from a byte slice.
    pub fn from_bytes(data: &'a [u8]) -> Result<Self, FdtError> {
        if data.len() < 40 {
            return Err(FdtError::BufferTooSmall);
        }
        if read_be_u32(data, 0) != Some(FDT_MAGIC) {
            return Err(FdtError::BadMagic);
        }
        let totalsize = read_be_u32(data, 4).ok_or(FdtError::BufferTooSmall)? as usize;
        let off_dt_struct = read_be_u32(data, 8).ok_or(FdtError::BufferTooSmall)? as usize;
        let off_dt_strings = read_be_u32(data, 12).ok_or(FdtError::BufferTooSmall)? as usize;
        let off_mem_rsvmap = read_be_u32(data, 16).ok_or(FdtError::BufferTooSmall)? as usize;
        let version = read_be_u32(data, 20).ok_or(FdtError::BufferTooSmall)?;
        let size_dt_strings = read_be_u32(data, 32).ok_or(FdtError::BufferTooSmall)? as usize;
        let size_dt_struct = read_be_u32(data, 36).ok_or(FdtError::BufferTooSmall)? as usize;

        if version < 16 {
            return Err(FdtError::UnsupportedVersion);
        }
        if totalsize < 40 || totalsize > data.len() {
            return Err(FdtError::OutOfBounds);
        }
        if off_dt_struct
            .checked_add(size_dt_struct)
            .filter(|&e| e <= totalsize)
            .is_none()
        {
            return Err(FdtError::OutOfBounds);
        }
        if off_dt_strings
            .checked_add(size_dt_strings)
            .filter(|&e| e <= totalsize)
            .is_none()
        {
            return Err(FdtError::OutOfBounds);
        }
        if off_mem_rsvmap > totalsize {
            return Err(FdtError::OutOfBounds);
        }

        Ok(Self {
            data: &data[..totalsize],
            totalsize,
            off_dt_struct,
            off_dt_strings,
            off_mem_rsvmap,
            size_dt_strings,
            size_dt_struct,
            version,
        })
    }

    /// Returns the whole blob.
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.data
    }

    /// Returns the total DTB size in bytes declared in the header.
    pub const fn totalsize(&self) -> usize {
        self.totalsize
    }

    /// Returns the FDT format version declared in the header.
    pub const fn version(&self) -> u32 {
        self.version
    }

    fn string_at(&self, offset: usize) -> Option<&'a str> {
        let start = self.off_dt_strings.checked_add(offset)?;
        let end = self.off_dt_strings + self.size_dt_strings;
        if start >= end {
            return None;
        }
        let slice = &self.data[start..end];
        let nul = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
        core::str::from_utf8(&slice[..nul]).ok()
    }

    /// Walks all nodes iteratively, passing `(node, path_segments_slice)` to `f`.
    pub fn walk_nodes<F: FnMut(FdtNode<'a>, &[&'a str])>(&'a self, mut f: F) {
        let mut pos = self.off_dt_struct;
        let struct_end = self.off_dt_struct + self.size_dt_struct;
        let mut stack: [&'a str; MAX_DEPTH] = [""; MAX_DEPTH];
        let mut depth: usize = 0;

        while pos + 4 <= struct_end {
            let Some(token) = read_be_u32(self.data, pos) else {
                break;
            };
            pos += 4;
            match token {
                FDT_BEGIN_NODE => {
                    let slice = &self.data[pos..struct_end];
                    let Some(nul) = slice.iter().position(|&b| b == 0) else {
                        break;
                    };
                    let name = core::str::from_utf8(&slice[..nul]).unwrap_or("");
                    pos = align4(pos + nul + 1);
                    if depth < MAX_DEPTH {
                        stack[depth] = name;
                    }
                    let node = FdtNode {
                        fdt: self,
                        props_offset: pos,
                        name,
                        depth,
                    };
                    let seg_len = (depth + 1).min(MAX_DEPTH);
                    f(node, &stack[..seg_len]);
                    depth += 1;
                }
                FDT_END_NODE => {
                    depth = depth.saturating_sub(1);
                }
                FDT_PROP => {
                    let Some(len) = read_be_u32(self.data, pos) else {
                        break;
                    };
                    pos = align4(pos + 8 + len as usize);
                }
                FDT_NOP => continue,
                // `FDT_END` or unknown token terminates tree traversal.
                _ => break,
            }
        }
    }

    /// Convenience node iterator ignoring path segments.
    pub fn for_each_node<F: FnMut(FdtNode<'a>)>(&'a self, mut f: F) {
        self.walk_nodes(|node, _| f(node));
    }

    /// Finds the first node matching `path` (e.g. `"/"`, `"/chosen"`, `"/psci"`,
    /// `"/memory"` — also matches unit-addressed names like `"/memory@40000000"`).
    pub fn find_node(&'a self, path: &str) -> Option<FdtNode<'a>> {
        if path == "/" {
            let mut root = None;
            self.walk_nodes(|node, _| {
                if root.is_none() && node.depth == 0 {
                    root = Some(node);
                }
            });
            return root;
        }
        let target = path.trim_matches('/');
        let mut target_segs: [&str; MAX_DEPTH] = [""; MAX_DEPTH];
        let mut target_len = 0usize;
        for part in target.split('/') {
            if part.is_empty() {
                continue;
            }
            if target_len >= MAX_DEPTH {
                return None;
            }
            target_segs[target_len] = part;
            target_len += 1;
        }

        let mut found = None;
        self.walk_nodes(|node, segs| {
            if found.is_some() || segs.len() != target_len + 1 {
                return;
            }
            let matched = (0..target_len).all(|i| segment_matches(segs[i + 1], target_segs[i]));
            if matched {
                found = Some(node);
            }
        });
        found
    }

    /// Finds the first node whose `compatible` string list contains `compat`.
    pub fn find_compatible(&'a self, compat: &str) -> Option<FdtNode<'a>> {
        let mut found = None;
        self.for_each_node(|node| {
            if found.is_none() && node.is_compatible(compat) {
                found = Some(node);
            }
        });
        found
    }

    /// Invokes `f` for every direct child of `parent_path`.
    pub fn for_each_child<F: FnMut(FdtNode<'a>)>(&'a self, parent_path: &str, mut f: F) {
        let parent_target = parent_path.trim_matches('/');
        let mut p_segs: [&str; MAX_DEPTH] = [""; MAX_DEPTH];
        let mut p_len = 0usize;
        if !parent_target.is_empty() {
            for part in parent_target.split('/') {
                if part.is_empty() {
                    continue;
                }
                if p_len >= MAX_DEPTH {
                    return;
                }
                p_segs[p_len] = part;
                p_len += 1;
            }
        }

        self.walk_nodes(|node, segs| {
            if segs.len() != p_len + 2 {
                return;
            }
            let parent_match = (0..p_len).all(|i| segment_matches(segs[i + 1], p_segs[i]));
            if parent_match {
                f(node);
            }
        });
    }

    /// Returns `#address-cells` from the root node (defaulting to `2`).
    pub fn root_address_cells(&'a self) -> u32 {
        self.find_node("/").map(|n| n.address_cells()).unwrap_or(2)
    }

    /// Returns `#size-cells` from the root node (defaulting to `1`).
    pub fn root_size_cells(&'a self) -> u32 {
        self.find_node("/").map(|n| n.size_cells()).unwrap_or(1)
    }

    /// Returns the root `model` property string, if present.
    pub fn model(&'a self) -> Option<&'a str> {
        self.find_node("/")?.str_prop("model")
    }

    /// Returns `/chosen/bootargs`, if present.
    pub fn chosen_bootargs(&'a self) -> Option<&'a str> {
        self.find_node("/chosen")?.str_prop("bootargs")
    }

    /// Returns `/psci/method` (typically `"smc"` or `"hvc"`), if present.
    pub fn psci_method(&'a self) -> Option<&'a str> {
        self.find_node("/psci")?.str_prop("method")
    }

    /// Collects all physical RAM ranges from `/memory` and `/memory@*` nodes.
    pub fn memory_regions(&'a self, out: &mut [MemRange]) -> usize {
        let ac = self.root_address_cells();
        let sc = self.root_size_cells();
        let mut count = 0usize;
        self.for_each_child("/", |node| {
            if count >= out.len() {
                return;
            }
            let is_mem = segment_matches(node.name, "memory")
                || node.str_prop("device_type") == Some("memory");
            if is_mem && node.available() {
                count += node.read_reg(ac, sc, &mut out[count..]);
            }
        });
        count
    }

    /// Returns `true` if `/chosen/bootargs` contains whitespace-delimited token `arg`.
    pub fn bootarg_present(&'a self, arg: &str) -> bool {
        self.chosen_bootargs()
            .is_some_and(|line| line.split_ascii_whitespace().any(|a| a == arg))
    }

    /// Calls `visit` with the MPIDR value of each enabled `/cpus/cpu` node using `enable-method = "psci"`.
    pub fn for_each_psci_cpu(&'a self, mut visit: impl FnMut(u64)) {
        self.devices(|d| {
            let n = d.node;
            if n.depth == 2
                && d.parent().name == "cpus"
                && n.str_prop("device_type") == Some("cpu")
                && n.str_prop("enable-method") == Some("psci")
            {
                let mut reg = [MemRange::default()];
                if n.read_reg(d.parent().address_cells(), 0, &mut reg) == 1 {
                    visit(reg[0].base);
                }
            }
        });
    }

    /// Collects MPIDR `reg` values from all available `/cpus/cpu*` nodes into `out`.
    ///
    /// Supports both `#address-cells = 1` and `#address-cells = 2` on `/cpus`,
    /// deduplicates entries in firmware order, and returns the number written.
    pub fn cpu_mpidrs(&'a self, out: &mut [u64]) -> usize {
        let mut count = 0usize;
        self.devices(|d| {
            if count >= out.len() {
                return;
            }
            let n = d.node;
            if n.depth != 2 || d.parent().name != "cpus" {
                return;
            }
            let is_cpu =
                n.str_prop("device_type") == Some("cpu") || segment_matches(n.name, "cpu");
            if !is_cpu {
                return;
            }
            let ac = d.parent().address_cells();
            if !(1..=2).contains(&ac) {
                return;
            }
            let mut reg = [MemRange::default()];
            if n.read_reg(ac, 0, &mut reg) == 1 {
                let mpidr = reg[0].base;
                if !out[..count].contains(&mpidr) {
                    out[count] = mpidr;
                    count += 1;
                }
            }
        });
        count
    }

    /// Discovers a GICv3 node (`arm,gic-v3`), validating alignment, stride, and
    /// redistributor coverage for at least 8 CPUs.
    ///
    /// Returns `(dist, redist, redist_stride, gic_phandle)`.
    pub fn gic_v3_resources(
        &'a self,
        addr_bits: u32,
    ) -> Option<(MemRange, MemRange, usize, Option<u32>)> {
        let mut found = None;
        self.devices(|d| {
            let n = d.node;
            if !n.is_compatible("arm,gic-v3")
                || !n.has_property("interrupt-controller")
                || n.interrupt_cells() != Some(3)
            {
                return;
            }
            let stride = if n.has_property("redistributor-stride") {
                n.u64_prop("redistributor-stride")
            } else {
                Some(0x20000)
            };
            let Some(stride) = stride.filter(|s| *s >= 0x20000 && s.is_multiple_of(0x10000)) else {
                return;
            };
            let Some(min_redist) = stride.checked_mul(7).and_then(|s| s.checked_add(0x20000))
            else {
                return;
            };
            if let (Some(dist), Some(redist)) = (
                d.checked_reg(0, 0x10000, addr_bits),
                d.checked_reg(1, min_redist, addr_bits),
            ) {
                if dist.base.is_multiple_of(0x10000) && redist.base.is_multiple_of(0x10000) {
                    found = Some((dist, redist, stride as usize, n.phandle()));
                }
            }
        });
        found
    }

    /// Discovers virtual and non-secure physical timer PPIs from `arm,armv8-timer`,
    /// accepting interrupts routed to `gic_phandle` or chained through `wake_parent`.
    ///
    /// Returns `(virtual_ppi, physical_ppi)`.
    pub fn armv8_timer_ppis(
        &'a self,
        gic_phandle: u32,
        wake_parent: Option<(u32, u32)>,
    ) -> Option<(u32, u32)> {
        let mut found = None;
        self.devices(|d| {
            if !d.node.is_compatible("arm,armv8-timer") {
                return;
            }
            if let (Some((p, pt)), Some((v, vt))) = (d.ppi(1), d.ppi(2)) {
                if pt != vt && p == v && (p == gic_phandle || wake_parent == Some((p, gic_phandle)))
                {
                    found = Some((vt, pt));
                }
            }
        });
        found
    }

    /// Collects reserved memory regions from `/reserved-memory/*` and the FDT
    /// memory reservation map block.
    pub fn reserved_memory_regions(&'a self, out: &mut [ReservedMemRange<'a>]) -> usize {
        let mut count = 0usize;

        // 1. Parse header mem_rsvmap block (terminated by addr=0, size=0).
        let mut off = self.off_mem_rsvmap;
        while off + 16 <= self.totalsize && count < out.len() {
            let base = read_be_u64(self.data, off).unwrap_or(0);
            let size = read_be_u64(self.data, off + 8).unwrap_or(0);
            if base == 0 && size == 0 {
                break;
            }
            out[count] = ReservedMemRange {
                name: "rsvmap",
                base,
                size,
                no_map: true,
            };
            count += 1;
            off += 16;
        }

        // 2. Parse `/reserved-memory/*` child nodes.
        let (ac, sc) = self
            .find_node("/reserved-memory")
            .map(|n| (n.address_cells(), n.size_cells()))
            .unwrap_or_else(|| (self.root_address_cells(), self.root_size_cells()));

        if self
            .find_node("/reserved-memory")
            .is_some_and(|node| !node.available())
            || !(1..=2).contains(&ac)
            || !(1..=2).contains(&sc)
        {
            return count;
        }
        self.for_each_child("/reserved-memory", |node| {
            if !node.available() {
                return;
            }
            let Some(reg) = node.property("reg") else {
                return;
            };
            let stride = ((ac + sc) * 4) as usize;
            for bytes in reg.value.chunks_exact(stride) {
                if count >= out.len() {
                    break;
                }
                let Some(base) = read_cells(bytes, 0, ac) else {
                    break;
                };
                let Some(size) = read_cells(bytes, ac as usize * 4, sc) else {
                    break;
                };
                if size > 0 {
                    out[count] = ReservedMemRange {
                        name: node.name,
                        base,
                        size,
                        no_map: node.has_property("no-map"),
                    };
                    count += 1;
                }
            }
        });

        count
    }
}

#[inline]
fn segment_matches(actual: &str, target: &str) -> bool {
    if actual == target {
        return true;
    }
    // Allow prefix match before '@' when caller omits unit address.
    if !target.contains('@') {
        if let Some(prefix) = actual.split('@').next() {
            return prefix == target;
        }
    }
    false
}

#[inline]
const fn align4(val: usize) -> usize {
    (val + 3) & !3
}

#[inline]
fn read_be_u32(bytes: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    if end > bytes.len() {
        return None;
    }
    Some(u32::from_be_bytes([
        bytes[off],
        bytes[off + 1],
        bytes[off + 2],
        bytes[off + 3],
    ]))
}

#[inline]
fn read_be_u64(bytes: &[u8], off: usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    if end > bytes.len() {
        return None;
    }
    Some(u64::from_be_bytes([
        bytes[off],
        bytes[off + 1],
        bytes[off + 2],
        bytes[off + 3],
        bytes[off + 4],
        bytes[off + 5],
        bytes[off + 6],
        bytes[off + 7],
    ]))
}

#[inline]
fn read_cells(bytes: &[u8], off: usize, cells: u32) -> Option<u64> {
    match cells {
        0 => Some(0),
        1 => read_be_u32(bytes, off).map(u64::from),
        2 => read_be_u64(bytes, off),
        _ => read_be_u64(bytes, off + ((cells - 2) as usize) * 4),
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use super::*;
    use alloc::vec::Vec;

    struct FdtBuilder {
        struct_blk: Vec<u8>,
        strings: Vec<u8>,
    }

    impl FdtBuilder {
        fn new() -> Self {
            Self {
                struct_blk: Vec::new(),
                strings: Vec::new(),
            }
        }

        fn push_u32(&mut self, v: u32) {
            self.struct_blk.extend_from_slice(&v.to_be_bytes());
        }

        fn pad4(&mut self) {
            while !self.struct_blk.len().is_multiple_of(4) {
                self.struct_blk.push(0);
            }
        }

        fn intern(&mut self, name: &str) -> u32 {
            let off = self.strings.len() as u32;
            self.strings.extend_from_slice(name.as_bytes());
            self.strings.push(0);
            off
        }

        fn begin(&mut self, name: &str) {
            self.push_u32(FDT_BEGIN_NODE);
            self.struct_blk.extend_from_slice(name.as_bytes());
            self.struct_blk.push(0);
            self.pad4();
        }

        fn end(&mut self) {
            self.push_u32(FDT_END_NODE);
        }

        fn prop(&mut self, name: &str, val: &[u8]) {
            let off = self.intern(name);
            self.push_u32(FDT_PROP);
            self.push_u32(val.len() as u32);
            self.push_u32(off);
            self.struct_blk.extend_from_slice(val);
            self.pad4();
        }

        fn finish(mut self) -> Vec<u8> {
            self.push_u32(9); // FDT_END
            let off_rsv = 40u32;
            let rsv_len = 16u32;
            let off_struct = off_rsv + rsv_len;
            let size_struct = self.struct_blk.len() as u32;
            let off_strings = off_struct + size_struct;
            let size_strings = self.strings.len() as u32;
            let total = off_strings + size_strings;

            let mut out = Vec::with_capacity(total as usize);
            for w in [
                FDT_MAGIC,
                total,
                off_struct,
                off_strings,
                off_rsv,
                17,
                16,
                0,
                size_strings,
                size_struct,
            ] {
                out.extend_from_slice(&w.to_be_bytes());
            }
            out.extend_from_slice(&[0u8; 16]); // empty mem_rsvmap terminator
            out.extend_from_slice(&self.struct_blk);
            out.extend_from_slice(&self.strings);
            out
        }
    }

    #[test]
    fn cpu_mpidrs_parses_1cell_and_skips_disabled_and_cpumap() {
        let mut b = FdtBuilder::new();
        b.begin("");
        b.begin("cpus");
        b.prop("#address-cells", &1u32.to_be_bytes());
        b.prop("#size-cells", &0u32.to_be_bytes());
        for id in 0..4u32 {
            b.begin(match id {
                0 => "cpu@0",
                1 => "cpu@1",
                2 => "cpu@2",
                _ => "cpu@3",
            });
            b.prop("device_type", b"cpu\0");
            b.prop("reg", &id.to_be_bytes());
            b.end();
        }
        b.begin("cpu@4");
        b.prop("device_type", b"cpu\0");
        b.prop("status", b"disabled\0");
        b.prop("reg", &4u32.to_be_bytes());
        b.end();
        b.begin("cpu-map");
        b.end();
        b.end();
        b.end();

        let blob = b.finish();
        let fdt = Fdt::from_bytes(&blob).expect("valid fdt");
        let mut out = [0u64; 8];
        let n = fdt.cpu_mpidrs(&mut out);
        assert_eq!(n, 4);
        assert_eq!(&out[..n], &[0, 1, 2, 3]);
    }

    #[test]
    fn cpu_mpidrs_parses_2cell_affinities_and_deduplicates() {
        let mut b = FdtBuilder::new();
        b.begin("");
        b.begin("cpus");
        b.prop("#address-cells", &2u32.to_be_bytes());
        b.prop("#size-cells", &0u32.to_be_bytes());
        for (name, mpidr) in [
            ("cpu@0", 0x0000_0000_0000_0000u64),
            ("cpu@100", 0x0000_0000_0000_0100u64),
            ("cpu@dup", 0x0000_0000_0000_0100u64),
            ("cpu@aff3", 0x0000_0001_0000_0201u64),
        ] {
            b.begin(name);
            b.prop("device_type", b"cpu\0");
            b.prop("reg", &mpidr.to_be_bytes());
            b.end();
        }
        b.end();
        b.end();

        let blob = b.finish();
        let fdt = Fdt::from_bytes(&blob).expect("valid fdt");
        let mut out = [0u64; 8];
        let n = fdt.cpu_mpidrs(&mut out);
        assert_eq!(n, 3);
        assert_eq!(&out[..n], &[0x0, 0x100, 0x1_0000_0201]);
    }
}
