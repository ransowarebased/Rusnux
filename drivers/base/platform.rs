//! Device-tree platform driver registry and initcall ordering (Linux `drivers/base/platform.c`).
//!
//! Each driver declares its own `of_match_table`, [`InitcallLevel`], and `probe`
//! callback. During boot, [`probe_all`] walks enabled firmware DT nodes and invokes
//! matching drivers in initcall order without generic code naming board crates.

use rusnux_kernel_core::fdt::{address::Device, Fdt, FdtNode, MemRange};

/// Initcall priority ordering mirroring upstream Linux initcall levels.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum InitcallLevel {
    /// Early clock, IRQ, and reset providers (`core_initcall`).
    Core = 0,
    /// Bus controllers such as SPMI (`subsys_initcall`).
    Subsys = 1,
    /// Serial consoles, watchdog, poweroff, PHY, framebuffer (`device_initcall`).
    Device = 2,
    /// Consumers depending on Core/Subsys/Device providers (`late_initcall`).
    Late = 3,
}

/// Ordered array of all initcall levels from earliest to latest.
pub const INITCALL_LEVELS: [InitcallLevel; 4] = [
    InitcallLevel::Core,
    InitcallLevel::Subsys,
    InitcallLevel::Device,
    InitcallLevel::Late,
];

/// Interrupt-controller context resolved before probing consumer drivers.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProbeContext {
    /// Active GIC (`arm,gic-v3` or `arm,cortex-a15-gic`) phandle, if found.
    pub gic_phandle: Option<u32>,
    /// Optional wakeup interrupt-controller `(wake_phandle, gic_phandle)` pair.
    pub wake_parent: Option<(u32, u32)>,
}

impl ProbeContext {
    /// Discovers the active GIC phandle from `tree`.
    pub fn discover(tree: &Fdt<'_>) -> Self {
        Self::discover_with_wake_compats(tree, &[])
    }

    /// Discovers the active GIC and any optional wakeup interrupt-controller parent
    /// matching `wake_compats` (3-cell `#interrupt-cells` nodes chained to the GIC).
    pub fn discover_with_wake_compats(tree: &Fdt<'_>, wake_compats: &[&str]) -> Self {
        let mut ctx = Self::default();
        tree.devices(|d| {
            let n = d.node;
            if (n.is_compatible("arm,gic-v3") || n.is_compatible("arm,cortex-a15-gic"))
                && n.has_property("interrupt-controller")
                && n.interrupt_cells() == Some(3)
            {
                if ctx.gic_phandle.is_none() {
                    ctx.gic_phandle = node_phandle(n);
                }
            } else if n.interrupt_cells() == Some(3)
                && wake_compats.iter().any(|compat| n.is_compatible(compat))
            {
                ctx.wake_parent = node_phandle(n).zip(n.u32_prop("interrupt-parent"));
            }
        });
        ctx
    }

    /// Resolves named SPI interrupt `name` on `dev` against the active GIC or wakeup parent.
    pub fn resolve_spi(&self, dev: Device<'_, '_>, name: &str) -> Option<u32> {
        let (parent, num) = dev.spi(name)?;
        let gic = self.gic_phandle?;
        (parent == gic || self.wake_parent == Some((parent, gic))).then_some(num)
    }
}

/// Platform driver descriptor matched against DT `compatible` strings.
pub struct PlatformDriver {
    /// Human-readable driver name (e.g. `"example-clk"`).
    pub name: &'static str,
    /// DT `compatible` strings matched against each enabled device node.
    pub of_match_table: &'static [&'static str],
    /// Initcall ordering level determining when `probe` runs.
    pub level: InitcallLevel,
    /// Probe callback receiving the matched device view and interrupt context.
    ///
    /// Returns `Ok(())` when the device bound successfully, or a negative errno-style
    /// code when skipped or invalid.
    pub probe: fn(dev: Device<'_, '_>, ctx: &ProbeContext) -> Result<(), i32>,
}

/// Returns the non-zero, non-sentinel phandle of `node`, if present.
pub fn node_phandle(node: FdtNode<'_>) -> Option<u32> {
    node.u32_prop("phandle")
        .or_else(|| node.u32_prop("linux,phandle"))
        .filter(|&p| p != 0 && p != u32::MAX)
}

/// Validates that `range` is non-zero, 4-byte aligned, at least `minimum` bytes,
/// and fits within the 39-bit identity-mapped address space.
pub fn checked_mmio(range: MemRange, minimum: u64) -> Option<MemRange> {
    (range.base != 0
        && range.base.is_multiple_of(4)
        && range.size >= minimum
        && range.base.checked_add(range.size)? <= 1 << 39)
        .then_some(range)
}

/// Returns `true` if `node`'s `compatible` list contains any entry from `driver.of_match_table`.
pub fn matches_driver(driver: &PlatformDriver, node: FdtNode<'_>) -> bool {
    driver
        .of_match_table
        .iter()
        .any(|compat| node.is_compatible(compat))
}

/// Walks enabled DT nodes and probes every driver registered at `level`.
///
/// Returns the number of successful `probe` calls.
pub fn probe_level(
    tree: &Fdt<'_>,
    drivers: &[&PlatformDriver],
    level: InitcallLevel,
    ctx: &ProbeContext,
) -> usize {
    let mut bound = 0usize;
    tree.devices(|dev| {
        for drv in drivers {
            if drv.level != level {
                continue;
            }
            if matches_driver(drv, dev.node) && (drv.probe)(dev, ctx).is_ok() {
                bound += 1;
            }
        }
    });
    bound
}

/// Probes all registered `drivers` against `tree` in [`INITCALL_LEVELS`] order.
///
/// Returns the total number of successful `probe` calls across all levels.
pub fn probe_all(tree: &Fdt<'_>, drivers: &[&PlatformDriver]) -> usize {
    probe_all_with_wake_compats(tree, drivers, &[])
}

/// Probes all registered `drivers` against `tree` in [`INITCALL_LEVELS`] order,
/// recognizing any wakeup interrupt-controller parents listed in `wake_compats`.
///
/// Returns the total number of successful `probe` calls across all levels.
pub fn probe_all_with_wake_compats(
    tree: &Fdt<'_>,
    drivers: &[&PlatformDriver],
    wake_compats: &[&str],
) -> usize {
    let ctx = ProbeContext::discover_with_wake_compats(tree, wake_compats);
    let mut bound = 0usize;
    for level in INITCALL_LEVELS {
        bound += probe_level(tree, drivers, level, &ctx);
    }
    bound
}
