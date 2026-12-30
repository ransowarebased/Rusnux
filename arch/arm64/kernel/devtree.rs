//! Boot-time machine selection. No hardware accesses are performed here.
//!
//! Platform/board-specific resource discovery is injected via [`Machine::discover_with`]
//! so this module stays vendor-neutral and free of board crate dependencies.

use super::fdt::Fdt;

/// Matched firmware machine description.
#[derive(Debug)]
pub(crate) enum Machine<B = ()> {
    /// Generic virtual machine matching `linux,dummy-virt` with PL011 + GICv2/v3.
    Virt {
        /// Physical base address of the PL011 UART.
        uart: usize,
        /// Physical base address of the GIC distributor.
        dist: usize,
        /// Physical base address of the GIC CPU interface (v2) or redistributor (v3).
        cpu: usize,
        /// `true` for GICv3, `false` for GICv2.
        v3: bool,
    },
    /// Board-specific machine descriptor produced by a registered board probe.
    Board(B),
}

impl<B> Machine<B> {
    /// Matches a generic `linux,dummy-virt` tree or delegates to `probe_board`.
    pub(crate) fn discover_with(
        tree: &Fdt<'_>,
        probe_board: impl FnOnce(&Fdt<'_>) -> Option<B>,
    ) -> Option<Self> {
        let root = tree.find_node("/")?;
        if !root.is_compatible("linux,dummy-virt") {
            return probe_board(tree).map(Self::Board);
        }
        let mut uart = None;
        let mut gic = None;
        tree.devices(|d| {
            let n = d.node;
            let mapped = |i, min| {
                let r = d.reg(i)?;
                (r.base.is_multiple_of(4096)
                    && r.base >= 0x0800_0000
                    && r.size >= min
                    && r.base.checked_add(r.size)? <= 0x1000_0000)
                    .then_some(r.base as usize)
            };
            if n.is_compatible("arm,pl011") && uart.is_none() {
                uart = mapped(0, 4096);
            }
            let v3 = n.is_compatible("arm,gic-v3");
            if (v3 || n.is_compatible("arm,cortex-a15-gic"))
                && n.has_property("interrupt-controller")
            {
                gic = mapped(0, if v3 { 65536 } else { 4096 })
                    .zip(mapped(1, if v3 { 0x20000 } else { 4096 }))
                    .map(|(dist, cpu)| (dist, cpu, v3));
            }
        });
        let (dist, cpu, v3) = gic?;
        Some(Self::Virt {
            uart: uart?,
            dist,
            cpu,
            v3,
        })
    }
}
