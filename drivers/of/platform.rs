//! Boot-time machine selection. No hardware accesses are performed here.
use super::{fdt::Fdt, resources::Resources};
use alloc::boxed::Box;

#[derive(Debug)]
pub(crate) enum Machine {
    Virt {
        uart: usize,
        dist: usize,
        cpu: usize,
        v3: bool,
    },
    Ginkgo(Box<Resources>),
}

impl Machine {
    pub(crate) fn discover(tree: &Fdt<'_>) -> Option<Self> {
        let root = tree.find_node("/")?;
        if !root.is_compatible("linux,dummy-virt") {
            return Resources::discover(tree).map(Box::new).map(Self::Ginkgo);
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
