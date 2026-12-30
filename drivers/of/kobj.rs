//! Device tree view and platform devices (Linux `drivers/of/kobj.c` and
//! `of_platform_populate`).
//!
//! `/sys/firmware/devicetree/base` mirrors the firmware tree, `/sys/firmware/fdt`
//! is the raw blob and every enabled node with a `compatible` on a simple bus
//! becomes a device under `/sys/devices/platform`.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::fdt::{Fdt, FdtNode, MemRange};

/// Host callbacks connecting firmware-tree publishing to the driver core and `sysfs`.
pub trait OfKobjOps {
    /// Ensures the driver core and `sysfs` skeleton are initialized.
    fn driver_init(&self);
    /// Publishes a platform or AMBA device and returns its path below `/sys`.
    fn add_device(
        &self,
        name: String,
        parent: String,
        bus: &'static str,
        env: Vec<String>,
    ) -> Option<String>;
    /// Exposes a static binary blob at `path` below `/sys`.
    fn create_blob(&self, path: &str, mode: u32, data: &'static [u8]);
    /// Exposes a read-only text attribute at `path` below `/sys`.
    fn create_attr(&self, path: &str, value: &str);
    /// Creates a symlink from `path` to `target` (both relative to `/sys`).
    fn create_link(&self, path: &str, target: &str);
    /// Creates a directory at `path` exposing the properties of `dt`.
    fn create_dt_dir(&self, path: &str, dt: FdtNode<'static>);
}

const DT_BASE: &str = "firmware/devicetree/base";

/// Buses whose children are devices in their own right.
const SIMPLE_BUSES: [&str; 4] = ["simple-bus", "simple-mfd", "isa", "arm,amba-bus"];

/// `#address-cells` of a bus, defaulting as the specification does.
fn cells(bus: &FdtNode<'_>, name: &str, default: u32) -> u32 {
    bus.u32_prop(name).unwrap_or(default)
}

fn read_cells(raw: &mut &[u8], count: u32) -> Option<u64> {
    let mut value = 0u64;
    for _ in 0..count {
        value = (value << 32) | u64::from(u32::from_be_bytes(raw.get(..4)?.try_into().ok()?));
        *raw = &raw[4..];
    }
    Some(value)
}

/// First address of `node`, translated through the `ranges` of `buses`
/// (root first). Used only to name the device.
fn unit_address(node: &FdtNode<'_>, buses: &[FdtNode<'_>]) -> Option<u64> {
    let parent = buses.last()?;
    let mut regs = [MemRange::default(); 1];
    let ac = cells(parent, "#address-cells", 2);
    let sc = cells(parent, "#size-cells", 1);
    if node.read_reg(ac, sc, &mut regs) == 0 {
        return None;
    }
    let mut address = regs[0].base;
    for pair in buses.windows(2).rev() {
        let (outer, bus) = (pair[0], pair[1]);
        let mut raw = bus.ranges_bytes()?;
        if raw.is_empty() {
            continue;
        }
        let ac = cells(&bus, "#address-cells", 2);
        let pc = cells(&outer, "#address-cells", 2);
        let sc = cells(&bus, "#size-cells", 1);
        address = loop {
            let start = read_cells(&mut raw, ac)?;
            let dest = read_cells(&mut raw, pc)?;
            let len = read_cells(&mut raw, sc)?;
            if let Some(off) = address.checked_sub(start) {
                if off < len {
                    break dest.checked_add(off)?;
                }
            }
        };
    }
    Some(address)
}

/// Adds the device described by `node` and returns its path below `/sys`.
fn add_platform_device(
    node: &FdtNode<'static>,
    buses: &[FdtNode<'_>],
    parent: &str,
    of_path: &str,
    ops: &impl OfKobjOps,
) -> Option<String> {
    let name = node.name.split('@').next().unwrap_or(node.name);
    let unit = node.name.split_once('@').map(|(_, unit)| unit);
    let device_name = match unit_address(node, buses) {
        Some(address) => format!("{address:x}.{name}"),
        None => unit.map_or_else(|| name.to_string(), |unit| format!("{name}@{unit}")),
    };

    let compatibles: Vec<&str> = node
        .property("compatible")
        .map(|p| {
            p.value
                .split(|&b| b == 0)
                .filter_map(|s| core::str::from_utf8(s).ok())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let mut modalias = format!("of:N{name}T(null)");
    let mut env = alloc::vec![format!("OF_NAME={name}"), format!("OF_FULLNAME=/{of_path}")];
    for (index, compatible) in compatibles.iter().enumerate() {
        env.push(format!("OF_COMPATIBLE_{index}={compatible}"));
        modalias.push('C');
        modalias.push_str(compatible);
    }
    env.push(format!("OF_COMPATIBLE_N={}", compatibles.len()));
    env.push(format!("MODALIAS={modalias}"));

    let bus = if compatibles.contains(&"arm,primecell") {
        "amba"
    } else {
        "platform"
    };
    let path = ops.add_device(device_name, parent.to_string(), bus, env)?;
    ops.create_attr(&format!("{path}/modalias"), &format!("{modalias}\n"));
    ops.create_link(&format!("{path}/of_node"), &format!("{DT_BASE}/{of_path}"));
    Some(path)
}

/// Publishes the firmware device tree. Only the first call has an effect.
pub fn publish_firmware_tree(blob: &'static [u8], ops: &impl OfKobjOps) {
    static DONE: AtomicBool = AtomicBool::new(false);
    ops.driver_init();
    if DONE.load(Ordering::Acquire) {
        return;
    }
    let Ok(fdt) = Fdt::from_bytes(blob) else {
        return;
    };
    DONE.store(true, Ordering::Release);
    // Nodes borrow the parsed header, which lives as long as sysfs: forever.
    let fdt: &'static Fdt<'static> = Box::leak(Box::new(fdt));
    ops.create_blob("firmware/fdt", 0o400, blob);

    // Ancestors of the node being visited, and for each the sysfs directory its
    // children are populated into (`None` below a node that is not a bus).
    let mut ancestors: Vec<FdtNode<'static>> = Vec::new();
    let mut buses: Vec<Option<String>> = Vec::new();
    fdt.walk_nodes(|node, segments| {
        let depth = node.depth;
        if depth >= segments.len() || depth > ancestors.len() {
            return;
        }
        ancestors.truncate(depth);
        buses.truncate(depth);
        let of_path = segments[1..].join("/");
        let dir = if of_path.is_empty() {
            DT_BASE.to_string()
        } else {
            format!("{DT_BASE}/{of_path}")
        };
        ops.create_dt_dir(&dir, node);

        let mut children_bus = None;
        if depth == 0 {
            children_bus = Some("devices/platform".to_string());
        } else if let Some(Some(parent)) = buses.last() {
            if node.available() && node.has_property("compatible") {
                let device = add_platform_device(&node, &ancestors, parent, &of_path, ops);
                if SIMPLE_BUSES.iter().any(|b| node.is_compatible(b)) {
                    children_bus = device;
                }
            }
        }
        ancestors.push(node);
        buses.push(children_bus);
    });
}
