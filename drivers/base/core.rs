//! Driver core (Linux `drivers/base/core.c`).
//!
//! [`device_add`] is the single place a device becomes visible: it builds the
//! `sysfs` directory and links, creates the `devtmpfs` node and queues the
//! `uevent`. [`device_del`] undoes all three.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use rusnux_arch_aarch64::{smp, IrqSafeSpinLock};

use crate::vfs::char_dev::mkdev;
use crate::vfs::devtmpfs::DevTmpFs;
use crate::vfs::{sysfs, NodeKind, VfsError};

#[path = "../char/mem.rs"]
pub mod mem;

/// Uevents kept while waiting for delivery; older ones are dropped.
const MAX_PENDING_UEVENTS: usize = 64;

/// A character node known at build time.
#[derive(Clone, Copy, Debug)]
pub struct CharNode {
    /// Kernel device name (`sysfs` directory name).
    pub name: &'static str,
    /// Path of the node relative to `/dev`.
    pub devname: &'static str,
    /// Class directory under `/sys/class`.
    pub class: &'static str,
    /// Major number.
    pub major: u32,
    /// Minor number.
    pub minor: u32,
    /// Default node permissions.
    pub mode: u32,
}

impl CharNode {
    /// Encoded `dev_t`.
    pub const fn rdev(&self) -> u64 {
        mkdev(self.major, self.minor)
    }
}

/// How a device is grouped in `sysfs`.
#[derive(Clone, Copy, Debug)]
pub enum Subsystem {
    /// Listed under `/sys/class/<name>`.
    Class(&'static str),
    /// Listed under `/sys/bus/<name>/devices`.
    Bus(&'static str),
}

/// Device number and node of a character device.
#[derive(Clone, Debug)]
pub struct DevNode {
    /// Path relative to `/dev`.
    pub name: String,
    /// Major number.
    pub major: u32,
    /// Minor number.
    pub minor: u32,
    /// Default permissions.
    pub mode: u32,
}

/// Description handed to [`device_add`].
#[derive(Clone, Debug)]
pub struct Device {
    /// Kernel device name.
    pub name: String,
    /// Directory below `/sys` that holds the device (e.g. `devices/virtual/mem`).
    pub parent: String,
    /// Class or bus membership.
    pub subsystem: Subsystem,
    /// Character node, if userspace can open the device.
    pub node: Option<DevNode>,
    /// Extra `KEY=VALUE` uevent variables.
    pub env: Vec<String>,
}

impl Device {
    /// A class device with no parent hardware (`/sys/devices/virtual/<class>/<name>`).
    pub fn virtual_device(class: &'static str, name: &str) -> Self {
        Self {
            name: name.to_string(),
            parent: format!("devices/virtual/{class}"),
            subsystem: Subsystem::Class(class),
            node: None,
            env: Vec::new(),
        }
    }

    /// Gives the device a character node.
    pub fn with_node(mut self, name: &str, major: u32, minor: u32, mode: u32) -> Self {
        self.node = Some(DevNode {
            name: name.to_string(),
            major,
            minor,
            mode,
        });
        self
    }

    fn subsystem_name(&self) -> &'static str {
        match self.subsystem {
            Subsystem::Class(name) | Subsystem::Bus(name) => name,
        }
    }

    fn uevent_vars(&self) -> Vec<String> {
        let mut vars = Vec::new();
        if let Some(node) = &self.node {
            vars.push(format!("MAJOR={}", node.major));
            vars.push(format!("MINOR={}", node.minor));
            vars.push(format!("DEVNAME={}", node.name));
            vars.push(format!("DEVMODE=0{:o}", node.mode));
        }
        vars.extend(self.env.iter().cloned());
        vars
    }
}

static DEVICES: IrqSafeSpinLock<BTreeMap<String, Arc<Device>>> =
    IrqSafeSpinLock::new(BTreeMap::new());
static UEVENTS: IrqSafeSpinLock<VecDeque<Vec<u8>>> = IrqSafeSpinLock::new(VecDeque::new());
static UEVENTS_PENDING: AtomicBool = AtomicBool::new(false);
static SEQNUM: AtomicU64 = AtomicU64::new(0);

/// Queues one `NETLINK_KOBJECT_UEVENT` message.
fn kobject_uevent(devpath: &str, device: &Device, action: &str) {
    let seq = SEQNUM.fetch_add(1, Ordering::Relaxed) + 1;
    let mut msg = Vec::new();
    let mut push = |s: &str| {
        msg.extend_from_slice(s.as_bytes());
        msg.push(0);
    };
    push(&format!("{action}@/{devpath}"));
    push(&format!("ACTION={action}"));
    push(&format!("DEVPATH=/{devpath}"));
    push(&format!("SUBSYSTEM={}", device.subsystem_name()));
    for var in device.uevent_vars() {
        push(&var);
    }
    push(&format!("SEQNUM={seq}"));

    let mut queue = UEVENTS.lock();
    if queue.len() >= MAX_PENDING_UEVENTS {
        queue.pop_front();
    }
    queue.push_back(msg);
    UEVENTS_PENDING.store(true, Ordering::Release);
}

/// Takes the queued uevent messages for broadcast.
pub(crate) fn take_uevents() -> VecDeque<Vec<u8>> {
    if !UEVENTS_PENDING.swap(false, Ordering::AcqRel) {
        return VecDeque::new();
    }
    core::mem::take(&mut *UEVENTS.lock())
}

fn add_uevent_attr(devpath: &str, device: &Arc<Device>) -> Result<(), VfsError> {
    let show = device.clone();
    let store = device.clone();
    let path = devpath.to_string();
    sysfs::create_attr_rw(
        &format!("{devpath}/uevent"),
        0o644,
        move || {
            let mut text = String::new();
            for var in show.uevent_vars() {
                text.push_str(&var);
                text.push('\n');
            }
            text.into_bytes()
        },
        // Writing an action re-emits the event; device managers use this to
        // "coldplug" the devices that appeared before they started.
        move |data| {
            let text = core::str::from_utf8(data).map_err(|_| VfsError::InvalidArg)?;
            let action = text.split_ascii_whitespace().next().unwrap_or("");
            if !matches!(
                action,
                "add" | "remove" | "change" | "move" | "online" | "offline" | "bind" | "unbind"
            ) {
                return Err(VfsError::InvalidArg);
            }
            kobject_uevent(&path, &store, action);
            Ok(())
        },
    )
}

/// Publishes a device and returns its path below `/sys`.
pub fn device_add(device: Device) -> Result<String, VfsError> {
    let devpath = format!("{}/{}", device.parent, device.name);
    let subsystem = device.subsystem_name();
    let (subsys_dir, member) = match device.subsystem {
        Subsystem::Class(_) => (
            format!("class/{subsystem}"),
            format!("class/{subsystem}/{}", device.name),
        ),
        Subsystem::Bus(_) => (
            format!("bus/{subsystem}"),
            format!("bus/{subsystem}/devices/{}", device.name),
        ),
    };
    let device = Arc::new(device);
    {
        let mut devices = DEVICES.lock();
        if devices.contains_key(&devpath) {
            return Err(VfsError::AlreadyExists);
        }
        devices.insert(devpath.clone(), device.clone());
    }

    let publish = || -> Result<(), VfsError> {
        sysfs::create_dir_all(&devpath)?;
        sysfs::create_dir_all(&subsys_dir)?;
        add_uevent_attr(&devpath, &device)?;
        sysfs::create_link(&format!("{devpath}/subsystem"), &subsys_dir)?;
        sysfs::create_link(&member, &devpath)?;
        if let Some(node) = &device.node {
            let (major, minor) = (node.major, node.minor);
            sysfs::create_attr(&format!("{devpath}/dev"), &format!("{major}:{minor}\n"))?;
            sysfs::create_link(&format!("dev/char/{major}:{minor}"), &devpath)?;
            match DevTmpFs::system().create_node(
                &node.name,
                NodeKind::CharDevice,
                node.mode,
                mkdev(major, minor),
            ) {
                // Userspace owns `/dev`: a node it created first stays.
                Ok(()) | Err(VfsError::AlreadyExists) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    };
    // A half-published device (name or number clash) is withdrawn.
    if let Err(e) = publish() {
        let _ = device_del(&devpath);
        return Err(e);
    }
    kobject_uevent(&devpath, &device, "add");
    Ok(devpath)
}

/// Withdraws the device at `devpath` from `sysfs` and `devtmpfs`.
pub fn device_del(devpath: &str) -> Result<(), VfsError> {
    let device = DEVICES.lock().remove(devpath).ok_or(VfsError::NotFound)?;
    kobject_uevent(devpath, &device, "remove");
    let subsystem = device.subsystem_name();
    let member = match device.subsystem {
        Subsystem::Class(_) => format!("class/{subsystem}/{}", device.name),
        Subsystem::Bus(_) => format!("bus/{subsystem}/devices/{}", device.name),
    };
    sysfs::remove_link_to(&member, devpath);
    if let Some(node) = &device.node {
        let (major, minor) = (node.major, node.minor);
        sysfs::remove_link_to(&format!("dev/char/{major}:{minor}"), devpath);
        DevTmpFs::system().delete_node(&node.name, NodeKind::CharDevice, mkdev(major, minor));
    }
    sysfs::remove(devpath);
    Ok(())
}

fn add_char_nodes(nodes: &[CharNode]) {
    for n in nodes {
        let device =
            Device::virtual_device(n.class, n.name).with_node(n.devname, n.major, n.minor, n.mode);
        if let Err(e) = device_add(device) {
            crate::log_warn!("driver", "{}: {:?}", n.name, e);
        }
    }
}

fn add_loopback() {
    let mut lo = Device::virtual_device("net", "lo");
    lo.env = ["INTERFACE=lo", "IFINDEX=1"].map(String::from).to_vec();
    let Ok(path) = device_add(lo) else {
        return;
    };
    for (name, value) in [
        ("address", "00:00:00:00:00:00\n"),
        ("flags", "0x9\n"),
        ("ifindex", "1\n"),
        ("mtu", "65536\n"),
        ("operstate", "unknown\n"),
        ("type", "772\n"),
    ] {
        let _ = sysfs::create_attr(&format!("{path}/{name}"), value);
    }
}

static CPUS_PUBLISHED: AtomicUsize = AtomicUsize::new(0);

fn cpu_count() -> usize {
    smp::online_cpu_count().clamp(1, smp::MAX_CPUS)
}

fn cpu_range() -> Vec<u8> {
    match cpu_count() {
        1 => "0\n".into(),
        n => format!("0-{}\n", n - 1).into_bytes(),
    }
}

/// Adds the `cpuN` devices of processors brought online since the last call.
pub(crate) fn sync_cpus() {
    let online = cpu_count();
    let published = CPUS_PUBLISHED.load(Ordering::Acquire);
    if published >= online || CPUS_PUBLISHED.swap(online, Ordering::AcqRel) >= online {
        return;
    }
    for index in published..online {
        let device = Device {
            name: format!("cpu{index}"),
            parent: "devices/system/cpu".to_string(),
            subsystem: Subsystem::Bus("cpu"),
            node: None,
            env: Vec::new(),
        };
        if let Ok(path) = device_add(device) {
            let _ = sysfs::create_attr(&format!("{path}/online"), "1\n");
        }
    }
}

fn add_skeleton() -> Result<(), VfsError> {
    for dir in [
        "block",
        "bus/platform/devices",
        "bus/platform/drivers",
        "bus/amba/devices",
        "bus/amba/drivers",
        "bus/cpu/devices",
        "bus/cpu/drivers",
        "class/block",
        "class/graphics",
        "class/power_supply",
        "dev/block",
        "dev/char",
        "devices/platform",
        "devices/system/cpu",
        "devices/virtual",
        "firmware",
        "fs/selinux",
        "kernel",
        "module",
        "power",
    ] {
        sysfs::create_dir_all(dir)?;
    }
    sysfs::create_attr("kernel/name", "rusnux\n")?;
    sysfs::create_attr("kernel/version", "0.1.0\n")?;
    sysfs::create_attr_ro("kernel/uevent_seqnum", || {
        format!("{}\n", SEQNUM.load(Ordering::Relaxed)).into_bytes()
    })?;
    for name in ["online", "possible", "present"] {
        sysfs::create_attr_ro(&format!("devices/system/cpu/{name}"), cpu_range)?;
    }
    sysfs::create_attr(
        "devices/system/cpu/kernel_max",
        &format!("{}\n", smp::MAX_CPUS - 1),
    )
}

/// Registers the generic devices. Safe to call repeatedly.
pub fn driver_init() {
    static DONE: AtomicBool = AtomicBool::new(false);
    if DONE.swap(true, Ordering::AcqRel) {
        return;
    }
    mem::register_drivers();
    if let Err(e) = add_skeleton() {
        crate::log_warn!("sysfs", "skeleton: {:?}", e);
    }
    add_char_nodes(mem::CORE_CHAR_NODES);
    add_loopback();
    sync_cpus();
}

/// Registers the Android IPC devices. Safe to call repeatedly.
pub fn android_ipc_init() {
    static DONE: AtomicBool = AtomicBool::new(false);
    driver_init();
    if !DONE.swap(true, Ordering::AcqRel) {
        add_char_nodes(mem::ANDROID_IPC_NODES);
    }
}
