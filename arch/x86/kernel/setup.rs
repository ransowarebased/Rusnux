//! EFI storage setup. The boot profile, outside the filesystem crates, orders
//! the root images. Boot failures go to the serial console before any shell runs.
use super::{halt, hex, serial, Clock};
use alloc::{format, vec::Vec};
use rusnux_ahci::{Controller, Port};
use rusnux_block::{bio::Media, BlockDevice};
use rusnux_overlayfs::{Root, DIR, FILE, LINK};

fn trace(label: &str, n: usize) {
    serial(label.as_bytes());
    serial(b" ");
    hex(n);
    serial(b"\r\n")
}
fn ticks() -> u64 {
    // SAFETY: the boot CPU supports the TSC and the caller runs at CPL0.
    unsafe { core::arch::x86_64::_rdtsc() }
}
fn required<T, E: core::fmt::Debug>(label: &str, r: core::result::Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => {
            serial(format!("FAILED {} {:?}\r\n", label, e).as_bytes());
            halt()
        }
    }
}

pub(super) fn mount(clock: &Clock) -> Root<Port, Port> {
    let bar = required("PCI AHCI", crate::pci::ahci().ok_or("no HBA"));
    trace("AHCI BAR5", bar);
    // SAFETY: PCI supplied the mapped BAR. This CPU exclusively owns the HBA.
    let mut hba = required("AHCI", unsafe {
        Controller::new(bar, ticks, clock.timeout())
    });
    trace("AHCI ports", hba.ports() as usize);
    // Port 0 is the ESP. Only the optical drive and save disk are claimed.
    let cd = required("ATAPI", hba.attach(1, true, trace));
    trace("ATAPI sectors", cd.block_count() as usize);
    let save = required("ATA", hba.attach(2, false, trace));
    trace("ATA sectors", save.block_count() as usize);
    let mut media = required("optical media", Media::open(cd));
    let index = required("ISO9660", rusnux_isofs::index(&mut media));
    let mut layers = Vec::new();
    let mut sources = Vec::new();
    for name in include_str!(env!("RUSNUX_SFS"))
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let extent = *required(name, index.get(name).ok_or("missing layer"));
        trace(name, extent.len as usize);
        sources.push(name);
        layers.push(extent)
    }
    let mut root = required("overlay", Root::mount(media, &layers, save));
    root.set_time(clock.seconds());
    let lower = sources.join(":");
    let options = format!("rw,lowerdir={lower},upperdir=sata0.2");
    let mounts = format!("overlay / overlay {options} 0 0\nproc /proc proc ro 0 0\n");
    let info =
        format!("1 0 0:1 / / rw - overlay overlay {options}\n2 1 0:2 / /proc ro - proc proc ro\n");
    required(
        "proc mount",
        root.mount_snapshot(
            "/proc",
            &[
                ("self", DIR | 0o555, b""),
                ("self/mounts", FILE | 0o444, mounts.as_bytes()),
                ("self/mountinfo", FILE | 0o444, info.as_bytes()),
                ("mounts", LINK | 0o777, b"self/mounts"),
                (
                    "filesystems",
                    FILE | 0o444,
                    b"\tiso9660\n\tsquashfs\nnodev\toverlay\nnodev\tproc\n",
                ),
                ("version", FILE | 0o444, b"Rusnux 0.1 (x86_64)\n"),
            ],
        ),
    );
    trace("SquashFS layers", layers.len());
    trace("save generation", root.generation() as usize);
    root
}
