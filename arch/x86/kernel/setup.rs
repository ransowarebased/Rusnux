//! EFI storage setup for the `disk-root` profile.
//!
//! Discovers PCI AHCI, attaches ATAPI optical media (SquashFS layers) and the
//! provisioned SATA save disk, and returns an [`OverlayFs`] ready to mount at `/`
//! in the unified VFS.

use super::{halt, hex, serial, Clock};
use alloc::{format, string::String, vec::Vec};
use rusnux_ahci::{Controller, Port};
use rusnux_arch_x86::timer::rdtsc;
use rusnux_block::{bio::Media, BlockDevice};
use rusnux_overlayfs::{OverlayFs, Root};

fn trace(label: &str, n: usize) {
    serial(label.as_bytes());
    serial(b" ");
    hex(n);
    serial(b"\r\n");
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

pub(super) fn mount(clock: &Clock) -> (OverlayFs<Port, Port>, String) {
    let bar = required("PCI AHCI", crate::pci::ahci().ok_or("no HBA"));
    trace("AHCI BAR5", bar);
    // SAFETY: PCI supplied the mapped BAR. This CPU exclusively owns the HBA.
    let mut hba = required("AHCI", unsafe {
        Controller::new(bar, rdtsc, clock.timeout())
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
        layers.push(extent);
    }
    let mut root = required("overlay", Root::mount(media, &layers, save));
    root.set_time(clock.seconds());
    trace("SquashFS layers", layers.len());
    trace("save generation", root.generation() as usize);
    let lower = sources.join(":");
    let opts = format!("rw,lowerdir={lower},upperdir=sata0.2");
    (OverlayFs::new(root), opts)
}
