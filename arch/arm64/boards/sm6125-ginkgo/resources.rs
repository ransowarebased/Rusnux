//! SM6125 resources resolved from the firmware tree. This pass performs no I/O.

use alloc::vec::Vec;
use rusnux_of::fdt::{address::Device, Fdt, FdtNode, MemRange};

/// Translated eMMC controller resources.
#[derive(Debug, Clone, Copy)]
pub struct Emmc {
    /// SDHCI host register window.
    pub host: MemRange,
    /// CQHCI command-queue register window.
    pub queue: MemRange,
    /// Host controller SPI number.
    pub irq: u32,
}

/// Translated SPMI PMIC arbiter register windows.
#[derive(Debug, Clone, Copy)]
pub struct Spmi {
    /// Core register window.
    pub core: MemRange,
    /// Per-channel register window.
    pub channels: MemRange,
    /// Observer register window.
    pub observer: MemRange,
    /// Configuration register window.
    pub config: MemRange,
}

/// Translated USB controller and PHY resources.
#[derive(Debug, Clone, Copy)]
pub struct Usb {
    /// DWC3 core register window.
    pub core: MemRange,
    /// QSCRATCH wrapper register window.
    pub wrapper: MemRange,
    /// USB interrupt SPI number.
    pub irq: u32,
    /// QUSB2 PHY register window.
    pub phy: MemRange,
    /// PHY clamp/reset register window.
    pub clamp: MemRange,
}

/// Block offsets copied from one `qcom,sde-*-off` property.
#[derive(Debug, Clone, Copy, Default)]
pub struct Offsets {
    /// Decoded big-endian offset values.
    pub values: [u32; 8],
    /// Number of valid entries in `values`.
    pub len: usize,
}

/// Translated display controller metadata.
#[derive(Debug, Clone, Copy)]
pub struct Display {
    /// MDP/SDE register window.
    pub mdp: MemRange,
    /// Top block offset.
    pub top: u32,
    /// CTL block offsets.
    pub ctl: Offsets,
    /// Layer mixer block offsets.
    pub mixer: Offsets,
    /// Source pipe block offsets.
    pub sspp: Offsets,
    /// Bitmask of VIG pipes.
    pub vig_mask: u32,
    /// Interface block offsets.
    pub intf: Offsets,
    /// Bitmask of DSI interfaces.
    pub dsi_mask: u32,
}

/// Translated GPU and SMMU resources.
#[derive(Debug, Clone, Copy)]
pub struct Gpu {
    /// KGSL register window.
    pub regs: MemRange,
    /// GPU SMMU register window.
    pub smmu: MemRange,
    /// GPU clock controller register window.
    pub gpucc: MemRange,
}

/// Owned, immutable snapshot. Only compatible and enabled nodes enter the snapshot.
#[derive(Debug, Clone)]
pub struct Resources {
    /// GIC distributor window.
    pub dist: MemRange,
    /// GIC redistributor window.
    pub redist: MemRange,
    /// GIC redistributor frame stride.
    pub stride: usize,
    /// Virtual and physical timer PPIs.
    pub timer_ppis: Option<(u32, u32)>,
    /// SPMI arbiter windows.
    pub spmi: Spmi,
    /// Global clock controller window.
    pub gcc: Option<MemRange>,
    /// eMMC host/queue resources.
    pub emmc: Option<Emmc>,
    /// Debug UART window.
    pub uart: Option<MemRange>,
    /// Watchdog timer window.
    pub watchdog: Option<MemRange>,
    /// `PS_HOLD` reset register window.
    pub pshold: Option<MemRange>,
    /// USB controller and PHY resources.
    pub usb: Option<Usb>,
    /// Continuous-splash framebuffer reservation.
    pub splash: Option<MemRange>,
    /// SDE/DPU display metadata.
    pub display: Option<Display>,
    /// Adreno GPU and SMMU metadata.
    pub gpu: Option<Gpu>,
    // Opt-in bring-up checks requested on the command line.
    /// Enable display takeover bring-up probe.
    pub display_takeover: bool,
    /// Enable GPU bring-up probe.
    pub gpu_probe: bool,
    /// Persistent `ramoops` reservation.
    pub ramoops: Option<MemRange>,
    // Metadata only. No direct access to the secure engine during boot.
    /// QCE engine, BAM, and SPI metadata.
    pub qce: Option<(MemRange, MemRange, u32)>,
    /// QSEECOM reserved-memory window and `no-map` flag.
    pub qsee: Option<(MemRange, bool)>,
    /// Enabled CPU MPIDR affinities in firmware order.
    pub cpus: Vec<u64>,
}

fn phandle(n: FdtNode<'_>) -> Option<u32> {
    n.u32_prop("phandle")
        .or_else(|| n.u32_prop("linux,phandle"))
        .filter(|&p| p != 0 && p != u32::MAX)
}

// All current ARM64 device mappings use 39-bit identity addresses.
fn checked(r: MemRange, minimum: u64) -> Option<MemRange> {
    (r.base != 0
        && r.base.is_multiple_of(4)
        && r.size >= minimum
        && r.base.checked_add(r.size)? <= 1 << 39)
        .then_some(r)
}

fn spmi(d: Device<'_, '_>) -> Option<Spmi> {
    // The polled observer and button paths implement v5 EE 0.
    if d.node.u32_prop("qcom,ee") != Some(0) {
        return None;
    }
    Some(Spmi {
        core: checked(d.named_reg("core", 0)?, 0x1100)?,
        channels: checked(d.named_reg("chnls", 1)?, 0x2000000)?,
        observer: checked(d.named_reg("obsrvr", 2)?, 0x10000)?,
        config: checked(d.named_reg("cnfg", 4)?, 0xf00)?,
    })
}

fn offsets(n: FdtNode<'_>, name: &str) -> Option<Offsets> {
    let raw = n.property(name)?.value;
    let mut out = Offsets::default();
    for cell in raw.chunks_exact(4).take(out.values.len()) {
        out.values[out.len] = u32::from_be_bytes([cell[0], cell[1], cell[2], cell[3]]);
        out.len += 1;
    }
    (out.len != 0).then_some(out)
}

/// Bit `n` set when the `n`th string of a string-list property is `wanted`.
fn matching(n: FdtNode<'_>, name: &str, wanted: &str) -> Option<u32> {
    let raw = n.property(name)?.value;
    Some(
        raw.split(|&b| b == 0)
            .take(8)
            .enumerate()
            .filter(|(_, s)| *s == wanted.as_bytes())
            .fold(0, |mask, (i, _)| mask | (1 << i)),
    )
}

fn sde(d: Device<'_, '_>) -> Option<Display> {
    let n = d.node;
    let mdp = checked(d.named_reg("mdp_phys", 0)?, 0x1000)?;
    Some(Display {
        mdp,
        top: n.u32_prop("qcom,sde-off")?,
        ctl: offsets(n, "qcom,sde-ctl-off")?,
        mixer: offsets(n, "qcom,sde-mixer-off")?,
        sspp: offsets(n, "qcom,sde-sspp-off")?,
        vig_mask: matching(n, "qcom,sde-sspp-type", "vig")?,
        intf: offsets(n, "qcom,sde-intf-off")?,
        dsi_mask: matching(n, "qcom,sde-intf-type", "dsi")?,
    })
}

#[derive(Default)]
struct Controllers {
    gic: Option<u32>,
    wake: Option<(u32, u32)>,
    gcc: Option<u32>,
}

impl Controllers {
    fn spi(&self, d: Device<'_, '_>, name: &str) -> Option<u32> {
        let (parent, num) = d.spi(name)?;
        let gic = self.gic?;
        (parent == gic || self.wake == Some((parent, gic))).then_some(num)
    }

    fn emmc(&self, d: Device<'_, '_>) -> Option<Emmc> {
        let n = d.node;
        if !(n.has_property("non-removable") || n.has_property("qcom,nonremovable"))
            || n.u32_prop("bus-width")
                .or_else(|| n.u32_prop("qcom,bus-width"))
                != Some(8)
        {
            return None;
        }
        // SM6125 SDCC1 interface and core clocks must both belong to the active GCC.
        let gcc = self.gcc?;
        for name in ["iface", "core"] {
            let id = n
                .property("clock-names")?
                .value
                .split(|b| *b == 0)
                .position(|s| {
                    s == name.as_bytes() || s.strip_suffix(b"_clk") == Some(name.as_bytes())
                })?;
            let clock = n.property("clocks")?.value.chunks_exact(8).nth(id)?;
            if clock[..4] != gcc.to_be_bytes() {
                return None;
            }
        }
        let host = checked(
            d.named_reg("hc_mem", 0).or_else(|| d.named_reg("hc", 0))?,
            0x38c,
        )?;
        let queue = checked(
            d.named_reg("cmdq_mem", 1)
                .or_else(|| d.named_reg("cqhci", 1))?,
            12,
        )?;
        if host.base < queue.base + queue.size && queue.base < host.base + host.size {
            return None;
        }
        Some(Emmc {
            host,
            queue,
            irq: self.spi(d, "hc_irq")?,
        })
    }
}

impl Resources {
    /// Resolve all MMIO used by the board and the optional, non-removable SDCC1.
    pub fn discover(tree: &Fdt<'_>) -> Option<Self> {
        let root = tree.find_node("/")?;
        let vendor =
            root.is_compatible("qcom,trinket") && root.u32_prop("qcom,msm-id") == Some(394);
        let upstream = root.is_compatible("xiaomi,ginkgo") && root.is_compatible("qcom,sm6125");
        if !vendor && !upstream {
            return None;
        }
        let mut irq = Controllers::default();
        let (mut gic, mut arb, mut gcc, mut phy) = (None, None, None, None);
        let mut timer_ppis = None;
        let (mut uart, mut watchdog, mut pshold) = (None, None, None);
        let (mut splash, mut ramoops, mut qsee) = (None, None, None);
        let mut cpus = Vec::new();
        let (mut display, mut gpu_regs, mut gpu_smmu, mut gpucc) = (None, None, None, None);
        tree.devices(|d| {
            let n = d.node;
            let first = |min| checked(d.reg(0)?, min);
            if n.depth == 2
                && d.parent().name == "cpus"
                && n.str_prop("device_type") == Some("cpu")
                && n.str_prop("enable-method") == Some("psci")
            {
                let mut reg = [MemRange::default()];
                if n.read_reg(d.parent().address_cells(), 0, &mut reg) == 1
                    && !cpus.contains(&reg[0].base)
                {
                    cpus.push(reg[0].base);
                }
            } else if n.depth == 2 && d.parent().name == "reserved-memory" {
                let name = n.name.split('@').next().unwrap_or("");
                if n.is_compatible("ramoops") {
                    ramoops = first(4096);
                } else if name == "cont_splash_region" {
                    splash = first(4096);
                } else if name == "qseecom_region" {
                    qsee = first(1).map(|r| (r, n.has_property("no-map")));
                }
            } else if n.is_compatible("arm,gic-v3")
                && n.has_property("interrupt-controller")
                && n.interrupt_cells() == Some(3)
            {
                let stride = if n.has_property("redistributor-stride") {
                    n.u64_prop("redistributor-stride")
                } else {
                    Some(0x20000)
                };
                let Some(stride) = stride.filter(|s| *s >= 0x20000 && s.is_multiple_of(0x10000))
                else {
                    return;
                };
                let Some(min) = stride.checked_mul(7).and_then(|s| s.checked_add(0x20000)) else {
                    return;
                };
                if let (Some(dist), Some(redist)) =
                    (first(0x10000), d.reg(1).and_then(|r| checked(r, min)))
                {
                    if dist.base.is_multiple_of(0x10000) && redist.base.is_multiple_of(0x10000) {
                        gic = Some((dist, redist, stride as usize));
                        irq.gic = phandle(n);
                    }
                }
            } else if n.is_compatible("qcom,mpm-gic") && n.interrupt_cells() == Some(3) {
                irq.wake = phandle(n).zip(n.u32_prop("interrupt-parent"));
            } else if n.is_compatible("qcom,spmi-pmic-arb") {
                arb = spmi(d);
            } else if n.is_compatible("qcom,gcc-trinket") || n.is_compatible("qcom,gcc-sm6125") {
                gcc = first(0x38010);
                if gcc.is_some() && n.u32_prop("#clock-cells") == Some(1) {
                    irq.gcc = phandle(n);
                }
            } else if n.is_compatible("qcom,sde-kms") {
                display = sde(d);
            } else if n.is_compatible("qcom,kgsl-3d0") {
                gpu_regs = d
                    .named_reg("kgsl_3d0_reg_memory", 0)
                    .and_then(|r| checked(r, 0x3000));
            } else if n.is_compatible("qcom,kgsl-smmu-v2") {
                gpu_smmu = first(0x10000);
            } else if n.is_compatible("qcom,gpucc-trinket") {
                gpucc = first(0x5004);
            } else if n.is_compatible("qcom,msm-geni-console") {
                uart = first(0x4000);
            } else if n.is_compatible("qcom,msm-watchdog") {
                watchdog = first(0x18);
            } else if n.is_compatible("qcom,pshold") {
                pshold = d.named_reg("pshold-base", 0).and_then(|r| checked(r, 4));
            } else if n.is_compatible("qcom,qusb2phy") {
                phy = phandle(n)
                    .zip(
                        d.named_reg("qusb_phy_base", 0)
                            .and_then(|r| checked(r, 0xfc)),
                    )
                    .zip(
                        d.named_reg("tcsr_clamp_dig_n_1p8", 1)
                            .and_then(|r| checked(r, 4)),
                    );
            }
        });
        let (dist, redist, stride) = gic?;
        let mut emmc = None;
        let mut ambiguous = false;
        let mut qce = None;
        let mut usb = None;
        // Resolve suppliers before consumers, independent of node ordering.
        tree.devices(|d| {
            let n = d.node;
            if n.is_compatible("arm,armv8-timer") {
                if let (Some((p, pt)), Some((v, vt)), Some(gic)) = (d.ppi(1), d.ppi(2), irq.gic) {
                    if pt != vt && p == v && (p == gic || irq.wake == Some((p, gic))) {
                        timer_ppis = Some((vt, pt));
                    }
                }
            } else if n.is_compatible("qcom,qcedev") {
                let Some(engine) = d.named_reg("crypto-base", 0).and_then(|r| checked(r, 4)) else {
                    return;
                };
                let Some(bam) = d
                    .named_reg("crypto-bam-base", 1)
                    .and_then(|r| checked(r, 4))
                else {
                    return;
                };
                qce = irq.spi(d, "bam").map(|spi| (engine, bam, spi));
            } else if n.is_compatible("qcom,sdhci-msm-v5") {
                if let Some(card) = irq.emmc(d) {
                    ambiguous |= emmc.replace(card).is_some();
                }
            } else if n.is_compatible("snps,dwc3") && d.parent().is_compatible("qcom,dwc-usb3-msm")
            {
                let Some(((id, phy), clamp)) = phy else {
                    return;
                };
                if n.u32_prop("usb-phy") != Some(id) || gcc.is_none() {
                    return;
                }
                let Some(wrapper) = d.parent_reg(0).and_then(|r| checked(r, 0xf882c)) else {
                    return;
                };
                let Some(core) = d.reg(0).and_then(|r| checked(r, 0xcd00)) else {
                    return;
                };
                if core.base != wrapper.base || core.size > wrapper.size {
                    return;
                }
                if let Some(irq) = irq.spi(d, "dwc_usb3") {
                    usb = Some(Usb {
                        core,
                        wrapper,
                        irq,
                        phy,
                        clamp,
                    });
                }
            }
        });
        if ambiguous {
            emmc = None;
        }
        let gpu = match (gpu_regs, gpu_smmu, gpucc) {
            (Some(regs), Some(smmu), Some(gpucc)) => Some(Gpu { regs, smmu, gpucc }),
            _ => None,
        };
        let requested = |arg: &str| {
            tree.chosen_bootargs()
                .is_some_and(|line| line.split_ascii_whitespace().any(|a| a == arg))
        };
        let resources = Self {
            dist,
            redist,
            stride,
            timer_ppis,
            spmi: arb?,
            gcc,
            emmc,
            uart,
            watchdog,
            pshold,
            usb,
            splash,
            ramoops,
            display,
            gpu,
            display_takeover: requested("rusnux.display=takeover"),
            gpu_probe: requested("rusnux.gpu=probe"),
            qce,
            qsee,
            cpus,
        };
        // Do not program two devices from the same aperture. USB core is a
        // subwindow of its wrapper, so only the wrapper is listed by mmio().
        let windows = || {
            resources
                .mmio()
                .chain(resources.buffers())
                .chain(resources.qsee.map(|q| q.0))
        };
        for (i, region) in windows().enumerate() {
            if windows()
                .take(i)
                .any(|r| r.base < region.base + region.size && region.base < r.base + r.size)
            {
                return None;
            }
        }
        Some(resources)
    }

    /// Selected register windows consumed by the ARM64 page-table builder.
    pub fn mmio(&self) -> impl Iterator<Item = MemRange> + '_ {
        let a = self.spmi;
        [
            Some(self.dist),
            Some(self.redist),
            Some(a.core),
            Some(a.channels),
            Some(a.observer),
            Some(a.config),
            self.gcc,
            self.uart,
            self.watchdog,
            self.pshold,
            self.emmc.map(|e| e.host),
            self.emmc.map(|e| e.queue),
            self.usb.map(|u| u.wrapper),
            self.usb.map(|u| u.phy),
            self.usb.map(|u| u.clamp),
            self.display.map(|d| d.mdp),
            self.gpu.map(|g| g.regs),
            self.gpu.map(|g| g.smmu),
            self.gpu.map(|g| g.gpucc),
        ]
        .into_iter()
        .flatten()
    }

    /// Console buffers requiring non-cacheable mappings.
    pub fn buffers(&self) -> impl Iterator<Item = MemRange> {
        [self.splash, self.ramoops].into_iter().flatten()
    }
}
