//! Early MMIO and reserved-memory snapshot for SM6125 (`ginkgo`).
//!
//! Collects only the register windows and reserved buffers needed to build the
//! pre-driver 39-bit identity page table. Generic GICv3/timer/CPU parsing lives
//! in `drivers/of/`; driver-specific catalog/probe logic lives under `drivers/`.

use alloc::vec::Vec;
use rusnux_drv_display::DpuCatalog;
use rusnux_drv_gpu::{GpuWindows, GPUCC_MIN_SIZE, KGSL_REG_MIN_SIZE, KGSL_SMMU_MIN_SIZE};
use rusnux_of::fdt::{address::Device, Fdt, MemRange};

const ADDR_BITS: u32 = 39;

/// Translated eMMC controller resources used for early MMIO mapping and logging.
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

/// Translated USB wrapper and PHY windows mapped before `dwc3_qcom` probes.
#[derive(Debug, Clone, Copy)]
pub struct Usb {
    /// QSCRATCH wrapper register window (encloses the DWC3 core).
    pub wrapper: MemRange,
    /// DWC3 interrupt resolved through the device tree.
    pub irq: u32,
    /// QUSB2 PHY register window.
    pub phy: MemRange,
    /// PHY clamp/reset register window.
    pub clamp: MemRange,
}

/// Translated display controller window and decoded DPU catalog.
#[derive(Debug, Clone, Copy)]
pub struct Display {
    /// MDP/SDE register window.
    pub mdp: MemRange,
    /// Catalog decoded by `drivers/gpu/drm/msm/sde/sde_kms.rs`.
    pub catalog: DpuCatalog,
}

/// Owned, immutable snapshot of enabled SM6125 hardware windows.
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
    /// USB wrapper and PHY resources.
    pub usb: Option<Usb>,
    /// Continuous-splash framebuffer reservation.
    pub splash: Option<MemRange>,
    /// SDE/DPU display window and catalog.
    pub display: Option<Display>,
    /// Adreno GPU, SMMU, and GPUCC windows.
    pub gpu: Option<GpuWindows>,
    /// Enable opt-in display takeover bring-up check.
    pub display_takeover: bool,
    /// Enable opt-in GPU bring-up check.
    pub gpu_probe: bool,
    /// Persistent `ramoops` reservation.
    pub ramoops: Option<MemRange>,
    /// QCE engine, BAM, and SPI metadata (no direct access during boot).
    pub qce: Option<(MemRange, MemRange, u32)>,
    /// QSEECOM reserved-memory window and `no-map` flag.
    pub qsee: Option<(MemRange, bool)>,
    /// Enabled CPU MPIDR affinities in firmware order.
    pub cpus: Vec<u64>,
}

fn ranges_overlap(a: MemRange, b: MemRange) -> bool {
    a.base < b.base + b.size && b.base < a.base + a.size
}

fn resolve_spmi(d: Device<'_, '_>) -> Option<Spmi> {
    if d.node.u32_prop("qcom,ee") != Some(0) {
        return None;
    }
    Some(Spmi {
        core: d.checked_named_reg("core", 0, 0x1100, ADDR_BITS)?,
        channels: d.checked_named_reg("chnls", 1, 0x200_0000, ADDR_BITS)?,
        observer: d.checked_named_reg("obsrvr", 2, 0x10000, ADDR_BITS)?,
        config: d.checked_named_reg("cnfg", 4, 0xf00, ADDR_BITS)?,
    })
}

fn resolve_display(d: Device<'_, '_>) -> Option<Display> {
    let n = d.node;
    let mdp = d.checked_named_reg("mdp_phys", 0, 0x1000, ADDR_BITS)?;
    let catalog = DpuCatalog::from_raw(
        n.u32_prop("qcom,sde-off")?,
        n.property("qcom,sde-ctl-off")?.value,
        n.property("qcom,sde-mixer-off")?.value,
        n.property("qcom,sde-sspp-off")?.value,
        n.property("qcom,sde-sspp-type")?.value,
        n.property("qcom,sde-intf-off")?.value,
        n.property("qcom,sde-intf-type")?.value,
    )?;
    Some(Display { mdp, catalog })
}

fn resolve_spi(d: Device<'_, '_>, name: &str, gic: u32, wake: Option<(u32, u32)>) -> Option<u32> {
    let (parent, num) = d.spi(name)?;
    (parent == gic || wake == Some((parent, gic))).then_some(num)
}

impl Resources {
    /// Resolves validated MMIO and reserved-memory windows for SM6125/`ginkgo`.
    pub fn discover(tree: &Fdt<'_>) -> Option<Self> {
        let root = tree.find_node("/")?;
        let vendor =
            root.is_compatible("qcom,trinket") && root.u32_prop("qcom,msm-id") == Some(394);
        let upstream = root.is_compatible("xiaomi,ginkgo") && root.is_compatible("qcom,sm6125");
        if !vendor && !upstream {
            return None;
        }

        let (dist, redist, stride, gic_phandle) = tree.gic_v3_resources(ADDR_BITS)?;
        let gic_id = gic_phandle?;
        let mut cpus = Vec::new();
        tree.for_each_psci_cpu(|mpidr| {
            if !cpus.contains(&mpidr) {
                cpus.push(mpidr);
            }
        });

        let mut gcc_id = None;
        let (mut wake, mut arb, mut gcc, mut phy) = (None, None, None, None);
        let (mut uart, mut watchdog, mut pshold) = (None, None, None);
        let (mut splash, mut ramoops, mut qsee) = (None, None, None);
        let (mut display, mut gpu_regs, mut gpu_smmu, mut gpucc) = (None, None, None, None);

        tree.devices(|d| {
            let n = d.node;
            if n.depth == 2 && d.parent().name == "reserved-memory" {
                let name = n.name.split('@').next().unwrap_or("");
                if n.is_compatible("ramoops") {
                    ramoops = d.checked_reg(0, 4096, ADDR_BITS);
                } else if name == "cont_splash_region" {
                    splash = d.checked_reg(0, 4096, ADDR_BITS);
                } else if name == "qseecom_region" {
                    qsee = d.checked_reg(0, 1, ADDR_BITS).map(|r| (r, n.has_property("no-map")));
                }
            } else if n.is_compatible("qcom,mpm-gic") && n.interrupt_cells() == Some(3) {
                wake = n.phandle().zip(n.u32_prop("interrupt-parent"));
            } else if n.is_compatible("qcom,spmi-pmic-arb") {
                arb = resolve_spmi(d);
            } else if n.is_compatible("qcom,gcc-trinket") || n.is_compatible("qcom,gcc-sm6125") {
                gcc = d.checked_reg(0, 0x38010, ADDR_BITS);
                gcc_id = gcc.and_then(|_| n.phandle());
            } else if n.is_compatible("qcom,sde-kms") {
                display = resolve_display(d);
            } else if n.is_compatible("qcom,kgsl-3d0") {
                gpu_regs = d.checked_named_reg("kgsl_3d0_reg_memory", 0, KGSL_REG_MIN_SIZE, ADDR_BITS);
            } else if n.is_compatible("qcom,kgsl-smmu-v2") {
                gpu_smmu = d.checked_reg(0, KGSL_SMMU_MIN_SIZE, ADDR_BITS);
            } else if n.is_compatible("qcom,gpucc-trinket") {
                gpucc = d.checked_reg(0, GPUCC_MIN_SIZE, ADDR_BITS);
            } else if n.is_compatible("qcom,msm-geni-console") {
                uart = d.checked_reg(0, 0x4000, ADDR_BITS);
            } else if n.is_compatible("qcom,msm-watchdog") {
                watchdog = d.checked_reg(0, 0x18, ADDR_BITS);
            } else if n.is_compatible("qcom,pshold") {
                pshold = d.checked_named_reg("pshold-base", 0, 4, ADDR_BITS);
            } else if n.is_compatible("qcom,qusb2phy") {
                phy = n
                    .phandle()
                    .zip(d.checked_named_reg("qusb_phy_base", 0, 0xfc, ADDR_BITS))
                    .zip(d.checked_named_reg("tcsr_clamp_dig_n_1p8", 1, 4, ADDR_BITS));
            }
        });

        let timer_ppis = tree.armv8_timer_ppis(gic_id, wake);
        let (mut emmc, mut ambiguous, mut qce, mut usb) = (None, false, None, None);

        tree.devices(|d| {
            let n = d.node;
            if n.is_compatible("qcom,qcedev") {
                if let (Some(engine), Some(bam), Some(spi)) = (
                    d.checked_named_reg("crypto-base", 0, 4, ADDR_BITS),
                    d.checked_named_reg("crypto-bam-base", 1, 4, ADDR_BITS),
                    resolve_spi(d, "bam", gic_id, wake),
                ) {
                    qce = Some((engine, bam, spi));
                }
            } else if n.is_compatible("qcom,sdhci-msm-v5") {
                let non_rem = n.has_property("non-removable") || n.has_property("qcom,nonremovable");
                let width8 = n.u32_prop("bus-width").or_else(|| n.u32_prop("qcom,bus-width")) == Some(8);
                if !non_rem || !width8 {
                    return;
                }
                // Match the SDHCI probe before mapping the host. Each GCC
                // clock specifier contains a provider phandle and one cell.
                let (Some(provider), Some(names), Some(clocks)) =
                    (gcc_id, n.property("clock-names"), n.property("clocks"))
                else {
                    return;
                };
                for name in ["iface", "core"] {
                    let index = names.value.split(|b| *b == 0).position(|s| {
                        s.strip_suffix(b"_clk").unwrap_or(s) == name.as_bytes()
                    });
                    let clock = index.and_then(|i| clocks.value.chunks_exact(8).nth(i));
                    if !clock.is_some_and(|c| c[..4] == provider.to_be_bytes()) {
                        return;
                    }
                }
                let (Some(host), Some(queue), Some(irq)) = (
                    d.checked_named_reg("hc_mem", 0, 0x38c, ADDR_BITS)
                        .or_else(|| d.checked_named_reg("hc", 0, 0x38c, ADDR_BITS)),
                    d.checked_named_reg("cmdq_mem", 1, 12, ADDR_BITS)
                        .or_else(|| d.checked_named_reg("cqhci", 1, 12, ADDR_BITS)),
                    resolve_spi(d, "hc_irq", gic_id, wake),
                ) else {
                    return;
                };
                if !ranges_overlap(host, queue) {
                    ambiguous |= emmc.replace(Emmc { host, queue, irq }).is_some();
                }
            } else if n.is_compatible("snps,dwc3") && d.parent().is_compatible("qcom,dwc-usb3-msm") {
                let Some(((id, phy), clamp)) = phy else {
                    return;
                };
                if n.u32_prop("usb-phy") != Some(id) || gcc.is_none() {
                    return;
                }
                let (Some(wrapper), Some(core)) = (
                    d.parent_reg(0).and_then(|r| r.checked_mmio(0xf882c, ADDR_BITS)),
                    d.checked_reg(0, 0xcd00, ADDR_BITS),
                ) else {
                    return;
                };
                let Some(irq) = resolve_spi(d, "dwc_usb3", gic_id, wake) else {
                    return;
                };
                if core.base == wrapper.base
                    && core.size <= wrapper.size
                {
                    usb = Some(Usb {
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
            (Some(r), Some(s), Some(c)) => Some(GpuWindows {
                regs: (r.base, r.size),
                smmu: (s.base, s.size),
                gpucc: (c.base, c.size),
            }),
            _ => None,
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
            display_takeover: tree.bootarg_present("rusnux.display=takeover"),
            gpu_probe: tree.bootarg_present("rusnux.gpu=probe"),
            qce,
            qsee,
            cpus,
        };

        // Reject overlapping apertures across MMIO, console buffers, and QSEECOM.
        let windows = || {
            resources
                .mmio()
                .chain(resources.buffers())
                .chain(resources.qsee.map(|q| q.0))
        };
        for (i, region) in windows().enumerate() {
            if windows().take(i).any(|r| ranges_overlap(r, region)) {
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
            self.gpu.map(|g| MemRange {
                base: g.regs.0,
                size: g.regs.1,
            }),
            self.gpu.map(|g| MemRange {
                base: g.smmu.0,
                size: g.smmu.1,
            }),
            self.gpu.map(|g| MemRange {
                base: g.gpucc.0,
                size: g.gpucc.1,
            }),
        ]
        .into_iter()
        .flatten()
    }

    /// Console buffers requiring non-cacheable mappings.
    pub fn buffers(&self) -> impl Iterator<Item = MemRange> {
        [self.splash, self.ramoops].into_iter().flatten()
    }
}
