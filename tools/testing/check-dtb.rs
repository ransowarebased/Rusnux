//! Host-side check of the kernel's matcher, without touching device registers.
use rusnux_arm_smccc::devtree as platform;
use rusnux_board_sm6125_ginkgo::resources;
use rusnux_drv_display::{BlockList, PipeClass};
use rusnux_of::fdt;

fn offsets(list: &BlockList) -> Vec<usize> {
    (0..list.len()).map(|i| list.get(i).unwrap()).collect()
}

fn main() {
    let mut args = std::env::args().skip(1);
    let path = args.next().expect("DTB file");
    let offset: usize = args.next().map(|s| s.parse().unwrap()).unwrap_or(0);
    let blob = std::fs::read(path).unwrap();
    let tree = fdt::Fdt::from_bytes(&blob[offset..]).expect("valid DTB");
    let mut ram = [fdt::MemRange::default(); 16];
    let n = tree.memory_regions(&mut ram);
    for r in &ram[..n] {
        println!("ram={:#x} size={:#x}", r.base, r.size);
    }
    let mut reserved = [fdt::ReservedMemRange::default(); 64];
    let n = tree.reserved_memory_regions(&mut reserved);
    println!("reserved={n}");
    match platform::Machine::discover_with(&tree, |t| {
        resources::Resources::discover(t).map(Box::new)
    }) {
        Some(platform::Machine::Virt {
            uart,
            dist,
            cpu,
            v3,
        }) => println!("virt uart={uart:#x} gic={dist:#x}/{cpu:#x} v3={v3}"),
        Some(platform::Machine::Board(r)) => {
            println!(
                "trinket/ginkgo gic={:#x}/{:#x} stride={:#x} cpus={:x?}",
                r.dist.base, r.redist.base, r.stride, r.cpus
            );
            println!(
                "spmi={:#x}/{:#x}/{:#x}/{:#x}",
                r.spmi.core.base, r.spmi.channels.base, r.spmi.observer.base, r.spmi.config.base
            );
            println!("timer_ppis={:?}", r.timer_ppis);
            if let Some(d) = r.display {
                let c = d.catalog;
                let vig = c.sspp_class[..c.sspp.len()].iter().enumerate().fold(
                    0u32,
                    |mask, (i, class)| {
                        if *class == PipeClass::Vig {
                            mask | (1 << i)
                        } else {
                            mask
                        }
                    },
                );
                println!(
                    "sde={:#x} top={:#x} ctl0={:#x} sspp={:x?} vig={:#x} intf={:x?} dsi={:#x}",
                    d.mdp.base,
                    c.top,
                    c.ctl.get(0).expect("first control path"),
                    offsets(&c.sspp),
                    vig,
                    offsets(&c.intf),
                    c.dsi_intf_mask
                );
            }
            if let Some(g) = r.gpu {
                println!(
                    "gpu={:#x} smmu={:#x} gpucc={:#x}",
                    g.regs.0, g.smmu.0, g.gpucc.0
                );
            }
            for window in r.mmio() {
                println!("io={:#x} size={:#x}", window.base, window.size);
            }
            for window in r.buffers() {
                assert!(reserved[..n]
                    .iter()
                    .any(|res| res.base == window.base && res.size == window.size));
            }
            if let Some(e) = r.emmc {
                println!(
                    "emmc={:#x} cmdq={:#x} irq={}",
                    e.host.base, e.queue.base, e.irq
                );
            } else {
                println!("emmc=disabled");
            }
            if let Some((engine, bam, irq)) = r.qce {
                println!("qce={:#x} bam={:#x} irq={irq}", engine.base, bam.base);
            }
            if let Some(u) = r.usb {
                println!(
                    "usb={:#x} irq={} phy={:#x} clamp={:#x}",
                    u.wrapper.base, u.irq, u.phy.base, u.clamp.base
                );
            }
            for (label, window) in [
                ("gcc", r.gcc),
                ("uart", r.uart),
                ("watchdog", r.watchdog),
                ("pshold", r.pshold),
                ("splash", r.splash),
                ("ramoops", r.ramoops),
                ("qsee", r.qsee.map(|v| v.0)),
            ] {
                if let Some(range) = window {
                    println!("{label}={:#x} size={:#x}", range.base, range.size);
                }
            }
            println!("mmio={} buffers={}", r.mmio().count(), r.buffers().count());
        }
        None => {
            eprintln!("unsupported tree");
            std::process::exit(1);
        }
    }
}
