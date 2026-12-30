//! Opt-in display and GPU bring-up checks, driven by the live device tree.
//!
//! `rusnux.display=takeover` adopts the bootloader's splash pipeline and waits
//! for one vsync. `rusnux.gpu=probe` powers the GPU and reads its ID registers.
//! The hardware sequences live in `drivers/gpu/`; this module only wires the
//! board's DT-discovered MMIO windows into them.

use super::hardware;
use super::resources::{Display, Offsets};
use rusnux_arch_aarch64::timer;
use rusnux_drv_display::{probe_splash_takeover, BlockList, DpuCatalog, PipeClass, MAX_BLOCKS};
use rusnux_drv_gpu::{probe_gpu, AdrenoProfile, Mmio, SM6125_GPU_POWER};
use rusnux_kernel_core::{log_info, log_warn};

fn pause() {
    timer::delay_us(10);
}

fn blocks(offsets: &Offsets) -> BlockList {
    BlockList::new(&offsets.values[..offsets.len])
}

fn catalog(display: &Display) -> DpuCatalog {
    let mut sspp_class = [PipeClass::Dma; MAX_BLOCKS];
    for (i, class) in sspp_class.iter_mut().enumerate() {
        if display.vig_mask & (1 << i) != 0 {
            *class = PipeClass::Vig;
        }
    }
    DpuCatalog {
        top: display.top as usize,
        ctl: blocks(&display.ctl),
        mixer: blocks(&display.mixer),
        sspp: blocks(&display.sspp),
        sspp_class,
        intf: blocks(&display.intf),
        dsi_intf_mask: display.dsi_mask,
    }
}

fn display_takeover() {
    let Some(display) = hardware().display else {
        log_warn!("display", "no usable qcom,sde-kms node");
        return;
    };
    // The splash reservation is the evidence that the bootloader left MDSS clocked.
    if hardware().splash.is_none() {
        log_warn!("display", "no splash region: not touching MDSS");
        return;
    }
    // SAFETY: the window comes from the live DT and is mapped as device memory
    // through `Resources::mmio`; the boot CPU is its only user.
    let io = unsafe {
        rusnux_drv_display::Mmio::new(display.mdp.base as usize, display.mdp.size as usize)
    };
    // 50 ms covers three frames at 60 Hz.
    let (p, vsync) = match probe_splash_takeover(io, catalog(&display), 5_000, pause) {
        Ok(res) => res,
        Err(error) => {
            log_warn!("display", "splash takeover failed: {:?}", error);
            return;
        }
    };
    log_info!(
        "display",
        "{}x{} stride={} bpp={} ctl={} intf={} pipe={} addr={:#x}",
        p.width,
        p.height,
        p.stride,
        p.bytes_per_pixel,
        p.ctl,
        p.intf,
        p.pipe,
        p.address
    );
    log_info!("display", "vsync={:?}", vsync);
}

fn gpu_probe() {
    let hw = hardware();
    let (Some(gpu), Some(gcc)) = (hw.gpu, hw.gcc) else {
        log_warn!("gpu", "kgsl, SMMU, GPUCC or GCC node missing");
        return;
    };
    // SAFETY: every window comes from the live DT and is mapped as device memory
    // through `Resources::mmio`; only the boot CPU drives the GPU block here.
    let (mut gcc, mut gpucc, smmu, regs) = unsafe {
        (
            Mmio::new(gcc.base as usize, gcc.size as usize),
            Mmio::new(gpu.gpucc.base as usize, gpu.gpucc.size as usize),
            Mmio::new(gpu.smmu.base as usize, gpu.smmu.size as usize),
            Mmio::new(gpu.regs.base as usize, gpu.regs.size as usize),
        )
    };
    let report = match probe_gpu(
        &mut gcc,
        &mut gpucc,
        smmu,
        &regs,
        &SM6125_GPU_POWER,
        &AdrenoProfile::a610(),
        pause,
    ) {
        Ok(report) => report,
        Err(error) => {
            log_warn!("gpu", "power-on failed: {:?}", error);
            return;
        }
    };
    match report.smmu_context_banks {
        Ok(banks) => log_info!("gpu", "SMMU context banks={}", banks),
        Err(error) => log_warn!("gpu", "SMMU probe failed: {:?}", error),
    }
    log_info!("gpu", "powered, RBBM_STATUS={:#010x}", report.rbbm_status);
}

/// Runs whichever checks the boot arguments asked for.
pub(crate) fn run_requested_checks() {
    if hardware().display_takeover {
        display_takeover();
    }
    if hardware().gpu_probe {
        gpu_probe();
    }
}
