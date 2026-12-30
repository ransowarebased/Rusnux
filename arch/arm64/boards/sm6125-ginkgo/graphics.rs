//! Opt-in display and GPU bring-up checks wired from boot arguments.
//!
//! Hardware sequences and catalog decoding live in `drivers/gpu/` and
//! `drivers/video/`; this module only dispatches requested probes and logs results.

use super::hardware;
use rusnux_arch_aarch64::timer;
use rusnux_drv_display::probe_splash_takeover;
use rusnux_drv_gpu::{probe_gpu, AdrenoProfile, Mmio, SM6125_GPU_POWER};
use rusnux_kernel_core::{log_info, log_warn};

fn pause() {
    timer::delay_us(10);
}

fn display_takeover() {
    let Some(display) = hardware().display else {
        log_warn!("display", "no usable qcom,sde-kms node");
        return;
    };
    if hardware().splash.is_none() {
        log_warn!("display", "no splash region: not touching MDSS");
        return;
    }
    // SAFETY: window is DT-validated and mapped as device memory via `Resources::mmio`.
    let io = unsafe {
        rusnux_drv_display::Mmio::new(display.mdp.base as usize, display.mdp.size as usize)
    };
    match probe_splash_takeover(io, display.catalog, 5_000, pause) {
        Ok((p, vsync)) => {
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
        Err(error) => log_warn!("display", "splash takeover failed: {:?}", error),
    }
}

fn gpu_probe() {
    let hw = hardware();
    let (Some(gpu), Some(gcc)) = (hw.gpu, hw.gcc) else {
        log_warn!("gpu", "kgsl, SMMU, GPUCC or GCC node missing");
        return;
    };
    // SAFETY: every window is DT-validated and mapped as device memory via `Resources::mmio`.
    let (mut gcc, mut gpucc, smmu, regs) = unsafe {
        (
            Mmio::new(gcc.base as usize, gcc.size as usize),
            Mmio::new(gpu.gpucc.0 as usize, gpu.gpucc.1 as usize),
            Mmio::new(gpu.smmu.0 as usize, gpu.smmu.1 as usize),
            Mmio::new(gpu.regs.0 as usize, gpu.regs.1 as usize),
        )
    };
    match probe_gpu(
        &mut gcc,
        &mut gpucc,
        smmu,
        &regs,
        &SM6125_GPU_POWER,
        &AdrenoProfile::a610(),
        pause,
    ) {
        Ok(report) => {
            match report.smmu_context_banks {
                Ok(banks) => log_info!("gpu", "SMMU context banks={}", banks),
                Err(error) => log_warn!("gpu", "SMMU probe failed: {:?}", error),
            }
            log_info!("gpu", "powered, RBBM_STATUS={:#010x}", report.rbbm_status);
        }
        Err(error) => log_warn!("gpu", "power-on failed: {:?}", error),
    }
}

/// Runs whichever opt-in checks the boot arguments requested.
pub(crate) fn run_requested_checks() {
    if hardware().display_takeover {
        display_takeover();
    }
    if hardware().gpu_probe {
        gpu_probe();
    }
}
