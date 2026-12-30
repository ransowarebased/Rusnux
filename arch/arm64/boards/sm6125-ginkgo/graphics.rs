//! Opt-in display and GPU bring-up checks, driven by the live device tree.
//!
//! `rusnux.display=takeover` adopts the bootloader's splash pipeline and waits
//! for one vsync. `rusnux.gpu=probe` powers the GPU and reads its ID registers.
//! Neither has been run on hardware yet, so the default boot does neither.

use super::hardware;
use super::resources::{Display, Offsets};
use rusnux_arch_aarch64::timer;
use rusnux_drv_display::{BlockList, DpuCatalog, PipeClass, Scanout, MAX_BLOCKS};
use rusnux_drv_gpu::{
    power_on, AdrenoProfile, ArmSmmu, Branch, GmuStateMachine, Mmio, PowerProfile, RegisterIo,
};
use rusnux_kernel_core::{log_info, log_warn};

const fn branch(cbcr: usize) -> Branch {
    Branch {
        cbcr,
        halt_check: true,
    }
}

/// GPU power domain of SM6125.
///
/// CBCR offsets were read from the `clk_branch` tables of the stock `Image`;
/// GDSC offsets come from the `qcom,gdsc` nodes of DTB 8.
const SM6125_GPU_POWER: PowerProfile = PowerProfile {
    gcc: &[
        branch(0x36004), // gcc_gpu_cfg_ahb_clk
        branch(0x71154), // gcc_bimc_gpu_axi_clk
        branch(0x3600C), // gcc_gpu_memnoc_gfx_clk
        branch(0x36018), // gcc_gpu_snoc_dvm_gfx_clk
    ],
    cx_gdsc: 0x106C,
    cx: &[
        branch(0x1078), // gpu_cc_ahb_clk
        branch(0x107C), // gpu_cc_crc_ahb_clk
        branch(0x109C), // gpu_cc_cxo_clk
        branch(0x1098), // gpu_cc_cx_gmu_clk
        branch(0x10A4), // gpu_cc_cx_gfx3d_clk
        Branch {
            cbcr: 0x5000, // gpu_cc_hlos1_vote_gpu_smmu_clk
            halt_check: false,
        },
    ],
    gx_gdsc: 0x100C,
    gx: &[branch(0x1054)], // gpu_cc_gx_gfx3d_clk
};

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
    let mut scanout = match Scanout::take_over(io, catalog(&display)) {
        Ok(scanout) => scanout,
        Err(error) => {
            log_warn!("display", "splash takeover failed: {:?}", error);
            return;
        }
    };
    let p = scanout.pipeline();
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
    // 50 ms covers three frames at 60 Hz.
    let vsync = scanout.wait_vblank(5_000, pause);
    scanout.disable_vblank();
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
    let mut gmu = GmuStateMachine::from_profile(&AdrenoProfile::a610());
    if let Err(error) = power_on(
        &mut gcc,
        &mut gpucc,
        &SM6125_GPU_POWER,
        &mut gmu,
        pause,
    ) {
        log_warn!("gpu", "power-on failed: {:?}", error);
        return;
    }
    match ArmSmmu::probe(smmu) {
        Ok(smmu) => log_info!("gpu", "SMMU context banks={}", smmu.context_banks()),
        Err(error) => log_warn!("gpu", "SMMU probe failed: {:?}", error),
    }
    // RBBM_STATUS, dword 0x210.
    log_info!("gpu", "powered, RBBM_STATUS={:#010x}", regs.read(0x210 * 4));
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
