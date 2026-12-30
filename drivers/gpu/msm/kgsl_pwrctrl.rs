//! Power sequencing for a GPU behind the GMU wrapper: CX and GX GDSCs plus
//! branch clocks. Register offsets are SoC data supplied by the board.

use crate::a6xx::RBBM_STATUS;
use crate::gmu::{GmuError, GmuStateMachine};
use crate::kgsl::AdrenoProfile;
use crate::regio::RegisterIo;
use crate::smmu::{ArmSmmu, SmmuError};

const GDSC_SW_COLLAPSE: u32 = 1 << 0;
const GDSC_PWR_ON: u32 = 1 << 31;
const CBCR_ENABLE: u32 = 1 << 0;
const CBCR_CLK_OFF: u32 = 1 << 31;

const fn branch(cbcr: usize) -> Branch {
    Branch {
        cbcr,
        halt_check: true,
    }
}

/// Minimum MMIO aperture size required for the KGSL 3D register block.
pub const KGSL_REG_MIN_SIZE: u64 = 0x3000;
/// Minimum MMIO aperture size required for the GPU SMMU v2 block.
pub const KGSL_SMMU_MIN_SIZE: u64 = 0x10000;
/// Minimum MMIO aperture size required for the GPU clock controller (`gpucc`).
pub const GPUCC_MIN_SIZE: u64 = 0x5004;

/// Translated MMIO windows required to probe an Adreno GPU with SMMU and GPUCC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GpuWindows {
    /// KGSL register window `(base, size)`.
    pub regs: (u64, u64),
    /// GPU SMMU register window `(base, size)`.
    pub smmu: (u64, u64),
    /// GPU clock controller register window `(base, size)`.
    pub gpucc: (u64, u64),
}

/// GPU power domain description for Qualcomm SM6125 (`trinket`).
///
/// CBCR offsets come from the `clk_branch` tables of the stock `Image`;
/// GDSC offsets come from the `qcom,gdsc` nodes of DTB 8.
pub const SM6125_GPU_POWER: PowerProfile = PowerProfile {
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

/// Result of an opt-in GPU power-on and register/SMMU probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GpuProbeReport {
    /// Number of SMMU context banks discovered, or the probe error.
    pub smmu_context_banks: Result<usize, SmmuError>,
    /// Value read from `RBBM_STATUS` immediately after power-on.
    pub rbbm_status: u32,
}

/// Powers on the GPU, probes its SMMU, and reads `RBBM_STATUS`.
pub fn probe_gpu<G: RegisterIo, C: RegisterIo, S: RegisterIo, R: RegisterIo>(
    gcc: &mut G,
    gpucc: &mut C,
    smmu: S,
    regs: &R,
    power: &PowerProfile,
    adreno: &AdrenoProfile,
    pause: fn(),
) -> Result<GpuProbeReport, PowerError> {
    let mut gmu = GmuStateMachine::from_profile(adreno);
    power_on(gcc, gpucc, power, &mut gmu, pause)?;
    let smmu_context_banks = ArmSmmu::probe(smmu).map(|s| s.context_banks());
    let rbbm_status = regs.read(RBBM_STATUS);
    Ok(GpuProbeReport {
        smmu_context_banks,
        rbbm_status,
    })
}

/// A branch clock control register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Branch {
    /// Offset of the CBCR inside its clock controller.
    pub cbcr: usize,
    /// `false` for vote registers, which have no `CLK_OFF` status.
    pub halt_check: bool,
}

/// SoC description of the GPU power domain.
#[derive(Clone, Copy, Debug)]
pub struct PowerProfile {
    /// Global clock controller branches, enabled first.
    pub gcc: &'static [Branch],
    /// `gpu_cx_gdsc` offset in the GPU clock controller.
    pub cx_gdsc: usize,
    /// GPU clock controller branches in the CX domain.
    pub cx: &'static [Branch],
    /// `gpu_gx_gdsc` offset in the GPU clock controller.
    pub gx_gdsc: usize,
    /// GPU clock controller branches in the GX domain.
    pub gx: &'static [Branch],
}

/// Error returned by [`power_on`], naming the register that did not respond.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowerError {
    /// A GDSC never reported `PWR_ON`.
    Gdsc(usize),
    /// A branch clock stayed off.
    Clock(usize),
    /// The GMU state machine refused the transition.
    State(GmuError),
}

fn enable_gdsc<IO: RegisterIo>(io: &mut IO, offset: usize, pause: fn()) -> Result<(), PowerError> {
    io.update(offset, GDSC_SW_COLLAPSE, 0);
    io.barrier();
    if io.poll(offset, GDSC_PWR_ON, GDSC_PWR_ON, 500, pause) {
        Ok(())
    } else {
        Err(PowerError::Gdsc(offset))
    }
}

fn enable_clocks<IO: RegisterIo>(
    io: &mut IO,
    branches: &[Branch],
    pause: fn(),
) -> Result<(), PowerError> {
    for branch in branches {
        io.update(branch.cbcr, 0, CBCR_ENABLE);
        io.barrier();
        if branch.halt_check && !io.poll(branch.cbcr, CBCR_CLK_OFF, 0, 500, pause) {
            return Err(PowerError::Clock(branch.cbcr));
        }
    }
    Ok(())
}

/// Powers the GPU on: interconnect clocks, CX domain, then GX domain.
pub fn power_on<G: RegisterIo, C: RegisterIo>(
    gcc: &mut G,
    gpucc: &mut C,
    profile: &PowerProfile,
    gmu: &mut GmuStateMachine,
    pause: fn(),
) -> Result<(), PowerError> {
    gmu.start_power_on().map_err(PowerError::State)?;
    let result = enable_clocks(gcc, profile.gcc, pause)
        .and_then(|()| enable_gdsc(gpucc, profile.cx_gdsc, pause))
        .and_then(|()| enable_clocks(gpucc, profile.cx, pause))
        .and_then(|()| enable_gdsc(gpucc, profile.gx_gdsc, pause))
        .and_then(|()| enable_clocks(gpucc, profile.gx, pause));
    match result {
        Ok(()) => gmu.activate().map_err(PowerError::State),
        Err(error) => {
            gmu.report_fault();
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gmu::{GmuMode, GmuState};
    use crate::regio::FakeIo;

    const PROFILE: PowerProfile = PowerProfile {
        gcc: &[Branch {
            cbcr: 0x10,
            halt_check: true,
        }],
        cx_gdsc: 0x106c,
        cx: &[],
        gx_gdsc: 0x100c,
        gx: &[Branch {
            cbcr: 0x1054,
            halt_check: true,
        }],
    };

    #[test]
    fn powers_cx_before_gx() {
        let (mut gcc, mut gpucc) = (FakeIo::default(), FakeIo::default());
        gpucc.regs.insert(0x106c, GDSC_PWR_ON | GDSC_SW_COLLAPSE);
        gpucc.regs.insert(0x100c, GDSC_PWR_ON | GDSC_SW_COLLAPSE);
        let mut gmu = GmuStateMachine::with_mode(GmuMode::Wrapper);
        power_on(&mut gcc, &mut gpucc, &PROFILE, &mut gmu, || {}).unwrap();
        assert_eq!(gmu.state(), GmuState::Active);
        let order: std::vec::Vec<usize> = gpucc.log.iter().map(|w| w.0).collect();
        assert_eq!(order, [0x106c, 0x100c, 0x1054]);
    }

    #[test]
    fn dead_gdsc_faults_the_gmu() {
        let (mut gcc, mut gpucc) = (FakeIo::default(), FakeIo::default());
        let mut gmu = GmuStateMachine::with_mode(GmuMode::Wrapper);
        let result = power_on(&mut gcc, &mut gpucc, &PROFILE, &mut gmu, || {});
        assert_eq!(result, Err(PowerError::Gdsc(0x106c)));
        assert_eq!(gmu.state(), GmuState::Fault);
    }
}
