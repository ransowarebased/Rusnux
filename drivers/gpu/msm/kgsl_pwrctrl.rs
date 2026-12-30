//! Power sequencing for a GPU behind the GMU wrapper: CX and GX GDSCs plus
//! branch clocks. Register offsets are SoC data supplied by the board.

use crate::gmu::{GmuError, GmuStateMachine};
use crate::regio::RegisterIo;

const GDSC_SW_COLLAPSE: u32 = 1 << 0;
const GDSC_PWR_ON: u32 = 1 << 31;
const CBCR_ENABLE: u32 = 1 << 0;
const CBCR_CLK_OFF: u32 = 1 << 31;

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
