//! ARM SMCCC v1.0+ (`smc` / `hvc`) and PSCI client.
//!
//! Raw [`smc_call`] / [`hvc_call`] helpers are reusable by Qualcomm's
//! Secure Channel Manager (SCM) driver (`rusnux-drv-trustzone`).

use core::arch::asm;

/// SMCCC conduit selected by firmware / DTB `psci/method`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Conduit {
    /// Secure Monitor Call (`smc #0`) — used on Qualcomm SM6125 (`ginkgo`).
    Smc,
    /// Hypervisor Call (`hvc #0`) — default on QEMU `virt`.
    Hvc,
}

/// Return registers `x0..x3` from an SMCCC call.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SmcccResult {
    /// Return register `x0` (typically status code or primary result).
    pub x0: u64,
    /// Return register `x1`.
    pub x1: u64,
    /// Return register `x2`.
    pub x2: u64,
    /// Return register `x3`.
    pub x3: u64,
}

/// Executes a raw ARM SMCCC call via `smc #0` or `hvc #0`.
#[inline(never)]
pub fn smccc_call(conduit: Conduit, fid: u64, args: [u64; 6]) -> SmcccResult {
    let mut x0 = fid;
    let mut x1 = args[0];
    let mut x2 = args[1];
    let mut x3 = args[2];
    let x4 = args[3];
    let x5 = args[4];
    let x6 = args[5];

    // SAFETY: Executes the architectural `smc #0` or `hvc #0` conduit per
    // ARM SMCCC v1.0+ register conventions (`x0..x6` inputs, `x0..x3` outputs,
    // `nostack`). The caller must be at a privilege level permitted to issue
    // the selected conduit with a firmware-recognized function ID and arguments.
    unsafe {
        match conduit {
            Conduit::Smc => asm!(
                "smc #0",
                inout("x0") x0,
                inout("x1") x1,
                inout("x2") x2,
                inout("x3") x3,
                in("x4") x4,
                in("x5") x5,
                in("x6") x6,
                options(nostack),
            ),
            Conduit::Hvc => asm!(
                "hvc #0",
                inout("x0") x0,
                inout("x1") x1,
                inout("x2") x2,
                inout("x3") x3,
                in("x4") x4,
                in("x5") x5,
                in("x6") x6,
                options(nostack),
            ),
        }
    }

    SmcccResult { x0, x1, x2, x3 }
}

/// Convenience wrapper issuing `smc #0` (reused by Qualcomm SCM).
#[inline(always)]
pub fn smc_call(fid: u64, args: [u64; 6]) -> SmcccResult {
    smccc_call(Conduit::Smc, fid, args)
}

/// Convenience wrapper issuing `hvc #0`.
#[inline(always)]
pub fn hvc_call(fid: u64, args: [u64; 6]) -> SmcccResult {
    smccc_call(Conduit::Hvc, fid, args)
}

/// Standard PSCI function IDs (SMC32 / SMC64).
pub mod fid {
    /// `PSCI_VERSION` (SMC32): query implemented PSCI major/minor version.
    pub const PSCI_VERSION: u64 = 0x8400_0000;
    /// `CPU_SUSPEND` (SMC64): place the calling CPU into a low-power state.
    pub const PSCI_CPU_SUSPEND_64: u64 = 0xC400_0001;
    /// `CPU_OFF` (SMC32): power down the calling CPU.
    pub const PSCI_CPU_OFF: u64 = 0x8400_0002;
    /// `CPU_ON` (SMC64): power up a secondary CPU at an entry physical address.
    pub const PSCI_CPU_ON_64: u64 = 0xC400_0003;
    /// `AFFINITY_INFO` (SMC64): query power state of an affinity instance.
    pub const PSCI_AFFINITY_INFO_64: u64 = 0xC400_0004;
    /// `SYSTEM_OFF` (SMC32): shut down the entire system.
    pub const PSCI_SYSTEM_OFF: u64 = 0x8400_0008;
    /// `SYSTEM_RESET` (SMC32): warm/cold reset the entire system.
    pub const PSCI_SYSTEM_RESET: u64 = 0x8400_0009;
    /// `PSCI_FEATURES` (SMC32): query support/flags for a PSCI function ID.
    pub const PSCI_FEATURES: u64 = 0x8400_000A;
}

/// PSCI status codes returned in `x0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PsciError {
    /// Function is not implemented (`-1`).
    NotSupported,
    /// One or more parameters are invalid (`-2`).
    InvalidParams,
    /// Operation was denied by firmware policy (`-3`).
    Denied,
    /// Target CPU or affinity instance is already on (`-4`).
    AlreadyOn,
    /// Target CPU power-on transition is already in progress (`-5`).
    OnPending,
    /// Unspecified internal firmware failure (`-6`).
    InternalFailure,
    /// Target CPU or affinity instance is not present (`-7`).
    NotPresent,
    /// Target CPU or affinity instance is disabled (`-8`).
    Disabled,
    /// Entry-point physical address is invalid (`-9`).
    InvalidAddress,
    /// Unrecognized negative status code returned in `x0`.
    Unknown(i64),
}

impl PsciError {
    /// Decodes a signed PSCI return value from `x0` into `Ok(())` or an error variant.
    pub const fn from_code(code: i64) -> Result<(), Self> {
        match code {
            0 => Ok(()),
            -1 => Err(Self::NotSupported),
            -2 => Err(Self::InvalidParams),
            -3 => Err(Self::Denied),
            -4 => Err(Self::AlreadyOn),
            -5 => Err(Self::OnPending),
            -6 => Err(Self::InternalFailure),
            -7 => Err(Self::NotPresent),
            -8 => Err(Self::Disabled),
            -9 => Err(Self::InvalidAddress),
            other => Err(Self::Unknown(other)),
        }
    }
}

/// PSCI client bound to a specific firmware conduit (`Smc` or `Hvc`).
#[derive(Clone, Copy, Debug)]
pub struct PsciClient {
    conduit: Conduit,
}

impl PsciClient {
    /// Creates a new PSCI client using the specified SMCCC `conduit`.
    pub const fn new(conduit: Conduit) -> Self {
        Self { conduit }
    }

    /// Returns the SMCCC conduit configured for this client.
    pub const fn conduit(&self) -> Conduit {
        self.conduit
    }

    /// Parses a DTB `psci/method` property string (`"smc"` or `"hvc"`).
    pub fn from_method_str(method: &str) -> Option<Self> {
        match method.trim_end_matches('\0') {
            "smc" => Some(Self::new(Conduit::Smc)),
            "hvc" => Some(Self::new(Conduit::Hvc)),
            _ => None,
        }
    }

    /// Calls `PSCI_VERSION`, returning `(major, minor)`.
    pub fn version(&self) -> (u16, u16) {
        let res = smccc_call(self.conduit, fid::PSCI_VERSION, [0; 6]);
        let major = ((res.x0 >> 16) & 0xffff) as u16;
        let minor = (res.x0 & 0xffff) as u16;
        (major, minor)
    }

    /// Calls `PSCI_FEATURES` for a given function ID.
    pub fn features(&self, psci_fid: u64) -> i64 {
        smccc_call(self.conduit, fid::PSCI_FEATURES, [psci_fid, 0, 0, 0, 0, 0]).x0 as i64
    }

    /// Powers on a secondary CPU at `entry_pa` passing `context_id` in `x0`.
    pub fn cpu_on(
        &self,
        target_mpidr: u64,
        entry_pa: u64,
        context_id: u64,
    ) -> Result<(), PsciError> {
        let res = smccc_call(
            self.conduit,
            fid::PSCI_CPU_ON_64,
            [target_mpidr, entry_pa, context_id, 0, 0, 0],
        );
        PsciError::from_code(res.x0 as i64)
    }

    /// Queries affinity power state via `PSCI_AFFINITY_INFO_64`.
    pub fn affinity_info(&self, target_mpidr: u64, lowest_level: u64) -> Result<u64, PsciError> {
        let res = smccc_call(
            self.conduit,
            fid::PSCI_AFFINITY_INFO_64,
            [target_mpidr, lowest_level, 0, 0, 0, 0],
        );
        let code = res.x0 as i64;
        if code < 0 {
            Err(PsciError::from_code(code).unwrap_err())
        } else {
            Ok(res.x0)
        }
    }

    /// Powers off the calling CPU (`PSCI_CPU_OFF`).
    pub fn cpu_off(&self) -> ! {
        let _ = smccc_call(self.conduit, fid::PSCI_CPU_OFF, [0; 6]);
        crate::boot::park_cpu()
    }

    /// Powers off the entire system (`PSCI_SYSTEM_OFF`).
    pub fn system_off(&self) -> ! {
        let _ = smccc_call(self.conduit, fid::PSCI_SYSTEM_OFF, [0; 6]);
        crate::boot::park_cpu()
    }

    /// Resets the entire system (`PSCI_SYSTEM_RESET`).
    pub fn system_reset(&self) -> ! {
        let _ = smccc_call(self.conduit, fid::PSCI_SYSTEM_RESET, [0; 6]);
        crate::boot::park_cpu()
    }
}
