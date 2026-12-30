//! ARM SMCCC v1.0+ (`smc` / `hvc`) firmware calls.
//!
//! Raw [`smc_call`] / [`hvc_call`] helpers are reusable by firmware drivers
//! implementing vendor-specific SMCCC protocols.

#![no_std]

#[cfg(target_arch = "aarch64")]
use core::arch::asm;

#[cfg(feature = "devtree")]
pub mod devtree;

/// SMCCC conduit selected by firmware / DTB `psci/method`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Conduit {
    /// Secure Monitor Call (`smc #0`).
    Smc,
    /// Hypervisor Call (`hvc #0`).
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
    #[cfg(target_arch = "aarch64")]
    {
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
    #[cfg(not(target_arch = "aarch64"))]
    {
        let _ = (conduit, fid, args);
        unimplemented!("SMCCC calls require aarch64")
    }
}

/// Convenience wrapper issuing `smc #0`.
#[inline(always)]
pub fn smc_call(fid: u64, args: [u64; 6]) -> SmcccResult {
    smccc_call(Conduit::Smc, fid, args)
}

/// Convenience wrapper issuing `hvc #0`.
#[inline(always)]
pub fn hvc_call(fid: u64, args: [u64; 6]) -> SmcccResult {
    smccc_call(Conduit::Hvc, fid, args)
}
