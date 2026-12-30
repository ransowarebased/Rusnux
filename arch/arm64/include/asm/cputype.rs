//! CPU identification, affinity and MIDR field decoding.

use core::arch::asm;

/// Reads `MIDR_EL1` (Main ID Register).
#[inline(always)]
pub fn read_midr_el1() -> u64 {
    let val: u64;
    // SAFETY: Assumes caller runs at EL1 or higher; reading `MIDR_EL1` has no side effects.
    unsafe { asm!("mrs {}, midr_el1", out(reg) val, options(nomem, nostack, preserves_flags)) };
    val
}

/// Decoded `MIDR_EL1` fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MidrInfo {
    /// Implementer code (`MIDR_EL1[31:24]`).
    pub implementer: u8,
    /// Variant number (`MIDR_EL1[23:20]`).
    pub variant: u8,
    /// Architecture field (`MIDR_EL1[19:16]`).
    pub architecture: u8,
    /// Primary part number (`MIDR_EL1[15:4]`).
    pub part_num: u16,
    /// Revision number (`MIDR_EL1[3:0]`).
    pub revision: u8,
}

impl MidrInfo {
    /// Decodes raw `MIDR_EL1` bitfields into a [`MidrInfo`] struct.
    pub const fn decode(raw: u64) -> Self {
        Self {
            implementer: ((raw >> 24) & 0xff) as u8,
            variant: ((raw >> 20) & 0x0f) as u8,
            architecture: ((raw >> 16) & 0x0f) as u8,
            part_num: ((raw >> 4) & 0xfff) as u16,
            revision: (raw & 0x0f) as u8,
        }
    }
}

/// Reads `MPIDR_EL1` (Multiprocessor Affinity Register).
#[inline(always)]
pub fn read_mpidr_el1() -> u64 {
    let val: u64;
    // SAFETY: Assumes caller runs at EL1 or higher; reading `MPIDR_EL1` has no side effects.
    unsafe { asm!("mrs {}, mpidr_el1", out(reg) val, options(nomem, nostack, preserves_flags)) };
    val
}

/// Extracts Aff0..Aff2 affinity bits from `MPIDR_EL1`.
#[inline(always)]
pub const fn mpidr_affinity(mpidr: u64) -> u32 {
    (mpidr & 0x00ff_ffff) as u32
}

/// Extracts Aff0 from `MPIDR_EL1`.
#[inline(always)]
pub const fn mpidr_aff0(mpidr: u64) -> u8 {
    (mpidr & 0xff) as u8
}

/// Extracts Aff1 (cluster or core affinity level 1) from `MPIDR_EL1`.
#[inline(always)]
pub const fn mpidr_aff1(mpidr: u64) -> u8 {
    ((mpidr >> 8) & 0xff) as u8
}

/// Extracts Aff2 from `MPIDR_EL1`.
#[inline(always)]
pub const fn mpidr_aff2(mpidr: u64) -> u8 {
    ((mpidr >> 16) & 0xff) as u8
}
