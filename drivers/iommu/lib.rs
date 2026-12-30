#![no_std]
//! IOMMU support: ARM SMMU v2 stage 1 and its page tables.

#[cfg(test)]
extern crate std;

use rusnux_lib::regio;

// Hyphenated upstream filenames retained without renaming.
#[path = "io-pgtable-arm.rs"]
pub mod io_pgtable;
#[path = "arm-smmu.rs"]
pub mod smmu;
