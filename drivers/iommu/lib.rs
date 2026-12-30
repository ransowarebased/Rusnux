#![no_std]
//! IOMMU support: ARM SMMU v2 stage 1 and its page tables.

#[cfg(test)]
extern crate std;

use rusnux_lib::regio;

#[path = "io-pgtable-arm.rs"]
pub mod io_pgtable;
#[path = "arm/arm-smmu/smmu.rs"]
pub mod smmu;
