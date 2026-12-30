#![no_std]
//! IOMMU support: ARM SMMU v2 stage 1 and its page tables.

#[cfg(test)]
extern crate std;

use rusnux_lib::regio;

pub mod arm_smmu;
pub mod io_pgtable_arm;

pub use arm_smmu as smmu;
pub use io_pgtable_arm as io_pgtable;
