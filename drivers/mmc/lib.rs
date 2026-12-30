#![no_std]
//! Hardware block storage controller drivers (`rusnux-drv-storage`).
//!
//! [`rusnux_block`] defines [`BlockDevice`] and GPT partitions. The filesystem
//! readers in `rusnux-fs` operate on that same interface.

mod core;

#[path = "host/sdhci.rs"]
pub mod sdhci;

pub use rusnux_block::{BlockDevice, StorageError};
pub use sdhci::{
    is_forbidden_write_cmd, selftest_sdhci, Adma2Desc, Adma2Desc64, CardState, RespType, SdhciCmd,
    SdhciDiag, SdhciHost, SdhciProfile, SdhciVendorOps, CLOCK_DIV_25MHZ_200MHZ,
    CLOCK_DIV_400KHZ_200MHZ, CQE_CFG_ENABLE, CQE_CFG_OFFSET, INIT_STAGE_ABL_DIRECT,
    INIT_STAGE_CMD0, INIT_STAGE_CMD1, INIT_STAGE_CMD2, INIT_STAGE_CMD3, INIT_STAGE_CMD7,
    INIT_STAGE_READY, POLL_INT_ENABLE_MASK, PWR_1P8_ON, PWR_3P3_ON, VENDOR_REG_DLL_STATUS,
    VENDOR_REG_PWRCTL_STATUS, VENDOR_REG_VENDOR_SPEC,
};
