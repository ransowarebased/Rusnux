#![no_std]
//! Hardware network & wireless offload drivers (`rusnux-drv-net`):
//! - `ipa`: Qualcomm IPA/GSI hardware offload descriptors
//! - `wlan`: `WlanQcaCld3` hardware/firmware scaffold
//!
//! Pure-software packet buffers & Netlink protocols live in `rusnux-net`.

#[path = "ipa/ipa_main.rs"]
pub mod ipa;
#[path = "../staging/qcacld-3.0/core/hdd/src/wlan_hdd_main.rs"]
pub mod wlan;

pub use ipa::{GsiChannelDesc, GsiChannelState, IpaHwDesc, IPA_GSI_REGION_BASE, IPS_FW_REGION_BASE};
pub use wlan::{WlanFwLoadDesc, WlanQcaCld3, WlanState, WLAN_MSA_REGION_BASE};
