#![no_std]
//! Hardware network & wireless offload drivers (`rusnux-drv-net`):
//! - `ipa`: Qualcomm IPA/GSI hardware offload descriptors
//! - `wlan`: `WlanQcaCld3` hardware/firmware scaffold
//!
//! Pure-software packet buffers & Netlink protocols live in `rusnux-net`.

#[path = "ipa/qcom/mod.rs"]
pub mod ipa;
#[path = "wireless/qcom/wlan.rs"]
pub mod wlan;

pub use ipa::{GsiChannelDesc, GsiChannelState, IpaHwDesc, IPA_GSI_REGION_BASE, IPS_FW_REGION_BASE};
pub use wlan::{
    Nl80211Cmd, WlanFwLoadDesc, WlanQcaCld3, WlanState, WLAN_MSA_REGION_BASE,
};
