#![no_std]
//! Network device drivers (`rusnux-drv-net`):
//! - `loopback`: minimal `lo` (`127.0.0.1/8`, `::1/128`) interface & `SIOCGIF*` handlers
//! - `ipa` (feature `qcom`): Qualcomm IPA/GSI hardware offload descriptors
//! - `wlan` (feature `qcom`): `WlanQcaCld3` hardware/firmware scaffold
//!
//! Pure-software packet buffers & Netlink protocols live in `rusnux-net`.

#[cfg(feature = "qcom")]
#[path = "ipa/ipa_main.rs"]
pub mod ipa;
pub mod loopback;
#[cfg(feature = "qcom")]
pub use rusnux_qcacld as wlan;

#[cfg(feature = "qcom")]
pub use ipa::{GsiChannelDesc, GsiChannelState, IpaHwDesc, IPA_GSI_REGION_BASE, IPS_FW_REGION_BASE};
#[cfg(feature = "qcom")]
pub use wlan::{WlanFwLoadDesc, WlanQcaCld3, WlanState, WLAN_MSA_REGION_BASE};
