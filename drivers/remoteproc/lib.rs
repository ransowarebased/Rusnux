#![no_std]
//! Clean-room `no_std` Qualcomm subsystem & modem IPC crate for SM6125 (`ginkgo`):
//! - `pil`: Peripheral Image Loader lifecycle state machine (`modem`, `adsp`, `cdsp`, `venus`, `wlan`, `slpi`)
//! - `qmi`: `QMUX` / `QMI` header encoder & decoder
//! - `transport`: `GlinkChannel`, `SmdPacket`, and `RilBridge` trait

pub mod pil;
pub mod qmi;
pub mod transport;

pub use pil::{
    PilError, PilSocProfile, PilState, SubsystemDesc, SubsystemId, SubsystemPil, SM6125_SUBSYSTEMS,
};
pub use qmi::{QmiCtlFlags, QmiError, QmiHeader, QmuxHeader, QMUX_HEADER_SIZE};
pub use transport::{GlinkChannel, GlinkChannelState, RilBridge, SmdPacketHeader};
