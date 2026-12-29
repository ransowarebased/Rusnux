#![no_std]
//! Clean-room `no_std` Qualcomm subsystem remoteproc & modem IPC crate:
//! - `qcom/pil`: Peripheral Image Loader lifecycle state machine
//! - `qcom/qmi`: `QMUX` / `QMI` header encoder & decoder
//! - `qcom/transport`: `GlinkChannel`, `SmdPacket`, and `RilBridge` trait

#[path = "qcom/pil.rs"]
pub mod pil;
#[path = "qcom/qmi.rs"]
pub mod qmi;
#[path = "qcom/transport.rs"]
pub mod transport;

pub use pil::{
    PilError, PilSocProfile, PilState, SubsystemDesc, SubsystemId, SubsystemPil, SM6125_SUBSYSTEMS,
};
pub use qmi::{QmiCtlFlags, QmiError, QmiHeader, QmuxHeader, QMUX_HEADER_SIZE};
pub use transport::{GlinkChannel, GlinkChannelState, RilBridge, SmdPacketHeader};
