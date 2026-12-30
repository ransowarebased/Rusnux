#![no_std]
//! Clean-room `no_std` Qualcomm subsystem remoteproc & modem IPC crate:
//! - `peripheral-loader`: Peripheral Image Loader lifecycle state machine
//! - `qmi_encdec`: `QMUX` / `QMI` header encoder & decoder
//! - `rpmsg/qcom_glink_native`: `GlinkChannel` and `SmdPacketHeader`

pub mod apr;
#[path = "peripheral-loader.rs"]
pub mod pil;
#[path = "qmi_encdec.rs"]
pub mod qmi;
pub mod smcinvoke;
#[path = "../../rpmsg/qcom_glink_native.rs"]
pub mod transport;

pub use pil::{
    PilError, PilSocProfile, PilState, SubsystemDesc, SubsystemId, SubsystemPil, SM6125_SUBSYSTEMS,
};
pub use qmi::{QmiCtlFlags, QmiError, QmiHeader, QmuxHeader, QMUX_HEADER_SIZE};
pub use transport::{GlinkChannel, GlinkChannelState, SmdPacketHeader};
