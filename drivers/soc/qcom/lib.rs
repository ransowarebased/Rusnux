#![no_std]
//! Clean-room `no_std` Qualcomm subsystem remoteproc & modem IPC crate:
//! - `peripheral_loader`: Peripheral Image Loader lifecycle state machine
//! - `qmi_encdec`: `QMUX` / `QMI` header encoder & decoder
//! - `rpmsg/qcom_glink_native`: `GlinkChannel` and `SmdPacketHeader`

pub mod apr;
pub mod peripheral_loader;
pub use peripheral_loader as pil;
pub mod qmi_encdec;
pub use qmi_encdec as qmi;
pub mod smcinvoke;
pub use rusnux_rpmsg as transport;

pub use pil::{
    PilError, PilSocProfile, PilState, SubsystemDesc, SubsystemId, SubsystemPil, SM6125_SUBSYSTEMS,
};
pub use qmi::{QmiCtlFlags, QmiError, QmiHeader, QmuxHeader, QMUX_HEADER_SIZE};
pub use transport::{GlinkChannel, GlinkChannelState, SmdPacketHeader};
