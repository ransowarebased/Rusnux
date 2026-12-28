#![no_std]
//! Clean-room `no_std` Qualcomm TrustZone / EL3 / QSEE interfaces for SM6125 (`ginkgo`):
//! - `scm`: ARM64 SMCCC-based Qualcomm Secure Channel Manager
//! - `qseecom`: `/dev/qseecom` ioctl ABI & `qseecom_region@5e400000` shared pool
//! - `smcinvoke`: `/dev/smcinvoke` ioctl ABI & object handle table
//! - `qce`: Qualcomm Crypto Engine (`/dev/qce`) command/descriptor structs
//! - `tzlog`: TrustZone diagnostic log reader (`c125720.tz-log`)

pub mod ioctl;
pub mod qce;
pub mod qseecom;
pub mod scm;
pub mod smcinvoke;
pub mod tzlog;

pub use qce::{
    QceAuthAlg, QceBamCmdDesc, QceCipherAlg, QceCipherMode, QceCryptoReq, QceKeyConfig, QceProfile,
    QCEDEV_DRIVER_TAG, QCEDEV_IOC_MAGIC,
};
pub use qseecom::{
    QseecomError, QseecomLoadImgReq, QseecomMemPool, QseecomRegisterListenerReq, QseecomSendCmdReq,
    QSEECOM_REGION_BASE,
};
pub use scm::{scm_args, scm_fn_id, ScmArgType, ScmClient, ScmError, SmcCall, SmcFn, SmcResult};
pub use smcinvoke::{
    SmcInvokeAcceptReq, SmcInvokeArg, SmcInvokeObjTable, SmcInvokeObjectType, SmcInvokeReq,
    SmcInvokeServerReq, SMCINVOKE_IOC_MAGIC, SMCINVOKE_IOCTL_ACCEPT_REQ,
    SMCINVOKE_IOCTL_ACK_LOCAL_OBJ, SMCINVOKE_IOCTL_INVOKE_REQ, SMCINVOKE_IOCTL_LOG,
    SMCINVOKE_IOCTL_SERVER_REQ,
};
pub use tzlog::{TzLogError, TzLogHeader, TzLogReader, TZ_LOG_BASE_ADDR};
