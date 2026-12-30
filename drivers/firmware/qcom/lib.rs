#![no_std]
//! Clean-room `no_std` Qualcomm TrustZone / EL3 / QSEE firmware interfaces:
//! - `scm`: ARM64 SMCCC-based Qualcomm Secure Channel Manager
//! - `qseecom`: `/dev/qseecom` ioctl ABI & shared memory pool descriptor
//! - `smcinvoke`: `/dev/smcinvoke` ioctl ABI & object handle table
//! - `qce`: Qualcomm Crypto Engine (`/dev/qce`) command/descriptor structs
//! - `tzlog`: TrustZone diagnostic log reader

pub use rusnux_drv_android::ioctl;
#[path = "../../crypto/msm/qcedev.rs"]
pub mod qce;
#[path = "../../misc/qseecom.rs"]
pub mod qseecom;
#[path = "../qcom_scm.rs"]
pub mod scm;
#[path = "../../soc/qcom/smcinvoke.rs"]
pub mod smcinvoke;
#[path = "tz_log.rs"]
pub mod tzlog;

pub use qce::{
    QceAuthAlg, QceBamCmdDesc, QceCipherAlg, QceCipherMode, QceCryptoReq, QceKeyConfig, QceProfile,
    QCEDEV_DRIVER_TAG, QCEDEV_IOC_MAGIC,
};
pub use qseecom::{
    probe_qseecom_region, probe_qseecom_region_inspect, selftest_qseecom_scm, QseecomError,
    QseecomLoadImgReq, QseecomMemPool, QseecomProbeReport, QseecomRegisterListenerReq,
    QseecomSendCmdReq, QSEECOM_REGION_BASE, QSEECOM_REGION_DEFAULT_SIZE, QSEECOM_REGION_NO_MAP,
};
pub use scm::{
    probe_scm_readonly, scm_args, scm_call_id, scm_fn_id, scm_std_fn_id, ScmArgType, ScmClient,
    ScmError, ScmProbeReport, SmcCall, SmcFn, SmcResult, SM6125_PAS_IDS, SM6125_PAS_ID_A610_ZAP,
    SM6125_PAS_ID_ADSP, SM6125_PAS_ID_CDSP, SM6125_PAS_ID_IPA_FWS, SM6125_PAS_ID_MODEM,
    SM6125_PAS_ID_VENUS,
};
pub use smcinvoke::{
    SmcInvokeAcceptReq, SmcInvokeArg, SmcInvokeObjTable, SmcInvokeObjectType, SmcInvokeReq,
    SmcInvokeServerReq, SMCINVOKE_IOC_MAGIC, SMCINVOKE_IOCTL_ACCEPT_REQ,
    SMCINVOKE_IOCTL_ACK_LOCAL_OBJ, SMCINVOKE_IOCTL_INVOKE_REQ, SMCINVOKE_IOCTL_LOG,
    SMCINVOKE_IOCTL_SERVER_REQ,
};
pub use tzlog::{TzLogError, TzLogHeader, TzLogReader, TZ_LOG_BASE_ADDR};
