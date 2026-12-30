#![no_std]
//! Clean-room `no_std` Qualcomm ASoC/audio & DSP subsystem crate:
//! - `alsa`: ALSA PCM core trait & `SNDRV_PCM_IOCTL_*` structs
//! - `fastrpc`: `/dev/adsprpc-smd` & `/dev/adsprpc-smd-secure` ABI & handle table
//! - `apr`: Qualcomm APR packet header codec
//! - `codecs`: Audio codec descriptor table

#[path = "../../../include/uapi/sound/asound.rs"]
pub mod alsa;
#[path = "../../../drivers/soc/qcom/apr.rs"]
pub mod apr;
pub mod codecs;
#[path = "../../../drivers/char/adsprpc.rs"]
pub mod fastrpc;
pub use rusnux_drv_android::ioctl;

pub use alsa::{
    AlsaPcmDevice, SndPcmHwParams, SndPcmInfo, SndPcmSwParams, SndXferi, SNDRV_PCM_IOCTL_DROP,
    SNDRV_PCM_IOCTL_HW_FREE, SNDRV_PCM_IOCTL_HW_PARAMS, SNDRV_PCM_IOCTL_INFO,
    SNDRV_PCM_IOCTL_PREPARE, SNDRV_PCM_IOCTL_READI_FRAMES, SNDRV_PCM_IOCTL_START,
    SNDRV_PCM_IOCTL_SW_PARAMS, SNDRV_PCM_IOCTL_WRITEI_FRAMES,
};
pub use apr::{AprError, AprHeader, APR_HDR_SIZE};
pub use codecs::{AudioCodecDesc, CodecBus};
pub use fastrpc::{
    FastRpcHandleTable, FastRpcInvoke, FastRpcInvokeArgs, FastRpcMmap, CDSP_REGION_BASE,
    PIL_ADSP_REGION_BASE,
};
