#![no_std]
//! Clean-room `no_std` Qualcomm Adreno / KGSL GPU driver crate and ARM SMMU v2 descriptors:
//! - `msm/kgsl`: `/dev/kgsl-3d0` ioctl ABI constants & structs
//! - `msm/ringbuffer`: Command Processor (CP) `RPTR`/`WPTR` ringbuffer state machine
//! - `msm/gmu`: Graphics Management Unit (GMU) lifecycle state machine
//! - `iommu/arm/arm-smmu/smmu`: ARM SMMU v2 / Qualcomm `qsmmuv500` context bank structs

#[path = "msm/gmu.rs"]
pub mod gmu;
#[path = "msm/kgsl.rs"]
pub mod kgsl;
#[path = "msm/ringbuffer.rs"]
pub mod ringbuffer;
#[path = "../iommu/arm/arm-smmu/smmu.rs"]
pub mod smmu;

pub use rusnux_ipc::ioctl;

pub use gmu::{GmuError, GmuMode, GmuState, GmuStateMachine};
pub use kgsl::{
    AdrenoProfile, KgslCommandObject, KgslDeviceGetProperty, KgslDrawctxtCreate,
    KgslDrawctxtDestroy, KgslGpuCommand, KgslGpumemAlloc, KgslGpumemFree, KgslMmioDesc,
    KgslTimestampEvent, ADRENO_610_CHIP_ID, GPU_REGION_BASE, KGSL_SMMU_BASE,
};
pub use ringbuffer::{CpRingBuffer, RingBufferError};
pub use smmu::{SmmuContextBankRegs, SmmuContextBankState, SmmuGlobalDesc};
