#![no_std]
//! Clean-room `no_std` Qualcomm Adreno / KGSL GPU driver and its IOMMU:
//! - `include/uapi/linux/msm_kgsl`, `msm/kgsl`: `/dev/kgsl-3d0` ABI and ioctl handling
//! - `msm/adreno_a6xx`, `msm/adreno_pm4types`, `msm/adreno_ringbuffer`: command
//!   processor submission
//! - `msm/kgsl_gmu`, `msm/kgsl_pwrctrl`: GMU wrapper lifecycle and power sequencing
//! - `iommu/arm-smmu`, `iommu/io-pgtable-arm`: ARM SMMU v2 stage 1

#[cfg(test)]
extern crate std;

#[path = "msm/adreno_a6xx.rs"]
pub mod a6xx;
#[path = "msm/kgsl_gmu.rs"]
pub mod gmu;
#[path = "../iommu/io-pgtable-arm.rs"]
pub mod io_pgtable;
#[path = "../../include/uapi/linux/msm_kgsl.rs"]
pub mod kgsl;
#[path = "msm/kgsl.rs"]
pub mod kgsl_device;
#[path = "msm/adreno_pm4types.rs"]
pub mod pm4;
#[path = "msm/kgsl_pwrctrl.rs"]
pub mod power;
#[path = "../../lib/regio.rs"]
pub mod regio;
#[path = "msm/adreno_ringbuffer.rs"]
pub mod ringbuffer;
#[path = "../iommu/arm-smmu.rs"]
pub mod smmu;

pub use rusnux_drv_android::ioctl;

pub use gmu::{GmuError, GmuMode, GmuState, GmuStateMachine};
pub use kgsl::{
    AdrenoProfile, KgslCommandObject, KgslDeviceGetProperty, KgslDrawctxtCreate,
    KgslDrawctxtDestroy, KgslGpuCommand, KgslGpumemAlloc, KgslGpumemFree, KgslMmioDesc,
    KgslTimestampEvent, ADRENO_610_CHIP_ID, GPU_REGION_BASE, KGSL_SMMU_BASE,
};
pub use ringbuffer::{CpRingBuffer, RingBufferError};
pub use a6xx::{CommandProcessor, CpError, IndirectBuffer, RingMemory};
pub use io_pgtable::{IoPageTable, Prot, TablePages};
pub use kgsl_device::{GpuBackend, KgslDevice, SubmitError, UserFault, UserMemory};
pub use power::{power_on, Branch, PowerError, PowerProfile};
pub use regio::{Mmio, RegisterIo};
pub use smmu::{ArmSmmu, ContextFault, SmmuError, Stream};
