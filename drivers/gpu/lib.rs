#![no_std]
//! Clean-room `no_std` Adreno 610 / KGSL driver interfaces for SM6125 (`ginkgo`):
//! - `kgsl`: `/dev/kgsl-3d0` ioctl ABI constants & structs
//! - `ringbuffer`: Command Processor (CP) `RPTR`/`WPTR` ringbuffer state machine
//! - `gmu`: Graphics Management Unit (GMU) lifecycle state machine
//! - `smmu`: ARM SMMU v2 / Qualcomm `qsmmuv500` context bank structs (`59a0000.kgsl-smmu`)

pub mod gmu;
pub mod ioctl;
pub mod kgsl;
pub mod ringbuffer;
pub mod smmu;

pub use gmu::{GmuError, GmuMode, GmuState, GmuStateMachine};
pub use kgsl::{
    AdrenoProfile, KgslCommandObject, KgslDeviceGetProperty, KgslDrawctxtCreate,
    KgslDrawctxtDestroy, KgslGpuCommand, KgslGpumemAlloc, KgslGpumemFree, KgslMmioDesc,
    KgslTimestampEvent, ADRENO_610_CHIP_ID, GPU_REGION_BASE, KGSL_SMMU_BASE,
};
pub use ringbuffer::{CpRingBuffer, RingBufferError};
pub use smmu::{SmmuContextBankRegs, SmmuContextBankState, SmmuGlobalDesc};
