#![no_std]
//! Hardware/CMA/secure memory-pool allocator driver (`rusnux-drv-ion` — ION / dma-buf).
//!
//! Pure-software Binder & `ashmem` live in the [`rusnux_drv_android`] crate.

pub mod ion_core;

pub use ion_core::{
    DmaBufSync, IonAllocationData, IonError, IonFdData, IonHandleData, IonHeapData,
    IonHeapDescriptor, IonHeapProfile, IonHeapQuery, IonHeapType, ION_FLAG_CP_CAMERA,
    ION_FLAG_CP_NON_PIXEL, ION_FLAG_CP_PIXEL, ION_FLAG_CP_SEC_DISPLAY, ION_FLAG_CP_TRUSTED_VM,
};
