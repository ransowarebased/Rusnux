#![no_std]
//! Hardware/CMA/secure memory-pool allocator driver (`rusnux-drv-ion` — ION / dma-buf).
//!
//! Pure-software Binder & `ashmem` live in the [`rusnux_drv_android`] crate.

pub mod ion;

pub use ion::{
    DmaBufSync, IonAllocationData, IonError, IonFdData, IonHandleData, IonHeapData,
    IonHeapDescriptor, IonHeapProfile, IonHeapQuery, IonHeapType,
};
