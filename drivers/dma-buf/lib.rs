#![no_std]
//! Hardware/CMA/secure memory-pool allocator driver (`rusnux-drv-ipc` — ION / dma-buf).
//!
//! Pure-software Binder & `ashmem` live in the [`rusnux_ipc`] crate.

pub mod ion;

pub use ion::{
    DmaBufSync, IonAllocationData, IonError, IonFdData, IonHandleData, IonHeapData,
    IonHeapDescriptor, IonHeapProfile, IonHeapQuery, IonHeapType, SM6125_ION_HEAPS,
};
