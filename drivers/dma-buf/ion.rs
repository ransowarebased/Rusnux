//! Android ION (`/dev/ion`) and `dma-buf` ABI constants, heap descriptors, and structs.

use rusnux_ipc::ioctl::{iow, iowr};

/// ioctl magic byte for `/dev/ion` (`'I'`).
pub const ION_IOC_MAGIC: u8 = b'I';

/// Allocates an ION buffer from a heap mask (`ION_IOC_ALLOC`).
pub const ION_IOC_ALLOC: u32 = iowr::<IonAllocationData>(ION_IOC_MAGIC, 0);
/// Frees a legacy ION buffer handle (`ION_IOC_FREE`).
pub const ION_IOC_FREE: u32 = iowr::<IonHandleData>(ION_IOC_MAGIC, 1);
/// Maps an ION handle to a shareable file descriptor (`ION_IOC_MAP`).
pub const ION_IOC_MAP: u32 = iowr::<IonFdData>(ION_IOC_MAGIC, 2);
/// Shares an ION handle as a `dma-buf` file descriptor (`ION_IOC_SHARE`).
pub const ION_IOC_SHARE: u32 = iowr::<IonFdData>(ION_IOC_MAGIC, 4);
/// Imports a `dma-buf` file descriptor as an ION handle (`ION_IOC_IMPORT`).
pub const ION_IOC_IMPORT: u32 = iowr::<IonFdData>(ION_IOC_MAGIC, 5);
/// Dispatches a vendor-specific ION ioctl (`ION_IOC_CUSTOM`).
pub const ION_IOC_CUSTOM: u32 = iowr::<IonCustomData>(ION_IOC_MAGIC, 6);
/// Synchronizes caches for a shared ION buffer (`ION_IOC_SYNC`).
pub const ION_IOC_SYNC: u32 = iowr::<IonFdData>(ION_IOC_MAGIC, 7);
/// Queries available ION heaps (`ION_IOC_HEAP_QUERY`).
pub const ION_IOC_HEAP_QUERY: u32 = iowr::<IonHeapQuery>(ION_IOC_MAGIC, 8);

/// `dma-buf` ioctl magic byte (`'b'`, `<linux/dma-buf.h>`).
pub const DMA_BUF_BASE: u8 = b'b';
/// Begins or ends CPU cache synchronization on a `dma-buf` (`DMA_BUF_IOCTL_SYNC`).
pub const DMA_BUF_IOCTL_SYNC: u32 = iow::<DmaBufSync>(DMA_BUF_BASE, 0);
/// Sets the debug name of a `dma-buf` (32-bit length encoding, `DMA_BUF_SET_NAME_A`).
pub const DMA_BUF_SET_NAME_A: u32 = iow::<u32>(DMA_BUF_BASE, 1);

/// `dma-buf` sync direction flag for CPU reads.
pub const DMA_BUF_SYNC_READ: u64 = 1 << 0;
/// `dma-buf` sync direction flag for CPU writes (`2 << 0`).
pub const DMA_BUF_SYNC_WRITE: u64 = 2;
/// `dma-buf` sync direction flags for both CPU reads and writes.
pub const DMA_BUF_SYNC_RW: u64 = DMA_BUF_SYNC_READ | DMA_BUF_SYNC_WRITE;
/// `dma-buf` sync phase marking the start of CPU access (`0 << 2`).
pub const DMA_BUF_SYNC_START: u64 = 0;
/// `dma-buf` sync phase marking the end of CPU access.
pub const DMA_BUF_SYNC_END: u64 = 1 << 2;

/// Requests a cacheable CPU mapping for the allocated buffer.
pub const ION_FLAG_CACHED: u32 = 1 << 0;
/// Requests allocation from a secure/protected heap.
pub const ION_FLAG_SECURE: u32 = 1 << 31;
/// Qualcomm content-protection flag for trusted VM buffers.
pub const ION_FLAG_CP_TRUSTED_VM: u32 = 1 << 15;
/// Qualcomm content-protection flag for protected video pixel buffers.
pub const ION_FLAG_CP_PIXEL: u32 = 1 << 17;
/// Qualcomm content-protection flag for protected non-pixel buffers (bitstreams, metadata).
pub const ION_FLAG_CP_NON_PIXEL: u32 = 1 << 18;
/// Qualcomm content-protection flag for camera buffers.
pub const ION_FLAG_CP_CAMERA: u32 = 1 << 19;
/// Qualcomm content-protection flag for secure display buffers.
pub const ION_FLAG_CP_SEC_DISPLAY: u32 = 1 << 25;

/// Maximum length in bytes of an ION heap name in [`IonHeapData::name`].
pub const MAX_HEAP_NAME: usize = 32;

/// Standard ION heap types.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IonHeapType {
    /// Non-contiguous system RAM pages.
    System = 0,
    /// Physically contiguous system RAM allocation.
    SystemContig = 1,
    /// Dedicated reserved-memory carveout region.
    Carveout = 2,
    /// Fixed-size physically contiguous chunks.
    Chunk = 3,
    /// Contiguous Memory Allocator (CMA / DMA) pool.
    Dma = 4,
    /// Vendor-specific custom heap type.
    Custom = 5,
}

/// ABI-exact `struct ion_allocation_data`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IonAllocationData {
    /// Requested buffer length in bytes.
    pub len: u64,
    /// Bitmask selecting eligible ION heap IDs (`1 << heap_id`).
    pub heap_id_mask: u32,
    /// Allocation flags (see `ION_FLAG_*`).
    pub flags: u32,
    /// Output `dma-buf` file descriptor on success.
    pub fd: u32,
    /// Reserved padding field; must be zero.
    pub unused: u32,
}

/// ABI-exact `struct ion_handle_data` (legacy 4.14 ION ABI).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IonHandleData {
    /// Legacy ION client buffer handle.
    pub handle: i32,
}

/// ABI-exact `struct ion_fd_data`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IonFdData {
    /// Legacy ION client buffer handle.
    pub handle: i32,
    /// Shared `dma-buf` file descriptor.
    pub fd: i32,
}

/// ABI-exact `struct ion_custom_data`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IonCustomData {
    /// Vendor-defined custom ioctl subcommand.
    pub cmd: u32,
    /// Userspace pointer to the subcommand argument payload.
    pub arg: u64,
}

/// ABI-exact `struct ion_heap_data`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IonHeapData {
    /// NUL-terminated heap name.
    pub name: [u8; MAX_HEAP_NAME],
    /// Heap type encoded as [`IonHeapType`].
    pub heap_type: u32,
    /// Unique numeric heap identifier.
    pub heap_id: u32,
    /// Reserved ABI field; must be zero.
    pub reserved0: u32,
    /// Reserved ABI field; must be zero.
    pub reserved1: u32,
    /// Reserved ABI field; must be zero.
    pub reserved2: u32,
}

impl Default for IonHeapData {
    fn default() -> Self {
        Self {
            name: [0; MAX_HEAP_NAME],
            heap_type: IonHeapType::System as u32,
            heap_id: 0,
            reserved0: 0,
            reserved1: 0,
            reserved2: 0,
        }
    }
}

/// ABI-exact `struct ion_heap_query`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IonHeapQuery {
    /// Number of [`IonHeapData`] entries available on output, or buffer capacity on input.
    pub cnt: u32,
    /// Reserved padding field; must be zero.
    pub reserved0: u32,
    /// Userspace pointer to an array of [`IonHeapData`] structures, or `0` to query count only.
    pub heaps: u64,
    /// Reserved ABI field; must be zero.
    pub reserved1: u32,
    /// Reserved ABI field; must be zero.
    pub reserved2: u32,
}

/// ABI-exact `struct dma_buf_sync`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DmaBufSync {
    /// Bitmask of `DMA_BUF_SYNC_*` direction and start/end flags.
    pub flags: u64,
}

/// Static platform descriptor for an SM6125 ION heap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IonHeapDescriptor {
    /// Devicetree/ABI heap name.
    pub name: &'static str,
    /// Numeric heap ID used in [`IonAllocationData::heap_id_mask`].
    pub heap_id: u32,
    /// Backing allocation strategy of the heap.
    pub heap_type: IonHeapType,
    /// Fixed physical base address in bytes, or `None` for dynamic pools.
    pub base_phys: Option<u64>,
    /// Reserved pool size in bytes, if statically bounded.
    pub size: Option<u64>,
    /// Whether the heap serves TrustZone/hypervisor-protected memory.
    pub secure: bool,
}

/// Typed platform ION heap table profile (multi-OEM rule).
#[derive(Clone, Copy, Debug)]
pub struct IonHeapProfile {
    /// Devicetree compatible or platform identifier for this heap profile.
    pub name: &'static str,
    /// Static list of heaps exposed on this platform.
    pub heaps: &'static [IonHeapDescriptor],
}

impl IonHeapProfile {
    /// Verified vendor heap IDs for SM6125 (`trinket`/`ginkgo`) from `work/stock_boot/Image` & DTB #8.
    pub const fn sm6125() -> Self {
        Self {
            name: "qcom,trinket-ion",
            heaps: SM6125_ION_HEAPS,
        }
    }

    /// Looks up a heap descriptor by numeric `id`.
    pub fn find_by_id(&self, id: u32) -> Option<&IonHeapDescriptor> {
        self.heaps.iter().find(|h| h.heap_id == id)
    }
}

/// Verified vendor ION heap descriptors for SM6125 (`ginkgo`, DTB #8 & `work/stock_boot/Image`).
pub const SM6125_ION_HEAPS: &[IonHeapDescriptor] = &[
    IonHeapDescriptor {
        name: "system_secure",
        heap_id: 9,
        heap_type: IonHeapType::System,
        base_phys: None,
        size: None,
        secure: true,
    },
    IonHeapDescriptor {
        name: "secure_display_region",
        heap_id: 10,
        heap_type: IonHeapType::Dma,
        base_phys: None, // Dynamic pool in DTB #8 (HYP_CMA)
        size: Some(0x08c0_0000),
        secure: true,
    },
    IonHeapDescriptor {
        name: "secure_carveout",
        heap_id: 14,
        heap_type: IonHeapType::Carveout,
        base_phys: None,
        size: None,
        secure: true,
    },
    IonHeapDescriptor {
        name: "qseecom_ta_region",
        heap_id: 19,
        heap_type: IonHeapType::Dma,
        base_phys: None, // Dynamic pool in DTB #8
        size: Some(0x0100_0000),
        secure: true,
    },
    IonHeapDescriptor {
        name: "sdsp_region",
        heap_id: 22,
        heap_type: IonHeapType::Dma,
        base_phys: None, // Dynamic pool in DTB #8
        size: Some(0x0040_0000),
        secure: false,
    },
    IonHeapDescriptor {
        name: "system",
        heap_id: 25,
        heap_type: IonHeapType::System,
        base_phys: None,
        size: None,
        secure: false,
    },
    IonHeapDescriptor {
        name: "qseecom_region",
        heap_id: 27,
        heap_type: IonHeapType::Dma,
        base_phys: Some(0x5e40_0000), // Verified DTB #8: qseecom_region@5e400000
        size: Some(0x0140_0000),      // Verified DTB #8: size 0x1400000 (no-map)
        secure: true,
    },
];

/// Errors returned by ION heap lookup and allocation operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IonError {
    /// No configured ION heap matched the requested ID or mask.
    HeapNotFound,
    /// Requested allocation size was zero or invalid.
    InvalidSize,
    /// Backing heap lacked sufficient free memory.
    OutOfMemory,
    /// Caller lacked permission for the requested heap (e.g., secure heap).
    PermissionDenied,
}
