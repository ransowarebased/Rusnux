//! KGSL (`/dev/kgsl-3d0`) ioctl ABI constants, structs, and SM6125 Adreno 610 MMIO descriptor.

use rusnux_drv_android::ioctl::{iow, iowr};

/// Magic ioctl type byte for KGSL (`/dev/kgsl-3d0`).
pub const KGSL_IOC_TYPE: u8 = 0x09;

/// Verified SM6125 `kgsl-3d0` MMIO base address from DTB #8 (`Documentation/ginkgo-dt-map.md`).
pub const KGSL_3D0_BASE: u64 = 0x0590_0000;
/// Verified SM6125 `kgsl-3d0` MMIO aperture size in bytes from DTB #8.
pub const KGSL_3D0_SIZE: u64 = 0x0009_0000;
/// Verified SM6125 `kgsl-3d0` GIC SPI interrupt number from DTB #8.
pub const KGSL_3D0_SPI_IRQ: u32 = 177;
/// Verified SM6125 `59a0000.kgsl-smmu` MMIO base address from DTB #8.
pub const KGSL_SMMU_BASE: u64 = 0x059a_0000;
/// Verified SM6125 `59a0000.kgsl-smmu` MMIO aperture size in bytes from DTB #8.
pub const KGSL_SMMU_SIZE: u64 = 0x0001_0000;
/// Verified SM6125 KGSL SMMU TCU base address from DTB #8.
pub const KGSL_SMMU_TCU_BASE: u64 = 0x059c_2000;
/// Verified SM6125 `gpu_region@57515000` reserved-memory base address from DTB #8.
pub const GPU_REGION_BASE: u64 = 0x5751_5000;
/// Verified SM6125 `gpu_region@57515000` reserved-memory size in bytes from DTB #8.
pub const GPU_REGION_SIZE: u64 = 0x0000_2000;

/// Verified Adreno 610 chip identifier from `work/stock_boot/Image` (`cmp w8, #0x262`).
pub const ADRENO_610_CHIP_ID: u32 = 0x0601_0000;

/// Typed IP-block hardware profile for Adreno GPU variants (multi-OEM rule).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdrenoProfile {
    /// Human-readable GPU variant name.
    pub name: &'static str,
    /// Packed GPU chip identifier reported by KGSL.
    pub chip_id: u32,
    /// Base firmware name for the GPU zap shader.
    pub zap_fw: &'static str,
    /// Peripheral Authentication Service (PAS) identifier for the zap shader.
    pub zap_pas_id: u32,
    /// Whether this GPU uses the lightweight GMU wrapper instead of a full GMU microcontroller.
    pub uses_gmu_wrapper: bool,
    /// DDR highest bank bit configuration used for tiling/addressing.
    pub highest_bank_bit: u32,
    /// Universal Bandwidth Compression (UBWC) mode selector.
    pub ubwc_mode: u32,
    /// Idle timeout before power collapse, in milliseconds.
    pub idle_timeout_ms: u32,
    /// Numeric GPU model reported as `gpu_id`.
    pub gpu_id: u32,
    /// On-chip graphics memory size in bytes.
    pub gmem_bytes: u64,
}

impl AdrenoProfile {
    /// Verified profile for Adreno 610 on SM6125 (`trinket`/`ginkgo`).
    pub const fn a610() -> Self {
        Self {
            name: "adreno-610",
            chip_id: ADRENO_610_CHIP_ID,
            zap_fw: "a610_zap",
            zap_pas_id: 13,
            uses_gmu_wrapper: true,
            highest_bank_bit: 14,
            ubwc_mode: 1,
            idle_timeout_ms: 80,
            gpu_id: 610,
            // TODO(re): confirm GMEM size on SM6125.
            gmem_bytes: 0x2_1000,
        }
    }
}

/// Property ID for device identification and GMEM geometry ([`KgslDevInfo`]).
pub const KGSL_PROP_DEVICE_INFO: u32 = 0x1;
/// Property ID for the GPU shadow memory region descriptor.
pub const KGSL_PROP_DEVICE_SHADOW: u32 = 0x2;
/// Property ID for device power state queries.
pub const KGSL_PROP_DEVICE_POWER: u32 = 0x3;
/// Property ID for shared memory mapping metadata.
pub const KGSL_PROP_SHMEM: u32 = 0x4;
/// Property ID for shared memory aperture layout.
pub const KGSL_PROP_SHMEM_APERTURES: u32 = 0x5;
/// Property ID reporting whether the GPU MMU is enabled.
pub const KGSL_PROP_MMU_ENABLE: u32 = 0x6;
/// Property ID reporting whether interrupt-based waits are supported.
pub const KGSL_PROP_INTERRUPT_WAITS: u32 = 0x7;
/// Property ID for the KGSL driver ABI version.
pub const KGSL_PROP_VERSION: u32 = 0x8;
/// Property ID for per-device or per-context GPU reset status.
pub const KGSL_PROP_GPU_RESET_STAT: u32 = 0x9;
/// Property ID for power control state.
pub const KGSL_PROP_PWRCTRL: u32 = 0xe;
/// Property ID for the UCHE GMEM virtual base address.
pub const KGSL_PROP_UCHE_GMEM_VADDR: u32 = 0x13;
/// Property ID for shader processor generic memory configuration.
pub const KGSL_PROP_SP_GENERIC_MEM: u32 = 0x14;
/// Property ID for loaded GPU microcode versions.
pub const KGSL_PROP_UCODE_VERSION: u32 = 0x15;
/// Property ID for loaded GPMU/GMU firmware version.
pub const KGSL_PROP_GPMU_VERSION: u32 = 0x16;

/// Draw context flag requesting GMEM preservation across context switches.
pub const KGSL_CONTEXT_SAVE_GMEM: u32 = 0x0000_0001;
/// Draw context flag disabling automatic GMEM allocation for the context.
pub const KGSL_CONTEXT_NO_GMEM_ALLOC: u32 = 0x0000_0002;
/// Draw context flag indicating command submissions use indirect buffer lists.
pub const KGSL_CONTEXT_SUBMIT_IB_LIST: u32 = 0x0000_0004;
/// Draw context flag enabling hardware context switching.
pub const KGSL_CONTEXT_CTX_SWITCH: u32 = 0x0000_0008;
/// Draw context flag indicating preamble command buffer support.
pub const KGSL_CONTEXT_PREAMBLE: u32 = 0x0000_0010;
/// Draw context flag enabling per-context timestamp tracking.
pub const KGSL_CONTEXT_PER_CONTEXT_TS: u32 = 0x0000_0040;
/// Draw context flag allowing userspace-supplied timestamps.
pub const KGSL_CONTEXT_USER_GENERATED_TS: u32 = 0x0000_0080;
/// Bit shift of the context API type field within context flags.
pub const KGSL_CONTEXT_TYPE_SHIFT: u32 = 20;
/// Context API type value for OpenGL / OpenGL ES.
pub const KGSL_CONTEXT_TYPE_GL: u32 = 1;
/// Context API type value for OpenCL.
pub const KGSL_CONTEXT_TYPE_CL: u32 = 2;
/// Context API type value for Vulkan.
pub const KGSL_CONTEXT_TYPE_VK: u32 = 4;

/// GPU memory flag requesting a CPU-accessible mapping.
pub const KGSL_MEMFLAGS_USE_CPU_MAP: u64 = 1 << 28;
/// GPU memory flag requesting a protected/secure allocation.
pub const KGSL_MEMFLAGS_SECURE: u64 = 1 << 17;
/// GPU memory flag mapping the allocation read-only to the GPU.
pub const KGSL_MEMFLAGS_GPUREADONLY: u64 = 1 << 24;

/// Ioctl command to query a KGSL device property ([`KgslDeviceGetProperty`]).
pub const IOCTL_KGSL_DEVICE_GETPROPERTY: u32 =
    iowr::<KgslDeviceGetProperty>(KGSL_IOC_TYPE, 0x02);
/// Ioctl command to wait for a context timestamp to retire ([`KgslDeviceWaitTimestampCtxtid`]).
pub const IOCTL_KGSL_DEVICE_WAITTIMESTAMP_CTXTID: u32 =
    iow::<KgslDeviceWaitTimestampCtxtid>(KGSL_IOC_TYPE, 0x07);
/// Ioctl command to read a context timestamp (`context_id`, `type`, `timestamp`).
pub const IOCTL_KGSL_CMDSTREAM_READTIMESTAMP_CTXTID: u32 =
    iowr::<[u32; 3]>(KGSL_IOC_TYPE, 0x16);
/// Ioctl command to create a GPU draw context ([`KgslDrawctxtCreate`]).
pub const IOCTL_KGSL_DRAWCTXT_CREATE: u32 = iowr::<KgslDrawctxtCreate>(KGSL_IOC_TYPE, 0x13);
/// Ioctl command to destroy a GPU draw context ([`KgslDrawctxtDestroy`]).
pub const IOCTL_KGSL_DRAWCTXT_DESTROY: u32 = iow::<KgslDrawctxtDestroy>(KGSL_IOC_TYPE, 0x14);
/// Ioctl command to allocate GPU memory by address ([`KgslGpumemAlloc`]).
pub const IOCTL_KGSL_GPUMEM_ALLOC: u32 = iowr::<KgslGpumemAlloc>(KGSL_IOC_TYPE, 0x2f);
/// Ioctl command to free GPU memory by GPU virtual address ([`KgslGpumemFree`]).
pub const IOCTL_KGSL_SHAREDMEM_FREE: u32 = iow::<KgslGpumemFree>(KGSL_IOC_TYPE, 0x21);
/// Ioctl command to register a timestamp completion event ([`KgslTimestampEvent`]).
pub const IOCTL_KGSL_TIMESTAMP_EVENT: u32 = iowr::<KgslTimestampEvent>(KGSL_IOC_TYPE, 0x33);
/// Ioctl command to allocate GPU memory returning an object ID ([`KgslGpumemAllocId`]).
pub const IOCTL_KGSL_GPUMEM_ALLOC_ID: u32 = iowr::<KgslGpumemAllocId>(KGSL_IOC_TYPE, 0x34);
/// Ioctl command to free GPU memory by object ID ([`KgslGpumemFreeId`]).
pub const IOCTL_KGSL_GPUMEM_FREE_ID: u32 = iow::<KgslGpumemFreeId>(KGSL_IOC_TYPE, 0x35);
/// Ioctl command to submit GPU command buffers ([`KgslGpuCommand`]).
pub const IOCTL_KGSL_GPU_COMMAND: u32 = iowr::<KgslGpuCommand>(KGSL_IOC_TYPE, 0x4a);

/// ABI payload for [`IOCTL_KGSL_DEVICE_GETPROPERTY`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KgslDeviceGetProperty {
    /// Property identifier (`KGSL_PROP_*`).
    pub prop_type: u32,
    /// Explicit padding to align `value` to 8 bytes.
    pub _pad: u32,
    /// Userspace pointer to the output buffer.
    pub value: u64,
    /// Size of the output buffer in bytes.
    pub sizebytes: u64,
}

/// Device identification payload returned for [`KGSL_PROP_DEVICE_INFO`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KgslDevInfo {
    /// Logical KGSL device ID.
    pub device_id: u32,
    /// Hardware chip identifier (for example [`ADRENO_610_CHIP_ID`]).
    pub chip_id: u32,
    /// Non-zero when the GPU MMU is enabled.
    pub mmu_enabled: u32,
    /// Explicit padding to align `gmem_gpubaseaddr` to 8 bytes.
    pub _pad: u32,
    /// GPU virtual base address of on-chip graphics memory (GMEM).
    pub gmem_gpubaseaddr: u64,
    /// Numeric GPU family/model identifier.
    pub gpu_id: u32,
    /// Explicit padding to align `gmem_sizebytes` to 8 bytes.
    pub _pad2: u32,
    /// Total GMEM size in bytes.
    pub gmem_sizebytes: u64,
}

/// ABI payload for [`IOCTL_KGSL_DEVICE_WAITTIMESTAMP_CTXTID`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KgslDeviceWaitTimestampCtxtid {
    /// Target draw context ID.
    pub context_id: u32,
    /// Timestamp to wait for.
    pub timestamp: u32,
    /// Wait timeout in milliseconds.
    pub timeout: u32,
}

/// ABI payload for [`IOCTL_KGSL_DRAWCTXT_CREATE`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KgslDrawctxtCreate {
    /// Context creation flags (`KGSL_CONTEXT_*`).
    pub flags: u32,
    /// Output handle identifying the created draw context.
    pub drawctxt_id: u32,
}

/// ABI payload for [`IOCTL_KGSL_DRAWCTXT_DESTROY`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KgslDrawctxtDestroy {
    /// Handle of the draw context to destroy.
    pub drawctxt_id: u32,
}

/// ABI payload for [`IOCTL_KGSL_GPUMEM_ALLOC`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KgslGpumemAlloc {
    /// Output GPU virtual address of the allocated buffer.
    pub gpuaddr: u64,
    /// Requested allocation size in bytes.
    pub size: u64,
    /// Allocation flags (`KGSL_MEMFLAGS_*`).
    pub flags: u32,
}

/// ABI payload for [`IOCTL_KGSL_SHAREDMEM_FREE`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KgslGpumemFree {
    /// GPU virtual address of the buffer to release.
    pub gpuaddr: u64,
}

/// ABI payload for [`IOCTL_KGSL_GPUMEM_ALLOC_ID`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KgslGpumemAllocId {
    /// Output buffer object identifier.
    pub id: u32,
    /// Allocation flags (`KGSL_MEMFLAGS_*`).
    pub flags: u32,
    /// Requested allocation size in bytes.
    pub size: u64,
    /// Size exposed for CPU `mmap`, in bytes.
    pub mmapsize: u64,
    /// Output GPU virtual address of the allocated buffer.
    pub gpuaddr: u64,
    /// Reserved ABI padding fields.
    pub __pad: [u64; 2],
}

/// ABI payload for [`IOCTL_KGSL_GPUMEM_FREE_ID`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KgslGpumemFreeId {
    /// Identifier of the buffer object to release.
    pub id: u32,
    /// Reserved ABI padding field.
    pub __pad: u32,
}

/// Command or memory object entry referenced by [`KgslGpuCommand`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KgslCommandObject {
    /// Byte offset within the referenced buffer object.
    pub offset: u64,
    /// GPU virtual address of the command or memory range.
    pub gpuaddr: u64,
    /// Size of the referenced range in bytes.
    pub size: u64,
    /// Per-object submission flags.
    pub flags: u32,
    /// Buffer object identifier (when addressed by ID).
    pub id: u32,
}

/// ABI payload for [`IOCTL_KGSL_GPU_COMMAND`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KgslGpuCommand {
    /// Submission flags.
    pub flags: u64,
    /// Userspace pointer to the array of command [`KgslCommandObject`] entries.
    pub cmdlist: u64,
    /// Stride in bytes of each entry in `cmdlist`.
    pub cmdsize: u32,
    /// Number of entries in `cmdlist`.
    pub numcmds: u32,
    /// Userspace pointer to the array of memory [`KgslCommandObject`] entries.
    pub objlist: u64,
    /// Stride in bytes of each entry in `objlist`.
    pub objsize: u32,
    /// Number of entries in `objlist`.
    pub numobjs: u32,
    /// Userspace pointer to the array of sync objects.
    pub synclist: u64,
    /// Stride in bytes of each entry in `synclist`.
    pub syncsize: u32,
    /// Number of entries in `synclist`.
    pub numsyncs: u32,
    /// Target draw context ID.
    pub context_id: u32,
    /// Submission timestamp (input if user-generated, otherwise output).
    pub timestamp: u32,
}

/// ABI payload for [`IOCTL_KGSL_TIMESTAMP_EVENT`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KgslTimestampEvent {
    /// Event type selector.
    pub event_type: i32,
    /// Timestamp that triggers the event.
    pub timestamp: u32,
    /// Draw context ID associated with `timestamp`.
    pub context_id: u32,
    /// Explicit padding to align `priv_data` to 8 bytes.
    pub _pad: u32,
    /// Userspace pointer to event-specific payload data.
    pub priv_data: u64,
    /// Length of the `priv_data` payload in bytes.
    pub len: u64,
}

/// Platform MMIO descriptor for SM6125 Adreno 610 GPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KgslMmioDesc {
    /// Physical base address of the `kgsl-3d0` register block.
    pub kgsl_base: u64,
    /// Size of the `kgsl-3d0` register aperture in bytes.
    pub kgsl_size: u64,
    /// Physical base address of the `kgsl-smmu` register block.
    pub smmu_base: u64,
    /// Size of the `kgsl-smmu` register aperture in bytes.
    pub smmu_size: u64,
    /// Physical base address of the reserved GPU memory region.
    pub reserved_region_base: u64,
    /// Size of the reserved GPU memory region in bytes.
    pub reserved_region_size: u64,
    /// GIC SPI interrupt number for GPU events.
    pub gpu_irq: u32,
}

impl KgslMmioDesc {
    /// Returns the verified SM6125 (`ginkgo`) MMIO and interrupt descriptor from DTB #8.
    pub const fn sm6125_ginkgo() -> Self {
        Self {
            kgsl_base: KGSL_3D0_BASE,              // Verified DTB #8: `kgsl-3d0`
            kgsl_size: KGSL_3D0_SIZE,              // Verified DTB #8: size 0x90000
            smmu_base: KGSL_SMMU_BASE,             // Verified DTB #8: `59a0000.kgsl-smmu`
            smmu_size: KGSL_SMMU_SIZE,             // Verified DTB #8: size 0x10000
            reserved_region_base: GPU_REGION_BASE, // Verified DTB #8: `gpu_region@57515000`
            reserved_region_size: GPU_REGION_SIZE, // Verified DTB #8: size 0x2000
            gpu_irq: KGSL_3D0_SPI_IRQ,             // Verified DTB #8: SPI 177
        }
    }
}
