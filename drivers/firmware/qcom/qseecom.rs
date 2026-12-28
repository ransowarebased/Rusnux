//! Qualcomm QSEECOM (`/dev/qseecom`) ioctl ABI and shared buffer pool descriptor.
//!
//! Targets `46d00000.qseecom` and `qseecom_region@5e400000` on SM6125 (`ginkgo`).

use crate::ioctl::{io, ior, iow, iowr};

/// Ioctl type (magic) byte for `/dev/qseecom` requests.
pub const QSEECOM_IOC_MAGIC: u8 = 0x97;

/// Base physical address of the SM6125 `46d00000.qseecom` platform node (DTB #8).
pub const QSEECOM_DEV_BASE: u64 = 0x46d0_0000;
/// Size in bytes of the SM6125 `46d00000.qseecom` platform window (DTB #8).
pub const QSEECOM_DEV_SIZE: u64 = 0x0220_0000;
/// Base physical address of the `qseecom_region@5e400000` reserved-memory pool (DTB #8).
pub const QSEECOM_REGION_BASE: u64 = 0x5e40_0000;
/// Default size in bytes of the SM6125 `qseecom_region` pool (20 MiB).
pub const QSEECOM_REGION_DEFAULT_SIZE: u64 = 0x0140_0000;

/// Maximum length in bytes of a trusted application image name.
pub const QSEECOM_MAX_IMG_NAME_LEN: usize = 32;
/// Maximum length in bytes of a trusted application filesystem path.
pub const QSEECOM_MAX_PATH_LEN: usize = 64;
/// Maximum number of ION buffer descriptors per modified-FD QSEECOM request.
pub const QSEECOM_MAX_ION_FD: usize = 4;

/// Registers a userspace listener service with QSEECOM (`nr = 1`).
pub const QSEECOM_IOCTL_REGISTER_LISTENER_REQ: u32 =
    iowr::<QseecomRegisterListenerReq>(QSEECOM_IOC_MAGIC, 1);
/// Unregisters a previously registered QSEECOM listener service (`nr = 2`).
pub const QSEECOM_IOCTL_UNREGISTER_LISTENER_REQ: u32 = io(QSEECOM_IOC_MAGIC, 2);
/// Sends a command buffer to a loaded trusted application (`nr = 3`).
pub const QSEECOM_IOCTL_SEND_CMD_REQ: u32 = iowr::<QseecomSendCmdReq>(QSEECOM_IOC_MAGIC, 3);
/// Sends a command buffer with ION file descriptor fixups (`nr = 4`).
pub const QSEECOM_IOCTL_SEND_MODFD_CMD_REQ: u32 =
    iowr::<QseecomSendModfdCmdReq>(QSEECOM_IOC_MAGIC, 4);
/// Waits for an incoming request from QSEE for a registered listener (`nr = 5`).
pub const QSEECOM_IOCTL_RECEIVE_REQ: u32 = io(QSEECOM_IOC_MAGIC, 5);
/// Sends a listener response back to QSEE (`nr = 6`).
pub const QSEECOM_IOCTL_SEND_RESP_REQ: u32 = io(QSEECOM_IOC_MAGIC, 6);
/// Loads a trusted application image into QSEE (`nr = 7`).
pub const QSEECOM_IOCTL_LOAD_APP_REQ: u32 = iowr::<QseecomLoadImgReq>(QSEECOM_IOC_MAGIC, 7);
/// Configures the shared buffer memory parameters for a client handle (`nr = 8`).
pub const QSEECOM_IOCTL_SET_MEM_PARAM_REQ: u32 =
    iowr::<QseecomSetSbMemParamReq>(QSEECOM_IOC_MAGIC, 8);
/// Unloads a previously loaded trusted application (`nr = 9`).
pub const QSEECOM_IOCTL_UNLOAD_APP_REQ: u32 = io(QSEECOM_IOC_MAGIC, 9);
/// Queries the running QSEOS version using a read/write ioctl encoding (`nr = 10`).
pub const QSEECOM_IOCTL_GET_QSEOS_VERSION_REQ: u32 =
    iowr::<QseecomQseosVersionReq>(QSEECOM_IOC_MAGIC, 10);
/// Enables QSEECOM crypto/bus performance voting (`nr = 11`).
pub const QSEECOM_IOCTL_PERF_ENABLE_REQ: u32 = io(QSEECOM_IOC_MAGIC, 11);
/// Disables QSEECOM crypto/bus performance voting (`nr = 12`).
pub const QSEECOM_IOCTL_PERF_DISABLE_REQ: u32 = io(QSEECOM_IOC_MAGIC, 12);
/// Loads an external ELF image into QSEE (`nr = 13`).
pub const QSEECOM_IOCTL_LOAD_EXTERNAL_ELF_REQ: u32 =
    iowr::<QseecomLoadImgReq>(QSEECOM_IOC_MAGIC, 13);
/// Unloads a previously loaded external ELF image (`nr = 14`).
pub const QSEECOM_IOCTL_UNLOAD_EXTERNAL_ELF_REQ: u32 = io(QSEECOM_IOC_MAGIC, 14);
/// Queries whether a named trusted application is currently loaded (`nr = 15`).
pub const QSEECOM_IOCTL_APP_LOADED_QUERY_REQ: u32 =
    iowr::<QseecomQseosAppLoadQueryReq>(QSEECOM_IOC_MAGIC, 15);
/// Sends a listener response containing ION file descriptor fixups (`nr = 22`).
pub const QSEECOM_IOCTL_SEND_MODFD_RESP: u32 =
    iowr::<QseecomSendModfdResp>(QSEECOM_IOC_MAGIC, 22);
/// Sets the QSEECOM bus bandwidth scaling level (`nr = 23`).
pub const QSEECOM_IOCTL_SET_BUS_SCALING_REQ: u32 = iow::<i32>(QSEECOM_IOC_MAGIC, 23);
/// Read-only ioctl variant for querying the QSEOS version (`nr = 10`).
pub const QSEECOM_IOCTL_GET_QSEOS_VERSION_RO: u32 =
    ior::<QseecomQseosVersionReq>(QSEECOM_IOC_MAGIC, 10);

/// ABI-exact `struct qseecom_register_listener_req`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QseecomRegisterListenerReq {
    /// Numeric listener service identifier.
    pub listener_id: u32,
    /// ION buffer file descriptor backing the listener shared buffer.
    pub ifd_data_fd: i32,
    /// Userspace virtual base address of the shared buffer.
    pub virt_sb_base: u64,
    /// Size in bytes of the listener shared buffer.
    pub sb_size: u32,
}

/// ABI-exact `struct qseecom_send_cmd_req`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QseecomSendCmdReq {
    /// Userspace address of the command request buffer.
    pub cmd_req_buf: u64,
    /// Length in bytes of the command request buffer.
    pub cmd_req_len: u32,
    /// Userspace address of the response buffer.
    pub resp_buf: u64,
    /// Length in bytes of the response buffer.
    pub resp_len: u32,
}

/// ABI-exact `struct qseecom_ion_fd_info`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QseecomIonFdInfo {
    /// ION buffer file descriptor to translate into a physical address.
    pub fd: i32,
    /// Byte offset inside the command/response buffer where the address is patched.
    pub cmd_buf_offset: u32,
}

/// ABI-exact `struct qseecom_send_modfd_cmd_req`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QseecomSendModfdCmdReq {
    /// Userspace address of the command request buffer.
    pub cmd_req_buf: u64,
    /// Length in bytes of the command request buffer.
    pub cmd_req_len: u32,
    /// Userspace address of the response buffer.
    pub resp_buf: u64,
    /// Length in bytes of the response buffer.
    pub resp_len: u32,
    /// ION file descriptor fixup descriptors to apply to the command buffer.
    pub ifd_data: [QseecomIonFdInfo; QSEECOM_MAX_ION_FD],
}

/// ABI-exact `struct qseecom_send_modfd_resp`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QseecomSendModfdResp {
    /// Userspace pointer to the listener response buffer.
    pub resp_buf_ptr: u64,
    /// Length in bytes of the listener response buffer.
    pub resp_len: u32,
    /// ION file descriptor fixup descriptors to apply to the response buffer.
    pub ifd_data: [QseecomIonFdInfo; QSEECOM_MAX_ION_FD],
}

/// ABI-exact `struct qseecom_load_img_req`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QseecomLoadImgReq {
    /// Length in bytes of the image metadata (`.mdt`) segment.
    pub mdt_len: u32,
    /// Total length in bytes of the firmware image buffer.
    pub img_len: u32,
    /// ION buffer file descriptor containing the image data.
    pub ifd_data_fd: i32,
    /// Null-terminated ASCII image name.
    pub img_name: [u8; QSEECOM_MAX_IMG_NAME_LEN],
    /// Trusted application architecture code (32-bit or 64-bit).
    pub app_arch: u32,
    /// Output trusted application identifier assigned by QSEE on load.
    pub app_id: u32,
}

impl Default for QseecomLoadImgReq {
    fn default() -> Self {
        Self {
            mdt_len: 0,
            img_len: 0,
            ifd_data_fd: -1,
            img_name: [0; QSEECOM_MAX_IMG_NAME_LEN],
            app_arch: 0,
            app_id: 0,
        }
    }
}

/// ABI-exact `struct qseecom_set_sb_mem_param_req`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QseecomSetSbMemParamReq {
    /// ION buffer file descriptor backing the client shared buffer.
    pub ifd_data_fd: i32,
    /// Userspace virtual base address of the shared buffer.
    pub virt_sb_base: u64,
    /// Length in bytes of the shared buffer.
    pub sb_len: u32,
}

/// ABI-exact `struct qseecom_qseos_version_req`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QseecomQseosVersionReq {
    /// Reported QSEOS firmware version number.
    pub qseos_version: u32,
}

/// ABI-exact `struct qseecom_qseos_app_load_query`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QseecomQseosAppLoadQueryReq {
    /// Null-terminated ASCII name of the trusted application to query.
    pub app_name: [u8; QSEECOM_MAX_IMG_NAME_LEN],
    /// Output application identifier if loaded.
    pub app_id: u32,
    /// Output application architecture code if loaded.
    pub app_arch: u32,
}

impl Default for QseecomQseosAppLoadQueryReq {
    fn default() -> Self {
        Self {
            app_name: [0; QSEECOM_MAX_IMG_NAME_LEN],
            app_id: 0,
            app_arch: 0,
        }
    }
}

/// Errors produced by [`QseecomMemPool`] allocation requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QseecomError {
    /// Pool does not have enough remaining capacity or size arithmetic overflowed.
    OutOfMemory,
    /// Requested alignment was zero or not a power of two.
    InvalidAlignment,
    /// Backing reserved-memory region has not been initialized.
    RegionNotReady,
}

/// Simple `no_std` bump allocator descriptor for `qseecom_region@5e400000`.
pub struct QseecomMemPool {
    base_phys: u64,
    size: u64,
    cursor: u64,
}

impl QseecomMemPool {
    /// Creates a new bump allocator covering `[base_phys, base_phys + size)`.
    pub const fn new(base_phys: u64, size: u64) -> Self {
        Self {
            base_phys,
            size,
            cursor: 0,
        }
    }

    /// Creates a pool configured with the SM6125 default `qseecom_region` base and size.
    pub const fn sm6125_default() -> Self {
        Self::new(QSEECOM_REGION_BASE, QSEECOM_REGION_DEFAULT_SIZE)
    }

    /// Returns the base physical address of the backing pool.
    pub const fn base_phys(&self) -> u64 {
        self.base_phys
    }

    /// Returns the total capacity of the pool in bytes.
    pub const fn total_size(&self) -> u64 {
        self.size
    }

    /// Returns the number of bytes currently allocated from the pool.
    pub const fn used(&self) -> u64 {
        self.cursor
    }

    /// Allocates `len` bytes aligned to `align`, returning the allocated physical address.
    pub fn alloc(&mut self, len: u64, align: u64) -> Result<u64, QseecomError> {
        if align == 0 || !align.is_power_of_two() {
            return Err(QseecomError::InvalidAlignment);
        }
        let aligned = (self.cursor + align - 1) & !(align - 1);
        let end = aligned.checked_add(len).ok_or(QseecomError::OutOfMemory)?;
        if end > self.size {
            return Err(QseecomError::OutOfMemory);
        }
        self.cursor = end;
        Ok(self.base_phys + aligned)
    }

    /// Resets the bump cursor to zero, releasing all prior allocations.
    pub fn reset(&mut self) {
        self.cursor = 0;
    }
}
