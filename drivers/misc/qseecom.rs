#![no_std]
//! Qualcomm QSEECOM (`/dev/qseecom`) ioctl ABI and shared buffer pool descriptor.
//!
//! Targets `46d00000.qseecom` and `qseecom_region@5e400000` on SM6125 (`ginkgo`).

use rusnux_uapi::asm_generic::ioctl::{io, ior, iow, iowr};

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
/// Verified DTB #8 flag: `/reserved-memory/qseecom_region@5e400000` specifies `no-map`.
///
/// Do NOT dereference `0x5e40_0000` directly on SM6125 silicon unless firmware explicitly maps
/// and grants read access; otherwise an unmapped/XPU-protected read can trigger an SError.
pub const QSEECOM_REGION_NO_MAP: bool = true;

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

/// Strictly read-only descriptor and optional header inspection report for `qseecom_region`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QseecomProbeReport {
    /// Region base physical address.
    pub base: u64,
    /// Region size in bytes.
    pub size: u64,
    /// Whether `base` and `size` are non-zero, 4 KiB-aligned, and overflow-free.
    pub aligned_4k: bool,
    /// Whether `base` and `size` are 1 MiB-aligned.
    pub aligned_1m: bool,
    /// Whether SM6125 DTB #8 marks `qseecom_region@5e400000` as `no-map`.
    pub dtb_no_map: bool,
    /// Whether `header_bytes` were read from memory.
    pub mem_inspected: bool,
    /// First 16 bytes of the region when `mem_inspected` is true, else zeros.
    pub header_bytes: [u8; 16],
    /// Whether all inspected header bytes were zero (valid only when `mem_inspected` is true).
    pub header_all_zero: bool,
}

/// Safe metadata-only probe for `qseecom_region`.
///
/// Never reads memory at `base`, avoiding SError on `no-map` / TZ-protected SM6125 RAM
/// (`qseecom_region@5e400000` has `no-map` in stock DTB #8).
pub fn probe_qseecom_region(base: u64, size: u64) -> QseecomProbeReport {
    let valid_range = base != 0 && size != 0 && base.checked_add(size).is_some();
    let aligned_4k = valid_range && (base & 0xfff) == 0 && (size & 0xfff) == 0;
    let aligned_1m = valid_range && (base & 0xf_ffff) == 0 && (size & 0xf_ffff) == 0;
    QseecomProbeReport {
        base,
        size,
        aligned_4k,
        aligned_1m,
        dtb_no_map: QSEECOM_REGION_NO_MAP,
        mem_inspected: false,
        header_bytes: [0; 16],
        header_all_zero: true,
    }
}

/// Read-only probe for `qseecom_region` that optionally reads the first 16 header bytes.
///
/// # Safety
///
/// If `inspect_mem` is `true`, the caller must guarantee that `[base, base + 16)` is mapped,
/// readable, and NOT XPU/TZ-protected (on SM6125 `qseecom_region@5e400000` carries `no-map`
/// in DTB #8, so callers must pass `inspect_mem = false` on bare metal unless verified safe).
pub unsafe fn probe_qseecom_region_inspect(
    base: u64,
    size: u64,
    inspect_mem: bool,
) -> QseecomProbeReport {
    let mut report = probe_qseecom_region(base, size);
    if inspect_mem && size >= 16 && base != 0 {
        let mut hdr = [0u8; 16];
        let mut all_zero = true;
        let ptr = base as *const u8;
        for (i, slot) in hdr.iter_mut().enumerate() {
            // SAFETY: Propagated by caller when `inspect_mem` is true.
            let b = unsafe { core::ptr::read_volatile(ptr.add(i)) };
            *slot = b;
            if b != 0 {
                all_zero = false;
            }
        }
        report.mem_inspected = true;
        report.header_bytes = hdr;
        report.header_all_zero = all_zero;
    }
    report
}

/// Self-test for QSEECOM region probe/pool and SCM read-only PAS probing over a mock `SmcFn`.
pub fn selftest_qseecom_scm() -> bool {
    use core::cell::Cell;

    use rusnux_drv_psci::qcom_scm::{
        probe_scm_readonly, scm_args, scm_call_id, scm_fn_id, scm_std_fn_id, ScmArgType, ScmClient,
        SmcCall, SmcFn, SmcResult, OWNER_SIP, SCM_INFO_IS_CALL_AVAIL, SCM_PIL_PAS_AUTH_AND_RESET,
        SCM_PIL_PAS_INIT_IMAGE, SCM_PIL_PAS_IS_SUPPORTED, SCM_PIL_PAS_MEM_SETUP,
        SCM_PIL_PAS_SHUTDOWN, SCM_SVC_INFO, SCM_SVC_PIL, SM6125_PAS_ID_A610_ZAP,
        SM6125_PAS_ID_ADSP, SM6125_PAS_ID_CDSP, SM6125_PAS_ID_IPA_FWS, SM6125_PAS_ID_MODEM,
        SM6125_PAS_ID_VENUS,
    };

    // Verify SMCCC std-call (0x4200_xxxx), fast-call (0xC200_xxxx), and raw SCM call ID encoding.
    if scm_call_id(OWNER_SIP, SCM_SVC_INFO, SCM_INFO_IS_CALL_AVAIL) != 0x0200_0601
        || scm_std_fn_id(OWNER_SIP, SCM_SVC_INFO, SCM_INFO_IS_CALL_AVAIL, true) != 0x4200_0601
        || scm_fn_id(OWNER_SIP, SCM_SVC_INFO, SCM_INFO_IS_CALL_AVAIL, true) != 0xC200_0601
        || scm_call_id(OWNER_SIP, SCM_SVC_PIL, SCM_PIL_PAS_IS_SUPPORTED) != 0x0200_0207
        || scm_std_fn_id(OWNER_SIP, SCM_SVC_PIL, SCM_PIL_PAS_IS_SUPPORTED, true) != 0x4200_0207
        || scm_fn_id(OWNER_SIP, SCM_SVC_PIL, SCM_PIL_PAS_IS_SUPPORTED, true) != 0xC200_0207
    {
        return false;
    }
    if scm_args(&[ScmArgType::Val]) != 0x01
        || scm_args(&[ScmArgType::Val, ScmArgType::Rw]) != 0x82
    {
        return false;
    }

    // Mock SmcFn enforcing zero mutating PAS calls, std-call bit 31 = 0, and unflagged args[0].
    struct MockScm {
        mutating_called: Cell<bool>,
        bad_arg_id: Cell<bool>,
        pas_avail: bool,
    }
    impl SmcFn for MockScm {
        fn invoke(&self, call: SmcCall) -> SmcResult {
            let fn_info = scm_std_fn_id(OWNER_SIP, SCM_SVC_INFO, SCM_INFO_IS_CALL_AVAIL, true);
            let fn_pas_sup = scm_std_fn_id(OWNER_SIP, SCM_SVC_PIL, SCM_PIL_PAS_IS_SUPPORTED, true);
            if call.fn_id == fn_info {
                if (call.args[0] & 0xC000_0000) != 0 {
                    self.bad_arg_id.set(true);
                }
                let avail = match call.args[0] as u32 {
                    x if x == scm_call_id(OWNER_SIP, SCM_SVC_INFO, SCM_INFO_IS_CALL_AVAIL) => 1,
                    x if x == scm_call_id(OWNER_SIP, SCM_SVC_PIL, SCM_PIL_PAS_IS_SUPPORTED) => {
                        u64::from(self.pas_avail)
                    }
                    x if x == scm_call_id(OWNER_SIP, SCM_SVC_PIL, SCM_PIL_PAS_INIT_IMAGE) => 1,
                    x if x == scm_call_id(OWNER_SIP, SCM_SVC_PIL, SCM_PIL_PAS_MEM_SETUP) => 1,
                    x if x == scm_call_id(OWNER_SIP, SCM_SVC_PIL, SCM_PIL_PAS_AUTH_AND_RESET) => 1,
                    x if x == scm_call_id(OWNER_SIP, SCM_SVC_PIL, SCM_PIL_PAS_SHUTDOWN) => 1,
                    _ => 0,
                };
                SmcResult {
                    a0: 0,
                    a1: avail,
                    ..SmcResult::default()
                }
            } else if call.fn_id == fn_pas_sup {
                let sup = matches!(
                    call.args[0] as u32,
                    SM6125_PAS_ID_ADSP | SM6125_PAS_ID_A610_ZAP | SM6125_PAS_ID_CDSP
                );
                SmcResult {
                    a0: 0,
                    a1: u64::from(sup),
                    a2: 0x55,
                    ..SmcResult::default()
                }
            } else {
                self.mutating_called.set(true);
                SmcResult {
                    a0: (-1i64).cast_unsigned(),
                    ..SmcResult::default()
                }
            }
        }
    }

    struct RefSmc<'a>(&'a MockScm);
    impl SmcFn for RefSmc<'_> {
        fn invoke(&self, call: SmcCall) -> SmcResult {
            self.0.invoke(call)
        }
    }

    let mock_ok = MockScm {
        mutating_called: Cell::new(false),
        bad_arg_id: Cell::new(false),
        pas_avail: true,
    };
    let rep = probe_scm_readonly(&ScmClient::new(RefSmc(&mock_ok)));
    let expected_mask = (1u32 << SM6125_PAS_ID_ADSP)
        | (1u32 << SM6125_PAS_ID_A610_ZAP)
        | (1u32 << SM6125_PAS_ID_CDSP);
    if mock_ok.mutating_called.get()
        || mock_ok.bad_arg_id.get()
        || !rep.info_avail_ok
        || !rep.pas_supported_call_avail
        || !rep.pas_init_avail
        || !rep.pas_mem_setup_avail
        || !rep.pas_auth_reset_avail
        || !rep.pas_shutdown_avail
        || rep.pas_probed_count != 6
        || rep.pas_supported_count != 3
        || rep.pas_supported_mask != expected_mask
        || rep.last_pas_ret0 != 0
        || rep.last_pas_ret1 != 1
        || rep.last_pas_ret2 != 0x55
        || rep.errors != 0
    {
        return false;
    }

    // Verify fast-call SMC64 probe uses `0xC200_0601` / `0x4200_0601` as in `__qcom_scm_init`.
    struct Smc64Check;
    impl SmcFn for Smc64Check {
        fn invoke(&self, call: SmcCall) -> SmcResult {
            let ok = call.fn_id == 0xC200_0601
                && call.arg_info == 1
                && call.args[0] == 0x4200_0601;
            SmcResult {
                a0: 0,
                a1: u64::from(ok),
                ..SmcResult::default()
            }
        }
    }
    if ScmClient::new(Smc64Check).is_smc64_supported() != Ok(true) {
        return false;
    }

    // Verify per-ID queries are skipped when `PAS_IS_SUPPORTED` is unavailable.
    let mock_no_pas = MockScm {
        mutating_called: Cell::new(false),
        bad_arg_id: Cell::new(false),
        pas_avail: false,
    };
    let rep_no_pas = probe_scm_readonly(&ScmClient::new(RefSmc(&mock_no_pas)));
    if mock_no_pas.mutating_called.get()
        || mock_no_pas.bad_arg_id.get()
        || rep_no_pas.pas_supported_call_avail
        || rep_no_pas.pas_probed_count != 0
        || rep_no_pas.pas_supported_count != 0
    {
        return false;
    }

    // Verify metadata-only QSEECOM region probe never touches memory and reports `no-map`.
    let qrep = probe_qseecom_region(QSEECOM_REGION_BASE, QSEECOM_REGION_DEFAULT_SIZE);
    if !qrep.aligned_4k || !qrep.aligned_1m || !qrep.dtb_no_map || qrep.mem_inspected {
        return false;
    }

    // Verify optional inspect on a stack-local buffer.
    let sample: [u8; 16] = [
        0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    // SAFETY: `sample` is a live, readable 16-byte stack array.
    let qinsp = unsafe { probe_qseecom_region_inspect(sample.as_ptr() as u64, 16, true) };
    if !qinsp.mem_inspected || qinsp.header_all_zero || qinsp.header_bytes != sample {
        return false;
    }

    // Verify QseecomMemPool allocation, alignment, overflow guard, and reset.
    let mut pool = QseecomMemPool::sm6125_default();
    let p0 = match pool.alloc(0x100, 0x1000) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let p1 = match pool.alloc(0x200, 0x1000) {
        Ok(v) => v,
        Err(_) => return false,
    };
    if p0 != QSEECOM_REGION_BASE || p1 != QSEECOM_REGION_BASE + 0x1000 {
        return false;
    }
    if pool.alloc(16, 3) != Err(QseecomError::InvalidAlignment) {
        return false;
    }
    if pool.alloc(u64::MAX, 16) != Err(QseecomError::OutOfMemory) {
        return false;
    }
    pool.reset();
    if pool.used() != 0 {
        return false;
    }

    let _ = (SM6125_PAS_ID_MODEM, SM6125_PAS_ID_VENUS, SM6125_PAS_ID_IPA_FWS);
    true
}
