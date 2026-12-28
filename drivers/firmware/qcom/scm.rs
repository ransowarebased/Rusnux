//! Qualcomm Secure Channel Manager (SCM) over ARM64 SMCCC.
//!
//! Decoupled from `rusnux-arch-aarch64` via the [`SmcFn`] trait to avoid circular dependencies.

/// SMCCC fast-call indicator bit (bit 31).
pub const SMCCC_FAST_CALL: u32 = 1 << 31;
/// SMCCC 64-bit calling convention selector bit (bit 30).
pub const SMCCC_SMC_64: u32 = 1 << 30;
/// Bit shift of the owning entity number in an SMCCC function ID.
pub const SMCCC_OWNER_SHIFT: u32 = 24;
/// Bitmask for the 6-bit owning entity number in an SMCCC function ID.
pub const SMCCC_OWNER_MASK: u32 = 0x3f;

/// SMCCC owner identifier for Arm Architecture calls.
pub const OWNER_ARCH: u32 = 0;
/// SMCCC owner identifier for Silicon Provider (SiP / Qualcomm SCM) calls.
pub const OWNER_SIP: u32 = 2;
/// SMCCC owner identifier for Trusted OS calls.
pub const OWNER_TRUSTED_OS: u32 = 50;

/// SCM boot service ID (`SCM_SVC_BOOT`).
pub const SCM_SVC_BOOT: u32 = 0x01;
/// SCM Peripheral Image Loader service ID (`SCM_SVC_PIL`).
pub const SCM_SVC_PIL: u32 = 0x02;
/// SCM utility service ID (`SCM_SVC_UTIL`).
pub const SCM_SVC_UTIL: u32 = 0x03;
/// SCM TrustZone service ID (`SCM_SVC_TZ`).
pub const SCM_SVC_TZ: u32 = 0x04;
/// SCM secure MMIO read/write service ID (`SCM_SVC_IO`).
pub const SCM_SVC_IO: u32 = 0x05;
/// SCM capability/info query service ID (`SCM_SVC_INFO`).
pub const SCM_SVC_INFO: u32 = 0x06;
/// SCM memory protection service ID (`SCM_SVC_MP`).
pub const SCM_SVC_MP: u32 = 0x0c;
/// SCM HDCP service ID (`SCM_SVC_HDCP`).
pub const SCM_SVC_HDCP: u32 = 0x11;
/// SCM SMMU programming service ID (`SCM_SVC_SMMU_PROGRAM`).
pub const SCM_SVC_SMMU_PROGRAM: u32 = 0x15;

/// Boot command to set the secondary CPU warm/cold entry address.
pub const SCM_BOOT_SET_ADDR: u32 = 0x01;
/// Boot command to terminate power collapse.
pub const SCM_BOOT_TERMINATE_PC: u32 = 0x02;
/// Boot command to configure download mode on reset.
pub const SCM_BOOT_SET_DLOAD_MODE: u32 = 0x10;
/// Boot command to update remote subsystem state.
pub const SCM_BOOT_SET_REMOTE_STATE: u32 = 0x0a;

/// PAS command to validate and initialize a peripheral image header/metadata.
pub const SCM_PIL_PAS_INIT_IMAGE: u32 = 0x01;
/// PAS command to set up the protected memory region for a peripheral.
pub const SCM_PIL_PAS_MEM_SETUP: u32 = 0x02;
/// PAS command to authenticate a loaded image and release the peripheral from reset.
pub const SCM_PIL_PAS_AUTH_AND_RESET: u32 = 0x05;
/// PAS command to assert reset and shut down a peripheral.
pub const SCM_PIL_PAS_SHUTDOWN: u32 = 0x06;
/// PAS command to query whether PAS authentication is supported for a peripheral ID.
pub const SCM_PIL_PAS_IS_SUPPORTED: u32 = 0x07;
/// PAS command to reset the modem subsystem (MSS).
pub const SCM_PIL_PAS_MSS_RESET: u32 = 0x0a;

/// Memory protection command to restore secure register configuration for a device.
pub const SCM_MP_RESTORE_SEC_CFG: u32 = 0x02;
/// Memory protection command to query the secure IOMMU page table size.
pub const SCM_MP_IOMMU_SECURE_PTBL_SIZE: u32 = 0x03;
/// Memory protection command to initialize the secure IOMMU page table.
pub const SCM_MP_IOMMU_SECURE_PTBL_INIT: u32 = 0x04;
/// Memory protection command to reassign ownership of a physical memory range.
pub const SCM_MP_ASSIGN: u32 = 0x16;

/// Info command to check whether a given SCM call is available in firmware.
pub const SCM_INFO_IS_CALL_AVAIL: u32 = 0x01;

/// IO command to read a protected register via TrustZone.
pub const SCM_IO_READ: u32 = 0x01;
/// IO command to write a protected register via TrustZone.
pub const SCM_IO_WRITE: u32 = 0x02;

/// Argument type tag encoded in the SCM `arginfo` word (2 bits per argument).
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScmArgType {
    /// Pass-by-value scalar argument.
    Val = 0x0,
    /// Read-only buffer physical address.
    Ro = 0x1,
    /// Read-write buffer physical address.
    Rw = 0x2,
    /// Value representing a buffer length or auxiliary scalar.
    BufVal = 0x3,
}

/// Encodes an SMCCC function ID for Qualcomm SIP calls.
#[inline]
pub const fn scm_fn_id(owner: u32, svc: u32, cmd: u32, is_64: bool) -> u32 {
    let smc64 = if is_64 { SMCCC_SMC_64 } else { 0 };
    SMCCC_FAST_CALL
        | smc64
        | ((owner & SMCCC_OWNER_MASK) << SMCCC_OWNER_SHIFT)
        | ((svc & 0xff) << 8)
        | (cmd & 0xff)
}

/// Encodes a Qualcomm SCM `arginfo` descriptor for up to 10 arguments.
#[inline]
pub const fn scm_args(types: &[ScmArgType]) -> u32 {
    let mut val = (types.len() as u32) & 0x0f;
    let mut i = 0;
    while i < types.len() && i < 10 {
        val |= (types[i] as u32) << (4 + i * 2);
        i += 1;
    }
    val
}

/// Raw SMCCC call parameters (`x0..x6`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SmcCall {
    /// Encoded SMCCC function identifier (`x0`).
    pub fn_id: u32,
    /// SCM argument count and type descriptor (`x1`).
    pub arg_info: u32,
    /// Payload arguments (`x2..x6`).
    pub args: [u64; 5],
}

/// Raw SMCCC return registers (`x0..x3`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SmcResult {
    /// Primary return/status register (`x0`).
    pub a0: u64,
    /// First auxiliary return register (`x1`).
    pub a1: u64,
    /// Second auxiliary return register (`x2`).
    pub a2: u64,
    /// Third auxiliary return register (`x3`).
    pub a3: u64,
}

/// Hardware SMC conduit implemented by `rusnux-arch-aarch64` or a test double.
pub trait SmcFn {
    /// Executes the encoded SMCCC call and returns registers `x0..x3`.
    fn invoke(&self, call: SmcCall) -> SmcResult;
}

/// Errors returned by [`ScmClient`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScmError {
    /// Firmware returned a negative or non-zero failure status code.
    Failed(i64),
    /// Caller supplied an invalid argument.
    InvalidArg,
    /// Firmware returned status `1`, indicating the call was interrupted.
    Interrupted,
    /// Requested SCM service or command is not supported.
    NotSupported,
}

/// High-level Qualcomm SCM client.
pub struct ScmClient<F: SmcFn> {
    smc: F,
}

impl<F: SmcFn> ScmClient<F> {
    /// Creates a new SCM client wrapping the given [`SmcFn`] conduit.
    pub const fn new(smc: F) -> Self {
        Self { smc }
    }

    /// Issues a raw SiP SMC64 call and translates firmware return status into a [`Result`].
    pub fn call_raw(
        &self,
        svc: u32,
        cmd: u32,
        arg_info: u32,
        args: [u64; 5],
    ) -> Result<SmcResult, ScmError> {
        let fn_id = scm_fn_id(OWNER_SIP, svc, cmd, true);
        let res = self.smc.invoke(SmcCall {
            fn_id,
            arg_info,
            args,
        });
        let status = res.a0 as i64;
        if status == 0 {
            Ok(res)
        } else if status == 1 {
            Err(ScmError::Interrupted)
        } else {
            Err(ScmError::Failed(status))
        }
    }

    /// Queries whether the SiP SMC64 call `(svc, cmd)` is implemented by firmware.
    pub fn is_call_available(&self, svc: u32, cmd: u32) -> Result<bool, ScmError> {
        let target_fn_id = u64::from(scm_fn_id(OWNER_SIP, svc, cmd, true));
        let info = scm_args(&[ScmArgType::Val]);
        let res = self.call_raw(
            SCM_SVC_INFO,
            SCM_INFO_IS_CALL_AVAIL,
            info,
            [target_fn_id, 0, 0, 0, 0],
        )?;
        Ok(res.a1 != 0)
    }

    /// Queries whether PAS authentication is supported for `peripheral_id`.
    pub fn pas_is_supported(&self, peripheral_id: u32) -> Result<bool, ScmError> {
        let info = scm_args(&[ScmArgType::Val]);
        let res = self.call_raw(
            SCM_SVC_PIL,
            SCM_PIL_PAS_IS_SUPPORTED,
            info,
            [u64::from(peripheral_id), 0, 0, 0, 0],
        )?;
        Ok(res.a1 != 0)
    }

    /// Submits firmware metadata at physical address `metadata_phys` for PAS initialization.
    pub fn pas_init_image(
        &self,
        peripheral_id: u32,
        metadata_phys: u64,
        metadata_len: u64,
    ) -> Result<(), ScmError> {
        let info = scm_args(&[ScmArgType::Val, ScmArgType::Rw]);
        self.call_raw(
            SCM_SVC_PIL,
            SCM_PIL_PAS_INIT_IMAGE,
            info,
            [u64::from(peripheral_id), metadata_phys, metadata_len, 0, 0],
        )?;
        Ok(())
    }

    /// Requests TrustZone to configure the protected memory region `[addr, addr + size)` for `peripheral_id`.
    pub fn pas_mem_setup(&self, peripheral_id: u32, addr: u64, size: u64) -> Result<(), ScmError> {
        let info = scm_args(&[ScmArgType::Val, ScmArgType::Val, ScmArgType::Val]);
        self.call_raw(
            SCM_SVC_PIL,
            SCM_PIL_PAS_MEM_SETUP,
            info,
            [u64::from(peripheral_id), addr, size, 0, 0],
        )?;
        Ok(())
    }

    /// Authenticates the loaded image and releases `peripheral_id` from reset.
    pub fn pas_auth_and_reset(&self, peripheral_id: u32) -> Result<(), ScmError> {
        let info = scm_args(&[ScmArgType::Val]);
        self.call_raw(
            SCM_SVC_PIL,
            SCM_PIL_PAS_AUTH_AND_RESET,
            info,
            [u64::from(peripheral_id), 0, 0, 0, 0],
        )?;
        Ok(())
    }

    /// Asserts reset and shuts down `peripheral_id` via TrustZone PAS.
    pub fn pas_shutdown(&self, peripheral_id: u32) -> Result<(), ScmError> {
        let info = scm_args(&[ScmArgType::Val]);
        self.call_raw(
            SCM_SVC_PIL,
            SCM_PIL_PAS_SHUTDOWN,
            info,
            [u64::from(peripheral_id), 0, 0, 0, 0],
        )?;
        Ok(())
    }
}
