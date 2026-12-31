//! Qualcomm Secure Channel Manager (SCM) over ARM64 SMCCC.
//!
//! Decoupled from `rusnux-arch-aarch64` via the [`SmcFn`] trait to avoid circular dependencies.

/// Default SMCCC transport backed by `rusnux_arm_smccc::smc_call`.
#[derive(Clone, Copy, Debug, Default)]
pub struct ArmSmcccTransport;

impl SmcFn for ArmSmcccTransport {
    fn invoke(&self, call: SmcCall) -> SmcResult {
        let r = crate::smc_call(
            u64::from(call.fn_id),
            [
                u64::from(call.arg_info),
                call.args[0],
                call.args[1],
                call.args[2],
                call.args[3],
                call.args[4],
            ],
        );
        SmcResult {
            a0: r.x0,
            a1: r.x1,
            a2: r.x2,
            a3: r.x3,
        }
    }
}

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

/// Verified SM6125 PAS ID for ADSP (`lpass@ab00000`, DTB #8).
pub const SM6125_PAS_ID_ADSP: u32 = 1;
/// Verified SM6125 PAS ID for Modem (`mss@6080000`, DTB #8).
pub const SM6125_PAS_ID_MODEM: u32 = 4;
/// Verified SM6125 PAS ID for Venus video (`venus@5ae0000`, DTB #8).
pub const SM6125_PAS_ID_VENUS: u32 = 9;
/// Verified SM6125 PAS ID for Adreno 610 zap shader (`kgsl-hyp`, DTB #8).
pub const SM6125_PAS_ID_A610_ZAP: u32 = 13;
/// Verified SM6125 PAS ID for IPA firmware (`ipa_fws`, DTB #8).
pub const SM6125_PAS_ID_IPA_FWS: u32 = 15;
/// Verified SM6125 PAS ID for CDSP (`turing@b300000`, DTB #8).
pub const SM6125_PAS_ID_CDSP: u32 = 18;

/// Verified SM6125 subsystem PAS IDs (`Documentation/re-ida-findings.md`).
pub const SM6125_PAS_IDS: [u32; 6] = [
    SM6125_PAS_ID_ADSP,
    SM6125_PAS_ID_MODEM,
    SM6125_PAS_ID_VENUS,
    SM6125_PAS_ID_A610_ZAP,
    SM6125_PAS_ID_IPA_FWS,
    SM6125_PAS_ID_CDSP,
];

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

/// Encodes the raw Qualcomm SCM call ID `(owner << 24) | (svc << 8) | cmd` without
/// SMCCC fast/64-bit selector bits.
///
/// Verified in stock `stock_boot/Image` `__qcom_scm_is_call_available` (`0xffffff8008c1ee08..14`),
/// which passes this unflagged ID as `args[0]` to `SCM_SVC_INFO / SCM_INFO_IS_CALL_AVAIL`.
#[inline]
pub const fn scm_call_id(owner: u32, svc: u32, cmd: u32) -> u32 {
    ((owner & SMCCC_OWNER_MASK) << SMCCC_OWNER_SHIFT) | ((svc & 0xff) << 8) | (cmd & 0xff)
}

/// Encodes a standard/yielding SMCCC function ID (`ARM_SMCCC_STD_CALL`, bit 31 = 0).
///
/// Verified in stock `stock_boot/Image` `qcom_scm_call` (`0xffffff8008c1ef18..30`):
/// `bfi x0, x8, #30, #34` sets bit 30 (`SMCCC_SMC_64`) and leaves bit 31 (`SMCCC_FAST_CALL`)
/// clear, producing `0x4200_xxxx` for SMC64 (`0x0200_xxxx` for SMC32).
#[inline]
pub const fn scm_std_fn_id(owner: u32, svc: u32, cmd: u32, is_64: bool) -> u32 {
    let smc64 = if is_64 { SMCCC_SMC_64 } else { 0 };
    smc64 | scm_call_id(owner, svc, cmd)
}

/// Encodes a fast SMCCC function ID (`ARM_SMCCC_FAST_CALL`, bit 31 = 1) for Qualcomm SIP calls.
///
/// Note: stock `qcom_scm_call` uses [`scm_std_fn_id`] (`0x4200_xxxx`) for standard SCM/PAS calls,
/// while `__qcom_scm_init` uses `0xC200_0601` (fast call) to probe SMC64 support.
#[inline]
pub const fn scm_fn_id(owner: u32, svc: u32, cmd: u32, is_64: bool) -> u32 {
    SMCCC_FAST_CALL | scm_std_fn_id(owner, svc, cmd, is_64)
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

    /// Issues a raw SiP standard SMC64 call (`0x4200_xxxx`) and translates firmware return status.
    ///
    /// Matches stock `stock_boot/Image` `qcom_scm_call` (`0xffffff8008c1ef18..30`), which leaves
    /// SMCCC bit 31 (`SMCCC_FAST_CALL`) clear and sets bit 30 (`SMCCC_SMC_64`).
    pub fn call_raw(
        &self,
        svc: u32,
        cmd: u32,
        arg_info: u32,
        args: [u64; 5],
    ) -> Result<SmcResult, ScmError> {
        let fn_id = scm_std_fn_id(OWNER_SIP, svc, cmd, true);
        let res = self.smc.invoke(SmcCall {
            fn_id,
            arg_info,
            args,
        });
        let status = res.a0.cast_signed();
        if status == 0 {
            Ok(res)
        } else if status == 1 {
            Err(ScmError::Interrupted)
        } else {
            Err(ScmError::Failed(status))
        }
    }

    /// Queries the SMCCC fast-call (`0xC200_0601`) probe used by stock `__qcom_scm_init`
    /// (`0xffffff8008c1f228..60`) to verify whether SMC64 standard SCM calls (`0x4200_xxxx`)
    /// are supported by TrustZone.
    pub fn is_smc64_supported(&self) -> Result<bool, ScmError> {
        let fn_id = scm_fn_id(OWNER_SIP, SCM_SVC_INFO, SCM_INFO_IS_CALL_AVAIL, true);
        let target = u64::from(scm_std_fn_id(
            OWNER_SIP,
            SCM_SVC_INFO,
            SCM_INFO_IS_CALL_AVAIL,
            true,
        ));
        let res = self.smc.invoke(SmcCall {
            fn_id,
            arg_info: scm_args(&[ScmArgType::Val]),
            args: [target, 0, 0, 0, 0],
        });
        let status = res.a0.cast_signed();
        if status == 0 {
            Ok(res.a1 != 0)
        } else if status == 1 {
            Err(ScmError::Interrupted)
        } else {
            Err(ScmError::Failed(status))
        }
    }

    /// Queries whether the SiP call `(svc, cmd)` is implemented by firmware.
    ///
    /// Passes the unflagged `0x0200_xxxx` call ID in `args[0]` via standard SMC64 (`0x4200_0601`),
    /// matching stock `__qcom_scm_is_call_available` (`0xffffff8008c1ee08..14`).
    pub fn is_call_available(&self, svc: u32, cmd: u32) -> Result<bool, ScmError> {
        let target_call_id = u64::from(scm_call_id(OWNER_SIP, svc, cmd));
        let info = scm_args(&[ScmArgType::Val]);
        let res = self.call_raw(
            SCM_SVC_INFO,
            SCM_INFO_IS_CALL_AVAIL,
            info,
            [target_call_id, 0, 0, 0, 0],
        )?;
        Ok((res.a1 as u32) != 0)
    }

    /// Queries `SCM_PIL_PAS_IS_SUPPORTED` and returns the raw `(status_x0, ret1_x1, ret2_x2)`
    /// registers from TrustZone without failing on non-zero `status_x0`.
    pub fn pas_supported_raw(&self, peripheral_id: u32) -> Result<(i64, u64, u64), ScmError> {
        let fn_id = scm_std_fn_id(OWNER_SIP, SCM_SVC_PIL, SCM_PIL_PAS_IS_SUPPORTED, true);
        let info = scm_args(&[ScmArgType::Val]);
        let res = self.smc.invoke(SmcCall {
            fn_id,
            arg_info: info,
            args: [u64::from(peripheral_id), 0, 0, 0, 0],
        });
        Ok((res.a0.cast_signed(), res.a1, res.a2))
    }

    /// Queries whether PAS authentication is supported for `peripheral_id`.
    ///
    /// Matches stock `__qcom_scm_pas_supported` (`0xffffff8008c1f2b0..32c`):
    /// returns `true` iff `x0 == 0 && x1 != 0`.
    pub fn pas_is_supported(&self, peripheral_id: u32) -> Result<bool, ScmError> {
        let (status, ret1, _ret2) = self.pas_supported_raw(peripheral_id)?;
        if status == 0 {
            Ok(ret1 != 0)
        } else if status == 1 {
            Err(ScmError::Interrupted)
        } else {
            Err(ScmError::Failed(status))
        }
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

/// Strictly read-only capability and PAS support report from [`probe_scm_readonly`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScmProbeReport {
    /// Whether `is_call_available(SCM_SVC_INFO, SCM_INFO_IS_CALL_AVAIL)` succeeded and returned true.
    pub info_avail_ok: bool,
    /// Whether `PAS_IS_SUPPORTED` is reported available by firmware.
    pub pas_supported_call_avail: bool,
    /// Whether `PAS_INIT_IMAGE` is reported available by firmware.
    pub pas_init_avail: bool,
    /// Whether `PAS_MEM_SETUP` is reported available by firmware.
    pub pas_mem_setup_avail: bool,
    /// Whether `PAS_AUTH_AND_RESET` is reported available by firmware.
    pub pas_auth_reset_avail: bool,
    /// Whether `PAS_SHUTDOWN` is reported available by firmware.
    pub pas_shutdown_avail: bool,
    /// Number of SM6125 PAS IDs queried via `pas_is_supported`.
    pub pas_probed_count: u8,
    /// Number of SM6125 PAS IDs reported as supported.
    pub pas_supported_count: u8,
    /// Bitmask of supported PAS IDs (bit `id` set for each supported ID in [`SM6125_PAS_IDS`]).
    pub pas_supported_mask: u32,
    /// Raw `x0` status returned by the last `PAS_IS_SUPPORTED` call (diagnostic).
    pub last_pas_ret0: i64,
    /// Raw `x1` value returned by the last `PAS_IS_SUPPORTED` call (diagnostic).
    pub last_pas_ret1: u64,
    /// Raw `x2` value returned by the last `PAS_IS_SUPPORTED` call (diagnostic).
    pub last_pas_ret2: u64,
    /// Number of SMC queries that returned an error status.
    pub errors: u8,
    /// Most recent error returned during probing, if any.
    pub last_error: Option<ScmError>,
}

/// Runs a strictly read-only SCM capability and PAS support probe on SM6125.
///
/// Only issues `SCM_SVC_INFO / SCM_INFO_IS_CALL_AVAIL` and (if available)
/// `SCM_SVC_PIL / SCM_PIL_PAS_IS_SUPPORTED` across [`SM6125_PAS_IDS`]. Never calls
/// `pas_init_image`, `pas_mem_setup`, `pas_auth_and_reset`, or `pas_shutdown`.
pub fn probe_scm_readonly<F: SmcFn>(scm: &ScmClient<F>) -> ScmProbeReport {
    let mut report = ScmProbeReport::default();

    let mut check = |svc: u32, cmd: u32| -> bool {
        match scm.is_call_available(svc, cmd) {
            Ok(avail) => avail,
            Err(err) => {
                report.errors = report.errors.saturating_add(1);
                report.last_error = Some(err);
                false
            }
        }
    };

    report.info_avail_ok = check(SCM_SVC_INFO, SCM_INFO_IS_CALL_AVAIL);
    report.pas_supported_call_avail = check(SCM_SVC_PIL, SCM_PIL_PAS_IS_SUPPORTED);
    report.pas_init_avail = check(SCM_SVC_PIL, SCM_PIL_PAS_INIT_IMAGE);
    report.pas_mem_setup_avail = check(SCM_SVC_PIL, SCM_PIL_PAS_MEM_SETUP);
    report.pas_auth_reset_avail = check(SCM_SVC_PIL, SCM_PIL_PAS_AUTH_AND_RESET);
    report.pas_shutdown_avail = check(SCM_SVC_PIL, SCM_PIL_PAS_SHUTDOWN);

    if report.pas_supported_call_avail {
        for &pas_id in &SM6125_PAS_IDS {
            report.pas_probed_count = report.pas_probed_count.saturating_add(1);
            match scm.pas_supported_raw(pas_id) {
                Ok((status, ret1, ret2)) => {
                    report.last_pas_ret0 = status;
                    report.last_pas_ret1 = ret1;
                    report.last_pas_ret2 = ret2;
                    if status == 0 {
                        if ret1 != 0 {
                            report.pas_supported_count = report.pas_supported_count.saturating_add(1);
                            if pas_id < 32 {
                                report.pas_supported_mask |= 1u32 << pas_id;
                            }
                        }
                    } else if status == 1 {
                        report.errors = report.errors.saturating_add(1);
                        report.last_error = Some(ScmError::Interrupted);
                    } else {
                        report.errors = report.errors.saturating_add(1);
                        report.last_error = Some(ScmError::Failed(status));
                    }
                }
                Err(err) => {
                    report.errors = report.errors.saturating_add(1);
                    report.last_error = Some(err);
                }
            }
        }
    }

    report
}
