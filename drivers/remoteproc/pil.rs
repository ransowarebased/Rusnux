//! Qualcomm Subsystem Peripheral Image Loader (PIL) lifecycle state machine.

/// Base physical address of the modem reserved-memory region (`modem_region@4b000000`).
pub const MODEM_REGION_BASE: u64 = 0x4b00_0000;
/// Base physical address of the video (Venus) PIL reserved-memory region (`pil_video_region@52e00000`).
pub const PIL_VIDEO_REGION_BASE: u64 = 0x52e0_0000;
/// Base physical address of the WLAN MSA reserved-memory region (`wlan_msa_region@53300000`).
pub const WLAN_MSA_REGION_BASE: u64 = 0x5330_0000;
/// Base physical address of the CDSP reserved-memory region (`cdsp_regions@53500000`).
pub const CDSP_REGION_BASE: u64 = 0x5350_0000;
/// Base physical address of the ADSP PIL reserved-memory region (`pil_adsp_region@55300000`).
pub const PIL_ADSP_REGION_BASE: u64 = 0x5530_0000;

/// Identifier for a Qualcomm peripheral subsystem managed by PIL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubsystemId {
    /// Cellular modem subsystem (`modem`).
    Modem,
    /// Audio DSP subsystem (`adsp`).
    Adsp,
    /// Compute DSP subsystem (`cdsp`).
    Cdsp,
    /// Video codec subsystem (`venus`).
    Venus,
    /// GPU microcode/zap shader loader (`a610_zap`).
    GpuZap,
    /// IP Accelerator firmware subsystem (`ipa_fws`).
    IpaFws,
    /// Wireless LAN subsystem (`wlanmdsp`).
    Wlan,
    /// Sensor Low-Power Island / SDSP subsystem (`slpi`).
    Slpi,
}

impl SubsystemId {
    /// Returns the canonical firmware/subsystem name string.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Modem => "modem",
            Self::Adsp => "adsp",
            Self::Cdsp => "cdsp",
            Self::Venus => "venus",
            Self::GpuZap => "a610_zap",
            Self::IpaFws => "ipa_fws",
            Self::Wlan => "wlan",
            Self::Slpi => "slpi",
        }
    }
}

/// Static descriptor for a single PIL-managed peripheral subsystem.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubsystemDesc {
    /// Logical identifier of the subsystem.
    pub id: SubsystemId,
    /// Firmware filename prefix (e.g. `"adsp"`, `"modem"`).
    pub firmware_prefix: &'static str,
    /// Qualcomm SCM PAS peripheral ID (from SoC profile / DTB `qcom,pas-id`).
    pub pas_id: u32,
    /// Fixed reserved-memory base physical address, if statically assigned.
    pub region_base: Option<u64>,
    /// Size of the reserved-memory region in bytes, if known.
    pub region_size: Option<u64>,
}

/// Typed SoC PIL profile (multi-OEM rule).
#[derive(Clone, Copy, Debug)]
pub struct PilSocProfile {
    /// Compatible/profile name identifying the SoC PIL configuration.
    pub name: &'static str,
    /// Table of peripheral subsystem descriptors for this SoC.
    pub subsystems: &'static [SubsystemDesc],
}

impl PilSocProfile {
    /// Verified DTB #8 PAS IDs & reserved regions for SM6125 (`trinket`/`ginkgo`).
    pub const fn sm6125() -> Self {
        Self {
            name: "qcom,trinket-pil",
            subsystems: SM6125_SUBSYSTEMS,
        }
    }

    /// Looks up the descriptor matching `id` in this SoC profile.
    pub fn find(&self, id: SubsystemId) -> Option<&SubsystemDesc> {
        self.subsystems.iter().find(|s| s.id == id)
    }
}

/// Verified DTB #8 PAS IDs (`adsp=1`, `modem=4`, `venus=9`, `a610_zap=13`, `ipa_fws=15`, `cdsp=18`).
pub const SM6125_SUBSYSTEMS: &[SubsystemDesc] = &[
    SubsystemDesc {
        id: SubsystemId::Adsp,
        firmware_prefix: "adsp",
        pas_id: 1,
        region_base: Some(PIL_ADSP_REGION_BASE),
        region_size: Some(0x0220_0000), // Verified DTB #8: `pil_adsp_region`
    },
    SubsystemDesc {
        id: SubsystemId::Modem,
        firmware_prefix: "modem",
        pas_id: 4,
        region_base: Some(MODEM_REGION_BASE),
        region_size: Some(0x07e0_0000), // Verified DTB #8: `modem_region`
    },
    SubsystemDesc {
        id: SubsystemId::Venus,
        firmware_prefix: "venus",
        pas_id: 9,
        region_base: Some(PIL_VIDEO_REGION_BASE),
        region_size: Some(0x0050_0000), // Verified DTB #8: `pil_video_region`
    },
    SubsystemDesc {
        id: SubsystemId::GpuZap,
        firmware_prefix: "a610_zap",
        pas_id: 13,
        region_base: Some(0x5751_5000), // Verified DTB #8: `gpu_region`
        region_size: Some(0x0000_2000),
    },
    SubsystemDesc {
        id: SubsystemId::IpaFws,
        firmware_prefix: "ipa_fws",
        pas_id: 15,
        region_base: Some(0x5750_0000), // Verified DTB #8: `ips_fw_region`
        region_size: Some(0x0001_0000),
    },
    SubsystemDesc {
        id: SubsystemId::Cdsp,
        firmware_prefix: "cdsp",
        pas_id: 18,
        region_base: Some(CDSP_REGION_BASE),
        region_size: Some(0x01e0_0000), // Verified DTB #8: `cdsp_regions`
    },
    SubsystemDesc {
        id: SubsystemId::Wlan,
        firmware_prefix: "wlanmdsp",
        pas_id: 0, // TODO(re): confirm whether WLAN uses PAS or icnss MSA loader on SM6125
        region_base: Some(WLAN_MSA_REGION_BASE),
        region_size: Some(0x0020_0000), // Verified DTB #8: `wlan_msa_region`
    },
    SubsystemDesc {
        id: SubsystemId::Slpi,
        firmware_prefix: "slpi",
        pas_id: 12, // TODO(re): confirm SLPI/SDSP PAS ID on SM6125
        region_base: None, // Dynamic pool `sdsp_region` (0x400000) in DTB #8
        region_size: Some(0x0040_0000),
    },
];

/// Runtime lifecycle state of a PIL-managed peripheral subsystem.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PilState {
    /// Subsystem is held in reset or shut down.
    Reset,
    /// Firmware image segments are being loaded into reserved memory.
    Loading,
    /// TrustZone PAS authentication is in progress.
    Authenticating,
    /// Subsystem has been authenticated, released from reset, and is running.
    Running,
    /// Subsystem reported a crash or watchdog timeout.
    Crashed,
}

/// Errors returned by invalid [`SubsystemPil`] state transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PilError {
    /// Requested lifecycle transition is not valid from the current state.
    InvalidTransition {
        /// Current subsystem state when the transition was attempted.
        from: PilState,
        /// Target state that was rejected.
        to: PilState,
    },
}

/// Lifecycle state machine for one PIL-managed subsystem.
pub struct SubsystemPil {
    desc: SubsystemDesc,
    state: PilState,
    restart_count: u32,
}

impl SubsystemPil {
    /// Creates a new subsystem controller in [`PilState::Reset`] for `desc`.
    pub const fn new(desc: SubsystemDesc) -> Self {
        Self {
            desc,
            state: PilState::Reset,
            restart_count: 0,
        }
    }

    /// Returns the static descriptor for this subsystem.
    pub const fn desc(&self) -> SubsystemDesc {
        self.desc
    }

    /// Returns the current lifecycle state.
    pub const fn state(&self) -> PilState {
        self.state
    }

    /// Returns the cumulative number of recorded subsystem crashes.
    pub const fn restart_count(&self) -> u32 {
        self.restart_count
    }

    /// Transitions from [`PilState::Reset`] or [`PilState::Crashed`] to [`PilState::Loading`].
    pub fn begin_load(&mut self) -> Result<(), PilError> {
        match self.state {
            PilState::Reset | PilState::Crashed => {
                self.state = PilState::Loading;
                Ok(())
            }
            other => Err(PilError::InvalidTransition {
                from: other,
                to: PilState::Loading,
            }),
        }
    }

    /// Transitions from [`PilState::Loading`] to [`PilState::Authenticating`].
    pub fn begin_auth(&mut self) -> Result<(), PilError> {
        if self.state != PilState::Loading {
            return Err(PilError::InvalidTransition {
                from: self.state,
                to: PilState::Authenticating,
            });
        }
        self.state = PilState::Authenticating;
        Ok(())
    }

    /// Transitions from [`PilState::Authenticating`] to [`PilState::Running`].
    pub fn mark_running(&mut self) -> Result<(), PilError> {
        if self.state != PilState::Authenticating {
            return Err(PilError::InvalidTransition {
                from: self.state,
                to: PilState::Running,
            });
        }
        self.state = PilState::Running;
        Ok(())
    }

    /// Marks the subsystem as [`PilState::Crashed`] and saturating-increments the restart counter.
    pub fn mark_crashed(&mut self) {
        self.state = PilState::Crashed;
        self.restart_count = self.restart_count.saturating_add(1);
    }

    /// Transitions the subsystem back to [`PilState::Reset`].
    pub fn shutdown(&mut self) {
        self.state = PilState::Reset;
    }
}
