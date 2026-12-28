//! SM6125 Global Clock Controller (GCC) traits and descriptor table skeleton.

use core::ptr::{read_volatile, write_volatile};

use crate::BusError;

/// Verified GCC MMIO base from SM6125 / `ginkgo` stock DTB index 8 (`gcc@0x01400000`).
pub const SM6125_GCC_BASE_PLACEHOLDER: usize = 0x0140_0000;

/// Descriptor for a single GCC branch clock and optional root clock generator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockDesc {
    /// Driver-assigned numeric clock identifier used with [`ClockController`].
    pub id: u32,
    /// Human-readable clock name matching the stock clock table.
    pub name: &'static str,
    /// Offset of branch clock control register (CBCR) relative to GCC base.
    pub cbcr_offset: usize,
    /// Optional root clock generator (RCG2) CMD_RCGR register offset relative to GCC base.
    pub rcgr_offset: Option<usize>,
    /// Nominal default clock rate in hertz.
    pub default_rate_hz: u64,
}

/// Descriptor for a GCC block reset control register (BCR).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResetDesc {
    /// Driver-assigned numeric reset identifier.
    pub id: u32,
    /// Human-readable reset line name.
    pub name: &'static str,
    /// Offset of BCR register relative to GCC base.
    pub bcr_offset: usize,
}

/// Typed SoC clock table profile (keeps `GccSm6125` generic across SoC revisions).
#[derive(Debug, Clone, Copy)]
pub struct ClockTableProfile {
    /// Profile identifier string.
    pub name: &'static str,
    /// Device-tree `compatible` string for this clock controller.
    pub compatible: &'static str,
    /// Static table of clock descriptors owned by this profile.
    pub clocks: &'static [ClockDesc],
}

/// Verified SM6125 / `trinket` GCC CBCR/RCGR offsets extracted from
/// `work/stock_boot/Image` (`Documentation/re-ida-findings.md`).
pub const SM6125_CLOCKS: [ClockDesc; 24] = [
    ClockDesc {
        id: 1,
        name: "gcc_sdcc1_apps_clk",
        cbcr_offset: 0x38004,
        rcgr_offset: Some(0x38028),
        default_rate_hz: 192_000_000,
    },
    ClockDesc {
        id: 2,
        name: "gcc_sdcc1_ahb_clk",
        cbcr_offset: 0x38008,
        rcgr_offset: None,
        default_rate_hz: 100_000_000,
    },
    ClockDesc {
        id: 3,
        name: "gcc_sdcc1_ice_core_clk",
        cbcr_offset: 0x3800C,
        rcgr_offset: None,
        default_rate_hz: 192_000_000,
    },
    ClockDesc {
        id: 4,
        name: "gcc_sdcc2_apps_clk",
        cbcr_offset: 0x1E004,
        rcgr_offset: None,
        default_rate_hz: 50_000_000,
    },
    ClockDesc {
        id: 5,
        name: "gcc_sdcc2_ahb_clk",
        cbcr_offset: 0x1E008,
        rcgr_offset: None,
        default_rate_hz: 100_000_000,
    },
    ClockDesc {
        id: 6,
        name: "gcc_qupv3_wrap0_m_ahb_clk",
        cbcr_offset: 0x1F004,
        rcgr_offset: None,
        default_rate_hz: 100_000_000,
    },
    ClockDesc {
        id: 7,
        name: "gcc_qupv3_wrap0_s_ahb_clk",
        cbcr_offset: 0x1F008,
        rcgr_offset: None,
        default_rate_hz: 100_000_000,
    },
    ClockDesc {
        id: 8,
        name: "gcc_qupv3_wrap0_core_clk",
        cbcr_offset: 0x1F00C,
        rcgr_offset: None,
        default_rate_hz: 100_000_000,
    },
    ClockDesc {
        id: 9,
        name: "gcc_qupv3_wrap0_core_2x_clk",
        cbcr_offset: 0x1F014,
        rcgr_offset: None,
        default_rate_hz: 200_000_000,
    },
    ClockDesc {
        id: 10,
        name: "gcc_qupv3_wrap0_s0_clk",
        cbcr_offset: 0x1F144,
        rcgr_offset: None,
        default_rate_hz: 7_372_800,
    },
    ClockDesc {
        id: 11,
        name: "gcc_qupv3_wrap0_s1_clk",
        cbcr_offset: 0x1F274,
        rcgr_offset: None,
        default_rate_hz: 19_200_000,
    },
    ClockDesc {
        id: 12,
        name: "gcc_qupv3_wrap0_s2_clk",
        cbcr_offset: 0x1F3A4,
        rcgr_offset: None,
        default_rate_hz: 19_200_000,
    },
    ClockDesc {
        id: 13,
        name: "gcc_qupv3_wrap0_s3_clk",
        cbcr_offset: 0x1F4D4,
        rcgr_offset: None,
        default_rate_hz: 19_200_000,
    },
    ClockDesc {
        id: 14,
        name: "gcc_qupv3_wrap0_s4_clk",
        cbcr_offset: 0x1F604,
        rcgr_offset: Some(0x1F608),
        default_rate_hz: 7_372_800,
    },
    ClockDesc {
        id: 15,
        name: "gcc_qupv3_wrap0_s5_clk",
        cbcr_offset: 0x1F734,
        rcgr_offset: None,
        default_rate_hz: 19_200_000,
    },
    ClockDesc {
        id: 16,
        name: "gcc_qupv3_wrap1_core_clk",
        cbcr_offset: 0x3900C,
        rcgr_offset: None,
        default_rate_hz: 100_000_000,
    },
    ClockDesc {
        id: 17,
        name: "gcc_qupv3_wrap1_s0_clk",
        cbcr_offset: 0x39144,
        rcgr_offset: None,
        default_rate_hz: 19_200_000,
    },
    ClockDesc {
        id: 18,
        name: "gcc_qupv3_wrap1_s4_clk",
        cbcr_offset: 0x39604,
        rcgr_offset: None,
        default_rate_hz: 19_200_000,
    },
    ClockDesc {
        id: 19,
        name: "gcc_usb30_prim_master_clk",
        cbcr_offset: 0x1A010,
        rcgr_offset: Some(0x1A01C),
        default_rate_hz: 200_000_000,
    },
    ClockDesc {
        id: 20,
        name: "gcc_usb30_prim_mock_utmi_clk",
        cbcr_offset: 0x1A018,
        rcgr_offset: None,
        default_rate_hz: 19_200_000,
    },
    ClockDesc {
        id: 21,
        name: "gcc_disp_ahb_clk",
        cbcr_offset: 0x1700C,
        rcgr_offset: None,
        default_rate_hz: 19_200_000,
    },
    ClockDesc {
        id: 22,
        name: "gcc_disp_hf_axi_clk",
        cbcr_offset: 0x17020,
        rcgr_offset: None,
        default_rate_hz: 19_200_000,
    },
    ClockDesc {
        id: 23,
        name: "gcc_gpu_cfg_ahb_clk",
        cbcr_offset: 0x36004,
        rcgr_offset: None,
        default_rate_hz: 19_200_000,
    },
    ClockDesc {
        id: 24,
        name: "gcc_gpu_memnoc_gfx_clk",
        cbcr_offset: 0x3600C,
        rcgr_offset: None,
        default_rate_hz: 19_200_000,
    },
];

/// Returns the SM6125 / `trinket` GCC clock table profile.
pub const fn trinket_gcc_profile() -> ClockTableProfile {
    ClockTableProfile {
        name: "gcc-trinket",
        compatible: "qcom,gcc-trinket",
        clocks: &SM6125_CLOCKS,
    }
}

/// Generic interface for enabling, querying, and configuring SoC clocks.
pub trait ClockController {
    /// Enables the branch clock identified by `id`.
    fn enable_clock(&mut self, id: u32) -> Result<(), BusError>;
    /// Disables the branch clock identified by `id`.
    fn disable_clock(&mut self, id: u32) -> Result<(), BusError>;
    /// Returns whether the clock identified by `id` is currently running.
    fn is_enabled(&self, id: u32) -> Result<bool, BusError>;
    /// Returns the rate in hertz for the clock identified by `id`.
    fn get_rate_hz(&self, id: u32) -> Result<u64, BusError>;
    /// Configures the rate in hertz for the clock identified by `id`.
    fn set_rate_hz(&mut self, id: u32, rate_hz: u64) -> Result<(), BusError>;
}

/// Generic interface for asserting and deasserting peripheral reset lines.
pub trait ResetController {
    /// Asserts the reset line described by `desc`.
    fn assert_reset(&mut self, desc: &ResetDesc) -> Result<(), BusError>;
    /// Deasserts the reset line described by `desc`.
    fn deassert_reset(&mut self, desc: &ResetDesc) -> Result<(), BusError>;
}

/// Qualcomm SM6125 Global Clock Controller (GCC) MMIO driver.
///
/// Callers must construct this type only with a properly mapped, 4-byte-aligned
/// GCC MMIO base address and clock/reset descriptor offsets within that window.
pub struct GccSm6125 {
    base: usize,
    clocks: &'static [ClockDesc],
}

impl GccSm6125 {
    /// Creates a GCC driver bound to `base` and the given clock descriptor table.
    ///
    /// # Safety
    ///
    /// The caller must ensure that:
    /// - `base` is the base address of a valid, mapped, 4-byte-aligned GCC MMIO region.
    /// - Every non-zero `cbcr_offset` in `clocks` (and any `bcr_offset` later passed to
    ///   [`ResetController`]) falls within that mapped MMIO region and refers to a valid
    ///   register.
    /// - Accesses to those registers through this instance are exclusively controlled or
    ///   externally synchronized (no aliasing concurrent writes).
    pub const unsafe fn new(base: usize, clocks: &'static [ClockDesc]) -> Self {
        Self { base, clocks }
    }

    /// Creates a driver using the verified SM6125 GCC base address and clock table.
    ///
    /// # Safety
    ///
    /// The caller must ensure that [`SM6125_GCC_BASE_PLACEHOLDER`] is mapped as writable
    /// device MMIO covering every offset in [`SM6125_CLOCKS`] (and any reset descriptor
    /// later used with this instance), and that access is exclusive or externally
    /// synchronized.
    pub const unsafe fn sm6125_placeholder() -> Self {
        // SAFETY: Propagated by the caller of `sm6125_placeholder`.
        unsafe { Self::from_profile(SM6125_GCC_BASE_PLACEHOLDER, trinket_gcc_profile()) }
    }

    /// Creates a GCC driver bound to `base` using the descriptors from `profile`.
    ///
    /// # Safety
    ///
    /// The caller must satisfy all safety requirements of [`Self::new`] for `base` and
    /// `profile.clocks`.
    pub const unsafe fn from_profile(base: usize, profile: ClockTableProfile) -> Self {
        // SAFETY: Propagated by the caller of `from_profile`.
        unsafe { Self::new(base, profile.clocks) }
    }

    /// Look up a clock descriptor by name across this controller's table.
    pub fn find_clock_by_name(&self, name: &str) -> Option<&ClockDesc> {
        self.clocks.iter().find(|c| c.name == name)
    }

    fn find_clock(&self, id: u32) -> Option<&ClockDesc> {
        self.clocks.iter().find(|c| c.id == id)
    }

    #[inline]
    fn read32(&self, off: usize) -> u32 {
        // SAFETY: Caller must ensure `self.base + off` is a valid, mapped,
        // 4-byte-aligned GCC MMIO register address. This API does not verify
        // mapping, alignment, bounds, or concurrent access synchronization.
        unsafe { read_volatile((self.base + off) as *const u32) }
    }

    #[inline]
    fn write32(&self, off: usize, val: u32) {
        // SAFETY: Caller must ensure `self.base + off` is a valid, mapped,
        // 4-byte-aligned writable GCC MMIO register address. This API does not
        // verify mapping, alignment, bounds, or concurrent access synchronization.
        unsafe { write_volatile((self.base + off) as *mut u32, val) }
    }
}

impl ClockController for GccSm6125 {
    fn enable_clock(&mut self, id: u32) -> Result<(), BusError> {
        let clk = self.find_clock(id).ok_or(BusError::NotFound)?;
        if clk.cbcr_offset == 0 {
            return Err(BusError::Unsupported);
        }
        let val = self.read32(clk.cbcr_offset);
        self.write32(clk.cbcr_offset, val | 1);
        Ok(())
    }

    fn disable_clock(&mut self, id: u32) -> Result<(), BusError> {
        let clk = self.find_clock(id).ok_or(BusError::NotFound)?;
        if clk.cbcr_offset == 0 {
            return Err(BusError::Unsupported);
        }
        let val = self.read32(clk.cbcr_offset);
        self.write32(clk.cbcr_offset, val & !1);
        Ok(())
    }

    fn is_enabled(&self, id: u32) -> Result<bool, BusError> {
        let clk = self.find_clock(id).ok_or(BusError::NotFound)?;
        if clk.cbcr_offset == 0 {
            return Err(BusError::Unsupported);
        }
        // CBCR bit 31 = CLK_OFF (0 means running).
        Ok((self.read32(clk.cbcr_offset) & (1 << 31)) == 0)
    }

    fn get_rate_hz(&self, id: u32) -> Result<u64, BusError> {
        let clk = self.find_clock(id).ok_or(BusError::NotFound)?;
        Ok(clk.default_rate_hz)
    }

    fn set_rate_hz(&mut self, id: u32, _rate_hz: u64) -> Result<(), BusError> {
        let _clk = self.find_clock(id).ok_or(BusError::NotFound)?;
        // TODO(re): verify on SM6125 — implement RCG2 M/N/D divider programming.
        Err(BusError::Unsupported)
    }
}

impl ResetController for GccSm6125 {
    fn assert_reset(&mut self, desc: &ResetDesc) -> Result<(), BusError> {
        if desc.bcr_offset == 0 {
            return Err(BusError::Unsupported);
        }
        let val = self.read32(desc.bcr_offset);
        self.write32(desc.bcr_offset, val | 1);
        Ok(())
    }

    fn deassert_reset(&mut self, desc: &ResetDesc) -> Result<(), BusError> {
        if desc.bcr_offset == 0 {
            return Err(BusError::Unsupported);
        }
        let val = self.read32(desc.bcr_offset);
        self.write32(desc.bcr_offset, val & !1);
        Ok(())
    }
}
