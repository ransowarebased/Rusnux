//! SM6125 Global Clock Controller (GCC) traits, descriptor table, and DT-probed helpers.

use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use rusnux_arch_aarch64::{barrier, io, timer};
use rusnux_drv_bus::{
    BusError, ClockController, ClockDesc, ClockTableProfile, ResetController, ResetDesc,
};
use rusnux_kernel_core::fdt::address::Device;

use crate::platform::{checked_mmio, node_phandle, InitcallLevel, PlatformDriver, ProbeContext};

/// Offset of `gcc_qusb2phy_prim_bcr` relative to the GCC base address.
pub const GCC_QUSB2PHY_PRIM_BCR_OFFSET: usize = 0x1C000;

const GCC_CBCR_CLK_ENABLE: u32 = 1 << 0;
const GCC_USB30_PRIM_GDSC_OFFSET: usize = 0x1A004;
const GDSC_SW_COLLAPSE: u32 = 1 << 0;
const GDSC_PWR_ON: u32 = 1 << 31;

const GCC_SDCC1_CBCR_OFFSETS: &[usize] = &[
    0x38004, // gcc_sdcc1_apps_clk
    0x38008, // gcc_sdcc1_ahb_clk
    0x3800C, // gcc_sdcc1_ice_core_clk
];

const GCC_USB30_CBCR_OFFSETS: &[usize] = &[
    0x1A010, // gcc_usb30_prim_master_clk
    0x1A014, // gcc_usb30_prim_sleep_clk
    0x1A018, // gcc_usb30_prim_mock_utmi_clk
    0x1A054, // gcc_usb3_prim_phy_com_aux_clk
    0x1A080, // gcc_sys_noc_usb3_prim_axi_clk
    0x1A084, // gcc_cfg_noc_usb3_prim_axi_clk
    0x1D008, // gcc_ahb2phy_usb_clk
];

static GCC_BASE: AtomicUsize = AtomicUsize::new(0);
static GCC_PHANDLE: AtomicU32 = AtomicU32::new(0);

/// Probes `qcom,gcc-trinket` or `qcom,gcc-sm6125` and records the mapped base and phandle.
///
/// Performs no MMIO accesses during probe.
pub fn dt_probe(dev: Device<'_, '_>, _ctx: &ProbeContext) -> Result<(), i32> {
    let range = dev.reg(0).and_then(|r| checked_mmio(r, 0x38010)).ok_or(-19)?;
    GCC_BASE.store(range.base as usize, Ordering::Release);
    if dev.node.u32_prop("#clock-cells") == Some(1) {
        if let Some(ph) = node_phandle(dev.node) {
            GCC_PHANDLE.store(ph, Ordering::Release);
        }
    }
    Ok(())
}

/// Platform driver descriptor for the SM6125 Global Clock Controller.
pub static PLATFORM_DRIVER: PlatformDriver = PlatformDriver {
    name: "gcc-sm6125",
    of_match_table: &["qcom,gcc-trinket", "qcom,gcc-sm6125"],
    level: InitcallLevel::Core,
    probe: dt_probe,
};

/// Returns the DT-probed GCC MMIO base address, if bound.
pub fn base() -> Option<usize> {
    let addr = GCC_BASE.load(Ordering::Acquire);
    (addr != 0).then_some(addr)
}

/// Returns the DT phandle of the bound GCC clock provider, if it declared `#clock-cells = <1>`.
pub fn phandle() -> Option<u32> {
    let ph = GCC_PHANDLE.load(Ordering::Acquire);
    (ph != 0).then_some(ph)
}

/// Returns the MMIO address of `gcc_qusb2phy_prim_bcr`, if GCC is bound.
pub fn qusb2_phy_bcr_addr() -> Option<usize> {
    base().map(|b| b + GCC_QUSB2PHY_PRIM_BCR_OFFSET)
}

/// Powers on `usb30_prim_gdsc` on the bound GCC instance.
pub fn enable_usb30_gdsc() -> bool {
    let Some(gcc) = base() else {
        return false;
    };
    let addr = gcc + GCC_USB30_PRIM_GDSC_OFFSET;
    // SAFETY: `dt_probe` verified the GCC MMIO window covers `0x38010` bytes,
    // which includes `GCC_USB30_PRIM_GDSC_OFFSET` (`0x1A004`).
    let val = unsafe { io::mmio_read32(addr) };
    if val == 0xFFFF_FFFF {
        return false;
    }
    if (val & GDSC_SW_COLLAPSE) != 0 {
        // SAFETY: Clearing `GDSC_SW_COLLAPSE` requests power-on of `usb30_prim_gdsc`.
        unsafe { io::mmio_write32(addr, val & !GDSC_SW_COLLAPSE) };
        barrier::dsb_sy();
    }
    for _ in 0..500 {
        // SAFETY: Polling `GDSC_PWR_ON` on the same validated GCC register.
        let cur = unsafe { io::mmio_read32(addr) };
        if (cur & GDSC_PWR_ON) != 0 {
            return true;
        }
        timer::delay_us(10);
    }
    false
}

/// Enables SM6125 USB30 primary branch clocks on the bound GCC instance.
pub fn enable_usb30_clocks() {
    let Some(gcc) = base() else {
        return;
    };
    for &off in GCC_USB30_CBCR_OFFSETS {
        let addr = gcc + off;
        // SAFETY: Each offset in `GCC_USB30_CBCR_OFFSETS` is a verified 32-bit
        // aligned SM6125 GCC CBCR register within the validated GCC window.
        let val = unsafe { io::mmio_read32(addr) };
        if (val & GCC_CBCR_CLK_ENABLE) == 0 {
            // SAFETY: Setting bit 0 enables the corresponding USB30 branch clock.
            unsafe { io::mmio_write32(addr, val | GCC_CBCR_CLK_ENABLE) };
        }
    }
    barrier::dsb_sy();
    timer::delay_us(200);
}

/// Enables SM6125 `sdcc1` eMMC branch clocks (`apps`, `ahb`, `ice_core`) on the bound GCC.
pub fn enable_sdcc1_clocks() {
    let Some(gcc) = base() else {
        return;
    };
    for &off in GCC_SDCC1_CBCR_OFFSETS {
        let addr = gcc + off;
        // SAFETY: Each offset in `GCC_SDCC1_CBCR_OFFSETS` is a verified 32-bit
        // aligned SM6125 GCC CBCR register within the validated GCC window.
        let val = unsafe { io::mmio_read32(addr) };
        if val == 0xFFFF_FFFF {
            continue;
        }
        if (val & GCC_CBCR_CLK_ENABLE) == 0 {
            // SAFETY: Setting bit 0 enables the corresponding `sdcc1` branch clock.
            unsafe { io::mmio_write32(addr, val | GCC_CBCR_CLK_ENABLE) };
        }
    }
    barrier::dsb_sy();
    timer::delay_us(100);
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
