//! Qualcomm MDSS / SDE DPU register layer and DRM/KMS-oriented descriptors.
//!
//! Register offsets follow the SM6125/trinket SDE/MDSS DPU block structure.
//! Every address and offset must be verified against `stock_boot/dtb` and IDA 9.5.

use core::ptr::{read_volatile, write_volatile};

use crate::{DisplayMode, PixelFormat};

/// Verified MDP MMIO base (`0x05e00000`, size `0x84208`, SPI 186) from SM6125 / `ginkgo` DTB #8.
/// Companion blocks: vbif `0x05eb_0000`, regdma `0x05ea_c000`, dsi_ctrl0 `0x05e9_4000`,
/// dsi_phy0/pll `0x05e9_4400`, dispcc `0x05f0_0000`.
pub const SM6125_MDSS_BASE_PLACEHOLDER: usize = 0x05E0_0000;
/// Verified SM6125 MDSS VBIF MMIO base address from DTB #8.
pub const SM6125_MDSS_VBIF_BASE: usize = 0x05EB_0000;
/// Verified SM6125 MDSS REGDMA MMIO base address from DTB #8.
pub const SM6125_MDSS_REGDMA_BASE: usize = 0x05EA_C000;
/// Verified SM6125 DSI controller 0 MMIO base address from DTB #8.
pub const SM6125_DSI_CTRL0_BASE: usize = 0x05E9_4000;
/// Verified SM6125 DSI PHY 0 / PLL MMIO base address from DTB #8.
pub const SM6125_DSI_PHY0_BASE: usize = 0x05E9_4400;
/// Verified SM6125 display clock controller (`dispcc`) MMIO base address from DTB #8.
pub const SM6125_DISPCC_BASE: usize = 0x05F0_0000;

// MDSS/MDP relative offsets (TODO(re): verify on SM6125).
/// Provisional offset of the MDSS hardware version register.
pub const MDSS_HW_VERSION: usize = 0x0000;
/// Provisional offset of the MDP top-level register block.
pub const MDP_TOP_OFFSET: usize = 0x1000;
/// Provisional offset of the MDP hardware revision register.
pub const MDP_HW_REVISION: usize = MDP_TOP_OFFSET;
/// Provisional offset of display interface 0 (`INTF_0`).
pub const MDP_INTF_0_OFFSET: usize = 0x6A000;
/// Provisional offset of control path 0 (`CTL_0`).
pub const MDP_CTL_0_OFFSET: usize = 0x12000;
/// Provisional offset of the `CTL_FLUSH` register within a CTL block.
pub const MDP_CTL_FLUSH_OFFSET: usize = 0x0018;
/// Provisional offset of the `CTL_START` register within a CTL block.
pub const MDP_CTL_START_OFFSET: usize = 0x001C;
/// Provisional offset of the `VIG0` source surface pipe (`SSPP_VIG0`).
pub const MDP_SSPP_VIG0_OFFSET: usize = 0x04000;
/// Provisional offset of layer mixer 0 (`LM_0`).
pub const MDP_LM_0_OFFSET: usize = 0x44000;

// CTL flush bits (TODO(re): verify on SM6125).
/// Provisional `CTL_FLUSH` bit for the `VIG0` pipe.
pub const CTL_FLUSH_VIG0: u32 = 1 << 0;
/// Provisional `CTL_FLUSH` bit for layer mixer 0.
pub const CTL_FLUSH_LM0: u32 = 1 << 6;
/// Provisional `CTL_FLUSH` bit for display interface 1.
pub const CTL_FLUSH_INTF1: u32 = 1 << 30;

/// Error returned by [`DisplayController`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SdeError {
    /// Controller hardware has not yet been initialized.
    NotInitialized,
    /// Requested pixel format is not supported by the pipe.
    UnsupportedFormat,
    /// Plane descriptor has zero dimensions or a null framebuffer address.
    InvalidPlane,
    /// Display mode has zero width or height.
    InvalidMode,
    /// Hardware status poll timed out.
    HardwareTimeout,
}

/// Source surface pipe (SSPP) input pixel format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SdePipeFormat {
    /// 32-bit ARGB with alpha channel.
    Argb8888,
    /// 32-bit XRGB without alpha channel.
    Xrgb8888,
    /// 16-bit packed RGB565.
    Rgb565,
    /// Semi-planar 4:2:0 YUV (`NV12`).
    Nv12,
}

impl From<PixelFormat> for SdePipeFormat {
    fn from(fmt: PixelFormat) -> Self {
        match fmt {
            PixelFormat::Argb8888 => Self::Argb8888,
            PixelFormat::Xrgb8888 => Self::Xrgb8888,
            PixelFormat::Rgb565 => Self::Rgb565,
        }
    }
}

/// Plane geometry, backing buffer, and blending descriptor for an SSPP pipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SdePlaneDesc {
    /// Hardware pipe identifier.
    pub pipe_id: u32,
    /// Source crop left offset in pixels.
    pub src_x: u16,
    /// Source crop top offset in pixels.
    pub src_y: u16,
    /// Source crop width in pixels.
    pub src_w: u16,
    /// Source crop height in pixels.
    pub src_h: u16,
    /// Destination rectangle left offset on the layer mixer, in pixels.
    pub dst_x: u16,
    /// Destination rectangle top offset on the layer mixer, in pixels.
    pub dst_y: u16,
    /// Destination rectangle width in pixels.
    pub dst_w: u16,
    /// Destination rectangle height in pixels.
    pub dst_h: u16,
    /// Source framebuffer line stride in bytes.
    pub stride: u32,
    /// Physical base address of the source framebuffer.
    pub fb_phys: u64,
    /// Source pixel format.
    pub format: SdePipeFormat,
    /// Layer stacking order (higher values composite above lower values).
    pub zpos: u8,
}

/// Layer mixer output dimensions descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SdeMixerDesc {
    /// Hardware layer mixer identifier.
    pub lm_id: u32,
    /// Mixer output width in pixels.
    pub out_width: u16,
    /// Mixer output height in pixels.
    pub out_height: u16,
}

/// Control path commit descriptor identifying the CTL block and dirty flush mask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SdeCtlDesc {
    /// Hardware CTL path index.
    pub ctl_id: u32,
    /// Bitmask of blocks to flush (`CTL_FLUSH_*`).
    pub flush_mask: u32,
}

/// Horizontal and vertical porch/sync timing parameters for a DSI display panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DsiPanelTiming {
    /// Active horizontal pixels per line.
    pub hactive: u16,
    /// Horizontal front porch in pixel clocks.
    pub hfp: u16,
    /// Horizontal back porch in pixel clocks.
    pub hbp: u16,
    /// Horizontal sync pulse width in pixel clocks.
    pub hsync: u16,
    /// Active vertical lines per frame.
    pub vactive: u16,
    /// Vertical front porch in lines.
    pub vfp: u16,
    /// Vertical back porch in lines.
    pub vbp: u16,
    /// Vertical sync pulse width in lines.
    pub vsync: u16,
    /// Panel pixel clock frequency in kHz.
    pub clock_khz: u32,
    /// `true` for video-mode panels, `false` for command-mode panels.
    pub video_mode: bool,
}

impl DsiPanelTiming {
    /// Baseline 1080x2340@60Hz timing descriptor for `ginkgo` panel bring-up.
    // TODO(re): verify on SM6125 — extract exact porch/sync/clock from ginkgo panel DT node.
    pub const fn ginkgo_placeholder_60hz() -> Self {
        Self {
            hactive: 1080,
            hfp: 32,
            hbp: 32,
            hsync: 16,
            vactive: 2340,
            vfp: 24,
            vbp: 12,
            vsync: 4,
            clock_khz: 164_000,
            video_mode: true,
        }
    }
}

/// DRM/KMS-oriented display controller trait.
pub trait DisplayController {
    /// Reads and returns the display controller hardware revision register.
    fn probe_hw_revision(&self) -> u32;
    /// Returns the currently configured [`DisplayMode`].
    fn current_mode(&self) -> DisplayMode;
    /// Programs the active scanout display mode.
    fn set_mode(&mut self, mode: DisplayMode) -> Result<(), SdeError>;
    /// Configures a source surface plane for scanout.
    fn configure_plane(&mut self, plane: &SdePlaneDesc) -> Result<(), SdeError>;
    /// Flushes staged configuration changes and triggers a CTL kickoff.
    fn commit(&mut self, ctl: SdeCtlDesc) -> Result<(), SdeError>;
}

/// Qualcomm MDSS / SDE display controller MMIO handle.
pub struct MdssSde {
    base: usize,
    mode: DisplayMode,
    timing: DsiPanelTiming,
}

impl MdssSde {
    /// Creates an MDSS/SDE controller handle for the mapped aperture at `base`.
    ///
    /// # Safety
    ///
    /// - `base` must point to a valid, mapped MDSS/SDE MMIO region with appropriate device-memory
    ///   attributes for the entire lifetime of the returned `MdssSde`.
    /// - Accesses through `base` at any register offset used with this handle must stay within
    ///   the mapped aperture and satisfy 4-byte alignment.
    /// - No other handle or unsynchronized context may concurrently perform conflicting MMIO
    ///   writes to the same registers.
    pub const unsafe fn new(base: usize, mode: DisplayMode, timing: DsiPanelTiming) -> Self {
        Self { base, mode, timing }
    }

    /// Creates a handle using the SM6125 MDP base address and placeholder 1080x2340@60Hz timing.
    ///
    /// # Safety
    ///
    /// - [`SM6125_MDSS_BASE_PLACEHOLDER`] must be mapped as valid device MMIO for the lifetime
    ///   of the returned `MdssSde`.
    /// - Register offsets accessed via this handle must stay within the mapped MDSS aperture and
    ///   satisfy 4-byte alignment.
    /// - No other handle or unsynchronized context may concurrently perform conflicting MMIO
    ///   writes to the same registers.
    pub const unsafe fn sm6125_placeholder() -> Self {
        Self {
            base: SM6125_MDSS_BASE_PLACEHOLDER,
            mode: DisplayMode {
                width: 1080,
                height: 2340,
                refresh_hz: 60,
                format: PixelFormat::Xrgb8888,
            },
            timing: DsiPanelTiming::ginkgo_placeholder_60hz(),
        }
    }

    /// Returns the configured DSI panel timing descriptor.
    pub const fn timing(&self) -> DsiPanelTiming {
        self.timing
    }

    /// Performs a 32-bit volatile MMIO read at `self.base + offset`.
    ///
    /// `self.base` is assumed valid and mapped per the constructor's `# Safety` contract.
    /// Callers must still ensure `self.base + offset` does not overflow or leave the MDSS
    /// aperture and that the resulting address is 4-byte aligned.
    #[inline]
    pub fn read_reg(&self, offset: usize) -> u32 {
        // SAFETY: Constructor `# Safety` guarantees `self.base` is mapped as valid MMIO.
        // Callers must still ensure `self.base + offset` stays in-bounds, does not overflow,
        // and is 4-byte aligned (not checked at runtime or enforced on `read_reg`).
        unsafe { read_volatile((self.base + offset) as *const u32) }
    }

    /// Performs a 32-bit volatile MMIO write at `self.base + offset`.
    ///
    /// `self.base` is assumed valid and mapped per the constructor's `# Safety` contract.
    /// Callers must still ensure `self.base + offset` does not overflow or leave the MDSS
    /// aperture, that the resulting address is 4-byte aligned, and that concurrent writes
    /// through `&self` are synchronized externally.
    #[inline]
    pub fn write_reg(&self, offset: usize, val: u32) {
        // SAFETY: Constructor `# Safety` guarantees `self.base` is mapped as valid MMIO.
        // Callers must still ensure `self.base + offset` stays in-bounds, does not overflow,
        // is 4-byte aligned, and is synchronized across concurrent `&self` calls.
        unsafe { write_volatile((self.base + offset) as *mut u32, val) }
    }

    /// Reads the MDSS hardware version register at [`MDSS_HW_VERSION`].
    pub fn mdss_hw_version(&self) -> u32 {
        self.read_reg(MDSS_HW_VERSION)
    }

    /// Returns the provisional byte offset of control path `ctl_id`.
    pub fn ctl_offset(ctl_id: u32) -> usize {
        // TODO(re): verify on SM6125 — confirm per-CTL register stride (typically 0x1000).
        MDP_CTL_0_OFFSET + (ctl_id as usize) * 0x1000
    }
}

impl DisplayController for MdssSde {
    fn probe_hw_revision(&self) -> u32 {
        self.read_reg(MDP_HW_REVISION)
    }

    fn current_mode(&self) -> DisplayMode {
        self.mode
    }

    fn set_mode(&mut self, mode: DisplayMode) -> Result<(), SdeError> {
        if mode.width == 0 || mode.height == 0 {
            return Err(SdeError::InvalidMode);
        }
        // TODO(re): verify on SM6125 — program DSI PHY/PLL, INTF timing, and LM size.
        self.mode = mode;
        Ok(())
    }

    fn configure_plane(&mut self, plane: &SdePlaneDesc) -> Result<(), SdeError> {
        if plane.src_w == 0 || plane.src_h == 0 || plane.fb_phys == 0 {
            return Err(SdeError::InvalidPlane);
        }
        // TODO(re): verify on SM6125 — write SSPP SRC_SIZE, OUT_SIZE, SRC0_ADDR, SRC_YSTRIDE,
        // and SRC_FORMAT registers in MDP_SSPP_VIG0_OFFSET / DMA pipe aperture.
        let _ = (MDP_SSPP_VIG0_OFFSET, MDP_LM_0_OFFSET, plane);
        Ok(())
    }

    fn commit(&mut self, ctl: SdeCtlDesc) -> Result<(), SdeError> {
        let off = Self::ctl_offset(ctl.ctl_id);
        self.write_reg(off + MDP_CTL_FLUSH_OFFSET, ctl.flush_mask);
        // Trigger command-mode/video-mode CTL kickoff (TODO(re): verify on SM6125).
        self.write_reg(off + MDP_CTL_START_OFFSET, 1);
        Ok(())
    }
}
