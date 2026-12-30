//! Qualcomm SDE/DPU scanout driver for a display the bootloader already lit.
//!
//! The driver takes over the running pipeline (continuous splash): it finds the
//! active CTL, interface and source pipe, reads the mode from the timing
//! engine, flips the scanout address at vsync and counts vblanks. It does not
//! reprogram PLL, PHY, timing engine or mixers.
//!
//! Block base offsets come from the `qcom,sde-kms` device-tree node and are
//! relative to `mdp_phys`. Register offsets *inside* a block follow the public
//! DPU layout. TODO(re): confirm the in-block offsets on SM6125 hardware.

use crate::regio::RegisterIo;

/// Largest number of instances of one block type accepted from the catalog.
pub const MAX_BLOCKS: usize = 8;

// MDP top block, relative to `DpuCatalog::top`.
const TOP_INTR_EN: usize = 0x010;
const TOP_INTR_STATUS: usize = 0x014;
const TOP_INTR_CLEAR: usize = 0x018;

// CTL block.
const CTL_TOP: usize = 0x014;
const CTL_FLUSH: usize = 0x018;
const CTL_START: usize = 0x01C;
const CTL_FLUSH_CTL: u32 = 1 << 17;

// SSPP (source pipe) block.
const SSPP_SRC_SIZE: usize = 0x00;
const SSPP_SRC0_ADDR: usize = 0x14;
const SSPP_SRC_YSTRIDE0: usize = 0x24;
const SSPP_SRC_FORMAT: usize = 0x30;

// INTF timing engine.
const INTF_TIMING_ENGINE_EN: usize = 0x000;
const INTF_HSYNC_CTL: usize = 0x008;
const INTF_VSYNC_PERIOD_F0: usize = 0x00C;
const INTF_DISPLAY_V_START_F0: usize = 0x01C;
const INTF_DISPLAY_V_END_F0: usize = 0x024;
const INTF_DISPLAY_HCTL: usize = 0x03C;

/// Error returned by [`Scanout`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SdeError {
    /// No enabled DSI timing engine: the bootloader left the display dark.
    NoActiveInterface,
    /// No CTL path drives the active interface.
    NoActiveCtl,
    /// No source pipe is staged on any layer mixer of the active CTL.
    NoActivePipe,
    /// The timing engine or pipe holds values that do not form a mode.
    InvalidMode,
    /// The framebuffer address is zero, misaligned or above 4 GiB.
    InvalidAddress,
    /// The previous flip has not been latched yet.
    FlipPending,
    /// Vsync did not arrive in time.
    Timeout,
}

/// Offsets of the instances of one hardware block type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BlockList {
    offs: [u32; MAX_BLOCKS],
    len: usize,
}

impl BlockList {
    /// Collects up to [`MAX_BLOCKS`] offsets.
    pub fn new(offsets: &[u32]) -> Self {
        let len = offsets.len().min(MAX_BLOCKS);
        let mut offs = [0; MAX_BLOCKS];
        offs[..len].copy_from_slice(&offsets[..len]);
        Self { offs, len }
    }

    /// Number of instances.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when the list has no instances.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Offset of instance `index`. A zero offset marks an absent instance.
    pub fn get(&self, index: usize) -> Option<usize> {
        self.offs[..self.len]
            .get(index)
            .copied()
            .filter(|&off| off != 0)
            .map(|off| off as usize)
    }
}

/// Source pipe class, which selects its CTL flush and blend-stage bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PipeClass {
    /// Video/graphics pipe with scaling and colour conversion.
    #[default]
    Vig,
    /// DMA pipe without scaling.
    Dma,
}

/// Hardware layout of one DPU, as described by the device tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DpuCatalog {
    /// MDP top block offset (`qcom,sde-off`).
    pub top: usize,
    /// Control paths (`qcom,sde-ctl-off`).
    pub ctl: BlockList,
    /// Layer mixers (`qcom,sde-mixer-off`).
    pub mixer: BlockList,
    /// Source pipes (`qcom,sde-sspp-off`).
    pub sspp: BlockList,
    /// Class of each source pipe (`qcom,sde-sspp-type`).
    pub sspp_class: [PipeClass; MAX_BLOCKS],
    /// Interfaces (`qcom,sde-intf-off`).
    pub intf: BlockList,
    /// Bit `n` set when interface `n` is a DSI one (`qcom,sde-intf-type`).
    pub dsi_intf_mask: u32,
}

impl DpuCatalog {
    /// Decodes a [`DpuCatalog`] from raw big-endian `qcom,sde-*` device-tree property payloads.
    pub fn from_raw(
        top: u32,
        ctl_cells: &[u8],
        mixer_cells: &[u8],
        sspp_cells: &[u8],
        sspp_types: &[u8],
        intf_cells: &[u8],
        intf_types: &[u8],
    ) -> Option<Self> {
        fn parse_blocks(raw: &[u8]) -> Option<BlockList> {
            let mut vals = [0u32; MAX_BLOCKS];
            let mut len = 0usize;
            for cell in raw.chunks_exact(4).take(MAX_BLOCKS) {
                vals[len] = u32::from_be_bytes([cell[0], cell[1], cell[2], cell[3]]);
                len += 1;
            }
            (len != 0).then(|| BlockList::new(&vals[..len]))
        }
        fn parse_mask(raw: &[u8], wanted: &[u8]) -> u32 {
            raw.split(|&b| b == 0)
                .take(MAX_BLOCKS)
                .enumerate()
                .filter(|(_, s)| *s == wanted)
                .fold(0u32, |mask, (i, _)| mask | (1u32 << i))
        }
        let vig_mask = parse_mask(sspp_types, b"vig");
        let mut sspp_class = [PipeClass::Dma; MAX_BLOCKS];
        for (i, class) in sspp_class.iter_mut().enumerate() {
            if vig_mask & (1u32 << i) != 0 {
                *class = PipeClass::Vig;
            }
        }
        Some(Self {
            top: top as usize,
            ctl: parse_blocks(ctl_cells)?,
            mixer: parse_blocks(mixer_cells)?,
            sspp: parse_blocks(sspp_cells)?,
            sspp_class,
            intf: parse_blocks(intf_cells)?,
            dsi_intf_mask: parse_mask(intf_types, b"dsi"),
        })
    }

    /// Index of a pipe among the pipes of its own class (`VIG0`, `DMA1`, ...).
    fn class_index(&self, pipe: usize) -> u32 {
        let class = self.sspp_class[pipe];
        self.sspp_class[..pipe]
            .iter()
            .filter(|&&c| c == class)
            .count() as u32
    }

    /// CTL flush bit of source pipe `pipe`.
    fn pipe_flush_bit(&self, pipe: usize) -> u32 {
        match (self.sspp_class[pipe], self.class_index(pipe)) {
            (PipeClass::Vig, n) => 1 << n,
            (PipeClass::Dma, n) => 1 << (11 + n),
        }
    }

    /// Blend-stage field of source pipe `pipe` in `CTL_LAYER`.
    fn pipe_layer_mask(&self, pipe: usize) -> u32 {
        match (self.sspp_class[pipe], self.class_index(pipe)) {
            (PipeClass::Vig, n) if n < 3 => 0x7 << (3 * n),
            (PipeClass::Dma, n) if n < 2 => 0x7 << (18 + 3 * n),
            _ => 0,
        }
    }
}

/// Pipeline the bootloader left running.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActivePipeline {
    /// Control path index.
    pub ctl: usize,
    /// Interface index.
    pub intf: usize,
    /// Source pipe index.
    pub pipe: usize,
    /// Visible width in pixels.
    pub width: u32,
    /// Visible height in pixels.
    pub height: u32,
    /// Scanout stride in bytes.
    pub stride: u32,
    /// Bytes per pixel encoded in the pipe source format.
    pub bytes_per_pixel: u32,
    /// Bus address the pipe was scanning out at takeover.
    pub address: u32,
}

/// Scanout handle over an MDP register window.
pub struct Scanout<IO> {
    io: IO,
    catalog: DpuCatalog,
    active: ActivePipeline,
    vblank_count: u64,
}

impl<IO: RegisterIo> Scanout<IO> {
    /// Discovers the running pipeline. Only reads registers.
    pub fn take_over(io: IO, catalog: DpuCatalog) -> Result<Self, SdeError> {
        let active = Self::discover(&io, &catalog)?;
        Ok(Self {
            io,
            catalog,
            active,
            vblank_count: 0,
        })
    }

    fn discover(io: &IO, cat: &DpuCatalog) -> Result<ActivePipeline, SdeError> {
        let (intf, intf_off) = (0..cat.intf.len())
            .filter(|i| cat.dsi_intf_mask & (1 << i) != 0)
            .filter_map(|i| Some((i, cat.intf.get(i)?)))
            .find(|&(_, off)| io.read(off + INTF_TIMING_ENGINE_EN) == 1)
            .ok_or(SdeError::NoActiveInterface)?;

        // CTL_TOP[7:4] names the interface, counting from INTF_0 == 1.
        let (ctl, ctl_off) = (0..cat.ctl.len())
            .filter_map(|i| Some((i, cat.ctl.get(i)?)))
            .find(|&(_, off)| (io.read(off + CTL_TOP) >> 4) & 0xF == intf as u32 + 1)
            .ok_or(SdeError::NoActiveCtl)?;

        let pipe = (0..cat.mixer.len().min(2))
            .filter(|&lm| cat.mixer.get(lm).is_some())
            .find_map(|lm| {
                let layers = io.read(ctl_off + lm * 4);
                (0..cat.sspp.len()).find(|&p| layers & cat.pipe_layer_mask(p) != 0)
            })
            .ok_or(SdeError::NoActivePipe)?;
        let sspp = cat.sspp.get(pipe).ok_or(SdeError::NoActivePipe)?;

        let hsync_period = io.read(intf_off + INTF_HSYNC_CTL) >> 16;
        let hctl = io.read(intf_off + INTF_DISPLAY_HCTL);
        let (h_start, h_end) = (hctl & 0xFFFF, hctl >> 16);
        let v_start = io.read(intf_off + INTF_DISPLAY_V_START_F0);
        let v_end = io.read(intf_off + INTF_DISPLAY_V_END_F0);
        let v_total = io.read(intf_off + INTF_VSYNC_PERIOD_F0);
        if hsync_period == 0 || h_end < h_start || v_end < v_start || v_total == 0 {
            return Err(SdeError::InvalidMode);
        }
        let width = h_end - h_start + 1;
        let height = (v_end - v_start).saturating_add(1) / hsync_period;
        let stride = io.read(sspp + SSPP_SRC_YSTRIDE0) & 0xFFFF;
        let bytes_per_pixel = ((io.read(sspp + SSPP_SRC_FORMAT) >> 9) & 0x3) + 1;
        let src = io.read(sspp + SSPP_SRC_SIZE);
        if height == 0 || src & 0xFFFF == 0 || stride < (src & 0xFFFF) * bytes_per_pixel {
            return Err(SdeError::InvalidMode);
        }
        Ok(ActivePipeline {
            ctl,
            intf,
            pipe,
            width,
            height,
            stride,
            bytes_per_pixel,
            address: io.read(sspp + SSPP_SRC0_ADDR),
        })
    }

    /// The pipeline found at takeover, with the current scanout address.
    pub const fn pipeline(&self) -> ActivePipeline {
        self.active
    }

    /// Vblanks observed by [`Self::handle_interrupt`] and [`Self::wait_vblank`].
    pub const fn vblank_count(&self) -> u64 {
        self.vblank_count
    }

    fn vsync_bit(&self) -> u32 {
        1 << (25 + 2 * self.active.intf as u32)
    }

    fn flush_mask(&self) -> u32 {
        self.catalog.pipe_flush_bit(self.active.pipe) | CTL_FLUSH_CTL
    }

    fn ctl_offset(&self) -> usize {
        // `discover` only records CTL indices that exist.
        self.catalog.ctl.get(self.active.ctl).unwrap_or(0)
    }

    /// Returns `true` while a flip waits for the next vsync.
    pub fn flip_pending(&self) -> bool {
        self.io.read(self.ctl_offset() + CTL_FLUSH) & self.flush_mask() != 0
    }

    /// Scans out the buffer at `address` from the next vsync on.
    ///
    /// The buffer must have the takeover's size, stride and format, must be
    /// clean in the data cache, and must be reachable by the display's IOMMU
    /// stream as `address`.
    pub fn flip(&mut self, address: u64) -> Result<(), SdeError> {
        let address = u32::try_from(address).map_err(|_| SdeError::InvalidAddress)?;
        if address == 0 || !address.is_multiple_of(16) {
            return Err(SdeError::InvalidAddress);
        }
        if self.flip_pending() {
            return Err(SdeError::FlipPending);
        }
        let sspp = self
            .catalog
            .sspp
            .get(self.active.pipe)
            .ok_or(SdeError::NoActivePipe)?;
        self.io.write(sspp + SSPP_SRC0_ADDR, address);
        self.io.barrier();
        let ctl = self.ctl_offset();
        self.io.write(ctl + CTL_FLUSH, self.flush_mask());
        self.active.address = address;
        Ok(())
    }

    /// Kicks a transfer for command-mode panels; video mode latches on its own.
    pub fn kickoff(&mut self) {
        let ctl = self.ctl_offset();
        self.io.write(ctl + CTL_START, 1);
    }

    /// Unmasks the vsync interrupt of the active interface.
    pub fn enable_vblank(&mut self) {
        let (top, bit) = (self.catalog.top, self.vsync_bit());
        self.io.write(top + TOP_INTR_CLEAR, bit);
        self.io.update(top + TOP_INTR_EN, 0, bit);
    }

    /// Masks the vsync interrupt of the active interface.
    pub fn disable_vblank(&mut self) {
        let (top, bit) = (self.catalog.top, self.vsync_bit());
        self.io.update(top + TOP_INTR_EN, bit, 0);
    }

    /// Acknowledges a pending vsync; returns whether one was pending.
    ///
    /// Call from the MDSS interrupt handler.
    pub fn handle_interrupt(&mut self) -> bool {
        let (top, bit) = (self.catalog.top, self.vsync_bit());
        if self.io.read(top + TOP_INTR_STATUS) & bit == 0 {
            return false;
        }
        self.io.write(top + TOP_INTR_CLEAR, bit);
        self.vblank_count += 1;
        true
    }

    /// Polls for the next vsync, pausing with `pause` up to `tries` times.
    pub fn wait_vblank(&mut self, tries: u32, pause: fn()) -> Result<u64, SdeError> {
        self.enable_vblank();
        for _ in 0..tries {
            if self.handle_interrupt() {
                return Ok(self.vblank_count);
            }
            pause();
        }
        Err(SdeError::Timeout)
    }
}

/// Adopts the running continuous-splash pipeline, checks for one vsync, and
/// disables the vsync interrupt afterwards.
pub fn probe_splash_takeover<IO: RegisterIo>(
    io: IO,
    catalog: DpuCatalog,
    tries: u32,
    pause: fn(),
) -> Result<(ActivePipeline, Result<u64, SdeError>), SdeError> {
    let mut scanout = Scanout::take_over(io, catalog)?;
    let pipeline = scanout.pipeline();
    let vsync = scanout.wait_vblank(tries, pause);
    scanout.disable_vblank();
    Ok((pipeline, vsync))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::regio::FakeIo;

    fn catalog() -> DpuCatalog {
        let mut class = [PipeClass::Dma; MAX_BLOCKS];
        class[0] = PipeClass::Vig;
        DpuCatalog {
            top: 0x1000,
            ctl: BlockList::new(&[0x2000, 0x2200]),
            mixer: BlockList::new(&[0x45000, 0x46000]),
            sspp: BlockList::new(&[0x5000, 0x25000, 0x27000]),
            sspp_class: class,
            intf: BlockList::new(&[0x6b000, 0x6b800]),
            dsi_intf_mask: 0b10,
        }
    }

    /// Registers of a 1080x2340 video-mode splash on DSI `INTF_1`, `CTL_0`, `DMA0`.
    fn splash() -> FakeIo {
        let mut io = FakeIo::default();
        let (htotal, vstart) = (1290, 11);
        let intf = 0x6b800;
        for (off, value) in [
            (intf + INTF_TIMING_ENGINE_EN, 1),
            (intf + INTF_HSYNC_CTL, (htotal << 16) | 2),
            (intf + INTF_VSYNC_PERIOD_F0, 2361 * htotal),
            (intf + INTF_DISPLAY_V_START_F0, vstart * htotal),
            (intf + INTF_DISPLAY_V_END_F0, (vstart + 2340) * htotal - 1),
            (intf + INTF_DISPLAY_HCTL, ((122 + 1079) << 16) | 122),
            (0x2000 + CTL_TOP, 2 << 4),
            (0x2000, 1 << 18),
            (0x25000 + SSPP_SRC_SIZE, (2340 << 16) | 1080),
            (0x25000 + SSPP_SRC_YSTRIDE0, 4320),
            (0x25000 + SSPP_SRC_FORMAT, 3 << 9),
            (0x25000 + SSPP_SRC0_ADDR, 0x5c00_0000),
        ] {
            io.regs.insert(off, value);
        }
        io
    }

    #[test]
    fn takes_over_the_bootloader_pipeline() {
        let scanout = Scanout::take_over(splash(), catalog()).unwrap();
        assert!(scanout.io.log.is_empty(), "takeover must not write");
        assert_eq!(
            scanout.pipeline(),
            ActivePipeline {
                ctl: 0,
                intf: 1,
                pipe: 1,
                width: 1080,
                height: 2340,
                stride: 4320,
                bytes_per_pixel: 4,
                address: 0x5c00_0000,
            }
        );
    }

    #[test]
    fn dark_display_is_reported() {
        let result = Scanout::take_over(FakeIo::default(), catalog());
        assert_eq!(result.err(), Some(SdeError::NoActiveInterface));
    }

    #[test]
    fn flip_programs_address_then_flushes_pipe_and_ctl() {
        let mut scanout = Scanout::take_over(splash(), catalog()).unwrap();
        scanout.flip(0x5c10_0000).unwrap();
        assert_eq!(
            scanout.io.log,
            [
                (0x25000 + SSPP_SRC0_ADDR, 0x5c10_0000),
                (0x2000 + CTL_FLUSH, (1 << 11) | (1 << 17)),
            ]
        );
        assert!(scanout.flip_pending());
        assert_eq!(scanout.flip(0x5c20_0000), Err(SdeError::FlipPending));
        assert_eq!(scanout.flip(1 << 32), Err(SdeError::InvalidAddress));
    }

    #[test]
    fn vblank_uses_the_intf1_bit() {
        let mut scanout = Scanout::take_over(splash(), catalog()).unwrap();
        assert!(!scanout.handle_interrupt());
        scanout.io.regs.insert(0x1000 + TOP_INTR_STATUS, 1 << 27);
        assert_eq!(scanout.wait_vblank(1, || {}), Ok(1));
        assert_eq!(scanout.io.read(0x1000 + TOP_INTR_EN), 1 << 27);
        assert_eq!(scanout.io.read(0x1000 + TOP_INTR_CLEAR), 1 << 27);
    }

    #[test]
    fn decodes_catalog_from_raw_dt_cells() {
        let decoded = DpuCatalog::from_raw(
            0x1000,
            &[0, 0, 0x20, 0x00, 0, 0, 0x22, 0x00],
            &[0, 0x04, 0x50, 0x00, 0, 0x04, 0x60, 0x00],
            &[0, 0, 0x50, 0x00, 0, 0x02, 0x50, 0x00, 0, 0x02, 0x70, 0x00],
            b"vig\0dma\0dma\0",
            &[0, 0x06, 0xb0, 0x00, 0, 0x06, 0xb8, 0x00],
            b"none\0dsi\0",
        )
        .unwrap();
        assert_eq!(decoded, catalog());
    }
}
