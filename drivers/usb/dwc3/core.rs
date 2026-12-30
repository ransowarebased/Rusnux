//! Synopsys DesignWare USB3 (`snps,dwc3`) device-mode core controller driver.
//!
//! Clean-room `#![no_std]`, zero-external-dep, zero-Linux implementation of a
//! USB 2.0 CDC-ACM serial console gadget (`COMx` via Windows `usbser.sys`).
//! Physical base, size, IRQ, cache maintenance callbacks, and optional vendor
//! wrapper/PHY profiles are injected strictly via [`Dwc3Profile`] / [`DmaCacheOps`].

use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{compiler_fence, Ordering};

use crate::gadget::cdc::{
    CdcAcmState, UsbSetupPacket, USB_MAXPKT_BULK_FS, USB_MAXPKT_BULK_HS, USB_MAXPKT_EP0,
};

/// Generic SoC wrapper glue hooks for `snps,dwc3` controllers.
///
/// Vendor-specific wrappers (such as Qualcomm `QSCRATCH`) implement this trait
/// outside `dwc3/` so the Synopsys core contains zero vendor MMIO knowledge.
pub trait Dwc3GlueOps: Sync {
    /// Reads `(general_cfg, phy_ctrl)` diagnostic words from wrapper MMIO at `base`.
    ///
    /// # Safety
    /// If `base != 0`, `base` must map valid, aligned, readable wrapper MMIO for this controller.
    unsafe fn read_diag(&self, base: usize) -> (u32, u32) {
        let _ = base;
        (0, 0)
    }

    /// Applies RAM/UTMI clock mux configuration prior to controller halt/reset.
    ///
    /// # Safety
    /// If `base != 0`, `base` must map valid, aligned, writable wrapper MMIO for this controller.
    unsafe fn apply_utmi_mux(&self, base: usize) {
        let _ = base;
    }

    /// Drops VBUS session valid prior to soft-disconnect delay.
    ///
    /// # Safety
    /// If `base != 0`, `base` must map valid, aligned, writable wrapper MMIO for this controller.
    unsafe fn drop_vbus(&self, base: usize) {
        let _ = base;
    }

    /// Re-asserts VBUS session valid before setting `DCTL.RUN_STOP`.
    ///
    /// # Safety
    /// If `base != 0`, `base` must map valid, aligned, writable wrapper MMIO for this controller.
    unsafe fn assert_vbus(&self, base: usize) {
        let _ = base;
    }
}

/// Runtime-bound SoC wrapper glue reference (`base` + static [`Dwc3GlueOps`] impl).
#[derive(Clone, Copy)]
pub struct Dwc3Glue {
    /// Physical/MMIO base address of the SoC wrapper register block (`0` disables access).
    pub base: usize,
    /// Static wrapper glue implementation.
    pub ops: &'static dyn Dwc3GlueOps,
}

/// Generic USB PHY interface for controllers pairing `snps,dwc3` with external PHYs.
pub trait UsbPhy: Sync {
    /// Returns `true` if the PHY uses 8-bit 60 MHz UTMI signaling.
    fn uses_8bit_utmi(&self) -> bool {
        false
    }

    /// Executes PHY power-up initialization using the supplied microsecond delay helper.
    ///
    /// # Safety
    /// Any MMIO addresses referenced by the implementation must be validly mapped.
    unsafe fn init(&self, delay_us: fn(u32)) -> bool;
}

use super::ep0::Ep0Phase;
pub use super::regs::{bits, reg, DWC3_GSNPSID_CORE_2X, DWC3_GSNPSID_CORE_31, DWC3_GSNPSID_DWC3_MASK};
pub use super::regs::{PHY_EP0_IN, PHY_EP0_OUT, PHY_EP1_IN, PHY_EP1_OUT, PHY_EP2_IN};
use super::regs::bits::*;
pub use super::selftest::selftest_usb;
use super::trb::{
    AlignedDataBuf, AlignedEvtRing, AlignedSetupBuf, AlignedTrb, BULK_DMA_BUF_SIZE,
    EP0_DATA_BUF_SIZE, EVT_RING_WORDS,
};
pub use super::trb::{Dwc3Event, Dwc3Trb};

/// Default TX staging ring capacity (16 KiB keeps all boot/selftest logs until COMx opens).
pub const TX_LOG_CAPACITY: usize = 16_384;
/// RX staging ring capacity for host-to-device commands.
pub const RX_RING_CAPACITY: usize = 512;

const POLL_TIMEOUT: u32 = 1_000_000;
pub(super) const EP_COUNT: usize = 6;

fn noop_cache_op(_addr: usize, _len: usize) {}

/// Board-injected D-cache maintenance callbacks for non-coherent ARM64 DMA.
///
/// Defaults to no-op for host unit tests and QEMU coherent memory; real SoC
/// boards (e.g. SM6125 `ginkgo`) wire these to `dc cvac` / `dc ivac` / `dc civac`.
#[derive(Clone, Copy)]
pub struct DmaCacheOps {
    /// Cleans D-cache lines covering `(addr, len)` to the point of coherency.
    pub clean: fn(usize, usize),
    /// Invalidates D-cache lines covering `(addr, len)`.
    pub inv: fn(usize, usize),
    /// Cleans and invalidates D-cache lines covering `(addr, len)`.
    pub clean_inv: fn(usize, usize),
}

impl DmaCacheOps {
    /// Returns no-op cache maintenance callbacks for coherent memory or host tests.
    pub const fn noop() -> Self {
        Self {
            clean: noop_cache_op,
            inv: noop_cache_op,
            clean_inv: noop_cache_op,
        }
    }
}

impl Default for DmaCacheOps {
    fn default() -> Self {
        Self::noop()
    }
}

/// Errors returned by DWC3 controller probing, initialization, and transfers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dwc3Error {
    /// Controller MMIO base is `0`, `0xFFFF_FFFF`, or unresponsive.
    NotPresent,
    /// `GSNPSID` high 16 bits did not match a supported DWC3 core revision.
    BadCoreId(u32),
    /// Bounded register or command polling loop expired.
    Timeout,
    /// Transfer attempted before host issued `SET_CONFIGURATION(1)`.
    NotConfigured,
    /// Staging buffer did not have enough free capacity.
    BufferFull,
    /// Caller supplied an invalid argument.
    InvalidArg,
}

/// Diagnostic snapshot for logging live DWC3 hardware & enumeration state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Dwc3Diag {
    /// Raw `GSNPSID` core ID register value.
    pub gsnpsid: u32,
    /// Raw `GCTL` global control register value.
    pub gctl: u32,
    /// Raw `DSTS` device status register value.
    pub dsts: u32,
    /// Raw `DCTL` device control register value.
    pub dctl: u32,
    /// Raw `DALEPENA` active endpoint enable bitmask.
    pub dalepena: u32,
    /// `QSCRATCH.GENERAL_CFG` register value (`0` if no QSCRATCH profile).
    pub qscratch_general_cfg: u32,
    /// `QSCRATCH.HS_PHY_CTRL` register value (`0` if no QSCRATCH profile).
    pub qscratch_hs_phy_ctrl: u32,
    /// Count of observed USB bus reset events.
    pub dev_reset_cnt: u32,
    /// Count of received EP0 `SETUP` packets.
    pub setup_cnt: u32,
    /// Cumulative bytes submitted on bulk IN (`EP1 IN`).
    pub ep1_in_tx_bytes: u32,
    /// Cumulative hardware event words drained from event ring 0.
    pub evt_words_cnt: u32,
    /// `0=not_run, 1=probe_ok, 2=halted, 3=evt_set, 4=ep0_ok, 5=run_stop_set`
    pub init_stage: u8,
    /// `true` if waiting for `DSTS.DEVCTRLHLT` timed out during initialization.
    pub halt_timed_out: bool,
    /// Last error recorded during initialization, if any.
    pub last_err: Option<Dwc3Error>,
}

/// Board/DT-injected hardware descriptor for any `snps,dwc3` instance.
#[derive(Clone, Copy)]
pub struct Dwc3Profile {
    /// Physical/MMIO base address of the DWC3 core register bank (`0` disables access).
    pub base: usize,
    /// Size of the DWC3 MMIO aperture in bytes.
    pub size: usize,
    /// GIC SPI interrupt number assigned to this controller.
    pub spi_irq: u32,
    /// When `true`, skip destructive `DCTL.CSFTRST` and tolerate halt timeout to reuse bootloader PHY state.
    pub reuse_bootloader_phy: bool,
    /// Optional SoC wrapper glue hooks (e.g. `QSCRATCH` on Qualcomm SoCs).
    pub glue: Option<Dwc3Glue>,
    /// When `true`, configure `GUSB2PHYCFG0` for 8-bit 60 MHz UTMI signaling.
    pub utmi_8bit: bool,
}

impl Dwc3Profile {
    /// Disabled profile for statically allocated DMA buffers before discovery.
    pub const UNBOUND: Self = Self {
        base: 0,
        size: 0,
        spi_irq: 0,
        reuse_bootloader_phy: false,
        glue: None,
        utmi_8bit: false,
    };
}

/// Clean-room DWC3 USB 2.0 CDC-ACM device-mode controller driver.
///
/// All DMA buffers are 64-byte cacheline-aligned and sized for static `.bss`
/// placement with zero heap allocation (`const fn new`).
pub struct Dwc3Controller {
    pub(super) profile: Dwc3Profile,
    cache_ops: DmaCacheOps,
    soft_disconnect_delay: Option<fn()>,
    pub(super) core_id: u32,
    pub(super) configured: bool,
    pub(super) high_speed: bool,
    pub(super) ep0_phase: Ep0Phase,
    pub(super) pending_setup: UsbSetupPacket,
    pub(super) cdc_state: CdcAcmState,
    ep_rsc: [u8; EP_COUNT],
    pub(super) ep_active: [bool; EP_COUNT],
    pub(super) tx_in_flight: bool,
    pub(super) dev_reset_cnt: u32,
    pub(super) setup_cnt: u32,
    ep1_in_tx_bytes: u32,
    pub(super) evt_words_cnt: u32,
    init_stage: u8,
    halt_timed_out: bool,
    last_err: Option<Dwc3Error>,
    pub(super) evt_ring: AlignedEvtRing,
    pub(super) evt_idx: usize,
    pub(super) ep0_out_trb: AlignedTrb,
    pub(super) ep0_in_trb: AlignedTrb,
    pub(super) ep1_out_trb: AlignedTrb,
    ep1_in_trb: AlignedTrb,
    pub(super) ep0_setup_buf: AlignedSetupBuf,
    pub(super) ep0_data_buf: AlignedDataBuf,
    pub(super) ep1_out_buf: AlignedDataBuf,
    ep1_in_buf: AlignedDataBuf,
    tx_log: [u8; TX_LOG_CAPACITY],
    tx_head: usize,
    tx_tail: usize,
    rx_ring: [u8; RX_RING_CAPACITY],
    rx_head: usize,
    rx_tail: usize,
}

impl Dwc3Controller {
    /// Creates a new uninitialized controller bound to `profile`.
    ///
    /// # Safety
    /// The caller must ensure that:
    /// - Any non-zero `profile.base` maps a valid, aligned, writable DWC3 register
    ///   aperture for the lifetime of this controller, with exclusive access (no
    ///   conflicting concurrent driver accessing the same MMIO registers).
    /// - If `profile.glue` is `Some(g)` with non-zero `g.base`, `g.base` maps
    ///   valid, aligned, writable wrapper MMIO for the same controller with
    ///   exclusive access.
    /// - This instance remains pinned at a fixed, identity-mapped physical address
    ///   once [`Self::init_device_mode`] or [`Self::init_device_mode_with_delay`]
    ///   starts hardware DMA referencing its inline rings, TRBs, and buffers.
    pub const unsafe fn new(profile: Dwc3Profile) -> Self {
        let zero_trb = Dwc3Trb {
            bpl: 0,
            bph: 0,
            size: 0,
            ctrl: 0,
        };
        Self {
            profile,
            cache_ops: DmaCacheOps::noop(),
            soft_disconnect_delay: None,
            core_id: 0,
            configured: false,
            high_speed: true,
            ep0_phase: Ep0Phase::Setup,
            pending_setup: UsbSetupPacket {
                bm_request_type: 0,
                b_request: 0,
                w_value: 0,
                w_index: 0,
                w_length: 0,
            },
            cdc_state: CdcAcmState::new(),
            ep_rsc: [0; EP_COUNT],
            ep_active: [false; EP_COUNT],
            tx_in_flight: false,
            dev_reset_cnt: 0,
            setup_cnt: 0,
            ep1_in_tx_bytes: 0,
            evt_words_cnt: 0,
            init_stage: 0,
            halt_timed_out: false,
            last_err: None,
            evt_ring: AlignedEvtRing([0; EVT_RING_WORDS]),
            evt_idx: 0,
            ep0_out_trb: AlignedTrb(zero_trb),
            ep0_in_trb: AlignedTrb(zero_trb),
            ep1_out_trb: AlignedTrb(zero_trb),
            ep1_in_trb: AlignedTrb(zero_trb),
            ep0_setup_buf: AlignedSetupBuf([0; 64]),
            ep0_data_buf: AlignedDataBuf([0; EP0_DATA_BUF_SIZE]),
            ep1_out_buf: AlignedDataBuf([0; BULK_DMA_BUF_SIZE]),
            ep1_in_buf: AlignedDataBuf([0; BULK_DMA_BUF_SIZE]),
            tx_log: [0; TX_LOG_CAPACITY],
            tx_head: 0,
            tx_tail: 0,
            rx_ring: [0; RX_RING_CAPACITY],
            rx_head: 0,
            rx_tail: 0,
        }
    }

    /// Returns a copy of the board/SoC [`Dwc3Profile`] configured for this controller.
    pub const fn profile(&self) -> Dwc3Profile {
        self.profile
    }

    /// Attach the discovered resources without moving the static DMA buffers.
    ///
    /// # Safety
    /// Call once before I/O and satisfy the device mapping requirements of Self::new.
    pub unsafe fn bind_profile(&mut self, profile: Dwc3Profile) {
        assert!(self.profile.base == 0 && profile.base != 0);
        self.profile = profile;
    }

    /// Installs board-provided D-cache clean/invalidate callbacks for DMA buffers.
    pub fn set_cache_ops(&mut self, ops: DmaCacheOps) {
        self.cache_ops = ops;
    }

    /// Installs an optional soft-disconnect delay callback invoked while `RUN_STOP=0`.
    pub fn set_soft_disconnect_delay(&mut self, delay: Option<fn()>) {
        self.soft_disconnect_delay = delay;
    }

    /// Returns the current negotiated CDC-ACM state (address, config, DTR, baud).
    pub const fn cdc_state(&self) -> CdcAcmState {
        self.cdc_state
    }

    /// Returns `true` if the host has negotiated High-Speed (480 Mbps).
    pub const fn is_high_speed(&self) -> bool {
        self.high_speed
    }

    /// Reads live DWC3 hardware registers plus software enumeration counters.
    pub fn diag(&self) -> Dwc3Diag {
        if self.profile.base == 0 {
            return Dwc3Diag {
                dev_reset_cnt: self.dev_reset_cnt,
                setup_cnt: self.setup_cnt,
                ep1_in_tx_bytes: self.ep1_in_tx_bytes,
                evt_words_cnt: self.evt_words_cnt,
                init_stage: self.init_stage,
                halt_timed_out: self.halt_timed_out,
                last_err: self.last_err,
                ..Dwc3Diag::default()
            };
        }
        let (qscratch_general_cfg, qscratch_hs_phy_ctrl) = match self.profile.glue {
            // SAFETY: Guaranteed by `Dwc3Controller::new`'s `# Safety` contract for `profile.glue`.
            Some(g) => unsafe { g.ops.read_diag(g.base) },
            None => (0, 0),
        };
        // SAFETY: Caller must ensure a non-zero `self.profile.base` maps valid, readable DWC3 MMIO.
        unsafe {
            Dwc3Diag {
                gsnpsid: self.rd32(reg::GSNPSID),
                gctl: self.rd32(reg::GCTL),
                dsts: self.rd32(reg::DSTS),
                dctl: self.rd32(reg::DCTL),
                dalepena: self.rd32(reg::DALEPENA),
                qscratch_general_cfg,
                qscratch_hs_phy_ctrl,
                dev_reset_cnt: self.dev_reset_cnt,
                setup_cnt: self.setup_cnt,
                ep1_in_tx_bytes: self.ep1_in_tx_bytes,
                evt_words_cnt: self.evt_words_cnt,
                init_stage: self.init_stage,
                halt_timed_out: self.halt_timed_out,
                last_err: self.last_err,
            }
        }
    }

    /// Reads a 32-bit DWC3 register at byte offset `off` from `self.profile.base`.
    ///
    /// # Safety
    /// `self.profile.base + off` must point to a valid, 4-byte-aligned, readable DWC3 MMIO register.
    #[inline]
    pub(super) unsafe fn rd32(&self, off: usize) -> u32 {
        // SAFETY: Guaranteed by caller under this function's `# Safety` contract.
        unsafe { read_volatile((self.profile.base + off) as *const u32) }
    }

    /// Writes a 32-bit DWC3 register at byte offset `off` from `self.profile.base`.
    ///
    /// # Safety
    /// `self.profile.base + off` must point to a valid, 4-byte-aligned, writable DWC3 MMIO register.
    #[inline]
    pub(super) unsafe fn wr32(&self, off: usize, val: u32) {
        // SAFETY: Guaranteed by caller under this function's `# Safety` contract.
        unsafe { write_volatile((self.profile.base + off) as *mut u32, val) };
    }

    #[inline]
    fn io_barrier(&self) {
        compiler_fence(Ordering::SeqCst);
        rusnux_arch::barrier::dsb_sy();
    }

    #[inline]
    pub(super) fn clean_buf<T>(&self, ptr: *const T, len: usize) {
        (self.cache_ops.clean)(ptr as usize, len);
        compiler_fence(Ordering::SeqCst);
    }

    #[inline]
    pub(super) fn inv_buf<T>(&self, ptr: *const T, len: usize) {
        compiler_fence(Ordering::SeqCst);
        (self.cache_ops.inv)(ptr as usize, len);
    }

    #[inline]
    pub(super) fn clean_inv_buf<T>(&self, ptr: *const T, len: usize) {
        (self.cache_ops.clean_inv)(ptr as usize, len);
        compiler_fence(Ordering::SeqCst);
    }

    /// Safely checks `GSNPSID` without issuing a destructive soft reset.
    pub fn probe_id(&self) -> Result<u32, Dwc3Error> {
        if self.profile.base == 0 {
            return Err(Dwc3Error::NotPresent);
        }
        // SAFETY: Caller contract requires a non-zero `self.profile.base` to map readable DWC3 MMIO.
        let id = unsafe { self.rd32(reg::GSNPSID) };
        if id == 0 || id == 0xFFFF_FFFF {
            return Err(Dwc3Error::NotPresent);
        }
        let masked = id & DWC3_GSNPSID_DWC3_MASK;
        if masked != DWC3_GSNPSID_CORE_2X && masked != DWC3_GSNPSID_CORE_31 {
            return Err(Dwc3Error::BadCoreId(id));
        }
        Ok(id)
    }

    /// Initializes DWC3 in USB 2.0 CDC-ACM device mode using the stored
    /// `soft_disconnect_delay` hook (if any).
    pub fn init_device_mode(&mut self) -> Result<u32, Dwc3Error> {
        let delay = self.soft_disconnect_delay;
        self.init_device_mode_with_delay(delay)
    }

    /// Initializes DWC3 in USB 2.0 CDC-ACM device mode, optionally calling
    /// `soft_disconnect_delay` while `DCTL.RUN_STOP=0` so the host PC detects a
    /// clean reconnect and re-enumerates as a CDC-ACM `COMx` port.
    pub fn init_device_mode_with_delay(
        &mut self,
        soft_disconnect_delay: Option<fn()>,
    ) -> Result<u32, Dwc3Error> {
        self.init_stage = 0;
        self.halt_timed_out = false;
        self.last_err = None;
        let id = match self.probe_id() {
            Ok(v) => v,
            Err(e) => {
                self.last_err = Some(e);
                return Err(e);
            }
        };
        self.core_id = id;
        self.init_stage = 1;
        self.configured = false;
        self.high_speed = true;
        self.ep0_phase = Ep0Phase::Setup;
        self.cdc_state = CdcAcmState::new();
        self.ep_rsc = [0; EP_COUNT];
        self.ep_active = [false; EP_COUNT];
        self.tx_in_flight = false;
        self.dev_reset_cnt = 0;
        self.setup_cnt = 0;
        self.ep1_in_tx_bytes = 0;
        self.evt_words_cnt = 0;
        self.evt_idx = 0;

        // 0. Vendor wrapper RAM1 + HS-only UTMI clock mux BEFORE DCTL halt / DEPCMD.
        if let Some(g) = self.profile.glue {
            // SAFETY: Caller contract guarantees `g.base` maps valid wrapper MMIO for this controller.
            unsafe { g.ops.apply_utmi_mux(g.base) };
        }

        // Wake PHY / disable internal clock gating before halting so DSTS responds.
        // SAFETY: `probe_id` succeeded and `self.profile.base` is assumed to map valid DWC3 MMIO.
        let mut gctl_pre = unsafe { self.rd32(reg::GCTL) };
        gctl_pre &= !(GCTL_PRTCAPDIR_MASK | GCTL_SOFITPSYNC);
        gctl_pre |= GCTL_PRTCAP_DEVICE | GCTL_DSBLCLKGTNG;
        // SAFETY: `self.profile.base` is assumed to map valid, writable DWC3 MMIO.
        unsafe { self.wr32(reg::GCTL, gctl_pre) };

        // SAFETY: `self.profile.base` is assumed to map valid DWC3 MMIO.
        let mut phy_pre = unsafe { self.rd32(reg::GUSB2PHYCFG0) };
        let wake_mask = GUSB2PHYCFG_SUSPENDUSB20 | GUSB2PHYCFG_ENBLSLPM;
        if (phy_pre & wake_mask) != 0 {
            phy_pre &= !wake_mask;
            // SAFETY: `self.profile.base` is assumed to map valid, writable DWC3 MMIO.
            unsafe { self.wr32(reg::GUSB2PHYCFG0, phy_pre) };
        }
        self.io_barrier();

        // 1. Stop controller cleanly and wait for DEVCTRLHLT.
        // SAFETY: `self.profile.base` is assumed to map valid DWC3 MMIO.
        let mut dctl = unsafe { self.rd32(reg::DCTL) };
        dctl &= !(DCTL_RUN_STOP
            | DCTL_KEEPCONNECT
            | DCTL_INITU1ENA
            | DCTL_ACCEPTU1ENA
            | DCTL_INITU2ENA
            | DCTL_ACCEPTU2ENA);
        // SAFETY: `self.profile.base` is assumed to map valid, writable DWC3 MMIO.
        unsafe { self.wr32(reg::DCTL, dctl) };
        self.io_barrier();
        let mut halted = false;
        for _ in 0..POLL_TIMEOUT {
            // SAFETY: `self.profile.base` is assumed to map valid DWC3 MMIO.
            if (unsafe { self.rd32(reg::DSTS) } & DSTS_DEVCTRLHLT) != 0 {
                halted = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !halted {
            self.halt_timed_out = true;
            self.last_err = Some(Dwc3Error::Timeout);
            if !self.profile.reuse_bootloader_phy {
                return Err(Dwc3Error::Timeout);
            }
        }
        self.init_stage = 2;

        // Optional vendor wrapper soft-disconnect: drop VBUS valid before delay.
        if let Some(g) = self.profile.glue {
            // SAFETY: Caller contract guarantees `g.base` maps valid wrapper MMIO for this controller.
            unsafe { g.ops.drop_vbus(g.base) };
        }

        // 2. Soft-reset core unless reusing bootloader PHY/state directly.
        if !self.profile.reuse_bootloader_phy {
            // SAFETY: `self.profile.base` is assumed to map valid, writable DWC3 MMIO.
            unsafe { self.wr32(reg::DCTL, dctl | DCTL_CSFTRST) };
            self.io_barrier();
            let mut reset_done = false;
            for _ in 0..POLL_TIMEOUT {
                // SAFETY: `self.profile.base` is assumed to map valid DWC3 MMIO.
                if (unsafe { self.rd32(reg::DCTL) } & DCTL_CSFTRST) == 0 {
                    reset_done = true;
                    break;
                }
                core::hint::spin_loop();
            }
            if !reset_done {
                self.last_err = Some(Dwc3Error::Timeout);
                return Err(Dwc3Error::Timeout);
            }
            if let Some(g) = self.profile.glue {
                // SAFETY: Caller contract guarantees `g.base` maps valid wrapper MMIO for this controller.
                unsafe { g.ops.apply_utmi_mux(g.base) };
            }
        }
        // SAFETY: `self.profile.base` is assumed to map valid DWC3 MMIO.
        let mut gctl = unsafe { self.rd32(reg::GCTL) };
        gctl &= !(GCTL_PRTCAPDIR_MASK | GCTL_SOFITPSYNC);
        gctl |= GCTL_PRTCAP_DEVICE | GCTL_DSBLCLKGTNG;
        // SAFETY: `self.profile.base` is assumed to map valid, writable DWC3 MMIO.
        unsafe { self.wr32(reg::GCTL, gctl) };

        // SAFETY: `self.profile.base` is assumed to map valid DWC3 MMIO.
        let mut phy_cfg = unsafe { self.rd32(reg::GUSB2PHYCFG0) };
        phy_cfg &= !wake_mask;
        if self.profile.utmi_8bit {
            // 8-bit 60 MHz UTMI: PHYIF=0 (bit 3), USBTRDTIM=9 (bits [13:10]).
            phy_cfg &= !(GUSB2PHYCFG_PHYIF | GUSB2PHYCFG_USBTRDTIM_MASK);
            phy_cfg |= GUSB2PHYCFG_USBTRDTIM_8BIT;
        }
        // SAFETY: `self.profile.base` is assumed to map valid, writable DWC3 MMIO.
        unsafe { self.wr32(reg::GUSB2PHYCFG0, phy_cfg) };
        self.io_barrier();

        if let Some(delay_fn) = soft_disconnect_delay {
            delay_fn();
        }

        // 3. Drain stale event count, zero & program event ring 0 (polling mode).
        // SAFETY: `self.profile.base` is assumed to map valid DWC3 MMIO.
        let stale = unsafe { self.rd32(reg::GEVNTCOUNT0) } & 0xFFFF;
        if stale > 0 {
            // SAFETY: `self.profile.base` is assumed to map valid, writable DWC3 MMIO.
            unsafe { self.wr32(reg::GEVNTCOUNT0, stale) };
        }
        self.evt_ring.0 = [0; EVT_RING_WORDS];
        self.clean_inv_buf(
            self.evt_ring.0.as_ptr(),
            EVT_RING_WORDS * core::mem::size_of::<u32>(),
        );
        let evt_pa = self.evt_ring.0.as_ptr() as u64;
        let evt_bytes = (EVT_RING_WORDS * core::mem::size_of::<u32>()) as u32;
        // SAFETY: `self.profile.base` is assumed to map valid, writable DWC3 MMIO and `self` remains pinned with identity-mapped `evt_ring`.
        unsafe {
            self.wr32(reg::GEVNTADRLO0, evt_pa as u32);
            self.wr32(reg::GEVNTADRHI0, (evt_pa >> 32) as u32);
            self.wr32(reg::GEVNTSIZ0, evt_bytes | GEVNTSIZ_INTMASK);
        }

        // 4. Configure USB 2.0 High-Speed (DCFG[2:0] = 0), devaddr 0, disable LPM.
        // SAFETY: `self.profile.base` is assumed to map valid DWC3 MMIO.
        let mut dcfg = unsafe { self.rd32(reg::DCFG) };
        dcfg &= !(DCFG_SPEED_MASK | DCFG_DEVADDR_MASK | DCFG_LPMCAP);
        dcfg |= DCFG_SPEED_HIGH;
        // SAFETY: `self.profile.base` is assumed to map valid, writable DWC3 MMIO.
        unsafe {
            self.wr32(reg::DCFG, dcfg);
            self.wr32(
                reg::DEVTEN,
                DEVTEN_DISCONNEVTEN | DEVTEN_USBRSTEN | DEVTEN_CONNECTDONEEN,
            );
        }
        self.io_barrier();
        self.init_stage = 3;

        // 5. Configure EP0 OUT (0) and EP0 IN (1).
        if let Err(e) = self.ep_cmd(PHY_EP0_OUT, DEPCMD_STARTCFG, 0, 0, 0) {
            self.last_err = Some(e);
            return Err(e);
        }
        if let Err(e) = self.configure_ep(
            PHY_EP0_OUT,
            DEPCFG_EP_TYPE_CONTROL,
            USB_MAXPKT_EP0,
            0,
            DEPCFG_ACTION_INIT,
        ) {
            self.last_err = Some(e);
            return Err(e);
        }
        if let Err(e) = self.configure_ep(
            PHY_EP0_IN,
            DEPCFG_EP_TYPE_CONTROL,
            USB_MAXPKT_EP0,
            0,
            DEPCFG_ACTION_INIT,
        ) {
            self.last_err = Some(e);
            return Err(e);
        }
        if let Err(e) = self.ep_cmd(PHY_EP0_OUT, DEPCMD_SETTRANSFRESOURCE, 1, 0, 0) {
            self.last_err = Some(e);
            return Err(e);
        }
        if let Err(e) = self.ep_cmd(PHY_EP0_IN, DEPCMD_SETTRANSFRESOURCE, 1, 0, 0) {
            self.last_err = Some(e);
            return Err(e);
        }

        // 6. Enable EP0 OUT/IN only until SET_CONFIGURATION(1).
        // SAFETY: `self.profile.base` is assumed to map valid, writable DWC3 MMIO.
        unsafe { self.wr32(reg::DALEPENA, (1 << PHY_EP0_OUT) | (1 << PHY_EP0_IN)) };

        // 7. Arm initial EP0 SETUP TRB.
        if let Err(e) = self.arm_ep0_setup() {
            self.last_err = Some(e);
            return Err(e);
        }
        self.init_stage = 4;

        // 8. Re-assert vendor wrapper VBUS valid, then assert DCTL_RUN_STOP to attach.
        if let Some(g) = self.profile.glue {
            // SAFETY: Caller contract guarantees `g.base` maps valid wrapper MMIO for this controller.
            unsafe { g.ops.assert_vbus(g.base) };
        }

        // SAFETY: `self.profile.base` is assumed to map valid, writable DWC3 MMIO.
        unsafe {
            let mut dctl = self.rd32(reg::DCTL);
            dctl |= DCTL_RUN_STOP;
            self.wr32(reg::DCTL, dctl);
        }
        self.io_barrier();
        self.init_stage = 5;

        Ok(id)
    }

    /// Reads the raw `DSTS` device status register (link state, speed, SOF).
    pub fn device_status(&self) -> u32 {
        // SAFETY: Caller contract requires `self.profile.base` to map readable DWC3 MMIO.
        unsafe { self.rd32(reg::DSTS) }
    }

    /// Current link state (`DSTS[21:18]`: 0 = U0/Active, 5 = RX_DET, etc.).
    pub fn link_state(&self) -> u8 {
        ((self.device_status() >> 18) & 0xF) as u8
    }

    /// Issues a bounded-timeout command to physical endpoint `ep` (0..31) and
    /// returns the raw `DEPCMD` register value after completion (carrying `XferRscIdx`).
    pub fn ep_cmd_raw(&self, ep: u8, cmd: u32, p0: u32, p1: u32, p2: u32) -> Result<u32, Dwc3Error> {
        let off = (ep as usize & 0x1F) * 0x10;
        // SAFETY: Caller contract requires `self.profile.base` to map valid DWC3 MMIO; `off` is masked to endpoints `0..31`.
        unsafe {
            self.wr32(reg::DEPCMDPAR2_BASE + off, p2);
            self.wr32(reg::DEPCMDPAR1_BASE + off, p1);
            self.wr32(reg::DEPCMDPAR0_BASE + off, p0);
        }
        compiler_fence(Ordering::SeqCst);
        // SAFETY: Caller contract requires `self.profile.base` to map valid, writable DWC3 MMIO.
        unsafe { self.wr32(reg::DEPCMD_BASE + off, cmd | DEPCMD_CMDACT) };
        for _ in 0..POLL_TIMEOUT {
            // SAFETY: Caller contract requires `self.profile.base` to map readable DWC3 MMIO.
            let val = unsafe { self.rd32(reg::DEPCMD_BASE + off) };
            if (val & DEPCMD_CMDACT) == 0 {
                return Ok(val);
            }
            core::hint::spin_loop();
        }
        Err(Dwc3Error::Timeout)
    }

    /// Issues a bounded-timeout command to physical endpoint `ep` (0..31).
    pub fn ep_cmd(&self, ep: u8, cmd: u32, p0: u32, p1: u32, p2: u32) -> Result<(), Dwc3Error> {
        let _ = self.ep_cmd_raw(ep, cmd, p0, p1, p2)?;
        Ok(())
    }

    pub(super) fn configure_ep(
        &self,
        phy_ep: u8,
        ep_type_bits: u32,
        max_pkt: u16,
        fifo_num: u32,
        action_bits: u32,
    ) -> Result<(), Dwc3Error> {
        let p0 = action_bits
            | ep_type_bits
            | (u32::from(max_pkt) << DEPCFG_MPS_SHIFT)
            | (fifo_num << DEPCFG_FIFO_NUM_SHIFT);
        let p1 = DEPCFG_XFER_CMPL_EN
            | DEPCFG_XFER_NRDY_EN
            | (u32::from(phy_ep) << DEPCFG_EP_NUM_SHIFT);
        self.ep_cmd(phy_ep, DEPCMD_SETEPCONFIG, p0, p1, 0)
    }

    pub(super) fn set_dev_addr(&self, addr: u8) {
        // SAFETY: `self.profile.base` is assumed to map valid, writable DWC3 MMIO.
        unsafe {
            let mut dcfg = self.rd32(reg::DCFG);
            dcfg &= !DCFG_DEVADDR_MASK;
            dcfg |= u32::from(addr & 0x7F) << DCFG_DEVADDR_SHIFT;
            self.wr32(reg::DCFG, dcfg);
        }
    }

    pub(super) fn start_xfer(&mut self, phy_ep: u8, trb_pa: u64) -> Result<(), Dwc3Error> {
        // DWC3 DEPSTARTXFER: PAR0 = TDAddrHigh, PAR1 = TDAddrLow, PAR2 = 0.
        let p0 = (trb_pa >> 32) as u32;
        let p1 = trb_pa as u32;
        let resp = self.ep_cmd_raw(phy_ep, DEPCMD_STARTXFER, p0, p1, 0)?;
        if (phy_ep as usize) < EP_COUNT {
            let rsc = ((resp >> DEPCMD_RSC_IDX_SHIFT) & DEPCMD_RSC_IDX_MASK) as u8;
            self.ep_rsc[phy_ep as usize] = rsc;
            self.ep_active[phy_ep as usize] = true;
        }
        Ok(())
    }

    pub(super) fn end_xfer(&mut self, phy_ep: u8) {
        let idx = phy_ep as usize;
        if idx >= EP_COUNT || !self.ep_active[idx] {
            return;
        }
        let rsc = u32::from(self.ep_rsc[idx]);
        let cmd = DEPCMD_ENDXFER | DEPCMD_HIPRI_FORCERM | (rsc << DEPCMD_RSC_IDX_SHIFT);
        let _ = self.ep_cmd(phy_ep, cmd, 0, 0, 0);
        self.ep_active[idx] = false;
        if phy_ep == PHY_EP1_IN {
            self.tx_in_flight = false;
        }
    }

    pub(super) fn bulk_max_packet(&self) -> u16 {
        if self.high_speed {
            USB_MAXPKT_BULK_HS
        } else {
            USB_MAXPKT_BULK_FS
        }
    }

    /// Submits the next up-to-512B chunk from the 16 KiB `tx_log` ring onto EP1 IN.
    /// Returns `true` if a new DMA transfer was launched.
    pub fn flush_tx_dma(&mut self) -> bool {
        if !self.configured || self.tx_in_flight || self.ep_active[PHY_EP1_IN as usize] {
            return false;
        }
        if self.tx_pending() == 0 {
            return false;
        }
        let mut chunk = [0u8; BULK_DMA_BUF_SIZE];
        let n = self.pop_tx(&mut chunk);
        if n == 0 {
            return false;
        }
        self.ep1_in_buf.0[..n].copy_from_slice(&chunk[..n]);
        self.clean_buf(self.ep1_in_buf.0.as_ptr(), n);
        let buf_pa = self.ep1_in_buf.0.as_ptr() as u64;
        self.ep1_in_trb.0 = Dwc3Trb::normal(buf_pa, n as u32, true, true);
        self.clean_buf(&self.ep1_in_trb.0, core::mem::size_of::<Dwc3Trb>());
        let trb_pa = core::ptr::from_ref(&self.ep1_in_trb.0) as u64;
        if self.start_xfer(PHY_EP1_IN, trb_pa).is_ok() {
            self.tx_in_flight = true;
            self.ep1_in_tx_bytes = self.ep1_in_tx_bytes.wrapping_add(n as u32);
            true
        } else {
            false
        }
    }

    /// Appends log bytes into the internal 16 KiB USB TX staging ring buffer.
    pub fn enqueue_tx(&mut self, bytes: &[u8]) -> usize {
        ring_push(&mut self.tx_log, &mut self.tx_head, self.tx_tail, bytes)
    }

    /// Number of bytes waiting in the USB TX staging ring buffer.
    pub fn tx_pending(&self) -> usize {
        ring_len(self.tx_log.len(), self.tx_head, self.tx_tail)
    }

    /// Drains staged TX bytes (used by EP1 IN submission or debug dumper).
    pub fn pop_tx(&mut self, out: &mut [u8]) -> usize {
        ring_pop(&self.tx_log, self.tx_head, &mut self.tx_tail, out)
    }

    pub(super) fn enqueue_rx(&mut self, bytes: &[u8]) -> usize {
        ring_push(&mut self.rx_ring, &mut self.rx_head, self.rx_tail, bytes)
    }

    /// Drains received host-to-device bytes from the RX staging ring.
    pub fn pop_rx(&mut self, out: &mut [u8]) -> usize {
        ring_pop(&self.rx_ring, self.rx_head, &mut self.rx_tail, out)
    }
}

#[inline]
pub(super) fn ring_len(cap: usize, head: usize, tail: usize) -> usize {
    (head + cap - tail) % cap
}

pub(super) fn ring_push(buf: &mut [u8], head: &mut usize, tail: usize, bytes: &[u8]) -> usize {
    let cap = buf.len();
    let mut written = 0usize;
    for &b in bytes {
        let next = (*head + 1) % cap;
        if next == tail {
            break;
        }
        buf[*head] = b;
        *head = next;
        written += 1;
    }
    written
}

pub(super) fn ring_pop(buf: &[u8], head: usize, tail: &mut usize, out: &mut [u8]) -> usize {
    let cap = buf.len();
    let mut n = 0usize;
    while n < out.len() && *tail != head {
        out[n] = buf[*tail];
        *tail = (*tail + 1) % cap;
        n += 1;
    }
    n
}

impl crate::UsbDeviceController for Dwc3Controller {
    fn probe(&self) -> Result<u32, Dwc3Error> {
        self.probe_id()
    }

    fn write_bulk_in(&mut self, data: &[u8]) -> Result<usize, Dwc3Error> {
        Ok(self.enqueue_tx(data))
    }

    fn read_bulk_out(&mut self, out: &mut [u8]) -> Result<usize, Dwc3Error> {
        Ok(self.pop_rx(out))
    }

    fn poll_events(&mut self) -> usize {
        let mut evs = [Dwc3Event::Raw(0); 16];
        let mut total = 0usize;
        loop {
            let n = self.drain_events(&mut evs);
            total += n;
            if n < evs.len() {
                break;
            }
        }
        let _ = self.flush_tx_dma();
        total
    }

    fn is_configured(&self) -> bool {
        self.configured
    }
}
