//! DWC3 TRB hardware descriptors, event decoding, and 64-byte aligned DMA wrappers.

pub(super) const EVT_RING_WORDS: usize = 64;
pub(super) const BULK_DMA_BUF_SIZE: usize = 512;
pub(super) const EP0_DATA_BUF_SIZE: usize = 512;

/// DWC3 Transfer Request Block (`TRB`, 16 bytes, hardware DMA layout).
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Dwc3Trb {
    /// Low 32 bits of the DMA buffer physical address.
    pub bpl: u32,
    /// High 32 bits of the DMA buffer physical address.
    pub bph: u32,
    /// Transfer buffer length in bits `[23:0]` (remaining length on completion).
    pub size: u32,
    /// TRB control flags (`HWO`, `LST`, `CHN`, `CSP`, `TRBCTL`, `IOC`).
    pub ctrl: u32,
}

impl Dwc3Trb {
    /// Hardware-owned flag (`CTRL.HWO`, bit 0).
    pub const CTRL_HWO: u32 = 1 << 0;
    /// Last TRB in transfer descriptor (`CTRL.LST`, bit 1).
    pub const CTRL_LST: u32 = 1 << 1;
    /// Chain flag linking to the next TRB (`CTRL.CHN`, bit 2).
    pub const CTRL_CHN: u32 = 1 << 2;
    /// Continue on short packet (`CTRL.CSP`, bit 3).
    pub const CTRL_CSP: u32 = 1 << 3;
    /// TRB control type: Normal bulk/interrupt transfer (`1 << 4`).
    pub const CTRL_TRBCTL_NORMAL: u32 = 1 << 4;
    /// TRB control type: Control SETUP stage (`2 << 4`).
    pub const CTRL_TRBCTL_CTL_SETUP: u32 = 2 << 4;
    /// TRB control type: Two-stage control STATUS stage (`3 << 4`).
    pub const CTRL_TRBCTL_CTL_STATUS2: u32 = 3 << 4;
    /// TRB control type: Three-stage control STATUS stage (`4 << 4`).
    pub const CTRL_TRBCTL_CTL_STATUS3: u32 = 4 << 4;
    /// TRB control type: Control DATA stage (`5 << 4`).
    pub const CTRL_TRBCTL_CTL_DATA: u32 = 5 << 4;
    /// Interrupt-on-complete flag (`CTRL.IOC`, bit 11).
    pub const CTRL_IOC: u32 = 1 << 11;

    /// Constructs a hardware-owned TRB with the given buffer address, length,
    /// `TRBCTL` type, and `LST`/`IOC` flags.
    pub const fn make(buf_pa: u64, len: u32, trb_ctl: u32, last: bool, ioc: bool) -> Self {
        let mut ctrl = Self::CTRL_HWO | trb_ctl;
        if last {
            ctrl |= Self::CTRL_LST;
        }
        if ioc {
            ctrl |= Self::CTRL_IOC;
        }
        Self {
            bpl: buf_pa as u32,
            bph: (buf_pa >> 32) as u32,
            size: len & 0x00FF_FFFF,
            ctrl,
        }
    }

    /// Constructs a hardware-owned `Normal` TRB for bulk or interrupt transfers.
    pub const fn normal(buf_pa: u64, len: u32, last: bool, ioc: bool) -> Self {
        Self::make(buf_pa, len, Self::CTRL_TRBCTL_NORMAL, last, ioc)
    }
}

/// 64-byte cacheline-aligned wrappers prevent false sharing across DMA rings/TRBs.
#[repr(C, align(64))]
pub(super) struct AlignedEvtRing(pub(super) [u32; EVT_RING_WORDS]);

#[repr(C, align(64))]
pub(super) struct AlignedTrb(pub(super) Dwc3Trb);

#[repr(C, align(64))]
pub(super) struct AlignedSetupBuf(pub(super) [u8; 64]);

#[repr(C, align(64))]
pub(super) struct AlignedDataBuf(pub(super) [u8; EP0_DATA_BUF_SIZE]);

/// Decoded DWC3 hardware event entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dwc3Event {
    /// Device disconnect event (device-specific event type `0`).
    DeviceDisconnect,
    /// USB bus reset event (device-specific event type `1`).
    DeviceReset,
    /// Link connect-done event (device-specific event type `2`).
    ConnectDone,
    /// Physical endpoint transfer completion event (`XferComplete`, type `1`).
    EpComplete {
        /// Physical endpoint index (`0..=31`).
        ep: u8,
        /// Hardware event status nibble (bits `[15:12]`).
        status: u8,
    },
    /// Physical endpoint not-ready event (`XferNotReady`, type `3`).
    EpNotReady {
        /// Physical endpoint index (`0..=31`).
        ep: u8,
    },
    /// Unrecognized or unparsed raw 32-bit event word.
    Raw(u32),
}

impl Dwc3Event {
    /// Decodes a 32-bit hardware event buffer entry into a [`Dwc3Event`].
    pub const fn decode(raw: u32) -> Self {
        if (raw & 1) != 0 {
            let evt_type = (raw >> 8) & 0x0F;
            match evt_type {
                0 => Self::DeviceDisconnect,
                1 => Self::DeviceReset,
                2 => Self::ConnectDone,
                _ => Self::Raw(raw),
            }
        } else {
            let ep = ((raw >> 1) & 0x1F) as u8;
            let evt_type = (raw >> 6) & 0x0F;
            let status = ((raw >> 12) & 0x0F) as u8;
            match evt_type {
                1 => Self::EpComplete { ep, status },
                3 => Self::EpNotReady { ep },
                _ => Self::Raw(raw),
            }
        }
    }
}
