//! Standard Synopsys DesignWare USB3 (`snps,dwc3`) register map, bitfields,
//! `GSNPSID` signatures, and CDC-ACM physical endpoint indices.

/// Standard Synopsys DWC3 global register offsets relative to `base`.
pub mod reg {
    /// Global SoC bus configuration register 0 (`GSBUSCFG0`).
    pub const GSBUSCFG0: usize = 0xC100;
    /// Global SoC bus configuration register 1 (`GSBUSCFG1`).
    pub const GSBUSCFG1: usize = 0xC104;
    /// Global control register (`GCTL`).
    pub const GCTL: usize = 0xC110;
    /// Global status register (`GSTS`).
    pub const GSTS: usize = 0xC118;
    /// Global Synopsys core ID register (`GSNPSID`).
    pub const GSNPSID: usize = 0xC120;
    /// Global USB2 PHY configuration register 0 (`GUSB2PHYCFG0`).
    pub const GUSB2PHYCFG0: usize = 0xC200;
    /// Event buffer 0 low physical address (`GEVNTADRLO0`).
    pub const GEVNTADRLO0: usize = 0xC400;
    /// Event buffer 0 high physical address (`GEVNTADRHI0`).
    pub const GEVNTADRHI0: usize = 0xC404;
    /// Event buffer 0 size and interrupt mask register (`GEVNTSIZ0`).
    pub const GEVNTSIZ0: usize = 0xC408;
    /// Event buffer 0 pending byte count register (`GEVNTCOUNT0`).
    pub const GEVNTCOUNT0: usize = 0xC40C;

    // Device-mode registers
    /// Device configuration register (`DCFG`).
    pub const DCFG: usize = 0xC700;
    /// Device control register (`DCTL`).
    pub const DCTL: usize = 0xC704;
    /// Device event enable register (`DEVTEN`).
    pub const DEVTEN: usize = 0xC708;
    /// Device status register (`DSTS`).
    pub const DSTS: usize = 0xC70C;
    /// Device active USB endpoint enable register (`DALEPENA`).
    pub const DALEPENA: usize = 0xC720;

    // Physical endpoint command bank (ep_idx * 0x10)
    /// Base offset for endpoint command parameter 2 registers (`DEPCMDPAR2`, stride `0x10`).
    pub const DEPCMDPAR2_BASE: usize = 0xC800;
    /// Base offset for endpoint command parameter 1 registers (`DEPCMDPAR1`, stride `0x10`).
    pub const DEPCMDPAR1_BASE: usize = 0xC804;
    /// Base offset for endpoint command parameter 0 registers (`DEPCMDPAR0`, stride `0x10`).
    pub const DEPCMDPAR0_BASE: usize = 0xC808;
    /// Base offset for endpoint command registers (`DEPCMD`, stride `0x10`).
    pub const DEPCMD_BASE: usize = 0xC80C;
}

/// Standard `GSNPSID` high-16-bit signature for Synopsys DWC3 (`0x5533_xxxx` / `0x3331_xxxx`).
pub const DWC3_GSNPSID_DWC3_MASK: u32 = 0xFFFF_0000;
/// `GSNPSID` high-16-bit signature for DWC3 2.xx cores (`0x5533_xxxx`).
pub const DWC3_GSNPSID_CORE_2X: u32 = 0x5533_0000;
/// `GSNPSID` high-16-bit signature for DWC3 3.1x cores (`0x3331_xxxx`).
pub const DWC3_GSNPSID_CORE_31: u32 = 0x3331_0000;

/// Key `GCTL` / `DCTL` / `DSTS` / `DEPCMD` bitfields.
pub mod bits {
    /// Disable internal clock gating (`GCTL.DSBLCLKGTNG`, bit 0).
    pub const GCTL_DSBLCLKGTNG: u32 = 1 << 0;
    /// Enable SOF/ITP synchronization (`GCTL.SOFITPSYNC`, bit 10).
    pub const GCTL_SOFITPSYNC: u32 = 1 << 10;
    /// Core soft reset (`GCTL.CORESOFTRESET`, bit 11).
    pub const GCTL_CORESOFTRESET: u32 = 1 << 11;
    /// Bit shift for port capability direction (`GCTL.PRTCAPDIR`).
    pub const GCTL_PRTCAPDIR_SHIFT: u32 = 12;
    /// Bit mask for port capability direction (`GCTL.PRTCAPDIR`, bits `[13:12]`).
    pub const GCTL_PRTCAPDIR_MASK: u32 = 0x3 << 12;
    /// `GCTL.PRTCAPDIR` value selecting device mode (`0x2`).
    pub const GCTL_PRTCAP_DEVICE: u32 = 0x2 << 12;

    /// UTMI+ PHY interface width select (`GUSB2PHYCFG0.PHYIF`, bit 3; `0` = 8-bit).
    pub const GUSB2PHYCFG_PHYIF: u32 = 1 << 3;
    /// Suspend USB 2.0 HS/FS/LS PHY (`GUSB2PHYCFG0.SUSPENDUSB20`, bit 6).
    pub const GUSB2PHYCFG_SUSPENDUSB20: u32 = 1 << 6;
    /// Enable sleep mode (`GUSB2PHYCFG0.ENBLSLPM`, bit 8).
    pub const GUSB2PHYCFG_ENBLSLPM: u32 = 1 << 8;
    /// Bit mask for USB 2.0 turnaround time (`GUSB2PHYCFG0.USBTRDTIM`, bits `[13:10]`).
    pub const GUSB2PHYCFG_USBTRDTIM_MASK: u32 = 0xF << 10;
    /// `USBTRDTIM` setting (`9`) for an 8-bit 60 MHz UTMI interface.
    pub const GUSB2PHYCFG_USBTRDTIM_8BIT: u32 = 9 << 10;

    /// Interrupt mask bit for event buffer 0 (`GEVNTSIZ0.INTMASK`, bit 31).
    pub const GEVNTSIZ_INTMASK: u32 = 1 << 31;

    /// Run/Stop control bit (`DCTL.RUN_STOP`, bit 31).
    pub const DCTL_RUN_STOP: u32 = 1 << 31;
    /// Core soft reset bit in device mode (`DCTL.CSFTRST`, bit 30).
    pub const DCTL_CSFTRST: u32 = 1 << 30;
    /// Keep-connect bit across soft reset (`DCTL.KEEPCONNECT`, bit 19).
    pub const DCTL_KEEPCONNECT: u32 = 1 << 19;
    /// Initiate U2 low-power state enable (`DCTL.INITU2ENA`, bit 12).
    pub const DCTL_INITU2ENA: u32 = 1 << 12;
    /// Accept U2 low-power state enable (`DCTL.ACCEPTU2ENA`, bit 11).
    pub const DCTL_ACCEPTU2ENA: u32 = 1 << 11;
    /// Initiate U1 low-power state enable (`DCTL.INITU1ENA`, bit 10).
    pub const DCTL_INITU1ENA: u32 = 1 << 10;
    /// Accept U1 low-power state enable (`DCTL.ACCEPTU1ENA`, bit 9).
    pub const DCTL_ACCEPTU1ENA: u32 = 1 << 9;
    /// Link state change request mask (`DCTL.ULSTCHNGREQ`, bits `[8:5]`).
    pub const DCTL_LS_MASK: u32 = 0xF << 5;

    /// Maximum device speed mask (`DCFG.DEVSPD`, bits `[2:0]`).
    pub const DCFG_SPEED_MASK: u32 = 0x7;
    /// `DCFG.DEVSPD` value selecting USB 2.0 High-Speed (`0x0`).
    pub const DCFG_SPEED_HIGH: u32 = 0x0;
    /// `DCFG.DEVSPD` value selecting USB 2.0 Full-Speed (`0x1`).
    pub const DCFG_SPEED_FULL: u32 = 0x1;
    /// Bit shift for device address (`DCFG.DEVADDR`).
    pub const DCFG_DEVADDR_SHIFT: u32 = 3;
    /// Bit mask for 7-bit device address (`DCFG.DEVADDR`, bits `[9:3]`).
    pub const DCFG_DEVADDR_MASK: u32 = 0x7F << 3;
    /// Link Power Management capability bit (`DCFG.LPMCAP`, bit 22).
    pub const DCFG_LPMCAP: u32 = 1 << 22;

    /// Connected speed mask (`DSTS.CONNECTSPD`, bits `[2:0]`).
    pub const DSTS_CONNECTSPD_MASK: u32 = 0x7;
    /// `DSTS.CONNECTSPD` value indicating High-Speed (`0x0`).
    pub const DSTS_SPEED_HIGH: u32 = 0x0;
    /// `DSTS.CONNECTSPD` value indicating Full-Speed (`0x1`).
    pub const DSTS_SPEED_FULL: u32 = 0x1;
    /// Device controller halted status bit (`DSTS.DEVCTRLHLT`, bit 22).
    pub const DSTS_DEVCTRLHLT: u32 = 1 << 22;

    /// Enable disconnect event (`DEVTEN.DISCONNEVTEN`, bit 0).
    pub const DEVTEN_DISCONNEVTEN: u32 = 1 << 0;
    /// Enable USB reset event (`DEVTEN.USBRSTEN`, bit 1).
    pub const DEVTEN_USBRSTEN: u32 = 1 << 1;
    /// Enable connect-done event (`DEVTEN.CONNECTDONEEN`, bit 2).
    pub const DEVTEN_CONNECTDONEEN: u32 = 1 << 2;

    /// Command active bit (`DEPCMD.CMDACT`, bit 10).
    pub const DEPCMD_CMDACT: u32 = 1 << 10;
    /// High-priority force-remove flag for `ENDXFER` (`DEPCMD.HIPRI_FORCERM`, bit 11).
    pub const DEPCMD_HIPRI_FORCERM: u32 = 1 << 11;
    /// Endpoint stalled status bit (`DEPCMD.DEPSTALLED`, bit 12).
    pub const DEPCMD_DEPSTALLED: u32 = 1 << 12;
    /// Bit shift for command parameter / transfer resource index (`DEPCMD[22:16]`).
    pub const DEPCMD_RSC_IDX_SHIFT: u32 = 16;
    /// Bit mask for 7-bit transfer resource index (`0x7F`).
    pub const DEPCMD_RSC_IDX_MASK: u32 = 0x7F;

    /// `DEPCMD`: Set Endpoint Configuration (`DEPSETEPCONFIG`, `0x01`).
    pub const DEPCMD_SETEPCONFIG: u32 = 0x01;
    /// `DEPCMD`: Set Endpoint Transfer Resource Configuration (`DEPXFERCFG`, `0x02`).
    pub const DEPCMD_SETTRANSFRESOURCE: u32 = 0x02;
    /// `DEPCMD`: Set Stall (`DEPSETSTALL`, `0x04`).
    pub const DEPCMD_SETSTALL: u32 = 0x04;
    /// `DEPCMD`: Clear Stall (`DEPCLEARSTALL`, `0x05`).
    pub const DEPCMD_CLEARSTALL: u32 = 0x05;
    /// `DEPCMD`: Start Transfer (`DEPSTRTXFER`, `0x06`).
    pub const DEPCMD_STARTXFER: u32 = 0x06;
    /// `DEPCMD`: Update Transfer (`DEPUPDTXFER`, `0x07`).
    pub const DEPCMD_UPDATEXFER: u32 = 0x07;
    /// `DEPCMD`: End Transfer (`DEPENDXFER`, `0x08`).
    pub const DEPCMD_ENDXFER: u32 = 0x08;
    /// `DEPCMD`: Start New Configuration (`DEPSTRTCFG`, `0x09`).
    pub const DEPCMD_STARTCFG: u32 = 0x09;

    // DEPCFG Parameter 0 fields
    /// `DEPCFG` parameter 0 endpoint type: Control (`0`).
    pub const DEPCFG_EP_TYPE_CONTROL: u32 = 0 << 1;
    /// `DEPCFG` parameter 0 endpoint type: Bulk (`2`).
    pub const DEPCFG_EP_TYPE_BULK: u32 = 2 << 1;
    /// `DEPCFG` parameter 0 endpoint type: Interrupt (`3`).
    pub const DEPCFG_EP_TYPE_INT: u32 = 3 << 1;
    /// Bit shift for maximum packet size in `DEPCFG` parameter 0.
    pub const DEPCFG_MPS_SHIFT: u32 = 3;
    /// Bit shift for TX FIFO number in `DEPCFG` parameter 0.
    pub const DEPCFG_FIFO_NUM_SHIFT: u32 = 17;
    /// `DEPCFG` parameter 0 configuration action: Initialize (`0`).
    pub const DEPCFG_ACTION_INIT: u32 = 0 << 30;
    /// `DEPCFG` parameter 0 configuration action: Modify (`2`).
    pub const DEPCFG_ACTION_MODIFY: u32 = 2 << 30;

    // DEPCFG Parameter 1 fields
    /// Enable `XferComplete` event generation in `DEPCFG` parameter 1 (bit 8).
    pub const DEPCFG_XFER_CMPL_EN: u32 = 1 << 8;
    /// Enable `XferNotReady` event generation in `DEPCFG` parameter 1 (bit 10).
    pub const DEPCFG_XFER_NRDY_EN: u32 = 1 << 10;
    /// Bit shift for USB endpoint number and direction in `DEPCFG` parameter 1.
    pub const DEPCFG_EP_NUM_SHIFT: u32 = 25;
}

/// Physical endpoint index for EP0 OUT (control).
pub const PHY_EP0_OUT: u8 = 0;
/// Physical endpoint index for EP0 IN (control).
pub const PHY_EP0_IN: u8 = 1;
/// Physical endpoint index for EP1 OUT (CDC data bulk).
pub const PHY_EP1_OUT: u8 = 2;
/// Physical endpoint index for EP1 IN (CDC data bulk).
pub const PHY_EP1_IN: u8 = 3;
/// Physical endpoint index for EP2 IN (CDC notification interrupt).
pub const PHY_EP2_IN: u8 = 5;
