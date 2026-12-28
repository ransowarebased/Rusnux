//! DWC3 EP0 control state machine, CDC-ACM endpoint setup, and event dispatch.

use core::ptr::read_volatile;

use crate::gadget::cdc::{
    build_config_desc, encode_string_desc, UsbSetupPacket, CDC_REQ_GET_LINE_CODING,
    CDC_REQ_SET_CONTROL_LINE_STATE, CDC_REQ_SET_LINE_CODING, USB_CONFIG_DESC_LEN,
    USB_DESC_CONFIGURATION, USB_DESC_DEVICE, USB_DESC_STRING, USB_DEVICE_DESC_BYTES,
    USB_MAXPKT_EP0, USB_MAXPKT_INT_NOTIFY, USB_REQ_CLEAR_FEATURE, USB_REQ_GET_CONFIGURATION,
    USB_REQ_GET_DESCRIPTOR, USB_REQ_GET_INTERFACE, USB_REQ_GET_STATUS, USB_REQ_SET_ADDRESS,
    USB_REQ_SET_CONFIGURATION, USB_REQ_SET_INTERFACE, USB_REQ_TYPE_CLASS, USB_REQ_TYPE_STANDARD,
};

use super::regs::{bits::*, reg, PHY_EP0_IN, PHY_EP0_OUT, PHY_EP1_IN, PHY_EP1_OUT, PHY_EP2_IN};
use super::trb::{Dwc3Event, Dwc3Trb, BULK_DMA_BUF_SIZE, EP0_DATA_BUF_SIZE, EVT_RING_WORDS};
use super::{Dwc3Controller, Dwc3Error, EP_COUNT};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Ep0Phase {
    Setup,
    DataIn,
    DataOut,
    StatusIn,
    StatusOut,
}

impl Dwc3Controller {
    pub(super) fn stall_ep0_and_rearm(&mut self) {
        let _ = self.ep_cmd(PHY_EP0_OUT, DEPCMD_SETSTALL, 0, 0, 0);
        self.ep_active[PHY_EP0_OUT as usize] = false;
        self.ep_active[PHY_EP0_IN as usize] = false;
        let _ = self.arm_ep0_setup();
    }

    pub(super) fn arm_ep0_setup(&mut self) -> Result<(), Dwc3Error> {
        self.ep0_phase = Ep0Phase::Setup;
        self.clean_inv_buf(self.ep0_setup_buf.0.as_ptr(), self.ep0_setup_buf.0.len());
        let buf_pa = self.ep0_setup_buf.0.as_ptr() as u64;
        // DWC3 strict revisions require EP0 SETUP TRB length >= 8 and a multiple of
        // bMaxPacketSize0 (64 B). ep0_setup_buf is 64 B and 64-byte aligned.
        self.ep0_out_trb.0 = Dwc3Trb::make(
            buf_pa,
            u32::from(USB_MAXPKT_EP0),
            Dwc3Trb::CTRL_TRBCTL_CTL_SETUP,
            true,
            true,
        );
        self.clean_buf(&self.ep0_out_trb.0, core::mem::size_of::<Dwc3Trb>());
        let trb_pa = core::ptr::from_ref(&self.ep0_out_trb.0) as u64;
        self.start_xfer(PHY_EP0_OUT, trb_pa)
    }

    fn arm_ep0_data_in(&mut self, len: usize) -> Result<(), Dwc3Error> {
        self.ep0_phase = Ep0Phase::DataIn;
        if len > 0 {
            self.clean_buf(self.ep0_data_buf.0.as_ptr(), len);
        }
        let buf_pa = self.ep0_data_buf.0.as_ptr() as u64;
        self.ep0_in_trb.0 = Dwc3Trb::make(
            buf_pa,
            len as u32,
            Dwc3Trb::CTRL_TRBCTL_CTL_DATA,
            true,
            true,
        );
        self.clean_buf(&self.ep0_in_trb.0, core::mem::size_of::<Dwc3Trb>());
        let trb_pa = core::ptr::from_ref(&self.ep0_in_trb.0) as u64;
        self.start_xfer(PHY_EP0_IN, trb_pa)
    }

    fn arm_ep0_data_out(&mut self, w_len: usize) -> Result<(), Dwc3Error> {
        self.ep0_phase = Ep0Phase::DataOut;
        // DWC3 requires Control Data OUT TRB size rounded up to bMaxPacketSize0 (64 B).
        let aligned_len =
            w_len.div_ceil(USB_MAXPKT_EP0 as usize).max(1) * USB_MAXPKT_EP0 as usize;
        let xfer_len = aligned_len.min(self.ep0_data_buf.0.len());
        self.clean_inv_buf(self.ep0_data_buf.0.as_ptr(), xfer_len);
        let buf_pa = self.ep0_data_buf.0.as_ptr() as u64;
        self.ep0_out_trb.0 = Dwc3Trb::make(
            buf_pa,
            xfer_len as u32,
            Dwc3Trb::CTRL_TRBCTL_CTL_DATA,
            true,
            true,
        );
        self.clean_buf(&self.ep0_out_trb.0, core::mem::size_of::<Dwc3Trb>());
        let trb_pa = core::ptr::from_ref(&self.ep0_out_trb.0) as u64;
        self.start_xfer(PHY_EP0_OUT, trb_pa)
    }

    fn arm_ep0_status_in(&mut self, three_stage: bool) -> Result<(), Dwc3Error> {
        self.ep0_phase = Ep0Phase::StatusIn;
        let ctl = if three_stage {
            Dwc3Trb::CTRL_TRBCTL_CTL_STATUS3
        } else {
            Dwc3Trb::CTRL_TRBCTL_CTL_STATUS2
        };
        let buf_pa = self.ep0_data_buf.0.as_ptr() as u64;
        self.ep0_in_trb.0 = Dwc3Trb::make(buf_pa, 0, ctl, true, true);
        self.clean_buf(&self.ep0_in_trb.0, core::mem::size_of::<Dwc3Trb>());
        let trb_pa = core::ptr::from_ref(&self.ep0_in_trb.0) as u64;
        self.start_xfer(PHY_EP0_IN, trb_pa)
    }

    fn arm_ep0_status_out(&mut self) -> Result<(), Dwc3Error> {
        self.ep0_phase = Ep0Phase::StatusOut;
        let buf_pa = self.ep0_data_buf.0.as_ptr() as u64;
        self.ep0_out_trb.0 = Dwc3Trb::make(buf_pa, 0, Dwc3Trb::CTRL_TRBCTL_CTL_STATUS3, true, true);
        self.clean_buf(&self.ep0_out_trb.0, core::mem::size_of::<Dwc3Trb>());
        let trb_pa = core::ptr::from_ref(&self.ep0_out_trb.0) as u64;
        self.start_xfer(PHY_EP0_OUT, trb_pa)
    }

    fn disable_data_eps(&mut self) {
        self.configured = false;
        self.end_xfer(PHY_EP1_OUT);
        self.end_xfer(PHY_EP1_IN);
        self.end_xfer(PHY_EP2_IN);
        self.tx_in_flight = false;
        // SAFETY: `self.profile.base` is assumed to map valid, writable DWC3 MMIO (checked by callers after init).
        unsafe { self.wr32(reg::DALEPENA, (1 << PHY_EP0_OUT) | (1 << PHY_EP0_IN)) };
    }

    fn configure_cdc_data_eps(&mut self) -> Result<(), Dwc3Error> {
        let bulk_mps = self.bulk_max_packet();
        // STARTCFG(2) preserves EP0 OUT/IN transfer resources (0 and 1).
        self.ep_cmd(
            PHY_EP0_OUT,
            DEPCMD_STARTCFG | (2u32 << DEPCMD_RSC_IDX_SHIFT),
            0,
            0,
            0,
        )?;
        self.configure_ep(
            PHY_EP1_OUT,
            DEPCFG_EP_TYPE_BULK,
            bulk_mps,
            0,
            DEPCFG_ACTION_INIT,
        )?;
        self.configure_ep(
            PHY_EP1_IN,
            DEPCFG_EP_TYPE_BULK,
            bulk_mps,
            1,
            DEPCFG_ACTION_INIT,
        )?;
        self.configure_ep(
            PHY_EP2_IN,
            DEPCFG_EP_TYPE_INT,
            USB_MAXPKT_INT_NOTIFY,
            2,
            DEPCFG_ACTION_INIT,
        )?;
        self.ep_cmd(PHY_EP1_OUT, DEPCMD_SETTRANSFRESOURCE, 1, 0, 0)?;
        self.ep_cmd(PHY_EP1_IN, DEPCMD_SETTRANSFRESOURCE, 1, 0, 0)?;
        self.ep_cmd(PHY_EP2_IN, DEPCMD_SETTRANSFRESOURCE, 1, 0, 0)?;
        // SAFETY: `self.profile.base` is assumed to map valid, writable DWC3 MMIO (checked during init).
        unsafe {
            self.wr32(
                reg::DALEPENA,
                (1 << PHY_EP0_OUT)
                    | (1 << PHY_EP0_IN)
                    | (1 << PHY_EP1_OUT)
                    | (1 << PHY_EP1_IN)
                    | (1 << PHY_EP2_IN),
            );
        }
        self.configured = true;
        self.tx_in_flight = false;
        let _ = self.arm_ep1_out();
        Ok(())
    }

    fn arm_ep1_out(&mut self) -> Result<(), Dwc3Error> {
        if !self.configured || self.ep_active[PHY_EP1_OUT as usize] {
            return Ok(());
        }
        self.clean_inv_buf(self.ep1_out_buf.0.as_ptr(), BULK_DMA_BUF_SIZE);
        let buf_pa = self.ep1_out_buf.0.as_ptr() as u64;
        self.ep1_out_trb.0 = Dwc3Trb::normal(buf_pa, BULK_DMA_BUF_SIZE as u32, true, true);
        self.clean_buf(&self.ep1_out_trb.0, core::mem::size_of::<Dwc3Trb>());
        let trb_pa = core::ptr::from_ref(&self.ep1_out_trb.0) as u64;
        self.start_xfer(PHY_EP1_OUT, trb_pa)
    }

    fn handle_device_reset(&mut self) {
        self.dev_reset_cnt = self.dev_reset_cnt.wrapping_add(1);
        self.disable_data_eps();
        self.end_xfer(PHY_EP0_IN);
        if !(self.ep0_phase == Ep0Phase::Setup && self.ep_active[PHY_EP0_OUT as usize]) {
            self.end_xfer(PHY_EP0_OUT);
        }
        self.set_dev_addr(0);
        self.cdc_state.reset();
        if !self.ep_active[PHY_EP0_OUT as usize] {
            let _ = self.arm_ep0_setup();
        }
    }

    fn handle_connect_done(&mut self) {
        let speed = self.device_status() & DSTS_CONNECTSPD_MASK;
        self.high_speed = speed == DSTS_SPEED_HIGH;
        // Re-affirm EP0 max packet size (64 B for both HS and FS) with Modify action.
        let _ = self.configure_ep(
            PHY_EP0_OUT,
            DEPCFG_EP_TYPE_CONTROL,
            USB_MAXPKT_EP0,
            0,
            DEPCFG_ACTION_MODIFY,
        );
        let _ = self.configure_ep(
            PHY_EP0_IN,
            DEPCFG_EP_TYPE_CONTROL,
            USB_MAXPKT_EP0,
            0,
            DEPCFG_ACTION_MODIFY,
        );
    }

    fn handle_setup(&mut self) {
        self.setup_cnt = self.setup_cnt.wrapping_add(1);
        self.inv_buf(self.ep0_setup_buf.0.as_ptr(), self.ep0_setup_buf.0.len());
        let Some(setup) = UsbSetupPacket::parse(&self.ep0_setup_buf.0[..8]) else {
            self.stall_ep0_and_rearm();
            return;
        };
        self.pending_setup = setup;

        let req_type = setup.req_type();
        let w_len = setup.w_length as usize;

        if req_type == USB_REQ_TYPE_STANDARD {
            match setup.b_request {
                USB_REQ_GET_DESCRIPTOR => {
                    let desc_len = match setup.desc_type() {
                        USB_DESC_DEVICE => {
                            self.ep0_data_buf.0[..USB_DEVICE_DESC_BYTES.len()]
                                .copy_from_slice(&USB_DEVICE_DESC_BYTES);
                            Some(USB_DEVICE_DESC_BYTES.len())
                        }
                        USB_DESC_CONFIGURATION => {
                            let mut cfg = [0u8; USB_CONFIG_DESC_LEN];
                            build_config_desc(self.high_speed, &mut cfg);
                            self.ep0_data_buf.0[..USB_CONFIG_DESC_LEN].copy_from_slice(&cfg);
                            Some(USB_CONFIG_DESC_LEN)
                        }
                        USB_DESC_STRING => {
                            encode_string_desc(setup.desc_index(), &mut self.ep0_data_buf.0)
                        }
                        // Device Qualifier / BOS / unknown: stall cleanly (USB 2.0 spec).
                        _ => None,
                    };
                    if let Some(n) = desc_len {
                        let send = n.min(w_len).min(EP0_DATA_BUF_SIZE);
                        let _ = self.arm_ep0_data_in(send);
                    } else {
                        self.stall_ep0_and_rearm();
                    }
                }
                USB_REQ_SET_ADDRESS => {
                    let addr = (setup.w_value & 0x7F) as u8;
                    self.cdc_state.address = addr;
                    // On DWC3, DCFG.DEVADDR must be updated BEFORE the Status stage.
                    self.set_dev_addr(addr);
                    let _ = self.arm_ep0_status_in(false);
                }
                USB_REQ_SET_CONFIGURATION => {
                    let cfg = (setup.w_value & 0xFF) as u8;
                    if cfg == 0 {
                        self.cdc_state.configuration = 0;
                        self.disable_data_eps();
                        let _ = self.arm_ep0_status_in(false);
                    } else if cfg == 1 {
                        self.cdc_state.configuration = 1;
                        if self.configure_cdc_data_eps().is_ok() {
                            let _ = self.arm_ep0_status_in(false);
                        } else {
                            self.stall_ep0_and_rearm();
                        }
                    } else {
                        self.stall_ep0_and_rearm();
                    }
                }
                USB_REQ_GET_CONFIGURATION => {
                    self.ep0_data_buf.0[0] = self.cdc_state.configuration;
                    let _ = self.arm_ep0_data_in(w_len.min(1));
                }
                USB_REQ_GET_STATUS => {
                    self.ep0_data_buf.0[0] = 0;
                    self.ep0_data_buf.0[1] = 0;
                    let _ = self.arm_ep0_data_in(w_len.min(2));
                }
                USB_REQ_GET_INTERFACE => {
                    self.ep0_data_buf.0[0] = 0;
                    let _ = self.arm_ep0_data_in(w_len.min(1));
                }
                USB_REQ_SET_INTERFACE | USB_REQ_CLEAR_FEATURE => {
                    let _ = self.arm_ep0_status_in(false);
                }
                _ => self.stall_ep0_and_rearm(),
            }
        } else if req_type == USB_REQ_TYPE_CLASS {
            match setup.b_request {
                CDC_REQ_SET_CONTROL_LINE_STATE => {
                    let _ = self.cdc_state.handle_setup(setup);
                    let _ = self.arm_ep0_status_in(false);
                }
                CDC_REQ_GET_LINE_CODING => {
                    self.ep0_data_buf.0[..7].copy_from_slice(&self.cdc_state.line_coding);
                    let _ = self.arm_ep0_data_in(w_len.min(7));
                }
                CDC_REQ_SET_LINE_CODING => {
                    if w_len > 0 && w_len <= EP0_DATA_BUF_SIZE {
                        let _ = self.arm_ep0_data_out(w_len);
                    } else {
                        let _ = self.arm_ep0_status_in(false);
                    }
                }
                _ => self.stall_ep0_and_rearm(),
            }
        } else {
            self.stall_ep0_and_rearm();
        }
    }

    fn handle_ep_complete(&mut self, ep: u8) {
        if (ep as usize) < EP_COUNT {
            self.ep_active[ep as usize] = false;
        }
        match ep {
            PHY_EP0_OUT => match self.ep0_phase {
                Ep0Phase::Setup => self.handle_setup(),
                Ep0Phase::DataOut => {
                    self.inv_buf(self.ep0_data_buf.0.as_ptr(), EP0_DATA_BUF_SIZE);
                    if self.pending_setup.b_request == CDC_REQ_SET_LINE_CODING {
                        self.cdc_state.set_line_coding(&self.ep0_data_buf.0[..7]);
                    }
                    let _ = self.arm_ep0_status_in(true);
                }
                Ep0Phase::StatusOut => {
                    let _ = self.arm_ep0_setup();
                }
                _ => {
                    let _ = self.arm_ep0_setup();
                }
            },
            PHY_EP0_IN => match self.ep0_phase {
                Ep0Phase::DataIn => {
                    let _ = self.arm_ep0_status_out();
                }
                Ep0Phase::StatusIn => {
                    let _ = self.arm_ep0_setup();
                    let _ = self.flush_tx_dma();
                }
                _ => {
                    let _ = self.arm_ep0_setup();
                }
            },
            PHY_EP1_IN => {
                self.tx_in_flight = false;
                let _ = self.flush_tx_dma();
            }
            PHY_EP1_OUT => {
                self.inv_buf(&self.ep1_out_trb.0, core::mem::size_of::<Dwc3Trb>());
                self.inv_buf(self.ep1_out_buf.0.as_ptr(), BULK_DMA_BUF_SIZE);
                let rem = (self.ep1_out_trb.0.size & 0x00FF_FFFF) as usize;
                let got = BULK_DMA_BUF_SIZE.saturating_sub(rem);
                if got > 0 {
                    let mut tmp = [0u8; BULK_DMA_BUF_SIZE];
                    tmp[..got].copy_from_slice(&self.ep1_out_buf.0[..got]);
                    self.enqueue_rx(&tmp[..got]);
                }
                let _ = self.arm_ep1_out();
            }
            _ => {}
        }
    }

    fn handle_event(&mut self, ev: Dwc3Event) {
        match ev {
            Dwc3Event::DeviceDisconnect => {
                self.disable_data_eps();
                self.cdc_state.reset();
            }
            Dwc3Event::DeviceReset => {
                self.handle_device_reset();
            }
            Dwc3Event::ConnectDone => {
                self.handle_connect_done();
            }
            Dwc3Event::EpComplete { ep, .. } => {
                self.handle_ep_complete(ep);
            }
            Dwc3Event::EpNotReady { ep } => {
                if (ep == PHY_EP0_OUT || ep == PHY_EP0_IN)
                    && self.ep0_phase == Ep0Phase::Setup
                    && !self.ep_active[PHY_EP0_OUT as usize]
                {
                    let _ = self.arm_ep0_setup();
                }
            }
            Dwc3Event::Raw(_) => {}
        }
    }

    /// Drains and processes pending hardware event words from the event ring.
    pub fn drain_events(&mut self, out: &mut [Dwc3Event]) -> usize {
        if self.core_id == 0 {
            return 0;
        }
        // SAFETY: `self.core_id != 0` implies `init_device_mode*` probed `self.profile.base` as valid DWC3 MMIO.
        let count_bytes = unsafe { self.rd32(reg::GEVNTCOUNT0) } & 0xFFFF;
        let words = (count_bytes as usize / 4).min(out.len());
        if words == 0 {
            return 0;
        }
        // Invalidate the event ring before reading DMA-written words.
        self.inv_buf(
            self.evt_ring.0.as_ptr(),
            EVT_RING_WORDS * core::mem::size_of::<u32>(),
        );
        for slot in out.iter_mut().take(words) {
            // SAFETY: `self.evt_idx` is always kept `< EVT_RING_WORDS` by modulo wrapping.
            let raw = unsafe { read_volatile(&self.evt_ring.0[self.evt_idx]) };
            self.evt_idx = (self.evt_idx + 1) % EVT_RING_WORDS;
            *slot = Dwc3Event::decode(raw);
        }
        self.evt_words_cnt = self.evt_words_cnt.wrapping_add(words as u32);
        // SAFETY: `self.core_id != 0` implies `self.profile.base` maps valid, writable DWC3 MMIO.
        unsafe { self.wr32(reg::GEVNTCOUNT0, (words * 4) as u32) };

        for &ev in &out[..words] {
            self.handle_event(ev);
        }
        words
    }
}
