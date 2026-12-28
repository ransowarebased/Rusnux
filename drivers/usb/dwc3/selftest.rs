//! Hardware-free self-tests for DWC3, CDC-ACM descriptors, QSCRATCH, and QUSB2 profiles.

use crate::gadget::cdc::{
    build_config_desc, encode_string_desc, CdcAcmState, UsbSetupPacket,
    CDC_REQ_SET_CONTROL_LINE_STATE, USB_CONFIG_DESC_LEN, USB_DESC_CONFIGURATION, USB_DESC_DEVICE,
    USB_DEVICE_DESC_BYTES, USB_REQ_GET_DESCRIPTOR, USB_REQ_SET_ADDRESS, USB_REQ_SET_CONFIGURATION,
};

use super::regs::bits::{DCFG_SPEED_HIGH, GEVNTSIZ_INTMASK, GUSB2PHYCFG_SUSPENDUSB20};
use super::{ring_len, ring_pop, ring_push, Dwc3Profile, TX_LOG_CAPACITY};

/// Hardware-free self-test verifying CDC-ACM descriptors, HS/FS patching,
/// UTF-16LE string encoding, SETUP parsing, EP0 state transitions, and ring wraparound.
/// Uses minimal stack (< 512 bytes) so it is safe to run inside early EL1 kernels.
pub fn selftest_usb() -> bool {
    // 1. Device Descriptor (18 B) & VID/PID check
    if USB_DEVICE_DESC_BYTES.len() != 18
        || USB_DEVICE_DESC_BYTES[0] != 18
        || USB_DEVICE_DESC_BYTES[1] != USB_DESC_DEVICE
        || USB_DEVICE_DESC_BYTES[4] != 0x02
        || USB_DEVICE_DESC_BYTES[7] != 64
        || u16::from_le_bytes([USB_DEVICE_DESC_BYTES[8], USB_DEVICE_DESC_BYTES[9]]) != 0x1D6B
        || u16::from_le_bytes([USB_DEVICE_DESC_BYTES[10], USB_DEVICE_DESC_BYTES[11]]) != 0x0104
        || USB_DEVICE_DESC_BYTES[17] != 1
    {
        return false;
    }

    // 2. Configuration Descriptor (67 B exact) + sub-descriptor walk + HS/FS patch
    let mut cfg = [0u8; USB_CONFIG_DESC_LEN];
    build_config_desc(true, &mut cfg);
    if cfg.len() != 67
        || cfg[0] != 9
        || cfg[1] != USB_DESC_CONFIGURATION
        || u16::from_le_bytes([cfg[2], cfg[3]]) != 67
        || cfg[4] != 2
        || u16::from_le_bytes([cfg[57], cfg[58]]) != 512
        || u16::from_le_bytes([cfg[64], cfg[65]]) != 512
    {
        return false;
    }
    let mut off = 0usize;
    let mut desc_count = 0usize;
    while off < cfg.len() {
        let len = cfg[off] as usize;
        if len == 0 || off + len > cfg.len() {
            return false;
        }
        off += len;
        desc_count += 1;
    }
    if off != 67 || desc_count != 10 {
        return false;
    }
    build_config_desc(false, &mut cfg);
    if u16::from_le_bytes([cfg[57], cfg[58]]) != 64 || u16::from_le_bytes([cfg[64], cfg[65]]) != 64
    {
        return false;
    }

    // 3. UTF-16LE string descriptors
    let mut str_buf = [0u8; 64];
    if encode_string_desc(0, &mut str_buf) != Some(4)
        || str_buf[2] != 0x09
        || str_buf[3] != 0x04
        || encode_string_desc(1, &mut str_buf) != Some(2 + "Rusnux".len() * 2)
        || &str_buf[2..14] != b"R\0u\0s\0n\0u\0x\0"
        || encode_string_desc(2, &mut str_buf) != Some(2 + "Rusnux USB Console".len() * 2)
        || encode_string_desc(3, &mut str_buf) != Some(2 + 10 * 2)
        || str_buf[2] != b'g'
        || encode_string_desc(99, &mut str_buf).is_some()
    {
        return false;
    }

    // 4. UsbSetupPacket parsing
    if UsbSetupPacket::parse(&[0; 7]).is_some() {
        return false;
    }
    let raw_setup = [0x80, USB_REQ_GET_DESCRIPTOR, 0x00, 0x01, 0x00, 0x00, 0x12, 0x00];
    let Some(pkt) = UsbSetupPacket::parse(&raw_setup) else {
        return false;
    };
    if !pkt.is_in() || pkt.desc_type() != USB_DESC_DEVICE || pkt.w_length != 18 {
        return false;
    }

    // 5. EP0 CDC-ACM state transitions
    let mut st = CdcAcmState::new();
    let set_addr = UsbSetupPacket {
        bm_request_type: 0x00,
        b_request: USB_REQ_SET_ADDRESS,
        w_value: 7,
        w_index: 0,
        w_length: 0,
    };
    let set_cfg = UsbSetupPacket {
        bm_request_type: 0x00,
        b_request: USB_REQ_SET_CONFIGURATION,
        w_value: 1,
        w_index: 0,
        w_length: 0,
    };
    let set_dtr = UsbSetupPacket {
        bm_request_type: 0x21,
        b_request: CDC_REQ_SET_CONTROL_LINE_STATE,
        w_value: 0x03,
        w_index: 0,
        w_length: 0,
    };
    if !st.handle_setup(pkt)
        || !st.handle_setup(set_addr)
        || st.address != 7
        || !st.handle_setup(set_cfg)
        || st.configuration != 1
        || !st.handle_setup(set_dtr)
        || !st.dtr_asserted
        || !st.rts_asserted
    {
        return false;
    }
    let coding = [0x00, 0x10, 0x0E, 0x00, 0x00, 0x00, 0x08]; // 921600 8N1
    st.set_line_coding(&coding);
    if st.baud_rate != 921_600 || st.line_coding != coding {
        return false;
    }
    st.reset();
    if st.address != 0 || st.configuration != 0 || st.dtr_asserted {
        return false;
    }

    // 6. TX ring wraparound & capacity bound (stack-safe small buffer)
    if TX_LOG_CAPACITY != 16_384 {
        return false;
    }
    let mut ring = [0u8; 8];
    let (mut head, mut tail) = (0usize, 0usize);
    let mut out = [0u8; 8];
    if ring_push(&mut ring, &mut head, tail, b"12345") != 5 {
        return false;
    }
    if ring_pop(&ring, head, &mut tail, &mut out[..4]) != 4 || &out[..4] != b"1234" {
        return false;
    }
    if ring_push(&mut ring, &mut head, tail, b"abcdef") != 6 {
        return false;
    }
    if ring_len(ring.len(), head, tail) != 7 {
        return false;
    }
    if ring_pop(&ring, head, &mut tail, &mut out) != 7 || &out[..7] != b"5abcdef" {
        return false;
    }

    // 7. QSCRATCH profile & DWC3 HS-only/masking constants sanity check
    let sm = Dwc3Profile::sm6125();
    let Some(q) = sm.qscratch else {
        return false;
    };
    if q.base != 0x04EF_8800
        || q.general_cfg_off != 0x08
        || q.hs_phy_ctrl_off != 0x10
        || q.ram1_off != 0x28
        || q.general_cfg_set_bits != 0x06
        || q.ram1_set_bits != 0x18
        || q.utmi_mux_bit != 0x100
        || q.utmi_mux_cfg_bits != 0x009
        || q.vbus_valid_bit != 0x0010_0000
        || q.sw_sessvld_sel_bit != 0
        || GEVNTSIZ_INTMASK != (1 << 31)
        || GUSB2PHYCFG_SUSPENDUSB20 != (1 << 6)
        || DCFG_SPEED_HIGH != 0
    {
        return false;
    }

    // 8. QUSB2 PHY profile metadata sanity check (DTB #8 + qusb_phy_init SM6125)
    let Some(phy) = sm.qusb2_phy else {
        return false;
    };
    phy.base == 0x0161_3000
        && phy.tcsr_clamp_addr == 0x003C_B250
        && phy.bcr_reset_addr == 0x0141_C000
        && phy.powerdown_off == 0xB4
        && phy.powerdown_enable == 0x23
        && phy.powerdown_release == 0x22
        && phy.utmi_ctrl_off == 0xC4
        && phy.pll_clk_en_off == 0x04
        && phy.pll_clk_en_bit == 0x80
        && phy.is_cmos_clk_scheme
        && phy.pll_status_off == 0x38
        && phy.pll_lock_bit == 0x20
        && phy.init_seq.len() == 11
        && phy.init_seq[0] == (0xF8, 0x80)
        && phy.init_seq[10] == (0x00, 0x18)
}
