//! MIPI DSI host command path for Qualcomm DSI 6G controllers, plus the
//! device-tree panel command format (`qcom,mdss-dsi-on-command`).
//!
//! Commands are sent over the link the bootloader already trained; PHY and PLL
//! are not touched. TODO(re): confirm controller register offsets on SM6125.

use crate::regio::RegisterIo;

const DSI_CTRL: usize = 0x0004;
const DSI_COMMAND_MODE_DMA_CTRL: usize = 0x003C;
const DSI_DMA_CMD_OFFSET: usize = 0x0048;
const DSI_DMA_CMD_LENGTH: usize = 0x004C;
const DSI_CMD_MODE_DMA_SW_TRIGGER: usize = 0x0090;
const DSI_INT_CTRL: usize = 0x0110;

const CTRL_ENABLE: u32 = 1 << 0;
const CTRL_CMD_MODE_EN: u32 = 1 << 2;
const DMA_CTRL_LOW_POWER: u32 = 1 << 26;
const DMA_CTRL_FROM_MEMORY: u32 = 1 << 28;
/// Odd bits of `DSI_INT_CTRL` are enables; even bits are write-one-to-clear status.
const INT_ENABLE_BITS: u32 = 0xAAAA_AAAA;
const INT_CMD_DMA_DONE: u32 = 1 << 0;

/// DCS "set display brightness".
pub const DCS_SET_DISPLAY_BRIGHTNESS: u8 = 0x51;
/// Generic DCS short write with one parameter.
pub const DT_DCS_SHORT_WRITE_1: u8 = 0x15;
/// DCS short write with no parameter.
pub const DT_DCS_SHORT_WRITE_0: u8 = 0x05;
/// DCS long write.
pub const DT_DCS_LONG_WRITE: u8 = 0x39;

/// Error returned by the DSI command path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DsiError {
    /// The command blob ends in the middle of a record.
    Truncated,
    /// The payload does not fit the packet type or the DMA buffer.
    TooLong,
    /// The controller was not enabled by the bootloader.
    Disabled,
    /// The DMA-done status never appeared.
    Timeout,
}

/// One record of a device-tree panel command sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PanelCommand<'a> {
    /// MIPI DSI data type.
    pub data_type: u8,
    /// Virtual channel.
    pub channel: u8,
    /// Delay the panel needs after this command, in milliseconds.
    pub wait_ms: u8,
    /// Command byte and parameters.
    pub payload: &'a [u8],
}

/// Iterator over a `qcom,mdss-dsi-*-command` property.
///
/// Each record is `dtype, last, vc, ack, wait_ms, len_hi, len_lo, payload`.
#[derive(Debug, Clone)]
pub struct PanelCommands<'a> {
    rest: &'a [u8],
}

impl<'a> PanelCommands<'a> {
    /// Parses `blob` lazily.
    pub const fn new(blob: &'a [u8]) -> Self {
        Self { rest: blob }
    }
}

impl<'a> Iterator for PanelCommands<'a> {
    type Item = Result<PanelCommand<'a>, DsiError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let record = self.rest.split_first_chunk::<7>().and_then(|(head, tail)| {
            let len = usize::from(u16::from_be_bytes([head[5], head[6]]));
            let (payload, rest) = tail.split_at_checked(len)?;
            let command = PanelCommand {
                data_type: head[0],
                channel: head[2],
                wait_ms: head[4],
                payload,
            };
            Some((command, rest))
        });
        match record {
            Some((command, rest)) => {
                self.rest = rest;
                Some(Ok(command))
            }
            None => {
                self.rest = &[];
                Some(Err(DsiError::Truncated))
            }
        }
    }
}

fn is_long(data_type: u8) -> bool {
    matches!(data_type, 0x09 | 0x19 | 0x29 | DT_DCS_LONG_WRITE)
}

/// Builds the controller's DMA image of one packet and returns its length.
///
/// The image is a 4-byte header `(p0|wc_lo, p1|wc_hi, vc|dtype, flags)`, then
/// the long payload padded with `0xFF` to a word boundary.
pub fn encode_packet(command: &PanelCommand<'_>, out: &mut [u8]) -> Result<usize, DsiError> {
    let payload = command.payload;
    let long = is_long(command.data_type);
    let len = if long {
        4 + payload.len().next_multiple_of(4)
    } else {
        4
    };
    if (!long && payload.len() > 2) || len > out.len() || payload.len() > usize::from(u16::MAX) {
        return Err(DsiError::TooLong);
    }
    let out = &mut out[..len];
    out.fill(0xFF);
    if long {
        out[..2].copy_from_slice(&(payload.len() as u16).to_le_bytes());
        out[4..4 + payload.len()].copy_from_slice(payload);
    } else {
        out[0] = payload.first().copied().unwrap_or(0);
        out[1] = payload.get(1).copied().unwrap_or(0);
    }
    out[2] = (command.channel << 6) | (command.data_type & 0x3F);
    out[3] = 0x80 | if long { 0x40 } else { 0 };
    Ok(len)
}

/// Physically contiguous memory the DSI DMA engine can read.
pub trait DmaBuffer {
    /// CPU view of the buffer.
    fn bytes(&mut self) -> &mut [u8];
    /// Address of the buffer as seen by the DSI DMA engine.
    fn device_address(&self) -> u32;
    /// Makes the first `len` bytes visible to the device (cache clean).
    fn sync_for_device(&mut self, len: usize);
}

/// Command path of one DSI controller.
pub struct DsiHost<IO, B> {
    io: IO,
    buffer: B,
}

impl<IO: RegisterIo, B: DmaBuffer> DsiHost<IO, B> {
    /// Wraps a controller window and a DMA buffer.
    pub const fn new(io: IO, buffer: B) -> Self {
        Self { io, buffer }
    }

    /// Sends one command and waits for the DMA engine.
    ///
    /// `low_power` selects LP escape mode (`dsi_lp_mode` sequences).
    pub fn send(
        &mut self,
        command: &PanelCommand<'_>,
        low_power: bool,
        pause: fn(),
    ) -> Result<(), DsiError> {
        let ctrl = self.io.read(DSI_CTRL);
        if ctrl & CTRL_ENABLE == 0 || ctrl == u32::MAX {
            return Err(DsiError::Disabled);
        }
        let len = encode_packet(command, self.buffer.bytes())?;
        self.buffer.sync_for_device(len);

        let enables = self.io.read(DSI_INT_CTRL) & INT_ENABLE_BITS;
        self.io.write(DSI_INT_CTRL, enables | INT_CMD_DMA_DONE);
        self.io.write(DSI_CTRL, ctrl | CTRL_CMD_MODE_EN);
        let mode = if low_power { DMA_CTRL_LOW_POWER } else { 0 };
        self.io
            .write(DSI_COMMAND_MODE_DMA_CTRL, DMA_CTRL_FROM_MEMORY | mode);
        self.io
            .write(DSI_DMA_CMD_OFFSET, self.buffer.device_address());
        self.io.write(DSI_DMA_CMD_LENGTH, len as u32);
        self.io.barrier();
        self.io.write(DSI_CMD_MODE_DMA_SW_TRIGGER, 1);

        let done = self.io.poll(
            DSI_INT_CTRL,
            INT_CMD_DMA_DONE,
            INT_CMD_DMA_DONE,
            10_000,
            pause,
        );
        self.io.write(DSI_INT_CTRL, enables | INT_CMD_DMA_DONE);
        self.io.write(DSI_CTRL, ctrl);
        if done {
            Ok(())
        } else {
            Err(DsiError::Timeout)
        }
    }

    /// Sends a whole device-tree sequence, honouring the per-command delays.
    pub fn send_sequence(
        &mut self,
        blob: &[u8],
        low_power: bool,
        pause: fn(),
        delay_ms: fn(u32),
    ) -> Result<(), DsiError> {
        for command in PanelCommands::new(blob) {
            let command = command?;
            self.send(&command, low_power, pause)?;
            if command.wait_ms != 0 {
                delay_ms(u32::from(command.wait_ms));
            }
        }
        Ok(())
    }

    /// Sets panel brightness over DCS (16-bit value, most significant byte first).
    ///
    /// TODO(re): confirm byte order and width on the ginkgo panels.
    pub fn set_brightness(&mut self, level: u16, pause: fn()) -> Result<(), DsiError> {
        let [high, low] = level.to_be_bytes();
        let payload = [DCS_SET_DISPLAY_BRIGHTNESS, high, low];
        let command = PanelCommand {
            data_type: DT_DCS_LONG_WRITE,
            channel: 0,
            wait_ms: 0,
            payload: &payload,
        };
        self.send(&command, false, pause)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// First commands of the stock Tianma NT36672A on/off sequences (DTBO 14).
    const SEQUENCE: &[u8] = &[
        0x15, 1, 0, 0, 0, 0, 2, 0xff, 0x25, // register page select
        0x05, 1, 0, 0, 0x50, 0, 2, 0x11, 0x00, // sleep out, 80 ms
        0x39, 1, 0, 0, 0, 0, 3, 0x68, 0x04, 0x03,
    ];

    #[test]
    fn parses_stock_panel_records() {
        let commands: std::vec::Vec<_> =
            PanelCommands::new(SEQUENCE).map(Result::unwrap).collect();
        assert_eq!(commands.len(), 3);
        assert_eq!(commands[0].payload, [0xff, 0x25]);
        assert_eq!(commands[1].wait_ms, 80);
        assert_eq!(commands[2].data_type, DT_DCS_LONG_WRITE);
        let mut cut = PanelCommands::new(&SEQUENCE[..SEQUENCE.len() - 1]);
        assert_eq!(cut.by_ref().nth(2), Some(Err(DsiError::Truncated)));
        assert_eq!(cut.next(), None);
    }

    #[test]
    fn encodes_short_and_long_packets() {
        let mut out = [0u8; 16];
        let mut commands = PanelCommands::new(SEQUENCE).map(Result::unwrap);
        let short = commands.next().unwrap();
        assert_eq!(encode_packet(&short, &mut out), Ok(4));
        assert_eq!(out[..4], [0xff, 0x25, 0x15, 0x80]);
        let long = commands.nth(1).unwrap();
        assert_eq!(encode_packet(&long, &mut out), Ok(8));
        assert_eq!(out[..8], [3, 0, 0x39, 0xc0, 0x68, 0x04, 0x03, 0xff]);
        assert_eq!(encode_packet(&long, &mut out[..4]), Err(DsiError::TooLong));
    }
}
