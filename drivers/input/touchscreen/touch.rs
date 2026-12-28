//! Multi-touch controller trait, packet frame decoders, and panel descriptors.

use crate::evdev::{AbsCode, InputEvent, InputEventQueue, KeyCode};
use crate::InputError;

/// Supported touchscreen controller IC families.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TouchVariant {
    /// Goodix GT9886 I2C touch controller.
    GoodixGt9886,
    /// Goodix GT9xx family I2C touch controller.
    GoodixGt9xx,
    /// Novatek NT36xxx family SPI touch controller.
    NovatekNt36xxx,
    /// FocalTech FT8xxx family I2C touch controller.
    FocalTechFt8xxx,
}

/// Static panel and bus descriptor for a touchscreen controller variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TouchDescriptor {
    /// Controller IC family variant.
    pub variant: TouchVariant,
    /// Human-readable driver/variant name.
    pub name: &'static str,
    /// Device-tree `compatible` string for this controller.
    pub compatible: &'static str,
    /// Default 7-bit I2C slave address (unused for SPI variants).
    pub i2c_addr: u16,
    /// Maximum reported horizontal coordinate in pixels.
    pub max_x: u16,
    /// Maximum reported vertical coordinate in pixels.
    pub max_y: u16,
    /// Maximum simultaneous touch contacts supported.
    pub max_contacts: u8,
    /// Placeholder TLMM GPIO numbers (TODO(re): verify on SM6125).
    pub irq_gpio: Option<u16>,
    /// Optional reset TLMM GPIO number (TODO(re): verify on SM6125).
    pub reset_gpio: Option<u16>,
    /// `true` if the controller communicates over SPI instead of I2C.
    pub uses_spi: bool,
}

/// Known touch IC variants shipped on Redmi Note 8 (`ginkgo`) panels.
// TODO(re): verify on SM6125 — confirm exact I2C/SPI bus, addresses, and IRQ/reset GPIOs
// from stock_boot/dtb and dtbo_idx=14.
pub const GINKGO_TOUCH_VARIANTS: [TouchDescriptor; 4] = [
    TouchDescriptor {
        variant: TouchVariant::GoodixGt9886,
        name: "goodix-gt9886",
        compatible: "goodix,gt9886",
        i2c_addr: 0x5D,
        max_x: 1080,
        max_y: 2340,
        max_contacts: 10,
        irq_gpio: None,
        reset_gpio: None,
        uses_spi: false,
    },
    TouchDescriptor {
        variant: TouchVariant::GoodixGt9xx,
        name: "goodix-gt9xx",
        compatible: "goodix,gt9xx",
        i2c_addr: 0x14,
        max_x: 1080,
        max_y: 2340,
        max_contacts: 10,
        irq_gpio: None,
        reset_gpio: None,
        uses_spi: false,
    },
    TouchDescriptor {
        variant: TouchVariant::NovatekNt36xxx,
        name: "novatek-nt36xxx",
        compatible: "novatek,NVT-ts",
        i2c_addr: 0x62,
        max_x: 1080,
        max_y: 2340,
        max_contacts: 10,
        irq_gpio: None,
        reset_gpio: None,
        uses_spi: true,
    },
    TouchDescriptor {
        variant: TouchVariant::FocalTechFt8xxx,
        name: "focaltech-ft8xxx",
        compatible: "focaltech,fts",
        i2c_addr: 0x38,
        max_x: 1080,
        max_y: 2340,
        max_contacts: 10,
        irq_gpio: None,
        reset_gpio: None,
        uses_spi: false,
    },
];

/// Decoded single multi-touch contact record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TouchPoint {
    /// Type-B multi-touch slot index.
    pub slot: u8,
    /// Persistent tracking ID while active, or `-1` on release.
    pub tracking_id: i32,
    /// Horizontal contact coordinate.
    pub x: u16,
    /// Vertical contact coordinate.
    pub y: u16,
    /// Contact pressure reading (controller-specific scale).
    pub pressure: u8,
    /// Contact major ellipse axis / touch area reading.
    pub touch_major: u8,
    /// `true` while the finger is down or moving; `false` on lift-off.
    pub active: bool,
}

/// Hardware-agnostic multi-touch controller driver interface.
pub trait TouchController {
    /// Returns the static descriptor for the detected panel controller.
    fn descriptor(&self) -> &TouchDescriptor;
    /// Initializes the touch controller hardware.
    fn init(&mut self) -> Result<(), InputError>;
    /// Reads the controller firmware version identifier.
    fn read_firmware_version(&mut self) -> Result<u32, InputError>;
    /// Polls active/updated contact points into `out` and returns the count written.
    fn poll_points(&mut self, out: &mut [TouchPoint]) -> Result<usize, InputError>;
    /// Places the controller into a low-power suspend state.
    fn suspend(&mut self) -> Result<(), InputError>;
    /// Restores the controller from suspend.
    fn resume(&mut self) -> Result<(), InputError>;
}

/// Convert a slice of multi-touch points into standard evdev Type-B MT events.
/// Returns the number of events written into `out`.
pub fn emit_mt_events(
    points: &[TouchPoint],
    out: &mut [InputEvent],
    tv_sec: i64,
    tv_usec: i64,
) -> usize {
    let mut n = 0usize;
    let mut any_active = false;
    let mut push = |ev: InputEvent| {
        if n < out.len() {
            out[n] = ev;
            n += 1;
        }
    };

    for pt in points {
        push(InputEvent::abs(AbsCode::MtSlot, i32::from(pt.slot), tv_sec, tv_usec));
        if pt.active {
            any_active = true;
            push(InputEvent::abs(AbsCode::MtTrackingId, pt.tracking_id, tv_sec, tv_usec));
            push(InputEvent::abs(AbsCode::MtPositionX, i32::from(pt.x), tv_sec, tv_usec));
            push(InputEvent::abs(AbsCode::MtPositionY, i32::from(pt.y), tv_sec, tv_usec));
            push(InputEvent::abs(AbsCode::MtPressure, i32::from(pt.pressure), tv_sec, tv_usec));
            push(InputEvent::abs(
                AbsCode::MtTouchMajor,
                i32::from(pt.touch_major),
                tv_sec,
                tv_usec,
            ));
        } else {
            push(InputEvent::abs(AbsCode::MtTrackingId, -1, tv_sec, tv_usec));
        }
    }

    push(InputEvent::key(KeyCode::BtnTouch, any_active, tv_sec, tv_usec));
    push(InputEvent::syn_report(tv_sec, tv_usec));
    n
}

/// Decode a Goodix GT9xx / GT9886 touch status + contact buffer.
///
/// Layout starting at register `0x814E`:
/// - `buf[0]`: status (`bit 7` = buffer ready, `bits 3:0` = touch count `0..=10`)
/// - `buf[1 + i*8 .. 1 + (i+1)*8]`: `[track_id, x_lo, x_hi, y_lo, y_hi, size_lo, size_hi, reserved]`
///
/// Returns `Ok(0)` when the ready bit is clear (no new frame).
pub fn parse_goodix_gt9xx_frame(
    buf: &[u8],
    max_points: usize,
    out: &mut [TouchPoint],
) -> Result<usize, InputError> {
    if buf.is_empty() {
        return Err(InputError::InvalidParameter);
    }
    let status = buf[0];
    if (status & 0x80) == 0 {
        return Ok(0);
    }
    let count = ((status & 0x0F) as usize).min(10);
    let limit = count.min(max_points).min(out.len());
    let needed = 1 + limit * 8;
    if buf.len() < needed {
        return Err(InputError::InvalidParameter);
    }

    for (i, dst) in out[..limit].iter_mut().enumerate() {
        let off = 1 + i * 8;
        let track_id = buf[off];
        let x = u16::from_le_bytes([buf[off + 1], buf[off + 2]]);
        let y = u16::from_le_bytes([buf[off + 3], buf[off + 4]]);
        let size = u16::from_le_bytes([buf[off + 5], buf[off + 6]]);
        *dst = TouchPoint {
            slot: (track_id & 0x0F),
            tracking_id: i32::from(track_id),
            x,
            y,
            pressure: (size.min(255)) as u8,
            touch_major: (size.min(255)) as u8,
            active: true,
        };
    }
    Ok(limit)
}

/// Decode a FocalTech FT8xxx touch report frame.
///
/// Layout starting at register `0x00`:
/// - `buf[2] & 0x0F`: active point count (`0..=10`)
/// - `buf[3 + i*6 .. 3 + (i+1)*6]`:
///   - `r[0]`: bits 7:6 event flag (`0`=down, `1`=up, `2`=contact, `3`=none), bits 3:0 `X[11:8]`
///   - `r[1]`: `X[7:0]`
///   - `r[2]`: bits 7:4 touch_id, bits 3:0 `Y[11:8]`
///   - `r[3]`: `Y[7:0]`
///   - `r[4]`: weight / pressure
///   - `r[5]`: misc / area (upper nibble)
pub fn parse_focaltech_ft8xxx_frame(
    buf: &[u8],
    max_points: usize,
    out: &mut [TouchPoint],
) -> Result<usize, InputError> {
    if buf.len() < 3 {
        return Err(InputError::InvalidParameter);
    }
    let count = ((buf[2] & 0x0F) as usize).min(10);
    let limit = count.min(max_points).min(out.len());
    let needed = 3 + limit * 6;
    if buf.len() < needed {
        return Err(InputError::InvalidParameter);
    }

    let mut written = 0usize;
    for i in 0..limit {
        let off = 3 + i * 6;
        let ev_flag = buf[off] >> 6;
        if ev_flag == 0x03 {
            continue;
        }
        let x = (u16::from(buf[off] & 0x0F) << 8) | u16::from(buf[off + 1]);
        let touch_id = buf[off + 2] >> 4;
        let y = (u16::from(buf[off + 2] & 0x0F) << 8) | u16::from(buf[off + 3]);
        let pressure = buf[off + 4];
        let area = buf[off + 5] >> 4;
        let active = ev_flag == 0x00 || ev_flag == 0x02;

        out[written] = TouchPoint {
            slot: touch_id,
            tracking_id: if active { i32::from(touch_id) } else { -1 },
            x,
            y,
            pressure,
            touch_major: area,
            active,
        };
        written += 1;
    }
    Ok(written)
}

/// Decode a Novatek NT36xxx 65-byte touch report frame.
///
/// Standard 6-byte per-slot record layout starting at byte `1` (10 slots max):
/// - `r[0]`: bits 7:3 = touch_id (`1..=10`), bits 2:0 = status (`1`=down, `2`=move, `3`=up)
/// - `r[1]`: `X[11:4]`
/// - `r[2]`: `Y[11:4]`
/// - `r[3]`: `X[3:0]` (high nibble) | `Y[3:0]` (low nibble)
/// - `r[4]`: touch area / width
/// - `r[5]`: pressure
pub fn parse_novatek_nvt_frame(
    buf: &[u8],
    max_points: usize,
    out: &mut [TouchPoint],
) -> Result<usize, InputError> {
    if buf.len() < 65 {
        return Err(InputError::InvalidParameter);
    }
    let cap = max_points.min(out.len()).min(10);
    let mut written = 0usize;
    for slot in 0..10usize {
        if written >= cap {
            break;
        }
        let off = 1 + slot * 6;
        let id = buf[off] >> 3;
        let status = buf[off] & 0x07;
        if id == 0 || status == 0 {
            continue;
        }
        let x = (u16::from(buf[off + 1]) << 4) | u16::from((buf[off + 3] >> 4) & 0x0F);
        let y = (u16::from(buf[off + 2]) << 4) | u16::from(buf[off + 3] & 0x0F);
        let area = buf[off + 4];
        let pressure = buf[off + 5];
        let active = status == 0x01 || status == 0x02;
        let slot_idx = id.saturating_sub(1);
        out[written] = TouchPoint {
            slot: slot_idx,
            tracking_id: if active { i32::from(slot_idx) } else { -1 },
            x,
            y,
            pressure,
            touch_major: area,
            active,
        };
        written += 1;
    }
    Ok(written)
}

/// Stateful Type-B multi-touch tracker that diffs incoming frames against previous
/// slot occupancy and emits minimal evdev `EV_ABS`/`EV_KEY`/`EV_SYN` sequences.
pub struct TouchState<const MAX: usize = 10> {
    prev_active: [bool; MAX],
    next_tracking_id: i32,
    tracking_ids: [i32; MAX],
}

impl<const MAX: usize> TouchState<MAX> {
    /// Creates a touch state tracker with all `MAX` slots initially inactive.
    pub const fn new() -> Self {
        Self {
            prev_active: [false; MAX],
            next_tracking_id: 1,
            tracking_ids: [-1; MAX],
        }
    }

    /// Returns `true` if `slot` is currently occupied by an active contact.
    pub fn is_slot_active(&self, slot: usize) -> bool {
        self.prev_active.get(slot).copied().unwrap_or(false)
    }

    /// Update state from parsed `points` and enqueue Type-B MT events into `queue`.
    /// Any previously active slot omitted from `points` is automatically released (`tracking_id = -1`).
    pub fn process_frame<const Q: usize>(
        &mut self,
        points: &[TouchPoint],
        tv_sec: i64,
        tv_usec: i64,
        queue: &mut InputEventQueue<Q>,
    ) -> usize {
        let mut seen = [false; MAX];
        let mut diff = [TouchPoint::default(); MAX];
        let mut diff_len = 0usize;

        for pt in points {
            let s = pt.slot as usize;
            if s >= MAX {
                continue;
            }
            if pt.active {
                seen[s] = true;
                let tid = if self.prev_active[s] && self.tracking_ids[s] >= 0 {
                    self.tracking_ids[s]
                } else {
                    let id = self.next_tracking_id;
                    self.next_tracking_id = self.next_tracking_id.wrapping_add(1).max(1);
                    self.tracking_ids[s] = id;
                    id
                };
                self.prev_active[s] = true;
                diff[diff_len] = TouchPoint {
                    slot: s as u8,
                    tracking_id: tid,
                    x: pt.x,
                    y: pt.y,
                    pressure: pt.pressure,
                    touch_major: pt.touch_major,
                    active: true,
                };
                diff_len += 1;
            }
        }

        // Release slots that disappeared or explicitly reported inactive.
        for s in 0..MAX {
            if self.prev_active[s] && !seen[s] {
                self.prev_active[s] = false;
                self.tracking_ids[s] = -1;
                diff[diff_len] = TouchPoint {
                    slot: s as u8,
                    tracking_id: -1,
                    active: false,
                    ..TouchPoint::default()
                };
                diff_len += 1;
            }
        }

        if diff_len == 0 {
            return 0;
        }

        let mut raw_evs = [InputEvent::default(); 96];
        let count = emit_mt_events(&diff[..diff_len], &mut raw_evs, tv_sec, tv_usec);
        let mut pushed = 0usize;
        for &ev in &raw_evs[..count] {
            if queue.push(ev) {
                pushed += 1;
            }
        }
        pushed
    }
}

impl<const MAX: usize> Default for TouchState<MAX> {
    fn default() -> Self {
        Self::new()
    }
}

/// Pure in-memory self-test verifying Goodix, FocalTech, Novatek frame decoders
/// and Type-B MT state tracking/release event emission.
pub fn selftest_touch() -> bool {
    let mut pts = [TouchPoint::default(); 10];

    // 1. Goodix GT9xx: not ready -> 0; ready with 2 contacts -> decoded cleanly.
    let mut gx = [0u8; 1 + 2 * 8];
    gx[0] = 0x02; // ready bit clear
    if !matches!(parse_goodix_gt9xx_frame(&gx, 10, &mut pts), Ok(0)) {
        return false;
    }
    gx[0] = 0x82; // ready + 2 contacts
    gx[1] = 0; // track_id 0
    gx[2..4].copy_from_slice(&540u16.to_le_bytes());
    gx[4..6].copy_from_slice(&1200u16.to_le_bytes());
    gx[6..8].copy_from_slice(&42u16.to_le_bytes());
    gx[9] = 1; // track_id 1
    gx[10..12].copy_from_slice(&100u16.to_le_bytes());
    gx[12..14].copy_from_slice(&200u16.to_le_bytes());
    gx[14..16].copy_from_slice(&30u16.to_le_bytes());
    if parse_goodix_gt9xx_frame(&gx, 10, &mut pts) != Ok(2) {
        return false;
    }
    if pts[0].x != 540 || pts[0].y != 1200 || pts[0].pressure != 42 || !pts[0].active {
        return false;
    }
    if pts[1].slot != 1 || pts[1].x != 100 || pts[1].y != 200 || pts[1].touch_major != 30 {
        return false;
    }

    // 2. FocalTech FT8xxx: 1 contact (x=0x0321=801, y=0x0456=1110, id=2).
    let mut ft = [0u8; 9];
    ft[2] = 1;
    ft[3] = (2 << 6) | 0x03; // contact + `X[11:8]`
    ft[4] = 0x21; // `X[7:0]`
    ft[5] = (2 << 4) | 0x04; // touch_id=2 + `Y[11:8]`
    ft[6] = 0x56; // `Y[7:0]`
    ft[7] = 55; // weight
    ft[8] = 0x70; // area=7
    if parse_focaltech_ft8xxx_frame(&ft, 10, &mut pts) != Ok(1) {
        return false;
    }
    if pts[0].slot != 2 || pts[0].x != 0x0321 || pts[0].y != 0x0456 || pts[0].pressure != 55 || pts[0].touch_major != 7 {
        return false;
    }

    // 3. Novatek NT36xxx: 65-byte report with slot id=1 (x=0x123=291, y=0x456=1110, area=12, pressure=88).
    let mut nvt = [0u8; 65];
    nvt[1] = (1 << 3) | 0x01; // id=1, down
    nvt[2] = 0x12; // `X[11:4]`
    nvt[3] = 0x45; // `Y[11:4]`
    nvt[4] = 0x36; // `X[3:0]`=3 | `Y[3:0]`=6
    nvt[5] = 12;
    nvt[6] = 88;
    if parse_novatek_nvt_frame(&nvt, 10, &mut pts) != Ok(1) {
        return false;
    }
    if pts[0].slot != 0 || pts[0].x != 0x123 || pts[0].y != 0x456 || pts[0].touch_major != 12 || pts[0].pressure != 88 {
        return false;
    }

    // 4. TouchState press -> release emits MT_SLOT, MT_TRACKING_ID=-1, BTN_TOUCH=0, SYN_REPORT.
    let mut st: TouchState<10> = TouchState::new();
    let mut q: InputEventQueue<32> = InputEventQueue::new();
    let n_down = st.process_frame(&pts[..1], 1, 0, &mut q);
    if n_down != 8 || !st.is_slot_active(0) {
        return false;
    }
    q.clear();
    let n_up = st.process_frame(&[], 1, 16_000, &mut q);
    if n_up != 4 || st.is_slot_active(0) {
        return false;
    }
    let Some(e0) = q.pop() else { return false };
    let Some(e1) = q.pop() else { return false };
    let Some(e2) = q.pop() else { return false };
    let Some(e3) = q.pop() else { return false };
    e0.code == AbsCode::MtSlot as u16
        && e0.value == 0
        && e1.code == AbsCode::MtTrackingId as u16
        && e1.value == -1
        && e2.code == KeyCode::BtnTouch as u16
        && e2.value == 0
        && e3.event_type == crate::evdev::InputEventType::Syn as u16
}
