//! Android `InputReader` / Linux evdev ABI-compatible input events (AArch64).

/// Exact AArch64 `struct input_event` layout (24 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InputEvent {
    /// Event timestamp seconds component.
    pub tv_sec: i64,
    /// Event timestamp microseconds component.
    pub tv_usec: i64,
    /// Linux evdev event category code (see [`InputEventType`]).
    pub event_type: u16,
    /// Event code within `event_type` (e.g. [`SynCode`], [`KeyCode`], or [`AbsCode`]).
    pub code: u16,
    /// Event payload value (e.g. key state `0`/`1` or absolute axis coordinate).
    pub value: i32,
}

impl InputEvent {
    /// Constructs a raw [`InputEvent`] with the given type, code, value, and timestamp.
    pub const fn new(
        event_type: InputEventType,
        code: u16,
        value: i32,
        tv_sec: i64,
        tv_usec: i64,
    ) -> Self {
        Self {
            tv_sec,
            tv_usec,
            event_type: event_type as u16,
            code,
            value,
        }
    }

    /// Constructs an `EV_SYN` / `SYN_REPORT` packet terminator event.
    pub const fn syn_report(tv_sec: i64, tv_usec: i64) -> Self {
        Self::new(InputEventType::Syn, SynCode::Report as u16, 0, tv_sec, tv_usec)
    }

    /// Constructs an `EV_KEY` press (`value = 1`) or release (`value = 0`) event.
    pub const fn key(code: KeyCode, pressed: bool, tv_sec: i64, tv_usec: i64) -> Self {
        Self::new(
            InputEventType::Key,
            code as u16,
            if pressed { 1 } else { 0 },
            tv_sec,
            tv_usec,
        )
    }

    /// Constructs an `EV_ABS` absolute axis event for `code`.
    pub const fn abs(code: AbsCode, value: i32, tv_sec: i64, tv_usec: i64) -> Self {
        Self::new(InputEventType::Abs, code as u16, value, tv_sec, tv_usec)
    }
}

/// Linux evdev event type codes (`EV_*`).
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputEventType {
    /// Synchronization marker events (`EV_SYN`).
    Syn = 0x00,
    /// Key and button state change events (`EV_KEY`).
    Key = 0x01,
    /// Relative axis delta events (`EV_REL`).
    Rel = 0x02,
    /// Absolute axis coordinate events (`EV_ABS`).
    Abs = 0x03,
    /// Miscellaneous device events (`EV_MSC`).
    Msc = 0x04,
    /// Binary state switch events (`EV_SW`).
    Sw = 0x05,
}

/// Linux evdev synchronization codes (`SYN_*`).
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SynCode {
    /// Marks the end of a logical event frame (`SYN_REPORT`).
    Report = 0,
    /// Configuration synchronization marker (`SYN_CONFIG`).
    Config = 1,
    /// Type-A multi-touch contact separator (`SYN_MT_REPORT`).
    MtReport = 2,
    /// Signals that events were dropped due to buffer overflow (`SYN_DROPPED`).
    Dropped = 3,
}

/// Subset of Linux evdev key and button codes (`KEY_*` / `BTN_*`).
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyCode {
    /// Hardware volume-down button (`KEY_VOLUMEDOWN`).
    VolumeDown = 114,
    /// Hardware volume-up button (`KEY_VOLUMEUP`).
    VolumeUp = 115,
    /// Hardware power button (`KEY_POWER`).
    Power = 116,
    /// Wake-up key (`KEY_WAKEUP`).
    WakeUp = 143,
    /// Primary touchscreen contact indicator (`BTN_TOUCH`).
    BtnTouch = 330,
}

/// Subset of Linux evdev absolute axis and Type-B multi-touch codes (`ABS_*`).
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbsCode {
    /// Single-touch horizontal position (`ABS_X`).
    X = 0x00,
    /// Single-touch vertical position (`ABS_Y`).
    Y = 0x01,
    /// Single-touch contact pressure (`ABS_PRESSURE`).
    Pressure = 0x18,
    /// Type-B multi-touch slot selector (`ABS_MT_SLOT`).
    MtSlot = 0x2F,
    /// Major axis length of touching ellipse (`ABS_MT_TOUCH_MAJOR`).
    MtTouchMajor = 0x30,
    /// Minor axis length of touching ellipse (`ABS_MT_TOUCH_MINOR`).
    MtTouchMinor = 0x31,
    /// Major axis length of approaching tool (`ABS_MT_WIDTH_MAJOR`).
    MtWidthMajor = 0x32,
    /// Contact orientation angle (`ABS_MT_ORIENTATION`).
    MtOrientation = 0x34,
    /// Multi-touch contact horizontal position (`ABS_MT_POSITION_X`).
    MtPositionX = 0x35,
    /// Multi-touch contact vertical position (`ABS_MT_POSITION_Y`).
    MtPositionY = 0x36,
    /// Persistent contact tracking ID; `-1` releases the slot (`ABS_MT_TRACKING_ID`).
    MtTrackingId = 0x39,
    /// Multi-touch contact pressure (`ABS_MT_PRESSURE`).
    MtPressure = 0x3A,
}

/// Fixed-capacity `no_std` FIFO queue of `InputEvent`s.
pub struct InputEventQueue<const N: usize> {
    buf: [InputEvent; N],
    head: usize,
    tail: usize,
    len: usize,
    dropped: u64,
}

impl<const N: usize> InputEventQueue<N> {
    /// Creates an empty event queue with capacity `N`.
    pub const fn new() -> Self {
        Self {
            buf: [InputEvent {
                tv_sec: 0,
                tv_usec: 0,
                event_type: 0,
                code: 0,
                value: 0,
            }; N],
            head: 0,
            tail: 0,
            len: 0,
            dropped: 0,
        }
    }

    /// Returns the maximum number of events the queue can hold.
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Returns the number of events currently queued.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the queue contains no events.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the total number of events dropped due to the queue being full.
    pub const fn dropped_count(&self) -> u64 {
        self.dropped
    }

    /// Appends `ev` to the back of the queue, returning `false` if full or zero-capacity.
    pub fn push(&mut self, ev: InputEvent) -> bool {
        if N == 0 || self.len == N {
            self.dropped = self.dropped.saturating_add(1);
            return false;
        }
        self.buf[self.tail] = ev;
        self.tail = (self.tail + 1) % N;
        self.len += 1;
        true
    }

    /// Removes and returns the oldest queued event, or `None` if empty.
    pub fn pop(&mut self) -> Option<InputEvent> {
        if self.len == 0 {
            return None;
        }
        let ev = self.buf[self.head];
        self.head = (self.head + 1) % N;
        self.len -= 1;
        Some(ev)
    }

    /// Discards all queued events without resetting the dropped-event counter.
    pub fn clear(&mut self) {
        self.head = 0;
        self.tail = 0;
        self.len = 0;
    }
}

impl<const N: usize> Default for InputEventQueue<N> {
    fn default() -> Self {
        Self::new()
    }
}
