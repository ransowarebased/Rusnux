//! GPIO / PMIC key descriptors and debounced evdev event generator.

use crate::evdev::{InputEvent, InputEventQueue, KeyCode};

/// Hardware-agnostic source of raw key press states (TLMM GPIO, SPMI PON, virtual test stub).
pub trait KeySource {
    /// Returns `true` if the key at descriptor index `key_index` is currently pressed.
    fn is_pressed(&self, key_index: usize) -> bool;
}

/// Static configuration descriptor for a physical GPIO or PMIC PON button.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GpioKeyDesc {
    /// Human-readable button name.
    pub name: &'static str,
    /// Evdev key code emitted on state transitions.
    pub code: KeyCode,
    /// TLMM GPIO or PMIC PON key ID (TODO(re): verify on SM6125).
    pub gpio: Option<u16>,
    /// `true` when a logic-low signal indicates the button is pressed.
    pub active_low: bool,
    /// Minimum time in milliseconds between accepted state transitions.
    pub debounce_ms: u16,
    /// Whether this key can wake the device from suspend.
    pub wakeup: bool,
    /// Whether this key is routed via PMIC power-on (PON) instead of a TLMM GPIO.
    pub via_pmic_pon: bool,
}

/// Physical buttons on Redmi Note 8 (`ginkgo`), verified from stock DTB #8,
/// DTBO #14, and `stock_boot/Image`:
/// - `volume_up`: PM6125 (`sid=0`) SPMI GPIO5 (`ppid=0x0C4`, `STATUS=0x10` bit 0, active-low)
/// - `volume_down`: PM6125 (`sid=0`) PON (`ppid=0x008`, `INT_RT_STS=0x10` bit 1, `RESIN_N`)
/// - `power`: PM6125 (`sid=0`) PON (`ppid=0x008`, `INT_RT_STS=0x10` bit 0, `KPDPWR_N`)
pub const GINKGO_GPIO_KEYS: [GpioKeyDesc; 3] = [
    GpioKeyDesc {
        name: "volume_up",
        code: KeyCode::VolumeUp,
        gpio: Some(5),
        active_low: true,
        debounce_ms: 15,
        wakeup: true,
        via_pmic_pon: false,
    },
    GpioKeyDesc {
        name: "volume_down",
        code: KeyCode::VolumeDown,
        gpio: Some(0x0801),
        active_low: false,
        debounce_ms: 15,
        wakeup: true,
        via_pmic_pon: true,
    },
    GpioKeyDesc {
        name: "power",
        code: KeyCode::Power,
        gpio: Some(0x0800),
        active_low: false,
        debounce_ms: 15,
        wakeup: true,
        via_pmic_pon: true,
    },
];

/// Debounced runtime state tracked for a single key descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GpioKeyState {
    /// Last accepted debounced press state (`true` = pressed).
    pub pressed: bool,
    /// Timestamp in milliseconds of the last accepted state change.
    pub last_change_ms: u64,
}

/// Fixed-size debounced GPIO/PMIC key scanner emitting evdev events.
pub struct GpioKeys<const N: usize> {
    descs: [GpioKeyDesc; N],
    states: [GpioKeyState; N],
}

impl<const N: usize> GpioKeys<N> {
    /// Creates a key scanner initialized with all keys released at timestamp `0`.
    pub const fn new(descs: [GpioKeyDesc; N]) -> Self {
        Self {
            descs,
            states: [GpioKeyState {
                pressed: false,
                last_change_ms: 0,
            }; N],
        }
    }

    /// Returns the static slice of key descriptors managed by this scanner.
    pub const fn descriptors(&self) -> &[GpioKeyDesc; N] {
        &self.descs
    }

    /// Process a raw GPIO level sample for key `idx`.
    /// Returns an `InputEvent` if the debounced state transitioned.
    pub fn update_sample(
        &mut self,
        idx: usize,
        raw_high: bool,
        now_ms: u64,
    ) -> Option<InputEvent> {
        if idx >= N {
            return None;
        }
        let desc = self.descs[idx];
        let pressed = if desc.active_low { !raw_high } else { raw_high };
        let st = &mut self.states[idx];
        if pressed == st.pressed {
            return None;
        }
        if now_ms.saturating_sub(st.last_change_ms) < u64::from(desc.debounce_ms) {
            return None;
        }
        st.pressed = pressed;
        st.last_change_ms = now_ms;
        let tv_sec = (now_ms / 1000) as i64;
        let tv_usec = ((now_ms % 1000) * 1000) as i64;
        Some(InputEvent::key(desc.code, pressed, tv_sec, tv_usec))
    }

    /// Returns the last accepted debounced press state for key `idx`.
    pub fn is_pressed(&self, idx: usize) -> bool {
        self.states.get(idx).map(|s| s.pressed).unwrap_or(false)
    }

    /// Poll all configured keys from `source`, apply debounce filtering, and push
    /// ABI-compatible `EV_KEY` transitions followed by a single `EV_SYN`/`SYN_REPORT`
    /// (only when at least one key changed state). Returns the number of events enqueued.
    pub fn poll_with_source<const Q: usize>(
        &mut self,
        source: &dyn KeySource,
        now_ms: u64,
        queue: &mut InputEventQueue<Q>,
    ) -> usize {
        let mut emitted = 0usize;
        let tv_sec = (now_ms / 1000) as i64;
        let tv_usec = ((now_ms % 1000) * 1000) as i64;
        for idx in 0..N {
            let desc = self.descs[idx];
            let pressed = source.is_pressed(idx);
            let st = &mut self.states[idx];
            if pressed == st.pressed {
                continue;
            }
            if now_ms.saturating_sub(st.last_change_ms) < u64::from(desc.debounce_ms) {
                continue;
            }
            st.pressed = pressed;
            st.last_change_ms = now_ms;
            if queue.push(InputEvent::key(desc.code, pressed, tv_sec, tv_usec)) {
                emitted += 1;
            }
        }
        if emitted > 0 && queue.push(InputEvent::syn_report(tv_sec, tv_usec)) {
            emitted += 1;
        }
        emitted
    }
}

impl GpioKeys<3> {
    /// Creates a scanner configured with [`GINKGO_GPIO_KEYS`].
    pub const fn ginkgo_default() -> Self {
        Self::new(GINKGO_GPIO_KEYS)
    }
}

/// Pure in-memory self-test verifying debounce filtering, press/release transitions,
/// and `EV_KEY` + `SYN_REPORT` event ordering.
pub fn selftest_gpio_keys() -> bool {
    struct MockSource([bool; 3]);
    impl KeySource for MockSource {
        fn is_pressed(&self, key_index: usize) -> bool {
            self.0.get(key_index).copied().unwrap_or(false)
        }
    }

    let mut keys = GpioKeys::ginkgo_default();
    let mut q: InputEventQueue<16> = InputEventQueue::new();

    // Too soon (< 15 ms debounce from t=0) -> ignored.
    let n0 = keys.poll_with_source(&MockSource([true, false, false]), 5, &mut q);
    if n0 != 0 || !q.is_empty() {
        return false;
    }

    // Press VolumeUp (idx 0) at t=20 ms -> emits EV_KEY(1) + SYN_REPORT.
    let n1 = keys.poll_with_source(&MockSource([true, false, false]), 20, &mut q);
    if n1 != 2 || !keys.is_pressed(0) {
        return false;
    }
    let Some(ev_down) = q.pop() else { return false };
    let Some(ev_syn1) = q.pop() else { return false };
    if ev_down.event_type != crate::evdev::InputEventType::Key as u16
        || ev_down.code != KeyCode::VolumeUp as u16
        || ev_down.value != 1
        || ev_syn1.event_type != crate::evdev::InputEventType::Syn as u16
    {
        return false;
    }

    // Bounce release at t=25 ms (< 15 ms since t=20) -> suppressed.
    let n2 = keys.poll_with_source(&MockSource([false, false, false]), 25, &mut q);
    if n2 != 0 || !keys.is_pressed(0) {
        return false;
    }

    // Stable release of VolumeUp + press of Power at t=40 ms -> 2 keys + 1 SYN_REPORT.
    let n3 = keys.poll_with_source(&MockSource([false, false, true]), 40, &mut q);
    if n3 != 3 || keys.is_pressed(0) || !keys.is_pressed(2) {
        return false;
    }
    let Some(ev_up) = q.pop() else { return false };
    let Some(ev_pwr) = q.pop() else { return false };
    let Some(ev_syn2) = q.pop() else { return false };
    ev_up.code == KeyCode::VolumeUp as u16
        && ev_up.value == 0
        && ev_pwr.code == KeyCode::Power as u16
        && ev_pwr.value == 1
        && ev_syn2.event_type == crate::evdev::InputEventType::Syn as u16
}
