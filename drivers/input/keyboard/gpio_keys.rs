//! GPIO / PMIC key descriptors, debounced evdev event generator, and
//! DT-probed lock-free PMIC button polling over the SPMI observer.

use core::sync::atomic::{AtomicU16, Ordering};

use rusnux_arch::cacheflush;
use rusnux_drv_input::{InputEvent, InputEventQueue, InputEventType, KeyCode};
use rusnux_kernel_core::fdt::address::Device;

use crate::platform::{InitcallLevel, PlatformDriver, ProbeContext};
use crate::spmi_pmic_arb;

const PM6125_PON_PPID: u16 = 0x0008;
const PM6125_PON_INT_RT_STS_OFF: u8 = 0x10;
const PM6125_PON_KPDPWR_MASK: u8 = 0x01;
const PM6125_PON_RESIN_MASK: u8 = 0x02;
// DTBO #14 `gpio_keys/vol_up`: PM6125 (`sid=0`) GPIO5 (`ppid=0x00C4`), active-low.
const PM6125_VOL_UP_GPIO_PPID: u16 = 0x00C4;
const PM6125_GPIO_STATUS_OFF: u8 = 0x10;
const PM6125_GPIO_STATUS_VAL_MASK: u8 = 0x01;
const SPMI_BTN_POLL_ITERS: u32 = 2_000;
const APID_UNSET: u16 = u16::MAX;

static PON_PPID: AtomicU16 = AtomicU16::new(PM6125_PON_PPID);
static VOL_UP_PPID: AtomicU16 = AtomicU16::new(PM6125_VOL_UP_GPIO_PPID);
static PON_APID: AtomicU16 = AtomicU16::new(APID_UNSET);
static VOL_UP_APID: AtomicU16 = AtomicU16::new(APID_UNSET);

/// Probes a `qcom,qpnp-power-on` node and records its PMIC PON peripheral ID.
///
/// Reads `reg` directly as a PMIC child offset because SPMI PMIC buses omit `ranges`.
pub fn dt_probe(dev: Device<'_, '_>, _ctx: &ProbeContext) -> Result<(), i32> {
    if let Some(addr) = dev.node.u32_prop("reg") {
        let pid = ((addr >> 8) & 0xFF) as u16;
        let sid = dev.parent().u32_prop("reg").unwrap_or(0) as u16;
        PON_PPID.store((sid << 8) | pid, Ordering::Release);
    }
    Ok(())
}

/// Platform driver descriptor for PMIC PON / GPIO keys.
pub static PLATFORM_DRIVER: PlatformDriver = PlatformDriver {
    name: "gpio-keys",
    of_match_table: &["qcom,qpnp-power-on", "gpio-keys"],
    level: InitcallLevel::Device,
    probe: dt_probe,
};

/// Snapshot of physical button states sampled via the PMIC observer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ButtonSnapshot {
    /// Volume Up key state (PM6125 GPIO5, active-low).
    pub volume_up: bool,
    /// Volume Down key state (PM6125 PON `RESIN_N`, `0x0810` bit 1).
    pub volume_down: bool,
    /// Power key state (PM6125 PON `KPDPWR_N`, `0x0810` bit 0).
    pub power: bool,
}

impl ButtonSnapshot {
    /// Returns `true` if any of `volume_up`, `volume_down`, or `power` is pressed.
    #[inline]
    pub const fn any_pressed(&self) -> bool {
        self.volume_up || self.volume_down || self.power
    }
}

/// Discovers the PMIC PON and Volume Up GPIO SPMI observer APIDs (read-only, lock-free).
///
/// Returns `(pon_apid, vol_up_apid)`.
pub fn init_pmic_button_poll() -> (Option<u16>, Option<u16>) {
    if spmi_pmic_arb::version_major().unwrap_or(0) < 5 {
        return (None, None);
    }
    let pon = spmi_pmic_arb::find_apid_by_ppid(PON_PPID.load(Ordering::Acquire));
    let vol_up = spmi_pmic_arb::find_apid_by_ppid(VOL_UP_PPID.load(Ordering::Acquire));
    if let Some(a) = pon {
        PON_APID.store(a, Ordering::Release);
    }
    if let Some(a) = vol_up {
        VOL_UP_APID.store(a, Ordering::Release);
    }
    clean_button_state_for_uncached();
    (pon, vol_up)
}

/// Cleans discovered button APID atomics to DRAM for an uncached observer CPU.
pub fn clean_button_state_for_uncached() {
    for apid in [&PON_APID, &VOL_UP_APID] {
        cacheflush::clean_dcache_range(
            core::ptr::from_ref(apid) as usize,
            core::mem::size_of_val(apid),
        );
    }
}

/// Reads the current physical state of `volume_up`, `volume_down`, and `power` buttons.
///
/// Only the observer owner may poll. Returns `None` if no APID responded.
pub fn read_pmic_buttons() -> Option<ButtonSnapshot> {
    let mut snap = ButtonSnapshot::default();
    let mut sampled = false;
    let pon = PON_APID.load(Ordering::Acquire);
    if pon != APID_UNSET {
        if let Some(rt_sts) =
            spmi_pmic_arb::observer_read_byte_lockfree(pon, PM6125_PON_INT_RT_STS_OFF, SPMI_BTN_POLL_ITERS)
        {
            sampled = true;
            snap.power = (rt_sts & PM6125_PON_KPDPWR_MASK) != 0;
            snap.volume_down = (rt_sts & PM6125_PON_RESIN_MASK) != 0;
        }
    }
    let vol_up = VOL_UP_APID.load(Ordering::Acquire);
    if vol_up != APID_UNSET {
        if let Some(sts) =
            spmi_pmic_arb::observer_read_byte_lockfree(vol_up, PM6125_GPIO_STATUS_OFF, SPMI_BTN_POLL_ITERS)
        {
            // DTBO #14 `vol_up` is active-low (`GPIO_ACTIVE_LOW = 1`).
            sampled = true;
            snap.volume_up = (sts & PM6125_GPIO_STATUS_VAL_MASK) == 0;
        }
    }
    sampled.then_some(snap)
}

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
    /// Platform GPIO or PMIC PON key ID.
    pub gpio: Option<u16>,
    /// `true` when a logic-low signal indicates the button is pressed.
    pub active_low: bool,
    /// Minimum time in milliseconds between accepted state transitions.
    pub debounce_ms: u16,
    /// Whether this key can wake the device from suspend.
    pub wakeup: bool,
    /// Whether this key is routed via PMIC power-on (PON) instead of a GPIO line.
    pub via_pmic_pon: bool,
}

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
        // `u64::MAX / 1000` and `(now_ms % 1000) * 1000` are both strictly less than `i64::MAX`.
        let tv_sec = (now_ms / 1000).cast_signed();
        let tv_usec = ((now_ms % 1000) * 1000).cast_signed();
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
        // `u64::MAX / 1000` and `(now_ms % 1000) * 1000` are both strictly less than `i64::MAX`.
        let tv_sec = (now_ms / 1000).cast_signed();
        let tv_usec = ((now_ms % 1000) * 1000).cast_signed();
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

/// Pure in-memory self-test verifying debounce filtering, press/release transitions,
/// and `EV_KEY` + `SYN_REPORT` event ordering.
pub fn selftest_gpio_keys() -> bool {
    const TEST_KEYS: [GpioKeyDesc; 3] = [
        GpioKeyDesc {
            name: "vol_up",
            code: KeyCode::VolumeUp,
            gpio: Some(1),
            active_low: true,
            debounce_ms: 15,
            wakeup: true,
            via_pmic_pon: false,
        },
        GpioKeyDesc {
            name: "vol_down",
            code: KeyCode::VolumeDown,
            gpio: Some(2),
            active_low: false,
            debounce_ms: 15,
            wakeup: true,
            via_pmic_pon: true,
        },
        GpioKeyDesc {
            name: "power",
            code: KeyCode::Power,
            gpio: Some(3),
            active_low: false,
            debounce_ms: 15,
            wakeup: true,
            via_pmic_pon: true,
        },
    ];

    struct MockSource([bool; 3]);
    impl KeySource for MockSource {
        fn is_pressed(&self, key_index: usize) -> bool {
            self.0.get(key_index).copied().unwrap_or(false)
        }
    }

    let mut keys = GpioKeys::new(TEST_KEYS);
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
    if ev_down.event_type != InputEventType::Key as u16
        || ev_down.code != KeyCode::VolumeUp as u16
        || ev_down.value != 1
        || ev_syn1.event_type != InputEventType::Syn as u16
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
        && ev_syn2.event_type == InputEventType::Syn as u16
}
