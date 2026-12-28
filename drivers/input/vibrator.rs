//! Haptic / vibrator trait for Qualcomm PMIC haptics and Awinic LRA drivers.

use crate::InputError;

/// Hardware backend category driving a device vibrator or haptic actuator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VibratorBackend {
    /// Qualcomm PMI632/PM6125 SPMI haptics block.
    PmicQtiHaptics,
    /// Awinic AW8624 / AW869x I2C LRA driver.
    AwinicI2c,
    /// Simple GPIO-driven ERM motor.
    GpioMotor,
}

/// Predefined or custom haptic waveform effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HapticEffect {
    /// Crisp single-pulse click feedback.
    Click,
    /// Two-pulse confirmation feedback separated by a brief pause.
    DoubleClick,
    /// Short, light detent tick.
    Tick,
    /// Strong single-pulse click feedback.
    HeavyClick,
    /// Caller-specified duration and amplitude pulse.
    Custom {
        /// Pulse duration in milliseconds.
        duration_ms: u32,
        /// Drive intensity (`0..=255`).
        amplitude: u8,
    },
}

/// Static descriptor describing a platform vibrator instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VibratorDesc {
    /// Human-readable device name.
    pub name: &'static str,
    /// Hardware driver backend type.
    pub backend: VibratorBackend,
    /// Maximum allowed continuous activation duration in milliseconds.
    pub max_duration_ms: u32,
    /// Default drive intensity (`0..=255`).
    pub default_amplitude: u8,
    /// SPMI peripheral address or I2C address (TODO(re): verify on SM6125).
    pub bus_addr: u16,
}

/// Default placeholder vibrator descriptor for Redmi Note 8 (`ginkgo`).
// TODO(re): verify on SM6125 — confirm whether ginkgo uses PMI632 haptics or Awinic I2C.
pub const GINKGO_VIBRATOR_DEFAULT: VibratorDesc = VibratorDesc {
    name: "qti-haptics",
    backend: VibratorBackend::PmicQtiHaptics,
    max_duration_ms: 15_000,
    default_amplitude: 0x80,
    bus_addr: 0xC000,
};

/// High-level haptic / vibrator control interface.
pub trait Vibrator {
    /// Returns the static descriptor for this vibrator.
    fn descriptor(&self) -> &VibratorDesc;
    /// Initializes the actuator hardware and ensures output is off.
    fn init(&mut self) -> Result<(), InputError>;
    /// Activates the vibrator for `duration_ms` milliseconds using the current amplitude.
    fn enable_ms(&mut self, duration_ms: u32) -> Result<(), InputError>;
    /// Immediately stops vibration and cancels any pending multi-pulse sequence.
    fn stop(&mut self) -> Result<(), InputError>;
    /// Sets the drive intensity (`0..=255`), applying immediately if active.
    fn set_amplitude(&mut self, amplitude: u8) -> Result<(), InputError>;
    /// Plays a predefined or custom [`HapticEffect`].
    fn play_effect(&mut self, effect: HapticEffect) -> Result<(), InputError> {
        let (ms, amp) = match effect {
            HapticEffect::Tick => (10, 0x60),
            HapticEffect::Click => (20, 0xA0),
            HapticEffect::DoubleClick => (35, 0xB0),
            HapticEffect::HeavyClick => (45, 0xFF),
            HapticEffect::Custom {
                duration_ms,
                amplitude,
            } => (duration_ms, amplitude),
        };
        self.set_amplitude(amp)?;
        self.enable_ms(ms)
    }
    /// Returns `true` while the actuator is actively driven.
    fn is_active(&self) -> bool;
}

/// Hardware-agnostic timed vibrator backend (SPMI PMIC, I2C LRA, GPIO ERM, or mock).
pub trait VibratorHw {
    /// Initializes the underlying vibrator hardware.
    fn hw_init(&mut self) -> Result<(), InputError>;
    /// Enables or disables actuator drive at `intensity` (`0..=255`).
    fn hw_set_power(&mut self, on: bool, intensity: u8) -> Result<(), InputError>;
}

/// Generic timed haptic state machine supporting single/double-click effects,
/// intensity clamping (`0..=255`), and tick-based auto-stop.
pub struct SoftwareVibrator<B: VibratorHw> {
    backend: B,
    desc: VibratorDesc,
    initialized: bool,
    active: bool,
    remaining_ms: u32,
    amplitude: u8,
    pending_gap_ms: u32,
    pending_second_ms: u32,
    in_gap: bool,
}

impl<B: VibratorHw> SoftwareVibrator<B> {
    /// Creates a new timed vibrator state machine wrapping `backend`.
    pub const fn new(backend: B, desc: VibratorDesc) -> Self {
        Self {
            backend,
            desc,
            initialized: false,
            active: false,
            remaining_ms: 0,
            amplitude: desc.default_amplitude,
            pending_gap_ms: 0,
            pending_second_ms: 0,
            in_gap: false,
        }
    }

    /// Returns a shared reference to the underlying hardware backend.
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// Returns a mutable reference to the underlying hardware backend.
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// Returns the remaining duration of the current pulse or inter-pulse gap in milliseconds.
    pub fn remaining_ms(&self) -> u32 {
        self.remaining_ms
    }

    /// Returns the configured drive amplitude (`0..=255`).
    pub fn amplitude(&self) -> u8 {
        self.amplitude
    }

    /// Start vibrating for `duration_ms` (clamped to `desc.max_duration_ms`) at `intensity` (`0..=255`).
    pub fn enable_with_intensity(
        &mut self,
        duration_ms: u32,
        intensity: u8,
    ) -> Result<(), InputError> {
        let clamped_ms = duration_ms.min(self.desc.max_duration_ms);
        self.amplitude = intensity;
        self.pending_gap_ms = 0;
        self.pending_second_ms = 0;
        self.in_gap = false;
        if clamped_ms == 0 || intensity == 0 {
            return self.stop();
        }
        self.backend.hw_set_power(true, intensity)?;
        self.active = true;
        self.remaining_ms = clamped_ms;
        Ok(())
    }

    /// Advance the haptic timer by `elapsed_ms`, transitioning multi-pulse effects
    /// and automatically stopping hardware when duration elapses.
    pub fn tick_ms(&mut self, elapsed_ms: u32) -> Result<(), InputError> {
        if self.in_gap {
            if elapsed_ms >= self.remaining_ms {
                self.in_gap = false;
                let second = self.pending_second_ms;
                self.pending_second_ms = 0;
                if second > 0 {
                    self.backend.hw_set_power(true, self.amplitude)?;
                    self.active = true;
                    self.remaining_ms = second;
                } else {
                    self.stop()?;
                }
            } else {
                self.remaining_ms -= elapsed_ms;
            }
            return Ok(());
        }

        if !self.active {
            return Ok(());
        }

        if elapsed_ms >= self.remaining_ms {
            if self.pending_gap_ms > 0 && self.pending_second_ms > 0 {
                self.backend.hw_set_power(false, 0)?;
                self.active = false;
                self.in_gap = true;
                self.remaining_ms = self.pending_gap_ms;
                self.pending_gap_ms = 0;
            } else {
                self.stop()?;
            }
        } else {
            self.remaining_ms -= elapsed_ms;
        }
        Ok(())
    }
}

impl<B: VibratorHw> Vibrator for SoftwareVibrator<B> {
    fn descriptor(&self) -> &VibratorDesc {
        &self.desc
    }

    fn init(&mut self) -> Result<(), InputError> {
        self.backend.hw_init()?;
        self.backend.hw_set_power(false, 0)?;
        self.initialized = true;
        self.active = false;
        self.remaining_ms = 0;
        Ok(())
    }

    fn enable_ms(&mut self, duration_ms: u32) -> Result<(), InputError> {
        let amp = self.amplitude;
        self.enable_with_intensity(duration_ms, amp)
    }

    fn stop(&mut self) -> Result<(), InputError> {
        self.backend.hw_set_power(false, 0)?;
        self.active = false;
        self.in_gap = false;
        self.remaining_ms = 0;
        self.pending_gap_ms = 0;
        self.pending_second_ms = 0;
        Ok(())
    }

    fn set_amplitude(&mut self, amplitude: u8) -> Result<(), InputError> {
        self.amplitude = amplitude;
        if self.active {
            self.backend.hw_set_power(amplitude > 0, amplitude)?;
            if amplitude == 0 {
                self.active = false;
                self.remaining_ms = 0;
            }
        }
        Ok(())
    }

    fn play_effect(&mut self, effect: HapticEffect) -> Result<(), InputError> {
        match effect {
            HapticEffect::Tick => self.enable_with_intensity(10, 0x60),
            HapticEffect::Click => self.enable_with_intensity(20, 0xA0),
            HapticEffect::DoubleClick => {
                self.enable_with_intensity(15, 0xB0)?;
                self.pending_gap_ms = 25;
                self.pending_second_ms = 15;
                Ok(())
            }
            HapticEffect::HeavyClick => self.enable_with_intensity(45, 0xFF),
            HapticEffect::Custom {
                duration_ms,
                amplitude,
            } => self.enable_with_intensity(duration_ms, amplitude),
        }
    }

    fn is_active(&self) -> bool {
        self.active
    }
}

/// Pure in-memory self-test verifying timed vibration, clamping, auto-stop, and double-click.
pub fn selftest_vibrator() -> bool {
    struct MockHw {
        on: bool,
        intensity: u8,
        inited: bool,
    }
    impl VibratorHw for MockHw {
        fn hw_init(&mut self) -> Result<(), InputError> {
            self.inited = true;
            Ok(())
        }
        fn hw_set_power(&mut self, on: bool, intensity: u8) -> Result<(), InputError> {
            self.on = on;
            self.intensity = intensity;
            Ok(())
        }
    }

    let mut vib = SoftwareVibrator::new(
        MockHw {
            on: false,
            intensity: 0,
            inited: false,
        },
        GINKGO_VIBRATOR_DEFAULT,
    );
    if vib.init().is_err() || !vib.backend().inited || vib.is_active() {
        return false;
    }

    // Clamp excessive duration to max_duration_ms.
    if vib.enable_with_intensity(999_999, 200).is_err() {
        return false;
    }
    if !vib.is_active()
        || vib.remaining_ms() != GINKGO_VIBRATOR_DEFAULT.max_duration_ms
        || vib.backend().intensity != 200
    {
        return false;
    }
    if vib.stop().is_err() || vib.is_active() || vib.backend().on {
        return false;
    }

    // DoubleClick: 15ms ON -> 25ms gap (OFF) -> 15ms ON -> OFF.
    if vib.play_effect(HapticEffect::DoubleClick).is_err() || !vib.is_active() {
        return false;
    }
    if vib.tick_ms(15).is_err() || vib.is_active() || vib.backend().on {
        return false;
    }
    if vib.tick_ms(25).is_err() || !vib.is_active() || !vib.backend().on {
        return false;
    }
    if vib.tick_ms(15).is_err() || vib.is_active() || vib.backend().on {
        return false;
    }
    true
}
