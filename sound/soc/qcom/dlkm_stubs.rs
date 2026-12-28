//! Clean-room typed stubs matching stock `ginkgo` audio `*_dlkm` helper modules.
//!
//! Reference: `Documentation/re-backlog.md` and `devices/redminote8/docs/kernel-and-mitigations.md`.
//! Pure `#![no_std]`, zero external deps, zero SoC hardcoded offsets.

use crate::alsa::{PcmError, SndPcmHwParams};

/// Dummy ASoC DAI / codec probe matching `stub_dlkm`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StubCodecDlkm {
    /// `true` once [`Self::probe`] has succeeded.
    pub probed: bool,
    /// `true` while the stream is triggered active.
    pub active: bool,
    /// Sample rate (Hz) captured from the most recent [`Self::hw_params`] call.
    pub last_rate: u32,
    /// Channel count captured from the most recent [`Self::hw_params`] call.
    pub last_channels: u32,
}

impl StubCodecDlkm {
    /// Creates a new unprobed stub codec state instance.
    pub const fn new() -> Self {
        Self {
            probed: false,
            active: false,
            last_rate: 0,
            last_channels: 0,
        }
    }

    /// Marks the stub codec as probed.
    pub fn probe(&mut self) -> Result<(), PcmError> {
        self.probed = true;
        Ok(())
    }

    /// Records `rate` and `channels` from `params` if the codec has been probed.
    pub fn hw_params(&mut self, params: &SndPcmHwParams) -> Result<(), PcmError> {
        if !self.probed {
            return Err(PcmError::NotPrepared);
        }
        self.last_rate = params.rate;
        self.last_channels = params.channels;
        Ok(())
    }

    /// Marks the stub stream active if the codec has been probed.
    pub fn trigger_start(&mut self) -> Result<(), PcmError> {
        if !self.probed {
            return Err(PcmError::NotPrepared);
        }
        self.active = true;
        Ok(())
    }

    /// Marks the stub stream inactive.
    pub fn trigger_stop(&mut self) -> Result<(), PcmError> {
        self.active = false;
        Ok(())
    }
}

/// Logical pin identifiers managed by `pinctrl_wcd_dlkm`.
///
/// TODO(re): bind exact TLMM/WCD pin numbers from `work/stock_boot/dtb` / DTBO #14.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WcdPin {
    /// Analog codec hardware reset pin.
    CodecReset,
    /// Analog codec interrupt request pin.
    CodecIrq,
    /// External speaker amplifier reset pin.
    SpkrAmpReset,
    /// Buck supply enable pin.
    BuckEnable,
    /// Board-specific custom pin slot index.
    Custom(u8),
}

/// Logical digital voltage level for a tracked [`WcdPin`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinState {
    /// De-asserted / logic low level.
    Low,
    /// Asserted / logic high level.
    High,
}

/// Maximum number of virtual pins tracked by [`PinctrlWcdDlkm`].
pub const MAX_WCD_PINS: usize = 8;

/// Virtual reset/IRQ pin state tracker matching `pinctrl_wcd_dlkm`.
pub struct PinctrlWcdDlkm {
    pins: [Option<(WcdPin, PinState)>; MAX_WCD_PINS],
}

impl Default for PinctrlWcdDlkm {
    fn default() -> Self {
        Self::new()
    }
}

impl PinctrlWcdDlkm {
    /// Creates an empty pin state tracker with all slots unassigned.
    pub const fn new() -> Self {
        Self {
            pins: [None; MAX_WCD_PINS],
        }
    }

    /// Updates or allocates a slot for `pin` with `state`, returning `false` if the table is full.
    pub fn set_pin_state(&mut self, pin: WcdPin, state: PinState) -> bool {
        for slot in self.pins.iter_mut().flatten() {
            if slot.0 == pin {
                slot.1 = state;
                return true;
            }
        }
        if let Some(empty) = self.pins.iter_mut().find(|s| s.is_none()) {
            *empty = Some((pin, state));
            return true;
        }
        false
    }

    /// Returns the last recorded state for `pin`, if tracked.
    pub fn get_pin_state(&self, pin: WcdPin) -> Option<PinState> {
        self.pins
            .iter()
            .flatten()
            .find(|(p, _)| *p == pin)
            .map(|(_, s)| *s)
    }
}

/// Boot lifecycle state for `adsp_loader_dlkm`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdspLoaderState {
    /// ADSP subsystem is unloaded.
    Unloaded,
    /// PIL boot callback is executing.
    Booting,
    /// ADSP subsystem booted successfully.
    Booted,
    /// PIL shutdown callback is executing.
    ShuttingDown,
    /// Last boot attempt failed.
    Failed,
}

/// Errors returned by [`AdspLoaderDlkm`] state transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdspLoaderError {
    /// Operation is not valid from the current [`AdspLoaderState`].
    InvalidState {
        /// Current loader state when the operation was rejected.
        from: AdspLoaderState,
    },
    /// Supplied PIL callback reported a boot failure.
    PilFailure,
}

/// Sysfs-style boot/shutdown state machine matching `adsp_loader_dlkm`.
pub struct AdspLoaderDlkm {
    state: AdspLoaderState,
    boot_count: u32,
}

impl Default for AdspLoaderDlkm {
    fn default() -> Self {
        Self::new()
    }
}

impl AdspLoaderDlkm {
    /// Creates a new loader state machine in [`AdspLoaderState::Unloaded`].
    pub const fn new() -> Self {
        Self {
            state: AdspLoaderState::Unloaded,
            boot_count: 0,
        }
    }

    /// Returns the current ADSP loader state.
    pub const fn state(&self) -> AdspLoaderState {
        self.state
    }

    /// Returns the number of successful ADSP boots recorded.
    pub const fn boot_count(&self) -> u32 {
        self.boot_count
    }

    /// Triggers ADSP boot via caller-supplied PIL callback (`true` = start, `false` = shutdown).
    pub fn boot<F>(&mut self, mut pil_cb: F) -> Result<(), AdspLoaderError>
    where
        F: FnMut(bool) -> bool,
    {
        if !matches!(self.state, AdspLoaderState::Unloaded | AdspLoaderState::Failed) {
            return Err(AdspLoaderError::InvalidState { from: self.state });
        }
        self.state = AdspLoaderState::Booting;
        if pil_cb(true) {
            self.state = AdspLoaderState::Booted;
            self.boot_count = self.boot_count.saturating_add(1);
            Ok(())
        } else {
            self.state = AdspLoaderState::Failed;
            Err(AdspLoaderError::PilFailure)
        }
    }

    /// Triggers ADSP shutdown via caller-supplied PIL callback (`false`).
    pub fn shutdown<F>(&mut self, mut pil_cb: F) -> Result<(), AdspLoaderError>
    where
        F: FnMut(bool) -> bool,
    {
        if self.state != AdspLoaderState::Booted {
            return Err(AdspLoaderError::InvalidState { from: self.state });
        }
        self.state = AdspLoaderState::ShuttingDown;
        let _ = pil_cb(false);
        self.state = AdspLoaderState::Unloaded;
        Ok(())
    }
}

/// Self-test verifying `StubCodecDlkm`, `PinctrlWcdDlkm`, and `AdspLoaderDlkm`.
pub fn selftest_dlkm_stubs() -> bool {
    // 1. StubCodecDlkm
    let mut stub = StubCodecDlkm::new();
    let params = SndPcmHwParams {
        rate: 48_000,
        channels: 2,
        ..SndPcmHwParams::default()
    };
    if stub.hw_params(&params) != Err(PcmError::NotPrepared) {
        return false;
    }
    if stub.probe().is_err()
        || stub.hw_params(&params).is_err()
        || stub.trigger_start().is_err()
        || !stub.active
        || stub.last_rate != 48_000
        || stub.trigger_stop().is_err()
        || stub.active
    {
        return false;
    }

    // 2. PinctrlWcdDlkm
    let mut pinctrl = PinctrlWcdDlkm::new();
    if pinctrl.get_pin_state(WcdPin::CodecReset).is_some() {
        return false;
    }
    if !pinctrl.set_pin_state(WcdPin::CodecReset, PinState::Low)
        || pinctrl.get_pin_state(WcdPin::CodecReset) != Some(PinState::Low)
        || !pinctrl.set_pin_state(WcdPin::CodecReset, PinState::High)
        || pinctrl.get_pin_state(WcdPin::CodecReset) != Some(PinState::High)
        || !pinctrl.set_pin_state(WcdPin::CodecIrq, PinState::Low)
        || pinctrl.get_pin_state(WcdPin::CodecIrq) != Some(PinState::Low)
    {
        return false;
    }

    // 3. AdspLoaderDlkm
    let mut loader = AdspLoaderDlkm::new();
    if loader.state() != AdspLoaderState::Unloaded {
        return false;
    }
    let mut calls = 0u32;
    if loader.boot(|start| {
        calls += 1;
        !start // force failure first
    }) != Err(AdspLoaderError::PilFailure)
        || loader.state() != AdspLoaderState::Failed
    {
        return false;
    }
    if loader.boot(|start| {
        calls += 1;
        start
    })
    .is_err()
        || loader.state() != AdspLoaderState::Booted
        || loader.boot_count() != 1
    {
        return false;
    }
    if loader.shutdown(|start| {
        calls += 1;
        !start
    })
    .is_err()
        || loader.state() != AdspLoaderState::Unloaded
        || calls != 3
    {
        return false;
    }

    true
}
