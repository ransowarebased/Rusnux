//! Adreno Graphics Management Unit (GMU) lifecycle state machine.
//!
//! Verified on SM6125 / Adreno 610 (`work/stock_boot/Image`): no standalone `qcom,kgsl-gmu` node;
//! A610 uses the **GMU wrapper** path (`GmuMode::Wrapper`, `a6xx_gmu_wrapper_registers @ 0x1522b48`).

/// Selects between full GMU firmware execution and the lightweight GMU wrapper path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GmuMode {
    /// Full GMU microcontroller with HFI and firmware loading.
    Full,
    /// Lightweight wrapper (CX/GX power sequencing only, e.g. Adreno 610 on SM6125).
    Wrapper,
}

/// Lifecycle states of the Adreno Graphics Management Unit (GMU).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GmuState {
    /// Powered down and uninitialized.
    Off,
    /// Power rails and clocks are being enabled.
    PoweringOn,
    /// GMU microcontroller firmware is being loaded.
    FwLoading,
    /// Ready to accept GPU power and submission requests.
    Active,
    /// Low-power retention state entered from [`GmuState::Active`].
    Slumber,
    /// Unrecoverable or unexpected error state pending [`GmuStateMachine::reset`].
    Fault,
}

/// Error returned by invalid [`GmuStateMachine`] transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GmuError {
    /// Requested transition is not valid from the current state.
    InvalidTransition {
        /// Current state before the rejected transition.
        from: GmuState,
        /// Target state that was rejected.
        to: GmuState,
    },
    /// Activation was attempted before GMU firmware was marked loaded.
    FirmwareNotLoaded,
}

/// Software state machine tracking GMU power, firmware loading, and fault recovery.
pub struct GmuStateMachine {
    mode: GmuMode,
    state: GmuState,
    fw_loaded: bool,
    boot_count: u32,
    fault_count: u32,
}

impl Default for GmuStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl GmuStateMachine {
    /// Creates a state machine initialized in [`GmuMode::Full`] and [`GmuState::Off`].
    pub const fn new() -> Self {
        Self::with_mode(GmuMode::Full)
    }

    /// Creates a state machine for the specified [`GmuMode`].
    ///
    /// In [`GmuMode::Wrapper`], firmware loading is treated as satisfied by default because no
    /// standalone GMU microcontroller firmware is loaded.
    pub const fn with_mode(mode: GmuMode) -> Self {
        Self {
            mode,
            state: GmuState::Off,
            fw_loaded: matches!(mode, GmuMode::Wrapper),
            boot_count: 0,
            fault_count: 0,
        }
    }

    /// Creates a state machine configured from an [`AdrenoProfile`](crate::kgsl::AdrenoProfile).
    pub const fn from_profile(profile: &crate::kgsl::AdrenoProfile) -> Self {
        let mode = if profile.uses_gmu_wrapper {
            GmuMode::Wrapper
        } else {
            GmuMode::Full
        };
        Self::with_mode(mode)
    }

    /// Returns the configured GMU operating mode.
    pub const fn mode(&self) -> GmuMode {
        self.mode
    }

    /// Returns the current lifecycle state.
    pub const fn state(&self) -> GmuState {
        self.state
    }

    /// Returns the saturating count of successful transitions into [`GmuState::Active`].
    pub const fn boot_count(&self) -> u32 {
        self.boot_count
    }

    /// Returns the saturating count of recorded faults.
    pub const fn fault_count(&self) -> u32 {
        self.fault_count
    }

    /// Transitions from [`GmuState::Off`] or [`GmuState::Slumber`] into [`GmuState::PoweringOn`].
    pub fn start_power_on(&mut self) -> Result<(), GmuError> {
        match self.state {
            GmuState::Off | GmuState::Slumber => {
                self.state = GmuState::PoweringOn;
                Ok(())
            }
            other => Err(GmuError::InvalidTransition {
                from: other,
                to: GmuState::PoweringOn,
            }),
        }
    }

    /// Transitions from [`GmuState::PoweringOn`] into [`GmuState::FwLoading`].
    pub fn begin_fw_load(&mut self) -> Result<(), GmuError> {
        if self.state != GmuState::PoweringOn {
            return Err(GmuError::InvalidTransition {
                from: self.state,
                to: GmuState::FwLoading,
            });
        }
        self.state = GmuState::FwLoading;
        Ok(())
    }

    /// Records that GMU firmware has been loaded into hardware.
    pub fn mark_fw_loaded(&mut self) {
        self.fw_loaded = true;
    }

    /// Transitions from [`GmuState::FwLoading`] or [`GmuState::PoweringOn`] into [`GmuState::Active`].
    ///
    /// Fails with [`GmuError::FirmwareNotLoaded`] if firmware has not been marked loaded.
    /// Increments [`Self::boot_count`] with saturation on success.
    pub fn activate(&mut self) -> Result<(), GmuError> {
        if !matches!(self.state, GmuState::FwLoading | GmuState::PoweringOn) {
            return Err(GmuError::InvalidTransition {
                from: self.state,
                to: GmuState::Active,
            });
        }
        if !self.fw_loaded {
            return Err(GmuError::FirmwareNotLoaded);
        }
        self.state = GmuState::Active;
        self.boot_count = self.boot_count.saturating_add(1);
        Ok(())
    }

    /// Transitions from [`GmuState::Active`] into [`GmuState::Slumber`].
    pub fn enter_slumber(&mut self) -> Result<(), GmuError> {
        if self.state != GmuState::Active {
            return Err(GmuError::InvalidTransition {
                from: self.state,
                to: GmuState::Slumber,
            });
        }
        self.state = GmuState::Slumber;
        Ok(())
    }

    /// Forces the state machine into [`GmuState::Fault`] and increments [`Self::fault_count`].
    pub fn report_fault(&mut self) {
        self.state = GmuState::Fault;
        self.fault_count = self.fault_count.saturating_add(1);
    }

    /// Resets the lifecycle state back to [`GmuState::Off`].
    pub fn reset(&mut self) {
        self.state = GmuState::Off;
    }
}
