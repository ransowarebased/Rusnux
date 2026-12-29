//! Generic clock and reset controller interfaces and descriptors.

use crate::BusError;

/// Descriptor for a single branch clock and optional root clock generator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockDesc {
    /// Driver-assigned numeric clock identifier used with [`ClockController`].
    pub id: u32,
    /// Human-readable clock name matching the SoC clock table.
    pub name: &'static str,
    /// Offset of branch clock control register (CBCR) relative to controller base.
    pub cbcr_offset: usize,
    /// Optional root clock generator (RCG2) CMD_RCGR register offset relative to controller base.
    pub rcgr_offset: Option<usize>,
    /// Nominal default clock rate in hertz.
    pub default_rate_hz: u64,
}

/// Descriptor for a peripheral block reset control register (BCR).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResetDesc {
    /// Driver-assigned numeric reset identifier.
    pub id: u32,
    /// Human-readable reset line name.
    pub name: &'static str,
    /// Offset of BCR register relative to controller base.
    pub bcr_offset: usize,
}

/// Typed SoC clock table profile (keeps clock controller drivers generic across SoC revisions).
#[derive(Debug, Clone, Copy)]
pub struct ClockTableProfile {
    /// Profile identifier string.
    pub name: &'static str,
    /// Device-tree `compatible` string for this clock controller.
    pub compatible: &'static str,
    /// Static table of clock descriptors owned by this profile.
    pub clocks: &'static [ClockDesc],
}

/// Generic interface for enabling, querying, and configuring SoC clocks.
pub trait ClockController {
    /// Enables the branch clock identified by `id`.
    fn enable_clock(&mut self, id: u32) -> Result<(), BusError>;
    /// Disables the branch clock identified by `id`.
    fn disable_clock(&mut self, id: u32) -> Result<(), BusError>;
    /// Returns whether the clock identified by `id` is currently running.
    fn is_enabled(&self, id: u32) -> Result<bool, BusError>;
    /// Returns the rate in hertz for the clock identified by `id`.
    fn get_rate_hz(&self, id: u32) -> Result<u64, BusError>;
    /// Configures the rate in hertz for the clock identified by `id`.
    fn set_rate_hz(&mut self, id: u32, rate_hz: u64) -> Result<(), BusError>;
}

/// Generic interface for asserting and deasserting peripheral reset lines.
pub trait ResetController {
    /// Asserts the reset line described by `desc`.
    fn assert_reset(&mut self, desc: &ResetDesc) -> Result<(), BusError>;
    /// Deasserts the reset line described by `desc`.
    fn deassert_reset(&mut self, desc: &ResetDesc) -> Result<(), BusError>;
}
