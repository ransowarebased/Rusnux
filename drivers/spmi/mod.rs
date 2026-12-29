//! Generic SPMI bus abstraction and vendor arbiter drivers.

#[path = "spmi_pmic_arb.rs"]
pub mod pmic_arb;

use crate::BusError;

pub use pmic_arb::{
    selftest_spmi, PmicRegulator, QcomSpmiArb, SpmiArbProfile, SpmiChannelDesc, SpmiPmicId,
    SpmiProbeReport, PMIC_ARB_APID_MAP_V5_BASE, PMIC_ARB_CMD, PMIC_ARB_CORE_VERSION,
    PMIC_ARB_RDATA0, PMIC_ARB_RDATA1, PMIC_ARB_REG_CHNL_V5_BASE, PMIC_ARB_STATUS, PMIC_ARB_WDATA0,
    PMIC_ARB_WDATA1, SM6125_SPMI_CORE_SIZE, SM6125_SPMI_MAX_APIDS,
};

/// Generic SPMI bus transfer interface for PMIC peripheral drivers.
pub trait SpmiBus {
    /// Reads 1..=4 bytes from peripheral `(apid, reg_off)` into `out`.
    fn read_bytes(&self, apid: u16, reg_off: u8, out: &mut [u8]) -> Result<(), BusError>;
    /// Writes 1..=4 bytes from `data` to peripheral `(apid, reg_off)`.
    fn write_bytes(&self, apid: u16, reg_off: u8, data: &[u8]) -> Result<(), BusError>;
    /// Reads a single byte from peripheral `(apid, reg_off)`.
    fn read_byte(&self, apid: u16, reg_off: u8) -> Result<u8, BusError> {
        let mut b = [0u8; 1];
        self.read_bytes(apid, reg_off, &mut b)?;
        Ok(b[0])
    }
    /// Writes a single byte `val` to peripheral `(apid, reg_off)`.
    fn write_byte(&self, apid: u16, reg_off: u8, val: u8) -> Result<(), BusError> {
        self.write_bytes(apid, reg_off, &[val])
    }
}
