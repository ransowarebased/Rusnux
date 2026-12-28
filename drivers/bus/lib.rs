#![no_std]
//! Clock, power, shared memory and serial bus drivers for the SM6125.

#[path = "../clk/qcom/gcc_sm6125.rs"]
pub mod gcc_sm6125;
#[path = "../power/supply/power_supply.rs"]
pub mod power_supply;
#[path = "../i2c/busses/qcom_geni_i2c.rs"]
pub mod qcom_geni_i2c;
#[path = "../rtc/rtc.rs"]
pub mod rtc;
#[path = "../soc/qcom/smem.rs"]
pub mod smem;
#[path = "../spmi/spmi.rs"]
pub mod spmi;

pub use gcc_sm6125::{
    trinket_gcc_profile, ClockController, ClockDesc, ClockTableProfile, GccSm6125,
    ResetController, ResetDesc, SM6125_CLOCKS, SM6125_GCC_BASE_PLACEHOLDER,
};
pub use power_supply::{
    selftest_power_supply, BatterySnapshot, BatteryStatus, ChargerType, PowerSupplyDriver,
    PowerSupplyProfile, QcomPmi632FuelGauge, SoftBattery,
};
pub use qcom_geni_i2c::{GeniI2cConfig, QcomGeniI2c};
pub use rtc::{selftest_rtc, DateTime, QcomPmicRtc, RtcDriver, RtcProfile, SoftRtc};
pub use smem::{
    QcomSmem, SmemHost, SmemItemRef, SmemPartitionHeader, SmemTocEntry, SmemTocHeader,
    SM6125_SMEM_BASE, SMEM_ITEM_AARM_PARTITION_TABLE, SMEM_ITEM_APPS_BOOT_MODE,
    SMEM_ITEM_BOARD_INFO_LOCATION, SMEM_ITEM_VERSION_INFO, SMEM_PTABLE_MAGIC, SMEM_TOC_MAGIC,
};
pub use spmi::{
    selftest_spmi, PmicRegulator, QcomSpmiArb, SpmiArbProfile, SpmiChannelDesc, SpmiPmicId,
    SpmiProbeReport, PMIC_ARB_APID_MAP_V5_BASE, PMIC_ARB_CMD, PMIC_ARB_CORE_VERSION,
    PMIC_ARB_RDATA0, PMIC_ARB_RDATA1, PMIC_ARB_REG_CHNL_V5_BASE, PMIC_ARB_STATUS, PMIC_ARB_WDATA0,
    PMIC_ARB_WDATA1, SM6125_SPMI_CHNLS_BASE, SM6125_SPMI_CNFG_BASE, SM6125_SPMI_CNFG_PLACEHOLDER,
    SM6125_SPMI_CNFG_SIZE, SM6125_SPMI_CORE_BASE, SM6125_SPMI_CORE_PLACEHOLDER,
    SM6125_SPMI_CORE_SIZE, SM6125_SPMI_INTR_BASE, SM6125_SPMI_MAX_APIDS, SM6125_SPMI_OBSRVR_BASE,
};

/// Errors returned by bus, clock, power, RTC, shared memory, and SPMI drivers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BusError {
    /// Controller or peripheral has not been initialized or has a zero MMIO base.
    NotInitialized,
    /// Polling a hardware status register exceeded the iteration limit.
    Timeout,
    /// Target device did not acknowledge an I2C address or data byte.
    Nack,
    /// Bus protocol error or loss of arbitration during a transfer.
    ArbitrationLost,
    /// Supplied device address, register offset, or transfer length is invalid.
    InvalidAddress,
    /// Header magic value did not match the expected signature.
    InvalidMagic,
    /// Requested descriptor, partition, or item was not present.
    NotFound,
    /// Operation is not implemented or supported for this descriptor or hardware.
    Unsupported,
    /// Provided buffer or mapped region is smaller than required.
    BufferTooSmall,
    /// Controller reported a transfer failure, denial, or dropped transaction.
    HardwareError,
}

/// Generic 7-bit/10-bit I2C controller interface.
pub trait I2cBus {
    /// Writes `data` to the target at `addr`.
    fn write(&mut self, addr: u16, data: &[u8]) -> Result<(), BusError>;
    /// Reads `buf.len()` bytes from the target at `addr` into `buf`.
    fn read(&mut self, addr: u16, buf: &mut [u8]) -> Result<(), BusError>;
    /// Writes `write_buf` and then reads `read_buf.len()` bytes from `addr` in a combined transaction.
    fn write_read(&mut self, addr: u16, write_buf: &[u8], read_buf: &mut [u8])
        -> Result<(), BusError>;
}

/// Generic full-duplex SPI controller interface.
pub trait SpiBus {
    /// Performs a full-duplex transfer, transmitting `tx` and storing received bytes in `rx`.
    fn transfer(&mut self, tx: &[u8], rx: &mut [u8]) -> Result<(), BusError>;
    /// Transmits `tx` while discarding received bytes.
    fn write(&mut self, tx: &[u8]) -> Result<(), BusError> {
        let mut dummy = [0u8; 0];
        self.transfer(tx, &mut dummy)
    }
    /// Receives bytes into `rx` while transmitting no payload bytes.
    fn read(&mut self, rx: &mut [u8]) -> Result<(), BusError> {
        self.transfer(&[], rx)
    }
}
