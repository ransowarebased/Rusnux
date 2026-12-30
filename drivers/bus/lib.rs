#![no_std]
//! Generic bus, clock, reset, power, RTC, shared-memory, and SPMI interfaces and drivers.

pub use rusnux_drv_clk::{clk, gcc_sm6125};
pub use rusnux_drv_i2c::qcom_geni_i2c;
pub use rusnux_drv_power_supply::power_supply;
pub use rusnux_drv_rtc::rtc;
pub use rusnux_drv_soc_qcom::smem;
pub use rusnux_drv_spmi::spmi;
pub use rusnux_linux::bus::{BusError, I2cBus, SpiBus};

pub use clk::{ClockController, ClockDesc, ClockTableProfile, ResetController, ResetDesc};
pub use gcc_sm6125::{trinket_gcc_profile, GccSm6125, SM6125_CLOCKS};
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
    selftest_spmi, PmicRegulator, QcomSpmiArb, SpmiArbProfile, SpmiBus, SpmiChannelDesc,
    SpmiPmicId, SpmiProbeReport, PMIC_ARB_APID_MAP_V5_BASE, PMIC_ARB_CMD, PMIC_ARB_CORE_VERSION,
    PMIC_ARB_RDATA0, PMIC_ARB_RDATA1, PMIC_ARB_REG_CHNL_V5_BASE, PMIC_ARB_STATUS, PMIC_ARB_WDATA0,
    PMIC_ARB_WDATA1, SM6125_SPMI_CORE_SIZE, SM6125_SPMI_MAX_APIDS,
};
