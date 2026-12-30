//! Generic battery and charger (`power_supply`) interface.

mod power_supply_core;

pub use power_supply_core::{
    selftest_power_supply, BatterySnapshot, BatteryStatus, ChargerType, PowerSupplyDriver,
    PowerSupplyProfile, QcomPmi632FuelGauge, SoftBattery,
};
