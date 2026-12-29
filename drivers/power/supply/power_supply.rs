//! Generic battery / charger (`power_supply`) interface matching Android `healthd`
//! and `/sys/class/power_supply/{battery,usb}/*` sysfs conventions.

use core::fmt::Write;

use crate::{BusError, SpmiBus};

/// Battery charging state exposed through `power_supply` sysfs attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatteryStatus {
    /// Battery is actively receiving charge current.
    Charging,
    /// Battery is supplying system load.
    Discharging,
    /// External power is present, but charging is halted.
    NotCharging,
    /// Battery has reached full state of charge.
    Full,
    /// Charging state could not be determined.
    Unknown,
}

impl BatteryStatus {
    /// Returns the Linux sysfs string representation of this status.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Charging => "Charging",
            Self::Discharging => "Discharging",
            Self::NotCharging => "Not charging",
            Self::Full => "Full",
            Self::Unknown => "Unknown",
        }
    }
}

/// Detected USB/external charger type reported via `POWER_SUPPLY_USB_TYPE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChargerType {
    /// No charger detected or unknown source.
    None,
    /// USB Standard Downstream Port (SDP).
    UsbSdp,
    /// USB Dedicated Charging Port (DCP).
    UsbDcp,
    /// USB Charging Downstream Port (CDP).
    UsbCdp,
    /// USB Power Delivery (PD) source.
    UsbPd,
}

impl ChargerType {
    /// Returns the Linux sysfs string representation of this charger type.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "Unknown",
            Self::UsbSdp => "USB",
            Self::UsbDcp => "USB_DCP",
            Self::UsbCdp => "USB_CDP",
            Self::UsbPd => "USB_PD",
        }
    }
}

/// Point-in-time snapshot of battery and charger telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatterySnapshot {
    /// State of charge as a percentage (`0..=100`).
    pub capacity_pct: u8,
    /// Battery terminal voltage in microvolts.
    pub voltage_uv: i32,
    /// Battery current in microamps.
    pub current_ua: i32,
    /// Temperature in tenths of a degree Celsius (e.g. `250` = 25.0 °C).
    pub temp_decideg: i16,
    /// Current charging status.
    pub status: BatteryStatus,
    /// Whether an external charger is online.
    pub online: bool,
    /// Detected charger type.
    pub charger_type: ChargerType,
}

impl BatterySnapshot {
    /// Format Android `healthd`/uevent key-value lines into `buf`.
    pub fn format_sysfs_uevent<'a>(&self, buf: &'a mut [u8]) -> Option<&'a str> {
        let mut w = SliceWriter { buf, pos: 0 };
        write!(
            w,
            "POWER_SUPPLY_NAME=battery\n\
             POWER_SUPPLY_STATUS={}\n\
             POWER_SUPPLY_CAPACITY={}\n\
             POWER_SUPPLY_VOLTAGE_NOW={}\n\
             POWER_SUPPLY_CURRENT_NOW={}\n\
             POWER_SUPPLY_TEMP={}\n\
             POWER_SUPPLY_ONLINE={}\n\
             POWER_SUPPLY_USB_TYPE={}\n",
            self.status.as_str(),
            self.capacity_pct.min(100),
            self.voltage_uv,
            self.current_ua,
            self.temp_decideg,
            if self.online { 1 } else { 0 },
            self.charger_type.as_str()
        )
        .ok()?;
        let len = w.pos;
        core::str::from_utf8(&buf[..len]).ok()
    }

    /// Format a single `/sys/class/power_supply/{battery,usb}/<attr_name>` value.
    pub fn format_sysfs_attr<'a>(&self, attr_name: &str, buf: &'a mut [u8]) -> Option<&'a str> {
        let mut w = SliceWriter { buf, pos: 0 };
        match attr_name {
            "status" => writeln!(w, "{}", self.status.as_str()),
            "capacity" => writeln!(w, "{}", self.capacity_pct.min(100)),
            "voltage_now" => writeln!(w, "{}", self.voltage_uv),
            "current_now" => writeln!(w, "{}", self.current_ua),
            "temp" => writeln!(w, "{}", self.temp_decideg),
            "online" => writeln!(w, "{}", if self.online { 1 } else { 0 }),
            "type" | "usb_type" => writeln!(w, "{}", self.charger_type.as_str()),
            _ => return None,
        }
        .ok()?;
        let len = w.pos;
        core::str::from_utf8(&buf[..len]).ok()
    }
}

struct SliceWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl Write for SliceWriter<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        if self.pos + bytes.len() > self.buf.len() {
            return Err(core::fmt::Error);
        }
        self.buf[self.pos..self.pos + bytes.len()].copy_from_slice(bytes);
        self.pos += bytes.len();
        Ok(())
    }
}

/// Platform-agnostic battery / charger telemetry interface.
pub trait PowerSupplyDriver {
    /// Reads the current battery and charger telemetry snapshot.
    fn read_snapshot(&self) -> Result<BatterySnapshot, BusError>;
}

/// Deterministic software / QEMU mock battery provider.
pub struct SoftBattery {
    snapshot: BatterySnapshot,
}

impl SoftBattery {
    /// Creates a software battery provider returning `snapshot`.
    pub const fn new(snapshot: BatterySnapshot) -> Self {
        Self { snapshot }
    }

    /// Creates a default mock charging battery suitable for QEMU testing.
    pub const fn qemu_default() -> Self {
        Self::new(BatterySnapshot {
            capacity_pct: 85,
            voltage_uv: 4_120_000,
            current_ua: 1_200_000,
            temp_decideg: 265,
            status: BatteryStatus::Charging,
            online: true,
            charger_type: ChargerType::UsbDcp,
        })
    }

    /// Replaces the stored battery snapshot.
    pub fn set_snapshot(&mut self, snapshot: BatterySnapshot) {
        self.snapshot = snapshot;
    }
}

impl PowerSupplyDriver for SoftBattery {
    fn read_snapshot(&self) -> Result<BatterySnapshot, BusError> {
        Ok(self.snapshot)
    }
}

/// Typed SPMI PMIC fuel-gauge / charger profile (keeps generic driver SoC-agnostic).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PowerSupplyProfile {
    /// Profile identifier string.
    pub name: &'static str,
    /// SPMI slave identifier hosting the fuel-gauge peripheral.
    pub sid: u8,
    /// 16-bit SPMI peripheral base address of the fuel gauge.
    pub fg_base_addr: u16,
    /// Register offset for raw state-of-charge percentage.
    pub soc_offset: u8,
    /// Register offset for raw battery voltage (2-byte little-endian).
    pub voltage_offset: u8,
    /// Register offset for raw battery current (2-byte little-endian).
    pub current_offset: u8,
    /// Register offset for raw battery temperature (2-byte little-endian).
    pub temp_offset: u8,
    /// Register offset for charger status bits.
    pub chg_status_offset: u8,
}

impl PowerSupplyProfile {
    /// Placeholder PMI632 fuel-gauge profile for SM6125 (`ginkgo`).
    // TODO(re): verify on SM6125 — confirm PMI632 FG/QG SID, peripheral base,
    // and register offsets from stock_boot/dtb and qti_qg / smb5 drivers.
    pub const fn pmi632_stub() -> Self {
        Self {
            name: "pmi632-qg",
            sid: 2,
            fg_base_addr: 0x4800,
            soc_offset: 0x10,
            voltage_offset: 0x20,
            current_offset: 0x28,
            temp_offset: 0x30,
            chg_status_offset: 0x06,
        }
    }
}

/// Qualcomm PMI632 fuel-gauge reader over a generic [`SpmiBus`].
pub struct QcomPmi632FuelGauge<'a> {
    spmi: &'a dyn SpmiBus,
    profile: PowerSupplyProfile,
    apid: u16,
}

impl<'a> QcomPmi632FuelGauge<'a> {
    /// Creates a PMI632 fuel-gauge reader backed by `spmi` at channel `apid`.
    pub const fn new(spmi: &'a dyn SpmiBus, profile: PowerSupplyProfile, apid: u16) -> Self {
        Self {
            spmi,
            profile,
            apid,
        }
    }

    /// Returns the fuel-gauge register profile used by this reader.
    pub const fn profile(&self) -> PowerSupplyProfile {
        self.profile
    }
}

impl PowerSupplyDriver for QcomPmi632FuelGauge<'_> {
    fn read_snapshot(&self) -> Result<BatterySnapshot, BusError> {
        // TODO(re): verify on SM6125 — convert raw QG ADC counts to uV/uA/decidegC.
        let soc_raw = self.spmi.read_byte(self.apid, self.profile.soc_offset)?;
        let mut vraw = [0u8; 2];
        self.spmi
            .read_bytes(self.apid, self.profile.voltage_offset, &mut vraw)?;
        let mut iraw = [0u8; 2];
        self.spmi
            .read_bytes(self.apid, self.profile.current_offset, &mut iraw)?;
        let mut traw = [0u8; 2];
        self.spmi
            .read_bytes(self.apid, self.profile.temp_offset, &mut traw)?;
        let chg_raw = self
            .spmi
            .read_byte(self.apid, self.profile.chg_status_offset)?;

        let online = (chg_raw & 0x01) != 0;
        let status = if online {
            if soc_raw >= 100 {
                BatteryStatus::Full
            } else {
                BatteryStatus::Charging
            }
        } else {
            BatteryStatus::Discharging
        };

        Ok(BatterySnapshot {
            capacity_pct: soc_raw.min(100),
            voltage_uv: i32::from(u16::from_le_bytes(vraw)) * 1000,
            current_ua: i32::from(i16::from_le_bytes(iraw)) * 1000,
            temp_decideg: i16::from_le_bytes(traw),
            status,
            online,
            charger_type: if online {
                ChargerType::UsbSdp
            } else {
                ChargerType::None
            },
        })
    }
}

/// Pure in-memory self-test verifying `SoftBattery`, uevent formatting, and sysfs attrs.
pub fn selftest_power_supply() -> bool {
    let mut bat = SoftBattery::qemu_default();
    let Ok(snap) = bat.read_snapshot() else {
        return false;
    };
    let mut buf = [0u8; 256];
    let Some(uevent) = snap.format_sysfs_uevent(&mut buf) else {
        return false;
    };
    if !uevent.contains("POWER_SUPPLY_STATUS=Charging\n")
        || !uevent.contains("POWER_SUPPLY_CAPACITY=85\n")
        || !uevent.contains("POWER_SUPPLY_USB_TYPE=USB_DCP\n")
    {
        return false;
    }

    let mut abuf = [0u8; 32];
    if snap.format_sysfs_attr("voltage_now", &mut abuf) != Some("4120000\n") {
        return false;
    }
    if snap.format_sysfs_attr("nonexistent", &mut abuf).is_some() {
        return false;
    }

    bat.set_snapshot(BatterySnapshot {
        capacity_pct: 100,
        status: BatteryStatus::Full,
        online: false,
        charger_type: ChargerType::None,
        ..snap
    });
    let Ok(snap2) = bat.read_snapshot() else {
        return false;
    };
    snap2.format_sysfs_attr("status", &mut abuf) == Some("Full\n")
        && snap2.format_sysfs_attr("online", &mut abuf) == Some("0\n")
}
