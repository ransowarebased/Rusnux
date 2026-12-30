#![no_std]
//! Generic I2C sensor traits and register-level helpers (acyclic: no bus crate dep).

pub use rusnux_linux::input::InputError;

/// Hardware-agnostic I2C register access trait passed by the board or test harness.
pub trait I2cRegOps {
    /// Reads `out.len()` consecutive bytes starting at register `reg` from device `addr`.
    fn read_regs(&mut self, addr: u16, reg: u8, out: &mut [u8]) -> Result<(), InputError>;
    /// Writes a single byte `val` to register `reg` on device `addr`.
    fn write_reg(&mut self, addr: u16, reg: u8, val: u8) -> Result<(), InputError>;
}

/// Three-axis acceleration measurement scaled in milli-g (`1000 mg = 1 g`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AccelSampleMg {
    /// X-axis acceleration in milli-g.
    pub x: i32,
    /// Y-axis acceleration in milli-g.
    pub y: i32,
    /// Z-axis acceleration in milli-g.
    pub z: i32,
}

/// Binary proximity classification reported by a proximity sensor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProximityState {
    /// An object is detected within the near threshold.
    Near,
    /// No object is detected within range.
    Far,
}

/// Ambient illuminance measurement in lux.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LuxReading(pub u32);

/// Generic 3-axis accelerometer driver interface.
pub trait Accelerometer {
    /// Reads the device's chip identification register value.
    fn who_am_i(&mut self) -> Result<u8, InputError>;
    /// Returns `true` if [`Self::who_am_i`] matches the expected device ID.
    fn probe(&mut self) -> Result<bool, InputError>;
    /// Reads and scales the current X, Y, and Z acceleration in milli-g.
    fn read_accel_mg(&mut self) -> Result<AccelSampleMg, InputError>;
}

/// Generic proximity sensor interface.
pub trait ProximitySensor {
    /// Samples the sensor and returns the current near/far proximity state.
    fn read_proximity(&mut self) -> Result<ProximityState, InputError>;
}

/// Generic ambient light sensor interface.
pub trait AmbientLightSensor {
    /// Samples the sensor and returns ambient illuminance in lux.
    fn read_lux(&mut self) -> Result<LuxReading, InputError>;
}

/// Configurable I2C 3-axis accelerometer driver descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccelConfig {
    /// 7-bit or 10-bit I2C slave address.
    pub i2c_addr: u16,
    /// Register address containing the chip ID (`WHO_AM_I`).
    pub chip_id_reg: u8,
    /// Expected chip ID byte for [`Accelerometer::probe`].
    pub expected_id: u8,
    /// Starting register address of the 6-byte XYZ sample block.
    pub data_reg: u8,
    /// Scale factor in micro-g per LSB (e.g. 61 => ~0.061 mg/LSB for +-2g 16-bit).
    pub ug_per_lsb: i32,
    /// `true` if 16-bit axis samples are stored in big-endian byte order.
    pub big_endian: bool,
}

/// Generic I2C 3-axis accelerometer driver parameterized by [`I2cRegOps`] and [`AccelConfig`].
pub struct GenericAccelI2c<B: I2cRegOps> {
    bus: B,
    cfg: AccelConfig,
}

impl<B: I2cRegOps> GenericAccelI2c<B> {
    /// Creates a new accelerometer driver owning `bus` and configured with `cfg`.
    pub const fn new(bus: B, cfg: AccelConfig) -> Self {
        Self { bus, cfg }
    }

    /// Returns a shared reference to the underlying I2C register backend.
    pub fn bus(&self) -> &B {
        &self.bus
    }

    /// Returns a mutable reference to the underlying I2C register backend.
    pub fn bus_mut(&mut self) -> &mut B {
        &mut self.bus
    }

    /// Returns the accelerometer register and scaling configuration.
    pub fn config(&self) -> &AccelConfig {
        &self.cfg
    }

    fn decode_i16(&self, b0: u8, b1: u8) -> i16 {
        if self.cfg.big_endian {
            i16::from_be_bytes([b0, b1])
        } else {
            i16::from_le_bytes([b0, b1])
        }
    }
}

impl<B: I2cRegOps> Accelerometer for GenericAccelI2c<B> {
    fn who_am_i(&mut self) -> Result<u8, InputError> {
        let mut id = [0u8; 1];
        self.bus
            .read_regs(self.cfg.i2c_addr, self.cfg.chip_id_reg, &mut id)?;
        Ok(id[0])
    }

    fn probe(&mut self) -> Result<bool, InputError> {
        Ok(self.who_am_i()? == self.cfg.expected_id)
    }

    fn read_accel_mg(&mut self) -> Result<AccelSampleMg, InputError> {
        let mut raw = [0u8; 6];
        self.bus
            .read_regs(self.cfg.i2c_addr, self.cfg.data_reg, &mut raw)?;
        let rx = i64::from(self.decode_i16(raw[0], raw[1]));
        let ry = i64::from(self.decode_i16(raw[2], raw[3]));
        let rz = i64::from(self.decode_i16(raw[4], raw[5]));
        let scale = i64::from(self.cfg.ug_per_lsb);
        Ok(AccelSampleMg {
            x: ((rx * scale) / 1000) as i32,
            y: ((ry * scale) / 1000) as i32,
            z: ((rz * scale) / 1000) as i32,
        })
    }
}

/// Configurable I2C combined Proximity + Ambient Light sensor with near/far hysteresis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxAlsConfig {
    /// 7-bit or 10-bit I2C slave address.
    pub i2c_addr: u16,
    /// Starting register address of the 16-bit proximity data register.
    pub prox_reg: u8,
    /// Starting register address of the 16-bit ambient light data register.
    pub als_reg: u8,
    /// Raw count at or above which state transitions from [`ProximityState::Far`] to [`ProximityState::Near`].
    pub near_threshold: u16,
    /// Raw count at or below which state transitions from [`ProximityState::Near`] to [`ProximityState::Far`].
    pub far_threshold: u16,
    /// Milli-lux per raw count (e.g. 500 => 0.5 lux/count).
    pub millilux_per_lsb: u32,
    /// `true` if 16-bit sensor registers are stored in big-endian byte order.
    pub big_endian: bool,
}

/// Generic I2C combined proximity and ambient light sensor driver with hysteresis.
pub struct GenericProxAlsI2c<B: I2cRegOps> {
    bus: B,
    cfg: ProxAlsConfig,
    last_prox: ProximityState,
}

impl<B: I2cRegOps> GenericProxAlsI2c<B> {
    /// Creates a new proximity/ALS driver initialized in the [`ProximityState::Far`] state.
    pub const fn new(bus: B, cfg: ProxAlsConfig) -> Self {
        Self {
            bus,
            cfg,
            last_prox: ProximityState::Far,
        }
    }

    /// Returns a shared reference to the underlying I2C register backend.
    pub fn bus(&self) -> &B {
        &self.bus
    }

    /// Returns a mutable reference to the underlying I2C register backend.
    pub fn bus_mut(&mut self) -> &mut B {
        &mut self.bus
    }

    fn decode_u16(&self, b0: u8, b1: u8) -> u16 {
        if self.cfg.big_endian {
            u16::from_be_bytes([b0, b1])
        } else {
            u16::from_le_bytes([b0, b1])
        }
    }
}

impl<B: I2cRegOps> ProximitySensor for GenericProxAlsI2c<B> {
    fn read_proximity(&mut self) -> Result<ProximityState, InputError> {
        let mut raw = [0u8; 2];
        self.bus
            .read_regs(self.cfg.i2c_addr, self.cfg.prox_reg, &mut raw)?;
        let val = self.decode_u16(raw[0], raw[1]);
        self.last_prox = match self.last_prox {
            ProximityState::Far => {
                if val >= self.cfg.near_threshold {
                    ProximityState::Near
                } else {
                    ProximityState::Far
                }
            }
            ProximityState::Near => {
                if val <= self.cfg.far_threshold {
                    ProximityState::Far
                } else {
                    ProximityState::Near
                }
            }
        };
        Ok(self.last_prox)
    }
}

impl<B: I2cRegOps> AmbientLightSensor for GenericProxAlsI2c<B> {
    fn read_lux(&mut self) -> Result<LuxReading, InputError> {
        let mut raw = [0u8; 2];
        self.bus
            .read_regs(self.cfg.i2c_addr, self.cfg.als_reg, &mut raw)?;
        let val = u64::from(self.decode_u16(raw[0], raw[1]));
        let lux = (val * u64::from(self.cfg.millilux_per_lsb)) / 1000;
        Ok(LuxReading(lux as u32))
    }
}

/// Pure in-memory self-test verifying `who_am_i()`, XYZ mg scaling,
/// proximity hysteresis, and ALS lux decoding over a mock I2C register bank.
pub fn selftest_sensors() -> bool {
    struct MockI2c {
        regs: [u8; 256],
    }
    impl I2cRegOps for MockI2c {
        fn read_regs(&mut self, _addr: u16, reg: u8, out: &mut [u8]) -> Result<(), InputError> {
            let start = reg as usize;
            let end = start.checked_add(out.len()).ok_or(InputError::InvalidParameter)?;
            if end > self.regs.len() {
                return Err(InputError::InvalidParameter);
            }
            out.copy_from_slice(&self.regs[start..end]);
            Ok(())
        }
        fn write_reg(&mut self, _addr: u16, reg: u8, val: u8) -> Result<(), InputError> {
            self.regs[reg as usize] = val;
            Ok(())
        }
    }

    // 1. Accelerometer probe + XYZ decode (little-endian, 1000 ug/LSB = 1 mg/LSB).
    let mut accel_bus = MockI2c { regs: [0u8; 256] };
    accel_bus.regs[0x0F] = 0x6A;
    accel_bus.regs[0x28..0x2A].copy_from_slice(&(-500i16).to_le_bytes());
    accel_bus.regs[0x2A..0x2C].copy_from_slice(&(250i16).to_le_bytes());
    accel_bus.regs[0x2C..0x2E].copy_from_slice(&(1000i16).to_le_bytes());

    let mut accel = GenericAccelI2c::new(
        accel_bus,
        AccelConfig {
            i2c_addr: 0x6B,
            chip_id_reg: 0x0F,
            expected_id: 0x6A,
            data_reg: 0x28,
            ug_per_lsb: 1000,
            big_endian: false,
        },
    );
    if accel.probe() != Ok(true) {
        return false;
    }
    if accel.read_accel_mg()
        != Ok(AccelSampleMg {
            x: -500,
            y: 250,
            z: 1000,
        })
    {
        return false;
    }

    // 2. Proximity hysteresis (near >= 200, far <= 120) + ALS lux (500 mlux/LSB).
    let mut pa_bus = MockI2c { regs: [0u8; 256] };
    pa_bus.regs[0x10..0x12].copy_from_slice(&150u16.to_le_bytes()); // deadband while Far -> Far
    pa_bus.regs[0x20..0x22].copy_from_slice(&600u16.to_le_bytes()); // 300 lux

    let mut pa = GenericProxAlsI2c::new(
        pa_bus,
        ProxAlsConfig {
            i2c_addr: 0x48,
            prox_reg: 0x10,
            als_reg: 0x20,
            near_threshold: 200,
            far_threshold: 120,
            millilux_per_lsb: 500,
            big_endian: false,
        },
    );
    if pa.read_proximity() != Ok(ProximityState::Far) {
        return false;
    }
    pa.bus_mut().regs[0x10..0x12].copy_from_slice(&220u16.to_le_bytes());
    if pa.read_proximity() != Ok(ProximityState::Near) {
        return false;
    }
    pa.bus_mut().regs[0x10..0x12].copy_from_slice(&150u16.to_le_bytes()); // deadband while Near -> Near
    if pa.read_proximity() != Ok(ProximityState::Near) {
        return false;
    }
    pa.bus_mut().regs[0x10..0x12].copy_from_slice(&100u16.to_le_bytes());
    if pa.read_proximity() != Ok(ProximityState::Far) {
        return false;
    }
    pa.read_lux() == Ok(LuxReading(300))
}
