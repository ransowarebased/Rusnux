//! Qualcomm QUPv3 GENI SE I2C controller scaffold.

use core::ptr::{read_volatile, write_volatile};

use crate::{BusError, I2cBus};

// Standard GENI SE I2C register offsets (TODO(re): verify on SM6125).
const SE_I2C_TX_TRANS_LEN: usize = 0x26C;
const SE_I2C_RX_TRANS_LEN: usize = 0x270;
const SE_I2C_SCL_COUNTERS: usize = 0x278;
const SE_GENI_M_CMD0: usize = 0x600;
const SE_GENI_M_IRQ_STATUS: usize = 0x610;
const SE_GENI_M_IRQ_CLEAR: usize = 0x618;
const SE_GENI_TX_FIFON: usize = 0x700;
const SE_GENI_RX_FIFON: usize = 0x780;
const SE_GENI_TX_FIFO_STATUS: usize = 0x800;
const SE_GENI_RX_FIFO_STATUS: usize = 0x804;

// GENI I2C M_CMD0 opcodes (bits 31:27).
const I2C_WRITE: u32 = 0x1 << 27;
const I2C_READ: u32 = 0x2 << 27;
const I2C_SLV_ADDR_SHIFT: u32 = 9;
const I2C_STRETCH_EN: u32 = 1 << 2;

// M_IRQ status bits (TODO(re): verify on SM6125).
const M_CMD_DONE_EN: u32 = 1 << 0;
const M_NACK_EN: u32 = 1 << 25;
const M_BUS_PROTO_EN: u32 = 1 << 24;

const POLL_ITERS: u32 = 200_000;

/// Configuration parameters for a Qualcomm QUPv3 GENI SE I2C instance.
#[derive(Debug, Clone, Copy)]
pub struct GeniI2cConfig {
    /// Virtual base address of the mapped GENI SE MMIO register block.
    pub base: usize,
    /// Target I2C SCL clock frequency in hertz.
    pub bus_hz: u32,
}

impl GeniI2cConfig {
    /// Creates a new GENI SE I2C configuration.
    pub const fn new(base: usize, bus_hz: u32) -> Self {
        Self { base, bus_hz }
    }
}

/// Qualcomm QUPv3 GENI Serial Engine I2C controller driver.
///
/// Callers must supply a valid, mapped, 4-byte-aligned GENI SE MMIO base address
/// in [`GeniI2cConfig::base`] before invoking transfer methods.
pub struct QcomGeniI2c {
    cfg: GeniI2cConfig,
}

impl QcomGeniI2c {
    /// Creates a new GENI SE I2C driver from `cfg`.
    ///
    /// # Safety
    ///
    /// The caller must ensure that `cfg.base` is the base address of a valid, mapped,
    /// 4-byte-aligned GENI SE MMIO register block covering all register offsets used by
    /// this driver (up to `SE_GENI_RX_FIFO_STATUS`), and that no other code aliases or
    /// concurrently accesses those registers without external synchronization.
    pub const unsafe fn new(cfg: GeniI2cConfig) -> Self {
        Self { cfg }
    }

    #[inline]
    fn read_reg(&self, off: usize) -> u32 {
        // SAFETY: Caller must ensure `self.cfg.base + off` refers to a valid,
        // mapped, 4-byte-aligned GENI SE MMIO register. Only `init()` checks
        // for a zero base address; transfer methods rely on caller setup.
        unsafe { read_volatile((self.cfg.base + off) as *const u32) }
    }

    #[inline]
    fn write_reg(&self, off: usize, val: u32) {
        // SAFETY: Caller must ensure `self.cfg.base + off` refers to a valid,
        // mapped, 4-byte-aligned writable GENI SE MMIO register. Only `init()`
        // checks for a zero base address; transfer methods rely on caller setup.
        unsafe { write_volatile((self.cfg.base + off) as *mut u32, val) }
    }

    /// Initialize I2C SCL timing (TODO(re): verify on SM6125 clock-rate tables).
    pub fn init(&mut self) -> Result<(), BusError> {
        if self.cfg.base == 0 {
            return Err(BusError::NotInitialized);
        }
        let scl_cfg = if self.cfg.bus_hz >= 400_000 {
            0x0007_0B1C // Fast-mode placeholder
        } else {
            0x0010_1E3C // Standard-mode placeholder
        };
        self.write_reg(SE_I2C_SCL_COUNTERS, scl_cfg);
        self.write_reg(SE_GENI_M_IRQ_CLEAR, 0xFFFF_FFFF);
        Ok(())
    }

    fn wait_cmd_done(&self) -> Result<(), BusError> {
        for _ in 0..POLL_ITERS {
            let st = self.read_reg(SE_GENI_M_IRQ_STATUS);
            if (st & M_NACK_EN) != 0 {
                self.write_reg(SE_GENI_M_IRQ_CLEAR, st);
                return Err(BusError::Nack);
            }
            if (st & M_BUS_PROTO_EN) != 0 {
                self.write_reg(SE_GENI_M_IRQ_CLEAR, st);
                return Err(BusError::ArbitrationLost);
            }
            if (st & M_CMD_DONE_EN) != 0 {
                self.write_reg(SE_GENI_M_IRQ_CLEAR, st);
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(BusError::Timeout)
    }

    fn write_tx(&self, addr: u16, data: &[u8], stretch: bool) -> Result<(), BusError> {
        self.write_reg(SE_GENI_M_IRQ_CLEAR, 0xFFFF_FFFF);
        self.write_reg(SE_I2C_TX_TRANS_LEN, data.len() as u32);
        let mut cmd = I2C_WRITE | (u32::from(addr & 0x7F) << I2C_SLV_ADDR_SHIFT);
        if stretch {
            cmd |= I2C_STRETCH_EN;
        }
        self.write_reg(SE_GENI_M_CMD0, cmd);

        let mut i = 0;
        while i < data.len() {
            let mut word = 0u32;
            for j in 0..4 {
                if i + j < data.len() {
                    word |= u32::from(data[i + j]) << (j * 8);
                }
            }
            while (self.read_reg(SE_GENI_TX_FIFO_STATUS) & 0x0FFF_FFFF) >= 16 {
                core::hint::spin_loop();
            }
            self.write_reg(SE_GENI_TX_FIFON, word);
            i += 4;
        }
        self.wait_cmd_done()
    }

    fn read_rx(&self, addr: u16, buf: &mut [u8]) -> Result<(), BusError> {
        self.write_reg(SE_GENI_M_IRQ_CLEAR, 0xFFFF_FFFF);
        self.write_reg(SE_I2C_RX_TRANS_LEN, buf.len() as u32);
        let cmd = I2C_READ | (u32::from(addr & 0x7F) << I2C_SLV_ADDR_SHIFT);
        self.write_reg(SE_GENI_M_CMD0, cmd);

        let mut i = 0;
        while i < buf.len() {
            let mut ready = false;
            for _ in 0..POLL_ITERS {
                if (self.read_reg(SE_GENI_RX_FIFO_STATUS) & 0x01FF_FFFF) > 0 {
                    ready = true;
                    break;
                }
                core::hint::spin_loop();
            }
            if !ready {
                return Err(BusError::Timeout);
            }
            let word = self.read_reg(SE_GENI_RX_FIFON).to_le_bytes();
            for b in word {
                if i < buf.len() {
                    buf[i] = b;
                    i += 1;
                }
            }
        }
        self.wait_cmd_done()
    }
}

impl I2cBus for QcomGeniI2c {
    fn write(&mut self, addr: u16, data: &[u8]) -> Result<(), BusError> {
        self.write_tx(addr, data, false)
    }

    fn read(&mut self, addr: u16, buf: &mut [u8]) -> Result<(), BusError> {
        self.read_rx(addr, buf)
    }

    fn write_read(
        &mut self,
        addr: u16,
        write_buf: &[u8],
        read_buf: &mut [u8],
    ) -> Result<(), BusError> {
        self.write_tx(addr, write_buf, true)?;
        self.read_rx(addr, read_buf)
    }
}
