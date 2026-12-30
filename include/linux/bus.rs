//! Bus errors and controller traits shared by the peripheral drivers.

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
