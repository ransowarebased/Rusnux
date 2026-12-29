//! Generic audio codec & DSP module descriptor types for Qualcomm ASoC platforms.

/// Control or transport bus used by an audio codec or DSP module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodecBus {
    /// SoundWire serial audio bus.
    SoundWire,
    /// Inter-Integrated Circuit (`I2C`) control bus.
    I2c,
    /// Serial Peripheral Interface (`SPI`) control bus.
    Spi,
    /// Qualcomm GLINK shared-memory IPC transport.
    Glink,
    /// Qualcomm Asynchronous Packet Router (`APR`) transport.
    Apr,
    /// SoC-internal LPASS/Bolero register bus.
    Internal,
}

/// Static descriptor matching a vendor audio `*_dlkm` component.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AudioCodecDesc {
    /// Kernel module name (e.g. `"wcd937x_dlkm"`).
    pub module_name: &'static str,
    /// Human-readable hardware component description.
    pub component: &'static str,
    /// Control or transport bus used to reach the component.
    pub bus: CodecBus,
    /// Verified MMIO base or I2C slave address, when known.
    pub i2c_or_mmio_addr: Option<u64>,
}
