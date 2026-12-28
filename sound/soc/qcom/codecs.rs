//! Audio codec & DSP module descriptor table matching stock `ginkgo` `*_dlkm` modules.
//!
//! Reference: `devices/redminote8/docs/kernel-and-mitigations.md`.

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

/// Static descriptor matching a stock audio `*_dlkm` component.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AudioCodecDesc {
    /// Stock kernel module name (e.g. `"wcd937x_dlkm"`).
    pub module_name: &'static str,
    /// Human-readable hardware component description.
    pub component: &'static str,
    /// Control or transport bus used to reach the component.
    pub bus: CodecBus,
    /// Verified MMIO base or I2C slave address, when known.
    pub i2c_or_mmio_addr: Option<u64>,
}

/// Verified `*_dlkm` audio stack observed in `/proc/modules` on Redmi Note 8 (`ginkgo`).
/// TODO(re): populate exact MMIO/I2C addresses from `work/stock_boot/dtb` and vendor `*_dlkm.ko`.
pub const GINKGO_AUDIO_CODECS: &[AudioCodecDesc] = &[
    AudioCodecDesc {
        module_name: "bolero_cdc_dlkm",
        component: "Bolero Digital Codec",
        bus: CodecBus::Internal,
        i2c_or_mmio_addr: None, // TODO(re): extract Bolero LPASS base address from DTB
    },
    AudioCodecDesc {
        module_name: "wcd937x_dlkm",
        component: "Qualcomm WCD937x Analog Codec",
        bus: CodecBus::SoundWire,
        i2c_or_mmio_addr: None,
    },
    AudioCodecDesc {
        module_name: "wcd937x_slave_dlkm",
        component: "WCD937x SoundWire Slave",
        bus: CodecBus::SoundWire,
        i2c_or_mmio_addr: None,
    },
    AudioCodecDesc {
        module_name: "wsa881x_dlkm",
        component: "Qualcomm WSA881x Smart Speaker Amp",
        bus: CodecBus::SoundWire,
        i2c_or_mmio_addr: None,
    },
    AudioCodecDesc {
        module_name: "max98937_dlkm",
        component: "Maxim MAX98937 Speaker Amp",
        bus: CodecBus::I2c,
        i2c_or_mmio_addr: None, // TODO(re): confirm I2C slave address (typically 0x38..0x3f)
    },
    AudioCodecDesc {
        module_name: "tx_macro_dlkm",
        component: "Bolero TX Macro",
        bus: CodecBus::Internal,
        i2c_or_mmio_addr: Some(0x0a46_0000), // Verified DTBO #14: `tx-macro@0a460000`
    },
    AudioCodecDesc {
        module_name: "rx_macro_dlkm",
        component: "Bolero RX Macro",
        bus: CodecBus::Internal,
        i2c_or_mmio_addr: Some(0x0a44_0000), // Verified DTBO #14: `rx-macro@0a440000`
    },
    AudioCodecDesc {
        module_name: "va_macro_dlkm",
        component: "Bolero VA Macro",
        bus: CodecBus::Internal,
        i2c_or_mmio_addr: None,
    },
    AudioCodecDesc {
        module_name: "wsa_macro_dlkm",
        component: "Bolero WSA Macro",
        bus: CodecBus::Internal,
        i2c_or_mmio_addr: None,
    },
    AudioCodecDesc {
        module_name: "swr_ctrl_dlkm",
        component: "SoundWire Master Controller",
        bus: CodecBus::SoundWire,
        i2c_or_mmio_addr: None,
    },
    AudioCodecDesc {
        module_name: "apr_dlkm",
        component: "Q6 APR Router",
        bus: CodecBus::Apr,
        i2c_or_mmio_addr: None,
    },
    AudioCodecDesc {
        module_name: "wglink_dlkm",
        component: "Audio GLINK Transport",
        bus: CodecBus::Glink,
        i2c_or_mmio_addr: None,
    },
];
