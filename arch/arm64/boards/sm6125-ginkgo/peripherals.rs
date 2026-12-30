//! Board-specific peripheral descriptors for Redmi Note 8 (`ginkgo` / `SM6125`).
//!
//! Keeps verified DTB/DTBO facts and provisional board defaults isolated from
//! generic display, input, and haptic drivers.

use rusnux_drv_audio::{AudioCodecDesc, CodecBus};
use rusnux_drv_display::{FbInfo, PixelFormat, WledProfile};
use rusnux_drivers::gpio_keys::{GpioKeyDesc, GpioKeys};
use rusnux_drv_input::{KeyCode, TouchDescriptor, TouchVariant, VibratorBackend, VibratorDesc};
use rusnux_drv_ipc::{IonHeapDescriptor, IonHeapProfile, IonHeapType};

/// Redmi Note 8 (`ginkgo`) IPS LCD panel width in pixels.
pub const GINKGO_SPLASH_WIDTH: usize = 1080;
/// Redmi Note 8 (`ginkgo`) IPS LCD panel height in pixels.
pub const GINKGO_SPLASH_HEIGHT: usize = 2340;

/// Returns the provisional continuous-splash descriptor for Redmi Note 8 (`ginkgo`).
pub const fn ginkgo_splash_info(base: usize) -> FbInfo {
    FbInfo::from_params(
        base,
        GINKGO_SPLASH_WIDTH,
        GINKGO_SPLASH_HEIGHT,
        // TODO(re): verify on SM6125 — confirm ABL uses XRGB8888/ARGB8888 (vs RGB888/BGR).
        GINKGO_SPLASH_WIDTH * 4,
        PixelFormat::Xrgb8888,
    )
}

/// Placeholder PMI632 WLED profile for SM6125 (`ginkgo`).
// TODO(re): verify on SM6125 — confirm PMI632 WLED SID, sink base address,
// and register offsets from stock_boot/dtb and pmi632-wled driver.
pub const PMI632_WLED_PROFILE_STUB: WledProfile = WledProfile {
    name: "pmi632-wled",
    sid: 3,
    sink_base_addr: 0xD800,
    max_brightness: 4095,
    mod_en_offset: 0x46,
    brightness_lsb_offset: 0x4E,
    brightness_msb_offset: 0x4F,
};

/// Physical buttons on Redmi Note 8 (`ginkgo`), verified from stock DTB #8,
/// DTBO #14, and `stock_boot/Image`:
/// - `volume_up`: PM6125 (`sid=0`) SPMI GPIO5 (`ppid=0x0C4`, `STATUS=0x10` bit 0, active-low)
/// - `volume_down`: PM6125 (`sid=0`) PON (`ppid=0x008`, `INT_RT_STS=0x10` bit 1, `RESIN_N`)
/// - `power`: PM6125 (`sid=0`) PON (`ppid=0x008`, `INT_RT_STS=0x10` bit 0, `KPDPWR_N`)
pub const GINKGO_GPIO_KEYS: [GpioKeyDesc; 3] = [
    GpioKeyDesc {
        name: "volume_up",
        code: KeyCode::VolumeUp,
        gpio: Some(5),
        active_low: true,
        debounce_ms: 15,
        wakeup: true,
        via_pmic_pon: false,
    },
    GpioKeyDesc {
        name: "volume_down",
        code: KeyCode::VolumeDown,
        gpio: Some(0x0801),
        active_low: false,
        debounce_ms: 15,
        wakeup: true,
        via_pmic_pon: true,
    },
    GpioKeyDesc {
        name: "power",
        code: KeyCode::Power,
        gpio: Some(0x0800),
        active_low: false,
        debounce_ms: 15,
        wakeup: true,
        via_pmic_pon: true,
    },
];

/// Creates a debounced key scanner configured with [`GINKGO_GPIO_KEYS`].
pub const fn ginkgo_gpio_keys() -> GpioKeys<3> {
    GpioKeys::new(GINKGO_GPIO_KEYS)
}

/// Known touch IC variants shipped on Redmi Note 8 (`ginkgo`) panels.
// TODO(re): verify on SM6125 — confirm exact I2C/SPI bus, addresses, and IRQ/reset GPIOs
// from stock_boot/dtb and dtbo_idx=14.
pub const GINKGO_TOUCH_VARIANTS: [TouchDescriptor; 4] = [
    TouchDescriptor {
        variant: TouchVariant::GoodixGt9886,
        name: "goodix-gt9886",
        compatible: "goodix,gt9886",
        i2c_addr: 0x5D,
        max_x: 1080,
        max_y: 2340,
        max_contacts: 10,
        irq_gpio: None,
        reset_gpio: None,
        uses_spi: false,
    },
    TouchDescriptor {
        variant: TouchVariant::GoodixGt9xx,
        name: "goodix-gt9xx",
        compatible: "goodix,gt9xx",
        i2c_addr: 0x14,
        max_x: 1080,
        max_y: 2340,
        max_contacts: 10,
        irq_gpio: None,
        reset_gpio: None,
        uses_spi: false,
    },
    TouchDescriptor {
        variant: TouchVariant::NovatekNt36xxx,
        name: "novatek-nt36xxx",
        compatible: "novatek,NVT-ts",
        i2c_addr: 0x62,
        max_x: 1080,
        max_y: 2340,
        max_contacts: 10,
        irq_gpio: None,
        reset_gpio: None,
        uses_spi: true,
    },
    TouchDescriptor {
        variant: TouchVariant::FocalTechFt8xxx,
        name: "focaltech-ft8xxx",
        compatible: "focaltech,fts",
        i2c_addr: 0x38,
        max_x: 1080,
        max_y: 2340,
        max_contacts: 10,
        irq_gpio: None,
        reset_gpio: None,
        uses_spi: false,
    },
];

/// Default placeholder vibrator descriptor for Redmi Note 8 (`ginkgo`).
// TODO(re): verify on SM6125 — confirm whether ginkgo uses PMI632 haptics or Awinic I2C.
pub const GINKGO_VIBRATOR_DEFAULT: VibratorDesc = VibratorDesc {
    name: "qti-haptics",
    backend: VibratorBackend::PmicQtiHaptics,
    max_duration_ms: 15_000,
    default_amplitude: 0x80,
    bus_addr: 0xC000,
};

/// Verified `*_dlkm` audio stack observed in `/proc/modules` on Redmi Note 8 (`ginkgo`).
/// Reference: `devices/redminote8/docs/kernel-and-mitigations.md`.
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

/// Qualcomm content-protection flag for trusted VM buffers.
pub const ION_FLAG_CP_TRUSTED_VM: u32 = 1 << 15;
/// Qualcomm content-protection flag for protected video pixel buffers.
pub const ION_FLAG_CP_PIXEL: u32 = 1 << 17;
/// Qualcomm content-protection flag for protected non-pixel buffers (bitstreams, metadata).
pub const ION_FLAG_CP_NON_PIXEL: u32 = 1 << 18;
/// Qualcomm content-protection flag for camera buffers.
pub const ION_FLAG_CP_CAMERA: u32 = 1 << 19;
/// Qualcomm content-protection flag for secure display buffers.
pub const ION_FLAG_CP_SEC_DISPLAY: u32 = 1 << 25;

/// Verified vendor ION heap descriptors for SM6125 (`ginkgo`, DTB #8 & `work/stock_boot/Image`).
pub const SM6125_ION_HEAPS: &[IonHeapDescriptor] = &[
    IonHeapDescriptor {
        name: "system_secure",
        heap_id: 9,
        heap_type: IonHeapType::System,
        base_phys: None,
        size: None,
        secure: true,
    },
    IonHeapDescriptor {
        name: "secure_display_region",
        heap_id: 10,
        heap_type: IonHeapType::Dma,
        base_phys: None, // Dynamic pool in DTB #8 (HYP_CMA)
        size: Some(0x08c0_0000),
        secure: true,
    },
    IonHeapDescriptor {
        name: "secure_carveout",
        heap_id: 14,
        heap_type: IonHeapType::Carveout,
        base_phys: None,
        size: None,
        secure: true,
    },
    IonHeapDescriptor {
        name: "qseecom_ta_region",
        heap_id: 19,
        heap_type: IonHeapType::Dma,
        base_phys: None, // Dynamic pool in DTB #8
        size: Some(0x0100_0000),
        secure: true,
    },
    IonHeapDescriptor {
        name: "sdsp_region",
        heap_id: 22,
        heap_type: IonHeapType::Dma,
        base_phys: None, // Dynamic pool in DTB #8
        size: Some(0x0040_0000),
        secure: false,
    },
    IonHeapDescriptor {
        name: "system",
        heap_id: 25,
        heap_type: IonHeapType::System,
        base_phys: None,
        size: None,
        secure: false,
    },
    IonHeapDescriptor {
        name: "qseecom_region",
        heap_id: 27,
        heap_type: IonHeapType::Dma,
        base_phys: Some(0x5e40_0000), // Verified DTB #8: qseecom_region@5e400000
        size: Some(0x0140_0000),      // Verified DTB #8: size 0x1400000 (no-map)
        secure: true,
    },
];

/// Verified vendor ION heap profile for SM6125 (`trinket`/`ginkgo`) from `work/stock_boot/Image` & DTB #8.
pub const fn sm6125_ion_profile() -> IonHeapProfile {
    IonHeapProfile::new("qcom,trinket-ion", SM6125_ION_HEAPS)
}
