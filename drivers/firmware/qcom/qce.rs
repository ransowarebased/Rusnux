//! Qualcomm Crypto Engine (`/dev/qce`) descriptor and command structs.
//!
//! Used by Keymaster, Gatekeeper, and FBE inline encryption integration.
//! Verified directly from `work/stock_boot/Image` (`qcedev_ioctl`) & DTB #8:
//! - ioctl magic `0x87`, tag `"DEVC"` (`0x5643_4544`)
//! - `qcedev`/`qcrypto` `0x01b2_0000` (`0x20000`), BAM `0x01b0_4000` (`0x24000`, SPI 247)
//!
//! TODO(re): verify exact internal QCE BAM/engine register offsets from `work/stock_boot/Image`.

/// Verified `/dev/qce` (`qcedev`) ioctl magic (`0x87`, NOT `'Q'`).
pub const QCEDEV_IOC_MAGIC: u8 = 0x87;
/// Verified internal driver tag (`"DEVC"`).
pub const QCEDEV_DRIVER_TAG: u32 = 0x5643_4544;

/// Verified `qcedev_ioctl` alternate command `0x01` (payload size `0x2a0`).
pub const QCEDEV_IOCTL_ALT_CMD_01: u32 = 0xc2a0_8701; // size 0x2a0
/// Verified `qcedev_ioctl` alternate command `0x02` (payload size `0x2a0`).
pub const QCEDEV_IOCTL_ALT_CMD_02: u32 = 0xc2a0_8702; // size 0x2a0
/// Verified `qcedev_ioctl` command `0x03` (payload size `0x140`).
pub const QCEDEV_IOCTL_CMD_03: u32 = 0xc140_8703; // size 0x140
/// Verified `qcedev_ioctl` command `0x04` (payload size `0x140`).
pub const QCEDEV_IOCTL_CMD_04: u32 = 0xc140_8704; // size 0x140
/// Verified `qcedev_ioctl` command `0x05` (payload size `0x140`).
pub const QCEDEV_IOCTL_CMD_05: u32 = 0xc140_8705; // size 0x140
/// Verified `qcedev_ioctl` command `0x06` (payload size `0x140`).
pub const QCEDEV_IOCTL_CMD_06: u32 = 0xc140_8706; // size 0x140
/// Verified `qcedev_ioctl` command `0x07` (payload size `0x140`).
pub const QCEDEV_IOCTL_CMD_07: u32 = 0xc140_8707; // size 0x140
/// Verified `qcedev_ioctl` command `0x08` (payload size `0x140`).
pub const QCEDEV_IOCTL_CMD_08: u32 = 0xc140_8708; // size 0x140
/// Verified `qcedev_ioctl` command `0x09` (payload size `0x140`).
pub const QCEDEV_IOCTL_CMD_09: u32 = 0xc140_8709; // size 0x140
/// Verified `qcedev_ioctl` extended command `0x09` (payload size `0x148`).
pub const QCEDEV_IOCTL_EXT_CMD_09: u32 = 0xc148_8709; // size 0x148
/// Verified `qcedev_ioctl` extended command `0x0a` (payload size `0x148`).
pub const QCEDEV_IOCTL_EXT_CMD_0A: u32 = 0xc148_870a; // size 0x148
/// Verified `qcedev_ioctl` extended command `0x0b` (payload size `0x044`).
pub const QCEDEV_IOCTL_EXT_CMD_0B: u32 = 0xc044_870b; // size 0x044

/// Typed IP-block hardware profile (passed by board / FDT discovery).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QceProfile {
    /// Base physical MMIO address of the crypto engine register block.
    pub crypto_base: u64,
    /// Size in bytes of the crypto engine MMIO window.
    pub crypto_size: u64,
    /// Base physical MMIO address of the QCE BAM DMA controller.
    pub bam_base: u64,
    /// Size in bytes of the BAM MMIO window.
    pub bam_size: u64,
    /// GIC SPI interrupt number for the QCE BAM controller.
    pub bam_spi_irq: u32,
}

impl QceProfile {
    /// Verified DTB #8 profile for Qualcomm SM6125 (`trinket`/`ginkgo`).
    pub const fn sm6125() -> Self {
        Self {
            crypto_base: QCE_MMIO_BASE,
            crypto_size: QCE_MMIO_SIZE,
            bam_base: QCE_BAM_BASE,
            bam_size: QCE_BAM_SIZE,
            bam_spi_irq: QCE_BAM_SPI_IRQ,
        }
    }
}

/// Base physical MMIO address of the SM6125 QCE crypto engine (`qcedev`/`qcrypto`).
pub const QCE_MMIO_BASE: u64 = 0x01b2_0000;
/// Size in bytes of the SM6125 QCE crypto engine MMIO window.
pub const QCE_MMIO_SIZE: u64 = 0x0002_0000;
/// Base physical MMIO address of the SM6125 QCE BAM DMA controller.
pub const QCE_BAM_BASE: u64 = 0x01b0_4000;
/// Size in bytes of the SM6125 QCE BAM MMIO window.
pub const QCE_BAM_SIZE: u64 = 0x0002_4000;
/// GIC SPI interrupt number of the SM6125 QCE BAM controller.
pub const QCE_BAM_SPI_IRQ: u32 = 247;

/// Maximum supported key length in bytes in [`QceKeyConfig`].
pub const QCE_MAX_KEY_SIZE: usize = 64;
/// Maximum supported initialization vector length in bytes in [`QceKeyConfig`].
pub const QCE_MAX_IV_SIZE: usize = 32;

/// Symmetric cipher algorithm selector for QCE requests.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QceCipherAlg {
    /// Single DES cipher.
    Des = 0,
    /// Triple DES (3DES) cipher.
    TripleDes = 1,
    /// AES cipher.
    Aes = 2,
    /// AES-XTS cipher mode for storage encryption.
    AesXts = 3,
}

/// Block cipher mode of operation selector for QCE requests.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QceCipherMode {
    /// Electronic Codebook (ECB) mode.
    Ecb = 0,
    /// Cipher Block Chaining (CBC) mode.
    Cbc = 1,
    /// Counter (CTR) mode.
    Ctr = 2,
    /// XEX-based tweaked-codebook mode with ciphertext stealing (XTS).
    Xts = 3,
    /// Counter with CBC-MAC (CCM) authenticated encryption mode.
    Ccm = 4,
}

/// Authentication / hash algorithm selector for QCE requests.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QceAuthAlg {
    /// No authentication or hashing.
    None = 0,
    /// SHA-1 digest.
    Sha1 = 1,
    /// SHA-256 digest.
    Sha256 = 2,
    /// HMAC-SHA-1 message authentication code.
    HmacSha1 = 3,
    /// HMAC-SHA-256 message authentication code.
    HmacSha256 = 4,
    /// AES-CMAC message authentication code.
    AesCmac = 5,
}

/// BAM command descriptor (`struct bam_cmd_element` equivalent).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QceBamCmdDesc {
    /// Target register physical address.
    pub addr: u32,
    /// Data word to write or compare.
    pub data: u32,
    /// Bitmask selecting bits of `data` to apply.
    pub mask: u32,
    /// Reserved alignment padding word.
    pub reserved: u32,
}

/// Key slot / key material descriptor.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QceKeyConfig {
    /// Raw software key bytes (zero-padded up to [`QCE_MAX_KEY_SIZE`]).
    pub key: [u8; QCE_MAX_KEY_SIZE],
    /// Number of valid bytes in `key`.
    pub key_len: u32,
    /// Raw initialization vector bytes (zero-padded up to [`QCE_MAX_IV_SIZE`]).
    pub iv: [u8; QCE_MAX_IV_SIZE],
    /// Number of valid bytes in `iv`.
    pub iv_len: u32,
    /// When `true`, use the hardware key slot specified by `key_slot` instead of `key`.
    pub use_hw_key: bool,
    /// Hardware key slot index when `use_hw_key` is `true`.
    pub key_slot: u8,
}

impl Default for QceKeyConfig {
    fn default() -> Self {
        Self {
            key: [0; QCE_MAX_KEY_SIZE],
            key_len: 0,
            iv: [0; QCE_MAX_IV_SIZE],
            iv_len: 0,
            use_hw_key: false,
            key_slot: 0,
        }
    }
}

/// Clean-room crypto request descriptor for QCE submissions.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QceCryptoReq {
    /// Cipher algorithm to execute.
    pub cipher_alg: QceCipherAlg,
    /// Block cipher mode of operation.
    pub cipher_mode: QceCipherMode,
    /// Authentication or digest algorithm to execute.
    pub auth_alg: QceAuthAlg,
    /// Operation direction (`true` for encryption, `false` for decryption).
    pub encrypt: bool,
    /// Source buffer physical address.
    pub src_phys: u64,
    /// Destination buffer physical address.
    pub dst_phys: u64,
    /// Length of input data in bytes.
    pub data_len: u32,
    /// Data unit number (tweak) for XTS inline encryption requests.
    pub dun: u64,
    /// Key and IV configuration for this request.
    pub key_cfg: QceKeyConfig,
}
