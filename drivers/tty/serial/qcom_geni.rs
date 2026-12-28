//! Qualcomm QUPv3 GENI SE UART driver (`ttyMSM0` on SM6125 / `trinket`).
//!
//! Register offsets follow the standard Qualcomm GENI Serial Engine layout.
//! Exact SM6125 (`ginkgo`) SE base address, clock divider, and GPIO/pinctrl setup
//! must be cross-checked against `work/stock_boot/dtb` and IDA 9.5 analysis.

use core::ptr::{read_volatile, write_volatile};

use crate::{ConsoleDriver, ConsoleError};

/// Verified debug UART (`ttyMSM0` / `qcom,qup_uart@0x4a90000`, size `0x4000`, SPI 331)
/// from SM6125 / `ginkgo` stock DTB index 8.
pub const SM6125_UART_BASE_PLACEHOLDER: usize = 0x04A9_0000;
/// Size of the SM6125 `qcom,qup_uart@0x4a90000` MMIO window in bytes (`16 KiB`).
pub const SM6125_UART_SIZE: usize = 0x4000;
/// GIC Shared Peripheral Interrupt (SPI) number for the SM6125 debug UART.
pub const SM6125_UART_SPI_IRQ: u32 = 331;

// Common GENI SE registers (TODO(re): verify on SM6125).
const GENI_FORCE_DEFAULT_REG: usize = 0x020;
const GENI_SER_M_CLK_CFG: usize = 0x048;
const GENI_SER_S_CLK_CFG: usize = 0x04C;
const GENI_FW_REVISION_RO: usize = 0x068;

// UART protocol-specific configuration registers (TODO(re): verify on SM6125).
const SE_UART_TX_TRANS_CFG: usize = 0x25C;
const SE_UART_TX_WORD_LEN: usize = 0x268;
const SE_UART_TX_STOP_BIT_LEN: usize = 0x26C;
const SE_UART_TX_TRANS_LEN: usize = 0x270;
const SE_UART_RX_TRANS_CFG: usize = 0x280;
const SE_UART_RX_WORD_LEN: usize = 0x28C;
const SE_UART_RX_STALE_CNT: usize = 0x294;
const SE_UART_TX_PARITY_CFG: usize = 0x2A4;
const SE_UART_RX_PARITY_CFG: usize = 0x2A8;

// FIFO packing configuration (TODO(re): verify on SM6125).
const SE_GENI_TX_PACKING_CFG0: usize = 0x260;
const SE_GENI_TX_PACKING_CFG1: usize = 0x264;
const SE_GENI_RX_PACKING_CFG0: usize = 0x284;
const SE_GENI_RX_PACKING_CFG1: usize = 0x288;

// Main/Secondary sequencer commands and IRQs (TODO(re): verify on SM6125).
const SE_GENI_M_CMD0: usize = 0x600;
const SE_GENI_M_IRQ_STATUS: usize = 0x610;
const SE_GENI_M_IRQ_EN: usize = 0x614;
const SE_GENI_M_IRQ_CLEAR: usize = 0x618;
const SE_GENI_S_CMD0: usize = 0x630;
const SE_GENI_S_IRQ_STATUS: usize = 0x640;
const SE_GENI_S_IRQ_EN: usize = 0x644;
const SE_GENI_S_IRQ_CLEAR: usize = 0x648;

// Data FIFOs & status (TODO(re): verify on SM6125).
const SE_GENI_TX_FIFON: usize = 0x700;
const SE_GENI_RX_FIFON: usize = 0x780;
const SE_GENI_TX_FIFO_STATUS: usize = 0x800;
const SE_GENI_RX_FIFO_STATUS: usize = 0x804;
const SE_GENI_TX_WATERMARK_REG: usize = 0x80C;
const SE_GENI_RX_WATERMARK_REG: usize = 0x810;

// M/S command opcodes for UART protocol.
const M_CMD_START_TX: u32 = 1 << 27;
const S_CMD_START_RX: u32 = 1 << 27;

// M_IRQ bits.
const M_CMD_DONE_EN: u32 = 1 << 0;
const M_TX_FIFO_WATERMARK_EN: u32 = 1 << 30;

// S_IRQ bits.
const S_RX_FIFO_WATERMARK_EN: u32 = 1 << 26;
const S_RX_FIFO_LAST_EN: u32 = 1 << 27;

// FIFO status fields.
const TX_FIFO_WC_MASK: u32 = 0x0FFF_FFFF;
const RX_FIFO_WC_MASK: u32 = 0x01FF_FFFF;
const RX_LAST_VALID_BYTES_SHIFT: u32 = 28;
const RX_LAST_VALID_BYTES_MASK: u32 = 0x03;
const RX_LAST_BIT: u32 = 1 << 31;

// Default packing for 4 bytes per FIFO word (8-bit words).
const PACKING_CFG0_4B: u32 = 0x000F_841E;
const PACKING_CFG1_4B: u32 = 0x000F_841E;

const POLL_TIMEOUT_ITERS: u32 = 200_000;

/// Configuration parameters for a Qualcomm QUPv3 GENI SE UART instance.
#[derive(Debug, Clone, Copy)]
pub struct GeniUartConfig {
    /// Physical or virtual MMIO base address of the Serial Engine.
    pub base: usize,
    /// Root Serial Engine clock frequency in hertz.
    pub se_clk_hz: u32,
    /// Target UART baud rate in bits per second.
    pub baud_rate: u32,
    /// If true, keep ABL/bootloader clock and pinctrl configuration intact.
    pub reuse_bootloader_init: bool,
}

impl GeniUartConfig {
    /// Returns the default configuration targeting SM6125 `ginkgo` (`ttyMSM0`).
    pub const fn sm6125_default() -> Self {
        Self {
            base: SM6125_UART_BASE_PLACEHOLDER,
            // TODO(re): verify on SM6125 — confirm GCC_QUPV3_WRAP_x_S_y root clock rate.
            se_clk_hz: 7_372_800,
            baud_rate: 115_200,
            reuse_bootloader_init: true,
        }
    }
}

/// Polled driver for a Qualcomm QUPv3 GENI Serial Engine configured for UART.
pub struct QcomGeniUart {
    cfg: GeniUartConfig,
    rx_cache: u32,
    rx_cache_len: u8,
    rx_cache_idx: u8,
}

impl QcomGeniUart {
    /// Creates a driver instance from an explicit [`GeniUartConfig`].
    ///
    /// # Safety
    /// `cfg.base` must be the valid, mapped, 4-byte-aligned MMIO base address of a Qualcomm QUPv3
    /// GENI Serial Engine window (covering through `SE_GENI_RX_WATERMARK_REG`), with no
    /// conflicting unsynchronized accesses while this handle is used.
    pub const unsafe fn new(cfg: GeniUartConfig) -> Self {
        Self {
            cfg,
            rx_cache: 0,
            rx_cache_len: 0,
            rx_cache_idx: 0,
        }
    }

    /// Creates a driver instance using [`GeniUartConfig::sm6125_default`] with `base` overridden.
    ///
    /// # Safety
    /// `base` must be the valid, mapped, 4-byte-aligned MMIO base address of a Qualcomm QUPv3
    /// GENI Serial Engine window (covering through `SE_GENI_RX_WATERMARK_REG`), with no
    /// conflicting unsynchronized accesses while this handle is used.
    pub const unsafe fn from_base(base: usize) -> Self {
        let mut cfg = GeniUartConfig::sm6125_default();
        cfg.base = base;
        // SAFETY: Forwarded directly from the caller's contract on `from_base`.
        unsafe { Self::new(cfg) }
    }

    /// Returns the configured GENI Serial Engine MMIO base address.
    pub const fn base(&self) -> usize {
        self.cfg.base
    }

    #[inline]
    fn read_reg(&self, offset: usize) -> u32 {
        // SAFETY: Upheld by the `unsafe fn` constructor contract: `cfg.base` is a valid, mapped,
        // 4-byte-aligned QUPv3 GENI SE MMIO window and all callers pass valid register offsets.
        unsafe { read_volatile((self.cfg.base + offset) as *const u32) }
    }

    #[inline]
    fn write_reg(&self, offset: usize, val: u32) {
        // SAFETY: Upheld by the `unsafe fn` constructor contract: `cfg.base` is a valid, mapped,
        // 4-byte-aligned QUPv3 GENI SE MMIO window, callers pass valid register offsets, and
        // access is not aliased.
        unsafe { write_volatile((self.cfg.base + offset) as *mut u32, val) }
    }

    /// Reads the read-only GENI firmware revision register (`GENI_FW_REVISION_RO`).
    pub fn fw_revision(&self) -> u32 {
        self.read_reg(GENI_FW_REVISION_RO)
    }

    /// Returns the current number of 32-bit words queued in the TX FIFO.
    pub fn tx_fifo_words(&self) -> u32 {
        self.read_reg(SE_GENI_TX_FIFO_STATUS) & TX_FIFO_WC_MASK
    }

    /// Reads the raw RX FIFO status register (`SE_GENI_RX_FIFO_STATUS`).
    pub fn rx_fifo_status(&self) -> u32 {
        self.read_reg(SE_GENI_RX_FIFO_STATUS)
    }

    /// Reads the secondary sequencer interrupt status register (`SE_GENI_S_IRQ_STATUS`).
    pub fn rx_irq_status(&self) -> u32 {
        self.read_reg(SE_GENI_S_IRQ_STATUS)
    }

    fn compute_clk_div(se_clk_hz: u32, baud_rate: u32) -> Result<u32, ConsoleError> {
        // GENI UART oversampling factor is typically 16 (TODO(re): verify on SM6125).
        let denom = baud_rate.saturating_mul(16);
        if se_clk_hz == 0 || denom == 0 {
            return Err(ConsoleError::InvalidConfig);
        }
        let div = (se_clk_hz + denom / 2) / denom;
        Ok(div.max(1))
    }

    fn start_tx_transfer(&self, byte_len: u32) {
        self.write_reg(SE_GENI_M_IRQ_CLEAR, M_CMD_DONE_EN | M_TX_FIFO_WATERMARK_EN);
        self.write_reg(SE_UART_TX_TRANS_LEN, byte_len);
        self.write_reg(SE_GENI_M_CMD0, M_CMD_START_TX);
    }

    fn wait_tx_cmd_done(&self) -> bool {
        for _ in 0..POLL_TIMEOUT_ITERS {
            let status = self.read_reg(SE_GENI_M_IRQ_STATUS);
            if (status & M_CMD_DONE_EN) != 0 {
                self.write_reg(SE_GENI_M_IRQ_CLEAR, M_CMD_DONE_EN);
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }

    /// Transmit a contiguous byte slice as a single GENI UART TX transaction (4 bytes/word).
    pub fn write_bytes_burst(&mut self, bytes: &[u8]) -> Result<(), ConsoleError> {
        if bytes.is_empty() {
            return Ok(());
        }
        let len = bytes.len() as u32;
        self.start_tx_transfer(len);

        let mut i = 0;
        while i < bytes.len() {
            let mut word = 0u32;
            for j in 0..4 {
                if i + j < bytes.len() {
                    word |= u32::from(bytes[i + j]) << (j * 8);
                }
            }
            let mut spins = 0u32;
            while self.tx_fifo_words() >= 16 {
                spins += 1;
                if spins > POLL_TIMEOUT_ITERS {
                    return Err(ConsoleError::Timeout);
                }
                core::hint::spin_loop();
            }
            self.write_reg(SE_GENI_TX_FIFON, word);
            i += 4;
        }

        if self.wait_tx_cmd_done() {
            Ok(())
        } else {
            Err(ConsoleError::Timeout)
        }
    }

    /// Arm RX sequencer for polled reception.
    pub fn enable_rx(&self) {
        self.write_reg(
            SE_GENI_S_IRQ_CLEAR,
            S_RX_FIFO_WATERMARK_EN | S_RX_FIFO_LAST_EN,
        );
        self.write_reg(SE_GENI_S_CMD0, S_CMD_START_RX);
    }
}

impl ConsoleDriver for QcomGeniUart {
    fn init(&mut self) -> Result<(), ConsoleError> {
        if self.cfg.base == 0 {
            return Err(ConsoleError::InvalidConfig);
        }
        // TODO(re): verify on SM6125 — configure GCC clocks and TLMM GPIOs when not
        // reusing ABL's pre-initialized console state.
        if !self.cfg.reuse_bootloader_init {
            let div = Self::compute_clk_div(self.cfg.se_clk_hz, self.cfg.baud_rate)?;
            let clk_cfg = (div << 4) | 0x1;
            self.write_reg(GENI_SER_M_CLK_CFG, clk_cfg);
            self.write_reg(GENI_SER_S_CLK_CFG, clk_cfg);

            self.write_reg(GENI_FORCE_DEFAULT_REG, 1);
            self.write_reg(SE_UART_TX_PARITY_CFG, 0);
            self.write_reg(SE_UART_RX_PARITY_CFG, 0);
            self.write_reg(SE_UART_TX_WORD_LEN, 8);
            self.write_reg(SE_UART_RX_WORD_LEN, 8);
            self.write_reg(SE_UART_TX_STOP_BIT_LEN, 0); // 1 stop bit
            self.write_reg(SE_UART_TX_TRANS_CFG, 0);
            self.write_reg(SE_UART_RX_TRANS_CFG, 0);
            self.write_reg(SE_UART_RX_STALE_CNT, 0x16 * 16);
        }

        // Program standard 4-byte-per-word packing and polling watermarks.
        self.write_reg(SE_GENI_TX_PACKING_CFG0, PACKING_CFG0_4B);
        self.write_reg(SE_GENI_TX_PACKING_CFG1, PACKING_CFG1_4B);
        self.write_reg(SE_GENI_RX_PACKING_CFG0, PACKING_CFG0_4B);
        self.write_reg(SE_GENI_RX_PACKING_CFG1, PACKING_CFG1_4B);
        self.write_reg(SE_GENI_TX_WATERMARK_REG, 1);
        self.write_reg(SE_GENI_RX_WATERMARK_REG, 1);
        self.write_reg(SE_GENI_M_IRQ_EN, 0);
        self.write_reg(SE_GENI_S_IRQ_EN, 0);
        self.write_reg(SE_GENI_M_IRQ_CLEAR, 0xFFFF_FFFF);
        self.write_reg(SE_GENI_S_IRQ_CLEAR, 0xFFFF_FFFF);

        self.rx_cache = 0;
        self.rx_cache_len = 0;
        self.rx_cache_idx = 0;
        self.enable_rx();
        Ok(())
    }

    fn write_byte(&mut self, byte: u8) {
        let mut spins = 0u32;
        while self.tx_fifo_words() >= 16 {
            spins += 1;
            if spins > POLL_TIMEOUT_ITERS {
                return;
            }
            core::hint::spin_loop();
        }
        self.start_tx_transfer(1);
        self.write_reg(SE_GENI_TX_FIFON, u32::from(byte));
        let _ = self.wait_tx_cmd_done();
    }

    fn write_str(&mut self, s: &str) {
        // Chunk writes so CRLF translation happens in a small stack buffer using burst TX.
        let mut buf = [0u8; 64];
        let mut pos = 0;
        for b in s.bytes() {
            if b == b'\n' {
                if pos + 2 > buf.len() {
                    let _ = self.write_bytes_burst(&buf[..pos]);
                    pos = 0;
                }
                buf[pos] = b'\r';
                buf[pos + 1] = b'\n';
                pos += 2;
            } else {
                if pos >= buf.len() {
                    let _ = self.write_bytes_burst(&buf[..pos]);
                    pos = 0;
                }
                buf[pos] = b;
                pos += 1;
            }
        }
        if pos > 0 {
            let _ = self.write_bytes_burst(&buf[..pos]);
        }
    }

    fn read_byte(&mut self) -> Option<u8> {
        if self.rx_cache_idx < self.rx_cache_len {
            let shift = u32::from(self.rx_cache_idx) * 8;
            self.rx_cache_idx += 1;
            return Some(((self.rx_cache >> shift) & 0xFF) as u8);
        }

        let status = self.rx_fifo_status();
        let wc = status & RX_FIFO_WC_MASK;
        if wc == 0 {
            return None;
        }
        let word = self.read_reg(SE_GENI_RX_FIFON);
        let valid = if wc == 1 && (status & RX_LAST_BIT) != 0 {
            let last_valid = ((status >> RX_LAST_VALID_BYTES_SHIFT) & RX_LAST_VALID_BYTES_MASK) as u8;
            if last_valid == 0 { 4 } else { last_valid }
        } else {
            4
        };
        self.rx_cache = word;
        self.rx_cache_len = valid;
        self.rx_cache_idx = 1;
        Some((word & 0xFF) as u8)
    }

    fn flush(&mut self) {
        let mut spins = 0u32;
        while self.tx_fifo_words() != 0 {
            spins += 1;
            if spins > POLL_TIMEOUT_ITERS {
                break;
            }
            core::hint::spin_loop();
        }
    }
}
