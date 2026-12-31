#![no_std]
//! Reflected IEEE 802.3 CRC32 (polynomial `0xEDB8_8320`), as used by GPT, `.xz`
//! and the overlay checkpoints (Linux `lib/crc32`).

/// CRC32 of `data` with the standard initial value and final inversion.
pub fn crc32_ieee(data: &[u8]) -> u32 {
    crc32_update(0xFFFF_FFFF, data) ^ 0xFFFF_FFFF
}

/// Continues an incremental calculation over `data`, without the final inversion.
pub fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}
