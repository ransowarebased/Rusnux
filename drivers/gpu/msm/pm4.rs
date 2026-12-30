//! Adreno 5xx/6xx command processor packet headers.

/// Wait until the engine is idle.
pub const CP_WAIT_FOR_IDLE: u8 = 0x26;
/// Execute an indirect buffer.
pub const CP_INDIRECT_BUFFER: u8 = 0x3F;
/// Write an event, optionally a timestamp to memory.
pub const CP_EVENT_WRITE: u8 = 0x46;
/// Initialise the micro engine.
pub const CP_ME_INIT: u8 = 0x48;
/// Enter or leave secure mode.
pub const CP_SET_SECURE_MODE: u8 = 0x64;

/// `CP_EVENT_WRITE` event: flush caches, then write the timestamp.
pub const EVENT_CACHE_FLUSH_TS: u32 = 4;
/// `CP_EVENT_WRITE` flag: raise an interrupt once written.
pub const EVENT_IRQ: u32 = 1 << 31;

/// Returns 1 when `value` has an even number of set bits.
const fn odd_parity(value: u32) -> u32 {
    (value.count_ones() & 1) ^ 1
}

/// Header of an opcode packet followed by `count` dwords.
pub const fn type7(opcode: u8, count: u16) -> u32 {
    let (opcode, count) = ((opcode & 0x7F) as u32, (count & 0x3FFF) as u32);
    0x7000_0000 | count | (odd_parity(count) << 15) | (opcode << 16) | (odd_parity(opcode) << 23)
}

/// Header of a register write of `count` dwords starting at dword offset `register`.
pub const fn type4(register: u32, count: u8) -> u32 {
    let (register, count) = (register & 0x3_FFFF, (count & 0x7F) as u32);
    0x4000_0000 | count | (odd_parity(count) << 7) | (register << 8) | (odd_parity(register) << 27)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_carry_odd_parity() {
        assert_eq!(type7(CP_ME_INIT, 8), 0x70C8_0008);
        assert_eq!(type7(CP_INDIRECT_BUFFER, 3), 0x70BF_8003);
        for header in [type7(CP_EVENT_WRITE, 4), type4(0x807, 1)] {
            assert_ne!(header, 0);
        }
        assert_eq!(type4(0x807, 1) & 0x80, 0);
    }
}
