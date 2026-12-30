//! PCI configuration mechanism 1 for single-CPU EFI guests.
use core::arch::asm;

fn read(addr: u32) -> u32 {
    let result: u32;
    // SAFETY: the boot CPU serializes CF8/CFC accesses with interrupts masked.
    unsafe {
        asm!("out dx, eax", in("dx") 0xcf8u16, in("eax") addr, options(nostack));
        asm!("in eax, dx", in("dx") 0xcfcu16, out("eax") result, options(nostack));
    }
    result
}
fn enable(addr: u32) {
    let cmd = read(addr | 4) as u16 | 6;
    // SAFETY: the selected PCI function has been identified as the guest HBA.
    unsafe {
        asm!("out dx, eax", in("dx") 0xcf8u16, in("eax") addr | 4, options(nostack));
        // A word write leaves the W1C status register untouched.
        asm!("out dx, ax", in("dx") 0xcfcu16, in("ax") cmd, options(nostack));
    }
}

/// Walk buses assigned by firmware, enabling only the first SATA AHCI HBA.
pub(crate) fn ahci() -> Option<usize> {
    let mut buses = [0u8; 256];
    let mut count = 1;
    let mut cursor = 0;
    while cursor < count {
        let bus = buses[cursor];
        cursor += 1;
        for device in 0..32u32 {
            let base = 0x8000_0000 | (u32::from(bus) << 16) | (device << 11);
            if read(base) as u16 == 0xffff {
                continue;
            }
            let funcs = if read(base | 12) & (1 << 23) != 0 {
                8
            } else {
                1
            };
            for f in 0..funcs {
                let addr = base | f << 8;
                let class = read(addr | 8) >> 8;
                if class >> 8 == 0x0604 {
                    let secondary = (read(addr | 0x18) >> 8) as u8;
                    if !buses[..count].contains(&secondary) {
                        buses[count] = secondary;
                        count += 1;
                    }
                } else if class == 0x010601 {
                    let bar = read(addr | 0x24);
                    if bar & 7 == 0 && bar & !15 != 0 && bar < 0xffff_e000 {
                        enable(addr);
                        return Some((bar & !15) as usize);
                    }
                }
            }
        }
    }
    None
}
