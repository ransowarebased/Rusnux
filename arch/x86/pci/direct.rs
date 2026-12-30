//! PCI configuration mechanism 1 for single-CPU EFI guests.
use rusnux_arch_x86::io::{inl, outl, outw};

const CONFIG_ADDRESS: u16 = 0xcf8;
const CONFIG_DATA: u16 = 0xcfc;

fn read(addr: u32) -> u32 {
    // SAFETY: the boot CPU serializes CF8/CFC accesses with interrupts masked.
    unsafe {
        outl(CONFIG_ADDRESS, addr);
        inl(CONFIG_DATA)
    }
}
fn enable(addr: u32) {
    let cmd = read(addr | 4) as u16 | 6;
    // SAFETY: the selected PCI function has been identified as the guest HBA.
    unsafe {
        outl(CONFIG_ADDRESS, addr | 4);
        // A word write leaves the W1C status register untouched.
        outw(CONFIG_DATA, cmd);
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
