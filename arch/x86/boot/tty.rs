//! Polled COM1 output (Linux `arch/x86/boot/tty.c`).

use rusnux_arch_x86::io::{inb, outb};

const COM1: u16 = 0x3f8;

fn write(register: u16, value: u8) {
    // SAFETY: only the boot CPU programs COM1, at CPL0.
    unsafe { outb(COM1 + register, value) }
}

/// Sets COM1 to 115200 baud, 8N1, FIFOs on, no interrupts.
pub(crate) fn init() {
    for (register, value) in [(1, 0), (3, 0x80), (0, 1), (1, 0), (3, 3), (2, 7), (4, 3)] {
        write(register, value);
    }
}

pub(crate) fn serial(bytes: &[u8]) {
    for &byte in bytes {
        for _ in 0..100_000 {
            // SAFETY: the guest exposes the COM1 line status register at this port.
            if unsafe { inb(COM1 + 5) } & 0x20 != 0 {
                write(0, byte);
                break;
            }
        }
    }
}

#[cfg(feature = "userspace")]
pub(crate) fn hex(v: usize) {
    for n in (0..16).rev() {
        serial(&[b"0123456789abcdef"[(v >> (n * 4)) & 15]])
    }
    serial(b" ");
}
