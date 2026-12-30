//! Standalone x86-64 bring-up image. No ARM64 workspace crates are linked yet.
#![no_std]
#![no_main]

use core::{arch::asm, panic::PanicInfo, ptr};

#[cfg(userspace)]
#[path = "../entry/mod.rs"]
mod entry;
#[cfg(userspace)]
#[path = "../kernel/mod.rs"]
mod kernel;
#[cfg(userspace)]
#[path = "../mm/mod.rs"]
mod mm;

#[cfg(userspace)]
fn hex(v: usize) {
    for n in (0..16).rev() {
        serial(&[b"0123456789abcdef"[(v >> (n * 4)) & 15]])
    }
    serial(b" ");
}

const COM1: u16 = 0x3f8;
const INVALID_PARAMETER: usize = (1 << 63) | 2;

#[repr(C)]
struct Runtime {
    header: [u64; 3],
    get_time: unsafe extern "efiapi" fn(*mut u16, usize) -> usize,
}
// UEFI x64 table layouts through the last field used here.
#[repr(C)]
struct SystemTable {
    header_and_console: [u64; 11],
    runtime: *const Runtime,
    boot: *const BootServices,
}

#[repr(C)]
struct BootServices {
    header: [u64; 3],
    before_map: [usize; 4],
    get_map:
        unsafe extern "efiapi" fn(*mut usize, *mut u8, *mut usize, *mut usize, *mut u32) -> usize,
    before_exit: [usize; 21],
    exit: unsafe extern "efiapi" fn(usize, usize) -> usize,
    monotonic: usize,
    stall: unsafe extern "efiapi" fn(usize) -> usize,
    before_locate: [usize; 8],
    locate: unsafe extern "efiapi" fn(*const u32, usize, *mut usize) -> usize,
}

#[repr(align(16))]
struct Map([u8; 128 * 1024]);
static mut MAP: Map = Map([0; 128 * 1024]);

fn out(port: u16, value: u8) {
    unsafe { asm!("out dx, al", in("dx") port, in("al") value, options(nostack)) }
}

fn serial(bytes: &[u8]) {
    for &byte in bytes {
        for _ in 0..100_000 {
            let status: u8;
            unsafe { asm!("in al, dx", in("dx") COM1 + 5, out("al") status, options(nostack)) }
            if status & 0x20 != 0 {
                out(COM1, byte);
                break;
            }
        }
    }
}

fn halt() -> ! {
    loop {
        unsafe { asm!("cli", "hlt", options(nostack)) }
    }
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    serial(b"PANIC\r\n");
    halt()
}

#[unsafe(no_mangle)]
unsafe extern "efiapi" fn efi_main(image: usize, table: *const SystemTable) -> usize {
    out(COM1 + 1, 0);
    out(COM1 + 3, 0x80);
    out(COM1, 1);
    out(COM1 + 1, 0);
    out(COM1 + 3, 3);
    out(COM1 + 2, 7);
    out(COM1 + 4, 3);
    serial(b"Rusnux x86_64 X1.0 UEFI\r\n");
    let boot = unsafe { &*(*table).boot };
    #[cfg(userspace)]
    let (screen, clock) = unsafe {
        (
            kernel::console::locate(boot.locate),
            kernel::Clock::start((*(*table).runtime).get_time, boot.stall),
        )
    };
    let map = unsafe { ptr::addr_of_mut!(MAP.0).cast::<u8>() };
    for _ in 0..3 {
        let mut size = size_of::<Map>();
        let (mut key, mut stride, mut version) = (0, 0, 0);
        let status = unsafe { (boot.get_map)(&mut size, map, &mut key, &mut stride, &mut version) };
        if status != 0 || stride < 40 || size < stride || !size.is_multiple_of(stride) {
            serial(b"GetMemoryMap failed\r\n");
            halt();
        }
        // No firmware allocations or logging between these calls.
        match unsafe { (boot.exit)(image, key) } {
            0 => {
                unsafe { asm!("cli", options(nostack)) };
                let descriptors = unsafe { core::slice::from_raw_parts(map, size) };
                if descriptors
                    .chunks_exact(stride)
                    .any(|d| d[..4] == 7u32.to_le_bytes())
                {
                    serial(b"Rusnux x86_64 conventional RAM found, ExitBootServices OK\r\n");
                    #[cfg(userspace)]
                    unsafe {
                        kernel::run(screen, clock)
                    }
                } else {
                    serial(b"No conventional RAM\r\n");
                }
                halt()
            }
            INVALID_PARAMETER => continue,
            _ => break,
        }
    }
    serial(b"ExitBootServices failed\r\n");
    halt()
}
