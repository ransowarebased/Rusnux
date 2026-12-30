//! `BOOTX64.EFI`: the x86-64 UEFI entry (Linux `arch/x86/boot/main.c`).
//!
//! A package of its own, outside `rusnux-arch-x86`, so the boot image can link
//! the crates that depend on the architecture HAL.
#![no_std]
#![no_main]

#[cfg(feature = "disk-root")]
extern crate alloc;
// The modules of the image are siblings of `boot/`.
#[cfg(feature = "userspace")]
#[path = "../entry/mod.rs"]
mod entry;
#[cfg(feature = "userspace")]
#[path = "../kernel/mod.rs"]
mod kernel;
#[cfg(feature = "userspace")]
#[path = "../mm/mod.rs"]
mod mm;
#[cfg(feature = "disk-root")]
#[path = "../pci/mod.rs"]
mod pci;
mod tty;

use core::{cell::UnsafeCell, panic::PanicInfo};
use rusnux_arch_x86::{irqflags, power::park_cpu as halt};
#[cfg(feature = "userspace")]
use tty::hex;
use tty::serial;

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
struct MapBuf(UnsafeCell<[u8; 128 * 1024]>);

// SAFETY: Only the single-CPU UEFI entry accesses `MAP` before handing off to the kernel.
unsafe impl Sync for MapBuf {}

static MAP: MapBuf = MapBuf(UnsafeCell::new([0; 128 * 1024]));

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    #[cfg(feature = "disk-root")]
    if let Some(loc) = _info.location() {
        serial(loc.file().as_bytes());
        hex(loc.line() as usize);
    }
    serial(b"PANIC\r\n");
    halt()
}

/// UEFI application entry point that initializes serial logging, exits boot
/// services, and hands control to the x86-64 kernel.
///
/// # Safety
/// Must be called once by UEFI firmware with a valid `image` handle and
/// non-null `table` pointing to live boot and runtime services tables.
#[no_mangle]
unsafe extern "efiapi" fn efi_main(image: usize, table: *const SystemTable) -> usize {
    tty::init();
    serial(b"Rusnux x86_64 X1.0 UEFI\r\n");
    // SAFETY: the entry ABI supplies a valid table until ExitBootServices succeeds.
    let boot = unsafe { &*(*table).boot };
    #[cfg(feature = "userspace")]
    // SAFETY: GOP and the clock callbacks are queried before firmware handoff.
    let (screen, clock) = unsafe {
        (
            kernel::console::locate(boot.locate),
            kernel::Clock::start((*(*table).runtime).get_time, boot.stall),
        )
    };
    // This single EFI entry exclusively owns the static scratch buffer.
    let map = MAP.0.get().cast::<u8>();
    for _ in 0..3 {
        let mut size = size_of::<MapBuf>();
        let (mut key, mut stride, mut version) = (0, 0, 0);
        // SAFETY: size describes the entire aligned buffer and the outputs are local.
        let status = unsafe { (boot.get_map)(&mut size, map, &mut key, &mut stride, &mut version) };
        if status != 0
            || size > size_of::<MapBuf>()
            || stride < 40
            || size < stride
            || !size.is_multiple_of(stride)
        {
            serial(b"GetMemoryMap failed\r\n");
            halt();
        }
        // No firmware allocations or logging between these calls.
        // SAFETY: image and key belong to this still-active boot services instance.
        match unsafe { (boot.exit)(image, key) } {
            0 => {
                // The kernel has no IDT yet.
                irqflags::disable_irq();
                // SAFETY: the successful call filled exactly size bytes of MAP.
                let descriptors = unsafe { core::slice::from_raw_parts(map, size) };
                if descriptors
                    .chunks_exact(stride)
                    .any(|d| d[..4] == 7u32.to_le_bytes())
                {
                    serial(b"Rusnux x86_64 conventional RAM found, ExitBootServices OK\r\n");
                    #[cfg(all(feature = "userspace", not(feature = "disk-root")))]
                    // SAFETY: the CPU owns the low identity mapping with interrupts disabled.
                    unsafe {
                        kernel::run(screen, clock)
                    }
                    #[cfg(feature = "disk-root")]
                    // SAFETY: firmware has released the CPU. The boot image owns the new stack.
                    unsafe {
                        mm::init::enter(screen, clock)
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
