//! x86-64 UEFI entry (Linux `arch/x86/boot/main.c`).

#[cfg(feature = "userspace")]
use crate::hex;
use crate::{halt, serial};
#[cfg(feature = "userspace")]
use crate::{kernel, mm::init as mm_init};
use core::{cell::UnsafeCell, panic::PanicInfo};
#[cfg(feature = "userspace")]
use rusnux_arch_x86::acpi::{discover_cpus_from_efi, EfiConfigurationTable};
#[cfg(feature = "userspace")]
use rusnux_arch_x86::boot::pe::{loaded_image_info, EfiGuid, HandleProtocolFn};
use rusnux_arch_x86::irqflags;
#[cfg(feature = "userspace")]
use rusnux_arch_x86::processor;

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
    #[cfg(feature = "userspace")]
    number_of_table_entries: usize,
    #[cfg(feature = "userspace")]
    configuration_table: *const EfiConfigurationTable,
}

#[repr(C)]
struct BootServices {
    header: [u64; 3],
    before_map: [usize; 4],
    get_map:
        unsafe extern "efiapi" fn(*mut usize, *mut u8, *mut usize, *mut usize, *mut u32) -> usize,
    #[cfg(feature = "userspace")]
    before_handle: [usize; 11],
    #[cfg(feature = "userspace")]
    handle_protocol: HandleProtocolFn,
    #[cfg(feature = "userspace")]
    before_exit: [usize; 9],
    #[cfg(not(feature = "userspace"))]
    before_exit: [usize; 21],
    exit: unsafe extern "efiapi" fn(usize, usize) -> usize,
    monotonic: usize,
    stall: unsafe extern "efiapi" fn(usize) -> usize,
    before_locate: [usize; 8],
    locate: unsafe extern "efiapi" fn(*const u32, usize, *mut usize) -> usize,
}

#[cfg(feature = "userspace")]
const _: () = {
    assert!(core::mem::offset_of!(SystemTable, number_of_table_entries) == 104);
    assert!(core::mem::offset_of!(SystemTable, configuration_table) == 112);
    assert!(core::mem::offset_of!(BootServices, get_map) == 56);
    assert!(core::mem::offset_of!(BootServices, handle_protocol) == 152);
    assert!(core::mem::offset_of!(BootServices, exit) == 232);
    assert!(core::mem::offset_of!(BootServices, stall) == 248);
    assert!(core::mem::offset_of!(BootServices, locate) == 320);
    let _ = core::mem::size_of::<EfiGuid>();
};

#[repr(align(16))]
struct MapBuf(UnsafeCell<[u8; 128 * 1024]>);

// SAFETY: Only the single-CPU UEFI entry accesses `MAP` before handing off to the kernel.
unsafe impl Sync for MapBuf {}

static MAP: MapBuf = MapBuf(UnsafeCell::new([0; 128 * 1024]));

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    #[cfg(feature = "userspace")]
    if let Some(loc) = _info.location() {
        serial(loc.file().as_bytes());
        serial(b":");
        hex(loc.line() as usize);
        serial(b"\r\n");
    }
    serial(b"PANIC\r\n");
    halt()
}

/// UEFI application entry point that initializes serial logging, exits boot
/// services, and hands control to the unified Rusnux kernel.
///
/// # Safety
/// Must be called once by UEFI firmware with a valid `image` handle and
/// non-null `table` pointing to live boot and runtime services tables.
#[no_mangle]
unsafe extern "efiapi" fn efi_main(image: usize, table: *const SystemTable) -> usize {
    crate::boot::tty::init();
    serial(b"Rusnux x86_64 X1.0 UEFI\r\n");
    // SAFETY: the entry ABI supplies a valid table until ExitBootServices succeeds.
    let boot = unsafe { &*(*table).boot };
    #[cfg(feature = "userspace")]
    // SAFETY: Loaded image, GOP, ACPI MADT, and clock callbacks are queried before firmware handoff.
    let (loaded, screen, clock, acpi_cpus) = unsafe {
        let loaded = loaded_image_info(boot.handle_protocol, image);
        let screen = kernel::console::locate(boot.locate);
        let clock = kernel::Clock::start((*(*table).runtime).get_time, boot.stall);
        let bsp_apic_id = processor::initial_apic_id();
        let acpi_cpus = discover_cpus_from_efi(
            (*table).number_of_table_entries,
            (*table).configuration_table,
            bsp_apic_id,
        );
        (loaded, screen, clock, acpi_cpus)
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
                    #[cfg(feature = "userspace")]
                    {
                        let Some(loaded) = loaded else {
                            serial(b"FAILED loaded image PE section extraction\r\n");
                            halt();
                        };
                        // SAFETY: firmware has released the CPU; mm_init owns the new stack,
                        // heap, PMM, and boot W^X page tables.
                        unsafe {
                            mm_init::enter(screen, clock, loaded, acpi_cpus, descriptors, stride)
                        }
                    }
                }
                serial(b"No conventional RAM\r\n");
                halt()
            }
            INVALID_PARAMETER => continue,
            _ => break,
        }
    }
    serial(b"ExitBootServices failed\r\n");
    halt()
}
