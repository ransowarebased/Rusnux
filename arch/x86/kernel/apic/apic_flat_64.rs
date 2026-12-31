//! Register access in xAPIC mode (Linux `arch/x86/kernel/apic/apic_flat_64.c`).

fn register(base: usize, reg: u32) -> *mut u32 {
    (base + reg as usize) as *mut u32
}

/// Reads register `reg` of the page at `base`.
///
/// # Safety
/// The APIC must be in xAPIC mode with its page mapped at `base`.
pub(super) unsafe fn read(base: usize, reg: u32) -> u32 {
    // SAFETY: Forwarded caller contract; `reg` is an APIC register.
    unsafe { register(base, reg).read_volatile() }
}

/// Writes register `reg` of the page at `base`.
///
/// # Safety
/// As for [`read`].
pub(super) unsafe fn write(base: usize, reg: u32, value: u32) {
    // SAFETY: Forwarded caller contract; `reg` is an APIC register.
    unsafe { register(base, reg).write_volatile(value) }
}
