//! Kernel image sections (Linux `arch/arm64/include/asm/sections.h`).
//!
//! The bounds come from `arch/arm64/kernel/vmlinux.lds`, so only the kernel
//! image can link a call to these functions.

extern "C" {
    static __image_start: u8;
    static __image_end: u8;
    static __text_start: u8;
    static __text_end: u8;
    static __start_rodata: u8;
    static __end_rodata: u8;
}

/// `(base, length)` of the whole image, including `.bss` and the early heap.
#[inline]
pub fn image() -> (usize, usize) {
    let start = core::ptr::addr_of!(__image_start) as usize;
    (start, core::ptr::addr_of!(__image_end) as usize - start)
}

/// `(base, length)` of the kernel code.
#[inline]
pub fn text() -> (usize, usize) {
    let start = core::ptr::addr_of!(__text_start) as usize;
    (start, core::ptr::addr_of!(__text_end) as usize - start)
}

/// `(base, length)` of the constants and of the data that only relocation writes.
#[inline]
pub fn rodata() -> (usize, usize) {
    let start = core::ptr::addr_of!(__start_rodata) as usize;
    (start, core::ptr::addr_of!(__end_rodata) as usize - start)
}
