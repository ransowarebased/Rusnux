//! ARM64 Linux-compatible `Image` boot header and `_start` entry stub.
//!
//! When the `boot-stub` feature is enabled (default), this module emits:
//! - `.head`: 64-byte ARM64 Linux `Image` header (`ARM\x64` magic at `0x38`,
//!   `text_offset = 0x80000`, `image_size = __image_size`, `flags = 0x0a`).
//! - `.text.boot`: `_start`, which masks DAIF, saves `x0..x3`, parks
//!   secondary CPUs (`mpidr_el1` Aff0..Aff2 != 0), sets up the boot stack
//!   (`__stack_top`), zeroes `__bss_start..__bss_end`, installs exception
//!   vectors (`vbar_el1` or `vbar_el2`), and transfers control to the Rust
//!   entry point `kernel_entry(BootInfo) -> !`.
//!
//! Required linker symbols when `boot-stub` is enabled:
//! - `__image_size`
//! - `__bss_start`
//! - `__bss_end`
//! - `__stack_top`
//!
//! Required Rust hook when `boot-stub` is enabled:
//! - `#[no_mangle] pub extern "Rust" fn kernel_entry(boot: rusnux_arch_aarch64::BootInfo) -> !`

use crate::{cputype, sysreg};

/// Standard ARM64 `Image` magic (`"ARM\x64"` little-endian).
pub const IMAGE_MAGIC: u32 = 0x644d_5241;
/// Standard text offset expected by Android ABL and QEMU (`512 KiB`).
pub const IMAGE_TEXT_OFFSET: u64 = 0x80000;
/// Image flags: little-endian (bit 0 = 0), 4 KiB pages (bits 2:1 = 0b01),
/// kernel may be placed at any 2 MiB aligned address (bit 3 = 1) => `0x0a`.
pub const IMAGE_FLAGS_4K_ANY: u64 = 0x0a;
/// Recommended boot stack size (`64 KiB`).
pub const BOOT_STACK_SIZE: usize = 64 * 1024;

/// Boot parameters handed from `_start` to `kernel_entry`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct BootInfo {
    /// Physical pointer to the Flattened Device Tree (DTB) passed in `x0`.
    pub dtb_ptr: usize,
    /// Boot register `x1` (reserved / 0 in ARM64 boot protocol).
    pub x1: usize,
    /// Boot register `x2` (reserved / 0 in ARM64 boot protocol).
    pub x2: usize,
    /// Boot register `x3` (reserved / 0 in ARM64 boot protocol).
    pub x3: usize,
    /// Exception level at entry (`1` for EL1, `2` for EL2).
    pub entry_el: u8,
    /// Raw `MPIDR_EL1` of the boot CPU.
    pub mpidr: u64,
    /// Raw `MIDR_EL1` of the boot CPU.
    pub midr: u64,
}

impl BootInfo {
    /// Returns a `BootInfo` filled with zeros (useful in tests/harnesses).
    pub const fn empty() -> Self {
        Self {
            dtb_ptr: 0,
            x1: 0,
            x2: 0,
            x3: 0,
            entry_el: 1,
            mpidr: 0,
            midr: 0,
        }
    }

    /// Returns the physical pointer to the Flattened Device Tree.
    #[inline]
    pub const fn dtb_ptr(&self) -> usize {
        self.dtb_ptr
    }

    /// Returns the raw `MPIDR_EL1` of the boot CPU.
    #[inline]
    pub const fn cpu_id(&self) -> u64 {
        self.mpidr
    }

    /// Returns the raw `MIDR_EL1` of the boot CPU.
    #[inline]
    pub const fn cpu_info(&self) -> u64 {
        self.midr
    }

    /// Returns the entry exception level (`1` or `2`).
    #[inline]
    pub const fn privilege_level(&self) -> u8 {
        self.entry_el
    }
}

pub use crate::barrier::park_cpu;

/// Performs early architecture initialization (installs EL1/EL2 exception vectors).
pub fn early_init() {
    crate::exceptions::install_vectors();
}

/// Rust trampoline invoked by `_start` after BSS is zeroed and stack is live.
#[cfg(feature = "boot-stub")]
#[no_mangle]
pub extern "C" fn __rusnux_boot_trampoline(
    dtb_ptr: usize,
    x1: usize,
    x2: usize,
    x3: usize,
) -> ! {
    extern "Rust" {
        fn kernel_entry(boot: BootInfo) -> !;
    }

    // Allow FP/SIMD instructions so compiler-generated code in EL1 never traps.
    if sysreg::current_el() == 1 {
        // SAFETY: Guarded by `current_el() == 1` immediately above.
        unsafe { sysreg::enable_fp_simd_el1() };
    }

    let mpidr = cputype::read_mpidr_el1();
    let midr = cputype::read_midr_el1();
    let boot = BootInfo {
        dtb_ptr,
        x1,
        x2,
        x3,
        entry_el: sysreg::current_el(),
        mpidr,
        midr,
    };

    crate::smp::mark_boot_cpu_online(0, mpidr, midr);
    // SAFETY: `_start` runs on CPU0 only, has applied relocations, zeroed `.bss`,
    // installed exception vectors, and set up the boot stack before calling here.
    // The linked kernel crate must provide `kernel_entry(BootInfo) -> !`.
    unsafe { kernel_entry(boot) }
}

#[cfg(feature = "boot-stub")]
core::arch::global_asm!(
    // 64-byte ARM64 Linux Image header placed at start of binary via `.head`.
    ".section .head, \"ax\", %progbits",
    ".global _head",
    "_head:",
    "    b _start",                    // 0x00: code0 (branch to kernel start)
    "    .word 0",                     // 0x04: code1
    "    .quad 0x80000",               // 0x08: text_offset (512 KiB)
    "    .quad __image_size",          // 0x10: image_size
    "    .quad 0x0a",                  // 0x18: flags (LE, 4K pages, place anywhere)
    "    .quad 0",                     // 0x20: res2
    "    .quad 0",                     // 0x28: res3
    "    .quad 0",                     // 0x30: res4
    "    .word 0x644d5241",            // 0x38: magic 'ARM\\x64'
    "    .word 0",                     // 0x3c: res5 / PE offset

    ".section .text.boot, \"ax\", %progbits",
    ".global _start",
    "_start:",
    // Preserve ARM64 boot protocol arguments x0..x3 in callee-saved registers.
    "    mov x20, x0",
    "    mov x21, x1",
    "    mov x22, x2",
    "    mov x23, x3",

    // Mask all asynchronous exceptions (D, A, I, F).
    "    msr daifset, #0xf",

    // Record logical CPU 0 in TPIDR_EL1 so cpu_id() is O(1) from early boot.
    "    msr tpidr_el1, xzr",

    // Park secondary CPUs if bootloader released more than CPU0 at _start.
    "    mrs x9, mpidr_el1",
    "    and x9, x9, #0x00ff0000",
    "    mrs x10, mpidr_el1",
    "    and x10, x10, #0x0000ffff",
    "    orr x9, x9, x10",
    "    cbnz x9, .Lboot_park",

    // Apply PIE R_AARCH64_RELATIVE relocations (linked at virtual base 0x0).
    // Uses strictly PC-relative addressing so the Image executes at ANY DDR PA.
    "    adrp x9, _head",
    "    add x9, x9, :lo12:_head",
    "    adrp x10, __rela_dyn_start",
    "    add x10, x10, :lo12:__rela_dyn_start",
    "    adrp x11, __rela_dyn_end",
    "    add x11, x11, :lo12:__rela_dyn_end",
    ".Lrela_loop:",
    "    cmp x10, x11",
    "    b.hs .Lrela_done",
    "    ldp x12, x13, [x10], #16",   // x12 = r_offset, x13 = r_info
    "    ldr x14, [x10], #8",         // x14 = r_addend
    "    cmp w13, #1027",             // R_AARCH64_RELATIVE (0x403)
    "    b.ne .Lrela_loop",
    "    add x15, x9, x14",           // runtime_base + r_addend
    "    str x15, [x9, x12]",         // *(runtime_base + r_offset) = relocated ptr
    "    b .Lrela_loop",
    ".Lrela_done:",
    "    dsb sy",
    "    isb",

    // Set up 16-byte-aligned 64 KiB boot stack (PC-relative).
    "    adrp x9, __stack_top",
    "    add x9, x9, :lo12:__stack_top",
    "    and x9, x9, #~0xf",
    "    mov sp, x9",

    // Zero .bss (__bss_start .. __bss_end) (PC-relative).
    "    adrp x9, __bss_start",
    "    add x9, x9, :lo12:__bss_start",
    "    adrp x10, __bss_end",
    "    add x10, x10, :lo12:__bss_end",
    ".Lbss_zero_qword:",
    "    add x11, x9, #8",
    "    cmp x11, x10",
    "    b.hi .Lbss_zero_byte",
    "    str xzr, [x9], #8",
    "    b .Lbss_zero_qword",
    ".Lbss_zero_byte:",
    "    cmp x9, x10",
    "    b.hs .Lbss_done",
    "    strb wzr, [x9], #1",
    "    b .Lbss_zero_byte",
    ".Lbss_done:",

    // Install exception vectors at current EL (EL1 or EL2) (PC-relative).
    "    adrp x9, exception_vectors",
    "    add x9, x9, :lo12:exception_vectors",
    "    mrs x10, CurrentEL",
    "    lsr x10, x10, #2",
    "    and x10, x10, #3",
    "    cmp x10, #2",
    "    b.eq .Lset_vbar_el2",
    "    msr vbar_el1, x9",
    "    b .Lvbar_done",
    ".Lset_vbar_el2:",
    "    msr vbar_el2, x9",
    ".Lvbar_done:",
    "    isb",

    // Call Rust boot trampoline (never returns).
    "    mov x0, x20",
    "    mov x1, x21",
    "    mov x2, x22",
    "    mov x3, x23",
    "    bl __rusnux_boot_trampoline",

    ".Lboot_park:",
    "    wfe",
    "    b .Lboot_park",
);
