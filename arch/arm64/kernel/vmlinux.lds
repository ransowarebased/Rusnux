/* Position-independent (PIE) linker script for rusnux on ARM64.
 *
 * Linked at virtual base 0x0 with `.rela.dyn` retained inside the flat Image.
 * `_start` applies all `R_AARCH64_RELATIVE` relocations using the true runtime
 * address of `_head`, so the kernel runs cleanly at ANY 4 KiB / 2 MiB-aligned PA.
 */
ENTRY(_head)

SECTIONS
{
    . = 0x0;
    __image_start = .;

    .head : ALIGN(4096) {
        __text_start = .;
        KEEP(*(.head))
    }

    .text : ALIGN(4096) {
        KEEP(*(.text.boot))
        KEEP(*(.text.vectors))
        *(.text .text.*)
    }
    . = ALIGN(4096);
    __text_end = .;

    /* Read-only once the MMU is on. `_start` relocates it with the MMU off. */
    __start_rodata = .;
    .rodata : ALIGN(4096) {
        *(.rodata .rodata.*)
    }

    .rela.dyn : ALIGN(8) {
        __rela_dyn_start = .;
        KEEP(*(.rela.dyn))
        KEEP(*(.rela.*))
        __rela_dyn_end = .;
    }

    .data.rel.ro : ALIGN(8) {
        *(.data.rel.ro .data.rel.ro.*)
    }

    .got : ALIGN(8) {
        *(.got .got.*)
        *(.got.plt)
    }

    .dynamic : ALIGN(8) {
        *(.dynamic)
    }
    . = ALIGN(4096);
    __end_rodata = .;

    .data : ALIGN(4096) {
        *(.data .data.*)
    }

    . = ALIGN(16);
    __bss_start = .;
    .bss (NOLOAD) : ALIGN(16) {
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(16);
        __stack_bottom = .;
        . += 0x40000; /* 256 KiB boot stack */
        __stack_top = .;
        . = ALIGN(16);
        __heap_start = .;
        . += 0x800000; /* 8 MiB early kernel heap */
        __heap_end = .;
    }
    __bss_end = .;

    . = ALIGN(0x10000);
    __image_end = .;
    __image_size = __image_end - __image_start;

    /DISCARD/ : {
        *(.comment)
        *(.eh_frame*)
        *(.note*)
        *(.ARM.*)
        *(.interp)
        *(.dynsym)
        *(.dynstr)
        *(.hash)
        *(.gnu.hash)
    }
}
