OUTPUT_FORMAT("elf64-littleaarch64")
OUTPUT_ARCH(aarch64)
ENTRY(_start)

PHDRS
{
    text PT_LOAD FILEHDR PHDRS FLAGS(5); /* R X */
    data PT_LOAD FLAGS(6);               /* R W */
}

SECTIONS
{
    . = 0x00400000 + SIZEOF_HEADERS;
    .text : ALIGN(16) { *(.text.start) *(.text .text.*) } :text
    .rodata : ALIGN(16) { *(.rodata .rodata.*) } :text
    . = ALIGN(0x1000);
    .data : ALIGN(16) { *(.data .data.*) } :data
    .bss (NOLOAD) : ALIGN(16) { *(.bss .bss.*) *(COMMON) } :data
    /DISCARD/ : { *(.comment) *(.note.*) *(.eh_frame*) }
}
