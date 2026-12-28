/*
 * Static ET_EXEC ELF64 AArch64 linker script for rusnux init-smoke.
 *
 * Layout:
 *   PT_LOAD[0] (PF_R | PF_X): 0x0040_0000 .. (ELF headers + .text + .rodata)
 *   PT_LOAD[1] (PF_R | PF_W): 0x0040_1000 .. (.data + .bss, 4 KiB page aligned)
 */

OUTPUT_FORMAT("elf64-littleaarch64")
OUTPUT_ARCH(aarch64)
ENTRY(_start)

PHDRS
{
    text PT_LOAD FILEHDR PHDRS FLAGS(5); /* PF_R | PF_X */
    data PT_LOAD FLAGS(6);               /* PF_R | PF_W */
}

SECTIONS
{
    . = 0x00400000 + SIZEOF_HEADERS;

    .text : ALIGN(16) {
        *(.text.start)
        *(.text .text.*)
    } :text

    .rodata : ALIGN(16) {
        *(.rodata .rodata.*)
    } :text

    . = ALIGN(0x1000);

    .data : ALIGN(16) {
        *(.data .data.*)
    } :data

    .bss (NOLOAD) : ALIGN(16) {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(16);
        __bss_end = .;
    } :data

    . = ALIGN(0x1000);

    /DISCARD/ : {
        *(.comment)
        *(.note .note.*)
        *(.eh_frame .eh_frame.*)
        *(.ARM.exidx* .ARM.extab*)
    }
}
