PHDRS {
    image PT_LOAD FILEHDR PHDRS FLAGS(5);
    dynamic PT_DYNAMIC FLAGS(4);
}
SECTIONS {
    . = SIZEOF_HEADERS;
    .hash : { *(.hash) } :image
    .gnu.hash : { *(.gnu.hash) }
    .dynsym : { *(.dynsym) }
    .dynstr : { *(.dynstr) }
    .gnu.version : { *(.gnu.version) }
    .gnu.version_d : { *(.gnu.version_d) }
    .dynamic : { *(.dynamic) } :image :dynamic
    .text 0x400 : { *(.text.sigreturn) *(.text*) } :image
    ASSERT(__kernel_rt_sigreturn == 0x400, "unexpected signal trampoline offset")
    /DISCARD/ : { *(.comment) }
}
VERSION {
    LINUX_2.6.39 {
        global: __kernel_clock_gettime; __kernel_clock_getres;
                __kernel_gettimeofday; __kernel_rt_sigreturn;
        local: *;
    };
}
