/*
 * Minimal standalone AArch64 EL0 userspace init smoke binary for rusnux.
 *
 * Exercises real Linux AArch64 `svc #0` syscalls (`x8` = nr, `x0..x5` = args)
 * with zero external dependencies and strictly PC-relative addressing.
 *
 * Exit code (`SYS_EXIT_GROUP`):
 *   0 on complete success, otherwise a bitmask of failed checks:
 *     bit 0 (0x001): SYS_WRITE (64) start banner
 *     bit 1 (0x002): SYS_GETPID (172)
 *     bit 2 (0x004): SYS_GETTID (178)
 *     bit 3 (0x008): SYS_UNAME (160) / "Rusnux" check
 *     bit 4 (0x010): SYS_BRK (214) query/grow/rw
 *     bit 5 (0x020): SYS_MMAP (222) / rw magic / SYS_MUNMAP (215)
 *     bit 6 (0x040): SYS_CLOCK_GETTIME (113) CLOCK_MONOTONIC
 *     bit 7 (0x080): SYS_EPOLL_CREATE1 (20) / SYS_CLOSE (57)
 *     bit 8 (0x100): SYS_FUTEX (98) FUTEX_WAKE_PRIVATE
 *     bit 9 (0x200): SYS_OPENAT (56) "/dev/binder" / SYS_CLOSE (57)
 */

/* AArch64 Linux syscall numbers (matches arch/arm64/include/uapi/asm/unistd.rs) */
.equ SYS_EPOLL_CREATE1,   20
.equ SYS_OPENAT,          56
.equ SYS_CLOSE,           57
.equ SYS_WRITE,           64
.equ SYS_EXIT_GROUP,      94
.equ SYS_FUTEX,           98
.equ SYS_CLOCK_GETTIME,   113
.equ SYS_UNAME,           160
.equ SYS_GETPID,          172
.equ SYS_GETTID,          178
.equ SYS_BRK,             214
.equ SYS_MUNMAP,          215
.equ SYS_MMAP,            222

/* ABI constants */
.equ STDOUT_FD,           1
.equ AT_FDCWD,            -100
.equ O_RDONLY,            0
.equ CLOCK_MONOTONIC,     1
.equ PROT_RW,             3       /* PROT_READ | PROT_WRITE */
.equ MAP_PRIV_ANON,       0x22    /* MAP_PRIVATE | MAP_ANONYMOUS */
.equ FUTEX_WAKE_PRIVATE,  0x81    /* FUTEX_WAKE | FUTEX_PRIVATE_FLAG */
.equ PAGE_SIZE,           0x1000
.equ MMAP_MAGIC,          0x4C494252  /* "LIBR" */
.equ BRK_MAGIC,           0xA5

/* Stack frame layout (16-byte aligned, total 640 bytes) */
.equ FRAME_SIZE,          640
.equ OFF_UTSNAME,         0       /* 390 bytes (padded to 400) */
.equ OFF_TIMESPEC,        400     /* 16 bytes */
.equ OFF_FUTEX_WORD,      416     /* 4 bytes (padded to 16) */
.equ OFF_FAIL_BUF,        432     /* 32 bytes scratch for failure hex output */

/* Read-only strings (placed before .text so assembler folds *_len constants) */
    .section .rodata, "a", %progbits
    .align 4
msg_start:
    .ascii "[EL0] init-smoke started!\n"
.equ msg_start_len, 26

msg_uname_prefix:
    .ascii "[EL0] uname.sysname: "
.equ msg_uname_prefix_len, 21

msg_nl:
    .ascii "\n"

expected_sysname:
    .asciz "Rusnux"
.equ EXPECTED_SYSNAME_LEN, . - expected_sysname

path_binder:
    .asciz "/dev/binder"

msg_pass:
    .ascii "[EL0] ALL SYSCALL CHECKS PASSED!\n"
.equ msg_pass_len, 33

msg_fail_prefix:
    .ascii "[EL0] SYSCALL CHECK(S) FAILED! mask=0x"
.equ msg_fail_prefix_len, 38

hex_digits:
    .ascii "0123456789abcdef"

/* Writable data section (forces distinct page-aligned PF_R|PF_W PT_LOAD) */
    .section .data, "aw", %progbits
    .align 3
rw_marker:
    .quad 0x4C4942525F494E49    /* "LIBR_INI" */

/* Zero-initialized BSS section */
    .section .bss, "aw", %nobits
    .align 4
bss_scratch:
    .skip 16

    .section .text.start, "ax", %progbits
    .global _start
    .type _start, %function
    .align 4
_start:
    /* Reserve 16-byte-aligned stack frame */
    sub     sp, sp, #FRAME_SIZE

    /* x19 = failure bitmask (0 = all passed) */
    mov     x19, #0

    /* Touch .data and .bss to confirm RW segment mapping */
    adrp    x0, rw_marker
    add     x0, x0, :lo12:rw_marker
    ldr     x1, [x0]
    add     x1, x1, #1
    str     x1, [x0]

    adrp    x0, bss_scratch
    add     x0, x0, :lo12:bss_scratch
    str     xzr, [x0]

    /* 1. SYS_WRITE (64): "[EL0] init-smoke started!\n" */
    mov     x0, #STDOUT_FD
    adrp    x1, msg_start
    add     x1, x1, :lo12:msg_start
    mov     x2, #msg_start_len
    mov     x8, #SYS_WRITE
    svc     #0
    cmp     x0, #msg_start_len
    b.eq    1f
    orr     x19, x19, #(1 << 0)
1:

    /* 2. SYS_GETPID (172): verify non-zero positive PID */
    mov     x8, #SYS_GETPID
    svc     #0
    cmp     x0, #0
    b.gt    2f
    orr     x19, x19, #(1 << 1)
2:

    /* 3. SYS_GETTID (178): verify non-zero positive TID */
    mov     x8, #SYS_GETTID
    svc     #0
    cmp     x0, #0
    b.gt    3f
    orr     x19, x19, #(1 << 2)
3:

    /* 4. SYS_UNAME (160): verify sysname matches "Rusnux" and print it */
    add     x20, sp, #OFF_UTSNAME
    /* Zero 400 bytes (50 * 8) */
    mov     x1, x20
    mov     x2, #50
.Lzero_uts:
    str     xzr, [x1], #8
    subs    x2, x2, #1
    b.ne    .Lzero_uts

    mov     x0, x20
    mov     x8, #SYS_UNAME
    svc     #0
    cbnz    x0, .Luname_fail

    /* Compare the complete sysname including its terminating NUL */
    adrp    x1, expected_sysname
    add     x1, x1, :lo12:expected_sysname
    mov     x2, x20
    mov     x3, #EXPECTED_SYSNAME_LEN
.Lcmp_sysname:
    ldrb    w4, [x2], #1
    ldrb    w5, [x1], #1
    cmp     w4, w5
    b.ne    .Luname_fail
    subs    x3, x3, #1
    b.ne    .Lcmp_sysname

    /* Print prefix "[EL0] uname.sysname: " */
    mov     x0, #STDOUT_FD
    adrp    x1, msg_uname_prefix
    add     x1, x1, :lo12:msg_uname_prefix
    mov     x2, #msg_uname_prefix_len
    mov     x8, #SYS_WRITE
    svc     #0

    /* Compute NUL-terminated length of sysname (max 64) */
    mov     x2, #0
.Lstrlen_sysname:
    cmp     x2, #64
    b.eq    .Lstrlen_done
    ldrb    w3, [x20, x2]
    cbz     w3, .Lstrlen_done
    add     x2, x2, #1
    b       .Lstrlen_sysname
.Lstrlen_done:
    mov     x0, #STDOUT_FD
    mov     x1, x20
    mov     x8, #SYS_WRITE
    svc     #0

    mov     x0, #STDOUT_FD
    adrp    x1, msg_nl
    add     x1, x1, :lo12:msg_nl
    mov     x2, #1
    mov     x8, #SYS_WRITE
    svc     #0
    b       4f

.Luname_fail:
    orr     x19, x19, #(1 << 3)
4:

    /* 5. SYS_BRK (214): query(0), grow by 0x1000, write/read magic byte */
    mov     x0, #0
    mov     x8, #SYS_BRK
    svc     #0
    cmn     x0, #4095
    b.hs    .Lbrk_fail
    cbz     x0, .Lbrk_fail
    mov     x20, x0                 /* old_brk */
    add     x21, x20, #PAGE_SIZE    /* target new_brk */

    mov     x0, x21
    mov     x8, #SYS_BRK
    svc     #0
    cmn     x0, #4095
    b.hs    .Lbrk_fail
    cmp     x0, x21
    b.lo    .Lbrk_fail

    /* Write and read back magic byte on newly grown heap page */
    mov     w1, #BRK_MAGIC
    strb    w1, [x20]
    ldrb    w2, [x20]
    cmp     w2, #BRK_MAGIC
    b.eq    5f

.Lbrk_fail:
    orr     x19, x19, #(1 << 4)
5:

    /* 6. SYS_MMAP (222) anonymous RW 4096 bytes, write/read 0x4C494252, SYS_MUNMAP (215) */
    mov     x0, #0
    mov     x1, #PAGE_SIZE
    mov     x2, #PROT_RW
    mov     x3, #MAP_PRIV_ANON
    mov     x4, #-1
    mov     x5, #0
    mov     x8, #SYS_MMAP
    svc     #0
    cmn     x0, #4095
    b.hs    .Lmmap_fail
    cbz     x0, .Lmmap_fail
    mov     x21, x0                 /* mapped VA */

    /* Load 0x4C494252 into w1 and verify round-trip */
    movz    w1, #0x4252
    movk    w1, #0x4C49, lsl #16
    str     w1, [x21]
    ldr     w2, [x21]
    cmp     w1, w2
    b.ne    .Lmunmap_and_fail

    mov     x0, x21
    mov     x1, #PAGE_SIZE
    mov     x8, #SYS_MUNMAP
    svc     #0
    cbz     x0, 6f
    b       .Lmmap_fail

.Lmunmap_and_fail:
    mov     x0, x21
    mov     x1, #PAGE_SIZE
    mov     x8, #SYS_MUNMAP
    svc     #0
.Lmmap_fail:
    orr     x19, x19, #(1 << 5)
6:

    /* 7. SYS_CLOCK_GETTIME (113) CLOCK_MONOTONIC into stack Timespec */
    add     x20, sp, #OFF_TIMESPEC
    str     xzr, [x20, #0]
    str     xzr, [x20, #8]

    mov     x0, #CLOCK_MONOTONIC
    mov     x1, x20
    mov     x8, #SYS_CLOCK_GETTIME
    svc     #0
    cbnz    x0, .Lclock_fail

    ldr     x1, [x20, #0]           /* tv_sec */
    ldr     x2, [x20, #8]           /* tv_nsec */
    cmp     x1, #0
    b.lt    .Lclock_fail
    cmp     x2, #0
    b.lt    .Lclock_fail
    movz    x3, #0xCA00             /* 1_000_000_000 = 0x3B9ACA00 */
    movk    x3, #0x3B9A, lsl #16
    cmp     x2, x3
    b.lo    7f

.Lclock_fail:
    orr     x19, x19, #(1 << 6)
7:

    /* 8. SYS_EPOLL_CREATE1 (20) flags=0, verify fd >= 0, SYS_CLOSE (57) */
    mov     x0, #0
    mov     x8, #SYS_EPOLL_CREATE1
    svc     #0
    tbnz    x0, #63, .Lepoll_fail
    mov     x22, x0

    mov     x0, x22
    mov     x8, #SYS_CLOSE
    svc     #0
    cbz     x0, 8f

.Lepoll_fail:
    orr     x19, x19, #(1 << 7)
8:

    /* 9. SYS_FUTEX (98) FUTEX_WAKE_PRIVATE (0x81) on a stack u32 */
    add     x20, sp, #OFF_FUTEX_WORD
    str     wzr, [x20]

    mov     x0, x20
    mov     x1, #FUTEX_WAKE_PRIVATE
    mov     x2, #1
    mov     x3, #0
    mov     x4, #0
    mov     x5, #0
    mov     x8, #SYS_FUTEX
    svc     #0
    tbnz    x0, #63, .Lfutex_fail
    b       9f

.Lfutex_fail:
    orr     x19, x19, #(1 << 8)
9:

    /* 10. SYS_OPENAT (56) AT_FDCWD "/dev/binder" flags=0 mode=0, SYS_CLOSE (57) */
    mov     x0, #AT_FDCWD
    adrp    x1, path_binder
    add     x1, x1, :lo12:path_binder
    mov     x2, #O_RDONLY
    mov     x3, #0
    mov     x8, #SYS_OPENAT
    svc     #0
    tbnz    x0, #63, .Lbinder_fail
    mov     x22, x0

    mov     x0, x22
    mov     x8, #SYS_CLOSE
    svc     #0
    cbz     x0, 10f

.Lbinder_fail:
    orr     x19, x19, #(1 << 9)
10:

    /* Report pass/fail and terminate via SYS_EXIT_GROUP (94) */
    cbnz    x19, .Lreport_fail

    mov     x0, #STDOUT_FD
    adrp    x1, msg_pass
    add     x1, x1, :lo12:msg_pass
    mov     x2, #msg_pass_len
    mov     x8, #SYS_WRITE
    svc     #0
    b       .Lexit

.Lreport_fail:
    mov     x0, #STDOUT_FD
    adrp    x1, msg_fail_prefix
    add     x1, x1, :lo12:msg_fail_prefix
    mov     x2, #msg_fail_prefix_len
    mov     x8, #SYS_WRITE
    svc     #0

    /* Format lower 16 bits of x19 as 4 hex digits + '\n' */
    add     x20, sp, #OFF_FAIL_BUF
    adrp    x21, hex_digits
    add     x21, x21, :lo12:hex_digits
    mov     x2, #12
    mov     x3, #0
.Lhex_loop:
    lsr     x4, x19, x2
    and     x4, x4, #0xF
    ldrb    w5, [x21, x4]
    strb    w5, [x20, x3]
    add     x3, x3, #1
    subs    x2, x2, #4
    b.ge    .Lhex_loop
    mov     w5, #'\n'
    strb    w5, [x20, x3]
    add     x3, x3, #1

    mov     x0, #STDOUT_FD
    mov     x1, x20
    mov     x2, x3
    mov     x8, #SYS_WRITE
    svc     #0

.Lexit:
    mov     x0, x19
    mov     x8, #SYS_EXIT_GROUP
    svc     #0

    /* Should never return from exit_group */
.Lhang:
    b       .Lhang
    .size _start, . - _start
