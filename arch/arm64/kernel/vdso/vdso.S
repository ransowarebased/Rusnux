// Match the kernel's counter-zero timebase. Divide before multiplying so
// the fractional part fits in 64 bits even at the maximum 32-bit CNTFRQ.
.text
.macro timestamp dst, scale, fallback
    mrs x3, cntfrq_el0
    cbz x3, \fallback
    isb
    mrs x4, cntvct_el0
    udiv x5, x4, x3
    msub x4, x5, x3, x4
    movz x6, #(\scale & 0xffff)
    movk x6, #(\scale >> 16), lsl #16
    mul x4, x4, x6
    udiv x4, x4, x3
    stp x5, x4, [\dst]
    mov w0, wzr
    ret
.endm

.global __kernel_clock_gettime
.type __kernel_clock_gettime, %function
__kernel_clock_gettime:
    cbz x1, 2f
    cmp w0, #1
    b.ls 1f
    cmp w0, #4
    b.eq 1f
    cmp w0, #7
    b.ne 2f
1:  timestamp x1, 1000000000, 2f
2:  mov x8, #113
    svc #0
    ret
.size __kernel_clock_gettime, .-__kernel_clock_gettime

.global __kernel_gettimeofday
.type __kernel_gettimeofday, %function
__kernel_gettimeofday:
    cbz x0, 1f
    cbnz x1, 1f
    timestamp x0, 1000000, 1f
1:  mov x8, #169
    svc #0
    ret
.size __kernel_gettimeofday, .-__kernel_gettimeofday

.global __kernel_clock_getres
.type __kernel_clock_getres, %function
__kernel_clock_getres:
    mov x8, #114
    svc #0
    ret
.size __kernel_clock_getres, .-__kernel_clock_getres

.section .text.sigreturn, "ax", %progbits
.global __kernel_rt_sigreturn
.type __kernel_rt_sigreturn, %function
__kernel_rt_sigreturn:
    mov x8, #139
    svc #0
.size __kernel_rt_sigreturn, .-__kernel_rt_sigreturn
