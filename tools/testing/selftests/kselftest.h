// Shared by the C selftests, each of which boots as /init. Freestanding: no
// libc, general registers only.
#pragma once
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long u64;
typedef long i64;

#define SYS_close 57
#define SYS_write 64
#define SYS_exit_group 94
#define SYS_clock_gettime 113
#define SYS_clone 220
#define SYS_wait4 260
#define SIGCHLD 17

static i64 sys6(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f) {
    register i64 x8 __asm__("x8") = n;
    register i64 x0 __asm__("x0") = a;
    register i64 x1 __asm__("x1") = b;
    register i64 x2 __asm__("x2") = c;
    register i64 x3 __asm__("x3") = d;
    register i64 x4 __asm__("x4") = e;
    register i64 x5 __asm__("x5") = f;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory");
    return x0;
}
#define sc(n, ...) sc_(n, ##__VA_ARGS__, 0, 0, 0, 0, 0, 0)
#define sc_(n, a, b, c, d, e, f, ...) \
    sys6(n, (i64)(a), (i64)(b), (i64)(c), (i64)(d), (i64)(e), (i64)(f))

void *memset(void *d, int c, u64 n) {
    volatile u8 *p = d;
    while (n--) *p++ = (u8)c;
    return d;
}
void *memcpy(void *d, const void *s, u64 n) {
    volatile u8 *p = d;
    const u8 *q = s;
    while (n--) *p++ = *q++;
    return d;
}
__attribute__((unused)) static u64 len(const char *s) {
    u64 n = 0;
    while (s[n]) n++;
    return n;
}
__attribute__((unused)) static int same(const char *a, const char *b) {
    while (*a && *a == *b) a++, b++;
    return *a == *b;
}
__attribute__((unused)) static int starts(const char *a, const char *prefix) {
    while (*prefix)
        if (*a++ != *prefix++) return 0;
    return 1;
}
__attribute__((unused)) static void print(const char *s) { sc(SYS_write, 1, s, len(s)); }

__attribute__((unused)) static int failures;
__attribute__((unused)) static void check(const char *name, int ok) {
    print(ok ? "[kselftest] ok   " : "[kselftest] FAIL ");
    print(name);
    print("\n");
    if (!ok) failures++;
}

__attribute__((unused)) static u64 now_ms(void) {
    u64 ts[2];
    sc(SYS_clock_gettime, 1, ts);
    return ts[0] * 1000 + ts[1] / 1000000;
}
// Waits in EL0, so that the process keeps the CPU busy.
__attribute__((unused)) static void msleep(u64 ms) {
    u64 end = now_ms() + ms;
    while (now_ms() < end) {
    }
}
__attribute__((unused)) static void finish(void) {
    print(failures ? "[kselftest] FAILED\n" : "[kselftest] ALL PASSED\n");
}

__asm__(".section .text.start,\"ax\"\n"
        ".globl _start\n"
        "_start:\n"
        "  bl main\n"
        "  mov x8, #94\n"
        "  svc #0\n");
