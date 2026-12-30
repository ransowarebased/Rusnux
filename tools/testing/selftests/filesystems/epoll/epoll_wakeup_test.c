// Processes that sleep in eventfd, epoll_pwait, ppoll, nanosleep, futex, pipe
// and signal calls, and what wakes them: another process, a timeout, a signal.
#include "../../kselftest.h"

#define SYS_eventfd2 19
#define SYS_epoll_create1 20
#define SYS_epoll_ctl 21
#define SYS_epoll_pwait 22
#define SYS_openat 56
#define SYS_pipe2 59
#define SYS_read 63
#define SYS_ppoll 73
#define SYS_futex 98
#define SYS_nanosleep 101
#define SYS_sched_yield 124
#define SYS_kill 129
#define SYS_rt_sigsuspend 133
#define SYS_rt_sigaction 134
#define SYS_rt_sigprocmask 135
#define SYS_rt_sigtimedwait 137
#define SYS_getpid 172

#define AT_FDCWD (-100)
#define O_NONBLOCK 04000
#define O_DIRECTORY 040000
#define SIGUSR1 10

#define EPERM 1
#define EINTR 4
#define EAGAIN 11
#define EEXIST 17
#define ETIMEDOUT 110

struct ev { u32 events; u32 pad; u64 data; };
struct pfd { int fd; short events, revents; };
struct sa { void (*h)(int); u64 flags; void *rest; u64 mask; };
static volatile int hits;
static void on_usr1(int s) { hits++; }
static i64 fork(void) { return sc(SYS_clone, SIGCHLD, 0, 0, 0, 0); }
static void quit(int c) { sc(SYS_exit_group, c); }
static int reap(i64 pid) {
    int status = -1;
    return sc(SYS_wait4, pid, &status, 0, 0) == pid ? status : -1;
}
static i64 ppoll(struct pfd *p, i64 n, i64 ms) {
    u64 ts[2] = { (u64)ms / 1000, (u64)(ms % 1000) * 1000000 };
    return sc(SYS_ppoll, p, n, ms < 0 ? 0 : ts, 0, 8);
}
static i64 ewait(i64 ep, struct ev *e, i64 ms) {
    return sc(SYS_epoll_pwait, ep, e, 4, ms, 0, 8);
}
static void nap(u64 ms) {
    u64 ts[2] = {ms / 1000, ms % 1000 * 1000000};
    sc(SYS_nanosleep, ts, 0);
}
static int within(u64 t, u64 lo, u64 hi) { return t >= lo && t < hi; }
// Runs the statements in a child that then exits; `pid` is its id.
#define child(...)       \
    do {                 \
        pid = fork();    \
        if (!pid) {      \
            __VA_ARGS__; \
            quit(0);     \
        }                \
    } while (0)
// Stores the result of `call` in `r` and its duration in `t`.
#define timed(call)      \
    do {                 \
        t = now_ms();    \
        r = (call);      \
        t = now_ms() - t; \
    } while (0)

int main(void) {
    u64 v = 0, t; i64 r, pid; struct ev e = {0}, out[4];
    i64 fd = sc(SYS_eventfd2, 0, 0);
    child(msleep(60); v = 5; quit(sc(SYS_write, fd, &v, 8) != 8));
    timed(sc(SYS_read, fd, &v, 8));
    check("eventfd read sleeps until a write", r == 8 && v == 5 && within(t, 40, 1000));
    check("writer exits 0", reap(pid) == 0);

    v = ~0ul - 1; check("fill eventfd", sc(SYS_write, fd, &v, 8) == 8);
    child(msleep(60); quit(sc(SYS_read, fd, &v, 8) != 8 || v != ~0ul - 1));
    v = 7; timed(sc(SYS_write, fd, &v, 8));
    check("eventfd write sleeps until a read", r == 8 && within(t, 40, 1000));
    check("reader exits 0", reap(pid) == 0);
    v = 0; check("value kept", sc(SYS_read, fd, &v, 8) == 8 && v == 7);

    i64 ep = sc(SYS_epoll_create1, 0);
    e.events = 1; e.data = 42;
    check("epoll add", sc(SYS_epoll_ctl, ep, 1, fd, &e) == 0);
    check("epoll add twice", sc(SYS_epoll_ctl, ep, 1, fd, &e) == -EEXIST);
    child(msleep(60); v = 1; quit(sc(SYS_write, fd, &v, 8) != 8));
    timed(ewait(ep, out, -1));
    check("epoll sleeps until ready", r == 1 && out[0].data == 42 && within(t, 40, 1000));
    check("epoll writer", reap(pid) == 0);
    sc(SYS_read, fd, &v, 8);

    child(msleep(400));
    timed(ewait(ep, out, 100));
    check("epoll timeout", r == 0 && within(t, 90, 390));
    struct pfd p = { (int)fd, 1, 0 };
    timed(ppoll(&p, 1, 100));
    check("ppoll timeout", r == 0 && within(t, 90, 390));
    check("spinner", reap(pid) == 0);

    struct sa sa = { on_usr1, 0, 0, 0 };
    check("sigaction", sc(SYS_rt_sigaction, SIGUSR1, &sa, 0, 8) == 0);
    i64 me = sc(SYS_getpid);
    child(msleep(60); sc(SYS_kill, me, SIGUSR1); msleep(500));
    r = ppoll(&p, 1, 300);
    check("signal interrupts ppoll", r == -EINTR && hits == 1);
    timed(ppoll(&p, 1, 200));
    check("next ppoll has its own deadline", r == 0 && within(t, 190, 450));
    check("killer", reap(pid) == 0);
    child(msleep(60); sc(SYS_kill, me, SIGUSR1); msleep(500));
    r = ewait(ep, out, 300); check("signal interrupts epoll", r == -EINTR && hits == 2);
    timed(ewait(ep, out, 200));
    check("next epoll has its own deadline", r == 0 && within(t, 190, 450));
    pid = reap(pid);

    sc(SYS_close, fd);
    i64 again = sc(SYS_eventfd2, 1, 0);
    check("descriptor number reused", again == fd);
    check("stale item is gone", ewait(ep, out, 0) == 0);
    check("add the new file", sc(SYS_epoll_ctl, ep, 1, again, &e) == 0 && ewait(ep, out, 0) == 1);
    i64 dir = sc(SYS_openat, AT_FDCWD, "/", O_DIRECTORY);
    check("epoll on a directory", sc(SYS_epoll_ctl, ep, 1, dir, &e) == -EPERM);
    i64 nb = sc(SYS_eventfd2, 0, O_NONBLOCK);
    check("nonblocking read", sc(SYS_read, nb, &v, 8) == -EAGAIN);

    // Sleepers that nobody else can wake: only the idle loop looks at them.
    u64 ts[2] = {0, 100000000}, left[2] = {7, 7};
    timed(sc(SYS_nanosleep, ts, left));
    check("nanosleep alone", r == 0 && within(t, 95, 1000) && left[0] == 7);
    i64 empty = sc(SYS_epoll_create1, 0);
    timed(ewait(empty, out, 100));
    check("epoll timeout alone", r == 0 && within(t, 95, 1000));
    timed(sc(SYS_ppoll, 0, 0, ts, 0, 8));
    check("ppoll with no files alone", r == 0 && within(t, 95, 1000));

    // A sleeping process leaves the CPU to others.
    u32 pipes[2];
    i64 pp;
    sc(SYS_pipe2, pipes, 0);
    child(u64 n = 0, end = now_ms() + 150; while (now_ms() < end) n++; sc(SYS_write, pipes[1], &n, 8));
    u64 half[2] = {0, 200000000}, n = 0;
    timed(sc(SYS_nanosleep, half, 0));
    pp = sc(SYS_read, pipes[0], &n, 8);
    check("child ran while parent slept", r == 0 && within(t, 195, 1000) && pp == 8 && n > 1000);
    check("child", reap(pid) == 0);

    // Everyone sleeps; each wakes at its own time.
    child(nap(100); v = 3; quit(sc(SYS_write, pipes[1], &v, 8) != 8));
    timed(sc(SYS_read, pipes[0], &v, 8));
    check("pipe read while writer sleeps", r == 8 && v == 3 && within(t, 90, 390));
    check("child", reap(pid) == 0);

    child(nap(100); sc(SYS_kill, me, SIGUSR1); sc(SYS_nanosleep, ts, 0));
    u64 one[2] = {1, 0}; left[0] = 7;
    int before = hits; r = sc(SYS_nanosleep, one, left);
    check("signal ends nanosleep and stores the rest", r == -EINTR && hits == before + 1 && left[0] == 0 && left[1] > 700000000 && left[1] < 950000000);
    check("child", reap(pid) == 0);

    child(nap(100); sc(SYS_kill, me, SIGUSR1));
    u64 none = 0; before = hits; timed(sc(SYS_rt_sigsuspend, &none, 8));
    check("sigsuspend waits for the signal", r == -EINTR && hits == before + 1 && within(t, 80, 1000));
    check("child", reap(pid) == 0);

    u64 usr1 = 1ul << (SIGUSR1 - 1);
    sc(SYS_rt_sigprocmask, 0, &usr1, 0, 8);
    timed(sc(SYS_rt_sigtimedwait, &usr1, 0, ts, 8));
    check("sigtimedwait timeout", r == -EAGAIN && within(t, 95, 1000));
    child(nap(100); sc(SYS_kill, me, SIGUSR1));
    // The mask keeps SIGUSR1 from ending this sleep.
    timed(sc(SYS_nanosleep, half, 0));
    check("blocked signal does not end a sleep", r == 0 && within(t, 195, 1000));
    before = hits; r = sc(SYS_rt_sigtimedwait, &usr1, 0, one, 8);
    check("sigtimedwait takes it", r == SIGUSR1 && hits == before);
    sc(SYS_rt_sigprocmask, 1, &usr1, 0, 8);
    check("child", reap(pid) == 0);

    static u32 word = 1;
    timed(sc(SYS_futex, &word, 128, 1, ts));
    check("futex timeout", r == -ETIMEDOUT && within(t, 95, 1000));
    check("futex value mismatch", sc(SYS_futex, &word, 0, 2, 0) == -EAGAIN);
    check("sched_yield", sc(SYS_sched_yield) == 0);

    finish();
    return failures;
}
