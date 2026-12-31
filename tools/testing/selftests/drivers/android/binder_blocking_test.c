// Real EL0 blocking Binder IPC test across two forked processes:
// - context manager sleeps in a single BINDER_WRITE_READ (BC_ENTER_LOOPER + read)
//   until a client sends BC_TRANSACTION, waking with BR_TRANSACTION directly
// - client submits BC_TRANSACTION + read in one binder_write_read, then re-issues
//   the same bwr (with write_consumed/read_consumed preserved) to block for BR_REPLY
// - verifies payload round-trip ("ping" -> "pong") through mmap'd Binder arenas
// - verifies SIGUSR1 interrupts a blocking BINDER_WRITE_READ with -EINTR
// - verifies O_NONBLOCK read on an empty queue returns -EAGAIN immediately
#include "../../kselftest.h"

#define SYS_ioctl 29
#define SYS_openat 56
#define SYS_nanosleep 101
#define SYS_kill 129
#define SYS_rt_sigaction 134
#define SYS_getpid 172
#define SYS_munmap 215
#define SYS_mmap 222

#define AT_FDCWD (-100)
#define O_RDWR 2
#define O_NONBLOCK 04000
#define PROT_READ 1
#define MAP_PRIVATE 2
#define SIGUSR1 10

#define EINTR 4
#define EAGAIN 11

#define IOC(dir, ty, nr, sz) \
    (((u32)(dir) << 30) | ((u32)(sz) << 16) | ((u32)(ty) << 8) | (u32)(nr))
#define IO(ty, nr) IOC(0, ty, nr, 0)
#define IOW(ty, nr, T) IOC(1, ty, nr, sizeof(T))
#define IOR(ty, nr, T) IOC(2, ty, nr, sizeof(T))
#define IOWR(ty, nr, T) IOC(3, ty, nr, sizeof(T))

struct binder_version {
    int protocol_version;
};

struct binder_write_read {
    u64 write_size;
    u64 write_consumed;
    u64 write_buffer;
    u64 read_size;
    u64 read_consumed;
    u64 read_buffer;
};

struct binder_transaction_data {
    u64 target;
    u64 cookie;
    u32 code;
    u32 flags;
    int sender_pid;
    u32 sender_euid;
    u64 data_size;
    u64 offsets_size;
    u64 data_buffer;
    u64 data_offsets;
};

_Static_assert(sizeof(struct binder_version) == 4, "binder_version size");
_Static_assert(sizeof(struct binder_write_read) == 48, "binder_write_read size");
_Static_assert(sizeof(struct binder_transaction_data) == 64, "binder_transaction_data size");

#define BINDER_CURRENT_PROTOCOL_VERSION 8
#define BINDER_WRITE_READ IOWR('b', 1, struct binder_write_read)
#define BINDER_SET_CONTEXT_MGR IOW('b', 7, int)
#define BINDER_VERSION IOWR('b', 9, struct binder_version)

#define BC_TRANSACTION IOW('c', 0, struct binder_transaction_data)
#define BC_REPLY IOW('c', 1, struct binder_transaction_data)
#define BC_FREE_BUFFER IOW('c', 3, u64)
#define BC_ENTER_LOOPER IO('c', 12)

#define BR_TRANSACTION IOR('r', 2, struct binder_transaction_data)
#define BR_REPLY IOR('r', 3, struct binder_transaction_data)
#define BR_TRANSACTION_COMPLETE IO('r', 6)

#define ARENA_SIZE 65536
#define MAGIC_CODE 0x42494e44u

struct sa {
    void (*h)(int);
    u64 flags;
    void *rest;
    u64 mask;
};

static volatile int hits;
static void on_usr1(int s) { hits++; }
static i64 fork(void) { return sc(SYS_clone, SIGCHLD, 0, 0, 0, 0); }
static void quit(int c) { sc(SYS_exit_group, c); }
static int reap(i64 pid) {
    int status = -1;
    return sc(SYS_wait4, pid, &status, 0, 0) == pid ? status : -1;
}
static void nap(u64 ms) {
    u64 ts[2] = { ms / 1000, (ms % 1000) * 1000000 };
    sc(SYS_nanosleep, ts, 0);
}
static int within(u64 t, u64 lo, u64 hi) { return t >= lo && t < hi; }

#define child(...)       \
    do {                 \
        pid = fork();    \
        if (!pid) {      \
            __VA_ARGS__; \
            quit(0);     \
        }                \
    } while (0)
#define timed(call)       \
    do {                  \
        t = now_ms();     \
        r = (call);       \
        t = now_ms() - t; \
    } while (0)

static i64 bwr_call(i64 fd, const void *wbuf, u64 wlen, void *rbuf, u64 rlen,
                    u64 *wconsumed, u64 *rconsumed) {
    struct binder_write_read bwr = {
        .write_size = wlen,
        .write_consumed = 0,
        .write_buffer = (u64)wbuf,
        .read_size = rlen,
        .read_consumed = 0,
        .read_buffer = (u64)rbuf,
    };
    i64 r = sc(SYS_ioctl, fd, BINDER_WRITE_READ, &bwr);
    if (wconsumed) *wconsumed = bwr.write_consumed;
    if (rconsumed) *rconsumed = bwr.read_consumed;
    return r;
}

static int mem_eq4(const void *p, const char *s) {
    const u8 *a = p;
    return a[0] == (u8)s[0] && a[1] == (u8)s[1] && a[2] == (u8)s[2] && a[3] == (u8)s[3];
}

static void run_client(void) {
    nap(60);
    i64 fd = sc(SYS_openat, AT_FDCWD, "/dev/binder", O_RDWR);
    if (fd < 0) quit(1);
    i64 arena = sc(SYS_mmap, 0, ARENA_SIZE, PROT_READ, MAP_PRIVATE, fd, 0);
    if (arena < 0) quit(2);

    const char ping[] = "ping";
    u8 wbuf[4 + sizeof(struct binder_transaction_data)];
    u32 cmd = BC_TRANSACTION;
    struct binder_transaction_data txn = {
        .target = 0,
        .code = MAGIC_CODE,
        .data_size = 4,
        .data_buffer = (u64)ping,
    };
    memcpy(wbuf, &cmd, 4);
    memcpy(wbuf + 4, &txn, sizeof(txn));

    u8 rbuf[256];
    struct binder_write_read bwr = {
        .write_size = sizeof(wbuf),
        .write_consumed = 0,
        .write_buffer = (u64)wbuf,
        .read_size = sizeof(rbuf),
        .read_consumed = 0,
        .read_buffer = (u64)rbuf,
    };

    // First call sends BC_TRANSACTION and receives BR_TRANSACTION_COMPLETE.
    if (sc(SYS_ioctl, fd, BINDER_WRITE_READ, &bwr) != 0) quit(3);
    if (bwr.write_consumed != sizeof(wbuf) || bwr.read_consumed != 4) quit(4);
    u32 br = 0;
    memcpy(&br, rbuf, 4);
    if (br != BR_TRANSACTION_COMPLETE) quit(5);

    // Re-issue the same bwr with write_consumed/read_consumed intact so the kernel
    // skips the already-consumed write and appends BR_REPLY after BR_TRANSACTION_COMPLETE.
    if (sc(SYS_ioctl, fd, BINDER_WRITE_READ, &bwr) != 0) quit(6);
    if (bwr.write_consumed != sizeof(wbuf)) quit(7);
    if (bwr.read_consumed < 4 + 4 + sizeof(txn)) quit(8);
    memcpy(&br, rbuf + 4, 4);
    if (br != BR_REPLY) quit(9);
    struct binder_transaction_data reply = {0};
    memcpy(&reply, rbuf + 8, sizeof(reply));
    if (reply.data_size != 4 || reply.data_buffer == 0) quit(10);
    if (!mem_eq4((const void *)reply.data_buffer, "pong")) quit(11);

    u8 fbuf[12];
    u32 fcmd = BC_FREE_BUFFER;
    memcpy(fbuf, &fcmd, 4);
    memcpy(fbuf + 4, &reply.data_buffer, 8);
    bwr_call(fd, fbuf, sizeof(fbuf), 0, 0, 0, 0);
    sc(SYS_munmap, arena, ARENA_SIZE);
    sc(SYS_close, fd);
    quit(0);
}

int main(void) {
    i64 r, pid;
    u64 t, wconsumed = 0, rconsumed = 0;
    u8 rbuf[256];

    i64 fd = sc(SYS_openat, AT_FDCWD, "/dev/binder", O_RDWR);
    check("open /dev/binder", fd >= 0);
    i64 arena = sc(SYS_mmap, 0, ARENA_SIZE, PROT_READ, MAP_PRIVATE, fd, 0);
    check("mmap /dev/binder 64 KiB", arena > 0);

    struct binder_version ver = {0};
    check("BINDER_VERSION",
          sc(SYS_ioctl, fd, BINDER_VERSION, &ver) == 0 &&
              ver.protocol_version == BINDER_CURRENT_PROTOCOL_VERSION);
    check("BINDER_SET_CONTEXT_MGR", sc(SYS_ioctl, fd, BINDER_SET_CONTEXT_MGR, 0) == 0);

    child(run_client());

    // Single combined BC_ENTER_LOOPER + blocking read ioctl: must sleep, restart
    // without re-running BC_ENTER_LOOPER, and return directly with BR_TRANSACTION.
    u32 enter = BC_ENTER_LOOPER;
    timed(bwr_call(fd, &enter, 4, rbuf, sizeof(rbuf), &wconsumed, &rconsumed));
    u32 br = 0;
    struct binder_transaction_data txn = {0};
    if (rconsumed >= 4 + sizeof(txn)) {
        memcpy(&br, rbuf, 4);
        memcpy(&txn, rbuf + 4, sizeof(txn));
    }
    check("single blocking ioctl sleeps until BR_TRANSACTION",
          r == 0 && wconsumed == 4 && br == BR_TRANSACTION &&
              rconsumed >= 4 + sizeof(txn) && within(t, 40, 1000));
    check("service received ping payload",
          txn.code == MAGIC_CODE && txn.data_size == 4 && txn.data_buffer != 0 &&
              mem_eq4((const void *)txn.data_buffer, "ping"));

    // Delay briefly so the client blocks in its restarted BINDER_WRITE_READ waiting for BR_REPLY.
    nap(30);
    const char pong[] = "pong";
    u8 wbuf[4 + sizeof(txn) + 4 + 8];
    u32 reply_cmd = BC_REPLY;
    u32 free_cmd = BC_FREE_BUFFER;
    struct binder_transaction_data reply = {
        .code = MAGIC_CODE,
        .data_size = 4,
        .data_buffer = (u64)pong,
    };
    memcpy(wbuf, &reply_cmd, 4);
    memcpy(wbuf + 4, &reply, sizeof(reply));
    memcpy(wbuf + 4 + sizeof(reply), &free_cmd, 4);
    memcpy(wbuf + 8 + sizeof(reply), &txn.data_buffer, 8);
    check("service sends BC_REPLY",
          bwr_call(fd, wbuf, sizeof(wbuf), rbuf, sizeof(rbuf), &wconsumed, &rconsumed) == 0);
    check("client received pong via combined bwr and exited 0", reap(pid) == 0);

    struct sa sa = { on_usr1, 0, 0, 0 };
    check("sigaction SIGUSR1", sc(SYS_rt_sigaction, SIGUSR1, &sa, 0, 8) == 0);
    i64 me = sc(SYS_getpid);
    child(nap(60); sc(SYS_kill, me, SIGUSR1));
    timed(bwr_call(fd, 0, 0, rbuf, sizeof(rbuf), &wconsumed, &rconsumed));
    check("signal interrupts blocking binder read",
          r == -EINTR && hits == 1 && within(t, 40, 1000));
    check("killer exited 0", reap(pid) == 0);

    i64 nbfd = sc(SYS_openat, AT_FDCWD, "/dev/binder", O_RDWR | O_NONBLOCK);
    check("open /dev/binder O_NONBLOCK", nbfd >= 0);
    timed(bwr_call(nbfd, 0, 0, rbuf, sizeof(rbuf), &wconsumed, &rconsumed));
    check("O_NONBLOCK read on empty queue returns -EAGAIN",
          r == -EAGAIN && rconsumed == 0 && within(t, 0, 100));
    sc(SYS_close, nbfd);

    sc(SYS_munmap, arena, ARENA_SIZE);
    sc(SYS_close, fd);
    finish();
    return failures;
}
