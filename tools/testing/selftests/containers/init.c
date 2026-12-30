// EL0 `/init` that exercises namespaces, mounts, cgroups, BPF and their socket
// hooks through real syscalls. Freestanding: no libc, general registers only.
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long u64;
typedef long i64;

#define SYS_mkdirat 34
#define SYS_unlinkat 35
#define SYS_umount2 39
#define SYS_mount 40
#define SYS_openat 56
#define SYS_close 57
#define SYS_pipe2 59
#define SYS_read 63
#define SYS_write 64
#define SYS_readlinkat 78
#define SYS_newfstatat 79
#define SYS_exit_group 94
#define SYS_unshare 97
#define SYS_clock_gettime 113
#define SYS_kill 129
#define SYS_setuid 146
#define SYS_uname 160
#define SYS_sethostname 161
#define SYS_getpid 172
#define SYS_getppid 173
#define SYS_socket 198
#define SYS_bind 200
#define SYS_sendto 206
#define SYS_recvfrom 207
#define SYS_setsockopt 208
#define SYS_clone 220
#define SYS_wait4 260
#define SYS_setns 268
#define SYS_bpf 280

#define AT_FDCWD (-100)
#define O_RDONLY 0
#define O_WRONLY 1
#define O_CREAT 0100
#define O_TRUNC 01000
#define O_NONBLOCK 04000
#define O_DIRECTORY 040000
#define SIGKILL 9
#define SIGCHLD 17
#define CLONE_NEWNS 0x00020000
#define CLONE_NEWUTS 0x04000000
#define CLONE_NEWPID 0x20000000
#define CLONE_NEWNET 0x40000000
#define MS_RDONLY 1
#define MS_BIND 4096
#define MSG_DONTWAIT 0x40

#define EPERM 1
#define ENOENT 2
#define EAGAIN 11
#define EACCES 13
#define EINVAL 22
#define EROFS 30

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
static u64 len(const char *s) {
    u64 n = 0;
    while (s[n]) n++;
    return n;
}
static int same(const char *a, const char *b) {
    while (*a && *a == *b) a++, b++;
    return *a == *b;
}
static int starts(const char *a, const char *prefix) {
    while (*prefix)
        if (*a++ != *prefix++) return 0;
    return 1;
}
static void print(const char *s) { sc(SYS_write, 1, s, len(s)); }

static int failures;
static void check(const char *name, int ok) {
    print(ok ? "[containers] ok   " : "[containers] FAIL ");
    print(name);
    print("\n");
    if (!ok) failures++;
}

static u64 now_ms(void) {
    u64 ts[2];
    sc(SYS_clock_gettime, 1, ts);
    return ts[0] * 1000 + ts[1] / 1000000;
}
// Waits in EL0, where the timer can preempt. nanosleep(2) currently waits
// inside the kernel without yielding, which would starve the other processes.
static void msleep(u64 ms) {
    u64 end = now_ms() + ms;
    while (now_ms() < end) {
    }
}
static i64 open(const char *p, int flags) {
    return sc(SYS_openat, AT_FDCWD, p, flags, 0644);
}
static void close(i64 fd) { sc(SYS_close, fd); }
static i64 mkdir(const char *p) { return sc(SYS_mkdirat, AT_FDCWD, p, 0755); }
static i64 mount(const char *src, const char *dst, const char *type, u64 flags,
                 const char *data) {
    return sc(SYS_mount, src, dst, type, flags, data);
}
static i64 put(const char *path, const char *text) {
    i64 fd = open(path, O_WRONLY | O_TRUNC);
    if (fd < 0) return fd;
    i64 n = sc(SYS_write, fd, text, len(text));
    close(fd);
    return n;
}
static i64 get(const char *path, char *buf, u64 cap) {
    i64 fd = open(path, O_RDONLY);
    if (fd < 0) return fd;
    i64 n = sc(SYS_read, fd, buf, cap - 1);
    close(fd);
    buf[n > 0 ? n : 0] = 0;
    return n;
}
static void decimal(u64 v, char *out) {
    char tmp[24];
    int n = 0;
    do tmp[n++] = '0' + v % 10, v /= 10;
    while (v);
    while (n) *out++ = tmp[--n];
    *out = 0;
}
static i64 put_num(const char *path, u64 v) {
    char text[24];
    decimal(v, text);
    return put(path, text);
}
// Value of the number that follows `key` in `text`.
static u64 field(const char *text, const char *key) {
    for (; *text; text++)
        if (starts(text, key)) {
            const char *p = text + len(key);
            u64 v = 0;
            while (*p >= '0' && *p <= '9') v = v * 10 + (*p++ - '0');
            return v;
        }
    return 0;
}

static i64 spawn(u64 flags) { return sc(SYS_clone, flags | SIGCHLD, 0, 0, 0, 0); }
static void leave(void) { sc(SYS_exit_group, failures); }
static int reap(i64 pid) {
    int status = -1;
    i64 got = sc(SYS_wait4, pid, &status, 0, 0);
    return got == pid ? status : -1;
}
// Runs `body` in a child and adds the child's failures to ours.
static void in_child(const char *name, u64 flags, void (*body)(void)) {
    i64 pid = spawn(flags);
    if (pid == 0) {
        failures = 0;
        body();
        leave();
    }
    int status = pid > 0 ? reap(pid) : -1;
    check(name, status == 0);
}

// --- namespaces -----------------------------------------------------------

struct utsname {
    char sys[65], node[65], release[65], version[65], machine[65], domain[65];
};
static int hostname_is(const char *name) {
    struct utsname u;
    sc(SYS_uname, &u);
    return same(u.node, name);
}
static u64 inode(const char *path) {
    u64 st[16];
    return sc(SYS_newfstatat, AT_FDCWD, path, st, 0) == 0 ? st[1] : 0;
}

static void uts_child(void) {
    check("clone(NEWUTS) sethostname", sc(SYS_sethostname, "inside", 6) == 0);
    check("hostname changed inside", hostname_is("inside"));
}

static void uts_tests(void) {
    sc(SYS_sethostname, "outside", 7);
    in_child("uts child", CLONE_NEWUTS, uts_child);
    check("hostname kept outside", hostname_is("outside"));

    i64 fd = open("/proc/self/ns/uts", O_RDONLY);
    u64 before = inode("/proc/self/ns/uts");
    check("open ns/uts", fd >= 0 && before != 0);
    check("unshare(NEWUTS)", sc(SYS_unshare, CLONE_NEWUTS) == 0);
    check("ns inode changed", inode("/proc/self/ns/uts") != before);
    sc(SYS_sethostname, "private", 7);
    check("setns back", sc(SYS_setns, fd, CLONE_NEWUTS) == 0);
    check("original hostname back",
          hostname_is("outside") && inode("/proc/self/ns/uts") == before);
    check("setns wrong type", sc(SYS_setns, fd, CLONE_NEWNET) == -EINVAL);
    close(fd);

    char link[64] = {0};
    i64 n = sc(SYS_readlinkat, AT_FDCWD, "/proc/self/ns/net", link, 63);
    check("readlink ns/net", n > 0 && starts(link, "net:["));
}

static void pid_init(void) {
    check("pid 1 in new namespace", sc(SYS_getpid) == 1);
    check("parent invisible", sc(SYS_getppid) == 0);
    i64 pid = spawn(0);
    if (pid == 0) {
        failures = 0;
        check("grandchild ids", sc(SYS_getpid) == 2 && sc(SYS_getppid) == 1);
        leave();
    }
    check("fork returns vpid 2", pid == 2);
    check("wait4 by vpid", reap(2) == 0);

    check("unshare(NEWNS)", sc(SYS_unshare, CLONE_NEWNS) == 0);
    mkdir("/proc2");
    check("mount new proc", mount("proc", "/proc2", "proc", 0, 0) == 0);
    char buf[256];
    check("/proc shows namespace pids",
          get("/proc2/1/stat", buf, sizeof buf) > 0 && starts(buf, "1 "));

    // Left running: dies with its namespace's init.
    if (spawn(0) == 0) {
        msleep(60000);
        leave();
    }
}

static void mnt_child(void) {
    check("mount tmpfs in new namespace",
          mount("none", "/mnt", "tmpfs", 0, 0) == 0);
    i64 fd = open("/mnt/private", O_WRONLY | O_CREAT);
    check("create file there", fd >= 0);
    close(fd);
}

static void mount_tests(void) {
    mkdir("/mnt");
    mkdir("/mnt2");
    in_child("mnt child", CLONE_NEWNS, mnt_child);
    check("mount invisible outside", open("/mnt/private", O_RDONLY) == -ENOENT);

    check("mount tmpfs", mount("none", "/mnt", "tmpfs", 0, 0) == 0);
    mkdir("/mnt/d");
    close(open("/mnt/d/x", O_WRONLY | O_CREAT));
    check("bind mount read only",
          mount("/mnt/d", "/mnt2", 0, MS_BIND | MS_RDONLY, 0) == 0);
    i64 fd = open("/mnt2/x", O_RDONLY);
    check("bind shows source", fd >= 0);
    close(fd);
    check("bind rejects writes", open("/mnt2/y", O_WRONLY | O_CREAT) == -EROFS);
    check("umount bind", sc(SYS_umount2, "/mnt2", 0) == 0);
    check("umount tmpfs", sc(SYS_umount2, "/mnt", 0) == 0);
    check("umount twice", sc(SYS_umount2, "/mnt", 0) == -EINVAL);
    check("unknown filesystem", mount("none", "/mnt", "nosuchfs", 0, 0) < 0);
}

// --- sockets --------------------------------------------------------------

struct sockaddr_in {
    u16 family, port;
    u32 addr;
    u8 zero[8];
};
static struct sockaddr_in loopback(u16 port) {
    struct sockaddr_in a = {2, (u16)(port >> 8 | port << 8), 0x0100007f, {0}};
    return a;
}
static i64 udp(void) { return sc(SYS_socket, 2, 2, 0); }
static i64 udp_bound(u16 port) {
    i64 fd = udp();
    struct sockaddr_in a = loopback(port);
    return sc(SYS_bind, fd, &a, sizeof a) == 0 ? fd : -1;
}
static i64 send_to(i64 fd, u16 port, const char *text) {
    struct sockaddr_in a = loopback(port);
    return sc(SYS_sendto, fd, text, len(text), 0, &a, sizeof a);
}
static i64 recv_now(i64 fd) {
    char buf[64];
    return sc(SYS_recvfrom, fd, buf, sizeof buf, MSG_DONTWAIT, 0, 0);
}

static void net_child(void) {
    i64 rx = udp_bound(5000);
    check("same port free in new netns", rx >= 0);
    check("send inside netns", send_to(udp(), 5000, "child") == 5);
    check("deliver inside netns", recv_now(rx) == 5);
}

static void net_tests(void) {
    i64 rx = udp_bound(5000);
    check("bind 5000", rx >= 0);
    in_child("net child", CLONE_NEWNET, net_child);
    check("nothing leaked across netns", recv_now(rx) == -EAGAIN);
    close(rx);
}

static void unprivileged(void) {
    sc(SYS_setuid, 1000);
    check("unshare needs root", sc(SYS_unshare, CLONE_NEWUTS) == -EPERM);
    u32 attr[5] = {1, 4, 4, 1, 0};
    check("bpf needs root", sc(SYS_bpf, 0, attr, sizeof attr) == -EPERM);
    check("mount needs root", mount("none", "/mnt", "tmpfs", 0, 0) == -EPERM);
}

// --- cgroups --------------------------------------------------------------

#define CG "/sys/fs/cgroup"

static void spin_forever(void) {
    volatile u64 x = 0;
    for (;;) x++;
}

static void freeze_test(void) {
    int pipe[2];
    sc(SYS_pipe2, pipe, O_NONBLOCK);
    i64 pid = spawn(0);
    if (pid == 0) {
        for (;;) {
            sc(SYS_write, pipe[1], "x", 1);
            msleep(5);
        }
    }
    mkdir(CG "/frz");
    char buf[512];
    check("move child", put_num(CG "/frz/cgroup.procs", (u64)pid) > 0);
    msleep(40);
    check("freeze", put(CG "/frz/cgroup.freeze", "1") > 0);
    while (sc(SYS_read, pipe[0], buf, sizeof buf) > 0) {
    }
    msleep(60);
    check("frozen task makes no progress",
          sc(SYS_read, pipe[0], buf, sizeof buf) == -EAGAIN);
    check("thaw", put(CG "/frz/cgroup.freeze", "0") > 0);
    msleep(60);
    check("thawed task runs again", sc(SYS_read, pipe[0], buf, sizeof buf) > 0);
    check("rmdir busy cgroup",
          sc(SYS_unlinkat, AT_FDCWD, CG "/frz", 0x200) < 0);
    sc(SYS_kill, pid, SIGKILL);
    reap(pid);
    check("rmdir empty cgroup",
          sc(SYS_unlinkat, AT_FDCWD, CG "/frz", 0x200) == 0);
    close(pipe[0]);
    close(pipe[1]);
}

static void quota_test(void) {
    char buf[256];
    mkdir(CG "/cpu1");
    check("set cpu.max", put(CG "/cpu1/cpu.max", "2000 100000") > 0);
    i64 pid = spawn(0);
    if (pid == 0) {
        put(CG "/cpu1/cgroup.procs", "0");
        spin_forever();
    }
    msleep(500);
    get(CG "/cpu1/cpu.stat", buf, sizeof buf);
    u64 used = field(buf, "usage_usec ");
    check("cpu.stat counts usage", used > 0);
    check("cpu.max throttles", used < 100000);
    sc(SYS_kill, pid, SIGKILL);
    reap(pid);
    sc(SYS_unlinkat, AT_FDCWD, CG "/cpu1", 0x200);
}

static void cgroup_tests(void) {
    char buf[256];
    check("mount cgroup2", mount("none", CG, "cgroup2", 0, 0) == 0);
    check("controllers listed",
          get(CG "/cgroup.controllers", buf, sizeof buf) > 0);
    check("enable controllers",
          put(CG "/cgroup.subtree_control", "+cpu +pids") > 0);
    check("mkdir cgroup", mkdir(CG "/a") == 0);
    i64 joined = put(CG "/a/cgroup.procs", "0");
    check("join cgroup", joined > 0);
    check("/proc/self/cgroup",
          get("/proc/self/cgroup", buf, sizeof buf) > 0 && starts(buf, "0::/a"));
    check("set pids.max", put(CG "/a/pids.max", "1") > 0);
    i64 pid = spawn(0);
    if (pid == 0) leave();
    check("pids.max blocks fork", pid == -EAGAIN);
    put(CG "/a/pids.max", "max");
    check("leave cgroup", put(CG "/cgroup.procs", "0") > 0);

    freeze_test();
    quota_test();

    mkdir("/acct");
    check("mount cgroup v1", mount("none", "/acct", "cgroup", 0, "cpuacct") == 0);
    check("cpuacct.usage",
          get("/acct/cpuacct.usage", buf, sizeof buf) > 0 && field(buf, "") > 0);
}

// --- BPF ------------------------------------------------------------------

struct insn {
    u8 code, regs;
    short off;
    int imm;
};
#define INSN(c, d, s, o, i) \
    { (u8)(c), (u8)((d) | ((s) << 4)), (short)(o), (int)(i) }
#define MOV_IMM(d, i) INSN(0xb7, d, 0, 0, i)
#define EXIT() INSN(0x95, 0, 0, 0, 0)

union attr {
    u32 w[30];
    u64 q[15];
};
static i64 bpf(int cmd, union attr *a) { return sc(SYS_bpf, cmd, a, sizeof *a); }

static i64 map_create(u32 type, u32 key, u32 value, u32 max) {
    union attr a = {0};
    a.w[0] = type, a.w[1] = key, a.w[2] = value, a.w[3] = max;
    return bpf(0, &a);
}
static i64 map_op(int cmd, i64 map, const void *key, void *value) {
    union attr a = {0};
    a.w[0] = (u32)map;
    a.q[1] = (u64)key;
    a.q[2] = (u64)value;
    return bpf(cmd, &a);
}
static char log_buf[128];
static i64 prog_load(u32 type, const struct insn *insns, u32 count) {
    union attr a = {0};
    a.w[0] = type, a.w[1] = count;
    a.q[1] = (u64)insns;
    a.q[2] = (u64) "GPL";
    a.w[6] = 1, a.w[7] = sizeof log_buf;
    a.q[4] = (u64)log_buf;
    return bpf(5, &a);
}
static i64 attach(i64 cgroup, i64 prog, u32 type) {
    union attr a = {0};
    a.w[0] = (u32)cgroup, a.w[1] = (u32)prog, a.w[2] = type;
    return bpf(8, &a);
}
static i64 detach(i64 cgroup, u32 type) {
    union attr a = {0};
    a.w[0] = (u32)cgroup, a.w[2] = type;
    return bpf(9, &a);
}

static void map_tests(void) {
    i64 map = map_create(1, 4, 8, 4);
    u32 key = 7, next = 0;
    u64 value = 42, out = 0;
    check("create hash map", map >= 0);
    check("update", map_op(2, map, &key, &value) == 0);
    check("lookup", map_op(1, map, &key, &out) == 0 && out == 42);
    check("get_next_key", map_op(4, map, 0, &next) == 0 && next == 7);

    check("mount bpffs",
          mount("bpf", "/sys/fs/bpf", "bpf", 0, 0) == 0);
    union attr a = {0};
    a.q[0] = (u64) "/sys/fs/bpf/m";
    a.w[2] = (u32)map;
    check("pin map", bpf(6, &a) == 0);
    close(map);
    a.w[2] = 0;
    i64 again = bpf(7, &a);
    out = 0;
    check("obj_get", again >= 0);
    check("pinned map keeps data", map_op(1, again, &key, &out) == 0 && out == 42);
    check("delete", map_op(3, again, &key, 0) == 0);
    check("deleted", map_op(1, again, &key, &out) == -ENOENT);
    close(again);
    check("unlink pin",
          sc(SYS_unlinkat, AT_FDCWD, "/sys/fs/bpf/m", 0) == 0);
}

static void prog_tests(void) {
    static const struct insn bad[] = {EXIT()};
    check("verifier rejects unset r0", prog_load(1, bad, 1) == -EACCES);
    check("verifier writes log", log_buf[0] != 0);

    static const struct insn deny[] = {MOV_IMM(0, 0), EXIT()};
    static const struct insn allow[] = {MOV_IMM(0, 1), EXIT()};
    static const struct insn keep3[] = {MOV_IMM(0, 3), EXIT()};

    i64 p = prog_load(1, keep3, 2);
    union attr run = {0};
    run.w[0] = (u32)p;
    check("test_run", bpf(10, &run) == 0 && run.w[1] == 3);

    // Socket filter on a receiver.
    i64 rx = udp_bound(6000), tx = udp();
    int fd = (int)p;
    check("SO_ATTACH_BPF", sc(SYS_setsockopt, rx, 1, 50, &fd, 4) == 0);
    send_to(tx, 6000, "abcdef");
    check("filter truncates", recv_now(rx) == 3);
    fd = (int)prog_load(1, deny, 2);
    check("replace filter", sc(SYS_setsockopt, rx, 1, 50, &fd, 4) == 0);
    send_to(tx, 6000, "abcdef");
    check("filter drops", recv_now(rx) == -EAGAIN);
    check("SO_DETACH_FILTER", sc(SYS_setsockopt, rx, 1, 27, &fd, 4) == 0);
    send_to(tx, 6000, "abcdef");
    check("delivery restored", recv_now(rx) == 6);
    close(rx);
    close(tx);

    // Cgroup hooks. The counter lives in a one-slot array map.
    i64 map = map_create(2, 4, 8, 1);
    struct insn count[] = {
        INSN(0x62, 10, 0, -4, 0),   // *(u32 *)(r10 - 4) = 0
        INSN(0x18, 1, 1, 0, map),   // r1 = map
        INSN(0, 0, 0, 0, 0),
        INSN(0xbf, 2, 10, 0, 0),    // r2 = r10
        INSN(0x07, 2, 0, 0, -4),    // r2 += -4
        INSN(0x85, 0, 0, 0, 1),     // map_lookup_elem
        INSN(0x15, 0, 0, 3, 0),     // if r0 == 0 goto +3
        INSN(0x79, 1, 0, 0, 0),     // r1 = *(u64 *)r0
        INSN(0x07, 1, 0, 0, 1),     // r1 += 1
        INSN(0x7b, 0, 1, 0, 0),     // *(u64 *)r0 = r1
        MOV_IMM(0, 1),
        EXIT(),
    };
    i64 counter = prog_load(8, count, sizeof count / sizeof *count);
    check("load counting program", counter >= 0);
    i64 denies = prog_load(8, deny, 2);
    i64 allows = prog_load(8, allow, 2);

    mkdir(CG "/net");
    i64 cg = open(CG "/net", O_RDONLY | O_DIRECTORY);
    check("open cgroup dir", cg >= 0);
    put(CG "/net/cgroup.procs", "0");
    rx = udp_bound(6001);
    tx = udp();

    check("attach ingress", attach(cg, counter, 0) == 0);
    send_to(tx, 6001, "one");
    send_to(tx, 6001, "two");
    u32 key = 0;
    u64 seen = 0;
    map_op(1, map, &key, &seen);
    check("ingress counted packets", seen == 2);
    check("packets still delivered", recv_now(rx) == 3 && recv_now(rx) == 3);
    check("detach ingress", detach(cg, 0) == 0);

    check("attach egress deny", attach(cg, denies, 1) == 0);
    check("egress blocks send", send_to(tx, 6001, "x") == -EPERM);
    check("replace with allow", attach(cg, allows, 1) == 0);
    check("egress allows send", send_to(tx, 6001, "x") == 1);
    check("detach egress", detach(cg, 1) == 0);

    i64 nosock = prog_load(9, deny, 2);
    check("attach sock_create", attach(cg, nosock, 2) == 0);
    check("socket() denied", udp() == -EPERM);
    check("detach sock_create", detach(cg, 2) == 0);
    i64 after = udp();
    check("socket() allowed", after >= 0);
    close(after);
    put(CG "/cgroup.procs", "0");
}

int main(void) {
    print("[containers] start\n");
    uts_tests();
    in_child("pid namespace", CLONE_NEWPID, pid_init);
    mount_tests();
    net_tests();
    in_child("unprivileged child", 0, unprivileged);
    cgroup_tests();
    map_tests();
    prog_tests();
    print(failures ? "[containers] FAILED\n" : "[containers] ALL PASSED\n");
    return failures;
}

__asm__(".section .text.start,\"ax\"\n"
        ".globl _start\n"
        "_start:\n"
        "  bl main\n"
        "  mov x8, #94\n"
        "  svc #0\n");
