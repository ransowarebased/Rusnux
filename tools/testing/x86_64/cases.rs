const LOADER: &[u8] = include_bytes!("ld-linux-x86-64.so.2");
const LIBC: &[u8] = include_bytes!("libc.so.6");
const INIT: &[u8] = include_bytes!("bin/busybox");
const SHELL: &[u8] = include_bytes!("dash");
const PROGRAMS: &[(&str, &[u8])] = &[
    ("/usr/bin/printf", include_bytes!("printf")),
    ("/bin/busybox", INIT),
    ("/bin/cat", INIT),
    ("/bin/wc", INIT),
    ("/bin/uname", INIT),
    ("/bin/true", INIT),
    ("/bin/false", INIT),
    ("/bin/kill", INIT),
    ("/bin/sh", SHELL),
    ("/bin/dash", SHELL),
    ("/usr/bin/getconf", include_bytes!("getconf")),
];
const CASES: &[(&[u8], &[&str], &[u8], usize)] = &[
    (include_bytes!("abi.elf"), &["abi-probe"], b"", 0),
    (INIT, &["busybox", "echo", "static-ok"], b"static-ok\n", 0),
    (
        INIT,
        &["busybox", "sh", "-c", "echo $((6*7)); exit 7"],
        b"42\n",
        7,
    ),
    (
        include_bytes!("printf"),
        &["printf", "glibc-%d\\n", "42"],
        b"glibc-42\n",
        0,
    ),
    (
        include_bytes!("busybox"),
        &["busybox", "echo", "dynamic-ok"],
        b"dynamic-ok\n",
        0,
    ),
    (
        include_bytes!("dash"),
        &["dash", "-c", "echo $((9*9)); exit 3"],
        b"81\n",
        3,
    ),
    (
        include_bytes!("getconf"),
        &["getconf", "PAGESIZE"],
        b"4096\n",
        0,
    ),
    (
        INIT,
        &[
            "busybox",
            "sh",
            "-c",
            "exec /usr/bin/printf 'exec-%d\\n' 73",
        ],
        b"exec-73\n",
        0,
    ),
    (
        SHELL,
        &["dash", "-c", "/usr/bin/printf 'fork-ok\\n'; echo $?"],
        b"fork-ok\n0\n",
        0,
    ),
    (
        SHELL,
        &["dash", "-c", "echo pipe-ok | /bin/busybox cat"],
        b"pipe-ok\n",
        0,
    ),
    (
        SHELL,
        &[
            "dash",
            "-c",
            "trap 'echo signal-ok' USR1; kill -USR1 $$; echo returned",
        ],
        b"signal-ok\nreturned\n",
        0,
    ),
    (
        SHELL,
        &["dash", "-c", "/usr/bin/printf '%09000d' 1 | /bin/wc -c"],
        b"9000\n",
        0,
    ),
    (
        SHELL,
        &[
            "dash",
            "-c",
            "/bin/sh -c 'exit 23' & p=$!; wait $p; echo $?",
        ],
        b"23\n",
        0,
    ),
];
