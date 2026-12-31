#!/usr/bin/env python3
"""Proves from EL0, in QEMU, that the loaded SELinux policy is enforced.

`e2e.rs` is built as a static `/init`, packed with `e2e.30` (compiled from
`e2e.cil`) and booted. It runs every case in enforcing and in permissive mode;
this script checks each result and its `avc:` record. It then weakens one rule
at a time and requires the run to fail on exactly that case.
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
OUT = ROOT / "out" / "selinux-e2e"

EPERM, EACCES, ENOSYS = 1, 13, 38

# name: result in enforcing and in permissive mode. Cases that must be allowed.
ALLOWED = [
    "domain",
    "domain-prev",
    "read-public",
    "write-public",
    "rename-allowed",
    "unlink-allowed",
    "relabel-allowed",
    "fscreate",
    "dyntransition-allowed",
    "genfs-proc-allowed",
    "genfs-sysfs-allowed",
    "fsuse-tmpfs",
    "selinuxfs-access",
    "selinuxfs-create",
    "selinuxfs-context",
    "unix-self-allowed",
    "netlink-read-allowed",
    "binder-call-allowed",
    "signull-allowed",
    "sigkill-child-allowed",
    "capability-allowed",
    "memfd-write-allowed",
    "ashmem-write-allowed",
]

# name: (errno in enforcing, errno in permissive, permission, target type, class)
# `ptrace` is not implemented: a permitted call ends in ENOSYS.
DENIED = {
    "read-secret": (EACCES, 0, "read", "secret_t", "file"),
    "rename-denied": (EACCES, 0, "write|remove_name", "readonly_dir_t", "dir"),
    "unlink-denied": (EACCES, 0, "write|remove_name", "kept_dir_t", "dir"),
    "relabel-denied": (EACCES, 0, "relabelto", "secret_t", "file"),
    "exec-denied": (EACCES, 0, "execute", "other_exec_t", "file"),
    "dyntransition-denied": (EACCES, 0, "dyntransition", "kernel_t", "process"),
    "setexec-denied": (EACCES, 0, "setexec", "app_t", "process"),
    "getattr-denied": (EACCES, 0, "getattr", "kernel_t", "process"),
    "selinuxfs-relabel-denied": (EACCES, 0, "compute_relabel", "security_t", "security"),
    "setenforce-denied": (EACCES, 0, "setenforce", "security_t", "security"),
    "genfs-proc-denied": (EACCES, 0, "read|open", "proc_secret_t", "file"),
    "genfs-sysfs-denied": (EACCES, 0, "read|open", "sysfs_secret_t", "file"),
    "unix-connect-denied": (EACCES, 0, "connectto", "kernel_t", "unix_stream_socket"),
    "inet-denied": (EACCES, 0, "create", "app_t", "tcp_socket"),
    "netlink-write-denied": (EACCES, 0, "nlmsg_write", "app_t", "netlink_route_socket"),
    "binder-mgr-denied": (EACCES, 0, "set_context_mgr", "app_t", "binder"),
    "binder-call-denied": (EACCES, 0, "call", "kernel_t", "binder"),
    "fd-receive-denied": (EACCES, 0, "read", "passed_t", "file"),
    "signal-denied": (EACCES, 0, "signal", "kernel_t", "process"),
    "sigstop-denied": (EACCES, 0, "sigstop", "kernel_t", "process"),
    "ptrace-denied": (EPERM, ENOSYS, "ptrace", "kernel_t", "process"),
    "capability-denied": (EPERM, 0, "sys_time", "app_t", "capability"),
    "mount-denied": (EACCES, 0, "mounton", "readonly_dir_t", "dir"),
    "memfd-exec-denied": (EACCES, 0, "execute", "tmpfs_t", "file"),
    "ashmem-exec-denied": (EACCES, 0, "execute", "ashmem_t", "chr_file"),
}

# Audit rules: (errno in enforcing, errno in permissive, records expected).
# `dontaudit` refuses in silence; `auditallow` logs an access it grants.
AUDITED = {
    "dontaudit-denied": (EACCES, 0, None),
    "auditallow-read": (0, 0, ("granted", "watched_t")),
}

# Weakened policy -> the case that must fail; no other one may.
CONTROLS = {"extra-allow": "read-secret", "drop-allow": "write-public"}

AVC = re.compile(
    r"avc: +(?P<verdict>denied|granted) +\{ (?P<perms>[^}]*?) \} .*?scontext=(?P<source>\S+) "
    r"tcontext=(?P<target>\S+) tclass=(?P<cls>\S+)(?: permissive=(?P<permissive>[01]))?"
)


def newc(entries):
    buf = bytearray()
    for name, mode, data in [*entries, ("TRAILER!!!", 0, b"")]:
        raw = name.encode() + b"\0"
        fields = (0, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(raw), 0)
        buf += b"070701" + "".join(f"{x:08x}" for x in fields).encode() + raw
        buf += bytes(-len(buf) % 4)
        buf += data
        buf += bytes(-len(buf) % 4)
    return bytes(buf)


def build_init():
    elf = OUT / "e2e.elf"
    subprocess.run(
        [
            "rustc",
            "--edition=2021",
            "--target=aarch64-unknown-none",
            "-Copt-level=2",
            "-Cpanic=abort",
            "-Cdebuginfo=0",
            "-Cstrip=symbols",
            "-Crelocation-model=static",
            "-Clink-arg=--image-base=0x400000",
            "-Clink-arg=-zmax-page-size=4096",
            "-Dwarnings",
            "-o",
            str(elf),
            str(HERE / "e2e.rs"),
        ],
        check=True,
    )
    return elf.read_bytes()


def boot(qemu, image, initrd, gic):
    command = [
        qemu,
        "-M",
        "virt,gic-version=3" if gic == 3 else "virt",
        "-cpu",
        "cortex-a53",
        "-m",
        "512M",
        "-nographic",
        "-no-reboot",
        "-nic",
        "none",
        "-kernel",
        str(image),
        "-initrd",
        str(initrd),
        "-append",
        "rdinit=/init",
    ]
    try:
        done = subprocess.run(command, capture_output=True, timeout=90)
    except subprocess.TimeoutExpired as expired:
        text = (expired.stdout or b"").decode(errors="replace")
        print(text[-6000:])
        sys.exit("QEMU timed out")
    return done.stdout.decode(errors="replace").replace("\r", "")


def parse(log):
    """{mode: {case: (result, [avc records])}}"""
    runs, mode, case, records = {}, None, None, []
    for line in log.splitlines():
        if match := re.search(r"E2E MODE (\w+)", line):
            mode = match[1]
            runs[mode] = {}
        elif match := re.match(r"B (\S+)$", line):
            case, records = match[1], []
        elif (match := re.match(r"R (\S+) (-?\d+)$", line)) and mode:
            runs[mode][match[1]] = (int(match[2]), records)
            case, records = None, []
        elif case and (match := AVC.search(line)):
            records.append((match.groupdict(), line))
    return runs


def check(log):
    """Returns {(mode, case): reason} for everything that did not hold."""
    runs = parse(log)
    failures = {}
    if "E2E DONE" not in log:
        failures["harness", "done"] = "the run did not finish"
    for mode, permissive in (("enforcing", "0"), ("permissive", "1")):
        results = runs.get(mode, {})
        for name in [*ALLOWED, *DENIED]:
            if name not in results:
                failures[mode, name] = "no result"
                continue
            result, records = results[name]
            denied = DENIED.get(name)
            expected = denied[0 if mode == "enforcing" else 1] if denied else 0
            if result != expected:
                failures[mode, name] = f"result {result}, expected {expected}"
            elif not denied:
                if records:
                    failures[mode, name] = f"unexpected record: {records[0][1]}"
            elif not any(matches(record, denied, permissive) for record, _ in records):
                seen = records[0][1] if records else "none"
                failures[mode, name] = f"missing record (saw: {seen})"
        for name, (enforced, allowed, record) in AUDITED.items():
            result, records = results.get(name, (None, []))
            expected = enforced if mode == "enforcing" else allowed
            seen = [(r["verdict"], r["target"].split(":")[2]) for r, _ in records]
            if result != expected:
                failures[mode, name] = f"result {result}, expected {expected}"
            elif seen != ([record] if record else []):
                failures[mode, name] = f"records {seen}, expected {record}"
    return failures


def matches(record, denied, permissive):
    _, _, perms, target, cls = denied
    return (
        record["verdict"] == "denied"
        and record["source"] == "u:r:app_t:s0"
        and record["target"].split(":")[2] == target
        and record["cls"] == cls
        and record["permissive"] == permissive
        and any(perm in record["perms"].split() for perm in perms.split("|"))
    )


def report(log):
    runs = parse(log)
    for name in [*ALLOWED, *DENIED, *AUDITED]:
        cells = []
        for mode in ("enforcing", "permissive"):
            result = runs.get(mode, {}).get(name, ("?", []))[0]
            cells.append(f"{mode}={result}")
        print(f"  {name:24} {' '.join(cells)}")
    for mode in ("enforcing", "permissive"):
        print(f"--- avc records, {mode} ---")
        for name, (_, records) in runs.get(mode, {}).items():
            if (name in DENIED or name in AUDITED) and records:
                print(f"  [{name}] {records[-1][1]}")


# What Android's `shell` domain may do under the stock policy of a device.
STOCK = {
    "read-allowed": 0,
    "read-forbidden": EACCES,
    "capability-forbidden": EPERM,
    "setenforce-forbidden": EACCES,
}


def run_stock(args, init, policy):
    """Boot with a policy of the caller's. It is not left in the repository."""
    entries = [
        (".", 0o40755, b""),
        ("init", 0o100755, init),
        ("policy", 0o100644, Path(policy).read_bytes()),
        ("control", 0o100644, b"stock"),
    ]
    with tempfile.TemporaryDirectory() as directory:
        initrd = Path(directory) / "stock.cpio"
        initrd.write_bytes(newc(entries))
        log = boot(args.qemu, args.image, initrd, args.gic)
    (OUT / f"stock-gic{args.gic}.log").write_text(log, encoding="utf-8")
    start = log.find("E2E START")
    print(log[start:] if start >= 0 else log[-6000:])
    results = parse(log).get("enforcing", {})
    got = {name: results.get(name, (None, []))[0] for name in STOCK}
    if got != STOCK:
        sys.exit(f"stock policy: expected {STOCK}, got {got}")
    print("PASS the stock policy loads and is enforced")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", default=os.getenv("QEMU_SYSTEM_AARCH64") or shutil.which("qemu-system-aarch64"))
    parser.add_argument("--image", default=str(ROOT / "out" / "rusnux.Image"))
    parser.add_argument("--gic", type=int, choices=(2, 3), default=2)
    parser.add_argument("--no-controls", action="store_true")
    parser.add_argument("--stock", metavar="SEPOLICY", help="only boot a device's precompiled_sepolicy")
    args = parser.parse_args()
    if not args.qemu:
        sys.exit("qemu-system-aarch64 not found. Pass --qemu, set QEMU_SYSTEM_AARCH64, or add QEMU to PATH.")

    OUT.mkdir(parents=True, exist_ok=True)
    init = build_init()
    if args.stock:
        return run_stock(args, init, args.stock)
    policy = (HERE / "e2e.30").read_bytes()

    def run(control):
        entries = [(".", 0o40755, b""), ("init", 0o100755, init), ("policy", 0o100644, policy)]
        if control:
            entries.append(("control", 0o100644, control.encode()))
        initrd = OUT / f"{control or 'policy'}.cpio"
        initrd.write_bytes(newc(entries))
        log = boot(args.qemu, args.image, initrd, args.gic)
        (OUT / f"{control or 'policy'}-gic{args.gic}.log").write_text(log, encoding="utf-8")
        return log

    print(f"=== SELinux enforcement, GICv{args.gic} ===")
    log = run(None)
    report(log)
    failures = check(log)
    for (mode, name), reason in failures.items():
        print(f"FAIL {mode} {name}: {reason}")
    if failures:
        print(log[-8000:])
        sys.exit(f"{len(failures)} check(s) failed")
    print(
        f"PASS {len(ALLOWED)} allowed, {len(DENIED)} denied and {len(AUDITED)} audit-rule cases, both modes"
    )

    if args.no_controls:
        return
    for control, expected in CONTROLS.items():
        log = run(control)
        failures = check(log)
        if (
            "E2E control applied" not in log
            or ("enforcing", expected) not in failures
            or any(name != expected for _, name in failures)
        ):
            print(log[-8000:])
            sys.exit(f"control {control}: expected only {expected} to fail, got {failures}")
        print(f"PASS control {control}: the check fails as it must -> {expected}: {failures['enforcing', expected]}")


if __name__ == "__main__":
    main()
