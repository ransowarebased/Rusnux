"""Boot QEMU with each C selftest as /init and check its results.

Run `scripts/build.ps1` first. Arguments select tests by path. Needs clang, ld.lld and qemu-system-aarch64.
"""

import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
OUT = REPO / "out" / "kselftest"
TESTS = (
    "containers/init.c",
    "filesystems/epoll/epoll_wakeup_test.c",
    "drivers/android/binder_blocking_test.c",
)


def tool(name: str, env_var: str) -> str:
    found = os.environ.get(env_var) or shutil.which(name)
    if not found:
        raise SystemExit(f"{name} not found. Set {env_var} or add {name} to PATH.")
    return found


def pack_newc(entries) -> bytes:
    buf = bytearray()
    for name, mode, data in [*entries, ("TRAILER!!!", 0, b"")]:
        raw = name.encode() + b"\0"
        fields = (len(buf) + 1, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(raw), 0)
        buf.extend(("070701" + "".join(f"{x:08x}" for x in fields)).encode())
        buf.extend(raw)
        buf.extend(bytes(-len(buf) % 4))
        buf.extend(data)
        buf.extend(bytes(-len(buf) % 4))
    return bytes(buf)


def build(test: str, out: Path) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    obj, elf, cpio = out / "init.o", out / "init.elf", out / "init.cpio"
    subprocess.run(
        [tool("clang", "CLANG"),
         "-target", "aarch64-none-elf", "-ffreestanding", "-nostdlib", "-fno-pic",
         "-fno-builtin", "-mgeneral-regs-only", "-mstrict-align", "-O1",
         "-Wall", "-Wextra", "-Wno-unused-parameter",
         "-c", str(HERE / test), "-o", str(obj)],
        check=True,
    )
    subprocess.run(
        [tool("ld.lld", "LD_LLD"),
         "-static", "-z", "max-page-size=4096", "-T", str(HERE / "kselftest.ld"),
         str(obj), "-o", str(elf)],
        check=True,
    )
    # The initramfs root is read only, so mount points ship in the archive.
    dirs = [(d, 0o40755, b"") for d in (".", "mnt", "mnt2", "proc2", "acct")]
    cpio.write_bytes(pack_newc([*dirs, ("init", 0o100755, elf.read_bytes())]))
    return cpio


def boot(qemu: str, cpio: Path, machine: str, log: Path) -> bool:
    try:
        run = subprocess.run(
            [qemu, "-M", machine, "-cpu", "cortex-a53", "-m", "512M",
             "-nographic", "-no-reboot", "-nic", "none",
             "-kernel", str(REPO / "out" / "rusnux.Image"), "-initrd", str(cpio)],
            capture_output=True, timeout=60,
        )
        output = run.stdout
    except subprocess.TimeoutExpired as expired:
        output = (expired.stdout or b"") + b"\n[kselftest] TIMEOUT\n"
    text = output.decode("utf-8", "replace")
    log.write_text(text, encoding="utf-8")
    print("\n".join(l for l in text.splitlines()
                    if "[kselftest]" in l or "panic" in l.lower()))
    return "[kselftest] ALL PASSED" in text and "[kselftest] TIMEOUT" not in text


def main() -> int:
    qemu = tool("qemu-system-aarch64", "QEMU_SYSTEM_AARCH64")
    passed = True
    for test in sys.argv[1:] or TESTS:
        out = OUT / Path(test).with_suffix("")
        cpio = build(test, out)
        for machine in ("virt", "virt,gic-version=3"):
            print(f"=== {test} on {machine} ===")
            passed &= boot(qemu, cpio, machine, out / f"{machine.split('=')[-1]}.log")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
